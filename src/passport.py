"""Agent passports: scoped, time-bound, revocable credentials that expire before they leak.

A leaked long-lived credential is a standing incident. A passport fixes
the two properties that make credentials dangerous:

  SCOPED      a passport names its scopes — the resources it may touch.
              A passport minted for read-only telemetry cannot mutate
              anything, so leaking it leaks nothing worth having.
  TIME-BOUND  a passport carries an expiry, minted short by default. The
              TTL is the blast radius: a credential that lives an hour
              cannot be replayed next week, whatever else goes wrong.

Revocation handles what expiry cannot: a passport can be revoked before
its time, and a revoked passport fails verification even while its
signature and expiry are still perfectly valid. The revocation list is
checked at verify time, every time — a cached ACTIVE stamp authorizes
nothing (the same rule the earned-authority kit enforces).

Passports are HMAC-signed with a symmetric server key, which buys one
honest property and costs one stated limit: verification is cheap and
self-contained (no external call), but *anyone holding the key can mint*.
This is a quickstart, not a PKI. Key-holder compromise means all
passports are forgeable until the key rotates — that limit is in the
README and the claim registry, not hidden.

Every mint, verification (pass, fail, and why), and revocation is
journaled. The passport itself is never journaled — only its id, scopes,
and expiry — so the journal cannot leak live credentials.
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml

CONFIG_PATH = os.environ.get("PASSPORT_CONFIG", "/etc/agent-passport/policy.yaml")
JOURNAL_PATH = os.environ.get("PASSPORT_JOURNAL", "")
SIGNING_KEY = os.environ.get("PASSPORT_SIGNING_KEY", "")

log = logging.getLogger("agent-passport")

# --- state --------------------------------------------------------------------

_revoked = set()   # passport ids revoked before expiry
_journal = []
_seen_ids = set()  # ids ever minted — revocation of an unknown id is a no-op


def record(event, **fields):
    entry = {"ts": time.time(), "event": event, **fields}
    _journal.append(entry)
    if JOURNAL_PATH:
        with open(JOURNAL_PATH, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")
    return entry


def load_config(path=None):
    with open(path or CONFIG_PATH, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


# --- the passport core ----------------------------------------------------------

def sign(payload_bytes, key):
    return hmac.new(key.encode(), payload_bytes, hashlib.sha256).hexdigest()


def verify(token, required_scope, key=None, now=None):
    """VERIFY: signature, expiry, revocation, and scope — all four, every time.

    Returns (ok, reason, payload). The reason is always stated so a failed
    verify is auditable: expired, revoked, bad signature, scope.
    """
    key = key or SIGNING_KEY
    now = now if now is not None else time.time()
    if not isinstance(token, str) or token.count(".") != 2:
        record("verify_failed", reason="malformed")
        return False, "malformed", None
    passport_id, body_b64, signature = token.split(".", 1)[0], None, None
    passport_id, rest = token.split(".", 1)
    body_b64, signature = rest.rsplit(".", 1)
    payload = _reconstruct(passport_id, token)
    if payload is None:
        record("verify_failed", passport=passport_id, reason="unknown or malformed")
        return False, "unknown or malformed", None
    body = body_b64.encode()
    if not hmac.compare_digest(sign(body, key), signature):
        record("verify_failed", passport=passport_id, reason="bad signature")
        return False, "bad signature", payload
    if payload["exp"] <= now:
        record("verify_failed", passport=passport_id, reason="expired",
               exp=payload["exp"])
        return False, "expired", payload
    if passport_id in _revoked:
        record("verify_failed", passport=passport_id, reason="revoked")
        return False, "revoked", payload
    if required_scope is not None and required_scope not in payload["scopes"]:
        record("verify_failed", passport=passport_id, reason="scope",
               required=required_scope, held=payload["scopes"])
        return False, "scope", payload
    record("verified", passport=passport_id, agent=payload["agent"],
           scope=required_scope, exp=payload["exp"])
    return True, "ok", payload


def _reconstruct(passport_id, token):
    """Rebuild the signed payload. The passport body is embedded in the token
    (base64url) so verification is self-contained; the id is checked
    against the body."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    _, body_b64, _ = parts
    import base64
    try:
        payload = json.loads(base64.urlsafe_b64decode(body_b64 + "===").decode())
    except Exception:  # noqa: BLE001
        return None
    if payload.get("id") != passport_id:
        return None
    return payload


def mint_token(agent_id, scopes, ttl_seconds, key=None):
    """Mint with the body embedded: id.body.signature (all three needed)."""
    key = key or SIGNING_KEY
    if not key:
        raise ValueError("PASSPORT_SIGNING_KEY is not set")
    if not isinstance(scopes, list) or not scopes:
        raise ValueError("scopes must be a non-empty list")
    import base64
    passport_id = "pp-" + secrets.token_hex(8)
    payload = {
        "id": passport_id,
        "agent": agent_id,
        "scopes": sorted(set(scopes)),
        "iat": int(time.time()),
        "exp": int(time.time()) + int(ttl_seconds),
    }
    body_b64 = base64.urlsafe_b64encode(
        json.dumps(payload, sort_keys=True).encode()).decode().rstrip("=")
    token = f"{passport_id}.{body_b64}.{sign(body_b64.encode(), key)}"
    _seen_ids.add(passport_id)
    record("minted", passport=passport_id, agent=agent_id,
           scopes=payload["scopes"], exp=payload["exp"])
    return token, payload


def revoke(passport_id):
    """REVOKE: a passport fails verification from now on, even mid-life."""
    if passport_id not in _seen_ids:
        record("revoke_ignored", passport=passport_id, reason="unknown")
        return False
    _revoked.add(passport_id)
    record("revoked", passport=passport_id)
    return True


# --- http ---------------------------------------------------------------------

CONFIG = {}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _respond(self, status, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return body if isinstance(body, dict) else None

    def do_GET(self):  # noqa: N802 - http.server naming
        path = self.path.rstrip("/")
        if path in ("/healthz", "/readyz"):
            self._respond(200, {"status": "ok",
                                "revoked": len(_revoked),
                                "minted": len(_seen_ids)})
            return
        if path == "/api/v1/journal":
            self._respond(200, _journal[-100:])
            return
        self._respond(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802 - http.server naming
        path = self.path.rstrip("/")
        body = self._read_body()
        if body is None:
            self._respond(400, {"error": "body is not a JSON object"})
            return
        if path == "/api/v1/passports":
            for field in ("agent_id", "scopes", "ttl_seconds"):
                if field not in body:
                    self._respond(400, {"error": f"{field} is required"})
                    return
            try:
                token, payload = mint_token(body["agent_id"], body["scopes"],
                                            body["ttl_seconds"])
            except ValueError as error:
                self._respond(400, {"error": str(error)})
                return
            # the token is shown once; the journal carries no credential
            self._respond(201, {"token": token, "passport": payload})
            return
        if path == "/api/v1/verify":
            if "token" not in body:
                self._respond(400, {"error": "token is required"})
                return
            ok, reason, payload = verify(body["token"],
                                         body.get("required_scope"))
            status = 200 if ok else 401
            self._respond(status, {"ok": ok, "reason": reason,
                                   "passport": {k: payload[k] for k in
                                                ("id", "agent", "scopes", "exp")
                                                } if payload else None})
            return
        if path == "/api/v1/revoke":
            if "passport_id" not in body:
                self._respond(400, {"error": "passport_id is required"})
                return
            done = revoke(body["passport_id"])
            self._respond(200 if done else 404, {"revoked": done})
            return
        self._respond(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        return


class Server(ThreadingHTTPServer):
    request_queue_size = 128


def main():
    global CONFIG  # noqa: PLW0603 - set once
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s",
                        stream=sys.stdout)
    CONFIG = load_config()
    if not SIGNING_KEY:
        log.warning("PASSPORT_SIGNING_KEY is unset — minting will fail until it is set")
    listen = os.environ.get("PASSPORT_LISTEN", "0.0.0.0:8080")
    host, _, port = listen.rpartition(":")
    log.info("agent passport service on %s", listen)
    Server((host or "0.0.0.0", int(port)), Handler).serve_forever()


if __name__ == "__main__":
    main()
