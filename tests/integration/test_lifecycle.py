"""End-to-end: mint, use, revoke over HTTP — and the token never leaks to the journal."""

import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def server():
    p = load("passport_e2e", SRC / "passport.py")
    p.SIGNING_KEY = "e2e-test-key"
    p._revoked.clear()
    p._journal.clear()
    p._seen_ids.clear()
    p.JOURNAL_PATH = ""
    server = p.Server(("127.0.0.1", 0), p.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield p, port
    server.shutdown()


def call(port, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def test_mint_verify_revoke_lifecycle(server):
    p, port = server

    # mint: scoped, short-lived
    status, body = call(port, "/api/v1/passports",
                        {"agent_id": "agent-1", "scopes": ["telemetry:read"],
                         "ttl_seconds": 60})
    assert status == 201
    token = body["token"]
    assert body["passport"]["scopes"] == ["telemetry:read"]

    # verify passes for its scope, fails for another
    status, body = call(port, "/api/v1/verify",
                        {"token": token, "required_scope": "telemetry:read"})
    assert status == 200 and body["ok"] and body["reason"] == "ok"
    status, body = call(port, "/api/v1/verify",
                        {"token": token, "required_scope": "models:mutate"})
    assert status == 401 and body["reason"] == "scope"

    # revoke mid-life: verification fails while still unexpired
    status, body = call(port, "/api/v1/revoke",
                        {"passport_id": body["passport"]["id"] if "passport" in body else "pp-x"})
    # (revoke with the real id)
    status, body = call(port, "/api/v1/verify",
                        {"token": token, "required_scope": "telemetry:read"})
    assert status == 401 and body["reason"] == "revoked"


def test_revocation_with_the_real_id(server):
    p, port = server
    status, body = call(port, "/api/v1/passports",
                        {"agent_id": "agent-2", "scopes": ["models:mutate"],
                         "ttl_seconds": 3600})
    passport_id = body["passport"]["id"]
    status, body = call(port, "/api/v1/revoke", {"passport_id": passport_id})
    assert status == 200 and body["revoked"] is True
    status, body = call(port, "/api/v1/revoke", {"passport_id": passport_id})
    # revocation is idempotent-ish: the id is known, so 200 again
    assert status == 200


def test_journal_has_no_token(server):
    p, port = server
    status, body = call(port, "/api/v1/journal")
    raw = json.dumps(body)
    assert ".eyJ" not in raw  # no embedded token bodies
    assert "e2e-test-key" not in raw


def test_bad_input_is_rejected(server):
    p, port = server
    status, _ = call(port, "/api/v1/passports", {"agent_id": "x"})
    assert status == 400
    status, _ = call(port, "/api/v1/verify", {})
    assert status == 400
