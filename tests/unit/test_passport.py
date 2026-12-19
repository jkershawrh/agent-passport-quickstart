"""Unit tests: scope, time, revocation, signature — the four checks, and the limits."""

import importlib.util
import json
import sys
import time
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"
KEY = "test-signing-key"


def load_passport():
    spec = importlib.util.spec_from_file_location("passport", SRC / "passport.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["passport"] = module
    spec.loader.exec_module(module)
    module._revoked.clear()
    module._journal.clear()
    module._seen_ids.clear()
    module.JOURNAL_PATH = ""
    return module


def minted(g, scopes, ttl=3600, agent="agent-1"):
    return g.mint_token(agent, scopes, ttl, key=KEY)


# --- SCOPED ---------------------------------------------------------------------

def test_scope_limits_what_a_passport_can_do():
    g = load_passport()
    token, _ = minted(g, ["telemetry:read"])
    ok, reason, _ = g.verify(token, "telemetry:read", key=KEY)
    assert ok and reason == "ok"
    ok, reason, _ = g.verify(token, "models:mutate", key=KEY)
    assert not ok and reason == "scope"


def test_scopes_are_normalized_and_deduplicated():
    g = load_passport()
    _, payload = minted(g, ["b", "a", "a"])
    assert payload["scopes"] == ["a", "b"]


def test_empty_scopes_are_refused():
    g = load_passport()
    try:
        g.mint_token("a1", [], 60, key=KEY)
        assert False, "must refuse"
    except ValueError:
        pass


# --- TIME-BOUND -----------------------------------------------------------------

def test_expiry_is_the_blast_radius():
    g = load_passport()
    token, payload = minted(g, ["x"], ttl=10)
    ok, _, _ = g.verify(token, "x", key=KEY)
    assert ok
    ok, reason, _ = g.verify(token, "x", key=KEY, now=payload["exp"] + 1)
    assert not ok and reason == "expired"


def test_the_ttl_is_minted_not_negotiated_at_verify():
    # a passport minted for 60 seconds cannot be verified as if it had 3600
    g = load_passport()
    token, payload = minted(g, ["x"], ttl=60)
    assert payload["exp"] - payload["iat"] == 60


# --- REVOCATION -----------------------------------------------------------------

def test_revocation_beats_expiry():
    # the whole point: revoke mid-life, verification fails immediately
    g = load_passport()
    token, payload = minted(g, ["x"], ttl=3600)
    assert g.revoke(payload["id"]) is True
    ok, reason, _ = g.verify(token, "x", key=KEY)
    assert not ok and reason == "revoked"


def test_revoking_an_unknown_passport_is_a_no_op():
    g = load_passport()
    assert g.revoke("pp-doesnotexist") is False


# --- SIGNATURE ------------------------------------------------------------------

def test_tampered_payload_fails_the_signature():
    g = load_passport()
    token, payload = minted(g, ["telemetry:read"])
    # forge: same id, different scopes, original signature
    import base64
    forged_payload = dict(payload, scopes=["models:mutate"])
    forged_b64 = base64.urlsafe_b64encode(
        json.dumps(forged_payload, sort_keys=True).encode()).decode().rstrip("=")
    pid, _, sig = token.split(".")
    forged = f"{pid}.{forged_b64}.{sig}"
    ok, reason, _ = g.verify(forged, "models:mutate", key=KEY)
    assert not ok and reason == "bad signature"


def test_wrong_key_fails():
    g = load_passport()
    token, _ = minted(g, ["x"])
    ok, reason, _ = g.verify(token, "x", key="other-key")
    assert not ok and reason == "bad signature"


def test_malformed_tokens_fail_fast():
    g = load_passport()
    for bad in ("", "no-dots", "a.b", "a.b.c.d"):
        ok, reason, _ = g.verify(bad, None, key=KEY)
        assert not ok and reason in ("malformed", "unknown or malformed")


# --- the journal ----------------------------------------------------------------

def test_the_journal_never_carries_a_credential():
    g = load_passport()
    token, payload = minted(g, ["x"], ttl=60)
    g.verify(token, "x", key=KEY)
    g.revoke(payload["id"])
    g.verify(token, "x", key=KEY)
    raw = json.dumps(g._journal)
    assert token not in raw  # the full token never appears
    assert payload["id"] in raw  # but the id does, for audit


def test_every_verify_outcome_is_journaled_with_a_reason():
    g = load_passport()
    token, payload = minted(g, ["x"], ttl=60)
    g.verify(token, "x", key=KEY)                 # pass
    g.verify(token, "y", key=KEY)                 # scope fail
    g.revoke(payload["id"])
    g.verify(token, "x", key=KEY)                 # revoked
    events = {(e["event"], e.get("reason")) for e in g._journal}
    assert ("verify_failed", "scope") in events
    assert ("verify_failed", "revoked") in events
    assert any(e[0] == "verified" for e in events)
