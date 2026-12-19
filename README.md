# Credentials That Expire Before They Leak

A leaked long-lived credential is a standing incident. An **agent passport**
is the opposite: scoped, short-lived, and revocable — a credential designed
so that leaking it leaks almost nothing, for almost no time.

```
mint    ──▶ id.body.signature — scopes named, TTL minted short, shown once
verify  ──▶ signature ✓  expiry ✓  revocation ✓  scope ✓   (all four, every time)
revoke  ──▶ a passport fails verification mid-life; revocation beats expiry
```

## The three properties, and why each one

| Property | Why it matters |
|---|---|
| **Scoped** | a passport minted for `telemetry:read` cannot touch `models:mutate` — leaking it leaks nothing worth having |
| **Time-bound** | the TTL *is* the blast radius: an hour-long passport cannot be replayed next week, whatever else goes wrong |
| **Revocable** | expiry handles time; revocation handles everything else — a revoked passport fails while its signature is still perfectly valid |

Verification is self-contained (the signed body is embedded in the token;
no external call), every outcome is journaled *with its reason* (expired,
revoked, scope, bad signature), and **the journal never contains a token**
— only ids, scopes, and expiries — so the audit trail cannot itself become
a credential leak.

## Run it

```sh
python3 -m pip install pyyaml pytest
make test-all                                     # the five-stage matrix
PASSPORT_SIGNING_KEY=$(openssl rand -hex 24) \
PASSPORT_CONFIG=src/policy.yaml python3 src/passport.py
# mint, use, revoke:
curl -s localhost:8080/api/v1/passports -H 'Content-Type: application/json' \
  -d '{"agent_id":"agent-1","scopes":["telemetry:read"],"ttl_seconds":300}' | jq .
# verify with the returned token, then revoke mid-life and verify again
```

## The contract

| Env var | Meaning |
|---|---|
| `PASSPORT_LISTEN` | listen address, default `0.0.0.0:8080` |
| `PASSPORT_SIGNING_KEY` | the HMAC key; minting fails closed without it |
| `PASSPORT_CONFIG` | policy YAML (default TTLs, scope catalog) |
| `PASSPORT_JOURNAL` | append the JSONL journal here (empty = in memory) |

## What this does not claim

- **Anyone holding the signing key can mint.** HMAC is symmetric: cheap,
  self-contained verification, at the cost of key-holder trust. Key
  compromise means all passports are forgeable until the key rotates.
  Real asymmetric identity is `agent-passport` (the project) and PKI
  territory, deliberately not pretended here.
- **A passport is a bearer token.** Possession is authorization until
  bound to a channel (mTLS, behavior — see `geolux-agentic-signature-…`).
  This component does not solve impersonation.
- **Revocation is process-local.** Multi-replica revocation propagation is
  not built; the revocation list lives where the verification happens.

## Evidence

- [validation matrix](tests/validation_matrix.yaml)
- [claim registry](tests/claim_registry.yaml)

Provenance: the scoped, time-bound, revocable pattern is from
[agent-passport]; the cached-ACTIVE-authorizes-nothing rule follows
[earned-authority-kit]. It pairs with
[agent-authority-quickstart] — the passport proves *who*, the authority
gate proves *what they've earned*.

[agent-passport]: https://github.com/jkershawrh/agent-passport
[earned-authority-kit]: https://github.com/jkershawrh/earned-authority-kit
[agent-authority-quickstart]: https://github.com/jkershawrh/agent-authority-quickstart
[geolux-agentic-signature-compromise-drift]: https://github.com/jkershawrh/geolux-agentic-signature-compromise-drift

Licensed under the [Apache License 2.0](LICENSE).
