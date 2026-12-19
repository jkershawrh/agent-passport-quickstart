# Live passport lifecycle validation, 2026-12-19

The agent passport service was deployed into `qs-factory` on `rhgaudi3s2`
(`sha256:b919f92e…`), its signing key generated at deploy time into a
Secret (never in git, never logged), and the full lifecycle was exercised
live over HTTP.

## The lifecycle, live

| Step | Result |
|---|---|
| mint a scoped 5-minute passport | `201`, token shown once, `pp-…` id recorded |
| verify in scope (`models:invoke`) | `200 ok` |
| verify out of scope (`models:mutate`) | `401 scope` — with the passport payload echoed for audit |
| mint a 3-second passport, wait 5 s | `401 expired` — the TTL enforced at verify time |
| revoke the 5-minute passport mid-life | `401 revoked` — revocation beats expiry while the signature is still valid |
| journal token-body scan | **zero token bodies** — the audit trail cannot leak credentials |
| journaled failure reasons | `scope`, `expired`, `revoked` each present with their passport ids |

## What this establishes

All verified claims in the registry held against a live deployment: scope
enforcement, minted-TTL expiry, revocation beating expiry, the reason
taxonomy on every 401, and the journal's no-credential guarantee.

## What this does not establish

- Signature-tampering live: the forged-payload attack is unit-pinned
  (`test_tampered_payload_fails_the_signature`) and uses the same verify
  path exercised live here, but was not replayed over HTTP in this run.
- The symmetric-key limit stands, stated as ever: signing-key holders can
  mint. The live deployment keeps the key in a Secret generated at apply
  time — rotation of that Secret is the operational procedure, not
  implemented here.
- Multi-replica revocation propagation: process-local, as designed.
