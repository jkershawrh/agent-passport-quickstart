# Agent Passport — Architecture

Scoped, short-lived, revocable credentials that expire before they leak. Verification checks all four properties every time: signature, expiry, revocation, and scope.

```mermaid
flowchart LR
    Agent([Agent<br/>requesting access]) --> Mint{{Mint<br/>id.body.signature<br/>HMAC scoping}}
    Mint --> Scope{{Scope<br/>named scopes<br/>telemetry:read, models:mutate}}
    Scope --> Time{{Time<br/>TTL = blast radius<br/>minted, not negotiated}}
    Time --> Revoke{{Revoke<br/>revocation beats expiry<br/>process-local list}}
    Revoke --> Journal[(Journal<br/>ids, scopes, expiries<br/>never tokens)]
    Journal --> Verify{{Verify<br/>signature ✓ expiry ✓<br/>revocation ✓ scope ✓}}

    classDef agent fill:#EEF2FF,stroke:#4F46E5;
    classDef mint fill:#1E1B4B,stroke:#1E2761,color:#fff;
    class Agent agent;
    class Mint,Scope,Time,Revoke,Verify mint
```

Re-export the image committed at `docs/images/architecture.svg`:

```bash
npx --yes @mermaid-js/mermaid-cli -i docs/ARCHITECTURE.md -o docs/images/architecture.svg
# or extract the block above to /tmp/mermaid.mmd and render:
# npx @mermaid-js/mermaid-cli -i /tmp/mermaid.mmd -o docs/images/architecture.svg
```

No secret store is required to render — `mermaid-cli` is sufficient.

## The five-stage flow

1. **Agent** — an agent identity requests a credential for a specific task.
2. **Scope** — the passport is minted with explicit named scopes (e.g. `telemetry:read`). A `telemetry:read` passport cannot touch `models:mutate`.
3. **Time** — TTL is minted into the passport body as `exp = iat + ttl`. The TTL *is* the blast radius; verification checks `exp <= now` every time.
4. **Revoke** — revocation beats expiry: a revoked `id` fails verification mid-life while its signature remains valid. The list is process-local; multi-replica propagation is not built.
5. **Journal** — every mint, verify (pass/fail with reason), and revocation is journaled with ids, scopes, and expiries — never tokens — so the audit trail cannot leak credentials.

## Honesty rules (the contract this diagram encodes)

Every rule is tested:

* Scoped mint → wrong-scope verify fails with `reason: scope` — `tests/unit/test_passport.py`
* Time-bound TTL → expired passport fails with `reason: expired`; TTL is minted, not negotiated at verify — `tests/unit/test_passport.py`
* Revocation → revoked passport fails with `reason: revoked`, beating expiry — `tests/unit/test_passport.py`
* HMAC integrity → tampered payload fails with `reason: bad signature`; wrong key fails — `tests/unit/test_passport.py`
* Journal hygiene → journal never contains a token body, only ids/scopes/expiries — `tests/unit/test_passport.py`
* Symmetric-key limit → anyone holding `PASSPORT_SIGNING_KEY` can mint; stated in README and `tests/claim_registry.yaml` as `unverified` — not hidden
