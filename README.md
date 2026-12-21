# Credentials That Expire Before They Leak
> ✅ Published on [docs.redhat.com/learn/ai-quickstarts](https://www.docs.redhat.com/learn/ai-quickstarts) — part of the **Red Hat AI Quickstart** catalog. Source: `rhpds/showroom` via `ai-quickstart-pub`.

Issue scoped, short-lived HMAC passports on Red Hat OpenShift so leaked credentials expire before they leak — with revocation and auditable journals.

## Table of Contents

- [Overview](#overview)
- [Detailed description](#detailed-description)
  - [See it in action](#see-it-in-action)
  - [Architecture diagrams](#architecture-diagrams)
- [Requirements](#requirements)
  - [Minimum hardware requirements](#minimum-hardware-requirements)
  - [Minimum software requirements](#minimum-software-requirements)
  - [Required user permissions](#required-user-permissions)
- [Deploy](#deploy)
  - [Prerequisites](#prerequisites)
  - [Installation](#installation)
  - [Validating the deployment](#validating-the-deployment)
  - [Delete](#delete)
- [Repository structure](#repository-structure)
- [References](#references)
- [Technical details](#technical-details)
- [Tags](#tags)

## Overview

Long-lived credentials are standing incidents waiting to happen. This quickstart deploys a passport service on Red Hat OpenShift that mints credentials bound by scope, time, and revocation — a `telemetry:read` passport cannot touch `models:mutate`, an hour-long TTL cannot be replayed next week, and a revoked passport fails verification mid-life while its signature is still valid, giving platform teams least-privilege by default.

## Detailed description

Many organizations issue API keys that live for months and carry broad permissions. A leaked key is a leaked perimeter: it works from anywhere, for any scope, until someone notices and rotates it. Blast radius is measured in days, not minutes.

This quickstart deploys an HMAC passport service on Red Hat OpenShift. The service mints passports as `id.body.signature` — the signed body carries `agent_id`, sorted scopes, `iat`, and `exp` (TTL is the blast radius, minted not negotiated). Verification checks all four properties every time: signature, expiry, revocation, and scope, returning a reason (`ok`, `expired`, `revoked`, `scope`, `bad signature`) for every outcome. Revocation beats expiry — a passport fails immediately after `POST /api/v1/revoke` — and every event is journaled with ids, scopes, and expiries, never tokens, so the audit trail cannot itself leak credentials.

Typical deployment: platform teams operate the signing key (in a Secret, never in git) and the scope catalog in `src/policy.yaml`; consuming agents mint short-lived passports per task and verify at the edge. In a workshop, the three properties are visible in one `curl` loop: mint, verify in-scope, verify out-of-scope, revoke mid-life.

### See it in action

Live validation on `rhgaudi3s2` verified the full lifecycle on a real cluster (`docs/evidence/2026-12-19-live-lifecycle.md`):

* **Interactive demo:** After install, mint a 5-minute passport, verify in-scope (`models:invoke` → `200 ok`), verify out-of-scope (`models:mutate` → `401 scope`), revoke mid-life → `401 revoked`. See [Validating the deployment](#validating-the-deployment).
* **API demo (3 min):** `curl` sequence — mint, verify, revoke, verify again, inspect `GET /api/v1/journal` for reason-tagged events — reproducible with the same section.
* **Walkthrough:** [Architecture & workflow](docs/ARCHITECTURE.md) describes the five-stage flow Agent → Scope → Time → Revoke → Journal.

### Architecture diagrams

![Agent passports flow from mint through scope, time, revocation, and journal to verification](docs/images/architecture.svg)

*Architecture: Agent → Mint (HMAC scoping) → Scope → Time (TTL = blast radius) → Revoke (revocation beats expiry) → Journal (ids/scopes/expiries, never tokens) → Verify (signature ✓ expiry ✓ revocation ✓ scope ✓).*

Diagram source: `docs/ARCHITECTURE.md`'s `flowchart LR` (Agent → Scope → Time → Revoke → Journal). Re-export with `npx @mermaid-js/mermaid-cli -i docs/ARCHITECTURE.md -o docs/images/architecture.svg`.

## Requirements

### Minimum hardware requirements

**Application (passport service):**

* CPU: 100m request / 1000m limit
* Memory: 128Mi request / 256Mi limit
* No GPU required
* Minimal persistent storage (optional journal file, < 100 MiB for typical workloads)

### Minimum software requirements

* Red Hat OpenShift 4.14 or later (tested: 4.16+)
* `oc` CLI 4.14+ (authenticated to your cluster)
* `helm` CLI 3.12+
* Python 3.11+ on the workstation for local validation (`make test-all`)
* `openssl` for generating `PASSPORT_SIGNING_KEY`

### Required user permissions

This quickstart is deployable by **regular project users with standard permissions** — no cluster-admin access required.

Sufficient permissions:

* Create a project/namespace on the target cluster
* Create Deployments, Services, Routes, Secrets, and ConfigMaps inside that namespace
* Deploy Helm charts to that namespace

No `ClusterRole` or cluster-scoped creation is needed by the chart.

## Deploy

### Prerequisites

Before deploying, ensure you have:

* Access to a Red Hat OpenShift cluster (meet [Minimum software requirements](#minimum-software-requirements))
* `oc` and `helm` CLIs installed and `oc` logged in (`oc whoami` succeeds)
* Network egress from the passport pod to callers (the service is HTTP on port 8080)

### Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/jkershawrh/agent-passport-quickstart.git
   cd agent-passport-quickstart
   ```

2. Create a new project:

   ```bash
   PROJECT="passport-demo"
   oc new-project ${PROJECT}
   ```

3. Create the signing key Secret (HMAC is symmetric — anyone holding this key can mint; keep it in a Secret and rotate it if compromised):

   ```bash
   oc create secret generic agent-passport-signing \
     --from-literal=PASSPORT_SIGNING_KEY="$(openssl rand -hex 24)"
   ```

4. Install with Helm:

   ```bash
   helm install passport ./chart --namespace ${PROJECT} \
     --set signingKey.existingSecret=agent-passport-signing
   ```

   To override the scope catalog or TTL guidance, use `--set-file`:

   ```bash
   helm upgrade passport ./chart --namespace ${PROJECT} \
     --set-file policy.config="$(pwd)/src/policy.yaml"
   ```

5. Wait for rollout:

   ```bash
   oc rollout status deploy/agent-passport -n ${PROJECT} --timeout=120s
   ```

### Validating the deployment

1. Check pods:

   ```bash
   oc get pods -n ${PROJECT}
   # expect: agent-passport-... 1/1 Running
   ```

2. Get the service URL (OpenShift Route, edge TLS):

   ```bash
   PASSPORT_URL="https://$(oc get route agent-passport -n ${PROJECT} -o jsonpath='{.spec.host}')"
   echo "${PASSPORT_URL}"
   ```

3. Mint, verify, and revoke — the scope/time/revoke story in one loop:

   ```bash
   # mint a 5-minute telemetry passport
   MINT=$(curl -sf -H 'Content-Type: application/json' \
     -d '{"agent_id":"agent-1","scopes":["telemetry:read"],"ttl_seconds":300}' \
     "${PASSPORT_URL}/api/v1/passports")
   echo "${MINT}" | jq .
   TOKEN=$(echo "${MINT}" | jq -r .token)
   PID=$(echo "${MINT}" | jq -r .passport.id)

   # verify in-scope and out-of-scope
   curl -sf -H 'Content-Type: application/json' \
     -d "{\"token\":\"${TOKEN}\",\"required_scope\":\"telemetry:read\"}" \
     "${PASSPORT_URL}/api/v1/verify" | jq .
   curl -sf -H 'Content-Type: application/json' \
     -d "{\"token\":\"${TOKEN}\",\"required_scope\":\"models:mutate\"}" \
     "${PASSPORT_URL}/api/v1/verify" | jq .

   # revoke mid-life and verify again — revocation beats expiry
   curl -sf -H 'Content-Type: application/json' \
     -d "{\"passport_id\":\"${PID}\"}" "${PASSPORT_URL}/api/v1/revoke" | jq .
   curl -sf -H 'Content-Type: application/json' \
     -d "{\"token\":\"${TOKEN}\",\"required_scope\":\"telemetry:read\"}" \
     "${PASSPORT_URL}/api/v1/verify" | jq .

   # journal carries reasons, never tokens
   curl -sf "${PASSPORT_URL}/api/v1/journal" | jq .
   ```

   Expected: `201` on mint, `200 ok` in-scope, `401 scope` out-of-scope, `200 revoked` on revoke, `401 revoked` after.

4. (Optional) Run the included Helm test:

   ```bash
   helm test passport --namespace ${PROJECT}
   ```

### Delete

Remove the deployment and, optionally, its project:

```bash
helm uninstall passport --namespace ${PROJECT}
oc delete project ${PROJECT}  # if you created it for this demo
```

Manually created `agent-passport-signing` secrets are removed with the project. No cluster-scoped resources remain (the chart creates none).

## Repository structure

```
.
├── chart/                    # Helm chart
│   ├── Chart.yaml            # Chart metadata + appVersion
│   ├── values.yaml           # Signing key Secret, policy, resource defaults
│   └── templates/            # Deployment, Service, Route, ConfigMap, helpers, tests
├── contracts/                # OpenAPI contract for the passport surface
│   └── openapi/
├── docs/
│   ├── images/               # Architecture diagrams (keep < 200 KiB each)
│   │   └── architecture.svg  # Re-export via mermaid-cli when diagram changes
│   ├── ARCHITECTURE.md       # Five-stage flow (Agent → Scope → Time → Revoke → Journal)
│   └── evidence/             # Live-validation bundles
├── src/
│   ├── passport.py           # The service — HMAC mint/verify/revoke + journal
│   ├── policy.yaml           # Scope catalog and TTL guidance
│   ├── requirements.txt
│   └── Dockerfile            # UBI-based image (non-root, readOnlyRootFilesystem)
└── tests/                    # Five-stage validation matrix (CDD→publication, red/green)
```

## References

* [Red Hat OpenShift — Getting started](https://docs.redhat.com/en/documentation/openshift_container_platform/latest/html/getting_started/index)
* [Agent Passport project](https://github.com/jkershawrh/agent-passport) — the scoped, time-bound, revocable pattern this quickstart deploys
* [Earned Authority Kit](https://github.com/jkershawrh/earned-authority-kit) — cached-ACTIVE-authorizes-nothing rule this service enforces at verify time
* [Agent Authority quickstart](https://github.com/jkershawrh/agent-authority-quickstart) — companion: passport proves *who*, authority gate proves *what they've earned*

## Technical details

The service's behavior is the contract in `src/policy.yaml` plus four rules (tested):

* **Scoped** — a passport minted for `telemetry:read` fails verification for `models:mutate` with `reason: scope`; scopes are normalized and deduplicated, empty scopes are refused.
* **Time-bound** — TTL is minted as `exp = iat + ttl_seconds`; verification checks `exp <= now` every time. Short TTL is the blast radius: a leaked hour-long passport cannot be replayed next week.
* **Revocable** — `POST /api/v1/revoke` marks the id; subsequent verification fails with `reason: revoked` even while signature and expiry remain valid. Revoking an unknown id is a no-op (`404`).
* **HMAC integrity** — body (`id.body.signature` with base64url payload) is signed with `PASSPORT_SIGNING_KEY`; tampered payload or wrong key fails with `reason: bad signature`.

Honesty rules (tested and part of the grade): HMAC is symmetric — anyone holding the signing key can mint (cheap, self-contained verification at the cost of key-holder trust; key compromise means all passports are forgeable until rotation); a passport is a bearer token until bound to a channel (mTLS/behavior — not solved here); revocation is process-local (multi-replica propagation not built); overhead is not claimed as negligible — measure `mint`/`verify` latency against a recorded baseline before quoting (see `tests/benchmark_rubric.yaml`).

Evidence-driven quality model: `tests/validation_matrix.yaml` → `tests/claim_registry.yaml` → BDD scenarios → `tests/benchmark_rubric.yaml`, exercised as red/green per `docs/ARCHITECTURE.md`.

## What this does not claim

The validation follows the same honesty rules the service enforces. Each rule is tested and part of the factory's grade:

* This service does **not** provide asymmetric identity: HMAC is symmetric, so anyone holding `PASSPORT_SIGNING_KEY` can mint. Key-holder trust is the stated limit — rotate the Secret on compromise. Real PKI is this quickstart's explicit non-goal.
* A passport does **not** prevent impersonation by itself: possession is authorization until bound to a channel (mTLS, behavior). This component does not solve channel binding.
* Revocation does **not** propagate across replicas: the revocation list lives where verification happens (process-local). Multi-replica revocation is not built.
* Overhead does **not** carry a negligible claim: measure mint/verify latency on your cluster before publishing numbers; `tests/benchmark_rubric.yaml` is empty until a baseline is recorded.

See `tests/claim_registry.yaml` for the full honesty matrix.

## The contract

The passport's environment is the service's contract with its operator. Every expected key must be set either in the Helm `values.yaml` or as an environment variable:

| Env var | Meaning |
|---|---|
| `PASSPORT_LISTEN` | listen address, default `0.0.0.0:8080` |
| `PASSPORT_SIGNING_KEY` | the HMAC key; minting fails closed without it — mount from a Secret, never bake into the image |
| `PASSPORT_CONFIG` | policy YAML path (default `/etc/agent-passport/policy.yaml` or `/app/policy.yaml`) — scope catalog and TTL guidance |
| `PASSPORT_JOURNAL` | append the JSONL journal here (empty = in-memory only); journal carries ids/scopes/expiries, never tokens |

Values are never baked into the image; see [Installation](#installation) for the Secret wiring.

## Tags

* **Title:** Credentials That Expire Before They Leak
* **Description:** Issue scoped, short-lived HMAC passports on Red Hat OpenShift so leaked credentials expire before they leak — with revocation
* **Industry:** Cross-industry
* **Product:** Red Hat OpenShift
* **Use case:** Security — Least-Privilege Credentials (Scoped, Time-Bound, Revocable)
* **Partner:** N/A

---

### Attribution & maintenance plan

* **Attribution:** This implementation adapts the **scoped, time-bound, revocable** passport pattern from the `praxis-lab` Agent Passport lab (`jkershawrh/agent-passport`, Apache-2.0) and the cached-ACTIVE-authorizes-nothing rule from Earned Authority Kit where noted in `docs/ARCHITECTURE.md`. The service and chart are original to this repo.
* **Maintenance plan:** Owned by the praxis-lab factory contributors under `jkershawrh/praxis-lab`'s maintainers. The chart's `appVersion` tracks the service image; compatibility is validated against Red Hat OpenShift's pinned versions in `docs/ARCHITECTURE.md`. Issues and PRs welcome; releases follow `CHANGELOG.md` when present.

> **Status:** `work-in-progress` — not yet submitted to the AI Quickstart Catalog. See `docs/ATTRIBUTION.md` for contributor attributions; `docs/images/architecture.svg` is mermaid-rendered from `docs/ARCHITECTURE.md`.