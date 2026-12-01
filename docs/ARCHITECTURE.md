# v0.1 architecture and invariants

```text
Sub2API / direct SDK
  │ Bearer dpg_* + optional stable X-Session-ID
  ▼
HTTP boundary ── body limit, key scope, protocol validation
  │
  ▼
SQLite BEGIN IMMEDIATE
  ├─ tenant key → group scope
  ├─ idempotency digest → no duplicate send
  ├─ group/account concurrency + key/account RPM
  ├─ snapshot TTL + model-level quota gate + upstream cooldown
  └─ affinity + persisted in-flight request lease
  │
  ▼
Adapter
  ├─ Devin: encrypted PAT → Connect/Protobuf → native protocol response
  └─ Bridge: allowlisted OpenAI-compatible URL → Chat pass-through
  │
  ▼
SSE / JSON pump ── backpressure, disconnect abort, bounded output
  │
  └─ usage/error accounting + lease completion (always finally)

Admin UI ── separate admin key ── account/probe/key/group/audit services
```

## Data boundaries

- AES-GCM AAD is the account ID. Swapping encrypted credential blobs between rows fails authentication.
- Downstream keys are SHA-256 digests of random 256-bit secrets, not passwords. Admin secret is injected or local 0600 config.
- Prompts, response bodies, signed reasoning envelopes and plaintext PATs are never persisted in the request table.
- Affinity tokens and idempotency keys are hashed. Account credentials and output state belong to the chosen account; no account failover mid-conversation.
- DB is single-process with a lock file. SQLite transaction acquisition is synchronous/atomic inside the process. Cluster support requires a separate lease/heartbeat/reaper design.

## Failure accounting

- A response can be HTTP 200 and still fail in an SSE event; StreamMeter inspects terminal/error events before success accounting.
- Explicit Connect end frame is required. EOF before terminal frame fails, even if some content was received.
- Client cancel and timeout can leave upstream consumption uncertain; record `unknown`, release the local lease, never auto-replay.
- A completed duplicate Idempotency-Key returns 409, not a cached response; this intentionally avoids saving sensitive response bodies.
- `Retry-After` supports seconds and HTTP dates. The gateway applies cooldowns before scheduling further requests.
- Manual probe cooldown and background scheduling are independent. Correcting a credential still cannot clear an existing origin cooldown.

## Production work intentionally not claimed

Distributed leases, RBAC/SSO, HA migrations/backups, key rotation with staged re-encryption, audit retention, resource fairness under sustained load, billing reconciliation, OTel tracing, reverse-proxy trust policy and Sub2API signed-state header propagation need separate acceptance criteria. v0.1 is a working baseline, not an assertion those problems are solved.
