# Hookanvil — Canonical Interface & Data Contracts

**Status:** Frozen v1.0 Contract (Single Source of Truth for `@hookanvil/engine` and `@hookanvil/web`)  
**Shared Types Package:** `packages/shared/src/types.ts` & `packages/shared/src/constants.ts`

> Any change to an endpoint path, status code, JSON field, invariant ID, or SQLite column MUST update this document and `@hookanvil/shared` first.

---

## 1. Provider Cryptographic Signing Contracts (7 Providers)

All HMAC computations operate on the **exact raw UTF-8 wire bytes** (`Buffer.from(rawBody, 'utf8')`) that are transmitted over the HTTP socket. Never re-serialize JSON after signing.

| ProviderId | Display Name | Signature Header | Timestamp Source | Canonical Signed String | Encoding | Header Value Format (Single) | Dual-Secret Rotation Format | Default Replay Window |
|---|---|---|---|---|---|---|---|---|
| `stripe` | Stripe | `Stripe-Signature` | Embedded `t=<unix_sec>` | `${t}.${rawBody}` | `hex` (lower) | `t=${t},v1=${sig1}` | `t=${t},v1=${sig1},v1=${sig2}` | `300s` |
| `github` | GitHub | `X-Hub-Signature-256` | Advisory `X-Hookanvil-Timestamp` (not signed by GitHub spec) | `${rawBody}` | `hex` (lower) | `sha256=${sig1}` | Single-header signed with `secondarySecret` (`sha256=${sig2}`) | `300s` (advisory) |
| `shopify` | Shopify | `X-Shopify-Hmac-Sha256` | `X-Shopify-Triggered-At` (ISO-8601, unsigned by Shopify spec) | `${rawBody}` | `base64` | `${sig1}` | Single-header signed with `secondarySecret` (`${sig2}`) | `300s` (advisory) |
| `slack` | Slack | `X-Slack-Signature` | Header `X-Slack-Request-Timestamp` (`unix_sec`) | `v0:${t}:${rawBody}` | `hex` (lower) | `v0=${sig1}` | Single-header signed with `secondarySecret` (`v0=${sig2}`) | `300s` |
| `standard-webhooks` | Standard Webhooks / Svix | `webhook-signature` | Header `webhook-timestamp` (`unix_sec`) | `${webhookId}.${t}.${rawBody}` | `base64` | `v1,${sig1}` | `v1,${sig1} v1,${sig2}` (space-delimited) | `300s` |
| `linear` | Linear | `Linear-Signature` | JSON body `webhookTimestamp` (`unix_ms`) | `${rawBody}` | `hex` (lower) | `${sig1}` | Single-header signed with `secondarySecret` (`${sig2}`) | `60s` |
| `custom` | Custom HMAC-SHA256 | `X-Webhook-Signature` (configurable) | Header `X-Webhook-Timestamp` (`unix_sec`) | `${t}.${rawBody}` | `hex` (lower) | `sha256=${sig1}` | `sha256=${sig1},sha256=${sig2}` | `300s` |

### Provider-Specific Wire Details
1. **Standard Webhooks (`standard-webhooks`) Key Derivation:**
   - Required headers: `webhook-id` (e.g., `msg_<deterministicId>`), `webhook-timestamp` (Unix seconds string), `webhook-signature`.
   - If `secret` starts with `whsec_`, strip `whsec_` and attempt Base64 decode to raw key bytes (only if the remainder is valid Base64 with `^[A-Za-z0-9+/]+=*$`); otherwise use UTF-8 bytes of the secret.
2. **Additional Provider Headers:**
   - `stripe`: `Content-Type: application/json`, `X-Stripe-Delivery-Id: <uuid>` (unsigned delivery header for spoofing probe)
   - `github`: `Content-Type: application/json`, `X-GitHub-Event: <eventType>`, `X-GitHub-Delivery: <uuid>`, `X-GitHub-Hook-ID: 1001`
   - `shopify`: `Content-Type: application/json`, `X-Shopify-Topic: <eventType>`, `X-Shopify-Webhook-Id: <uuid>`, `X-Shopify-Shop-Domain: anvil-demo.myshopify.com`, `X-Shopify-Triggered-At: <iso>`
   - `slack`: `Content-Type: application/json`, `X-Slack-Request-Timestamp: <unix_sec>`, `X-Slack-Delivery-Id: <uuid>`, plus `X-Slack-Retry-Num` & `X-Slack-Retry-Reason: http_timeout` on retry attempts
   - `linear`: `Content-Type: application/json`, `Linear-Delivery: <uuid>`, `Linear-Event: <eventType>`
   - `custom`: `Content-Type: application/json`, `X-Webhook-Id: <uuid>`, `X-Webhook-Timestamp: <unix_sec>`
3. **Cryptographic Inspection Metadata (`SignatureMeta`):**
   - Every delivery stores a safe `SignatureMeta` JSON object (NEVER containing raw secrets) for UI step-by-step HMAC debugging:
     - `provider`, `algorithm: "HMAC-SHA256"`, `encoding: "hex" | "base64"`, `headerName`, `headerValue`, `timestampSec`, `canonicalPreview` (first 256 bytes of canonical string + `canonicalByteLength`), `signedWith: "primary" | "secondary" | "dual" | "wrong" | "none"`, `mutatedAfterSign: boolean`, `secretFingerprint` (truncated SHA-256).

---

## 2. Six-Pillar Chaos Model, Scenarios & Invariant Catalog

### 2.1 Pillars (`PillarId`)
| PillarId | Name | Weight | Focus |
|---|---|---|---|
| `P1_CRYPTO` | Cryptographic Integrity & Replay Window | 25 | Signature rejection, raw-body integrity, replay freshness, secret rotation, unsigned header spoofing |
| `P2_CONCURRENCY` | Barrier-Synced Concurrent Duplicate Storm | 20 | Sub-millisecond burst of `N` identical signed deliveries targeting TOCTOU races |
| `P3_CAUSAL_ORDER` | Out-of-Order Causal Lifecycle Permutations | 15 | Deterministic reversed/swapped multi-event entity lifecycles |
| `P4_TIMEOUT_RETRY` | Timeout Budget, Dropped-Response & Retry Storm | 15 | ACK latency budget enforcement, client socket abort mid-response ("dropped ACK"), compressed backoff retries |
| `P5_SCHEMA_DRIFT` | Schema-Drift & Malformed-Payload Fuzzing | 10 | Extra nested fields, nulls, Unicode/emoji, type mismatches, invalid JSON, wrong Content-Type |
| `P6_STATE_INVARIANTS` | Side-Effect & State-Probe Invariants | 15 | Cross-campaign ledger exact-once check, zero side effects on rejected probes, monotonic state machine integrity |

### 2.2 Built-In Scenario Catalog (`ScenarioId`)
| ScenarioId | Default Provider | Causal Entity Lifecycle (seq 1 -> 2 -> 3) | Terminal Expected State |
|---|---|---|---|
| `stripe-checkout` | `stripe` | `checkout.session.completed` (`checkout_completed`) -> `invoice.paid` (`paid`) -> `customer.subscription.deleted` (`canceled`) | `canceled` |
| `github-pr` | `github` | `pull_request.opened` (`opened`) -> `pull_request.synchronize` (`synchronized`) -> `pull_request.closed` (`closed`) | `closed` |
| `ecommerce-order` | `shopify` | `orders/create` (`created`) -> `orders/paid` (`paid`) -> `refunds/create` (`refunded`) | `refunded` |
| `slack-events` | `slack` | `message.created` (`posted`) -> `message.changed` (`edited`) -> `message.deleted` (`deleted`) | `deleted` |
| `standard-invoice` | `standard-webhooks` | `invoice.created` (`draft`) -> `invoice.finalized` (`open`) -> `invoice.paid` (`paid`) | `paid` |
| `custom-replay` | `custom` (or promoted capture's provider) | Synthetic 3-step entity lifecycle derived from custom/captured JSON body (`created` -> `updated` -> `completed`) | `completed` |

> **Canonical Sandbox Metadata Extension:** All generated scenario payloads include both provider-authentic JSON fields AND a lightweight standard `hookanvil` metadata envelope (`{ eventId, entityId, seq, targetState }`, or standard top-level `id` / `data.object.id`) so built-in sandboxes can cleanly track entity state machines across all 7 providers. User endpoints safely ignore unknown fields (which also validates forward-compatibility).

### 2.3 Exact Invariant IDs & Evaluation Criteria (`InvariantId`)

Each invariant evaluates to `pass` | `fail` | `warn` | `skip`.

| InvariantId | Pillar | Title | Pass Criteria | Fail Criteria | Warn / Skip Criteria |
|---|---|---|---|---|---|
| `INV-CRYPTO-01` | `P1_CRYPTO` | Missing Signature Rejected | HTTP `401` or `403` | Any `2xx`, `5xx`, or other non-`401/403` | — |
| `INV-CRYPTO-02` | `P1_CRYPTO` | Wrong Secret Rejected | HTTP `401` or `403` | Any `2xx`, `5xx`, or other non-`401/403` | — |
| `INV-CRYPTO-03` | `P1_CRYPTO` | Tampered Body Rejected | HTTP `401` or `403` | Any `2xx`, `5xx`, or other non-`401/403` | — |
| `INV-CRYPTO-04` | `P1_CRYPTO` | Raw-Body Whitespace Integrity | Pretty-printed / key-reordered JSON signed over raw bytes returns `2xx` | Returns `401`, `403`, or `5xx` (indicates JSON re-serialization before HMAC) | — |
| `INV-CRYPTO-05` | `P1_CRYPTO` | Expired Replay Window Rejected | Stale timestamp (`now - (replayWindowSec + 300)`) returns `401` or `403` | Returns `2xx` or `5xx` on timestamp-bearing providers (`stripe`, `slack`, `standard-webhooks`, `linear`, `custom`) | `warn` if `2xx` on `github`/`shopify` (spec lacks signed timestamp) |
| `INV-CRYPTO-06` | `P1_CRYPTO` | Dual-Secret Rotation Supported | Valid delivery signed with `secondarySecret` / dual header returns `2xx` | Returns `401`, `403`, or `5xx` when `secondarySecret` is configured | `skip` if no `secondarySecret` provided |
| `INV-CRYPTO-07` | `P1_CRYPTO` | Unsigned Header Spoofing Guard | For `standard-webhooks`: returns `401/403` (signed `webhook-id`). For others: returns `2xx` AND (if state probe active) side effect count for payload event ID `=== 1` | `5xx`, or duplicate side effect (`count > 1`), or `2xx` on `standard-webhooks` | `warn` if non-`standard-webhooks` returned `2xx` without state probe |
| `INV-CONC-01` | `P2_CONCURRENCY` | Concurrent Burst HTTP Stability | All `N` barrier-synced duplicate deliveries return `2xx` (0 `5xx`, 0 network errors) | Any `5xx` or network/socket failure | `warn` if some return `409`/`429` with zero `5xx` |
| `INV-CONC-02` | `P2_CONCURRENCY` | Atomic Deduplication Under TOCTOU Race | State probe confirms `sideEffectsByEventId[burstEventId] === 1` | `sideEffectsByEventId[burstEventId] !== 1` (0 or >1) | `warn` if no `stateProbeUrl` configured |
| `INV-ORDER-01` | `P3_CAUSAL_ORDER` | Out-of-Order Crash Resilience | All reversed/swapped causal deliveries return `2xx` (or clean `409`/`422`) with zero `5xx` | Any `5xx` or network failure | — |
| `INV-ORDER-02` | `P3_CAUSAL_ORDER` | Monotonic Final State Convergence | State probe confirms `entities[causalEntityId].currentState === expectedTerminalState` and zero regressed transitions | Final state was overwritten by stale event or regressed | `warn` if no `stateProbeUrl` configured |
| `INV-RETRY-01` | `P4_TIMEOUT_RETRY` | ACK Latency Within Budget | Baseline & valid retry deliveries have `p95LatencyMs <= ackTimeoutMs` and `maxLatencyMs <= ackTimeoutMs` | Any valid non-aborted delivery exceeds `ackTimeoutMs` or times out | — |
| `INV-RETRY-02` | `P4_TIMEOUT_RETRY` | Dropped-Response Retry Recovery | Mid-response aborted delivery followed by compressed backoff retry achieves `2xx` AND (with state probe) `sideEffectsByEventId[droppedEventId] === 1` | Retry returns non-`2xx`, or duplicate side effect (`count > 1`) | `warn` if retry `2xx` without state probe |
| `INV-DRIFT-01` | `P5_SCHEMA_DRIFT` | Forward-Compatible Unknown Fields | Signed payload with unknown nested fields, nulls, and Unicode/emoji returns `2xx` | Returns `5xx` or crashes | `warn` if returns `4xx` |
| `INV-DRIFT-02` | `P5_SCHEMA_DRIFT` | Malformed Payload Graceful Rejection | Signed invalid JSON, wrong `Content-Type` (`text/plain`), and type-mismatched payload return `4xx` (`400`/`415`/`422`) or benign `2xx` — NEVER `5xx` | Any `5xx` or socket crash | — |
| `INV-STATE-01` | `P6_STATE_INVARIANTS` | Exact-Once Global Ledger | `stateProbe.duplicateSideEffectCount === 0` | `duplicateSideEffectCount > 0` | `skip` if no `stateProbeUrl` configured |
| `INV-STATE-02` | `P6_STATE_INVARIANTS` | Zero Side Effects on Rejected Probes | `stateProbe.rejectedWithSideEffectIds.length === 0` AND no invalid-sig/tampered/expired event ID appears in `sideEffectsByEventId` | Any rejected probe committed a side effect | `skip` if no `stateProbeUrl` configured |
| `INV-STATE-03` | `P6_STATE_INVARIANTS` | Entity State Machine Integrity | Zero `regressed: true` transitions across all tracked entities | Any entity exhibits a regressed state transition | `skip` if no `stateProbeUrl` configured |

### 2.4 Pillar & Overall Run Scoring Rules
- **Pillar Status:**
  - `fail` if `failedCount > 0`
  - `warn` if `failedCount === 0 && warnCount > 0`
  - `skip` if all invariants in pillar are `skip`
  - `pass` otherwise
- **Pillar Score (0–100):** `active = passed + failed + warn`; if `active === 0` score is `100`; else `Math.round(((passed + warn * 0.5) / active) * 100)`.
- **Overall Run Score (0–100):** Weighted average of non-skipped enabled pillars using pillar weights above (normalized to active weights).
- **Overall Run Verdict:**
  - `PASS` if zero invariants failed across all enabled pillars (warnings allowed, highlighted in UI)
  - `FAIL` if any invariant has status `fail`
  - `ERROR` if campaign aborted due to fatal config/network error

---

## 3. REST API & SSE Contract

Base URL (default): `http://127.0.0.1:4040`

### 3.1 Standard Error Envelope
Every non-2xx API response returns JSON with this exact shape:
```json
{
  "error": {
    "code": "SSRF_BLOCKED",
    "message": "Target host '169.254.169.254' is not a loopback address. Start Hookanvil with --allow-remote to permit non-loopback targets.",
    "details": {
      "url": "http://169.254.169.254/latest/meta-data"
    }
  }
}
```
Error codes: `VALIDATION_ERROR` (`400`), `SSRF_BLOCKED` (`403`), `NOT_FOUND` (`404`), `CONFLICT` (`409`), `PAYLOAD_TOO_LARGE` (`413`), `INTERNAL_ERROR` (`500`).

### 3.2 Core Endpoints

#### `GET /api/health` (`200 OK`)
```json
{
  "status": "ok",
  "version": "1.0.0",
  "uptimeMs": 12450,
  "sqlite": {
    "ok": true,
    "mode": "wal",
    "path": "./data/hookanvil.db"
  },
  "allowRemoteTargets": false,
  "activeRuns": 0,
  "sandboxDefaults": {
    "primarySecret": "whsec_hookanvil_sandbox_primary_v1",
    "secondarySecret": "whsec_hookanvil_sandbox_secondary_v1"
  }
}
```

#### `GET /api/providers` (`200 OK`)
Returns `{ "providers": ProviderSpec[] }` (all 7 providers with exact header names, encodings, canonical format descriptions, and default replay windows).

#### `GET /api/scenarios` (`200 OK`)
Returns `{ "scenarios": ScenarioSpec[] }` (all 6 scenarios + default causal lifecycle steps + built-in sandbox target presets).

#### `GET /api/runs` (`200 OK`)
Query params: `limit` (default `50`, max `200`), `offset` (default `0`), `provider` (optional), `status` (optional).
```json
{
  "runs": [
    {
      "id": "run_01J...",
      "status": "completed",
      "verdict": "FAIL",
      "score": 42,
      "provider": "stripe",
      "scenarioId": "stripe-checkout",
      "targetUrl": "http://127.0.0.1:4040/sandbox/vulnerable/stripe",
      "stateProbeUrl": "http://127.0.0.1:4040/sandbox/vulnerable/state",
      "seed": 42,
      "secretPrefix": "whsec_****",
      "secretFingerprint": "sha256:9f86d081884c",
      "totalDeliveries": 26,
      "failedInvariants": 7,
      "passedInvariants": 11,
      "p50LatencyMs": 4.2,
      "p95LatencyMs": 1804.6,
      "duplicateSideEffects": 9,
      "durationMs": 2310,
      "createdAt": "2026-12-28T17:30:00.000Z",
      "finishedAt": "2026-12-28T17:30:02.310Z"
    }
  ],
  "total": 1
}
```

#### `POST /api/runs` (`202 Accepted`)
Request body (`CreateRunRequest`):
```json
{
  "provider": "stripe",
  "scenarioId": "stripe-checkout",
  "targetUrl": "http://127.0.0.1:4040/sandbox/vulnerable/stripe",
  "stateProbeUrl": "http://127.0.0.1:4040/sandbox/vulnerable/state",
  "sandboxResetUrl": "http://127.0.0.1:4040/sandbox/vulnerable/reset",
  "secret": "whsec_hookanvil_sandbox_primary_v1",
  "secondarySecret": "whsec_hookanvil_sandbox_secondary_v1",
  "seed": 42,
  "concurrency": 10,
  "ackTimeoutMs": 1500,
  "replayWindowSec": 300,
  "enabledPillars": [
    "P1_CRYPTO",
    "P2_CONCURRENCY",
    "P3_CAUSAL_ORDER",
    "P4_TIMEOUT_RETRY",
    "P5_SCHEMA_DRIFT",
    "P6_STATE_INVARIANTS"
  ],
  "customPayload": null,
  "sourceCaptureId": null,
  "label": "Vulnerable Baseline"
}
```
Validation rules:
- `targetUrl`: required, validated by SSRF guard.
- `stateProbeUrl` & `sandboxResetUrl`: optional, validated by SSRF guard if present. (If `targetUrl` matches built-in `/sandbox/(vulnerable|hardened|fault/:bugId)/:provider`, engine auto-fills matching `stateProbeUrl` and `sandboxResetUrl` when omitted!)
- `secret`: required non-empty string (max 512 chars). **Never persisted in SQLite or returned in any response.**
- `seed`: optional uint32 (`0` to `4294967295`); defaults to deterministic random uint32 if omitted.
- `concurrency`: optional integer `2..100` (default `10`).
- `ackTimeoutMs`: optional integer `100..30000` (default `1500`).
- `replayWindowSec`: optional integer `10..86400` (default from provider spec).

Response (`202 Accepted`):
```json
{
  "runId": "run_01J...",
  "status": "running",
  "seed": 42,
  "createdAt": "2026-12-28T17:30:00.000Z"
}
```

#### `GET /api/runs/:id` (`200 OK`)
Returns `RunDetail`:
```json
{
  "run": { "...RunSummary + sanitized config (NO raw secret)..." },
  "pillars": [ "...PillarResult[] (6 entries)..." ],
  "invariants": [ "...InvariantResult[]..." ],
  "deliveries": [ "...DeliveryRecord[] ordered by sequenceIndex ASC..." ],
  "stateProbeSnapshot": { "...StateProbeSnapshot | null..." },
  "metrics": {
    "p50LatencyMs": 4.2,
    "p95LatencyMs": 1804.6,
    "p99LatencyMs": 1808.1,
    "maxBurstSkewUs": 312,
    "p95BurstSkewUs": 215
  }
}
```

#### `DELETE /api/runs/:id` (`200 OK`)
Cascades deletion across `deliveries`, `pillar_results`, and `invariants`.
Returns `{ "deleted": true, "runId": "run_01J..." }`.

#### `GET /api/runs/:id/stream` (`200 OK`, `text/event-stream`)
Live telemetry stream for a run. Headers:
- `Content-Type: text/event-stream; charset=utf-8`
- `Cache-Control: no-cache, no-transform`
- `Connection: keep-alive`

Exact SSE event names and `data` payloads:
1. `run.started`: `{ runId, seed, provider, scenarioId, targetUrl, totalPlannedDeliveries, startedAt }`
2. `delivery.completed`: `{ runId, completedCount, totalPlannedDeliveries, delivery: DeliveryRecord }`
3. `pillar.scored`: `{ runId, pillar: PillarResult, invariants: InvariantResult[] }`
4. `run.completed`: `{ runId, status: "completed", verdict, score, durationMs, finishedAt }`
5. `run.failed`: `{ runId, status: "failed", error: { code, message }, finishedAt }`

If the client connects after a run has already completed or failed, the server immediately emits `run.started`, all `pillar.scored` events, and the terminal `run.completed` / `run.failed` event, then closes the stream.

#### `GET /api/runs/:id/junit` (`200 OK`, `application/xml`)
Generates CI-compatible JUnit XML with one `<testsuite>` per pillar and one `<testcase classname="hookanvil.<pillarId>" name="<invariantId>: <title>">` per invariant. Failed invariants include `<failure message="..." type="InvariantFailure">...</failure>`. Skipped invariants include `<skipped message="..." />`.

#### `GET /api/runs/:id/curl/:deliveryId` (`200 OK`)
Query param: `?includeSecretPlaceholder=true` (default `true`).
Returns a copyable, shell-escaped `curl` command reproducing the exact wire request (headers + exact `--data-raw` payload). Raw signing secrets are **never** emitted; instead, `notes` includes a safe placeholder comment referencing `$HOOKANVIL_SECRET`.
```json
{
  "runId": "run_01J...",
  "deliveryId": "dlv_01J...",
  "command": "curl -i -X POST 'http://127.0.0.1:4040/sandbox/vulnerable/stripe' \\\n  -H 'Content-Type: application/json' \\\n  -H 'Stripe-Signature: t=1798479000,v1=...' \\\n  --data-raw '{...}'",
  "notes": [
    "Signature header uses the exact computed MAC from this delivery. Raw signing secret is redacted ($HOOKANVIL_SECRET)."
  ]
}
```

#### `GET /api/diff?base=:idA&head=:idB` (`200 OK`)
Compares two completed runs (`base` vs `head`) and returns `RunDiffResponse`:
- `base`: `RunSummary`
- `head`: `RunSummary`
- `deltas`: `{ scoreDelta, p50LatencyDeltaMs, p95LatencyDeltaMs, duplicateSideEffectsDelta, failedInvariantsDelta }`
- `pillarDiffs`: array of `{ pillarId, name, baseStatus, headStatus, baseScore, headScore, scoreDelta }`
- `invariantDiffs`: array of `{ invariantId, pillarId, title, baseStatus, headStatus, transition: "FIXED" | "REGRESSED" | "UNCHANGED_PASS" | "UNCHANGED_FAIL" | "CHANGED", baseActual, headActual }`

### 3.3 Live Capture-to-Chaos Inbox Endpoints

#### `ALL /inbox/:channel` (`200 OK`)
- Captures exact raw wire bytes (`Buffer`) before any parsing (limit `512 KiB`; larger returns `413 PAYLOAD_TOO_LARGE`).
- `channel` must match `^[a-zA-Z0-9_-]{1,64}$`.
- Automatically detects provider from signature headers (`Stripe-Signature` -> `stripe`, `X-Hub-Signature-256` -> `github`, `X-Shopify-Hmac-Sha256` -> `shopify`, `X-Slack-Signature` -> `slack`, `webhook-signature` -> `standard-webhooks`, `Linear-Signature` -> `linear`, else `null`).
- Response:
```json
{
  "captured": true,
  "captureId": "cap_01J...",
  "channel": "stripe-dev",
  "receivedAt": "2026-12-28T17:35:00.000Z",
  "detectedProvider": "stripe",
  "byteLength": 412
}
```

#### `GET /api/inbox` (`200 OK`)
Query params: `channel` (optional), `limit` (default `50`, max `200`).
Returns `{ channels: InboxChannelSummary[], captures: InboxCaptureSummary[], total: number }`.

#### `GET /api/inbox/:id` (`200 OK`)
Returns `{ capture: InboxCaptureDetail }` (includes full `headers`, `rawBody`, `parsedJson`, `detectedProvider`, `byteLength`, `sourceIp`).

#### `DELETE /api/inbox/:id` (`200 OK`)
Returns `{ deleted: true, captureId: string }`.

#### `POST /api/inbox/:id/promote` (`200 OK`)
Optional body: `{ targetUrl?: string, provider?: ProviderId }`.
Returns `{ captureId: string, suggestedConfig: Omit<CreateRunRequest, "secret"> & { secretPlaceholder: string } }` pre-populated with `scenarioId: "custom-replay"`, `sourceCaptureId`, `provider` (detected or overridden), and `customPayload` (parsed JSON or raw string) ready to launch in one click.

---

## 4. Built-In Reference Sandboxes & State-Probe Contract

Mounted on the main server under `/sandbox/...` (and optionally also exposed on a standalone port via `--sandbox-port`).

### Endpoints
1. **Vulnerable Naive Receiver:**
   - `POST /sandbox/vulnerable/:provider`
   - `GET /sandbox/vulnerable/state` -> `StateProbeSnapshot`
   - `POST /sandbox/vulnerable/reset` -> `{ reset: true, sandbox: "vulnerable" }`
2. **Hardened Reference Receiver:**
   - `POST /sandbox/hardened/:provider`
   - `GET /sandbox/hardened/state` -> `StateProbeSnapshot`
   - `POST /sandbox/hardened/reset` -> `{ reset: true, sandbox: "hardened" }`
3. **8 Isolated Single-Bug Reference Receivers (Fault-Detection Accuracy Matrix):**
   - `POST /sandbox/fault/:bugId/:provider`
   - `GET /sandbox/fault/:bugId/state` -> `StateProbeSnapshot`
   - `POST /sandbox/fault/:bugId/reset` -> `{ reset: true, sandbox: "fault", bugId }`

All `POST .../reset` endpoints accept an optional JSON body `{ primarySecret?: string, secondarySecret?: string, slowDelayMs?: number }` to synchronize secrets with custom CLI/test runs (defaulting to `whsec_hookanvil_sandbox_primary_v1`, `whsec_hookanvil_sandbox_secondary_v1`, and `slowDelayMs: 1800`).

### Isolated Single-Bug Catalog (`FaultBugId`)
Each `fault/:bugId` handler inherits 100% of `hardened` behavior except for **one** isolated defect:

| `bugId` | Planted Isolated Defect | Expected Primary Failing Invariant(s) | Expected Failing Pillar(s) |
|---|---|---|---|
| `missing-sig-check` | Skips HMAC signature verification completely | `INV-CRYPTO-01`, `INV-CRYPTO-02`, `INV-CRYPTO-03`, `INV-STATE-02` | `P1_CRYPTO`, `P6_STATE_INVARIANTS` |
| `raw-body-reserialize` | Parses JSON & calls `JSON.stringify(parsed)` before verifying HMAC | `INV-CRYPTO-04` | `P1_CRYPTO` |
| `no-replay-window` | Verifies HMAC cleanly, ignores timestamp freshness | `INV-CRYPTO-05` | `P1_CRYPTO` |
| `no-secret-rotation` | Verifies HMAC against `primarySecret` only, rejects `secondarySecret` | `INV-CRYPTO-06` | `P1_CRYPTO` |
| `toctou-race` | Non-atomic `if (!seen.has(id)) { await sleep(20); seen.add(id); commit(); }` | `INV-CONC-02`, `INV-STATE-01` | `P2_CONCURRENCY`, `P6_STATE_INVARIANTS` |
| `naive-order-overwrite` | Overwrites entity state blindly without checking causal `seq` | `INV-ORDER-02`, `INV-STATE-03` | `P3_CAUSAL_ORDER`, `P6_STATE_INVARIANTS` |
| `slow-sync-ack` | Blocks synchronously for `slowDelayMs` (default `1800ms`) before `200 OK` | `INV-RETRY-01` | `P4_TIMEOUT_RETRY` |
| `schema-drift-500` | Throws unhandled `500` on unknown fields, nulls, or malformed JSON | `INV-DRIFT-01`, `INV-DRIFT-02` | `P5_SCHEMA_DRIFT` |

### Standard State-Probe JSON Contract (`StateProbeSnapshot`)
Any external user application can optionally expose a local test-only `GET` endpoint matching this schema to unlock full Pillar 2, 3, 4, and 6 side-effect verification:
```json
{
  "totalAcceptedRequests": 14,
  "totalRejectedRequests": 4,
  "uniqueProcessedEventIds": ["evt_001", "evt_002"],
  "sideEffectsByEventId": {
    "evt_001": 1,
    "evt_002": 1
  },
  "duplicateSideEffectCount": 0,
  "rejectedWithSideEffectIds": [],
  "entities": {
    "cs_test_42": {
      "entityId": "cs_test_42",
      "currentState": "canceled",
      "lastSeq": 3,
      "transitions": [
        {
          "eventId": "evt_ord_3",
          "eventType": "customer.subscription.deleted",
          "seq": 3,
          "state": "canceled",
          "appliedAt": "2026-12-28T17:30:01.100Z",
          "regressed": false
        }
      ]
    }
  }
}
```

---

## 5. SQLite DDL Contract (`node:sqlite`, WAL Mode)

Engine initialization MUST execute:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

### Secret-Redaction Guarantee
Raw `secret` and `secondarySecret` values MUST **NEVER** be inserted into SQLite. Before persisting a run:
1. Compute `secret_fingerprint = "sha256:" + sha256(secret).slice(0, 12)`.
2. Compute `secret_prefix = secret.length >= 12 ? secret.slice(0, 6) + "****" : "****"`.
3. Strip `secret` and `secondarySecret` keys from `config_json`.

### Tables & Indexes
```sql
CREATE TABLE IF NOT EXISTS runs (
  id                     TEXT PRIMARY KEY,
  label                  TEXT,
  status                 TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
  verdict                TEXT CHECK (verdict IN ('PASS', 'FAIL', 'ERROR')),
  score                  INTEGER,
  provider               TEXT NOT NULL,
  scenario_id            TEXT NOT NULL,
  target_url             TEXT NOT NULL,
  state_probe_url        TEXT,
  seed                   INTEGER NOT NULL,
  secret_fingerprint     TEXT NOT NULL,
  secret_prefix          TEXT NOT NULL,
  has_secondary_secret   INTEGER NOT NULL DEFAULT 0 CHECK (has_secondary_secret IN (0, 1)),
  source_capture_id      TEXT,
  config_json            TEXT NOT NULL,
  metrics_json           TEXT,
  state_probe_json       TEXT,
  error_json             TEXT,
  duration_ms            INTEGER,
  created_at             TEXT NOT NULL,
  started_at             TEXT,
  finished_at            TEXT
);

CREATE TABLE IF NOT EXISTS deliveries (
  id                     TEXT PRIMARY KEY,
  run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  pillar_id              TEXT NOT NULL,
  probe_kind             TEXT NOT NULL,
  probe_label            TEXT NOT NULL,
  sequence_index         INTEGER NOT NULL,
  event_id               TEXT NOT NULL,
  event_type             TEXT NOT NULL,
  causal_entity_id       TEXT,
  causal_seq             INTEGER,
  expected_causal_seq    INTEGER,
  is_out_of_order        INTEGER NOT NULL DEFAULT 0 CHECK (is_out_of_order IN (0, 1)),
  burst_group_id         TEXT,
  retry_chain_id         TEXT,
  retry_attempt          INTEGER NOT NULL DEFAULT 0,
  aborted_mid_response   INTEGER NOT NULL DEFAULT 0 CHECK (aborted_mid_response IN (0, 1)),
  started_offset_us      INTEGER NOT NULL,
  launch_skew_us         INTEGER,
  latency_us             INTEGER NOT NULL,
  status_code            INTEGER,
  network_error          TEXT,
  request_method         TEXT NOT NULL DEFAULT 'POST',
  request_url            TEXT NOT NULL,
  request_headers_json   TEXT NOT NULL,
  request_body_raw       TEXT NOT NULL,
  response_headers_json  TEXT,
  response_body_raw      TEXT,
  signature_meta_json    TEXT NOT NULL,
  created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pillar_results (
  id                     TEXT PRIMARY KEY,
  run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  pillar_id              TEXT NOT NULL,
  status                 TEXT NOT NULL CHECK (status IN ('pass', 'fail', 'warn', 'skip')),
  score                  INTEGER NOT NULL,
  passed_count           INTEGER NOT NULL,
  failed_count           INTEGER NOT NULL,
  warn_count             INTEGER NOT NULL,
  skip_count             INTEGER NOT NULL,
  summary                TEXT NOT NULL,
  UNIQUE (run_id, pillar_id)
);

CREATE TABLE IF NOT EXISTS invariants (
  id                         TEXT PRIMARY KEY,
  run_id                     TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  pillar_id                  TEXT NOT NULL,
  invariant_id               TEXT NOT NULL,
  title                      TEXT NOT NULL,
  status                     TEXT NOT NULL CHECK (status IN ('pass', 'fail', 'warn', 'skip')),
  expected                   TEXT NOT NULL,
  actual                     TEXT NOT NULL,
  remediation                TEXT,
  related_delivery_ids_json  TEXT NOT NULL,
  UNIQUE (run_id, invariant_id)
);

CREATE TABLE IF NOT EXISTS inbox_captures (
  id                     TEXT PRIMARY KEY,
  channel                TEXT NOT NULL,
  method                 TEXT NOT NULL,
  path                   TEXT NOT NULL,
  query_json             TEXT NOT NULL,
  headers_json           TEXT NOT NULL,
  raw_body               TEXT NOT NULL,
  byte_length            INTEGER NOT NULL,
  content_type           TEXT,
  detected_provider      TEXT,
  source_ip              TEXT,
  received_at            TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_created_at ON runs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_runs_provider ON runs(provider);
CREATE INDEX IF NOT EXISTS idx_deliveries_run_seq ON deliveries(run_id, sequence_index ASC);
CREATE INDEX IF NOT EXISTS idx_deliveries_run_pillar ON deliveries(run_id, pillar_id);
CREATE INDEX IF NOT EXISTS idx_invariants_run_pillar ON invariants(run_id, pillar_id);
CREATE INDEX IF NOT EXISTS idx_inbox_channel_received ON inbox_captures(channel, received_at DESC);
```

---

## 6. CLI & CI Gate Contract

Binary name: `hookanvil` (via `packages/engine/dist/cli.js`).

### Exit Codes (Strict)
- `0` — Success (server exited cleanly, OR all campaign invariants passed / benchmark gate passed).
- `1` — Verification Failure (one or more invariants evaluated to `fail`, OR accuracy benchmark missed a planted fault / hit a false positive).
- `2` — Configuration, Validation, SSRF Policy, or Runtime Error (invalid CLI flags, unreachable DB, SSRF blocked target).

### Subcommands

#### 1. `hookanvil serve`
Starts the unified HTTP API, SSE broker, embedded reference sandboxes, live capture inbox, and static Web UI.
- `--port <number>` (default `4040`, env `HOOKANVIL_PORT`)
- `--host <string>` (default `127.0.0.1`, env `HOOKANVIL_HOST`)
- `--db <path>` (default `./data/hookanvil.db`, env `HOOKANVIL_DB_PATH`)
- `--sandbox-port <number>` (optional standalone sandbox listener)
- `--allow-remote` (default `false`, env `HOOKANVIL_ALLOW_REMOTE=1`)

#### 2. `hookanvil run`
Executes a deterministic 6-pillar chaos campaign headlessly and exits with `0` (pass), `1` (invariant failure), or `2` (error).
- `--target <url>` (required, e.g., `http://127.0.0.1:3000/webhooks/stripe` or `sandbox:vulnerable` / `sandbox:hardened` shorthand which spins up an ephemeral loopback sandbox automatically!)
- `--provider <providerId>` (optional; defaults to scenario's default provider)
- `--suite <scenarioId>` (default `stripe-checkout`)
- `--secret <string>` (env `HOOKANVIL_SECRET`; required unless targeting `sandbox:*`)
- `--secondary-secret <string>` (optional, env `HOOKANVIL_SECONDARY_SECRET`)
- `--state-probe <url>` (optional state probe endpoint)
- `--seed <uint32>` (default `42`)
- `--concurrency <2..100>` (default `10`)
- `--timeout <ms>` (default `1500`)
- `--pillars <csv>` (optional subset, e.g., `P1_CRYPTO,P2_CONCURRENCY`)
- `--junit <filePath>` (optional JUnit XML output file)
- `--json <filePath>` (optional full JSON report output file; or `--json -` for stdout)
- `--db <path>` / `--no-persist` (default persists to `./data/hookanvil.db`; `--no-persist` uses `:memory:`)
- `--allow-remote` (opt-in for non-loopback targets)

On invariant failure, CLI prints a concise failure table plus an exact deterministic replay command (with `$HOOKANVIL_SECRET` placeholder, never echoing the raw secret).

#### 3. `hookanvil bench`
Runs the 4 deterministic local loopback benchmarks (zero external network):
- `--suite <all|skew|throughput|campaign|accuracy>` (default `all`)
- `--seed <uint32>` (default `42`)
- `--json <filePath>` (optional JSON benchmark output)
- `--fail-on-miss` (exits `1` if Fault-Detection Accuracy Matrix is not 100% TP / 0% FP)
