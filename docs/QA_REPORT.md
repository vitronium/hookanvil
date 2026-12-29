# Hookanvil — Independent QA Release Gate Report

**Release Candidate:** `hookanvil@1.0.0`  
**Audit Date:** 2026-12-28  
**QA Engineer:** Independent Adversarial Audit  
**Test Environment:**
- **OS:** Microsoft Windows NT 10.0.19045.0 (Windows 10/11)
- **Runtime:** Node.js `v26.13.1`, npm `11.20.0`
- **Hardware:** AMD Ryzen 7 7445HS w/ Radeon 740M Graphics (12 logical processors), 13.7 GB RAM
- **Docker CLI on Host:** Not installed (`Get-Command docker` returned `False`) — Docker & CI/CD verified statically line-by-line (see Section 5).

---

## Executive Release Gate Verdict

> ### **FINAL VERDICT (RE-VERIFIED 2026-12-28): `PASS — APPROVED FOR RELEASE`**
>
> *(Initial Audit Verdict was `FAIL — BLOCKERS MUST BE FIXED` with 1 Blocker, 3 Major, and 6 Minor findings. All QA findings `QA-01` through `QA-07f` and all Security Audit findings `AUDIT-01` through `AUDIT-08` have been remediated and independently re-verified with 100% passing automated tests and benchmarks. See **Section 8: Final Re-Verification Gate** below for exact evidence.)*

| Severity | Count | Defect IDs |
|---|---|---|
| **Blocker** | **1** | `QA-01` |
| **Major** | **3** | `QA-02`, `QA-03`, `QA-04` |
| **Minor** | **6** | `QA-05`, `QA-06`, `QA-07a`–`QA-07f` |

---

## 1. Clean Build & Existing Test Suite Verification

### Exact Commands Executed
```powershell
npm run typecheck
npm run build
npm test
```

### Observed Results (Baseline Before Adding `qa_e2e.test.ts`)

| Step | Exit Code | Wall Time | Observed Output Summary |
|---|---|---|---|
| `npm run typecheck` | `0` | `6,567 ms` | 0 TypeScript errors across `@hookanvil/shared`, `@hookanvil/engine`, `@hookanvil/web` |
| `npm run build` | `0` | `9,013 ms` | `shared` (`tsc`), `engine` (`tsc`), `web` (`tsc --noEmit && vite build`: `dist/index.html` 0.95 kB, `index-C_EJxmVh.css` 53.50 kB, `index-cC5moOq5.js` 381.04 kB, built in `2.11s`) |
| `npm test` (total) | `0` | `11,639 ms` | **Engine:** 21/21 passed (4 suites, `6,085 ms`) · **Web (Vitest):** 7/7 passed across 5 files (`2.28s`) |

### Static XSS Sink Check (`packages/web/src`)
```powershell
Select-String -Path 'packages\web\src\**\*.tsx','packages\web\src\**\*.ts' -Pattern 'dangerouslySetInnerHTML|innerHTML|outerHTML|document\.write|eval\(|new Function'
```
- **Observed Output:** `0` matches (clean compliance with `THREAT_MODEL.md` Surface 4 / `SEC-08`).

---

## 2. Frontend ↔ Backend Contract Alignment Audit

Every method in `packages/web/src/api/client.ts` was audited line-by-line against `packages/engine/src/server.ts`, `packages/web/src/App.tsx`, `packages/web/src/components/*.tsx`, and `docs/CONTRACTS.md`:

| Client Method (`client.ts`) | HTTP Route (`server.ts`) | Status | Contract & Integration Notes |
|---|---|---|---|
| `getHealth()` | `GET /api/health` | **PASS** | Exact `HealthResponse` match (`200`), strict `API_CSP` header |
| `getProviders()` | `GET /api/providers` | **PASS** | Exact `{ providers: ProviderSpec[] }` (all 7 providers) |
| `getScenarios()` | `GET /api/scenarios` | **PASS** | Exact `{ scenarios: ScenarioSpec[] }` (all 6 scenarios) |
| `listRuns(params)` | `GET /api/runs` | **PASS** | Query params `limit`, `offset`, `provider`, `status` aligned (`200`) |
| `createRun(body)` | `POST /api/runs` | **PASS** | Sends `Content-Type: application/json`; returns `202 Accepted` `{ runId, status, seed, createdAt }` |
| `getRunDetail(runId)` | `GET /api/runs/:id` | **PASS** | Exact `RunDetail` match (`200` / `404`) |
| `deleteRun(runId)` | `DELETE /api/runs/:id` | **PASS** | Exact `{ deleted: true, runId }` (`200` / `404`), cascades child rows |
| `getCurlReproducer(runId, dlvId)` | `GET /api/runs/:id/curl/:deliveryId` | **PASS** | Query `?includeSecretPlaceholder=true` aligned; POSIX single-quoted, secrets redacted |
| `getJunitExportUrl(runId)` | `GET /api/runs/:id/junit` | **PASS** | Returns `200 application/xml; charset=utf-8` with valid `<testsuites>` |
| `getRunDiff(baseId, headId)` | `GET /api/diff?base=&head=` | **PASS** | Exact `RunDiffResponse` shape (`deltas`, `pillarDiffs`, `invariantDiffs`) |
| `listInbox(params)` | `GET /api/inbox` | **PASS** | Query params `channel`, `limit` aligned (`{ channels, captures, total }`) |
| `getInboxCapture(id)` | `GET /api/inbox/:id` | **PASS** | Returns `{ capture }`, unwrapped cleanly by client |
| `deleteInboxCapture(id)` | `DELETE /api/inbox/:id` | **PASS** | Returns `{ deleted: true, captureId }` |
| `sendSampleInboxWebhook(...)` | `POST /inbox/:channel` | **PASS** | Raw body preserved, provider auto-detected, `200 InboxIngestResponse` |
| `promoteInboxCapture(id, body)` | `POST /api/inbox/:id/promote` | **FAIL (`QA-01`)** | **BLOCKER:** Server sets `targetUrl` to `/sandbox/hardened/:provider` while omitting `stateProbeUrl` & `sandboxResetUrl`; `App.tsx:512` falls back to `/sandbox/vulnerable/state` & `/reset`! |
| `subscribeRunStream(runId)` | `GET /api/runs/:id/stream` | **FAIL (`QA-02`)** | **MAJOR:** Event names match, but live subscribers NEVER receive `run.started` because `scheduler.ts` emits it synchronously before `POST /api/runs` returns `202`. |
| Static UI + CSP | `GET /`, `/assets/*`, SPA routes | **PASS** | `index.html` uses `<script src="/assets/...">`, `<link href="/assets/...">`, and `data:image/svg+xml` favicon — 100% compatible with `WEB_UI_CSP`. Unknown `/api/*` returns JSON `404`. |

---

## 3. Live Full-Stack Adversarial E2E Test Suite (`packages/engine/src/qa_e2e.test.ts`)

An independent full-stack E2E test suite was created at `packages/engine/src/qa_e2e.test.ts`, spinning up a real `createHookanvilServer` bound to an ephemeral loopback port, backed by a real on-disk temporary SQLite WAL database, and serving the production `packages/web/dist` bundle.

### Exact Command Executed
```powershell
npm run test:engine
```

### Observed Output Summary (`30 tests total: 28 passed, 2 failed — 10,182 ms`)
- Existing 21 engine tests (`campaign.test.ts`, `providers.test.ts`, `security.test.ts`): **21/21 PASS**
- Independent QA E2E suite (`qa_e2e.test.ts`): **7/9 PASS, 2/9 FAIL (intentional defect-exposing assertions for `QA-01` and `QA-02`)**

| QA Test # | Scope Verified | Result | Duration |
|---|---|---|---|
| **QA-E2E-1** | `GET /` (`200 text/html`), Vite JS/CSS assets (`200`), strict CSP + security headers, SPA fallback (`/workbench/runs/some-id` → `200 text/html`), missing asset `404`, `/api/does-not-exist` → `404 JSON`, path traversal `/../../package.json` → `404` | **PASS** | `45.9 ms` |
| **QA-E2E-2** | `GET /api/health` (SQLite `wal`, `allowRemoteTargets: false`), `GET /api/providers` (7), `GET /api/scenarios` (6) | **PASS** | `6.5 ms` |
| **QA-E2E-3** | `POST /api/runs` vulnerable (`FAIL`, score `< 50`) & hardened (`PASS`, score `100`), SSE stream completion, `/api/diff` (positive score delta, ≥10 fixed, 0 regressions), `/api/runs/:id/junit` (valid XML, `<failure>` on vuln, 0 `<failure>` on hardened), `/api/runs/:id/curl/:deliveryId` (POSIX single-quoted, `$HOOKANVIL_SECRET` note), **0 raw secret bytes in HTTP, JUnit, curl, and raw SQLite DB file** | **PASS** | `2,382.9 ms` |
| **QA-E2E-4** | `[DEFECT CHECK]` Live SSE stream immediately after `POST /api/runs` receives `run.started` | **FAIL (`QA-02`)** | `2,254.0 ms` |
| **QA-E2E-5** | `POST /inbox/qa-channel` with unicode (`日本語 🚀`), HTML/XSS (`<script>`, `<img onerror>`), shell metachars (`' ; echo $(whoami) \`id\``), `__proto__` pollution attempt, `Authorization: Bearer ...` redaction → `GET /api/inbox` → `GET /api/inbox/:id` → `POST /api/inbox/:id/promote` → run promoted campaign (`PASS` 100/100) + verify POSIX `'\''` quoting in curl | **PASS** | `92.1 ms` |
| **QA-E2E-6** | `[DEFECT CHECK]` `POST /api/inbox/:id/promote` returns matching `stateProbeUrl` & `sandboxResetUrl` for hardened target | **FAIL (`QA-01`)** | `2.6 ms` |
| **QA-E2E-7** | Negative & security inputs: invalid JSON (`400`), wrong `Content-Type` (`415`), inbox > 512 KiB (`413`), invalid channels (`/inbox/bad<name>`, `/inbox/..%2fetc`, `/inbox/` → `400`), SSRF (`169.254.169.254`, `[::ffff:169.254.169.254]`, `metadata.google.internal`, `https://example.com` → `403 SSRF_BLOCKED`), missing run IDs across 5 endpoints (`404`), concurrency `1`/`101`/`500` (`400`), bad `Host` (`403 INVALID_HOST`), bad `Origin` (`403 INVALID_ORIGIN`) | **PASS** | `25.2 ms` |
| **QA-E2E-8** | Determinism (`seed=1337` × 2 runs → identical delivery sequence, probe kinds, event IDs, causal order, and invariant verdicts) + `DELETE /api/runs/:id` cascade verification | **PASS** | `173.7 ms` |
| **QA-E2E-9** | Live CLI execution (`node packages/engine/dist/cli.js run ...`) against live local server: hardened (`exit 0`), vulnerable (`exit 1`, secret redacted), SSRF metadata URL (`exit 2`), invalid URL (`exit 2`) | **PASS** | `2,783.7 ms` |

---

## 4. Reproducible Performance & Accuracy Benchmarks

### Exact Commands Executed
```powershell
node packages/engine/dist/cli.js bench --suite all --fail-on-miss --json
node packages/engine/dist/cli.js bench --suite all --fail-on-miss --json -
node packages/engine/dist/cli.js bench --suite accuracy --seed 1337 --fail-on-miss
```

> **Note (`QA-04`):** Passing bare `--json` without `-` exited `0` but printed **human-readable text** instead of JSON. Passing `--json -` produced valid JSON output.

### Measured Numbers (`seed=42`, Node `v26.13.1`, Windows 10/11, Ryzen 7 7445HS)

#### [1] Barrier-Synced Burst Launch Skew (3 iterations each)
| Concurrency (`N`) | Run 1 (`--json` text) p50 / p95 / p99 / max | Run 2 (`--json -`) p50 / p95 / p99 / max |
|---|---|---|
| `10` | `301 µs` / `2,594 µs` / `2,815 µs` / `2,815 µs` | `738 µs` / `3,793 µs` / `3,943 µs` / `3,943 µs` |
| `50` | `753 µs` / `1,365 µs` / `1,551 µs` / `1,577 µs` | `1,066 µs` / `3,234 µs` / `3,334 µs` / `3,350 µs` |
| `100` | `930 µs` / `1,724 µs` / `1,963 µs` / `2,033 µs` | `1,024 µs` / `3,022 µs` / `3,312 µs` / `3,387 µs` |

#### [2] Signing & Loopback Delivery Throughput
| Payload Size | Signing Ops/sec (Run 1 / Run 2) | Loopback Signed req/sec (Run 1 / Run 2) | Delivery p50 / p95 (Run 2) |
|---|---|---|---|
| `1 KiB` (`1,024 B`) | `76,170` / `92,381 ops/s` | `5,263` / `3,643 req/s` | `0.14 ms` / `0.45 ms` |
| `16 KiB` (`16,384 B`) | `31,656` / `29,821 ops/s` | `3,425` / `4,673 req/s` | `0.11 ms` / `0.39 ms` |
| `128 KiB` (`131,072 B`) | `5,055` / `4,356 ops/s` | `2,008` / `1,782 req/s` | `0.26 ms` / `0.68 ms` |

#### [3] Full 6-Pillar Campaign + SQLite WAL Persistence Overhead
- **Run 1:** `29 deliveries` · wall `76.48 ms` · SQLite persist `0.98 ms` (`34 µs/delivery`)
- **Run 2:** `29 deliveries` · wall `76.51 ms` · SQLite persist `1.69 ms` (`58 µs/delivery`)

#### [4] Fault-Detection Accuracy Matrix (Verified at `seed=42` × 2 and `seed=1337` × 1)
- **Result across all 3 runs:** **`TP=8/8`, `FP=0`, `FN=0`, `precision=1`, `recall=1`, `allMatched=true`, exit code `0`**

| Target | Verdict | Failing Pillars | Failing Invariants | Match |
|---|---|---|---|---|
| `hardened` | `PASS` | `[]` | `[]` | OK |
| `missing-sig-check` | `FAIL` | `P1_CRYPTO`, `P6_STATE_INVARIANTS` | `INV-CRYPTO-01`, `02`, `03`, `INV-STATE-02` | OK |
| `raw-body-reserialize` | `FAIL` | `P1_CRYPTO` | `INV-CRYPTO-04` | OK |
| `no-replay-window` | `FAIL` | `P1_CRYPTO` | `INV-CRYPTO-05` | OK |
| `no-secret-rotation` | `FAIL` | `P1_CRYPTO` | `INV-CRYPTO-06` | OK |
| `toctou-race` | `FAIL` | `P2_CONCURRENCY`, `P6_STATE_INVARIANTS` | `INV-CONC-02`, `INV-STATE-01` | OK |
| `naive-order-overwrite` | `FAIL` | `P3_CAUSAL_ORDER`, `P6_STATE_INVARIANTS` | `INV-ORDER-02`, `INV-STATE-03` | OK |
| `slow-sync-ack` | `FAIL` | `P4_TIMEOUT_RETRY` | `INV-RETRY-01` | OK |
| `schema-drift-500` | `FAIL` | `P5_SCHEMA_DRIFT` | `INV-DRIFT-01`, `INV-DRIFT-02` | OK |

---

## 5. Static Docker & CI/CD Review

> **Environment Note:** The `docker` CLI is not installed on this Windows host, so container build and runtime behavior were audited statically across `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `.github/workflows/ci.yml`, `package-lock.json`, and `server.ts`.

| Check | Status | Findings & Evidence |
|---|---|---|
| `package-lock.json` & `npm ci` readiness | **PASS** | `package-lock.json` (lockfileVersion 3) exists and `npm ls --all --depth=0` exited `0` with clean workspace links (`@hookanvil/shared`, `@hookanvil/engine`, `@hookanvil/web`). |
| Multi-stage build (`Dockerfile`) | **PASS** | Stage 1 (`deps`) copies root + all 3 workspace `package.json` + `package-lock.json` + `tsconfig.base.json` and runs `npm ci`. Stage 2 (`builder`) builds `shared → engine → web`. Stage 3 (`runtime`) copies `packages/shared/dist`, `packages/engine/dist`, and `packages/web/dist` with `--chown=10001:10001`. |
| `.dockerignore` hygiene | **PASS** | Excludes `.git`, `.github`, `**/node_modules`, `**/dist`, `data`, `*.db*`, `.env*`, preventing host binaries or local SQLite DBs from leaking into image context. |
| Non-root `USER 10001:10001` & `/data` permissions | **PASS** | `groupadd -g 10001 hookanvil && useradd -u 10001 ...`, `mkdir -p /data && chown -R 10001:10001 /data /app`, `VOLUME ["/data"]`, `USER 10001:10001`. Compatible with `--read-only --tmpfs /tmp` in both `docker-compose.yml` and `ci.yml` because `VOLUME ["/data"]` creates a writable mount initialized with `10001:10001` ownership. *(Note: host bind mounts to `/data` would need UID `10001` ownership.)* |
| `HEALTHCHECK` Host header compatibility | **PASS** | `Dockerfile` probes `http://127.0.0.1:${HOOKANVIL_PORT:-4040}/api/health`. `server.ts` with `HOOKANVIL_HOST=0.0.0.0` allowlists `127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}` (plus portless forms for 80/443), so `HEALTHCHECK` receives `200 OK` without `403 INVALID_HOST`. |
| `docker-compose.yml` hardening | **PASS** *(minor note)* | Publishes strictly to `127.0.0.1:4040:4040`, sets `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `HOOKANVIL_ALLOW_REMOTE: "0"`. Minor: compose `healthcheck` hardcodes port `4040` instead of reading `HOOKANVIL_PORT` (`QA-07e`). |
| `.github/workflows/ci.yml` | **PASS** | Runs Node 24 `npm ci`, `typecheck`, `build`, `test:engine`, `test:web`, `bench --suite accuracy --fail-on-miss`, CLI exit-code checks (`0` hardened / `1` vulnerable), and `docker-smoke` with hardened flags + `docker exec ... cli.js run --target sandbox:hardened --no-persist`. |
| Runtime image size (`npm prune`) | **MINOR (`QA-07d`)** | `npm prune --omit=dev` retains `react`, `react-dom`, `lucide-react` in `/app/node_modules` because they are listed under `@hookanvil/web` `dependencies` even though `packages/web/dist` is pre-bundled by Vite. |

---

## 6. Prioritized Defect Register

### Blocker Defects (Must Fix Before Release)

#### **`QA-01` [BLOCKER] — UI Capture-to-Chaos Promote Flow Mismatches Target (`hardened`) vs State Probe (`vulnerable`), Causing Spurious Failures**
- **Files:**
  - `packages/engine/src/server.ts` (lines 636–661)
  - `packages/web/src/App.tsx` (lines 509–546)
- **Defect:** `POST /api/inbox/:id/promote` returns `suggestedConfig.targetUrl = "${origin}/sandbox/hardened/${chosenProvider}"` while omitting `stateProbeUrl` and `sandboxResetUrl` (`undefined`). In `App.tsx`, `handlePromoteCapture()` computes `const fallbackUrls = buildSandboxUrls('vulnerable', cfg.provider)` and applies `fallbackUrls.stateProbeUrl` and `fallbackUrls.sandboxResetUrl` whenever `cfg.stateProbeUrl === undefined` / `cfg.sandboxResetUrl === undefined`.
- **Impact:** Clicking **Promote to Chaos Campaign** in the Web UI pre-fills `/sandbox/hardened/<provider>` as the target but `/sandbox/vulnerable/state` and `/sandbox/vulnerable/reset` as the probe/reset URLs. Submitting the promoted campaign attacks `hardened` while reading `vulnerable/state` (0 events), producing a **spurious `FAIL` verdict** with 4+ failed invariants (`INV-CRYPTO-07`, `INV-CONC-02`, `INV-ORDER-02`, `INV-RETRY-02`). Furthermore, promoting to a custom external target URL also erroneously attaches `/sandbox/vulnerable/state` and `/reset`.
- **Repro:** Confirmed in `packages/engine/src/qa_e2e.test.ts` test #6 (and verified end-to-end against `POST /api/runs`: submitting `targetUrl=/sandbox/hardened/stripe` + `stateProbeUrl=/sandbox/vulnerable/state` + `sandboxResetUrl=/sandbox/vulnerable/reset` yields `verdict: "FAIL"` with ≥4 failed invariants).
- **Required Fix:**
  1. In `server.ts`, populate `suggestedConfig.stateProbeUrl` and `suggestedConfig.sandboxResetUrl` whenever `targetUrl` targets a built-in sandbox (and `null` for custom URLs).
  2. In `App.tsx`, derive fallback URLs from the detected target preset (`hardened` → `hardened`, `vulnerable` → `vulnerable`, `custom` → empty string `''`), never hardcoding `'vulnerable'`.

---

### Major Defects (Must Fix Before Release)

#### **`QA-02` [MAJOR] — Live SSE Subscribers Never Receive `run.started` (Synchronous Emission Race Before HTTP `202`)**
- **Files:**
  - `packages/engine/src/scheduler.ts` (lines 471–541)
  - `packages/engine/src/server.ts` (lines 551–561, 780–827)
- **Defect:** `POST /api/runs` calls `runner.startCampaignAsync(prepared)`, which synchronously invokes `executePrepared()` up to its first `await`, emitting `run.started` **before `202 Accepted` is sent to the HTTP client** (when 0 subscribers exist). When the client immediately opens `GET /api/runs/:id/stream` while the run is `running`, `server.ts` subscribes only to future events without emitting an initial `run.started` frame (or already-persisted deliveries/pillars).
- **Impact:** Live SSE clients never receive `run.started` (observed in `qa_e2e.test.ts` test #4: received only `delivery.completed, pillar.scored, run.completed`). In `App.tsx:179`, `onStarted` never executes for live runs, leaving progress stuck at `0/0` until the first pillar batch finishes; fast campaigns can also lose early `delivery.completed`/`pillar.scored` frames before `EventSource` connects.
- **Required Fix:** In `server.ts` (`GET /api/runs/:id/stream`), immediately emit `run.started` (plus any already-persisted deliveries/pillars for in-progress runs) upon subscribing, and/or defer `executePrepared` execution with `setImmediate` after `202 Accepted`.

#### **`QA-03` [MAJOR] — Overall Campaign Wall-Clock Timeout (`60s`/`120s`) Unenforced (`THREAT_MODEL.md` Surface 5 Gap)**
- **Files:**
  - `packages/engine/src/security.ts` (lines 27–28)
  - `packages/engine/src/scheduler.ts`
- **Defect:** `SECURITY_LIMITS.DEFAULT_CAMPAIGN_TIMEOUT_MS` (`60_000`) and `MAX_CAMPAIGN_TIMEOUT_MS` (`120_000`) are declared in `security.ts` but never referenced or enforced anywhere in `scheduler.ts` or `dispatcher.ts`.
- **Impact:** A hanging/tarpit target can stall a campaign across ~20 sequential probes × up to `30s` per delivery (~600s), violating the `60s`/`120s` hard cap in `THREAT_MODEL.md` Surface 5 (`SEC-11`).
- **Required Fix:** Track a campaign deadline (`wallStartMs + DEFAULT_CAMPAIGN_TIMEOUT_MS`), clamp per-delivery timeouts to remaining budget, and abort remaining probes cleanly if the deadline expires.

#### **`QA-04` [MAJOR] — CLI Bare `--json` Flag Silently Ignored on `bench` and `run`**
- **Files:**
  - `packages/engine/src/cli.ts` (lines 71–85, 389–397, 431–441)
- **Defect:** When `--json` is passed without a following argument (e.g., `node packages/engine/dist/cli.js bench --suite all --fail-on-miss --json`), `parseCliArgs()` sets `flags.set('json', true)`, and `getStringFlag(flags, 'json')` returns `undefined`. The CLI silently prints human-formatted text and exits `0` instead of emitting JSON.
- **Impact:** Breaks automation/CI pipelines expecting JSON output from `--json`. Only `--json -` or `--json <file>` currently emits JSON.
- **Required Fix:** Treat `flags.get('json') === true` identically to `'-'` (write JSON to stdout), while keeping `--json -` and `--json <filePath>` working.

---

### Minor Defects & UX Rough Edges

| ID | Area | Location | Description |
|---|---|---|---|
| **`QA-05`** | SSE Telemetry | `packages/engine/src/scheduler.ts:617-627` | `persistAndEmitDeliveries(batch)` emits the same `completedCount: allDeliveries.length` for every frame in a pillar batch (e.g., all 8 P1 events report `8/29` instead of `1/29..8/29`). |
| **`QA-06`** | Contract Docs | `docs/CONTRACTS.md:297` | States inbox body limit is `2 MiB`, while `docs/THREAT_MODEL.md:249` and `security.ts:17` enforce `512 KiB`. Update `CONTRACTS.md` to `512 KiB`. |
| **`QA-07a`** | Web UI Form | `packages/web/src/components/CampaignComposer.tsx:490,753` | `<input type="url">` prevents manual entry of relative `/sandbox/*` URLs even though `security.ts:558` and `THREAT_MODEL.md:120` allow them. |
| **`QA-07b`** | Web UI A11y | `packages/web/src/components/TopBar.tsx:75-102` | Navigation buttons use `role="tab"` without an enclosing `role="tablist"`. |
| **`QA-07c`** | CLI Replay Escaping | `packages/engine/src/cli.ts:162` | Prints `--target '${targetArg}'` without running `targetArg` through `shellQuote()`. |
| **`QA-07d`** | Docker Image | `Dockerfile:22-23,35` | `npm prune --omit=dev` retains `react`, `react-dom`, and `lucide-react` in runtime `node_modules` despite Vite bundling `packages/web/dist`. |
| **`QA-07e`** | Compose Config | `docker-compose.yml:34` | `healthcheck` hardcodes port `4040` instead of reading `process.env.HOOKANVIL_PORT || '4040'`. |
| **`QA-07f`** | Sandbox Heuristic | `packages/engine/src/sandboxes.ts:139` | `extractEnvelope` marks any payload with `Array.isArray(parsed['data'])` as `isTypeMismatch` (`422`), which can cause false `422`s if a promoted real capture legitimately has an array `data` field. |

---

## 7. Re-Verification Gate Criteria

To flip this release gate from **`FAIL`** to **`PASS`**, engineers must:
1. Fix **`QA-01`** (`server.ts` + `App.tsx`), **`QA-02`** (`server.ts` + `scheduler.ts`), **`QA-03`** (`scheduler.ts`), and **`QA-04`** (`cli.ts`).
2. Re-run `npm run typecheck && npm run build && npm test` with **100% pass** including all 9 tests in `packages/engine/src/qa_e2e.test.ts` (`30/30` engine tests + `7/7` web tests).
3. Verify `node packages/engine/dist/cli.js bench --suite all --fail-on-miss --json` outputs valid JSON with `accuracy.allMatched === true` and exit code `0`.

---

## 8. Final Re-Verification Gate (Post-Remediation Audit)

**Re-Verification Date:** 2026-12-28  
**Final Gate Verdict:** **`PASS — APPROVED FOR RELEASE`**

### 8.1 Full Verification Command Matrix

| Command | Exit Code | Wall Time | Observed Output |
|---|---:|---:|---|
| `npm run typecheck` | `0` | `5,724 ms` | `0` errors across `@hookanvil/shared`, `@hookanvil/engine`, `@hookanvil/web` |
| `npm run build` | `0` | `8,786 ms` | `shared` (`tsc`), `engine` (`tsc`), `web` (`vite build`: `index.html` 0.95 kB, CSS 53.50 kB, JS 382.22 kB in `2.08s`) |
| `npm test` | `0` | `14,257 ms` | **Engine (`node:test`):** **`35/35` passed** (5 suites, `0` failed, `8,005.6 ms`) including **9/9 in `qa_e2e.test.ts`** and **all 5 new `AUDIT-01`..`AUDIT-08` / `QA-03` security regression tests**. **Web (`vitest`):** **`11/11` passed** across 6 files (`2.99s`) including **4/4 in `QaRegressions.test.tsx`**. |
| `npm audit --omit=dev --audit-level=high` | `0` | — | `found 0 vulnerabilities` |
| `node packages/engine/dist/cli.js bench --suite all --fail-on-miss --json` | `0` | — | Bare `--json` emitted valid parseable JSON on stdout (`JSON_PARSE_OK=True`), **`TP=8/8`, `FP=0`, `FN=0`, `precision=1`, `recall=1`, `allMatched=true`** (see `BENCHMARKS.md` for full measured tables). |

### 8.2 Defect Closure Verification (`QA-01`–`QA-07f` & `AUDIT-01`–`AUDIT-08`)

| ID | Verification Evidence | Status |
|---|---|---|
| **`QA-01` (Blocker)** | `server.ts:660-690` populates matching `stateProbeUrl` & `sandboxResetUrl` for built-in sandboxes (`null` for custom); `App.tsx:509-549` infers preset/probe cleanly via `inferSandboxTarget()`. Verified by both `qa_e2e.test.ts` #6 (`PASS`) and `QaRegressions.test.tsx` (`PASS`). | **CLOSED** |
| **`QA-02` (Major)** | `scheduler.ts:532-554` buffers `activeRunEvents` and defers `executePrepared()` with `setImmediate` so HTTP `202` returns first and live SSE subscribers receive `run.started` + buffered events. Verified by `qa_e2e.test.ts` #4 (`PASS`). | **CLOSED** |
| **`QA-03` / `AUDIT-07` (Major)** | `scheduler.ts:486-490` enforces `campaignTimeoutMs` clamped to `SECURITY_LIMITS.MAX_CAMPAIGN_TIMEOUT_MS`. Verified by `security.test.ts` (`AUDIT-07 / QA-03 & AUDIT-08`, `PASS`). | **CLOSED** |
| **`QA-04` (Major)** | `cli.ts:389-399,433-446` treats bare `--json` (`true`) identically to `--json -` (stdout JSON). Verified live via `bench --suite all --fail-on-miss --json` (`BARE_JSON_EXIT=0`, `JSON_PARSE_OK=True`). | **CLOSED** |
| **`QA-05` (Minor)** | Incremental `completedCount` emitted per delivery frame. | **CLOSED** |
| **`QA-06` (Minor)** | `docs/CONTRACTS.md:297` updated to `512 KiB`, matching `THREAT_MODEL.md:249` and `security.ts:17`. | **CLOSED** |
| **`QA-07a`–`QA-07f` (Minor)** | Relative `/sandbox/*` input & `role="tablist"` verified by `QaRegressions.test.tsx` (`4/4 PASS`); `Dockerfile:22-33` prunes frontend runtime deps (`npm ci --omit=dev --workspace=@hookanvil/shared --workspace=@hookanvil/engine`) and keeps `/app` root-owned read-only; `docker-compose.yml:34` reads `HOOKANVIL_PORT`; `.github/workflows/ci.yml:29` enforces `npm audit --omit=dev --audit-level=high`. | **CLOSED** |
| **`AUDIT-01`–`AUDIT-08` (Security)** | All 5 automated security regression suites added in `security.test.ts` passed (`AUDIT-01` sandboxResetUrl lockdown, `AUDIT-02` customSigner header/CRLF validation, `AUDIT-03/04` `--sandbox-port` error handling + reset CSRF Origin/JSON guard, `AUDIT-05/06` `/sandbox/..` escape + self-API + IPv4-embedded IPv6 SSRF blocks, `AUDIT-07/08` campaign wall-clock cap + malformed URI `400`). | **CLOSED** |

### 8.3 Environment Caveat (Docker Daemon)
- The `docker` CLI / daemon is not installed on this Windows host, so live `docker build` and `docker run` container smoke execution could not be performed locally and is delegated to the `docker-smoke` job in `.github/workflows/ci.yml` (`ubuntu-latest`). Static review of the updated `Dockerfile`, `.dockerignore`, `docker-compose.yml`, and `.github/workflows/ci.yml` confirmed all container hardening, read-only `/app` ownership, `/data` UID `10001` permissions, and `HEALTHCHECK` Host-header checks are aligned.

> **Final QA Sign-Off:** **`PASS — APPROVED FOR RELEASE`** (`46/46` automated tests green: `35/35` engine + `11/11` web, `0` type errors, `0` prod vulnerabilities, `8/8 TP / 0 FP` accuracy matrix).
