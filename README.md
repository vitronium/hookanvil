<p align="center">
  <img src="assets/hookanvil-hero-banner.png" alt="Hookanvil — Local Webhook Chaos Engine and Flight Recorder" width="100%" />
</p>

# Hookanvil

**Local-first deterministic webhook chaos engine, cryptographic verifier, and causality flight recorder.**

Happy-path tunnels (`stripe listen`, `ngrok`) and catch-all bins (`webhook.site`) only show you whether a single well-formed POST returned `200 OK`; they never catch raw-body HMAC bugs, millisecond-window TOCTOU duplicate-charge races, or out-of-order lifecycle overwrites. Hookanvil runs locally on Node 24+ (`node:sqlite`, zero external DBs, zero tunnels, zero API keys) to hit your webhook receiver with seeded cryptographic mutations, barrier-synchronized concurrent bursts, reversed entity lifecycles, dropped-ACK retries, and schema drift — both interactively in a flight-recorder UI and headlessly in CI.

---

## 60-Second Quickstart

Requires **Node.js `>=24.0.0`** (uses built-in `node:sqlite` in WAL mode — no Postgres, no Redis, no `node-gyp`).

### 1. Local Workbench (Interactive UI + Built-In Reference Sandboxes)

```bash
git clone https://github.com/vitronium/hookanvil.git
cd hookanvil
npm install
npm run build
npm run serve
```

Open `http://127.0.0.1:4040` and verify the full loop in under 30 seconds without wiring up your own backend first:

1. Click **Load Vulnerable Demo** and run the campaign (`seed #42`) against the embedded naive Stripe receiver (`/sandbox/vulnerable/stripe`). Watch it score `25/100 FAIL` across 14 broken invariants and 11 duplicate side effects.
2. Click **Load Hardened Demo** and run the same `seed #42` against `/sandbox/hardened/stripe`. Watch it score `100/100 PASS` across all 6 pillars (`18/18` invariants green, `0` duplicate effects).
3. Switch to **Run Diff** in the top bar to compare Baseline vs. Hardened side-by-side (`+75 pts`, `-14` failed invariants, `-11` duplicate effects).
4. Point the target URL at your own local endpoint (for example `http://127.0.0.1:3000/webhooks/stripe`), drop in your local signing secret, and run the same campaign.

### 2. Docker Compose (Single-Command Hardened Container)

```bash
docker compose up --build
```

Publishes strictly to `127.0.0.1:4040:4040`, runs as non-root UID `10001` on a read-only root filesystem (`cap_drop: [ALL]`, `no-new-privileges:true`), and persists SQLite WAL state in the `hookanvil_data` volume at `/data/hookanvil.db`.

### 3. Headless CLI & CI Gate

Run deterministically against an ephemeral built-in sandbox or your own local service in CI, emitting JUnit XML and strict exit codes:

```bash
# Quick self-check against the built-in hardened sandbox
node packages/engine/dist/cli.js run \
  --target sandbox:hardened \
  --suite stripe-checkout \
  --seed 42 \
  --junit report.xml \
  --no-persist

# Gate your own local webhook receiver in CI (pass secret via env or --secret-file)
HOOKANVIL_SECRET="whsec_local_test_only" \
node packages/engine/dist/cli.js run \
  --target http://127.0.0.1:3000/webhooks/stripe \
  --provider stripe \
  --suite stripe-checkout \
  --seed 42 \
  --concurrency 20 \
  --timeout 1500 \
  --junit hookanvil-junit.xml
```

**Strict CLI exit codes:**
- `0` — All enabled invariants passed (or benchmark accuracy gate matched `8/8 TP, 0 FP`).
- `1` — One or more invariants failed; prints the failing table and a deterministic `--seed` replay command with `$HOOKANVIL_SECRET` placeholder.
- `2` — Invalid flags, SSRF policy block, unreachable target, or runtime error.

---

## Visual Tour

### 1. Flight Recorder: Failing Run & Wire-Level HMAC Inspector

<p align="center">
  <img src="assets/screenshots/01-flight-recorder-vulnerable.png" alt="Hookanvil Flight Recorder inspecting a failing vulnerable sandbox run and post-sign tampered body wire inspector" width="100%" />
</p>

*Causality & Delivery Swimlane Waterfall filtering `P1 Crypto & Replay` alongside the inline **Waterfall Outcome Filter Bar** (`All`, `Alerts / Issues`, `2xx`, `401/403`, `5xx / Slow`) against `/sandbox/vulnerable/stripe`. All eight negative probes — including `#1 Missing Signature Header`, `#2 Wrong Signing Secret`, `#3 Post-Sign Tampered Body`, and `#5 Expired Replay Timestamp` — erroneously returned `200 OK`. Selecting `#3` (`28.0 ms`) opens the recessed HMAC & Signature Inspector showing algorithm/encoding (`HMAC-SHA256 · hex`), truncated key fingerprint (`sha256:6bdaf6607d18`), raw request/response wire tabs, and a 1-click POSIX-escaped `Copy Safe curl` button.*

### 2. Flight Recorder: Hardened Reference Run (`100/100 PASS`)

<p align="center">
  <img src="assets/screenshots/02-flight-recorder-hardened.png" alt="Hookanvil Flight Recorder showing 100/100 PASS on the hardened sandbox with multi-ring radial gauge, 6 green pillars, and inline Waterfall Outcome Filter Bar" width="100%" />
</p>

*Same `seed #42` `stripe-checkout` campaign (`29` wire deliveries in `102 ms`) against `/sandbox/hardened/stripe`. Multi-ring radial score gauge (`100/100 PASS`), recessed telemetry tiles (`18P / 0F`, `0` duplicate effects, `p50/p95 ACK: 1.1ms / 7.6ms`, barrier burst `Δ launch p95: 1.10 ms`), all 6 weighted pillar cards green, and the inline Waterfall Outcome Filter Bar surfacing live tabular frame counts (`All 29`, `Alerts / Issues 7`, `2xx 21`, `401/403 4`, `5xx / Slow 1`) to isolate failing or auth-guarded frames inside high-concurrency bursts.*

### 3. Run-vs-Run Regression Diff

<p align="center">
  <img src="assets/screenshots/03-run-diff.png" alt="Hookanvil Run-vs-Run Regression Diff comparing Vulnerable 25/100 FAIL to Hardened 100/100 PASS with 14 flipped invariants" width="100%" />
</p>

*Comparing saved runs in SQLite (`Vulnerable 25/100 FAIL` -> `Hardened 100/100 PASS`, both `seed #42`): `+75 pts`, `-14` failed invariants (`14 -> 0`), `-11` duplicate side effects (`11 -> 0`), `-26.9 ms` p50 ACK latency (`27.9ms -> 1.1ms`), `-29.0 ms` p95 ACK latency (`36.6ms -> 7.6ms`), and a per-invariant `FAIL -> PASS` ledger across `INV-CRYPTO-*`, `INV-CONC-02`, `INV-ORDER-02`, `INV-RETRY-*`, `INV-DRIFT-*`, and `INV-STATE-*`.*

### 4. Live Capture-to-Chaos Inbox

<p align="center">
  <img src="assets/screenshots/04-capture-inbox.png" alt="Hookanvil Live Capture-to-Chaos Inbox showing a captured Stripe webhook on /inbox/stripe-dev and the Promote to Chaos Campaign button" width="100%" />
</p>

*Local raw-byte capture endpoint (`/inbox/stripe-dev`). Captures exact wire bytes (`213 B`) before JSON parsing, auto-detects the provider (`Stripe`), renders untrusted headers and body strictly as escaped plain text inside recessed wells, and converts any captured webhook into a seeded 6-pillar chaos campaign via **Promote to Chaos Campaign**.*

---

## The 6 Failure Classes Tested

Every campaign runs a deterministic Mulberry32/SplitMix PRNG schedule derived from `seed`, scoring up to **18 invariants** across 6 weighted pillars:

| Pillar | Weight | Attacks & Probes Dispatched | Invariants Verified |
|---|---:|---|---|
| **`P1_CRYPTO`**<br>Cryptographic Integrity & Replay Window | 25% | Missing signature header, wrong signing secret, post-sign body byte mutation, raw-body non-canonical JSON (pretty-printed & reordered keys signed verbatim), expired replay timestamp (`now - (window + 300s)`), dual-secret rotation delivery, unsigned delivery-ID header swap | `INV-CRYPTO-01` .. `INV-CRYPTO-07` |
| **`P2_CONCURRENCY`**<br>Barrier-Synced Concurrent Duplicate Storm | 20% | Pre-signs `N` (`2–100`, default `10`) identical duplicate webhooks in memory and releases them behind a single `Promise` barrier (`setImmediate`) timed via `process.hrtime.bigint()` to hit `SELECT`-then-`INSERT` TOCTOU windows | `INV-CONC-01`, `INV-CONC-02` |
| **`P3_CAUSAL_ORDER`**<br>Out-of-Order Causal Lifecycle Permutations | 15% | Delivers 3-step provider lifecycles (e.g., `checkout.session.completed` -> `invoice.paid` -> `customer.subscription.deleted`, or `orders/create` -> `orders/paid` -> `refunds/create`) in deterministic reversed/swapped order | `INV-ORDER-01`, `INV-ORDER-02` |
| **`P4_TIMEOUT_RETRY`**<br>Timeout Budget, Dropped-Response & Retry Storm | 15% | Enforces configured ACK timeout budget (`ackTimeoutMs`, default `1500 ms`), aborts the client TCP socket mid-response to create dropped-ACK ambiguity, then replays the identical signed event on a compressed backoff timer | `INV-RETRY-01`, `INV-RETRY-02` |
| **`P5_SCHEMA_DRIFT`**<br>Schema-Drift & Malformed-Payload Fuzzing | 10% | Sends signed payloads with unknown nested fields, null optional fields, Unicode/emoji strings, type mismatches, invalid JSON bytes, and `text/plain` `Content-Type` — verifying `2xx`/`4xx` handling with zero `5xx` retry loops | `INV-DRIFT-01`, `INV-DRIFT-02` |
| **`P6_STATE_INVARIANTS`**<br>Side-Effect & State-Probe Invariants | 15% | Polls optional `stateProbeUrl` after dispatch to verify zero duplicate ledger entries, zero side effects committed by rejected auth probes, and zero regressed entity state transitions | `INV-STATE-01`, `INV-STATE-02`, `INV-STATE-03` |

**Note on external endpoints without a state probe:** You do not need to add a custom endpoint to your app to use Hookanvil. Without `--state-probe`, all HTTP-contract invariants (auth rejection, raw-body integrity, replay window, rotation, concurrent `5xx` stability, ACK budget, schema-drift resilience) still run and fail strictly; side-effect assertions (`INV-CONC-02`, `INV-ORDER-02`, `INV-RETRY-02`) degrade cleanly to `warn` and `P6_STATE_INVARIANTS` reports `skip` instead of claiming false certainty. When you do expose a local test-only `GET` endpoint matching the `StateProbeSnapshot` schema in [docs/CONTRACTS.md](docs/CONTRACTS.md), full exact-once and monotonic-state verification turns on automatically.

---

## 7 Supported Webhook Providers

All signers compute HMAC-SHA256 over the exact raw UTF-8 wire `Buffer` sent over the socket — JSON is never re-serialized after signing.

| Provider (`--provider`) | Signature Header | Timestamp Source | Canonical Signed String | Encoding | Dual-Secret Rotation Format | Default Replay Window |
|---|---|---|---|---|---|---:|
| **`stripe`** | `Stripe-Signature` | Embedded `t=<unix_sec>` | `${t}.${rawBody}` | `hex` | `t=${t},v1=${sig1},v1=${sig2}` | `300s` |
| **`github`** | `X-Hub-Signature-256` | Advisory `X-Hookanvil-Timestamp` *(unsigned by spec)* | `${rawBody}` | `hex` | `sha256=${sig2}` | `300s` *(advisory)* |
| **`shopify`** | `X-Shopify-Hmac-Sha256` | `X-Shopify-Triggered-At` *(ISO-8601, unsigned by spec)* | `${rawBody}` | `base64` | `${sig2}` | `300s` *(advisory)* |
| **`slack`** | `X-Slack-Signature` | `X-Slack-Request-Timestamp` (`unix_sec`) | `v0:${t}:${rawBody}` | `hex` | `v0=${sig2}` | `300s` |
| **`standard-webhooks`** | `webhook-signature` | `webhook-timestamp` (`unix_sec`) | `${webhookId}.${t}.${rawBody}` | `base64` | `v1,${sig1} v1,${sig2}` *(space-delimited; strips `whsec_` + Base64-decodes key)* | `300s` |
| **`linear`** | `Linear-Signature` | JSON body `webhookTimestamp` (`unix_ms`) | `${rawBody}` | `hex` | `${sig2}` | `60s` |
| **`custom`** | `X-Webhook-Signature` *(configurable)* | `X-Webhook-Timestamp` (`unix_sec`) | `${t}.${rawBody}` | `hex` | `sha256=${sig1},sha256=${sig2}` | `300s` |

Built-in multi-step scenarios (`--suite`): `stripe-checkout`, `github-pr`, `ecommerce-order`, `slack-events`, `standard-invoice`, and `custom-replay` (auto-selected when promoting a captured inbox request).

---

## How Hookanvil Differs (and When Not to Use It)

Most webhook tools either *dispatch* production webhooks for senders or passively *forward/inspect* single happy-path requests. Hookanvil sits on the adversarial receiver-verification side.

| Tool | Primary Job | Requires Cloud / DB Stack | Multi-Provider Crypto Attack Matrix | Barrier-Synced Concurrent Race Burst | Out-of-Order Causal Lifecycles | Deterministic CI Gate & Run Diff |
|---|---|---|---|---|---|---|
| **Hookanvil** | Adversarial webhook receiver verifier & flight recorder | No (single Node 24 process + `node:sqlite`) | Yes (7 providers, raw-body, rotation, replay, spoofing) | Yes (`2–100` barrier burst, `µs` skew telemetry) | Yes (6 lifecycles + state-probe assertions) | Yes (seeded CLI, JUnit XML, SQLite diff UI) |
| **`svix/svix-webhooks`** | Production outbound webhook-as-a-service dispatcher | Yes (Postgres + Redis) | Outbound signing only | No | No | No |
| **`frain-dev/convoy`** | Production inbound/outbound webhook gateway | Yes (DB + queue workers) | Production routing/verification | No | No | No |
| **`stripe/stripe-cli`** | Official Stripe sandbox tunnel & fixture trigger | Yes (Stripe account + internet) | Stripe happy-path only | No (sequential triggers) | No | No |
| **`tarampampam/webhook-tester`** | Self-hosted passive catch-all bin (`webhook.site` clone) | No | No (passive receiver only) | No | No | No |
| **`ngrok`** | Public HTTPS tunnel to localhost + request replay | Yes (cloud tunnel) | No | No (manual single replay) | No | No |

### Explicit Non-Goals (When NOT to Use Hookanvil)

- **Do not use Hookanvil as a production webhook dispatcher or ingestion gateway.** If you need durable multi-tenant outbound delivery, DLQs, or tenant management in production, use Svix, Convoy, or Hook0.
- **Do not use Hookanvil as a public internet tunnel.** It binds to `127.0.0.1` by default and is explicitly not an `ngrok` or `cloudflared` replacement. Do not expose its HTTP server or `/inbox/:channel` directly to the public internet.
- **Zero LLM or cloud dependencies.** There are no AI summaries, no prompt pipelines, no telemetry, and no external API keys. Every verdict is computed deterministically from wire bytes, timestamps, HTTP status codes, and optional state-probe snapshots.

---

## Benchmarks & Accuracy

All four benchmark suites are built into the CLI and run 100% locally against loopback (`127.0.0.1`) with zero external network calls. Re-run them on your own machine:

```bash
npm run bench
# Machine-readable JSON + CI exit-code gate:
node packages/engine/dist/cli.js bench --suite all --fail-on-miss --json
```

**Observed Environment (`2026-12-28`, `hookanvil@1.0.0`, `seed=42`):**
Windows NT `10.0.19045.0` (x64) · Node.js `v26.13.1` · AMD Ryzen 7 7445HS (12 logical CPUs) · `13.7 GB` RAM · Single-process `127.0.0.1` loopback.

| Benchmark Suite | Exact Measured Result | Notes |
|---|---|---|
| **1. Barrier Burst Launch Skew** (`N=10` / `50` / `100`, 3 iters) | `N=10`: `252 µs` p50, `2.78 ms` p95<br>`N=50`: `895 µs` p50, `2.70 ms` p95<br>`N=100`: `1.08 ms` p50, `3.34 ms` p95, `3.86 ms` max | Well inside typical `10–50 ms` DB `SELECT`-then-`INSERT` race windows |
| **2. Pure Signing / Signed Loopback HTTP** (`1` / `16` / `128 KiB`) | `1 KiB`: `103,670 ops/s` sign · `4,474 req/s` HTTP (`0.11 ms` p50)<br>`16 KiB`: `29,765 ops/s` sign · `4,689 req/s` HTTP (`0.11 ms` p50)<br>`128 KiB`: `4,949 ops/s` sign · `2,040 req/s` HTTP (`0.22 ms` p50) | Fresh Stripe HMAC-SHA256 per request over keep-alive loopback |
| **3. Full 6-Pillar Campaign + SQLite Persist** (`stripe-checkout`, 29 deliveries) | `86.57 ms` wall clock *(includes `30–65 ms` P4 compressed backoff)*<br>`2.72 ms` isolated `node:sqlite` persist (`94 µs / delivery`) | Across repeated runs: `76.48–86.57 ms` wall, `0.98–2.72 ms` SQLite (`34–94 µs/delivery`) |
| **4. Fault-Detection Accuracy Matrix** (9 targets: 1 hardened + 8 single-bug) | **`8/8` True Positives · `0` False Positives · `0` False Negatives**<br>Precision `1.00` · Recall `1.00` (`seed=42` & `seed=1337`) | Isolates `missing-sig-check`, `raw-body-reserialize`, `no-replay-window`, `no-secret-rotation`, `toctou-race`, `naive-order-overwrite`, `slow-sync-ack`, `schema-drift-500` |

**Caveats:** Sub-millisecond latencies reflect single-process `127.0.0.1` loopback transport, not WAN RTT or TLS handshakes against remote staging servers. Suite 3 measures isolated `:memory:` SQLite batch transactions so results are independent of host disk/AV jitter; on-disk WAL mode adds modest filesystem commit overhead. Full methodology and per-target matrices are in [BENCHMARKS.md](BENCHMARKS.md).

---

## Security Posture

Hookanvil fires high-concurrency HTTP probes at user-supplied URLs and accepts untrusted payloads on `/inbox/:channel`, so the local control plane is locked down by default:

- **Loopback-first SSRF protection:** Binds strictly to `127.0.0.1:4040` and blocks all non-loopback `targetUrl` / `stateProbeUrl` hosts with `403 SSRF_BLOCKED` unless explicitly started with `--allow-remote` / `HOOKANVIL_ALLOW_REMOTE=1`.
- **Unconditional metadata blocks & DNS IP pinning:** Even with `--allow-remote`, cloud metadata and link-local ranges (`169.254.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`, `fe80::/10`, `fd00:ec2::254`, IPv4-mapped/NAT64/IPv4-translated IPv6 forms, `metadata.google.internal`) remain blocked. DNS is resolved before connecting with socket-level IP pinning, and HTTP `3xx` redirects are never followed automatically.
- **Zero plaintext secrets at rest:** Signing secrets stay in ephemeral process memory during campaign execution. SQLite stores only a truncated SHA-256 fingerprint and masked prefix (`whsec_****`). Sensitive headers (`Authorization`, `Cookie`, `X-API-Key`, etc.) are replaced with `[REDACTED]` across SQLite, SSE, JUnit XML, and `curl` reproducers. Sandbox reset requests are restricted strictly to built-in loopback `/sandbox/.../reset` paths so secrets cannot be sent off-host or into `/inbox/*`.
- **Browser & capture UI hardening:** Strict `Host` header allowlist (DNS rebinding defense), `Origin` + `application/json` checks on state-changing routes, strict CSP (`frame-ancestors 'none'`, `object-src 'none'`), prototype-pollution stripping on parsed JSON, and escaped-only rendering of captured payloads (`0` `dangerouslySetInnerHTML`/`innerHTML`/`eval` sinks in `packages/web/src`). Resource caps bound concurrency (`<= 100`), inbox bodies (`<= 512 KiB`, `500`-item FIFO ring buffer), target responses (`<= 256 KiB`), and total campaign wall-clock time (`60s` default / `120s` hard cap).

Full threat model, independent security audit (`SEC-01`–`SEC-12` all passing, `0` prod vulnerabilities from `npm audit --omit=dev`), and disclosure policy:
- [SECURITY.md](SECURITY.md)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md)

---

## Documentation & Architecture

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Monorepo layout (`@hookanvil/shared`, `@hookanvil/engine`, `@hookanvil/web`), system topology, sequence/ER diagrams, ADRs, Docker & CI pipeline |
| [docs/CONTRACTS.md](docs/CONTRACTS.md) | Canonical provider signing specs, 18 invariant rules, REST/SSE API schemas, SQLite WAL DDL, `StateProbeSnapshot` schema, CLI flags |
| [docs/UI_DESIGN_SYSTEM.md](docs/UI_DESIGN_SYSTEM.md) | Concentric radius geometry, stepped obsidian luminance & specular surfaces, tabular telemetry ergonomics, inline Waterfall Outcome Filter Bar, WCAG AA & reduced-motion spec |
| [BENCHMARKS.md](BENCHMARKS.md) | Reproducible commands, hardware disclosure, full skew/throughput/SQLite/accuracy tables, methodology caveats |
| [docs/QA_REPORT.md](docs/QA_REPORT.md) | Independent adversarial QA release gate (`47/47` automated tests passing: `35/35` engine + `12/12` web) |
| [SECURITY.md](SECURITY.md) | Local-first security model, secret hygiene, vulnerability disclosure process |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Attack-surface analysis and `SEC-01`–`SEC-12` verification controls |
| [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) | Independent penetration audit and post-remediation verification |
| [LICENSE](LICENSE) | MIT License |
