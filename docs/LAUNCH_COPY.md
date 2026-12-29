# Hookanvil — Repository Metadata & Launch Copy

All technical claims, numbers, and commands below are verified against `BENCHMARKS.md`, `docs/QA_REPORT.md`, `docs/CONTRACTS.md`, and `docs/SECURITY_AUDIT.md`.

---

## 1. GitHub Repository Metadata & Social Tags

### Repository URL
```text
https://github.com/vitronium/hookanvil
```

### Repository Description (142 / 160 chars)
```text
Local-first deterministic webhook chaos engine, HMAC security verifier, and causality flight recorder for Node 24+ (SQLite WAL, zero tunnels).
```

### Curated GitHub Topics (12)
```text
webhooks, chaos-engineering, hmac, idempotency, distributed-systems, stripe-webhooks, testing-tools, developer-tools, security-testing, sqlite, nodejs, ci-cd
```

### OpenGraph / Social Meta Tags
Upload `assets/hookanvil-social-preview.png` (`1344x756`, 16:9) as the Social Preview image in GitHub Repository Settings (`https://github.com/vitronium/hookanvil/settings`) and use these tags on any project landing page:

```html
<meta property="og:type" content="website" />
<meta property="og:url" content="https://github.com/vitronium/hookanvil" />
<meta property="og:title" content="Hookanvil — Local Webhook Chaos Engine &amp; Flight Recorder" />
<meta property="og:description" content="Test webhook receivers locally against raw-body HMAC attacks, barrier-synced concurrent duplicate bursts, out-of-order lifecycles, dropped-ACK retries, and schema drift." />
<meta property="og:image" content="https://raw.githubusercontent.com/vitronium/hookanvil/main/assets/hookanvil-social-preview.png" />
<meta property="og:image:width" content="1344" />
<meta property="og:image:height" content="756" />
<meta name="twitter:card" content="summary_large_image" />
<meta name="twitter:title" content="Hookanvil — Local Webhook Chaos Engine &amp; Flight Recorder" />
<meta name="twitter:description" content="Deterministic webhook chaos engine, 7-provider cryptographic verifier, and causality flight recorder on Node 24+ and node:sqlite." />
<meta name="twitter:image" content="https://raw.githubusercontent.com/vitronium/hookanvil/main/assets/hookanvil-social-preview.png" />
```

---

## 2. Show HN Launch Post

### Title (77 chars)
```text
Show HN: Hookanvil – Local webhook chaos engine and causality flight recorder
```

### Maker Comment
```text
I built Hookanvil because every webhook outage I have debugged in production came from the same handful of bugs that `stripe listen`, `ngrok`, and `webhook.site` never reproduce locally.

When you test a webhook handler locally with `stripe listen` or manual ngrok replays, requests arrive one at a time, well-formed, in order, with valid fresh signatures. Production does the opposite:

1. Framework body parsers (`express.json()`, Next.js middleware) re-serialize JSON before HMAC checks run, breaking raw-body verification on non-canonical whitespace or key order.
2. Duplicate deliveries arrive in the same millisecond window and slip past non-atomic `SELECT`-then-`INSERT` idempotency checks (TOCTOU double-charges).
3. Out-of-order retries deliver `customer.subscription.deleted` or `refunds/create` before `checkout.session.completed` or `orders/create`, letting naive handlers overwrite newer state with stale events.
4. Synchronous handlers exceed the provider's ACK budget, or the network drops the HTTP response after the handler commits, triggering retries that duplicate side effects.
5. Upstream adds a field or sends an unexpected null, and an unhandled `500` puts the provider into an exponential retry storm.

Hookanvil is a local-first Node 24+ process that attacks your local webhook endpoint deterministically across 6 weighted pillars (Crypto & Replay, Concurrency Race, Causal Order, Timeout & Retry, Schema Drift, State Invariants) for 7 provider signing specs: Stripe, GitHub, Shopify, Slack, Standard Webhooks / Svix, Linear, and Custom HMAC-SHA256.

A few engineering choices worth calling out:

- Native `node:sqlite` (`DatabaseSync` in WAL mode): I wanted zero external Postgres/Redis containers and zero `node-gyp` native build breaks across macOS/Linux/Windows. Batch-persisting a full 29-delivery campaign (runs, deliveries, pillar scores, 18 invariants) takes ~1–2.7 ms in memory (34–94 µs/delivery).
- Barrier-synchronized burst dispatch: Sequential `await fetch()` loops almost never hit a 10–50 ms DB race window. Hookanvil pre-signs all `N` (2–100) duplicate raw `Buffer` payloads in memory, arms a single `Promise` release barrier on `setImmediate`, and timestamps socket dispatch with `process.hrtime.bigint()`. On a local Windows loopback box (Node 26, Ryzen 7 7445HS), median launch skew is 252 µs at N=10 and 1.08 ms at N=100 (max 3.86 ms across 300 requests).
- Seeded Mulberry32/SplitMix PRNG: Every byte mutation, causal permutation, and retry delay comes from a uint32 `--seed`. When a run fails in CI (`exit 1`, JUnit XML output), the CLI prints the exact `--seed` replay command and every delivery in the UI has a POSIX-escaped `curl` reproducer with secrets redacted.
- Built-in reference sandboxes and accuracy benchmark: Rather than asking you to wire up your own app before seeing how it works, it mounts `/sandbox/vulnerable/:provider` and `/sandbox/hardened/:provider` plus 8 isolated single-bug targets. Running `npm run bench` verifies 8/8 true positives and 0 false positives across those 9 targets at both `seed=42` and `seed=1337`.
- Loopback-only by default: Binds to `127.0.0.1:4040` and blocks non-loopback targets (`403 SSRF_BLOCKED`) unless you opt in with `--allow-remote`. Even with `--allow-remote`, cloud metadata ranges (169.254.0.0/16, fe80::/10, IPv4-mapped/NAT64 IPv6, metadata.google.internal) stay blocked with DNS IP pinning and no automatic redirects. Signing secrets never hit SQLite — only a truncated SHA-256 fingerprint is stored.

Trade-offs and non-goals:
- Side-effect invariants (exact-once ledger counts, monotonic final state) require exposing an optional local test-only `stateProbeUrl` JSON endpoint. Without it, HTTP-contract invariants still fail strictly, while side-effect checks degrade to `warn` and Pillar 6 reports `skip`.
- It is not a production outbound webhook dispatcher (use Svix or Convoy) and not a public internet tunnel (use ngrok/cloudflared). No cloud account, no telemetry, no LLM API keys.

Happy to answer questions about the barrier dispatcher, provider signing edge cases (especially Standard Webhooks `whsec_` Base64 key decoding vs. Stripe multi-`v1` rotation), or the SSRF guard.
```

---

## 3. X / Bluesky Launch Thread (4 Posts)

### Post 1 (275 chars)
```text
`stripe listen` and ngrok only tell you if one clean webhook returned 200.

They miss raw-body HMAC bugs, 10ms TOCTOU duplicate-charge races, and out-of-order lifecycle overwrites.

I built Hookanvil: a local webhook chaos engine and flight recorder on Node 24 + node:sqlite.
```

### Post 2 (271 chars)
```text
How it catches duplicate-charge races locally:

Hookanvil pre-signs N identical raw payloads in memory, releases them behind a single Promise barrier, and measures hrtime launch skew (252 µs p50 at N=10, 1.08 ms at N=100).

No external DBs, no tunnels, no cloud API keys.
```

### Post 3 (270 chars)
```text
Supports 7 provider signing specs out of the box: Stripe, GitHub, Shopify, Slack, Standard Webhooks/Svix, Linear, and Custom HMAC-SHA256.

Every run is seeded (Mulberry32 PRNG), persisted to SQLite WAL, diffable side-by-side in the UI, and exportable as JUnit XML in CI.
```

### Post 4 (265 chars)
```text
Try it locally in 60 seconds with the built-in vulnerable vs. hardened sandboxes:

npm install && npm run build && npm run serve

Open http://127.0.0.1:4040, run Vulnerable (25/100) vs. Hardened (100/100), then open Run Diff.

https://github.com/vitronium/hookanvil
```

---

## 4. `r/backend` Post Draft

### Title
```text
I built a local-first webhook chaos engine & flight recorder (Node 24 + node:sqlite) to catch HMAC, TOCTOU race, and out-of-order bugs before production
```

### Body
```text
Most backend teams test webhook receivers locally by forwarding a couple of fixture events with `stripe listen` or clicking "Replay" once in ngrok. That verifies the happy path, and misses almost every failure mode that actually pages you in production:

- Middleware parsing and re-stringifying JSON before HMAC verification (fails as soon as a provider changes whitespace or key order)
- Missing replay-window checks or broken dual-secret rotation during key rollovers
- Concurrent duplicate deliveries hitting `if (!await seen(eventId)) { await insert(eventId); charge(); }` inside the same millisecond window
- Out-of-order retries (`order.refunded` or `subscription.deleted` arriving before `created`) overwriting newer state with stale rows
- Slow synchronous handlers tripping provider ACK timeouts, or dropped TCP responses after commit causing retry duplicates
- Unhandled `500`s on unknown extra JSON fields or malformed bodies triggering retry storms

I built **Hookanvil** to test all six failure classes locally and in CI with zero external infrastructure (single Node 24+ process using built-in `node:sqlite` in WAL mode, zero Postgres/Redis, zero cloud tunnels, zero LLM/API keys).

### What it actually does
1. **7 provider signers over raw wire bytes:** Stripe (`t=...,v1=...` + multi-`v1` rotation), GitHub (`X-Hub-Signature-256`), Shopify (Base64 HMAC), Slack (`v0:ts:body`), Standard Webhooks / Svix (`webhook-id.ts.body`, `whsec_` Base64 key decoding, space-delimited rotation), Linear (`webhookTimestamp` 60s window), and Custom HMAC-SHA256.
2. **Barrier-synchronized duplicate bursts:** Pre-signs 2–100 identical requests in memory and releases them behind a single `Promise` barrier with `process.hrtime.bigint()` skew telemetry (`252 µs` p50 skew at `N=10`, `1.08 ms` p50 / `3.86 ms` max at `N=100` on local Windows loopback).
3. **Seeded determinism (`--seed`):** Every byte mutation, reversed entity lifecycle, and backoff delay comes from a deterministic Mulberry32/SplitMix PRNG. Failed CI runs (`exit 1`, optional `--junit report.xml`) print the exact replay command; the Web UI includes a swimlane waterfall, wire/HMAC inspector, POSIX-escaped `curl` reproducers (with secrets redacted), Run-vs-Run regression diffing, and a raw-byte `/inbox/:channel` capture tab that promotes real captured webhooks into chaos campaigns.
4. **Built-in reference targets & accuracy benchmark:** Ships with `/sandbox/vulnerable/:provider`, `/sandbox/hardened/:provider`, and 8 isolated single-bug targets (`missing-sig-check`, `raw-body-reserialize`, `no-replay-window`, `no-secret-rotation`, `toctou-race`, `naive-order-overwrite`, `slow-sync-ack`, `schema-drift-500`). `npm run bench` checks all 9 targets and currently measures 8/8 true positives and 0 false positives.

### Quick local test (under a minute)
Repo: https://github.com/vitronium/hookanvil

```bash
git clone https://github.com/vitronium/hookanvil.git
cd hookanvil
npm install
npm run build
npm run serve
```
Open `http://127.0.0.1:4040`, click **Load Vulnerable Demo** (`25/100 FAIL`), then **Load Hardened Demo** (`100/100 PASS`), and check **Run Diff** (`+75 pts`, `-14` failed invariants, `-11` duplicate side effects). After that, point the target URL at `http://127.0.0.1:<your-port>/webhooks/...` or run it headlessly in CI:

```bash
HOOKANVIL_SECRET="whsec_test" \
node packages/engine/dist/cli.js run \
  --target http://127.0.0.1:3000/webhooks/stripe \
  --provider stripe \
  --suite stripe-checkout \
  --seed 42 \
  --junit hookanvil-junit.xml
```

### Honest limitations & when not to use it
- **State-probe trade-off:** Without exposing an optional local test-only `GET` endpoint matching the `StateProbeSnapshot` schema (`--state-probe`), Hookanvil still strictly verifies all HTTP-contract invariants (auth rejections, raw-body HMAC, replay window, rotation, concurrent `5xx` stability, ACK budget, schema drift), while exact-once side-effect checks degrade to `warn` and Pillar 6 reports `skip`.
- **Localhost-first security:** Binds to `127.0.0.1:4040` and blocks non-loopback targets unless started with `--allow-remote` (and still blocks cloud metadata ranges with DNS IP pinning and no automatic redirects). Do not expose it to the public internet.
- **Not a production gateway or tunnel:** If you need outbound webhook delivery queues in production, use Svix or Convoy. If you need a public HTTPS tunnel, use ngrok or cloudflared.

Interested in feedback from anyone maintaining high-volume Stripe/Shopify/GitHub webhook consumers — especially which provider edge cases or weird real-world failure modes are worth adding next.
```
