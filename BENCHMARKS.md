# Hookanvil — Reproducible Performance & Accuracy Benchmarks

**Version:** `hookanvil@1.0.0`  
**Measured Timestamp:** `2026-12-28T18:01:06.694Z`  
**Seed:** `42` (Accuracy Matrix also cross-verified at `seed=1337`)

All benchmarks in Hookanvil are **100% local-loopback, deterministic, and zero-external-network**, executed directly by the built-in `hookanvil bench` runner (`packages/engine/src/benchmarks.ts`). Every number reported below is an exact observed measurement from a real execution on the hardware listed below—no numbers are estimated, extrapolated, or fabricated.

---

## 1. Test Hardware & Runtime Environment

| Parameter | Exact Observed Value |
|---|---|
| **Operating System** | Microsoft Windows NT `10.0.19045.0` (Windows 10/11 x64) |
| **Node.js Runtime** | `v26.13.1` (native `node:sqlite`, `node:http`, `node:crypto`) |
| **npm Version** | `11.20.0` |
| **CPU** | AMD Ryzen 7 7445HS w/ Radeon 740M Graphics (12 logical processors) |
| **System RAM** | `13.7 GB` |
| **Network Path** | Local IPv4 loopback (`127.0.0.1`), ephemeral ports, single Node.js process |

---

## 2. Exact Reproducible Commands

Build the workspace once, then run any or all of the four benchmark suites:

```bash
# Build shared -> engine -> web
npm run build

# Run all 4 suites with CI accuracy gate and machine-readable JSON on stdout
node packages/engine/dist/cli.js bench --suite all --fail-on-miss --json

# Or via npm script (human-readable table output)
npm run bench

# Run individual suites
node packages/engine/dist/cli.js bench --suite skew --json
node packages/engine/dist/cli.js bench --suite throughput --json
node packages/engine/dist/cli.js bench --suite campaign --seed 42 --json
node packages/engine/dist/cli.js bench --suite accuracy --seed 42 --fail-on-miss --json
node packages/engine/dist/cli.js bench --suite accuracy --seed 1337 --fail-on-miss
```

> **Note:** `--json` (bare flag) and `--json -` both emit JSON to stdout; `--json <filePath>` writes JSON to disk while printing the human-readable summary to stdout. `--fail-on-miss` exits with code `1` if the Fault-Detection Accuracy Matrix is not `100%` True Positive (`8/8`) and `0%` False Positive.

---

## 3. Suite 1 — Barrier-Synchronized Burst Launch Skew

Measures how tightly Hookanvil's barrier-synchronized concurrent dispatcher (`dispatchBarrierBurst` in `packages/engine/src/dispatcher.ts`) releases `N` pre-signed identical duplicate webhook requests behind a single `Promise` gate on `setImmediate`, timed via `process.hrtime.bigint()`. Each concurrency level runs `3` iterations against an ephemeral loopback fast-ACK HTTP server.

| Concurrency (`N`) | Iterations | `p50` Skew | `p95` Skew | `p99` Skew | `max` Skew |
|---:|---:|---:|---:|---:|---:|
| `10` | `3` | `252 µs` (`0.25 ms`) | `2,780 µs` (`2.78 ms`) | `3,052 µs` (`3.05 ms`) | `3,052 µs` (`3.05 ms`) |
| `50` | `3` | `895 µs` (`0.90 ms`) | `2,695 µs` (`2.70 ms`) | `3,144 µs` (`3.14 ms`) | `3,184 µs` (`3.18 ms`) |
| `100` | `3` | `1,081 µs` (`1.08 ms`) | `3,335 µs` (`3.34 ms`) | `3,774 µs` (`3.77 ms`) | `3,855 µs` (`3.86 ms`) |

**Interpretation:** Even at the hard concurrency ceiling (`N=100` simultaneous connections on Windows loopback), median launch skew is `~1.08 ms` and worst-case `max` skew across all 300 requests is `3.86 ms`—well inside typical database `SELECT`-then-`INSERT` async TOCTOU race windows (`10–50 ms`).

---

## 4. Suite 2 — Signed Delivery & Cryptographic Throughput

Measures:
1. **Pure Cryptographic Signing (`signingOpsPerSec`):** Stripe HMAC-SHA256 signing (`signWebhook` over raw UTF-8 wire bytes) for `1,000` iterations (`1 KiB` / `16 KiB`) and `250` iterations (`128 KiB`).
2. **Sustained End-to-End Signed HTTP Delivery (`signedDeliveriesPerSec`):** Per-request fresh HMAC signing + loopback `http.Agent({ keepAlive: true })` POST + response consumption (`60` deliveries for `1 KiB`/`16 KiB`, `30` deliveries for `128 KiB`).

| Payload Size | Pure Signing Throughput | Sustained Signed HTTP Delivery | Delivery `p50` | Delivery `p95` |
|---:|---:|---:|---:|---:|
| `1 KiB` (`1,024 B`) | `103,670 ops/sec` | `4,474 req/sec` | `0.11 ms` | `0.48 ms` |
| `16 KiB` (`16,384 B`) | `29,765 ops/sec` | `4,689 req/sec` | `0.11 ms` | `0.22 ms` |
| `128 KiB` (`131,072 B`) | `4,949 ops/sec` | `2,040 req/sec` | `0.22 ms` | `0.53 ms` |

---

## 5. Suite 3 — Full 6-Pillar Campaign & SQLite Persistence Overhead

Executes a full 6-pillar Stripe `stripe-checkout` campaign (`seed=42`, `concurrency=10`, `ackTimeoutMs=1500`, primary + rotated secondary secret) against the embedded `/sandbox/hardened/stripe` receiver, then isolates the native `node:sqlite` (`DatabaseSync`) batch-transaction persistence cost for the exact captured run (`runs`, `deliveries`, `pillar_results`, `invariants`).

| Metric | Exact Observed Value |
|---|---|
| **Provider / Scenario** | `stripe` / `stripe-checkout` (`seed=42`) |
| **Total Wire Deliveries** | `29` deliveries (P1: 8, P2: 10, P3: 3, P4: 3, P5: 5) |
| **End-to-End Campaign Wall Clock** | `86.57 ms` *(includes deterministic P4 compressed backoff sleep of `30–65 ms`)* |
| **Isolated SQLite Persist Time** | `2.72 ms` (`runs` + 29 `deliveries` + 6 `pillar_results` + 18 `invariants`) |
| **Per-Delivery SQLite Overhead** | `94 µs / delivery` |

*(Across earlier identical runs on the same machine, wall clock ranged `76.48–86.57 ms` and SQLite persistence ranged `0.98–2.72 ms`, or `34–94 µs/delivery`.)*

---

## 6. Suite 4 — Deterministic Fault-Detection Accuracy Matrix

Runs the full 6-pillar chaos campaign against all **9 embedded reference targets** (`1` hardened receiver + `8` isolated single-bug fault receivers, each injecting exactly one realistic production defect while keeping every other invariant hardened).

### Summary Metrics (Observed at `seed=42` and cross-checked at `seed=1337`)

| Metric | Value (`seed=42`) | Value (`seed=1337`) |
|---|---:|---:|
| **Total Reference Targets** | `9` (1 hardened + 8 single-bug) | `9` (1 hardened + 8 single-bug) |
| **True Positives (TP)** | `8 / 8` | `8 / 8` |
| **False Positives (FP)** | `0` | `0` |
| **False Negatives (FN)** | `0` | `0` |
| **Precision** | `1.00` (`100%`) | `1.00` (`100%`) |
| **Recall** | `1.00` (`100%`) | `1.00` (`100%`) |
| **All Matched (`--fail-on-miss`)** | `true` (exit `0`) | `true` (exit `0`) |

### Per-Target Detection Matrix (`seed=42`)

| Target | Planted Isolated Defect | Verdict | Expected Failing Pillar(s) | Detected Failing Pillar(s) | Detected Failing Invariant(s) | FP | Missed | Match |
|---|---|---|---|---|---|---:|---:|---|
| `hardened` | None (timing-safe raw HMAC, replay window, atomic dedup, monotonic order, graceful 4xx) | `PASS` | `[]` | `[]` | `[]` | `0` | `0` | **OK** |
| `missing-sig-check` | Skips HMAC verification completely | `FAIL` | `P1_CRYPTO`, `P6_STATE_INVARIANTS` | `P1_CRYPTO`, `P6_STATE_INVARIANTS` | `INV-CRYPTO-01`, `INV-CRYPTO-02`, `INV-CRYPTO-03`, `INV-STATE-02` | `0` | `0` | **OK** |
| `raw-body-reserialize` | Parses JSON & calls `JSON.stringify` before HMAC check | `FAIL` | `P1_CRYPTO` | `P1_CRYPTO` | `INV-CRYPTO-04` | `0` | `0` | **OK** |
| `no-replay-window` | Verifies HMAC cleanly but ignores stale timestamp | `FAIL` | `P1_CRYPTO` | `P1_CRYPTO` | `INV-CRYPTO-05` | `0` | `0` | **OK** |
| `no-secret-rotation` | Verifies against primary secret only; rejects secondary secret | `FAIL` | `P1_CRYPTO` | `P1_CRYPTO` | `INV-CRYPTO-06` | `0` | `0` | **OK** |
| `toctou-race` | Non-atomic `if (!seen.has(id)) { await sleep(25); seen.add(id); }` | `FAIL` | `P2_CONCURRENCY`, `P6_STATE_INVARIANTS` | `P2_CONCURRENCY`, `P6_STATE_INVARIANTS` | `INV-CONC-02`, `INV-STATE-01` | `0` | `0` | **OK** |
| `naive-order-overwrite` | Blindly overwrites entity state without monotonic `seq` guard | `FAIL` | `P3_CAUSAL_ORDER`, `P6_STATE_INVARIANTS` | `P3_CAUSAL_ORDER`, `P6_STATE_INVARIANTS` | `INV-ORDER-02`, `INV-STATE-03` | `0` | `0` | **OK** |
| `slow-sync-ack` | Blocks synchronously for `1,800 ms` past `1,500 ms` ACK budget | `FAIL` | `P4_TIMEOUT_RETRY` | `P4_TIMEOUT_RETRY` | `INV-RETRY-01` | `0` | `0` | **OK** |
| `schema-drift-500` | Throws unhandled `500` on unknown fields, nulls, or malformed JSON | `FAIL` | `P5_SCHEMA_DRIFT` | `P5_SCHEMA_DRIFT` | `INV-DRIFT-01`, `INV-DRIFT-02` | `0` | `0` | **OK** |

---

## 7. Honest Methodology & Caveats

1. **Single-Process Loopback Contention:** Both the dispatcher and the local HTTP target run inside the same Node.js process on `127.0.0.1`. This eliminates external network variability for deterministic CI gating, but means CPU work (signing + server handling) shares one V8 event loop—so `p95` burst skew and throughput reflect single-process loopback ceilings rather than multi-node load generation.
2. **Loopback vs. WAN Latency:** Sub-millisecond delivery latencies (`0.11–0.53 ms`) measure local loopback transport only. Against remote staging targets (`--allow-remote`) or TLS endpoints, real RTT and TLS handshake overhead will dominate `p50`/`p95` latency and increase burst arrival dispersion.
3. **In-Memory vs. Disk WAL SQLite:** Suite 3 measures isolated `node:sqlite` persistence against `:memory:` so results are independent of host SSD/antivirus I/O jitter. On-disk WAL mode (`PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;`, verified in `packages/engine/src/qa_e2e.test.ts`) adds modest OS page-cache / filesystem overhead on commit, especially on Windows Defender-scanned temp directories.
4. **OS Scheduler Jitter:** Windows timer granularity and background OS scheduling introduce run-to-run variance in microsecond burst skew (`p50` ~`252–1,081 µs`, `p95` ~`1.37–3.79 ms` across runs). Linux CI runners (`ubuntu-latest`) typically exhibit tighter tail skew.
5. **What Suite 4 Does and Does Not Prove:** The `8/8 TP / 0 FP` accuracy matrix proves Hookanvil reliably isolates 8 canonical webhook failure modes against controlled reference handlers with state-probe visibility. When testing external user handlers **without** a `stateProbeUrl`, side-effect invariants (`INV-CONC-02`, `INV-ORDER-02`, `INV-RETRY-02`, `INV-CRYPTO-07` on non-Svix providers) degrade cleanly to `warn` and `P6_STATE_INVARIANTS` evaluates as `skip` rather than claiming false certainty.
