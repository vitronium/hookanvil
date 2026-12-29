# Hookanvil — System Architecture

**Status:** Approved Baseline (v1.0)  
**Owner:** Systems Architect  
**Runtime Target:** Node.js `>=24` (ESM, native `node:sqlite`), TypeScript `5.x`, React + Vite

---

## 1. Architectural Overview

**Hookanvil** is a local-first, deterministic webhook chaos engine, cryptographic security verifier, and visual causality flight recorder. It runs as a single self-contained Node.js process (serving both the REST/SSE API, embedded reference sandboxes, live capture inbox, and pre-built static Web UI) or as a headless CLI/CI gate with zero external databases, zero tunnels, and zero required API keys.

### Core Design Principles
1. **Determinism First:** Every campaign is driven by a 32-bit/64-bit seed (`seed`) feeding a pure PRNG (`SplitMix64` / `Mulberry32`). Identical inputs + seed generate the exact same delivery schedule, causal permutations, tampered byte offsets, and jitter values locally and in CI.
2. **Zero-Friction Local Runtime:** Native `node:sqlite` (`DatabaseSync` in WAL mode) eliminates native C++ addon builds and external database containers. Embedded reference sandboxes (`/sandbox/*`) let any developer run an end-to-end 6-pillar verification campaign within 2 seconds of install.
3. **Strict Wire-Level Fidelity:** Webhook security bugs live in raw bytes (whitespace, key ordering, encoding, raw headers). Both the active dispatcher and the passive `/inbox/:channel` capture layer preserve exact raw UTF-8/Buffer wire payloads before any JSON parsing.
4. **Localhost-Safe by Default:** Outbound dispatch targets are restricted to loopback addresses (`127.0.0.1`, `::1`, `localhost`) by default to eliminate SSRF risk; targeting non-loopback hosts requires explicit operator opt-in (`--allow-remote` or `HOOKANVIL_ALLOW_REMOTE=1`).
5. **Single Source of Truth Contracts:** All domain models, provider specs, invariant IDs, API payloads, and SSE event envelopes live in `@hookanvil/shared` with zero runtime dependencies.

---

## 2. Monorepo Structure

Hookanvil uses **npm workspaces** with strict ESM TypeScript (`"type": "module"`, `"moduleResolution": "NodeNext"`).

```text
hookanvil/
├── package.json                 # Workspace root & orchestration scripts
├── tsconfig.base.json           # Shared strict TypeScript compiler options
├── Dockerfile                   # Multi-stage production container (node:24-slim)
├── docker-compose.yml           # Single-command local stack + persistent SQLite volume
├── .github/workflows/ci.yml     # Automated typecheck, tests, benchmarks & image build
├── docs/
│   ├── ARCHITECTURE.md          # System topology, dataflow, ADRs, Docker/CI blueprint
│   ├── CONTRACTS.md             # Canonical API, signing, pillar, SQLite & CLI contracts
│   └── THREAT_MODEL.md          # Security threat model & controls (Security Engineer)
└── packages/
    ├── shared/                  # @hookanvil/shared — ZERO runtime deps; types & constants
    │   ├── package.json
    │   ├── tsconfig.json
    │   └── src/
    │       ├── constants.ts     # Provider specs, pillar metadata, invariant catalog, defaults
    │       ├── types.ts         # Strict domain, API, SSE, CLI, benchmark & sandbox types
    │       └── index.ts
    ├── engine/                  # @hookanvil/engine — Core chaos engine, HTTP/SSE API & CLI
    │   ├── package.json
    │   ├── tsconfig.json
    │   └── src/
    │       ├── cli.ts           # Entrypoint: hookanvil serve | run | bench
    │       ├── server.ts        # HTTP router, SSE broker, static Web UI host
    │       ├── crypto/          # 7 provider signers + cryptographic mutation probes
    │       ├── chaos/           # Seeded PRNG, 6-pillar planner, barrier dispatcher, evaluator
    │       ├── db/              # node:sqlite DatabaseSync WAL ledger & schema migrations
    │       ├── sandbox/         # Vulnerable, Hardened & 8 isolated single-bug targets
    │       ├── inbox/           # /inbox/:channel raw-body capture & campaign promoter
    │       ├── export/          # JUnit XML & safe curl reproducer generator
    │       ├── security/        # SSRF policy guard & secret redactor
    │       └── bench/           # 4 deterministic loopback benchmarks
    └── web/                     # @hookanvil/web — Vite + React Flight Recorder UI
        ├── package.json
        ├── tsconfig.json
        └── src/
```

### Dependency Direction (Acyclic)
- `@hookanvil/shared` -> *(no internal or external runtime dependencies)*
- `@hookanvil/engine` -> `@hookanvil/shared`
- `@hookanvil/web` -> `@hookanvil/shared` (types/constants only; communicates with engine over HTTP/SSE)

---

## 3. System Topology & Component Diagram

```mermaid
flowchart LR
    subgraph Clients["Clients & Automation"]
        Browser["Web UI (Flight Recorder)"]
        CLI["Headless CLI / CI Gate"]
        ExtSender["External / Local Sender"]
    end

    subgraph Process["Hookanvil Process (@hookanvil/engine)"]
        API["HTTP API + Static UI Server"]
        SSE["SSE Telemetry Broker"]
        Inbox["Live Capture Inbox (/inbox/:channel)"]
        SSRF["SSRF Target Guard"]

        subgraph Core["Deterministic Chaos Core"]
            PRNG["Seeded PRNG (Mulberry32 / SplitMix64)"]
            Planner["6-Pillar Campaign Planner"]
            Signers["7 Provider Signers & Crypto Mutators"]
            Barrier["Barrier-Synced Concurrent Dispatcher"]
            Evaluator["Invariant & State-Probe Evaluator"]
            Exporter["JUnit XML & cURL Exporter"]
        end

        Ledger[("SQLite WAL Ledger (node:sqlite)")]

        subgraph Sandboxes["Embedded Reference Sandboxes (/sandbox/*)"]
            Vuln["Vulnerable Receiver"]
            Hard["Hardened Receiver"]
            Faults["8 Isolated Single-Bug Targets"]
        end
    end

    Target["User Webhook Endpoint (localhost:PORT)"]

    Browser -->|REST JSON| API
    Browser -.->|EventSource SSE| SSE
    CLI -->|Direct Engine API| Core
    ExtSender -->|Raw HTTP POST| Inbox

    API --> Planner
    API --> Ledger
    API --> Exporter
    Inbox -->|Raw Wire Bytes| Ledger

    PRNG --> Planner
    Planner --> Signers
    Signers --> Barrier
    Barrier --> SSRF
    SSRF -->|HTTP / Raw Socket Abort| Target
    SSRF -->|Loopback Dispatch| Sandboxes

    Barrier -->|Delivery Metrics + Raw Wire| Evaluator
    Evaluator -->|State Probe GET| Target
    Evaluator -->|State Probe GET| Sandboxes
    Evaluator -->|Redacted Persistence| Ledger
    Evaluator -->|Live Events| SSE
```

---

## 4. Campaign Execution Dataflow

```mermaid
sequenceDiagram
    autonumber
    participant UI as Web UI / CLI
    participant API as Engine API / Runner
    participant Guard as SSRF Guard
    participant Plan as 6-Pillar Planner (Seeded PRNG)
    participant Disp as Barrier Dispatcher
    participant Tgt as Target Webhook + State Probe
    participant DB as SQLite WAL Ledger
    participant SSE as SSE Stream

    UI->>API: POST /api/runs (provider, scenario, targetUrl, secret, seed)
    API->>Guard: Validate targetUrl & stateProbeUrl against loopback policy
    Guard-->>API: Allowed (or 403 SSRF_BLOCKED)
    API->>DB: INSERT runs (status=running, redacted secret fingerprint only)
    API-->>UI: 202 Accepted { runId, status: "running" }
    UI->>SSE: GET /api/runs/:id/stream

    API->>Plan: Build deterministic delivery plan from seed + enabled pillars
    API->>SSE: emit run.started

    opt Built-in Sandbox or Reset Hook
        API->>Tgt: POST /reset (clean baseline state)
    end

    loop For each Pillar (P1 -> P5)
        alt P2 Barrier-Synced Concurrent Burst
            Disp->>Disp: Pre-sign N payloads & arm barrier promise
            Disp->>Tgt: Release N simultaneous HTTP requests (hrtime.bigint skew)
            Tgt-->>Disp: N HTTP responses + wire timings
        else P4 Dropped-Response Ambiguity
            Disp->>Tgt: Send signed event, abort client socket mid-response
            Disp->>Tgt: Compressed backoff retry with identical signed payload
        else Standard / Mutated / Out-of-Order / Drift Probes
            Disp->>Tgt: Signed HTTP delivery (raw Buffer)
            Tgt-->>Disp: Status, headers, raw body, latencyUs
        end
        Disp->>DB: INSERT deliveries (batched transaction)
        Disp->>SSE: emit delivery.completed
        API->>API: Score pillar invariants
        API->>DB: INSERT pillar_results & invariants
        API->>SSE: emit pillar.scored
    end

    opt State Probe URL configured (P2/P3/P4/P6)
        API->>Tgt: GET stateProbeUrl
        Tgt-->>API: StateProbeSnapshot JSON
    end

    API->>API: Finalize P6 state invariants & overall resilience score (0-100)
    API->>DB: UPDATE runs (status=completed, score, verdict, duration_ms)
    API->>SSE: emit run.completed
```

---

## 5. SQLite Entity-Relationship Overview

```mermaid
erDiagram
    runs ||--o{ deliveries : contains
    runs ||--o{ pillar_results : scores
    runs ||--o{ invariants : evaluates
    inbox_captures ||--o{ runs : "promoted_to (optional)"

    runs {
        TEXT id PK
        TEXT status
        TEXT provider
        TEXT scenario_id
        TEXT target_url
        TEXT state_probe_url
        INTEGER seed
        TEXT secret_fingerprint
        TEXT secret_prefix
        INTEGER has_secondary_secret
        INTEGER score
        TEXT verdict
        INTEGER duration_ms
        TEXT created_at
    }

    deliveries {
        TEXT id PK
        TEXT run_id FK
        TEXT pillar_id
        TEXT probe_kind
        INTEGER sequence_index
        TEXT causal_entity_id
        INTEGER causal_seq
        TEXT burst_group_id
        INTEGER launch_skew_us
        INTEGER latency_us
        INTEGER status_code
        TEXT request_headers_json
        TEXT request_body_raw
        TEXT response_body_raw
        TEXT signature_meta_json
    }

    pillar_results {
        TEXT id PK
        TEXT run_id FK
        TEXT pillar_id
        TEXT status
        INTEGER passed_count
        INTEGER failed_count
        INTEGER warn_count
        INTEGER score
    }

    invariants {
        TEXT id PK
        TEXT run_id FK
        TEXT pillar_id
        TEXT invariant_id
        TEXT status
        TEXT expected
        TEXT actual
        TEXT related_delivery_ids_json
    }

    inbox_captures {
        TEXT id PK
        TEXT channel
        TEXT method
        TEXT headers_json
        TEXT raw_body
        INTEGER byte_length
        TEXT detected_provider
        TEXT received_at
    }
```

---

## 6. Architecture Decision Records (ADRs)

### ADR-001: Native `node:sqlite` (`DatabaseSync`) with WAL Mode
- **Context:** Hookanvil must persist complete run histories, raw wire payloads, invariant verdicts, and inbox captures locally without requiring Dockerized Postgres or fragile native C++ builds (`better-sqlite3` often fails across Windows/macOS/Linux Node upgrades).
- **Decision:** Use Node's built-in `node:sqlite` (`DatabaseSync`) configured with `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = NORMAL`, `PRAGMA foreign_keys = ON`, and `PRAGMA busy_timeout = 5000`.
- **Consequences:**
  - *Pros:* Zero external runtime dependencies, zero `node-gyp` build failures, deterministic synchronous transactions for batch-inserting 40–100 deliveries in <2 ms, single-file portable database (`~/.hookanvil/hookanvil.db` or `./data/hookanvil.db`).
  - *Cons:* Requires Node `>=24` (already enforced as baseline). Heavy concurrent write traffic is bounded to a single writer, which is ideal for a local developer workbench and CI runner.

### ADR-002: Deterministic PRNG (`SplitMix64` / `Mulberry32`) Seeded Campaign Scheduler
- **Context:** Non-deterministic chaos testing makes CI flaky and prevents engineers from replaying the exact failure seen locally.
- **Decision:** Every campaign derives all pseudo-random choices—event IDs, causal order permutations, tampered byte positions, retry jitter, and schema-drift fuzz mutations—from an explicit unsigned 32-bit integer `seed` (default `42` in CLI or random uint32 persisted at run creation) using a pure `Mulberry32` PRNG seeded via a `SplitMix` mixer.
- **Consequences:**
  - *Pros:* 100% bit-for-bit reproducible payloads and schedules across machines and OSes; every failed run prints an exact CLI replay command with `--seed <N>`.
  - *Cons:* Wall-clock timestamps (`t=...`) in cryptographic signatures naturally advance unless `fixedTimestampSec` is supplied, so replay freshness tests compute offsets relative to run start time (`runStartSec - offsetSec`).

### ADR-003: Barrier-Synchronized High-Resolution Concurrent Dispatcher
- **Context:** Sequential or naively looped `await fetch(...)` calls fail to trigger real `SELECT`-then-`INSERT` idempotency TOCTOU race conditions, which require duplicate requests to reach the receiver within the same millisecond window.
- **Decision:** Pre-construct and pre-sign all `N` duplicate requests (headers + raw `Buffer` bodies) in memory before dispatch. Arm a single release barrier (`Promise` gate + pooled HTTP keep-alive `http.Agent` / `undici` connection warmup or raw `node:http` requests), capture each socket write initiation timestamp via `process.hrtime.bigint()`, and record per-delivery `launchSkewUs = Number((dispatchNs - barrierOriginNs) / 1000n)` alongside `latencyUs` measured from `performance.now()` / `hrtime.bigint()`.
- **Consequences:**
  - *Pros:* Sub-millisecond burst launch skew across 10–100 concurrent deliveries; quantitatively verifiable via the built-in Burst Launch Skew benchmark; surfaces real TOCTOU races reliably.
  - *Cons:* High burst concurrency (`N=100`) temporarily opens up to `N` loopback sockets; bounded to `maxConcurrency = 100` to prevent OS ephemeral port exhaustion.

### ADR-004: Server-Sent Events (SSE) over WebSockets for Live Campaign Telemetry
- **Context:** The Web UI needs real-time streaming updates as deliveries complete and pillars score during a 2–5 second chaos campaign.
- **Decision:** Use unidirectional **Server-Sent Events (`GET /api/runs/:id/stream`)** over standard HTTP/1.1 instead of WebSockets.
- **Consequences:**
  - *Pros:* Zero extra protocol dependencies (`ws` not needed), native browser `EventSource` API with automatic reconnection and `Last-Event-ID` support, clean reverse-proxy compatibility, and straightforward replay semantics for clients connecting after a run finishes.
  - *Cons:* Unidirectional only—control actions (`POST /api/runs`, `DELETE /api/runs/:id`) use standard REST endpoints, which is cleaner and easier to test/curl anyway.

### ADR-005: SSRF-Safe Localhost-First Target Policy with Explicit Remote Opt-In
- **Context:** Hookanvil accepts user-supplied `targetUrl` and `stateProbeUrl` values and fires concurrent burst/fuzz HTTP traffic at them. Without guardrails, a browser-accessible local server could be abused via DNS rebinding or malicious links to scan internal networks (`169.254.169.254`, RFC1918 subnets) or flood third-party endpoints.
- **Decision:** Enforce a strict SSRF guard before every outbound request and DNS resolution:
  1. Only `http:` and `https:` schemes are permitted.
  2. By default, **only loopback targets** (`localhost`, `127.0.0.1`, `::1`, plus relative `/sandbox/*` resolved to the local engine address) are allowed.
  3. Non-loopback targets are blocked with `403 SSRF_BLOCKED` unless the operator explicitly starts Hookanvil with `--allow-remote` or `HOOKANVIL_ALLOW_REMOTE=1`. Even with `--allow-remote`, cloud link-local metadata ranges (`169.254.0.0/16`, `fe80::/10`) remain blocked unless explicitly overridden for testing.
  4. HTTP redirects (`3xx`) are **never followed automatically** (webhook providers treat `3xx` as delivery errors, and disabling redirects prevents redirect-based SSRF bypasses).
- **Consequences:**
  - *Pros:* Eliminates accidental bombardment of production endpoints and blocks SSRF by default.
  - *Cons:* Testing staging servers requires passing `--allow-remote` intentionally, which is a desirable safety friction.

---

## 7. Production Static UI Serving & Runtime Modes

1. **Development Mode:**
   - `@hookanvil/engine` runs on `http://127.0.0.1:4040` (API + SSE + Sandboxes + Inbox).
   - `@hookanvil/web` runs Vite dev server on `http://127.0.0.1:5173` proxying `/api`, `/inbox`, and `/sandbox` to `127.0.0.1:4040`.
2. **Production / Single-Command Mode (`hookanvil serve`):**
   - `@hookanvil/web` compiles into `packages/web/dist`.
   - `@hookanvil/engine` serves `packages/web/dist` statically with SPA fallback (`index.html` for non-API/sandbox/inbox GET routes) on `http://127.0.0.1:4040` (override via `--port` / `--host`).
   - Built-in reference sandboxes are mounted on the same server under `/sandbox/*` (and optionally on a dedicated standalone port via `--sandbox-port <port>`).
3. **Headless CLI / CI Mode (`hookanvil run`, `hookanvil bench`):**
   - Instantiates the chaos engine and SQLite ledger directly in-process (or ephemeral `:memory:` SQLite when `--no-persist` is set), executes the campaign or benchmark suite, writes optional JUnit XML / JSON artifacts, and exits with deterministic status codes (`0`, `1`, `2`).

---

## 8. Docker Multi-Stage Build Topology

Base image: `node:24-slim` (native `node:sqlite` support, minimal attack surface, no Python/build-essential required).

```mermaid
flowchart LR
    S1["Stage 1: deps (node:24-slim)\nCopy root + workspace package.json\nnpm ci"] --> S2["Stage 2: builder (node:24-slim)\nBuild shared -> engine -> web\nPrune devDependencies"]
    S2 --> S3["Stage 3: runtime (node:24-slim)\nNon-root user 'hookanvil'\nCopy dist/ + prod node_modules\nVOLUME /data\nEXPOSE 4040\nHEALTHCHECK /api/health"]
```

### Container Hardening & Configuration
- Runs as non-root UID `10001` (`hookanvil`).
- Persists SQLite WAL database in `/data/hookanvil.db` (`HOOKANVIL_DB_PATH=/data/hookanvil.db`).
- Binds `0.0.0.0:4040` inside the container (`HOOKANVIL_HOST=0.0.0.0`, `HOOKANVIL_PORT=4040`), published to `127.0.0.1:4040:4040` in `docker-compose.yml` so the container is never exposed to the LAN unintentionally.
- `HEALTHCHECK` probes `GET http://127.0.0.1:4040/api/health`.

---

## 9. CI/CD Pipeline Blueprint (GitHub Actions)

```mermaid
flowchart TD
    Push["Push / Pull Request"] --> LintType["Job 1: Typecheck & Build\nnpm ci\nnpm run build (shared -> engine -> web)"]
    LintType --> UnitInt["Job 2: Engine & Web Tests\nUnit tests (crypto, PRNG, SSRF, SQLite)\nAPI + SSE integration tests"]
    LintType --> Bench["Job 3: Deterministic Accuracy & Perf Gate\nhookanvil bench --accuracy --fail-on-miss\nVerify 100% TP / 0% FP across 8 fault sandboxes + hardened"]
    UnitInt --> Docker["Job 4: Container Verification\ndocker build .\nSmoke test /api/health & sandbox run"]
    Bench --> Docker
```

### Required CI Gates
1. **Zero Type Errors:** `tsc --noEmit` across `shared`, `engine`, and `web`.
2. **Cryptographic Vector Verification:** Known-answer HMAC test vectors for all 7 providers.
3. **Fault-Detection Accuracy Gate:** `hookanvil bench --suite accuracy` must assert **8/8 true positives** on isolated single-bug sandboxes and **0 false positives** on the hardened sandbox.
4. **Secret Hygiene Audit:** Automated test verifying raw signing secrets never appear in SQLite rows, API JSON responses, SSE events, or cURL reproducers.
