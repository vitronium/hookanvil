# Hookanvil Threat Model & Security Baseline

**Status:** Baseline v1.0 (Pre-Implementation Security Gate)  
**Owner:** Security Engineering  
**Applies To:** Hookanvil Engine (API/HTTP Server, Chaos Scheduler, Crypto Signers, Capture Inbox, Reference Sandboxes), Web UI, Headless CLI / CI Gate, and SQLite Run Ledger.

---

## 1. Security Posture & Design Principles

Hookanvil is an **adversarial webhook testing workbench** that actively crafts malformed/signed HTTP requests, launches high-concurrency bursts, captures arbitrary raw HTTP traffic via `/inbox/:channel`, and renders wire-level payloads in a local browser UI. Because it behaves like a programmable HTTP load/fuzz client with a browser-accessible control plane, poor defaults would turn it into an SSRF launcher, local DoS amplifier, or secret-leaking datastore.

Every component MUST uphold five non-negotiable invariants:
1. **Default-Deny Outbound Networking:** Bind strictly to `127.0.0.1` and allow outbound deliveries/state probes ONLY to loopback addresses by default; unconditionally block cloud metadata and link-local ranges even under explicit remote opt-in.
2. **Same-Host Control Plane Isolation:** Defend the local HTTP API against cross-origin browser attacks and DNS rebinding via strict `Host`, `Origin`, CORS, and CSP enforcement.
3. **Zero Plaintext Secret Persistence:** Signing secrets and auth tokens live strictly in ephemeral memory during execution—never persisted to SQLite, emitted in SSE/REST/JUnit, or hardcoded into `curl` reproducers.
4. **Untrusted-by-Default Wire Rendering:** All captured inbox requests and target webhook responses are hostile data; render strictly as escaped text and parse without prototype pollution.
5. **Bounded Everything:** Hard caps on concurrency, body sizes, response reads, timeouts, retry counts, and SQLite retention prevent self-DoS and disk exhaustion.

---

## 2. Asset Inventory & Trust Boundaries

### 2.1 Assets

| ID | Asset | Sensitivity | Compromise Impact |
|---|---|---|---|
| **A-1** | Webhook Signing Secrets & Target Auth Headers (`whsec_*`, Slack/GitHub secrets, `Authorization`, `X-API-Key`) | **Critical** | Forgery of production/staging webhooks or unauthorized API access if leaked via SQLite, logs, JUnit XML, or shared `curl` snippets. |
| **A-2** | Local Developer Host, Loopback Services & Cloud Metadata (IMDS) | **Critical** | SSRF into `169.254.169.254` (stealing CI/cloud IAM creds), internal RFC1918 probing, or DoS against unrelated local services. |
| **A-3** | Hookanvil Control Plane API (`127.0.0.1:4040/api/*`) | **High** | Remote webpage triggering chaos storms or reading captured payloads via DNS rebinding / CSRF. |
| **A-4** | Browser Origin & Web UI DOM | **High** | Stored XSS from `/inbox/:channel` or target responses escalates directly to full Control Plane API access. |
| **A-5** | SQLite Run Ledger (`hookanvil.db`) & Local Filesystem | **Medium** | Disk exhaustion, SQL injection, or path traversal via CLI/API parameters. |
| **A-6** | Hardened Reference Sandbox (`/sandbox/hardened`) | **Medium** | Security anti-patterns (non-timing-safe HMAC, missing replay window) undermine Hookanvil's verifier credibility and mislead developers copying reference code. |

### 2.2 Trust Boundary Architecture

```mermaid
flowchart LR
    subgraph UntrustedWeb["Untrusted Browser Tabs / External Sites"]
        MaliciousSite["Malicious Webpage / DNS Rebind"]
    end

    subgraph LocalUser["Local Developer / CI Runner"]
        BrowserUI["Hookanvil Web UI (Local Origin)"]
        CLI["Hookanvil Headless CLI / CI Gate"]
    end

    subgraph Engine["Hookanvil Process (127.0.0.1:4040)"]
        HTTPGuard["Host / Origin / CORS / CSP / Rate-Limit Guard"]
        API["Control Plane API & SSE"]
        Inbox["Capture Inbox (/inbox/:channel)"]
        SSRFGuard["SSRF & DNS-Pinning Validator (redirect: manual)"]
        ChaosEngine["Crypto Signers & Chaos Scheduler"]
        Sandbox["Built-in Sandboxes (/sandbox/*)"]
    end

    subgraph Persistence["Local Storage"]
        SQLite["SQLite Run Ledger (No Plaintext Secrets)"]
        JUnit["JUnit XML / CLI Output"]
    end

    subgraph ExternalTargets["Outbound & Ingress Peers"]
        Target["Target Webhook & State Probe (Loopback Default)"]
        InboxSender["Local App / Tunnel Sender"]
    end

    MaliciousSite -- "TB-1: Blocked by Host/Origin/CORS/CSP" --> HTTPGuard
    BrowserUI -- "TB-1: Strict Local Origin" --> HTTPGuard
    HTTPGuard --> API
    CLI -- "TB-5: Env Secrets / In-Process or Local API" --> ChaosEngine
    API --> ChaosEngine
    ChaosEngine --> SSRFGuard
    SSRFGuard -- "TB-2: Loopback-Only Default, Metadata Blocked" --> Target
    SSRFGuard -- "TB-6: Reference Verification" --> Sandbox
    InboxSender -- "TB-3: Untrusted Raw Wire Bytes (512 KiB Cap)" --> Inbox
    API -- "TB-4: Parameterized SQL & Redacted Secrets" --> SQLite
    Inbox -- "TB-4: Ring-Buffer Eviction" --> SQLite
    CLI -- "TB-5: Redacted Artifacts" --> JUnit
```

| Boundary | Crossing | Primary Controls |
|---|---|---|
| **TB-1** | Browser / Untrusted Web ↔ Hookanvil HTTP Server | `127.0.0.1` bind, strict `Host` allowlist, strict CORS + `Origin` check, `Content-Type: application/json` enforcement, CSP/frame headers. |
| **TB-2** | Hookanvil Engine ↔ Target Webhook / State Probe | Loopback-only default, explicit `--allow-remote` opt-in, permanent metadata/link-local CIDR blocks, DNS-resolved IP pinning, `redirect: 'manual'`, response size & timeout caps. |
| **TB-3** | Senders ↔ Capture Inbox (`/inbox/:channel`) | Channel regex validation, 512 KiB streaming cap, rate limit, FIFO ring-buffer cap, zero HTML execution on render. |
| **TB-4** | Engine ↔ SQLite & Filesystem | Parameterized queries only, SHA-256 fingerprint + masked secrets (never plaintext), sensitive header redaction, no API-controlled filesystem paths. |
| **TB-5** | CLI ↔ CI Environment | Secret input via env var / file, zero secret logging or JUnit emission, safe shell-escaped `curl` reproducers. |
| **TB-6** | Engine ↔ Built-in Reference Sandboxes | Timing-safe raw-byte HMAC, replay window, atomic idempotency in Hardened Sandbox; bounded in-memory state with zero host I/O in both sandboxes. |

---

## 3. STRIDE Threat Analysis & Concrete Mitigations

### 3.1 STRIDE Summary Matrix

| Category | Concrete Threat in Hookanvil | Severity | Primary Mitigation Surface |
|---|---|---|---|
| **S — Spoofing** | Malicious website spoofs local requests via DNS rebinding (`evil.com -> 127.0.0.1`) or cross-origin `fetch` to `127.0.0.1:4040`. | **High** | Surface 2 (`Host` allowlist, strict CORS/Origin) |
| **S — Spoofing** | Attacker bypasses Hardened Reference Receiver via timing side-channel or unsigned delivery-ID header swap. | **Medium** | Surface 6 (`timingSafeEqual`, signed event IDs) |
| **T — Tampering** | Stored XSS via malicious `/inbox/:channel` payload or target HTML error response modifies UI DOM and invokes local API. | **Critical** | Surface 4 (escaped text only, strict CSP) |
| **T — Tampering** | Untrusted JSON payloads with `__proto__` / `constructor` pollute `Object.prototype` in fuzzer or state-probe evaluator. | **High** | Surface 4 (`Object.create(null)`, key blocklist) |
| **T — Tampering** | CRLF (`\r\n`) in custom headers or promoted inbox headers injects smuggled HTTP headers into outbound webhook requests. | **High** | Surface 5 (strict RFC 7230 header & CRLF validation) |
| **T — Tampering** | Copy-pasted `curl` reproducer from a poisoned inbox capture executes arbitrary shell commands on developer machine. | **High** | Surface 3 (strict POSIX single-quote shell escaping) |
| **R — Repudiation** | Ambiguous audit trail when comparing security fixes across runs or rotating signing keys. | **Low** | Surface 3 & 6 (deterministic `seed`, SHA-256 secret fingerprint, microsecond wire ledger) |
| **I — Information Disclosure** | SSRF via `targetUrl` or `stateProbeUrl` (direct, DNS-rebound, or via `302` redirect) reads cloud metadata (`169.254.169.254`) or internal services. | **Critical** | Surface 1 (loopback default, CIDR blocklist, DNS pinning, `redirect: 'manual'`) |
| **I — Information Disclosure** | Plaintext signing secrets or `Authorization` tokens persisted in SQLite, streamed over SSE, logged to CI stdout, or embedded in JUnit/`curl`. | **High** | Surface 3 (ephemeral secrets, fingerprint + mask, header redaction) |
| **D — Denial of Service** | Unbounded concurrency burst, huge payload/response bodies, slowloris target, or `/inbox` flood exhausts RAM, FDs, or disk. | **High** | Surface 5 (hard resource caps, streaming limits, ring buffer, timeouts) |
| **E — Elevation of Privilege** | Any XSS or DNS rebinding against `127.0.0.1:4040` combined with `--allow-remote` turns developer workstation into an internal network attack proxy. | **Critical** | Surfaces 1, 2, 4 (defense-in-depth layering across all three) |

---

### 3.2 High-Risk Attack Surfaces & Mandatory Engineering Controls

#### Surface 1: SSRF & Cloud Metadata Abuse (`targetUrl` & `stateProbeUrl`)

**Attack Scenario:** A CI job, shared campaign JSON, or malicious target redirect directs Hookanvil to `http://169.254.169.254/latest/meta-data/iam/security-credentials/`, `http://[::ffff:169.254.169.254]/`, `http://[fd00:ec2::254]/`, or an attacker-controlled domain with a 0-second TTL DNS record that alternates between a public IP and `169.254.169.254`.

**Mandatory Implementation Rules (Backend):**
1. **Default Bind Address:** Bind HTTP server strictly to `127.0.0.1` (default port `4040`). Binding to `0.0.0.0` or a non-loopback interface MUST require an explicit CLI flag (`--host`) or env var (`HOOKANVIL_HOST`) and print a loud startup warning. In Docker (`docker-compose.yml`), the container binds `0.0.0.0:4040` internally as non-root UID `10001` (`hookanvil`) but publishes ports strictly as `127.0.0.1:4040:4040` on the host.
2. **Protocol & URL Parsing:** Parse with `new URL(input)` (allowing relative `/sandbox/*` paths to resolve strictly against the local engine loopback origin). Allow ONLY `protocol === 'http:' || protocol === 'https:'`. Reject embedded userinfo (`url.username || url.password`) with `400 Bad Request`.
3. **Loopback-Only Default Policy:** Both `targetUrl` and `stateProbeUrl` MUST resolve exclusively to loopback IPs (`127.0.0.1/8`, `::1`, or IPv4-mapped `::ffff:127.0.0.0/104`) by default; non-loopback targets fail with `403 Forbidden` (`SSRF_BLOCKED`).
4. **Explicit Remote Opt-In:** Targeting non-loopback hosts is permitted ONLY when the process is started with `--allow-remote` or `HOOKANVIL_ALLOW_REMOTE=1`. This setting MUST NEVER be overrideable via an HTTP request body or query parameter.
5. **Unconditional Blocklist (Enforced EVEN with `--allow-remote`):**
   - **IPv4 blocked CIDRs:**
     - `169.254.0.0/16` (AWS/GCP/Azure IMDS `169.254.169.254`, ECS `169.254.170.2`, link-local)
     - `0.0.0.0/8` (unspecified / "this host")
     - `100.64.0.0/10` (CGNAT & Alibaba Cloud metadata `100.100.100.200`)
     - `224.0.0.0/4` (multicast) and `240.0.0.0/4` (reserved/broadcast)
   - **IPv6 blocked CIDRs:**
     - `fe80::/10` (link-local)
     - `fd00:ec2::254/128` (AWS IPv6 IMDS)
     - `::/128` (unspecified)
     - `ff00::/8` (multicast)
     - **IPv4-mapped IPv6 (`::ffff:0:0/96`):** MUST extract the embedded IPv4 address (handling both dotted `::ffff:169.254.169.254` and hex `::ffff:a9fe:a9fe`) and run it through the IPv4 ruleset!
   - **Blocked Hostnames (case-insensitive, trailing-dot stripped):** `metadata.google.internal`, `metadata.goog`, `metadata`, `instance-data`.
   - **RFC1918 / ULA (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`):** Blocked by default (loopback-only); permitted only when `--allow-remote` is explicitly enabled (allowing developers to test staging/LAN services while metadata stays unconditionally blocked).
6. **DNS Resolution & Socket IP Pinning (Anti-Rebinding):**
   - Resolve target hostname via `dns.lookup(hostname, { all: true, verbatim: true })`.
   - Validate **every** returned A/AAAA record against the policy; if *any* record violates policy, abort the request.
   - Pin the validated IP address inside the outbound HTTP client's custom `lookup` callback (Node `http`/`https` agent or `undici` `Agent` `connect.lookup`) so the TCP socket connects strictly to the already-validated IP—eliminating DNS rebinding TOCTOU.
7. **Disable Automatic Redirects:** Every outbound HTTP call (`targetUrl` deliveries and `stateProbeUrl` probes) MUST set `redirect: 'manual'` (never follow `301/302/303/307/308`). Record the `3xx` status and `Location` header in the delivery record without following it.

---

#### Surface 2: DNS Rebinding & Cross-Origin Localhost Attacks

**Attack Scenario:** A developer leaves Hookanvil running on `127.0.0.1:4040` while browsing the web. A malicious page either issues cross-origin `POST http://127.0.0.1:4040/api/runs` (simple `text/plain` CSRF) or uses a rebinding domain (`rebind.evil.com:4040` -> `127.0.0.1`) to bypass Same-Origin Policy completely and read `/api/runs`, `/api/inbox`, or launch 100-request bursts.

**Mandatory Implementation Rules (Backend):**
1. **Strict `Host` Header Allowlist (First Middleware):**
   - Validate `req.headers.host` on **every** route (`/api/*`, `/inbox/*`, `/sandbox/*`, SSE, UI static files).
   - Default allowlist (for bind host `127.0.0.1` and port `P`):
     - `127.0.0.1:${P}`
     - `localhost:${P}`
     - `[::1]:${P}`
   - If the server is explicitly bound to `0.0.0.0` (e.g., inside Docker with `127.0.0.1:4040:4040` port mapping), keep the allowlist restricted to loopback hosts (`127.0.0.1:${P}`, `localhost:${P}`, `[::1]:${P}`) unless additional allowed hosts are explicitly opted in via `HOOKANVIL_ALLOWED_HOSTS`. If bound to a specific custom IP/host `H`, include `${H}:${P}` only.
   - Reject missing or non-matching `Host` headers immediately with `403 Forbidden` and `{ "error": "INVALID_HOST" }`.
2. **Strict CORS & `Origin` Validation:**
   - **Never** emit `Access-Control-Allow-Origin: *` on `/api/*`.
   - Allowlist ONLY exact configured local UI origins:
     - `http://127.0.0.1:${P}`, `http://localhost:${P}`, `http://[::1]:${P}`
     - In development mode (`NODE_ENV === 'development'`) only: `http://127.0.0.1:5173`, `http://localhost:5173` (or explicit `HOOKANVIL_CORS_ORIGIN`).
   - Always emit `Vary: Origin`.
   - On all state-changing `/api/*` routes (`POST`, `PUT`, `PATCH`, `DELETE`):
     - If an `Origin` header is present and NOT in the allowlist, reject with `403 Forbidden` (`INVALID_ORIGIN`).
     - Require `Content-Type: application/json` (when a body is present) to force CORS preflight and neutralize HTML `<form>` / `text/plain` simple-request CSRF.
3. **Mandatory Security Headers:**
   - Disable `X-Powered-By`.
   - Apply on every response:
     - `X-Content-Type-Options: nosniff`
     - `X-Frame-Options: DENY`
     - `Referrer-Policy: no-referrer`
     - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
   - Apply `Content-Security-Policy`:
     - **Web UI HTML responses:**
       `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`
     - **API / SSE / Sandbox JSON responses:**
       `default-src 'none'; frame-ancestors 'none'`

---

#### Surface 3: Secret Leakage (Signing Secrets, Auth Headers, SQLite, CI & `curl`)

**Attack Scenario:** A developer tests their staging webhook handler using a real signing secret (`whsec_live_...`) or `Authorization: Bearer ...` header. The secret gets persisted into `hookanvil.db`, streamed to browser DevTools over SSE, dumped into a CI JUnit XML artifact, or copied into a Slack bug report via Hookanvil's "Copy as `curl`" button.

**Mandatory Implementation Rules (Backend, CLI & Frontend):**
1. **Never Persist Plaintext Signing Secrets:**
   - SQLite schemas MUST NOT contain plaintext `signing_secret` or `secondary_secret` columns.
   - Immediately upon campaign creation, derive and persist ONLY:
     - `secret_fingerprint`: `` `sha256:${crypto.createHash('sha256').update(secret, 'utf8').digest('hex').slice(0, 12)}` ``
     - `secret_prefix` (masked display): If `secret.length >= 12` and has a known non-secret prefix (e.g., `whsec_`, `shpss_`), preserve prefix + `***` + last 4 chars (`whsec_***abcd`); if `secret.length >= 12` without known prefix, `***${secret.slice(-4)}`; if `secret.length < 12`, always `***`.
   - Keep raw secrets strictly in local execution closure / ephemeral memory for the duration of the run; do not attach raw secrets to returned run DTOs, SSE events, error objects, or logs.
2. **Sensitive Header Redaction:**
   - Before writing request/response headers to SQLite, emitting SSE payloads, or exporting JUnit/JSON reports, replace values for the following case-insensitive header names with `[REDACTED]`:
     - `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`, `x-auth-token`, `x-access-token`, `x-secret-key`.
   - Webhook cryptographic signature output headers (`Stripe-Signature`, `X-Hub-Signature-256`, `X-Shopify-Hmac-Sha256`, `X-Slack-Signature`, `webhook-signature`) are public MAC outputs (not the secret) and remain visible for wire verification debugging.
3. **Safe, Shell-Escaped `curl` Reproducer Generation:**
   - Never embed plaintext signing secrets or redacted auth headers into generated `curl` commands.
   - Use `$TARGET_AUTH_HEADER` for redacted auth headers and `$WEBHOOK_SECRET` if emitting a dynamic re-signing snippet.
   - **Command Injection Defense:** Because `curl` reproducers can be generated from untrusted captured inbox requests or attacker-influenced payloads, every shell argument (URL, `-H` header string, `--data-raw` body) MUST be escaped with strict POSIX single-quoting:
     ```ts
     export function shellQuote(value: string): string {
       const sanitized = value.replace(/\0/g, '');
       return `'${sanitized.replace(/'/g, `'\\''`)}'`;
     }
     ```
     Never interpolate raw strings into double quotes (`"..."`) where `$(...)` or `` `...` `` execute in POSIX shells.
4. **CLI & File Hygiene:**
   - Support `HOOKANVIL_SECRET`, `HOOKANVIL_SECONDARY_SECRET`, and `--secret-file <path>` so CI users avoid passing secrets via `--secret` command-line arguments (visible in `ps` / CI step echoes).
   - Never print secrets in stdout, stderr, stack traces, or JUnit XML `<failure>` blocks.
   - Create SQLite DB files with mode `0o600` on POSIX systems where supported.

---

#### Surface 4: Stored XSS & Prototype Pollution (`/inbox/:channel` & Target Responses)

**Attack Scenario:** An attacker sends an HTTP POST to `/inbox/payments` with body `{"__proto__":{"isAdmin":true},"html":"<img src=x onerror=fetch('/api/runs',{method:'POST',...})>"}` and header `X-Evil: <script>alert(1)</script>`, or a target endpoint returns `Content-Type: text/html` containing malicious JavaScript. Opening the Web UI executes the script in the trusted `127.0.0.1:4040` origin or corrupts engine state via prototype pollution.

**Mandatory Implementation Rules (Frontend & Backend):**
1. **Strict Text-Only Rendering (Frontend):**
   - Render ALL captured headers, query parameters, channel names, raw bodies, target response bodies, and invariant messages exclusively through React's default text escaping (`{value}`) or `textContent`.
   - **Prohibited in `packages/web`:** `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, `eval`, `new Function`, and unvalidated `href` bindings (only allow `http:`/`https:` if ever linking a URL).
   - Never render target HTML responses inside an interactive `<iframe>` or HTML preview pane; display raw source bytes only.
2. **Prototype Pollution Prevention (Backend & Shared):**
   - Store dynamic header maps, captured channels, and state-probe dictionaries in `Map` or `Object.create(null)`.
   - Never recursively merge untrusted JSON into `{}` without blocking dangerous keys. Define and enforce a shared key guard across the schema-drift fuzzer, state-probe path evaluator, and inbox promoter:
     ```ts
     export const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
     ```
   - Use `Object.hasOwn(obj, key)` (never `key in obj`) when traversing user-supplied or target-returned JSON objects.
3. **Capture Inbox Hardening (Backend):**
   - Validate `:channel` strictly against `/^[a-zA-Z0-9_-]{1,64}$/` — reject anything else (including `..`, `/`, `%2e`, spaces, angle brackets) with `400 Bad Request`.
   - Serve captured inbox records via API strictly as `Content-Type: application/json; charset=utf-8` with `X-Content-Type-Options: nosniff`. Never serve a raw captured body directly as `text/html` or `image/svg+xml`.

---

#### Surface 5: Header Injection (CRLF), SQL Injection & Resource Exhaustion DoS

**Attack Scenario:** A user or promoted inbox request supplies a custom header `X-Trace: ok\r\nTransfer-Encoding: chunked` (CRLF injection / request smuggling), triggers a concurrency=50,000 burst, posts a 200 MB file to `/inbox/test`, or targets a tarpit server streaming an infinite 10 GB response body.

**Mandatory Implementation Rules & Hard Caps (Backend & Shared):**

| Resource / Limit | Hard Cap | Default | Enforcement Behavior |
|---|---|---|---|
| Burst Concurrency (`concurrency`) | `100` (min `1`) | `10` | Reject with `400 Bad Request` |
| Max Deliveries per Campaign | `500` | ~40–60 | Reject with `400 Bad Request` |
| Max Concurrent Active Campaigns | `4` | — | Reject with `429 Too Many Requests` |
| Max Campaign Payload Body Size | `1 MiB` (`1_048_576` B) | — | Reject with `413 Payload Too Large` |
| Max Capture Inbox Request Body Size | `512 KiB` (`524_288` B) | — | Stream byte counter; abort & return `413` before buffering |
| Max Target Response Body Read | `256 KiB` (`262_144` B) | — | Stop reading stream, set `responseTruncated: true` |
| Max Stored Inbox Captures | `500` total (`100` / channel) | — | Automatic FIFO ring-buffer eviction on insert |
| Max Stored Runs in SQLite | `200` runs | — | Oldest-run pruning guard on campaign insert |
| Per-Delivery Timeout | `100 ms` – `30_000 ms` | `5_000 ms` | AbortController timeout; record as `TIMEOUT` |
| State-Probe Request Timeout | `5_000 ms` | `2_000 ms` | AbortController timeout; fail probe invariant cleanly |
| Overall Campaign Wall-Clock Timeout | `120_000 ms` | `60_000 ms` | Cancel remaining deliveries cleanly |
| Max Retries per Delivery | `5` | `3` | Hard-capped compressed backoff schedule |
| Max Custom Headers per Campaign | `50` headers (8 KiB/val) | — | Reject with `400 Bad Request` |
| Local Rate Limit (`/api/runs`, `/inbox/*`) | `20` runs/min; `120` inbox req/min | — | Return `429 Too Many Requests` + `Retry-After` |

**Additional Mandatory Input Controls:**
1. **CRLF & Header Injection Guard:**
   - Custom header names MUST match `/^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/`.
   - Custom header values MUST reject `\r`, `\n`, and `\0` (`!/[\r\n\0]/.test(value)`).
   - Reject user-supplied framing/hop-by-hop headers: `host`, `content-length`, `transfer-encoding`, `connection`, `keep-alive`, `upgrade`, `te`, `trailer`.
2. **SQL Injection Prevention:**
   - 100% parameterized prepared statements for every SQLite query (`?` or named bindings). Zero string interpolation of user inputs into SQL.
   - Any dynamic `ORDER BY` or filter column MUST map through an explicit static allowlist.
3. **Filesystem Path Safety:**
   - Web API endpoints MUST NEVER accept arbitrary filesystem paths (for SQLite DB location or JUnit exports). Only CLI flags (`--db`, `--junit`) control local file paths.

---

#### Surface 6: Timing-Safe Cryptographic Verification & Reference Sandbox Integrity

**Attack Scenario:** Developers inspect Hookanvil's built-in **Hardened Reference Receiver** (`/sandbox/hardened`) as a blueprint for fixing their production webhook handlers. If it uses `expected === actual`, crashes on mismatched digest lengths, parses JSON before verifying HMAC, ignores replay windows, or deduplicates on unsigned headers, Hookanvil both fails its own security mission and misleads users.

**Mandatory Implementation Rules (Hardened Reference Sandbox & Engine):**
1. **Exact Raw-Byte Timing-Safe Verification Pattern:**
   ```ts
   import crypto from 'node:crypto';

   export function timingSafeHexEqual(expectedHex: string, receivedHex: string): boolean {
     if (!/^[0-9a-fA-F]+$/.test(receivedHex) || receivedHex.length % 2 !== 0) {
       return false;
     }
     const a = Buffer.from(expectedHex, 'hex');
     const b = Buffer.from(receivedHex, 'hex');
     if (a.length !== b.length) return false;
     return crypto.timingSafeEqual(a, b);
   }

   export function timingSafeBase64Equal(expectedB64: string, receivedB64: string): boolean {
     const a = Buffer.from(expectedB64, 'base64');
     const b = Buffer.from(receivedB64, 'base64');
     if (a.length === 0 || a.length !== b.length) return false;
     // Ensure canonical re-encoding matches to prevent non-canonical padding bypasses
     if (b.toString('base64') !== receivedB64.trim()) return false;
     return crypto.timingSafeEqual(a, b);
   }
   ```
   - Capture raw wire `Buffer` BEFORE JSON parsing; verify HMAC strictly against raw bytes.
   - Support dual-secret rotation (e.g., evaluate all active secrets and all candidate `v1=` signatures without early-exit leaks that crash on malformed entries).
2. **Replay-Window Enforcement:**
   - Parse integer timestamp strictly (`/^\d+$/`); reject if `Math.abs(nowSec - tsSec) > 300` with `401 Unauthorized` (catching both stale replay and far-future clock skew).
3. **Atomic Idempotency & Monotonic State Machine:**
   - Extract deduplication key ONLY from authenticated/signed data (verified body `id` or signed `webhook-id`, NEVER unsigned headers like `X-GitHub-Delivery`).
   - Perform synchronous atomic claim (`processedIds.has(id)` → `processedIds.add(id)`) BEFORE any `await` (simulating `INSERT ... ON CONFLICT DO NOTHING`), eliminating TOCTOU races.
   - Reject state regressions using monotonic causal ordering (`created < paid < refunded`).
4. **PRNG Separation:**
   - Use deterministic seeded PRNG exclusively for chaos scheduling, permutations, jitter, and fuzz data.
   - Use `crypto.randomBytes` / `crypto.randomUUID` for run IDs or any security-sensitive tokens.
5. **Sandbox Isolation:**
   - All embedded `/sandbox/*` targets (Vulnerable Receiver, Hardened Receiver, and the 8 isolated single-bug fault targets) MUST remain strictly in-memory (bounded to max `1,000` stored events with `/reset` support), perform zero filesystem/shell/outbound network calls, and never be exposed outside loopback by default.

---

## 4. Security Verification Checklist (`SEC-01` – `SEC-12`)

Every item below MUST have an automated test (unit, integration, or Playwright E2E) passing before release.

| ID | Invariant | Owner | Automated Verification Requirement |
|---|---|---|---|
| **SEC-01** | **Loopback-Only Bind & Target Default** | Backend / QA | Server binds `127.0.0.1` (default port `4040`) by default. `POST /api/runs` with `targetUrl: "https://example.com/hook"` or `stateProbeUrl: "http://10.0.0.5/state"` returns `403` (`SSRF_BLOCKED`) when `--allow-remote` is unset. |
| **SEC-02** | **Cloud Metadata, IPv6-Mapped & DNS-Pinning SSRF Block** | Backend / QA | Even with `HOOKANVIL_ALLOW_REMOTE=1`, targets resolving to `169.254.169.254`, `169.254.170.2`, `[::ffff:169.254.169.254]`, `[fd00:ec2::254]`, `metadata.google.internal`, `0.0.0.0`, `fe80::1`, or non-`http(s)` schemes (`file://`, `gopher://`) are blocked. Mocked DNS rebinding test proves validated IP is pinned at socket connect. |
| **SEC-03** | **No Automatic HTTP Redirects** | Backend / QA | Local mock target returning `302 Found` with `Location: http://169.254.169.254/latest/meta-data/` or `Location: http://127.0.0.1:<trapPort>` triggers **0 requests** to the redirect target; delivery records HTTP `302` and `Location`. |
| **SEC-04** | **DNS Rebinding / `Host` Header Allowlist** | Backend / QA | Requests to `/api/runs`, `/inbox/test`, `/sandbox/hardened`, and `/` with `Host: evil.attacker.test:4040` return `403 Forbidden` (`INVALID_HOST`). |
| **SEC-05** | **Strict CORS, Origin Check & Security Headers** | Backend / QA | Cross-origin `POST /api/runs` with `Origin: https://evil.example` returns `403` and no `Access-Control-Allow-Origin` header. Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy` containing `frame-ancestors 'none'`. |
| **SEC-06** | **Zero Plaintext Secret Persistence & Redacted Exports** | Backend / QA | Run campaign with `whsec_secret_do_not_leak_9999` and `Authorization: Bearer tok_secret_8888`. Assert raw strings appear **0 times** in SQLite DB bytes/queries, `GET /api/runs/:id`, SSE stream events, server logs, and CLI JUnit XML; verify DB stores `sha256:...` fingerprint and `whsec_***9999`. |
| **SEC-07** | **Safe, Shell-Escaped `curl` Reproducers** | Backend / Frontend / QA | Generated `curl` snippet contains no plaintext signing secret or auth token (`$WEBHOOK_SECRET` / `[REDACTED]` placeholder used) AND safely single-quote escapes hostile inbox payloads containing `$(id)`, `` `whoami` ``, `' ; echo pwned #`, and NUL bytes. |
| **SEC-08** | **Stored XSS Prevention (Inbox & Target Responses)** | Frontend / QA | Send `<script>window.__xss=1</script><img src=x onerror="window.__xss=2">` in `/inbox/xss_check` headers & body and return HTML XSS from a mock target. Open Web UI in browser (Playwright): assert `window.__xss === undefined` and static grep verifies zero `dangerouslySetInnerHTML` in `packages/web`. |
| **SEC-09** | **Prototype Pollution Resistance** | Backend / QA | Pass `{"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}}}` into inbox capture, campaign payload fuzzer, and state-probe JSON response. Assert `({}).polluted === undefined`. |
| **SEC-10** | **CRLF Header Injection & Channel Validation** | Backend / QA | Campaign custom header with `X-Test: a\r\nX-Smuggled: b`, NUL byte, invalid name, or `Host`/`Content-Length` override returns `400`. `POST /inbox/..%2fetc` or `/inbox/bad<name>` returns `400`. |
| **SEC-11** | **Resource Exhaustion Caps & Ring-Buffer Eviction** | Backend / QA | Assert rejection/capping for: `concurrency: 101` (`400`), campaign payload `> 1 MiB` (`413`), `/inbox/cap` body `> 512 KiB` (`413`), target response `> 256 KiB` (truncated cleanly), hung target (aborted at timeout), and `550` inbox captures (DB row count capped at `<= 500`). |
| **SEC-12** | **Timing-Safe Crypto & Hardened Sandbox Invariants** | Backend / QA | Code review + unit tests verify Hardened Sandbox uses `crypto.timingSafeEqual` with length check over raw wire bytes, rejects malformed/short/wrong/expired signatures with `401` (never `500`), enforces `±300s` replay window, survives 50-way concurrent duplicate burst with exact-once state, and passes 100% of Hookanvil's 6-pillar campaign. |
