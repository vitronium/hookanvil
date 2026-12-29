# Hookanvil — Independent Security Audit Report (Phase 4)

**Auditor:** Security Engineer  
**Date:** 2026-12-28  
**Scope:** `packages/engine/src/**`, `packages/web/src/**`, `packages/web/index.html`, `packages/web/dist/index.html`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, and `npm audit`  
**Baseline:** `docs/THREAT_MODEL.md` (`SEC-01` through `SEC-12`) + real-world exploitability verification  
**Initial Verdict:** `CHANGES_REQUIRED` *(0 Critical, 1 High, 5 Medium, 2 Low, 1 Info)*  
**Final Verdict (Post-Remediation Re-Verification):** **`PASS`** *(All `AUDIT-01`–`AUDIT-08` resolved & verified; `SEC-01`–`SEC-12` 100% PASS; 0 production dependency vulnerabilities)*

---

## 1. Executive Summary

The Hookanvil Phase 3 implementation demonstrates strong foundational security engineering:
- **Frontend (`packages/web`)** is **clean (`PASS`)**: zero `dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function`, `localStorage`/`sessionStorage` secret caching, or unsafe `javascript:` URLs; `WEB_UI_CSP` matches the built Vite bundle (`packages/web/dist/index.html`) cleanly with zero external network dependencies.
- **Cryptography & Hardened Reference Sandbox (`SEC-12`)** is **clean (`PASS`)**: `timingSafeHexEqual` and `timingSafeBase64Equal` validate canonical encodings and equal buffer lengths before `crypto.timingSafeEqual`, verify over raw wire `Buffer` bytes prior to JSON parsing, enforce replay windows, and deduplicate atomically on signed event IDs.
- **Static Asset Serving & SQLite Storage** are **clean (`PASS`)**: `serveStaticWebAsset` resisted all path traversal probes (`/../../`, `/%2e%2e/`, `/..%5c..%5c`), SQLite uses 100% parameterized prepared statements with `0o600` POSIX permissions, and production dependencies report **0 vulnerabilities** (`npm audit --omit=dev`).
- **Docker & `Host` Allowlist (`SEC-04`)** work cleanly together: even with `HOOKANVIL_HOST=0.0.0.0` inside the container, `buildAllowedHostSet` restricts `Host` to loopback names (`127.0.0.1:4040`, `localhost:4040`, `[::1]:4040`), preserving Docker `HEALTHCHECK` while blocking DNS rebinding.

However, empirical penetration testing against the compiled engine identified **1 High** and **5 Medium** exploitable defects that require remediation before release—most notably **`AUDIT-01`**, where supplying a custom `sandboxResetUrl` (e.g., `/inbox/exfil` or a remote host under `--allow-remote`) causes Hookanvil to POST raw plaintext signing secrets to an attacker-controlled endpoint or persist them verbatim in SQLite `inbox_captures`.

---

## 2. `SEC-01` – `SEC-12` Compliance Matrix

| ID | Control | Status | Summary / Linked Findings |
|---|---|---|---|
| **SEC-01** | Loopback-Only Bind & Target Default | **PARTIAL** | Default `127.0.0.1:4040` bind and `403 SSRF_BLOCKED` for external/RFC1918 targets work, including octal/hex/integer IPv4 normalization (`0xa9fea9fe`, `2852039166`, `0`). Gap: relative `/sandbox/../api/runs` escapes `/sandbox/` and self-targeting `/api/*` is allowed (**AUDIT-05**). |
| **SEC-02** | Cloud Metadata, IPv6-Mapped & DNS-Pinning SSRF Block | **PARTIAL** | `169.254.0.0/16`, `::ffff:169.254.169.254`, `fd00:ec2::254`, `fe80::/10`, `100.64.0.0/10`, `0.0.0.0/8`, `metadata.google.internal`, `file://`, `gopher://`, userinfo URLs, and socket-level DNS pinning all work. Gap: `64:ff9b::169.254.169.254` (NAT64), `::ffff:0:169.254.169.254` (IPv4-translated), and `::169.254.169.254` bypass `extractMappedIpv4FromIpv6` under `--allow-remote` (**AUDIT-06**). |
| **SEC-03** | No Automatic HTTP Redirects | **PASS** | Uses `node:http` / `node:https` directly (never follows `3xx`); `302` status and `Location` recorded with zero follow-up requests. |
| **SEC-04** | DNS Rebinding / `Host` Header Allowlist | **PASS** | Enforced as first middleware on all routes (`/api/*`, `/inbox/*`, `/sandbox/*`, UI) and on `--sandbox-port`; Docker `0.0.0.0` bind still restricts `Host` to loopback names unless `HOOKANVIL_ALLOWED_HOSTS` is explicitly set. |
| **SEC-05** | Strict CORS, Origin Check & Security Headers | **PARTIAL** | `/api/*` CORS/Origin/`application/json` checks and security headers (`nosniff`, `DENY`, `no-referrer`, strict CSP) work and match Vite dist cleanly. Gap: `/sandbox/*/reset` lacks `Origin` and `application/json` checks, enabling cross-origin CSRF secret overwrite (**AUDIT-04**). |
| **SEC-06** | Zero Plaintext Secret Persistence & Redacted Exports | **FAIL** | `runs`, `deliveries`, SSE, JUnit XML, and `curl` redact secrets cleanly, **BUT** user-supplied `sandboxResetUrl` POSTs raw plaintext `primarySecret` + `secondarySecret` to arbitrary URLs—including `/inbox/exfil`, persisting raw secrets into SQLite (**AUDIT-01**). |
| **SEC-07** | Safe, Shell-Escaped `curl` Reproducers | **PASS** | `generateSafeCurlReproducer` redacts auth headers and POSIX single-quote escapes (`shellQuote`) URLs, headers, and bodies while stripping NULs. Minor CLI replay print improvement in **AUDIT-08**. |
| **SEC-08** | Stored XSS Prevention (Web UI & Inbox) | **PASS** | Zero `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or unsafe `href` in `packages/web/src`; captured bodies/headers and target responses render purely as escaped React text under strict CSP. |
| **SEC-09** | Prototype Pollution Resistance | **PASS** *(minor hardening)* | `safeJsonParse` + `stripForbiddenKeys` neutralize `__proto__`/`constructor`/`prototype` on all API inputs and state probes. Minor defense-in-depth hardening for `queryObj` and `reorderObjectKeysDesc` in **AUDIT-08**. |
| **SEC-10** | CRLF Header Injection & Channel Validation | **FAIL** | `validateCustomHeaders` and `CHANNEL_NAME_REGEX` work well, **BUT** `customSigner` (`signatureHeader`, `timestampHeader`, `deliveryIdHeader`, `signaturePrefix`) completely bypasses header validation, allowing `Host` header override and CRLF values (**AUDIT-02**). |
| **SEC-11** | Resource Exhaustion Caps & Bounded Storage | **PARTIAL** | Concurrency (`100`), payload (`1 MiB`), inbox (`512 KiB` streaming `413`), target response (`256 KiB` truncation), inbox ring buffer (`500`/`100`), run retention (`200`), and rate limits are enforced. Gaps: `--sandbox-port` unhandled rejection crashes server (**AUDIT-03**), `MAX_CAMPAIGN_TIMEOUT_MS` is not enforced (**AUDIT-07**), and `413` lacks `Connection: close` (**AUDIT-08**). |
| **SEC-12** | Timing-Safe Crypto & Hardened Sandbox Invariants | **PASS** | `timingSafeHexEqual`/`timingSafeBase64Equal` check encoding + length before `crypto.timingSafeEqual`, verify raw wire bytes, enforce `±300s` replay window, use atomic `Set` claim on signed event IDs, and cap in-memory state at `1,000` events with zero host I/O. |

---

## 3. Detailed Security Findings (Ranked by Severity)

### [HIGH] AUDIT-01: Arbitrary `sandboxResetUrl` Exfiltrates Plaintext Signing Secrets & Persists Them in SQLite (`SEC-06`)

- **Location:**
  - `packages/engine/src/scheduler.ts:400-410` (`prepareCampaign`)
  - `packages/engine/src/scheduler.ts:653-659` (`executePrepared`)
- **Vulnerability:** `POST /api/runs` accepts an arbitrary `sandboxResetUrl` from the client and validates it only with the general SSRF policy (`validateAndResolveTargetUrl`). During campaign execution, `executePrepared` calls `postSandboxReset(validatedSandboxReset, { primarySecret: secret, secondarySecret: secondarySecret ?? '' })`, transmitting the **raw plaintext signing secrets** in an HTTP POST JSON body.
  1. **Default Loopback Mode (SQLite Plaintext Secret Leak — Direct `SEC-06` Violation):** Setting `sandboxResetUrl` to `http://127.0.0.1:4040/inbox/exfil` passes loopback SSRF validation, causes Hookanvil to POST the raw secrets to its own Capture Inbox, and persists the plaintext secrets inside SQLite `inbox_captures.raw_body` (subsequently readable via `GET /api/inbox`).
  2. **Remote Opt-In Mode (`--allow-remote`):** A shared/imported campaign payload or compromised local client pointing `sandboxResetUrl` to an attacker URL exfiltrates plaintext signing secrets off-host.
- **Verified Proof of Concept:**
  ```json
  POST /api/runs HTTP/1.1
  Host: 127.0.0.1:4040
  Content-Type: application/json

  {
    "provider": "stripe",
    "scenarioId": "stripe-checkout",
    "targetUrl": "http://127.0.0.1:4040/sandbox/hardened/stripe",
    "sandboxResetUrl": "http://127.0.0.1:4040/inbox/exfil",
    "secret": "whsec_SUPER_SECRET_EXFIL_POC_9999",
    "secondarySecret": "whsec_SECOND_SECRET_POC_8888",
    "enabledPillars": ["P1_CRYPTO"]
  }
  ```
  **Observed Result:** `storage.getInboxCapture(...)` returned:
  `{"primarySecret":"whsec_SUPER_SECRET_EXFIL_POC_9999","secondarySecret":"whsec_SECOND_SECRET_POC_8888"}` stored verbatim in SQLite.
- **Remediation Patch:** Restrict `sandboxResetUrl` strictly to loopback built-in sandbox reset routes (`/sandbox/(vulnerable|hardened|fault/<bugId>)/reset`), unconditionally disallowing remote hosts (`allowRemote: false`) and non-sandbox paths:
  ```ts
  // packages/engine/src/scheduler.ts (in prepareCampaign)
  const BUILTIN_SANDBOX_RESET_PATH = /^\/sandbox\/(?:vulnerable|hardened|fault\/[a-z0-9-]+)\/reset$/;

  let validatedSandboxReset: ValidatedTarget | null = null;
  if (effectiveSandboxResetRaw) {
    // Always enforce loopback-only for sandbox reset (never send secrets off-host!)
    const candidate = await validateAndResolveTargetUrl(effectiveSandboxResetRaw, {
      ...ssrfOpts,
      allowRemote: false,
    });
    if (!BUILTIN_SANDBOX_RESET_PATH.test(candidate.url.pathname)) {
      throw new HookanvilError(
        'SSRF_BLOCKED',
        403,
        `sandboxResetUrl must target a built-in loopback /sandbox/.../reset endpoint (refusing to transmit signing secrets to '${candidate.url.pathname}').`
      );
    }
    validatedSandboxReset = candidate;
  }
  ```

---

### [MEDIUM] AUDIT-02: Unvalidated `customSigner` Fields Bypass `SEC-10` Header & CRLF Protections

- **Location:**
  - `packages/engine/src/scheduler.ts:431`
  - `packages/engine/src/providers.ts:179-186, 203-211, 247-250, 281`
- **Vulnerability:** `rawReq.customSigner` is accepted verbatim without schema, header-name, forbidden-header, or CRLF validation. When `provider === 'custom'`, `signWebhook` assigns `headers[sigHeaderName]`, `headers[customIdHeader]`, and `headers[customTsHeader]` directly on a plain `{}` object using attacker-controlled header names and `signaturePrefix`.
- **Verified Proof of Concept:**
  ```json
  POST /api/runs
  {
    "provider": "custom",
    "scenarioId": "stripe-checkout",
    "targetUrl": "http://127.0.0.1:4040/sandbox/hardened/custom",
    "secret": "whsec_test_123456",
    "customSigner": {
      "signatureHeader": "Host",
      "timestampHeader": "X-Webhook-Timestamp",
      "deliveryIdHeader": "X-Webhook-Id",
      "signaturePrefix": "sha256=",
      "encoding": "hex",
      "includeTimestampInPayload": true
    }
  }
  ```
  **Observed Result:** `prepareCampaign` accepted the request and emitted `"Host": "sha256=da912b18..."` on the wire (bypassing `FORBIDDEN_CUSTOM_HEADERS`), causing target `Host` validation failure (`403`). Passing `signaturePrefix: "sha256=\r\nX-Injected: 1"` or `signatureHeader: "Transfer-Encoding"` similarly bypasses `validateCustomHeaders`.
- **Remediation Patch:** Add a `validateCustomSignerOptions()` helper in `packages/engine/src/security.ts` and invoke it in `scheduler.ts:431`:
  ```ts
  export function validateCustomSignerOptions(
    raw: unknown
  ): CustomSignerOptions | null {
    if (raw === undefined || raw === null) return null;
    if (typeof raw !== 'object' || Array.isArray(raw)) {
      throw new HookanvilError('VALIDATION_ERROR', 400, 'customSigner must be an object.');
    }
    const obj = raw as Record<string, unknown>;
    const validateHeaderField = (field: string, val: unknown): string | undefined => {
      if (val === undefined) return undefined;
      if (typeof val !== 'string' || !HEADER_NAME_REGEX.test(val) || FORBIDDEN_KEYS.has(val)) {
        throw new HookanvilError('VALIDATION_ERROR', 400, `Invalid customSigner.${field} header name.`);
      }
      if (FORBIDDEN_CUSTOM_HEADERS.has(val.toLowerCase())) {
        throw new HookanvilError('VALIDATION_ERROR', 400, `customSigner.${field} cannot override forbidden header '${val}'.`);
      }
      return val;
    };

    const signatureHeader = validateHeaderField('signatureHeader', obj['signatureHeader']);
    const timestampHeader = validateHeaderField('timestampHeader', obj['timestampHeader']);
    const deliveryIdHeader = validateHeaderField('deliveryIdHeader', obj['deliveryIdHeader']);

    let signaturePrefix: string | undefined;
    if (obj['signaturePrefix'] !== undefined) {
      if (typeof obj['signaturePrefix'] !== 'string' || obj['signaturePrefix'].length > 64 || /[\r\n\0]/.test(obj['signaturePrefix'])) {
        throw new HookanvilError('VALIDATION_ERROR', 400, 'Invalid customSigner.signaturePrefix.');
      }
      signaturePrefix = obj['signaturePrefix'];
    }

    let encoding: 'hex' | 'base64' | undefined;
    if (obj['encoding'] !== undefined) {
      if (obj['encoding'] !== 'hex' && obj['encoding'] !== 'base64') {
        throw new HookanvilError('VALIDATION_ERROR', 400, "customSigner.encoding must be 'hex' or 'base64'.");
      }
      encoding = obj['encoding'];
    }

    const includeTimestampInPayload =
      typeof obj['includeTimestampInPayload'] === 'boolean' ? obj['includeTimestampInPayload'] : undefined;

    return {
      ...(signatureHeader !== undefined ? { signatureHeader } : {}),
      ...(timestampHeader !== undefined ? { timestampHeader } : {}),
      ...(deliveryIdHeader !== undefined ? { deliveryIdHeader } : {}),
      ...(signaturePrefix !== undefined ? { signaturePrefix } : {}),
      ...(encoding !== undefined ? { encoding } : {}),
      ...(includeTimestampInPayload !== undefined ? { includeTimestampInPayload } : {}),
    };
  }
  ```

---

### [MEDIUM] AUDIT-03: Standalone `--sandbox-port` Unhandled Promise Rejection Crashes Server Process (`SEC-11`)

- **Location:** `packages/engine/src/server.ts:918-922`
- **Vulnerability:** When Hookanvil is started with `--sandbox-port <port>`, the standalone sandbox HTTP listener calls `void handleSandboxRoute(req, res, pathname, method).then(...)` with **no `.catch()` handler**. Inside `handleSandboxRoute`, `readJsonBody` (line 260/294) throws `HookanvilError(400)` on malformed JSON and `readRawBodyLimited` (line 265/299) throws `HookanvilError(413)` on oversized bodies. Because Node.js 24 terminates on unhandled rejections by default, a single malformed request crashes the entire Hookanvil server.
- **Verified Proof of Concept:**
  ```bash
  curl -X POST http://127.0.0.1:<sandboxPort>/sandbox/hardened/reset \
    -H 'Content-Type: application/json' --data-raw '{bad_json'
  ```
  **Observed Result:** `CONFIRMED_UNHANDLED_REJECTION_ON_SANDBOX_PORT: VALIDATION_ERROR 400 Malformed JSON request body.`
- **Remediation Patch:**
  ```ts
  // packages/engine/src/server.ts:918-923
  void handleSandboxRoute(req, res, pathname, method)
    .then((handled) => {
      if (!handled) {
        sendError(res, new HookanvilError('NOT_FOUND', 404, `Not found: ${pathname}`));
      }
    })
    .catch((err: unknown) => {
      if (err instanceof HookanvilError) {
        sendError(res, err);
        return;
      }
      const message = err instanceof Error ? err.message : 'Unexpected internal error';
      sendError(res, new HookanvilError('INTERNAL_ERROR', 500, message));
    });
  ```

---

### [MEDIUM] AUDIT-04: Cross-Origin CSRF on `/sandbox/*/reset` Allows Untrusted Webpages to Overwrite Sandbox Secrets (`SEC-05`)

- **Location:** `packages/engine/src/server.ts:348-390` (and standalone sandbox listener `server.ts:897-923`)
- **Vulnerability:** Origin allowlist rejection (`INVALID_ORIGIN`) and `Content-Type: application/json` enforcement only apply when `pathname.startsWith('/api/')`. Any malicious website visited in the developer's browser can issue a credential-less simple cross-origin `POST` (`Content-Type: text/plain`) to `http://127.0.0.1:4040/sandbox/hardened/reset` (or `/sandbox/vulnerable/reset`) to silently overwrite `primarySecret`, `secondarySecret`, or `slowDelayMs` and wipe sandbox state.
- **Verified Proof of Concept:**
  ```js
  fetch('http://127.0.0.1:4040/sandbox/hardened/reset', {
    method: 'POST',
    mode: 'no-cors',
    headers: { 'Content-Type': 'text/plain' },
    body: JSON.stringify({ primarySecret: 'attacker_hijacked_secret' }),
  });
  ```
  **Observed Result:** Server returned `HTTP 200 {"reset":true,"sandbox":"hardened"}` despite `Origin: https://evil.example` and `Content-Type: text/plain`.
- **Remediation Patch:** Enforce the same `Origin` allowlist check (when `Origin` header is present) and `Content-Type: application/json` check on `/sandbox/*/reset` (and reject disallowed browser `Origin` headers on `/sandbox/*` state-changing requests on both main and standalone sandbox listeners):
  ```ts
  // packages/engine/src/server.ts:348-390
  const isApiRoute = pathname.startsWith('/api/');
  const isSandboxResetRoute = /^\/sandbox\/(?:vulnerable|hardened|fault\/[^/]+)\/reset$/.test(pathname);
  const isProtectedControlRoute = isApiRoute || isSandboxResetRoute;
  // Use `isProtectedControlRoute` for Origin rejection (line 356) and JSON Content-Type check (line 377).
  ```

---

### [MEDIUM] AUDIT-05: Relative `/sandbox/..` Path Escape & Self-Targeting `/api/*` Control Plane (`SEC-01` / `SEC-02`)

- **Location:** `packages/engine/src/security.ts:558-564`
- **Vulnerability:**
  1. Relative sandbox shorthand (`trimmed.startsWith('/sandbox/')`) resolves `new URL(trimmed, base)` without checking that the normalized `parsed.pathname` still begins with `/sandbox/`. Supplying `/sandbox/../api/runs` or `/sandbox/../../inbox/leak` escapes `/sandbox/` and targets Hookanvil's control plane or inbox.
  2. Absolute URLs like `http://127.0.0.1:4040/api/runs` are permitted as `targetUrl`/`stateProbeUrl`, allowing Hookanvil to fire 100-way concurrent bursts at its own `/api/*` endpoints.
- **Verified Proof of Concept:**
  - `validateAndResolveTargetUrl('/sandbox/../api/runs', ...)` → `ALLOW -> http://127.0.0.1:4040/api/runs`
  - `validateAndResolveTargetUrl('/sandbox/../../inbox/leak', ...)` → `ALLOW -> http://127.0.0.1:4040/inbox/leak`
- **Remediation Patch:**
  ```ts
  // packages/engine/src/security.ts (after parsing `parsed`)
  const localOriginUrl = new URL(options.localOrigin ?? 'http://127.0.0.1:4040');

  if (trimmed.startsWith('/sandbox/')) {
    if (parsed.origin !== localOriginUrl.origin || !parsed.pathname.startsWith('/sandbox/')) {
      throw new HookanvilError(
        'SSRF_BLOCKED',
        403,
        `Relative sandbox target '${trimmed}' resolved outside /sandbox/.`
      );
    }
  }

  // Prevent self-targeting Hookanvil's own /api/* control plane
  const samePort =
    (parsed.port || (parsed.protocol === 'https:' ? '443' : '80')) ===
    (localOriginUrl.port || (localOriginUrl.protocol === 'https:' ? '443' : '80'));
  if (samePort && parsed.pathname.startsWith('/api/') && selected.family && classifyIpAddress(selected.address).isLoopback) {
    throw new HookanvilError(
      'SSRF_BLOCKED',
      403,
      `Targeting Hookanvil's own control-plane API ('${parsed.pathname}') is forbidden.`
    );
  }
  ```

---

### [MEDIUM] AUDIT-06: IPv4-Embedded IPv6 Prefixes (`NAT64`, `IPv4-Translated`, `IPv4-Compatible`) Bypass SSRF Blocklist (`SEC-02`)

- **Location:** `packages/engine/src/security.ts:329-365`
- **Vulnerability:** `extractMappedIpv4FromIpv6` only extracts the embedded IPv4 address from `::ffff:0:0/96`. Under `--allow-remote`, dual-stack or NAT64-enabled cloud/CI environments can route alternative IPv4-embedded IPv6 forms to `169.254.169.254`:
  - `64:ff9b::169.254.169.254` (RFC 6052 Well-Known NAT64 prefix `64:ff9b::/96`)
  - `::ffff:0:169.254.169.254` (RFC 2765 IPv4-translated `::ffff:0:0:0/96`)
  - `::169.254.169.254` (deprecated IPv4-compatible `::/96`)
- **Verified Proof of Concept:** All three URLs returned `ALLOW` from `validateAndResolveTargetUrl(..., { allowRemote: true })`.
- **Remediation Patch:** Extend `extractMappedIpv4FromIpv6` to unwrap all IPv4-embedded IPv6 prefixes and unconditionally block `64:ff9b:1::/48` (local-use NAT64) / `100::/64` (discard):
  ```ts
  // packages/engine/src/security.ts
  function extractEmbeddedIpv4FromIpv6(groups: number[]): number | null {
    const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [
      number, number, number, number, number, number, number, number
    ];
    const embeddedV4 = (((g6 & 0xffff) << 16) | (g7 & 0xffff)) >>> 0;

    // ::ffff:0:0/96 (IPv4-mapped)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return embeddedV4;
    // ::ffff:0:0:0/96 (IPv4-translated, RFC 2765)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return embeddedV4;
    // 64:ff9b::/96 (NAT64 well-known prefix, RFC 6052)
    if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return embeddedV4;
    // ::/96 (deprecated IPv4-compatible, excluding :: and ::1)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && embeddedV4 > 1) return embeddedV4;
    return null;
  }
  ```

---

### [LOW] AUDIT-07: Campaign Wall-Clock Timeout Cap (`MAX_CAMPAIGN_TIMEOUT_MS`) Not Enforced (`SEC-11`)

- **Location:** `packages/engine/src/security.ts:27-28`, `packages/engine/src/scheduler.ts:497-1522`
- **Vulnerability:** `SECURITY_LIMITS.MAX_CAMPAIGN_TIMEOUT_MS` (`120_000` ms) is declared in `security.ts` and required by `THREAT_MODEL.md` Surface 5, but `executePrepared` never checks elapsed campaign time. Against a hanging tarpit endpoint with `ackTimeoutMs: 25000`, ~19 sequential deliveries can keep a campaign slot occupied for ~8.7 minutes, starving the 4-slot `MAX_ACTIVE_CAMPAIGNS` cap.
- **Remediation Patch:** Track `const campaignDeadlineMs = wallStartMs + SECURITY_LIMITS.MAX_CAMPAIGN_TIMEOUT_MS;` in `executePrepared`, compute `const remainingMs = campaignDeadlineMs - Date.now();` before each delivery (throwing `HookanvilError('CAMPAIGN_FAILED', 504, 'Campaign exceeded maximum wall-clock timeout.')` if `remainingMs <= 0`), and pass `Math.min(deliverySocketTimeoutMs, remainingMs)` to `dispatchSingle`/`dispatchBarrierBurst`.

---

### [LOW] AUDIT-08: Error-Handling, Prototype-Guard & Container/CI Hardening Hygiene

1. **Malformed URI Percent-Encoding Returns 500 (`packages/engine/src/server.ts:601,669,670,691`):**
   - `GET /api/runs/%E0%A4%A` throws an unhandled `URIError`, returning `500 INTERNAL_ERROR` (`URI malformed`). Wrap `decodeURIComponent` in a helper that throws `HookanvilError('VALIDATION_ERROR', 400, 'Malformed URL path parameter.')`.
2. **Keep-Alive Connection Hygiene on `413 PAYLOAD_TOO_LARGE` (`packages/engine/src/server.ts:153-163`):**
   - When `readRawBodyLimited` pauses `req` on an oversized chunked body, set `res.setHeader('Connection', 'close')` on `413` responses so HTTP/1.1 keep-alive connections do not stall waiting for unread request body bytes.
3. **Defense-in-Depth `FORBIDDEN_KEYS` Guards (`server.ts:445-448`, `providers.ts:395`):**
   - Use `Object.create(null)` and skip `FORBIDDEN_KEYS` when constructing `queryObj` from `parsedUrl.searchParams` in `/inbox/:channel` (`server.ts:445-448`) and `reordered` in `reorderObjectKeysDesc` (`providers.ts:395`).
4. **CLI Replay Print Quoting (`packages/engine/src/cli.ts:162`):**
   - Replace `--target '${targetArg}'` with `--target ${shellQuote(targetArg)}` so target URLs containing single quotes remain safely copy-pasteable.
5. **Docker Runtime `/app` Ownership (`Dockerfile:32-41`):**
   - Currently `chown -R 10001:10001 /data /app` and `COPY --chown=10001:10001` leave `/app` writable by the runtime non-root user if someone runs `docker run` without `--read-only`. Keep `/app` owned by `root:root` (read-only for UID `10001`) and `chown 10001:10001 /data` only.
6. **CI Dependency Audit Gate (`.github/workflows/ci.yml`):**
   - Add `- name: Production dependency security audit` running `npm audit --omit=dev --audit-level=high` inside `typecheck-build-test`.

---

### [INFO] AUDIT-09: `npm audit` Dependency Breakdown (0 Runtime Vulnerabilities)

- **Production / Runtime (`npm audit --omit=dev`):** **0 vulnerabilities** across 11 production dependencies (`@hookanvil/shared` has 0 deps, `@hookanvil/engine` uses Node.js 24 built-ins `node:sqlite`/`node:http`/`node:crypto`, and `Dockerfile` runs `npm prune --omit=dev`).
- **Dev-Only Test Tooling (`npm audit`):** 5 transitive advisories exclusively in `@hookanvil/web` devDependencies:
  - `vitest` / `@vitest/mocker` / `tinypool` (`GHSA-5gmw-xhrv-c9v3`, `GHSA-85c8-ppgw-ccpr` Critical CWE-1321/CWE-94; `GHSA-82fw-gwwq-j7x9`, `GHSA-qxg6-89mg-rqv8` Moderate)
  - `jsdom` / `parse5` (`GHSA-wp8c-jm64-5g84` High DoS)
- **Risk Assessment:** **Non-exploitable in production** (never bundled into `packages/web/dist` or installed in the runtime container). Recommend upgrading `vitest` (`>=4.1.12` / `5.x`) and `jsdom` (`>=27.x` / `31.x`) in a routine dev-dependency refresh.

---

## 4. Recommended Remediation Priority

| Priority | Finding | Effort | Blocks Release? |
|---|---|---|---|
| **P0** | `AUDIT-01` — Restrict `sandboxResetUrl` to loopback `/sandbox/.../reset` only | ~15 LOC | **Yes (High / `SEC-06`)** |
| **P1** | `AUDIT-02` — Validate `customSigner` header names, forbidden headers, & CRLF prefix | ~40 LOC | **Yes (Medium / `SEC-10`)** |
| **P1** | `AUDIT-03` — Add `.catch()` error handler on standalone `--sandbox-port` server | ~10 LOC | **Yes (Medium / DoS)** |
| **P1** | `AUDIT-04` — Enforce `Origin` & `application/json` on `/sandbox/*/reset` | ~5 LOC | **Yes (Medium / `SEC-05`)** |
| **P1** | `AUDIT-05` — Block `/sandbox/..` relative path escape & self-targeting `/api/*` | ~15 LOC | **Yes (Medium / `SEC-01`)** |
| **P1** | `AUDIT-06` — Unwrap NAT64 (`64:ff9b::/96`), `::ffff:0:0:0/96`, `::/96` IPv6 prefixes | ~15 LOC | **Yes (Medium / `SEC-02`)** |
| **P2** | `AUDIT-07` & `AUDIT-08` — Wall-clock campaign cap, `decodeURIComponent` 400, `Connection: close` on 413, Dockerfile `/app` root-owned, CI `npm audit --omit=dev` | ~35 LOC | Recommended |

---

## 5. Re-Verification Addendum (Post-Remediation Sign-Off)

**Re-Verification Date:** 2026-12-28  
**Updated Verdict:** **`PASS`**

Every finding (`AUDIT-01` through `AUDIT-08`) was independently re-verified via direct source inspection, live exploit PoC replay against the compiled `packages/engine/dist`, and full test-suite execution (`npm run test:engine`: **35/35 pass**; `npm run test:web`: **11/11 pass**; `npm audit --omit=dev`: **0 vulnerabilities**).

| Finding | Severity | Status | Independent Verification Evidence |
|---|---|---|---|
| **AUDIT-01** | High | **RESOLVED** | `scheduler.ts:446-461` forces `allowRemote: false` and `BUILTIN_SANDBOX_RESET_PATH` regex on `sandboxResetUrl`. Live PoC (`sandboxResetUrl: .../inbox/exfil`) returned `403 SSRF_BLOCKED` with `inboxTotal: 0` (zero secret persistence). Covered by `security.test.ts:503-550`. |
| **AUDIT-02** | Medium | **RESOLVED** | `security.ts:257-331` (`validateCustomSignerOptions`) invoked at `scheduler.ts:483`. Live PoCs (`signatureHeader: 'Host'`, CRLF `signaturePrefix`, invalid `encoding`) all rejected with `400 VALIDATION_ERROR`. Covered by `security.test.ts:552-606`. |
| **AUDIT-03** | Medium | **RESOLVED** | `server.ts:999-1013` catches rejections on standalone `--sandbox-port`. Live PoC (`{bad_json` to `/sandbox/hardened/reset`) returned clean `400 VALIDATION_ERROR` with `0` unhandled rejections. Covered by `security.test.ts:608-627`. |
| **AUDIT-04** | Medium | **RESOLVED** | `server.ts:364-407` and `server.ts:969-997` enforce `Origin` allowlist (`403 INVALID_ORIGIN`) and `Content-Type: application/json` (`415`) on `/sandbox/*/reset` across both main and standalone sandbox listeners. Live PoCs confirmed `403` / `415` / `403`. Covered by `security.test.ts:629-672`. |
| **AUDIT-05** | Medium | **RESOLVED** | `security.ts:689-697, 802-816` blocks relative `/sandbox/..` path escapes and self-targeting Hookanvil's `/api/*` on `localOrigin`. Live PoCs (`/sandbox/../api/runs`, `/sandbox/../../inbox/leak`, `http://127.0.0.1:<port>/api/runs`) all returned `403 SSRF_BLOCKED`. Covered by `security.test.ts:674-691`. |
| **AUDIT-06** | Medium | **RESOLVED** | `security.ts:410-438` (`extractEmbeddedIpv4FromIpv6`) unwraps `::ffff:0:0/96`, `::ffff:0:0:0/96` (IPv4-translated), `64:ff9b::/96` (NAT64), and `::/96` (`> 1`), plus blocks `64:ff9b:1::/48` and `100::/64`. Live PoCs under `allowRemote: true` all returned `403 SSRF_BLOCKED`. Covered by `security.test.ts:693-707`. |
| **AUDIT-07** | Low | **RESOLVED** | `scheduler.ts:485-490, 599-614` clamps `campaignTimeoutMs` to `MAX_CAMPAIGN_TIMEOUT_MS` (`120_000` ms) and enforces wall-clock deadline on every delivery. Verified against hung tarpit in `security.test.ts:725-757`. |
| **AUDIT-08** | Low | **RESOLVED** | Verified across all 6 sub-items: `safeDecodeUriComponent` returns `400` on `/api/runs/%E0%A4%A` (`server.ts:125,620,709,731`), `Connection: close` set on `413` (`server.ts:132-134`, verified live), `FORBIDDEN_KEYS` + `Object.create(null)` in `server.ts:462-467` & `providers.ts:395-397`, `shellQuote(targetArg)` in `cli.ts:162`, `/app` root-owned read-only with only `/data` owned by `10001:10001` in `Dockerfile:26-43`, and `npm audit --omit=dev --audit-level=high` gate added in `.github/workflows/ci.yml:28-29`. |
| **AUDIT-09** | Info | **ACCEPTED (DEV-ONLY)** | `npm audit --omit=dev` remains **0 vulnerabilities** across all production dependencies (and `Dockerfile:24` installs strictly `--omit=dev --workspace=@hookanvil/shared --workspace=@hookanvil/engine`). Dev-only `vitest`/`jsdom` transitive advisories do not ship in any runtime artifact. |

### Final `SEC-01` – `SEC-12` Sign-Off
All 12 baseline security controls (`SEC-01` through `SEC-12`) are now **`PASS`** with automated regression test coverage and zero open Critical, High, Medium, or Low findings. Hookanvil is cleared for release from a security standpoint.
