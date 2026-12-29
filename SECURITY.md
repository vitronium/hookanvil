# Security Policy

## Local-First Security Model

**Hookanvil** is designed as a **local-first developer workbench and headless CI/CD verification gate**. It runs 100% locally with zero mandatory cloud dependencies, zero external telemetry, and zero outbound network calls beyond the webhook targets you explicitly test.

> **Important:** Hookanvil is built for single-user local development machines and isolated CI runners. **Do not expose the Hookanvil HTTP server or Capture Inbox directly to the public internet or untrusted multi-tenant networks.**

---

## Core Security Guarantees

### 1. Default Loopback-Only Networking & SSRF Protection
- **Local Bind Default:** The Hookanvil API and Web UI bind exclusively to `127.0.0.1:4040` by default (never `0.0.0.0` unless explicitly configured via `--host` / `HOOKANVIL_HOST`). In Docker (`docker-compose.yml`), the container runs as non-root UID `10001` and publishes ports strictly on `127.0.0.1:4040:4040`.
- **Loopback-Only Outbound Targeting:** By default, Hookanvil only sends webhook deliveries (`targetUrl`) and state probes (`stateProbeUrl`) to loopback addresses (`127.0.0.1`, `::1`, `localhost`).
- **Explicit Remote Opt-In:** Targeting non-loopback staging or LAN endpoints requires explicitly starting Hookanvil with `--allow-remote` or `HOOKANVIL_ALLOW_REMOTE=1`.
- **Unconditional Cloud Metadata Blocks:** Even when `--allow-remote` is enabled, Hookanvil permanently blocks cloud metadata and link-local ranges—including `169.254.0.0/16` (`169.254.169.254`, `169.254.170.2`), `100.64.0.0/10`, `0.0.0.0/8`, `fe80::/10`, `fd00:ec2::254`, IPv4-mapped IPv6 equivalents (`::ffff:169.254.169.254`), and `metadata.google.internal`—validates DNS before connecting with IP pinning, and **never automatically follows HTTP redirects** (`redirect: 'manual'`).

### 2. Browser & Localhost Control-Plane Hardening
- **DNS Rebinding Protection:** Every HTTP route enforces a strict `Host` header allowlist matching the configured loopback bind address and port.
- **Strict CORS & CSRF Defenses:** Wildcard `*` CORS is never enabled on `/api/*`. State-changing API calls validate `Origin` against the local UI origin and require `application/json`.
- **Browser Headers:** Responses enforce `Content-Security-Policy` (`frame-ancestors 'none'`, `object-src 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.

### 3. Secret Handling & Privacy
- **No Plaintext Signing Secrets at Rest:** Signing secrets (primary and rotated secondary) are held only in ephemeral process memory while executing a campaign. SQLite stores only a truncated SHA-256 fingerprint (`sha256:...`) and a masked label (e.g., `whsec_***abcd`).
- **Automatic Header Redaction:** Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token`, etc.) are automatically replaced with `[REDACTED]` before database persistence, SSE streaming, logging, or JUnit XML generation.
- **Safe `curl` Reproducers:** Generated `curl` snippets never include plaintext signing secrets or auth tokens by default (using `$WEBHOOK_SECRET` placeholders) and strictly POSIX single-quote escape all parameters to prevent shell injection.
- **CI Recommendation:** Pass secrets via environment variables (`HOOKANVIL_SECRET`, `HOOKANVIL_SECONDARY_SECRET`) or `--secret-file` rather than `--secret` command-line arguments so values do not appear in process listings or CI command echoes.

### 4. Untrusted Capture Inbox & Resource Bounds
- All wire payloads captured on `/inbox/:channel` and responses returned by webhook targets are treated as untrusted text (never rendered as active HTML/JS) and parsed with prototype-pollution guards.
- Hard caps are enforced across burst concurrency (`<= 100`), campaign payloads (`<= 1 MiB`), inbox captures (`<= 512 KiB`, FIFO ring-buffer eviction at `500` items), target response reads (`<= 256 KiB`), and request timeouts.

### 5. Built-In Reference Sandboxes
Hookanvil ships with embedded local targets under `/sandbox/*` for instant demonstration and fault-detection verification:
- **Vulnerable & Single-Bug Sandboxes (`/sandbox/vulnerable`, isolated fault targets):** Intentionally contain webhook security and concurrency defects (broken raw-body HMAC, missing replay window, TOCTOU race, out-of-order overwrite) strictly for local demonstration and accuracy benchmarking. **Never deploy or copy this code into production.**
- **Hardened Reference Sandbox (`/sandbox/hardened`):** Demonstrates timing-safe raw-byte HMAC verification (`crypto.timingSafeEqual`), replay-window checks, atomic idempotency, and monotonic state transitions. All sandboxes operate strictly in bounded memory with zero disk or shell access.

For full architectural threat analysis and our `SEC-01`–`SEC-12` security verification test suite, see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## Supported Versions

| Version | Supported |
|---|---|
| `main` / `0.x` (latest) | Yes — active security fixes |
| Older snapshots | No — please upgrade to the latest release |

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Instead, report vulnerabilities privately via one of the following channels:
1. **GitHub Security Advisories:** Use the repository's **"Report a vulnerability"** private advisory workflow (preferred).
2. **Direct Security Contact:** Email the maintainers at `security@hookanvil.dev` (replace with repository owner's active security contact before public release) with the subject `[SECURITY] Hookanvil: <short summary>`.

### What to Include
- Affected version / commit hash and operating system / Node.js version
- Clear description of the vulnerability and security impact (e.g., SSRF bypass, DNS rebinding, secret leak, XSS)
- Minimal reproduction steps, proof-of-concept payload, or failing test case
- Suggested remediation (optional)

### Response & Disclosure Timeline
- **Acknowledgment:** Within **48 hours** of receipt
- **Triage & Severity Assessment:** Within **5 business days**
- **Fix & Coordinated Disclosure:** Critical/High issues targeted within **14 days**; we coordinate public disclosure and credit reporters (if desired) once a patched release is available.
