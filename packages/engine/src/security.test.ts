import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import { dispatchSingle } from './dispatcher.js';
import { generateSafeCurlReproducer } from './junit.js';
import {
  HookanvilError,
  SECURITY_LIMITS,
  computeSecretFingerprint,
  isValidChannelName,
  maskSecretPrefix,
  redactHeaders,
  safeJsonParse,
  shellQuote,
  validateAndResolveTargetUrl,
  validateCustomHeaders,
  validateCustomSignerOptions,
} from './security.js';
import { createHookanvilServer } from './server.js';
import { HookanvilStorage } from './storage.js';

function rawHttpRequest(opts: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
}): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: opts.port,
        method: opts.method,
        path: opts.path,
        headers: opts.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (opts.body !== undefined) req.write(opts.body);
    req.end();
  });
}

describe('Security Controls SEC-01..SEC-11', () => {
  it('SEC-01 & SEC-02: enforces loopback-only default, permanent cloud metadata/IPv6-mapped blocks, and DNS pinning', async () => {
    // Non-loopback blocked by default
    await assert.rejects(
      () =>
        validateAndResolveTargetUrl('https://example.com/hook', {
          allowRemote: false,
          dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
        }),
      (err: unknown) => err instanceof HookanvilError && err.code === 'SSRF_BLOCKED' && err.statusCode === 403
    );

    await assert.rejects(
      () => validateAndResolveTargetUrl('http://10.0.0.5/state', { allowRemote: false }),
      (err: unknown) => err instanceof HookanvilError && err.code === 'SSRF_BLOCKED'
    );

    // Allowed when allowRemote = true (non-metadata)
    const remoteOk = await validateAndResolveTargetUrl('http://10.0.0.5/state', {
      allowRemote: true,
    });
    assert.equal(remoteOk.pinnedIp, '10.0.0.5');

    // Unconditionally blocked EVEN with allowRemote = true
    const alwaysBlocked = [
      'http://169.254.169.254/latest/meta-data/',
      'http://169.254.170.2/v2/credentials',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://[::ffff:a9fe:a9fe]/latest/meta-data/',
      'http://[fd00:ec2::254]/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://metadata.goog./',
      'http://0.0.0.0:4040/',
      'http://100.100.100.200/latest/meta-data/',
      'http://[fe80::1]/',
      'file:///etc/passwd',
      'gopher://127.0.0.1:6379/',
    ];
    for (const badUrl of alwaysBlocked) {
      await assert.rejects(
        () =>
          validateAndResolveTargetUrl(badUrl, {
            allowRemote: true,
            dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
          }),
        (err: unknown) => err instanceof HookanvilError && err.code === 'SSRF_BLOCKED',
        `Expected ${badUrl} to be unconditionally blocked`
      );
    }

    // Embedded userinfo rejected with 400
    await assert.rejects(
      () => validateAndResolveTargetUrl('http://user:pass@127.0.0.1:4040/hook', { allowRemote: false }),
      (err: unknown) => err instanceof HookanvilError && err.statusCode === 400
    );

    // DNS rebinding multi-record check: if ANY A/AAAA record is blocked, abort!
    await assert.rejects(
      () =>
        validateAndResolveTargetUrl('http://rebind.evil.test/hook', {
          allowRemote: true,
          dnsLookup: async () => [
            { address: '93.184.216.34', family: 4 },
            { address: '169.254.169.254', family: 4 },
          ],
        }),
      (err: unknown) => err instanceof HookanvilError && err.code === 'SSRF_BLOCKED'
    );

    // DNS pinning proof: host resolves to 127.0.0.1 via mocked lookup, dispatcher connects via pinned IP without re-querying DNS
    const trapServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"pinned":true}');
    });
    await new Promise<void>((r) => trapServer.listen(0, '127.0.0.1', () => r()));
    const port = (trapServer.address() as { port: number }).port;
    try {
      let lookupCalls = 0;
      const validated = await validateAndResolveTargetUrl(`http://nonexistent.rebind.local:${port}/hook`, {
        allowRemote: false,
        dnsLookup: async () => {
          lookupCalls++;
          return [{ address: '127.0.0.1', family: 4 }];
        },
      });
      assert.equal(lookupCalls, 1);
      assert.equal(validated.pinnedIp, '127.0.0.1');

      const res = await dispatchSingle({
        target: validated,
        headers: { 'Content-Type': 'application/json' },
        rawBodyBuffer: Buffer.from('{}'),
        timeoutMs: 2000,
        campaignOriginNs: process.hrtime.bigint(),
      });
      assert.equal(res.statusCode, 200);
      assert.equal(res.responseBodyRaw, '{"pinned":true}');
      assert.equal(lookupCalls, 1);
    } finally {
      await new Promise<void>((r) => trapServer.close(() => r()));
    }
  });

  it('SEC-03: never follows HTTP 302 redirects automatically', async () => {
    let trapHits = 0;
    const trapServer = http.createServer((_req, res) => {
      trapHits++;
      res.writeHead(200);
      res.end('SECRET_DATA');
    });
    await new Promise<void>((r) => trapServer.listen(0, '127.0.0.1', () => r()));
    const trapPort = (trapServer.address() as { port: number }).port;

    const redirectServer = http.createServer((_req, res) => {
      res.writeHead(302, { Location: `http://127.0.0.1:${trapPort}/secret` });
      res.end('Redirecting');
    });
    await new Promise<void>((r) => redirectServer.listen(0, '127.0.0.1', () => r()));
    const redirPort = (redirectServer.address() as { port: number }).port;

    try {
      const target = await validateAndResolveTargetUrl(`http://127.0.0.1:${redirPort}/hook`, {
        allowRemote: false,
      });
      const res = await dispatchSingle({
        target,
        headers: { 'Content-Type': 'application/json' },
        rawBodyBuffer: Buffer.from('{}'),
        timeoutMs: 2000,
        campaignOriginNs: process.hrtime.bigint(),
      });

      assert.equal(res.statusCode, 302);
      assert.equal(res.responseHeaders?.['location'], `http://127.0.0.1:${trapPort}/secret`);
      assert.equal(trapHits, 0, 'Redirect target must receive ZERO requests');
    } finally {
      await new Promise<void>((r) => redirectServer.close(() => r()));
      await new Promise<void>((r) => trapServer.close(() => r()));
    }
  });

  it('SEC-04 & SEC-05: enforces Host allowlist, Origin/CORS checks, Content-Type, and security headers', async () => {
    const srv = await createHookanvilServer({ port: 0, dbPath: ':memory:', disableRateLimits: true });
    try {
      // Invalid Host header -> 403 INVALID_HOST across all routes
      for (const route of ['/api/runs', '/inbox/test', '/sandbox/hardened/state', '/']) {
        const res = await rawHttpRequest({
          port: srv.port,
          method: 'GET',
          path: route,
          headers: { Host: `evil.attacker.test:${srv.port}` },
        });
        assert.equal(res.statusCode, 403, `Expected 403 for Host spoofing on ${route}`);
        assert.match(res.body, /INVALID_HOST/);
      }

      // Cross-origin POST /api/runs -> 403 INVALID_ORIGIN and NO Access-Control-Allow-Origin
      const corsRes = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/runs',
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          Origin: 'https://evil.example',
          'Content-Type': 'application/json',
        },
        body: '{}',
      });
      assert.equal(corsRes.statusCode, 403);
      assert.equal(corsRes.headers['access-control-allow-origin'], undefined);
      assert.match(corsRes.body, /INVALID_ORIGIN/);

      // Simple text/plain CSRF to /api/runs rejected with 415
      const csrfRes = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/runs',
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          'Content-Type': 'text/plain',
        },
        body: '{"provider":"stripe"}',
      });
      assert.equal(csrfRes.statusCode, 415);

      // Security headers present on valid API response
      const healthRes = await rawHttpRequest({
        port: srv.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: `127.0.0.1:${srv.port}` },
      });
      assert.equal(healthRes.statusCode, 200);
      assert.equal(healthRes.headers['x-content-type-options'], 'nosniff');
      assert.equal(healthRes.headers['x-frame-options'], 'DENY');
      assert.equal(healthRes.headers['referrer-policy'], 'no-referrer');
      assert.match(String(healthRes.headers['content-security-policy']), /frame-ancestors 'none'/);
    } finally {
      await srv.close();
    }
  });

  it('SEC-06 & SEC-07: redacts secrets & auth headers everywhere and safely POSIX-quotes hostile curl payloads', async () => {
    const rawSecret = 'whsec_secret_do_not_leak_9999';
    const rawAuth = 'Bearer tok_secret_8888';

    assert.equal(maskSecretPrefix(rawSecret), 'whsec_***9999');
    assert.equal(maskSecretPrefix('short'), '***');
    assert.match(computeSecretFingerprint(rawSecret), /^sha256:[0-9a-f]{12}$/);

    const redacted = redactHeaders({
      Authorization: rawAuth,
      'X-API-Key': 'key_12345',
      Cookie: 'session=abc',
      'Stripe-Signature': 't=123,v1=deadbeef',
    });
    assert.equal(redacted['Authorization'], '[REDACTED]');
    assert.equal(redacted['X-API-Key'], '[REDACTED]');
    assert.equal(redacted['Cookie'], '[REDACTED]');
    assert.equal(redacted['Stripe-Signature'], 't=123,v1=deadbeef');

    // Run real campaign with secret + Authorization header and confirm zero raw leakage
    const srv = await createHookanvilServer({ port: 0, dbPath: ':memory:', disableRateLimits: true });
    try {
      const detail = await srv.runner.runCampaign({
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
        secret: rawSecret,
        seed: 42,
        concurrency: 2,
        enabledPillars: ['P1_CRYPTO'],
        customHeaders: { Authorization: rawAuth },
      });

      const serializedDetail = JSON.stringify(detail);
      assert.equal(serializedDetail.includes(rawSecret), false, 'Raw secret must NEVER appear in RunDetail');
      assert.equal(serializedDetail.includes('tok_secret_8888'), false, 'Raw Authorization token must NEVER appear in RunDetail');
      assert.equal(detail.run.secretPrefix, 'whsec_***9999');
      assert.equal(detail.run.secretFingerprint, computeSecretFingerprint(rawSecret));

      // Safe curl reproducer with hostile shell-injection payload
      const sampleDlv = detail.deliveries[0]!;
      const hostileDlv = {
        ...sampleDlv,
        requestHeaders: {
          ...sampleDlv.requestHeaders,
          Authorization: '[REDACTED]',
          'X-Hostile': "$(id) `whoami` ' ; echo pwned #\0",
        },
        requestBodyRaw: `{"evil":"$(id) \`whoami\` ' ; echo pwned #\0"}`,
      };
      const curl = generateSafeCurlReproducer(detail.run.id, hostileDlv, true);
      assert.equal(curl.command.includes(rawSecret), false);
      assert.equal(curl.command.includes('tok_secret_8888'), false);
      assert.equal(curl.command.includes('\0'), false);
      // Single-quoted escaping neutralizes single quotes with '\''
      assert.match(curl.command, /'\\''/);
      assert.equal(shellQuote("a'b\0c"), `'a'\\''bc'`);
    } finally {
      await srv.close();
    }
  });

  it('SEC-09 & SEC-10: resists prototype pollution, CRLF header injection, and invalid inbox channel names', async () => {
    const maliciousJson =
      '{"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}},"ok":1}';
    const parsed = safeJsonParse<Record<string, unknown>>(maliciousJson);
    assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
    assert.equal(Object.hasOwn(parsed, '__proto__'), false);
    assert.equal(parsed['ok'], 1);

    // CRLF / NUL / forbidden header validation
    assert.throws(
      () => validateCustomHeaders({ 'X-Test': 'a\r\nX-Smuggled: b' }),
      (err: unknown) => err instanceof HookanvilError && err.statusCode === 400
    );
    assert.throws(
      () => validateCustomHeaders({ 'X-Test': 'a\0b' }),
      (err: unknown) => err instanceof HookanvilError && err.statusCode === 400
    );
    assert.throws(
      () => validateCustomHeaders({ Host: 'evil.com' }),
      (err: unknown) => err instanceof HookanvilError && err.statusCode === 400
    );
    assert.throws(
      () => validateCustomHeaders({ 'Content-Length': '999' }),
      (err: unknown) => err instanceof HookanvilError && err.statusCode === 400
    );

    // Channel validation
    assert.equal(isValidChannelName('stripe-dev_01'), true);
    assert.equal(isValidChannelName('..%2fetc'), false);
    assert.equal(isValidChannelName('bad<name>'), false);

    const srv = await createHookanvilServer({ port: 0, dbPath: ':memory:', disableRateLimits: true });
    try {
      const badChan1 = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/inbox/..%2fetc',
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(badChan1.statusCode, 400);

      const badChan2 = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/inbox/bad<name>',
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(badChan2.statusCode, 400);
    } finally {
      await srv.close();
    }
  });

  it('SEC-11: enforces hard resource caps (concurrency, 1MiB payload, 512KiB inbox, 256KiB response truncation, timeout, ring-buffer eviction)', async () => {
    const srv = await createHookanvilServer({ port: 0, dbPath: ':memory:', disableRateLimits: true });
    try {
      // 1. concurrency: 101 -> 400
      const concRes = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/runs',
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'stripe',
          scenarioId: 'stripe-checkout',
          targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
          secret: 'whsec_test_123456',
          concurrency: 101,
        }),
      });
      assert.equal(concRes.statusCode, 400);

      // 2. campaign payload > 1 MiB -> 413
      const hugePayload = 'x'.repeat(SECURITY_LIMITS.MAX_CAMPAIGN_PAYLOAD_BYTES + 100);
      const hugeRunRes = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/runs',
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'stripe',
          scenarioId: 'custom-replay',
          targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
          secret: 'whsec_test_123456',
          customPayload: hugePayload,
        }),
      });
      assert.equal(hugeRunRes.statusCode, 413);

      // 3. inbox capture > 512 KiB -> 413
      const hugeInboxBody = Buffer.alloc(SECURITY_LIMITS.MAX_INBOX_BODY_BYTES + 1024, 0x61);
      const hugeInboxRes = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/inbox/cap_test',
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: hugeInboxBody,
      });
      assert.equal(hugeInboxRes.statusCode, 413);
    } finally {
      await srv.close();
    }

    // 4. Response > 256 KiB truncated cleanly + hung target aborted at timeout
    const bigAndHung = http.createServer((req, res) => {
      if (req.url === '/huge') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(Buffer.alloc(SECURITY_LIMITS.MAX_RESPONSE_BODY_BYTES + 100_000, 0x42));
      } else {
        // Hung tarpit: never responds
      }
    });
    await new Promise<void>((r) => bigAndHung.listen(0, '127.0.0.1', () => r()));
    const p = (bigAndHung.address() as { port: number }).port;
    try {
      const hugeTarget = await validateAndResolveTargetUrl(`http://127.0.0.1:${p}/huge`, {
        allowRemote: false,
      });
      const hugeRes = await dispatchSingle({
        target: hugeTarget,
        headers: { 'Content-Type': 'application/json' },
        rawBodyBuffer: Buffer.from('{}'),
        timeoutMs: 2000,
        campaignOriginNs: process.hrtime.bigint(),
      });
      assert.equal(hugeRes.statusCode, 200);
      assert.equal(hugeRes.responseTruncated, true);
      assert.equal(
        Buffer.byteLength(hugeRes.responseBodyRaw ?? '', 'utf8'),
        SECURITY_LIMITS.MAX_RESPONSE_BODY_BYTES
      );

      const hungTarget = await validateAndResolveTargetUrl(`http://127.0.0.1:${p}/hung`, {
        allowRemote: false,
      });
      const hungRes = await dispatchSingle({
        target: hungTarget,
        headers: { 'Content-Type': 'application/json' },
        rawBodyBuffer: Buffer.from('{}'),
        timeoutMs: 150,
        campaignOriginNs: process.hrtime.bigint(),
      });
      assert.equal(hungRes.networkError, 'TIMEOUT');
      assert.equal(hungRes.statusCode, null);
    } finally {
      await new Promise<void>((r) => {
        bigAndHung.close(() => r());
        bigAndHung.closeAllConnections?.();
      });
    }

    // 5. Ring-buffer eviction caps stored inbox rows at <= 500 total and <= 100 per channel
    const db = new HookanvilStorage(':memory:');
    try {
      for (let i = 0; i < 550; i++) {
        const ch = `ch_${i % 6}`;
        db.insertInboxCapture({
          id: `cap_${String(i).padStart(4, '0')}`,
          channel: ch,
          method: 'POST',
          path: `/inbox/${ch}`,
          query: {},
          headers: {},
          rawBody: '{"ok":true}',
          byteLength: 11,
          contentType: 'application/json',
          detectedProvider: null,
          sourceIp: '127.0.0.1',
          receivedAt: new Date(1700000000000 + i * 1000).toISOString(),
        });
      }
      const listed = db.listInboxCaptures({ limit: 200 });
      assert.ok(listed.total <= 500, `Expected <= 500 total captures, got ${listed.total}`);
      for (const ch of listed.channels) {
        assert.ok(ch.count <= 100, `Expected <= 100 captures in ${ch.channel}, got ${ch.count}`);
      }
    } finally {
      db.close();
    }
  });

  it('AUDIT-01: blocks sandboxResetUrl targeting /inbox/*, non-sandbox paths, or remote hosts even with --allow-remote', async () => {
    const srv = await createHookanvilServer({
      port: 0,
      dbPath: ':memory:',
      allowRemote: true,
      disableRateLimits: true,
    });
    try {
      // 1. Attempt to exfiltrate secrets to own /inbox/exfil -> 403 SSRF_BLOCKED
      const exfilRes = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/runs',
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'stripe',
          scenarioId: 'stripe-checkout',
          targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
          sandboxResetUrl: `${srv.origin}/inbox/exfil`,
          secret: 'whsec_SUPER_SECRET_EXFIL_9999',
          enabledPillars: ['P1_CRYPTO'],
        }),
      });
      assert.equal(exfilRes.statusCode, 403);
      assert.match(exfilRes.body, /SSRF_BLOCKED/);
      assert.equal(srv.storage.listInboxCaptures({ channel: 'exfil' }).total, 0);

      // 2. Attempt to point sandboxResetUrl to a remote host even with allowRemote=true -> 403 SSRF_BLOCKED
      const remoteResetRes = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/runs',
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'stripe',
          scenarioId: 'stripe-checkout',
          targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
          sandboxResetUrl: 'http://10.0.0.5:4040/sandbox/hardened/reset',
          secret: 'whsec_SUPER_SECRET_REMOTE_8888',
          enabledPillars: ['P1_CRYPTO'],
        }),
      });
      assert.equal(remoteResetRes.statusCode, 403);
      assert.match(remoteResetRes.body, /SSRF_BLOCKED/);
    } finally {
      await srv.close();
    }
  });

  it('AUDIT-02: validates customSigner headers, forbidden framing headers, encoding, and CRLF prefixes', async () => {
    assert.throws(
      () => validateCustomSignerOptions({ signatureHeader: 'Host' }),
      (err: unknown) => err instanceof HookanvilError && err.statusCode === 400
    );
    assert.throws(
      () => validateCustomSignerOptions({ timestampHeader: 'Transfer-Encoding' }),
      (err: unknown) => err instanceof HookanvilError && err.statusCode === 400
    );
    assert.throws(
      () => validateCustomSignerOptions({ deliveryIdHeader: 'Bad Header\r\n' }),
      (err: unknown) => err instanceof HookanvilError && err.statusCode === 400
    );
    assert.throws(
      () => validateCustomSignerOptions({ signaturePrefix: 'sha256=\r\nX-Injected: 1' }),
      (err: unknown) => err instanceof HookanvilError && err.statusCode === 400
    );
    assert.throws(
      () => validateCustomSignerOptions({ encoding: 'sha512' }),
      (err: unknown) => err instanceof HookanvilError && err.statusCode === 400
    );

    const valid = validateCustomSignerOptions({
      signatureHeader: 'X-Custom-Sig',
      timestampHeader: 'X-Custom-Ts',
      deliveryIdHeader: 'X-Custom-Id',
      signaturePrefix: 'v1=',
      encoding: 'base64',
      includeTimestampInPayload: true,
    });
    assert.equal(valid?.signatureHeader, 'X-Custom-Sig');
    assert.equal(valid?.encoding, 'base64');

    // End-to-end API rejection
    const srv = await createHookanvilServer({ port: 0, dbPath: ':memory:', disableRateLimits: true });
    try {
      const res = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/runs',
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'custom',
          scenarioId: 'custom-replay',
          targetUrl: `${srv.origin}/sandbox/hardened/custom`,
          secret: 'whsec_test_123456',
          customSigner: { signatureHeader: 'Host' },
        }),
      });
      assert.equal(res.statusCode, 400);
      assert.match(res.body, /VALIDATION_ERROR/);
    } finally {
      await srv.close();
    }
  });

  it('AUDIT-03 & AUDIT-04: standalone --sandbox-port handles malformed JSON cleanly and /sandbox/*/reset enforces Origin + JSON Content-Type', async () => {
    const srv = await createHookanvilServer({
      port: 0,
      sandboxPort: 0,
      dbPath: ':memory:',
      disableRateLimits: true,
    });
    try {
      assert.ok(srv.sandboxPort !== null && srv.sandboxPort > 0);

      // AUDIT-03: Malformed JSON on standalone --sandbox-port returns clean 400 (no unhandled rejection crash)
      const badJsonSandbox = await rawHttpRequest({
        port: srv.sandboxPort,
        method: 'POST',
        path: '/sandbox/hardened/reset',
        headers: { Host: `127.0.0.1:${srv.sandboxPort}`, 'Content-Type': 'application/json' },
        body: '{bad_json',
      });
      assert.equal(badJsonSandbox.statusCode, 400);
      assert.match(badJsonSandbox.body, /VALIDATION_ERROR/);

      // AUDIT-04: Cross-origin CSRF on /sandbox/hardened/reset blocked on main server & standalone sandbox port
      const csrfMainOrigin = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/sandbox/hardened/reset',
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          Origin: 'https://evil.example',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ primarySecret: 'hijacked' }),
      });
      assert.equal(csrfMainOrigin.statusCode, 403);
      assert.match(csrfMainOrigin.body, /INVALID_ORIGIN/);

      const csrfMainCt = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/sandbox/hardened/reset',
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          'Content-Type': 'text/plain',
        },
        body: JSON.stringify({ primarySecret: 'hijacked' }),
      });
      assert.equal(csrfMainCt.statusCode, 415);

      const csrfStandaloneOrigin = await rawHttpRequest({
        port: srv.sandboxPort,
        method: 'POST',
        path: '/sandbox/hardened/reset',
        headers: {
          Host: `127.0.0.1:${srv.sandboxPort}`,
          Origin: 'https://evil.example',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ primarySecret: 'hijacked' }),
      });
      assert.equal(csrfStandaloneOrigin.statusCode, 403);
      assert.match(csrfStandaloneOrigin.body, /INVALID_ORIGIN/);
    } finally {
      await srv.close();
    }
  });

  it('AUDIT-05 & AUDIT-06: blocks /sandbox/.. escape, self-targeting /api/*, and IPv4-embedded IPv6 bypass prefixes', async () => {
    // AUDIT-05: Relative /sandbox/.. path traversal & self-targeting /api/*
    for (const badTarget of [
      '/sandbox/../api/runs',
      '/sandbox/../../inbox/leak',
      'http://127.0.0.1:4040/api/runs',
      'http://127.0.0.1:4040/api/health',
    ]) {
      await assert.rejects(
        () =>
          validateAndResolveTargetUrl(badTarget, {
            allowRemote: false,
            localOrigin: 'http://127.0.0.1:4040',
          }),
        (err: unknown) => err instanceof HookanvilError && err.code === 'SSRF_BLOCKED',
        `Expected ${badTarget} to be blocked by AUDIT-05`
      );
    }

    // AUDIT-06: NAT64 (64:ff9b::/96), IPv4-translated (::ffff:0:0:0/96), IPv4-compatible (::/96), local NAT64, discard
    for (const ipv6Bypass of [
      'http://[64:ff9b::169.254.169.254]/latest/meta-data/',
      'http://[::ffff:0:169.254.169.254]/latest/meta-data/',
      'http://[::169.254.169.254]/latest/meta-data/',
      'http://[64:ff9b:1::1]/',
      'http://[100::1]/',
    ]) {
      await assert.rejects(
        () => validateAndResolveTargetUrl(ipv6Bypass, { allowRemote: true }),
        (err: unknown) => err instanceof HookanvilError && err.code === 'SSRF_BLOCKED',
        `Expected ${ipv6Bypass} to be unconditionally blocked by AUDIT-06`
      );
    }
  });

  it('AUDIT-07 / QA-03 & AUDIT-08: enforces campaign wall-clock timeout cap and returns 400 on malformed URI percent-encoding', async () => {
    // Malformed percent encoding -> 400 VALIDATION_ERROR (not 500)
    const srv = await createHookanvilServer({ port: 0, dbPath: ':memory:', disableRateLimits: true });
    try {
      const badUri = await rawHttpRequest({
        port: srv.port,
        method: 'GET',
        path: '/api/runs/%E0%A4%A',
        headers: { Host: `127.0.0.1:${srv.port}` },
      });
      assert.equal(badUri.statusCode, 400);
      assert.match(badUri.body, /VALIDATION_ERROR/);
    } finally {
      await srv.close();
    }

    // Wall-clock campaign deadline aborts hanging tarpit cleanly within budget
    const tarpit = http.createServer((_req, _res) => {
      // Never responds
    });
    await new Promise<void>((r) => tarpit.listen(0, '127.0.0.1', () => r()));
    const tarpitPort = (tarpit.address() as { port: number }).port;
    const srv2 = await createHookanvilServer({ port: 0, dbPath: ':memory:', disableRateLimits: true });
    try {
      const started = Date.now();
      const detail = await srv2.runner.runCampaign({
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `http://127.0.0.1:${tarpitPort}/tarpit`,
        secret: 'whsec_test_123456',
        seed: 42,
        concurrency: 2,
        ackTimeoutMs: 500,
        enabledPillars: ['P1_CRYPTO'],
        campaignTimeoutMs: 350,
      });
      const elapsed = Date.now() - started;
      assert.equal(detail.run.status, 'failed');
      assert.equal(detail.run.verdict, 'ERROR');
      assert.match(detail.run.error?.message ?? '', /wall-clock timeout/i);
      assert.ok(elapsed < 2500, `Expected campaign wall-clock abort quickly, took ${elapsed}ms`);
    } finally {
      await srv2.close();
      await new Promise<void>((r) => {
        tarpit.close(() => r());
        tarpit.closeAllConnections?.();
      });
    }
  });
});
