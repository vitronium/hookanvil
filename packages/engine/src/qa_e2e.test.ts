import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  SANDBOX_DEFAULT_PRIMARY_SECRET,
  SANDBOX_DEFAULT_SECONDARY_SECRET,
  type CreateRunResponse,
  type CurlReproducerResponse,
  type HealthResponse,
  type InboxCaptureDetail,
  type InboxIngestResponse,
  type ListInboxResponse,
  type ListRunsResponse,
  type PromoteCaptureResponse,
  type ProviderSpec,
  type RunDetail,
  type RunDiffResponse,
  type ScenarioSpec,
} from '@hookanvil/shared';
import { createHookanvilServer, type HookanvilServerHandle } from './server.js';

interface ParsedSseEvent {
  event: string;
  data: Record<string, unknown>;
}

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, '../../..');
const WEB_DIST_DIR = path.join(REPO_ROOT, 'packages', 'web', 'dist');
const CLI_PATH = path.join(REPO_ROOT, 'packages', 'engine', 'dist', 'cli.js');

async function consumeSseStream(
  url: string
): Promise<{ status: number; contentType: string | null; events: ParsedSseEvent[] }> {
  const res = await fetch(url, { headers: { Accept: 'text/event-stream' } });
  const text = await res.text();
  const events: ParsedSseEvent[] = [];
  const frames = text.split('\n\n').filter((f) => f.trim().length > 0);
  for (const frame of frames) {
    let eventName = 'message';
    let dataStr = '';
    for (const line of frame.split('\n')) {
      if (line.startsWith('event:')) {
        eventName = line.slice('event:'.length).trim();
      } else if (line.startsWith('data:')) {
        dataStr += line.slice('data:'.length).trim();
      }
    }
    if (dataStr) {
      events.push({ event: eventName, data: JSON.parse(dataStr) as Record<string, unknown> });
    }
  }
  return {
    status: res.status,
    contentType: res.headers.get('content-type'),
    events,
  };
}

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
    if (opts.body !== undefined) {
      req.write(opts.body);
    }
    req.end();
  });
}

describe('QA Independent Full-Stack Adversarial E2E Suite', () => {
  let tmpDir: string;
  let dbPath: string;
  let srv: HookanvilServerHandle;

  const uniqueSecret = 'whsec_qa_super_secret_9876543210_do_not_leak';
  const uniqueSecondary = 'whsec_qa_rotated_secret_1234567890_do_not_leak';

  let vulnRunId = '';
  let hardRunId = '';

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hookanvil-qa-e2e-'));
    dbPath = path.join(tmpDir, 'qa-ledger.db');
    srv = await createHookanvilServer({
      host: '127.0.0.1',
      port: 0,
      dbPath,
      webDistDir: WEB_DIST_DIR,
      disableRateLimits: true,
    });
  });

  after(async () => {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('1. serves Web UI HTML, Vite JS/CSS assets, strict CSP/security headers, SPA fallback, and preserves /api/* 404s', async () => {
    const rootRes = await fetch(`${srv.origin}/`);
    assert.equal(rootRes.status, 200);
    assert.match(rootRes.headers.get('content-type') ?? '', /^text\/html/);
    assert.equal(rootRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(rootRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(rootRes.headers.get('referrer-policy'), 'no-referrer');
    const htmlCsp = rootRes.headers.get('content-security-policy') ?? '';
    assert.ok(htmlCsp.includes("default-src 'self'"));
    assert.ok(htmlCsp.includes("script-src 'self'"));
    assert.ok(htmlCsp.includes("style-src 'self' 'unsafe-inline'"));
    assert.ok(htmlCsp.includes("img-src 'self' data:"));
    assert.ok(htmlCsp.includes("connect-src 'self'"));
    assert.ok(htmlCsp.includes("frame-ancestors 'none'"));

    const indexHtml = await rootRes.text();
    assert.ok(indexHtml.includes('<div id="root"></div>'));

    // Fetch built Vite JS and CSS bundles referenced by index.html
    const jsMatch = /src="(\/assets\/[^"]+\.js)"/.exec(indexHtml);
    const cssMatch = /href="(\/assets\/[^"]+\.css)"/.exec(indexHtml);
    assert.ok(jsMatch?.[1], 'Built index.html must reference a Vite JS bundle');
    assert.ok(cssMatch?.[1], 'Built index.html must reference a Vite CSS bundle');

    const jsAsset = await fetch(`${srv.origin}${jsMatch[1]}`);
    assert.equal(jsAsset.status, 200);
    assert.match(jsAsset.headers.get('content-type') ?? '', /javascript/);
    assert.ok((await jsAsset.text()).length > 1000);

    const cssAsset = await fetch(`${srv.origin}${cssMatch[1]}`);
    assert.equal(cssAsset.status, 200);
    assert.match(cssAsset.headers.get('content-type') ?? '', /text\/css/);
    assert.ok((await cssAsset.text()).length > 1000);

    // SPA fallback on unknown UI route (no extension) -> 200 text/html
    const spaRoute = await fetch(`${srv.origin}/workbench/runs/some-id`);
    assert.equal(spaRoute.status, 200);
    assert.match(spaRoute.headers.get('content-type') ?? '', /^text\/html/);
    assert.ok((await spaRoute.text()).includes('<div id="root"></div>'));

    // Missing static asset with extension -> 404
    const missingAsset = await fetch(`${srv.origin}/assets/nonexistent-qa.js`);
    assert.equal(missingAsset.status, 404);

    // Unknown /api/* route MUST return 404 JSON, NOT SPA HTML
    const api404 = await fetch(`${srv.origin}/api/does-not-exist`);
    assert.equal(api404.status, 404);
    assert.match(api404.headers.get('content-type') ?? '', /application\/json/);
    const api404Body = (await api404.json()) as { error: { code: string } };
    assert.equal(api404Body.error.code, 'NOT_FOUND');

    // Path traversal attempt must not escape webDistDir
    const traversal = await rawHttpRequest({
      port: srv.port,
      method: 'GET',
      path: '/../../package.json',
      headers: { Host: `127.0.0.1:${srv.port}` },
    });
    assert.equal(traversal.statusCode, 404);
  });

  it('2. exposes /api/health (WAL SQLite), /api/providers (7), and /api/scenarios (6)', async () => {
    const healthRes = await fetch(`${srv.origin}/api/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(
      healthRes.headers.get('content-security-policy'),
      "default-src 'none'; frame-ancestors 'none'"
    );
    const health = (await healthRes.json()) as HealthResponse;
    assert.equal(health.status, 'ok');
    assert.equal(health.sqlite.ok, true);
    assert.equal(health.sqlite.mode, 'wal');
    assert.equal(health.allowRemoteTargets, false);
    assert.equal(health.sandboxDefaults.primarySecret, SANDBOX_DEFAULT_PRIMARY_SECRET);

    const provRes = await fetch(`${srv.origin}/api/providers`);
    assert.equal(provRes.status, 200);
    const { providers } = (await provRes.json()) as { providers: ProviderSpec[] };
    assert.equal(providers.length, 7);
    assert.deepEqual(
      providers.map((p) => p.id),
      ['stripe', 'github', 'shopify', 'slack', 'standard-webhooks', 'linear', 'custom']
    );

    const scenRes = await fetch(`${srv.origin}/api/scenarios`);
    assert.equal(scenRes.status, 200);
    const { scenarios } = (await scenRes.json()) as { scenarios: ScenarioSpec[] };
    assert.equal(scenarios.length, 6);
  });

  it('3. executes vulnerable & hardened campaigns over HTTP+SSE, verifies diff, JUnit XML, curl reproducer, and zero secret leaks in DB', async () => {
    // Vulnerable run
    const vulnCreateRes = await fetch(`${srv.origin}/api/runs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `${srv.origin}/sandbox/vulnerable/stripe`,
        secret: uniqueSecret,
        secondarySecret: uniqueSecondary,
        seed: 42,
        concurrency: 10,
        ackTimeoutMs: 1500,
        label: 'QA Vulnerable Run',
      }),
    });
    assert.equal(vulnCreateRes.status, 202);
    const vulnCreated = (await vulnCreateRes.json()) as CreateRunResponse;
    vulnRunId = vulnCreated.runId;
    assert.equal(vulnCreated.status, 'running');
    assert.equal(vulnCreated.seed, 42);

    const vulnSse = await consumeSseStream(`${srv.origin}/api/runs/${vulnRunId}/stream`);
    assert.equal(vulnSse.status, 200);
    assert.match(vulnSse.contentType ?? '', /text\/event-stream/);
    assert.ok(vulnSse.events.some((e) => e.event === 'pillar.scored'));
    const vulnCompletedEvt = vulnSse.events.find((e) => e.event === 'run.completed');
    assert.ok(vulnCompletedEvt, 'SSE stream must terminate with run.completed');
    assert.equal(vulnCompletedEvt.data['verdict'], 'FAIL');
    assert.ok(
      Number(vulnCompletedEvt.data['score']) < 50,
      `Expected vulnerable score < 50, got ${String(vulnCompletedEvt.data['score'])}`
    );

    const vulnDetail = (await (await fetch(`${srv.origin}/api/runs/${vulnRunId}`)).json()) as RunDetail;
    assert.equal(vulnDetail.run.verdict, 'FAIL');
    assert.ok((vulnDetail.run.score ?? 100) < 50);
    assert.equal(vulnDetail.pillars.length, 6);
    assert.equal(vulnDetail.invariants.length, 18);
    assert.ok(!JSON.stringify(vulnDetail).includes(uniqueSecret));
    assert.ok(!JSON.stringify(vulnDetail).includes(uniqueSecondary));

    // Hardened run
    const hardCreateRes = await fetch(`${srv.origin}/api/runs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
        secret: uniqueSecret,
        secondarySecret: uniqueSecondary,
        seed: 42,
        concurrency: 10,
        ackTimeoutMs: 1500,
        label: 'QA Hardened Run',
      }),
    });
    assert.equal(hardCreateRes.status, 202);
    const hardCreated = (await hardCreateRes.json()) as CreateRunResponse;
    hardRunId = hardCreated.runId;

    const hardSse = await consumeSseStream(`${srv.origin}/api/runs/${hardRunId}/stream`);
    const hardCompletedEvt = hardSse.events.find((e) => e.event === 'run.completed');
    assert.ok(hardCompletedEvt);
    assert.equal(hardCompletedEvt.data['verdict'], 'PASS');
    assert.equal(hardCompletedEvt.data['score'], 100);

    const hardDetail = (await (await fetch(`${srv.origin}/api/runs/${hardRunId}`)).json()) as RunDetail;
    assert.equal(hardDetail.run.verdict, 'PASS');
    assert.equal(hardDetail.run.score, 100);
    assert.equal(hardDetail.run.failedInvariants, 0);

    // Run Diff
    const diffRes = await fetch(
      `${srv.origin}/api/diff?base=${encodeURIComponent(vulnRunId)}&head=${encodeURIComponent(hardRunId)}`
    );
    assert.equal(diffRes.status, 200);
    const diff = (await diffRes.json()) as RunDiffResponse;
    assert.ok(diff.deltas.scoreDelta > 50);
    assert.ok(diff.deltas.failedInvariantsDelta < 0);
    assert.ok((diff.deltas.duplicateSideEffectsDelta ?? 0) < 0);
    assert.ok(diff.invariantDiffs.filter((i) => i.transition === 'FIXED').length >= 10);
    assert.equal(diff.invariantDiffs.filter((i) => i.transition === 'REGRESSED').length, 0);

    // JUnit XML Export
    const vulnJunitRes = await fetch(`${srv.origin}/api/runs/${vulnRunId}/junit`);
    assert.equal(vulnJunitRes.status, 200);
    assert.match(vulnJunitRes.headers.get('content-type') ?? '', /application\/xml/);
    const vulnXml = await vulnJunitRes.text();
    assert.ok(vulnXml.startsWith('<?xml version="1.0" encoding="UTF-8"?>'));
    assert.ok(vulnXml.includes('<testsuites name="hookanvil"'));
    assert.ok(vulnXml.includes('</testsuites>'));
    assert.ok(vulnXml.includes('<testcase '));
    assert.ok(vulnXml.includes('<failure message='));
    assert.ok(!vulnXml.includes(uniqueSecret));
    assert.ok(!vulnXml.includes(uniqueSecondary));

    const hardJunitRes = await fetch(`${srv.origin}/api/runs/${hardRunId}/junit`);
    assert.equal(hardJunitRes.status, 200);
    const hardXml = await hardJunitRes.text();
    assert.ok(!hardXml.includes('<failure '));

    // Safe shell-quoted curl reproducer
    const sampleDelivery = vulnDetail.deliveries[0]!;
    const curlRes = await fetch(
      `${srv.origin}/api/runs/${vulnRunId}/curl/${sampleDelivery.id}?includeSecretPlaceholder=true`
    );
    assert.equal(curlRes.status, 200);
    const curlData = (await curlRes.json()) as CurlReproducerResponse;
    assert.ok(curlData.command.startsWith("curl -i -X 'POST' '"));
    assert.ok(curlData.command.includes('--data-raw '));
    assert.ok(!curlData.command.includes(uniqueSecret));
    assert.ok(curlData.notes.some((n) => n.includes('$HOOKANVIL_SECRET')));

    // Verify raw SQLite DB file on disk contains zero occurrences of raw secrets
    const dbBytes = fs.readFileSync(dbPath);
    assert.equal(dbBytes.includes(Buffer.from(uniqueSecret, 'utf8')), false);
    assert.equal(dbBytes.includes(Buffer.from(uniqueSecondary, 'utf8')), false);
  });

  it('4. [DEFECT CHECK] live SSE stream receives run.started event when subscribing immediately after POST /api/runs', async () => {
    // Vulnerable run takes ~2s so stream connects while run is actively executing
    const createRes = await fetch(`${srv.origin}/api/runs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `${srv.origin}/sandbox/vulnerable/stripe`,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
        seed: 77,
        concurrency: 5,
        ackTimeoutMs: 1500,
      }),
    });
    assert.equal(createRes.status, 202);
    const created = (await createRes.json()) as CreateRunResponse;

    const sse = await consumeSseStream(`${srv.origin}/api/runs/${created.runId}/stream`);
    assert.equal(sse.status, 200);
    const eventNames = sse.events.map((e) => e.event);
    assert.ok(
      eventNames.includes('run.started'),
      `Live SSE client missed 'run.started' because scheduler emitted it synchronously before HTTP 202 returned (received events: ${[...new Set(eventNames)].join(', ')})`
    );
  });

  it('5. captures tricky inbox payload (unicode, XSS, shell metachars, __proto__, auth redaction) and runs promoted campaign', async () => {
    const note =
      "Hello 日本語 🚀 <script>alert('xss')</script><img src=x onerror=alert(1)> ' ; echo $(whoami) `id`";
    const trickyRawBody = `{"__proto__":{"qaPolluted":true},"id":"evt_qa_tricky_001","type":"checkout.session.completed","note":${JSON.stringify(note)},"amount":4200}`;

    const ingestRes = await fetch(`${srv.origin}/inbox/qa-channel`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Stripe-Signature': 't=1798479000,v1=deadbeef',
        'X-QA-Custom': 'trace-<script>1</script>',
        Authorization: 'Bearer qa_super_secret_bearer_token',
      },
      body: trickyRawBody,
    });
    assert.equal(ingestRes.status, 200);
    const ingested = (await ingestRes.json()) as InboxIngestResponse;
    assert.equal(ingested.captured, true);
    assert.equal(ingested.channel, 'qa-channel');
    assert.equal(ingested.detectedProvider, 'stripe');
    assert.equal(ingested.byteLength, Buffer.byteLength(trickyRawBody, 'utf8'));
    assert.equal(({} as Record<string, unknown>)['qaPolluted'], undefined);

    const listInbox = (await (
      await fetch(`${srv.origin}/api/inbox?channel=qa-channel`)
    ).json()) as ListInboxResponse;
    assert.equal(listInbox.total, 1);
    assert.equal(listInbox.captures[0]!.id, ingested.captureId);

    const { capture } = (await (
      await fetch(`${srv.origin}/api/inbox/${ingested.captureId}`)
    ).json()) as { capture: InboxCaptureDetail };
    assert.equal(capture.rawBody, trickyRawBody);
    assert.equal(capture.headers['authorization'], '[REDACTED]');
    assert.equal(capture.headers['x-qa-custom'], 'trace-<script>1</script>');

    const promoted = (await (
      await fetch(`${srv.origin}/api/inbox/${ingested.captureId}/promote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      })
    ).json()) as PromoteCaptureResponse;
    assert.equal(promoted.captureId, ingested.captureId);
    assert.equal(promoted.suggestedConfig.provider, 'stripe');
    assert.equal(promoted.suggestedConfig.scenarioId, 'custom-replay');
    assert.equal(promoted.suggestedConfig.targetUrl, `${srv.origin}/sandbox/hardened/stripe`);

    // Launch promoted campaign via API
    const promotedRunRes = await fetch(`${srv.origin}/api/runs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...promoted.suggestedConfig,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
      }),
    });
    assert.equal(promotedRunRes.status, 202);
    const promotedCreated = (await promotedRunRes.json()) as CreateRunResponse;
    const promotedSse = await consumeSseStream(`${srv.origin}/api/runs/${promotedCreated.runId}/stream`);
    const promotedDone = promotedSse.events.find((e) => e.event === 'run.completed');
    assert.ok(promotedDone);
    assert.equal(promotedDone.data['verdict'], 'PASS');
    assert.equal(promotedDone.data['score'], 100);

    // Verify curl reproducer POSIX-escapes single quotes in tricky promoted payload
    const promotedDetail = (await (
      await fetch(`${srv.origin}/api/runs/${promotedCreated.runId}`)
    ).json()) as RunDetail;
    const trickyDlv = promotedDetail.deliveries.find((d) => d.requestBodyRaw.includes('$(whoami)'));
    assert.ok(trickyDlv);
    const trickyCurl = (await (
      await fetch(`${srv.origin}/api/runs/${promotedCreated.runId}/curl/${trickyDlv.id}`)
    ).json()) as CurlReproducerResponse;
    assert.ok(trickyCurl.command.includes("'\\''"));
  });

  it('6. [DEFECT CHECK] POST /api/inbox/:id/promote returns matching stateProbeUrl/sandboxResetUrl (prevents App.tsx vulnerable fallback mismatch)', async () => {
    const ingest = (await (
      await fetch(`${srv.origin}/inbox/promote-contract`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Stripe-Signature': 't=1798479000,v1=abc',
        },
        body: JSON.stringify({ id: 'evt_ui_promote_1', type: 'checkout.session.completed', amount: 1500 }),
      })
    ).json()) as InboxIngestResponse;

    const promoted = (await (
      await fetch(`${srv.origin}/api/inbox/${ingest.captureId}/promote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'stripe' }),
      })
    ).json()) as PromoteCaptureResponse;

    assert.equal(promoted.suggestedConfig.targetUrl, `${srv.origin}/sandbox/hardened/stripe`);
    assert.equal(
      promoted.suggestedConfig.stateProbeUrl,
      `${srv.origin}/sandbox/hardened/state`,
      'suggestedConfig.stateProbeUrl is omitted, causing App.tsx handlePromoteCapture() to fall back to /sandbox/vulnerable/state while targeting /sandbox/hardened/stripe'
    );
    assert.equal(
      promoted.suggestedConfig.sandboxResetUrl,
      `${srv.origin}/sandbox/hardened/reset`
    );
  });

  it('7. enforces edge cases and negative security inputs (400, 403 SSRF/Host/Origin, 404, 413, 415)', async () => {
    // Invalid JSON body -> 400
    const badJsonRes = await fetch(`${srv.origin}/api/runs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"provider": "stripe", broken',
    });
    assert.equal(badJsonRes.status, 400);
    assert.equal(((await badJsonRes.json()) as { error: { code: string } }).error.code, 'VALIDATION_ERROR');

    // Wrong Content-Type -> 415
    const badCtRes = await fetch(`${srv.origin}/api/runs`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: '{"provider":"stripe"}',
    });
    assert.equal(badCtRes.status, 415);

    // Oversized inbox payload (> 512 KiB) -> 413
    const bigInboxRes = await fetch(`${srv.origin}/inbox/qa-channel`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: 'X'.repeat(524_289),
    });
    assert.equal(bigInboxRes.status, 413);
    assert.equal(((await bigInboxRes.json()) as { error: { code: string } }).error.code, 'PAYLOAD_TOO_LARGE');

    // Invalid channel names -> 400
    for (const badPath of ['/inbox/bad<name>', '/inbox/..%2fetc', '/inbox/']) {
      const r = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: badPath,
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(r.statusCode, 400, `Expected 400 for ${badPath}, got ${r.statusCode}`);
    }

    // SSRF attempts -> 403 SSRF_BLOCKED
    for (const ssrfUrl of [
      'http://169.254.169.254/latest/meta-data',
      'http://[::ffff:169.254.169.254]/latest/meta-data',
      'http://metadata.google.internal/computeMetadata/v1/',
      'https://example.com/webhook',
    ]) {
      const ssrfRes = await fetch(`${srv.origin}/api/runs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'stripe',
          scenarioId: 'stripe-checkout',
          targetUrl: ssrfUrl,
          secret: 'whsec_test_1234567890',
        }),
      });
      assert.equal(ssrfRes.status, 403, `Expected 403 SSRF_BLOCKED for ${ssrfUrl}`);
      assert.equal(((await ssrfRes.json()) as { error: { code: string } }).error.code, 'SSRF_BLOCKED');
    }

    // Missing run ID -> 404
    for (const [m, p] of [
      ['GET', '/api/runs/run_missing_qa'],
      ['DELETE', '/api/runs/run_missing_qa'],
      ['GET', '/api/runs/run_missing_qa/junit'],
      ['GET', '/api/runs/run_missing_qa/stream'],
      ['GET', '/api/runs/run_missing_qa/curl/dlv_missing'],
    ] as const) {
      const r = await fetch(`${srv.origin}${p}`, { method: m });
      assert.equal(r.status, 404, `Expected 404 for ${m} ${p}`);
    }

    // Concurrency out of bounds -> 400
    for (const badConc of [1, 101, 500]) {
      const cRes = await fetch(`${srv.origin}/api/runs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'stripe',
          scenarioId: 'stripe-checkout',
          targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
          secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
          concurrency: badConc,
        }),
      });
      assert.equal(cRes.status, 400, `Expected 400 for concurrency=${badConc}`);
      assert.equal(((await cRes.json()) as { error: { code: string } }).error.code, 'VALIDATION_ERROR');
    }

    // Host header & Origin guards -> 403
    const badHost = await rawHttpRequest({
      port: srv.port,
      method: 'GET',
      path: '/api/health',
      headers: { Host: `evil.rebind.test:${srv.port}` },
    });
    assert.equal(badHost.statusCode, 403);
    assert.equal((JSON.parse(badHost.body) as { error: { code: string } }).error.code, 'INVALID_HOST');

    const badOrigin = await rawHttpRequest({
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
    assert.equal(badOrigin.statusCode, 403);
    assert.equal((JSON.parse(badOrigin.body) as { error: { code: string } }).error.code, 'INVALID_ORIGIN');
  });

  it('8. guarantees deterministic attack sequence & invariant verdicts for identical seed=1337 and cascades DELETE', async () => {
    const runDet = async () => {
      const res = await fetch(`${srv.origin}/api/runs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'stripe',
          scenarioId: 'stripe-checkout',
          targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
          secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
          secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
          seed: 1337,
          concurrency: 8,
          ackTimeoutMs: 1500,
        }),
      });
      assert.equal(res.status, 202);
      const created = (await res.json()) as CreateRunResponse;
      await consumeSseStream(`${srv.origin}/api/runs/${created.runId}/stream`);
      return (await (await fetch(`${srv.origin}/api/runs/${created.runId}`)).json()) as RunDetail;
    };

    const detA = await runDet();
    const detB = await runDet();

    assert.equal(detA.deliveries.length, detB.deliveries.length);
    assert.deepEqual(
      detA.deliveries.map((d) => ({
        seq: d.sequenceIndex,
        pillar: d.pillarId,
        kind: d.probeKind,
        label: d.probeLabel,
        eventId: d.eventId,
        eventType: d.eventType,
        causalSeq: d.causalSeq,
        expectedCausalSeq: d.expectedCausalSeq,
        isOutOfOrder: d.isOutOfOrder,
        retryAttempt: d.retryAttempt,
      })),
      detB.deliveries.map((d) => ({
        seq: d.sequenceIndex,
        pillar: d.pillarId,
        kind: d.probeKind,
        label: d.probeLabel,
        eventId: d.eventId,
        eventType: d.eventType,
        causalSeq: d.causalSeq,
        expectedCausalSeq: d.expectedCausalSeq,
        isOutOfOrder: d.isOutOfOrder,
        retryAttempt: d.retryAttempt,
      }))
    );
    assert.deepEqual(
      detA.invariants.map((i) => ({ id: i.invariantId, status: i.status })),
      detB.invariants.map((i) => ({ id: i.invariantId, status: i.status }))
    );

    const listed = (await (await fetch(`${srv.origin}/api/runs?limit=50`)).json()) as ListRunsResponse;
    assert.ok(listed.total >= 4);

    const delRes = await fetch(`${srv.origin}/api/runs/${detB.run.id}`, { method: 'DELETE' });
    assert.equal(delRes.status, 200);
    assert.equal((await fetch(`${srv.origin}/api/runs/${detB.run.id}`)).status, 404);
  });

function runCliAsync(
  args: string[],
  envExtra: Record<string, string> = {}
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, ...envExtra },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ status: code, stdout, stderr });
    });
  });
}

  it('9. executes built-in CLI against live local targets with exact exit codes 0 (hardened), 1 (vulnerable), and 2 (SSRF/invalid)', async () => {
    const cliHardened = await runCliAsync(
      [
        'run',
        '--target',
        `${srv.origin}/sandbox/hardened/stripe`,
        '--provider',
        'stripe',
        '--suite',
        'stripe-checkout',
        '--seed',
        '1337',
        '--no-persist',
      ],
      {
        HOOKANVIL_SECRET: SANDBOX_DEFAULT_PRIMARY_SECRET,
        HOOKANVIL_SECONDARY_SECRET: SANDBOX_DEFAULT_SECONDARY_SECRET,
      }
    );
    assert.equal(cliHardened.status, 0, `stdout=${cliHardened.stdout}\nstderr=${cliHardened.stderr}`);
    assert.ok(cliHardened.stdout.includes('Hookanvil Campaign PASS'));

    const cliVuln = await runCliAsync(
      [
        'run',
        '--target',
        `${srv.origin}/sandbox/vulnerable/stripe`,
        '--provider',
        'stripe',
        '--suite',
        'stripe-checkout',
        '--seed',
        '1337',
        '--no-persist',
      ],
      {
        HOOKANVIL_SECRET: SANDBOX_DEFAULT_PRIMARY_SECRET,
        HOOKANVIL_SECONDARY_SECRET: SANDBOX_DEFAULT_SECONDARY_SECRET,
      }
    );
    assert.equal(cliVuln.status, 1, `stdout=${cliVuln.stdout}\nstderr=${cliVuln.stderr}`);
    assert.ok(cliVuln.stdout.includes('Hookanvil Campaign FAIL'));
    assert.ok(!cliVuln.stdout.includes(SANDBOX_DEFAULT_PRIMARY_SECRET));

    const cliSsrf = await runCliAsync(
      ['run', '--target', 'http://169.254.169.254/latest/meta-data', '--no-persist'],
      { HOOKANVIL_SECRET: 'whsec_cli_test_secret' }
    );
    assert.equal(cliSsrf.status, 2, `stderr=${cliSsrf.stderr}`);
    assert.ok(cliSsrf.stderr.includes('SSRF_BLOCKED'));

    const cliInvalid = await runCliAsync(
      ['run', '--target', 'not-a-valid-url', '--no-persist'],
      { HOOKANVIL_SECRET: 'whsec_cli_test_secret' }
    );
    assert.equal(cliInvalid.status, 2, `stderr=${cliInvalid.stderr}`);
  });
});
