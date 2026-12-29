import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  ALL_FAULT_BUG_IDS,
  ALL_PROVIDER_IDS,
  CLI_EXIT_CODES,
  FAULT_BUG_SPECS_BY_ID,
  SANDBOX_DEFAULT_PRIMARY_SECRET,
  SANDBOX_DEFAULT_SECONDARY_SECRET,
  type ProviderId,
  type ScenarioId,
} from '@hookanvil/shared';
import { runAccuracyMatrixBenchmark } from './benchmarks.js';
import { executeCli } from './cli.js';
import { computeRunDiff } from './diff.js';
import { generateJUnitXml } from './junit.js';
import { createHookanvilServer } from './server.js';

const PROVIDER_TO_SCENARIO: Record<ProviderId, ScenarioId> = {
  stripe: 'stripe-checkout',
  github: 'github-pr',
  shopify: 'ecommerce-order',
  slack: 'slack-events',
  'standard-webhooks': 'standard-invoice',
  linear: 'custom-replay',
  custom: 'custom-replay',
};

function apiRequest(
  origin: string,
  method: string,
  urlPath: string,
  body?: unknown,
  extraHeaders?: Record<string, string>
): Promise<{ status: number; text: string; json: () => unknown }> {
  return new Promise((resolve, reject) => {
    const u = new URL(urlPath, origin);
    const payload = body !== undefined ? JSON.stringify(body) : undefined;
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: `${u.pathname}${u.search}`,
        method,
        headers: {
          ...(payload !== undefined ? { 'Content-Type': 'application/json' } : {}),
          ...extraHeaders,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({
            status: res.statusCode ?? 0,
            text,
            json: () => JSON.parse(text) as unknown,
          });
        });
      }
    );
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

describe('End-to-End Chaos Campaigns, Accuracy Matrix, Diff, SSE, Inbox & CLI', () => {
  it('passes 100/100 with zero false positives against /sandbox/hardened across ALL 7 providers', async () => {
    const srv = await createHookanvilServer({
      port: 0,
      dbPath: ':memory:',
      disableRateLimits: true,
      disableConcurrencyCap: true,
    });

    try {
      for (const provider of ALL_PROVIDER_IDS) {
        const scenarioId = PROVIDER_TO_SCENARIO[provider];
        const detail = await srv.runner.runCampaign({
          provider,
          scenarioId,
          targetUrl: `${srv.origin}/sandbox/hardened/${provider}`,
          secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
          secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
          seed: 42,
          concurrency: 10,
          ackTimeoutMs: 1500,
        });

        assert.equal(detail.run.verdict, 'PASS', `Hardened ${provider} should PASS`);
        assert.equal(detail.run.score, 100, `Hardened ${provider} should score 100`);
        assert.equal(detail.run.failedInvariants, 0, `Hardened ${provider} must have 0 failed invariants`);
        assert.equal(detail.run.duplicateSideEffects, 0, `Hardened ${provider} must have 0 duplicate side effects`);
      }
    } finally {
      await srv.close();
    }
  });

  it('SEC-12: hardened sandbox survives 50-way concurrent burst with exact-once state', async () => {
    const srv = await createHookanvilServer({
      port: 0,
      dbPath: ':memory:',
      disableRateLimits: true,
    });
    try {
      const detail = await srv.runner.runCampaign({
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        seed: 99,
        concurrency: 50,
        enabledPillars: ['P2_CONCURRENCY', 'P6_STATE_INVARIANTS'],
      });
      assert.equal(detail.run.verdict, 'PASS');
      assert.equal(detail.run.duplicateSideEffects, 0);
      assert.equal(detail.deliveries.length, 50);
    } finally {
      await srv.close();
    }
  });

  it('catches bugs across all 6 pillars on /sandbox/vulnerable and produces rich diff vs hardened + JUnit XML', async () => {
    const srv = await createHookanvilServer({
      port: 0,
      dbPath: ':memory:',
      disableRateLimits: true,
    });
    try {
      const vuln = await srv.runner.runCampaign({
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `${srv.origin}/sandbox/vulnerable/stripe`,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
        seed: 42,
        concurrency: 10,
        ackTimeoutMs: 1500,
        sandboxSlowDelayMs: 1650,
      });

      assert.equal(vuln.run.verdict, 'FAIL');
      assert.ok((vuln.run.score ?? 100) < 50, `Expected low vulnerable score, got ${String(vuln.run.score)}`);
      assert.equal(vuln.pillars.every((p) => p.status === 'fail'), true, 'All 6 pillars should fail on vulnerable');

      const hard = await srv.runner.runCampaign({
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
        seed: 42,
        concurrency: 10,
        ackTimeoutMs: 1500,
      });

      assert.equal(hard.run.verdict, 'PASS');
      assert.equal(hard.run.score, 100);

      // Run-vs-Run Diff via computeRunDiff & HTTP API
      const diff = computeRunDiff(vuln, hard);
      assert.ok(diff.deltas.scoreDelta > 50);
      assert.ok(diff.deltas.failedInvariantsDelta < 0);
      assert.ok((diff.deltas.duplicateSideEffectsDelta ?? 0) < 0);
      assert.ok(diff.invariantDiffs.some((d) => d.transition === 'FIXED'));

      const diffHttp = await apiRequest(
        srv.origin,
        'GET',
        `/api/diff?base=${vuln.run.id}&head=${hard.run.id}`
      );
      assert.equal(diffHttp.status, 200);

      // JUnit XML via helper & HTTP API (never includes raw secret)
      const junitXml = generateJUnitXml(vuln);
      assert.match(junitXml, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
      assert.match(junitXml, /<testsuite /);
      assert.match(junitXml, /<failure message=/);
      assert.equal(junitXml.includes(SANDBOX_DEFAULT_PRIMARY_SECRET), false);

      const junitHttp = await apiRequest(srv.origin, 'GET', `/api/runs/${vuln.run.id}/junit`);
      assert.equal(junitHttp.status, 200);
      assert.match(junitHttp.text, /<testsuites name="hookanvil"/);
    } finally {
      await srv.close();
    }
  });

  it('achieves 100% True Positive / 0% False Positive across all 8 isolated single-bug fault sandboxes + hardened', async () => {
    const accuracy = await runAccuracyMatrixBenchmark(42);
    assert.equal(accuracy.totalTargets, 9);
    assert.equal(accuracy.truePositives, ALL_FAULT_BUG_IDS.length);
    assert.equal(accuracy.falsePositives, 0);
    assert.equal(accuracy.falseNegatives, 0);
    assert.equal(accuracy.precision, 1);
    assert.equal(accuracy.recall, 1);
    assert.equal(accuracy.allMatched, true);

    for (const bugId of ALL_FAULT_BUG_IDS) {
      const entry = accuracy.matrix.find((m) => m.target === bugId);
      assert.ok(entry, `Missing matrix row for ${bugId}`);
      assert.equal(entry.matched, true, `Mismatch for ${bugId}: ${JSON.stringify(entry)}`);
      assert.deepEqual(entry.missedFaults, []);
      assert.deepEqual(entry.falsePositives, []);
      assert.deepEqual(
        [...entry.actualFailingPillars].sort(),
        [...FAULT_BUG_SPECS_BY_ID[bugId].expectedFailingPillars].sort()
      );
    }
  });

  it('streams live SSE telemetry and replays finished runs via GET /api/runs/:id/stream', async () => {
    const srv = await createHookanvilServer({
      port: 0,
      dbPath: ':memory:',
      disableRateLimits: true,
    });
    try {
      const createRes = await apiRequest(srv.origin, 'POST', '/api/runs', {
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
        seed: 7,
        concurrency: 4,
      });
      assert.equal(createRes.status, 202);
      const created = createRes.json() as { runId: string; status: string };
      assert.equal(created.status, 'running');

      const sseRes = await apiRequest(srv.origin, 'GET', `/api/runs/${created.runId}/stream`);
      assert.equal(sseRes.status, 200);
      assert.match(sseRes.text, /event: pillar\.scored/);
      assert.match(sseRes.text, /event: run\.completed/);

      // Second SSE connection after completion immediately replays summary + run.completed
      const replayRes = await apiRequest(srv.origin, 'GET', `/api/runs/${created.runId}/stream`);
      assert.equal(replayRes.status, 200);
      assert.match(replayRes.text, /event: run\.started/);
      assert.match(replayRes.text, /event: pillar\.scored/);
      assert.match(replayRes.text, /event: run\.completed/);

      // Delete cascades cleanly
      const delRes = await apiRequest(srv.origin, 'DELETE', `/api/runs/${created.runId}`);
      assert.equal(delRes.status, 200);
      const missingRes = await apiRequest(srv.origin, 'GET', `/api/runs/${created.runId}`);
      assert.equal(missingRes.status, 404);
    } finally {
      await srv.close();
    }
  });

  it('captures raw webhook payloads in /inbox/:channel and promotes them to chaos campaigns', async () => {
    const srv = await createHookanvilServer({
      port: 0,
      dbPath: ':memory:',
      disableRateLimits: true,
    });
    try {
      const ingest = await apiRequest(
        srv.origin,
        'POST',
        '/inbox/stripe-dev?env=local',
        { id: 'evt_live_99', type: 'payment_intent.succeeded', amount: 1200 },
        { 'Stripe-Signature': 't=1700000000,v1=abcdef', Authorization: 'Bearer secret_should_redact' }
      );
      assert.equal(ingest.status, 200);
      const ingested = ingest.json() as { captured: boolean; captureId: string; detectedProvider: string };
      assert.equal(ingested.captured, true);
      assert.equal(ingested.detectedProvider, 'stripe');

      const listRes = await apiRequest(srv.origin, 'GET', '/api/inbox?channel=stripe-dev');
      assert.equal(listRes.status, 200);
      const listed = listRes.json() as { total: number; captures: Array<{ id: string }> };
      assert.equal(listed.total, 1);
      assert.equal(listed.captures[0]!.id, ingested.captureId);

      const detailRes = await apiRequest(srv.origin, 'GET', `/api/inbox/${ingested.captureId}`);
      assert.equal(detailRes.status, 200);
      const detail = detailRes.json() as { capture: { headers: Record<string, string> } };
      assert.equal(detail.capture.headers['authorization'], '[REDACTED]');

      const promoteRes = await apiRequest(srv.origin, 'POST', `/api/inbox/${ingested.captureId}/promote`, {});
      assert.equal(promoteRes.status, 200);
      const promoted = promoteRes.json() as {
        suggestedConfig: { scenarioId: string; provider: string; sourceCaptureId: string };
      };
      assert.equal(promoted.suggestedConfig.scenarioId, 'custom-replay');
      assert.equal(promoted.suggestedConfig.provider, 'stripe');
      assert.equal(promoted.suggestedConfig.sourceCaptureId, ingested.captureId);

      const delRes = await apiRequest(srv.origin, 'DELETE', `/api/inbox/${ingested.captureId}`);
      assert.equal(delRes.status, 200);
    } finally {
      await srv.close();
    }
  });

  it('enforces strict CLI exit codes (0 pass, 1 fail, 2 config/SSRF error) and writes JUnit/JSON artifacts', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hookanvil-cli-test-'));
    const junitFile = path.join(tmpDir, 'report.xml');
    const jsonFile = path.join(tmpDir, 'report.json');

    try {
      const passCode = await executeCli([
        'run',
        '--target',
        'sandbox:hardened',
        '--no-persist',
        '--seed',
        '42',
        '--junit',
        junitFile,
        '--json',
        jsonFile,
      ]);
      assert.equal(passCode, CLI_EXIT_CODES.PASS);
      assert.equal(fs.existsSync(junitFile), true);
      assert.equal(fs.existsSync(jsonFile), true);

      const failCode = await executeCli([
        'run',
        '--target',
        'sandbox:vulnerable',
        '--no-persist',
        '--seed',
        '42',
        '--pillars',
        'P1_CRYPTO,P2_CONCURRENCY',
      ]);
      assert.equal(failCode, CLI_EXIT_CODES.INVARIANT_FAILURE);

      const ssrfErrCode = await executeCli([
        'run',
        '--target',
        'http://169.254.169.254/latest/meta-data/',
        '--secret',
        'whsec_test_123456',
        '--no-persist',
      ]);
      assert.equal(ssrfErrCode, CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
