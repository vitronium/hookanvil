import http from 'node:http';
import {
  ALL_FAULT_BUG_IDS,
  DEFAULT_ACK_TIMEOUT_MS,
  DEFAULT_CONCURRENCY,
  DEFAULT_SEED,
  FAULT_BUG_SPECS_BY_ID,
  HOOKANVIL_VERSION,
  SANDBOX_DEFAULT_PRIMARY_SECRET,
  SANDBOX_DEFAULT_SECONDARY_SECRET,
  type AccuracyBenchResult,
  type AccuracyMatrixEntry,
  type BenchSuiteId,
  type BenchmarkReport,
  type BurstSkewBenchResult,
  type BurstSkewLevelResult,
  type CampaignOverheadBenchResult,
  type InvariantId,
  type PillarId,
  type ThroughputBenchResult,
  type ThroughputSizeResult,
} from '@hookanvil/shared';
import { dispatchBarrierBurst, dispatchSingle } from './dispatcher.js';
import { percentile } from './evaluator.js';
import { signWebhook } from './providers.js';
import { validateAndResolveTargetUrl } from './security.js';
import { createHookanvilServer } from './server.js';
import { HookanvilStorage } from './storage.js';

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

async function startFastAckServer(): Promise<{ server: http.Server; url: string; close: () => Promise<void> }> {
  const server = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    server,
    url: `http://127.0.0.1:${port}/ack`,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      }),
  };
}

export async function runBurstSkewBenchmark(): Promise<BurstSkewBenchResult> {
  const fast = await startFastAckServer();
  try {
    const target = await validateAndResolveTargetUrl(fast.url, { allowRemote: false });
    const levels: BurstSkewLevelResult[] = [];
    const payload = JSON.stringify({ id: 'evt_skew_bench', amount: 4200 });
    const signed = signWebhook({
      provider: 'stripe',
      rawBody: payload,
      eventType: 'invoice.paid',
      deliveryId: 'skew-bench-delivery',
      secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
      timestampSec: Math.floor(Date.now() / 1000),
    });

    for (const concurrency of [10, 50, 100]) {
      const iterations = 3;
      const allSkews: number[] = [];

      for (let iter = 0; iter < iterations; iter++) {
        const originNs = process.hrtime.bigint();
        const specs = Array.from({ length: concurrency }, () => ({
          target,
          headers: signed.headers,
          rawBodyBuffer: signed.rawBodyBuffer,
          timeoutMs: 5000,
          campaignOriginNs: originNs,
        }));
        const results = await dispatchBarrierBurst(specs);
        for (const r of results) {
          if (r.launchSkewUs !== null) allSkews.push(r.launchSkewUs);
        }
      }

      levels.push({
        concurrency,
        iterations,
        p50SkewUs: Math.round(percentile(allSkews, 50)),
        p95SkewUs: Math.round(percentile(allSkews, 95)),
        p99SkewUs: Math.round(percentile(allSkews, 99)),
        maxSkewUs: allSkews.length > 0 ? Math.max(...allSkews) : 0,
      });
    }

    return { levels };
  } finally {
    await fast.close();
  }
}

export async function runThroughputBenchmark(): Promise<ThroughputBenchResult> {
  const fast = await startFastAckServer();
  try {
    const target = await validateAndResolveTargetUrl(fast.url, { allowRemote: false });
    const sizes = [1024, 16 * 1024, 128 * 1024];
    const results: ThroughputSizeResult[] = [];
    const agent = new http.Agent({ keepAlive: true, maxSockets: 16 });

    try {
      for (const payloadBytes of sizes) {
        const fillerLen = Math.max(16, payloadBytes - 64);
        const body = JSON.stringify({
          id: `evt_tput_${payloadBytes}`,
          pad: 'a'.repeat(fillerLen),
        });
        const tsSec = Math.floor(Date.now() / 1000);

        // 1. Pure signing throughput
        const signIterations = payloadBytes <= 16384 ? 1000 : 250;
        const signStartNs = process.hrtime.bigint();
        for (let i = 0; i < signIterations; i++) {
          signWebhook({
            provider: 'stripe',
            rawBody: body,
            eventType: 'invoice.paid',
            deliveryId: `dlv_${i}`,
            secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
            timestampSec: tsSec,
          });
        }
        const signElapsedSec = Number(process.hrtime.bigint() - signStartNs) / 1e9;
        const signingOpsPerSec = Math.round(signIterations / Math.max(signElapsedSec, 1e-6));

        // 2. End-to-end signed HTTP delivery throughput over loopback
        const deliveryCount = payloadBytes <= 16384 ? 60 : 30;
        const latenciesMs: number[] = [];
        const dlvStartNs = process.hrtime.bigint();
        for (let i = 0; i < deliveryCount; i++) {
          const signed = signWebhook({
            provider: 'stripe',
            rawBody: body,
            eventType: 'invoice.paid',
            deliveryId: `dlv_net_${i}`,
            secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
            timestampSec: tsSec,
          });
          const res = await dispatchSingle(
            {
              target,
              headers: signed.headers,
              rawBodyBuffer: signed.rawBodyBuffer,
              timeoutMs: 5000,
              campaignOriginNs: dlvStartNs,
            },
            agent
          );
          latenciesMs.push(res.latencyUs / 1000);
        }
        const dlvElapsedSec = Number(process.hrtime.bigint() - dlvStartNs) / 1e9;
        const signedDeliveriesPerSec = Math.round(deliveryCount / Math.max(dlvElapsedSec, 1e-6));

        results.push({
          payloadBytes,
          signingOpsPerSec,
          signedDeliveriesPerSec,
          p50DeliveryMs: round2(percentile(latenciesMs, 50)),
          p95DeliveryMs: round2(percentile(latenciesMs, 95)),
        });
      }
    } finally {
      agent.destroy();
    }

    return { results };
  } finally {
    await fast.close();
  }
}

export async function runCampaignOverheadBenchmark(
  seed = DEFAULT_SEED
): Promise<CampaignOverheadBenchResult> {
  const srv = await createHookanvilServer({
    port: 0,
    dbPath: ':memory:',
    disableRateLimits: true,
    disableConcurrencyCap: true,
  });

  try {
    const wallStartNs = process.hrtime.bigint();
    const detail = await srv.runner.runCampaign({
      provider: 'stripe',
      scenarioId: 'stripe-checkout',
      targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
      secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
      secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
      seed,
      concurrency: DEFAULT_CONCURRENCY,
      ackTimeoutMs: DEFAULT_ACK_TIMEOUT_MS,
    });
    const wallClockMs = round2(Number(process.hrtime.bigint() - wallStartNs) / 1e6);

    // Measure isolated SQLite batch persistence overhead for the exact captured deliveries
    const benchDb = new HookanvilStorage(':memory:');
    try {
      const persistStartNs = process.hrtime.bigint();
      benchDb.createRun({
        id: detail.run.id,
        config: detail.run.config,
        status: 'running',
        createdAt: detail.run.createdAt,
        startedAt: detail.run.startedAt,
      });
      benchDb.insertDeliveries(detail.deliveries);
      for (const p of detail.pillars) {
        const invs = detail.invariants.filter((i) => i.pillarId === p.pillarId);
        benchDb.upsertPillarAndInvariants(p, invs);
      }
      const persistNs = Number(process.hrtime.bigint() - persistStartNs);
      const sqlitePersistMs = round2(persistNs / 1e6);
      const perDeliveryPersistUs = Math.round(
        persistNs / 1000 / Math.max(1, detail.deliveries.length)
      );

      return {
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        totalDeliveries: detail.deliveries.length,
        wallClockMs,
        sqlitePersistMs,
        perDeliveryPersistUs,
      };
    } finally {
      benchDb.close();
    }
  } finally {
    await srv.close();
  }
}

export async function runAccuracyMatrixBenchmark(
  seed = DEFAULT_SEED
): Promise<AccuracyBenchResult> {
  const srv = await createHookanvilServer({
    port: 0,
    dbPath: ':memory:',
    disableRateLimits: true,
    disableConcurrencyCap: true,
  });

  try {
    const matrix: AccuracyMatrixEntry[] = [];
    let truePositives = 0;
    let falsePositives = 0;
    let falseNegatives = 0;

    // 1. Hardened Reference Receiver — MUST pass 100/100 with 0 false positives
    {
      const detail = await srv.runner.runCampaign({
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `${srv.origin}/sandbox/hardened/stripe`,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
        seed,
        concurrency: DEFAULT_CONCURRENCY,
        ackTimeoutMs: DEFAULT_ACK_TIMEOUT_MS,
      });

      const actualFailingPillars: PillarId[] = detail.pillars
        .filter((p) => p.status === 'fail')
        .map((p) => p.pillarId);
      const actualFailingInvariants: InvariantId[] = detail.invariants
        .filter((i) => i.status === 'fail')
        .map((i) => i.invariantId);

      const fp = actualFailingPillars;
      falsePositives += fp.length;
      const matched = detail.run.verdict === 'PASS' && fp.length === 0 && actualFailingInvariants.length === 0;

      matrix.push({
        target: 'hardened',
        verdict: detail.run.verdict ?? 'ERROR',
        expectedFailingPillars: [],
        actualFailingPillars,
        expectedPrimaryInvariants: [],
        actualFailingInvariants,
        matched,
        falsePositives: fp,
        missedFaults: [],
      });
    }

    // 2. All 8 Isolated Single-Bug Reference Receivers
    for (const bugId of ALL_FAULT_BUG_IDS) {
      const spec = FAULT_BUG_SPECS_BY_ID[bugId];
      const detail = await srv.runner.runCampaign({
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: `${srv.origin}/sandbox/fault/${bugId}/stripe`,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
        seed,
        concurrency: DEFAULT_CONCURRENCY,
        ackTimeoutMs: DEFAULT_ACK_TIMEOUT_MS,
      });

      const actualFailingPillars: PillarId[] = detail.pillars
        .filter((p) => p.status === 'fail')
        .map((p) => p.pillarId);
      const actualFailingInvariants: InvariantId[] = detail.invariants
        .filter((i) => i.status === 'fail')
        .map((i) => i.invariantId);

      const expectedPillarSet = new Set<PillarId>(spec.expectedFailingPillars);
      const actualInvSet = new Set<InvariantId>(actualFailingInvariants);

      const fp = actualFailingPillars.filter((p) => !expectedPillarSet.has(p));
      const missed = spec.expectedPrimaryInvariants.filter((inv) => !actualInvSet.has(inv));
      const missingPillars = spec.expectedFailingPillars.filter(
        (p) => !actualFailingPillars.includes(p)
      );

      const matched = fp.length === 0 && missed.length === 0 && missingPillars.length === 0;
      if (missed.length === 0 && missingPillars.length === 0) {
        truePositives++;
      } else {
        falseNegatives++;
      }
      falsePositives += fp.length;

      matrix.push({
        target: bugId,
        verdict: detail.run.verdict ?? 'ERROR',
        expectedFailingPillars: [...spec.expectedFailingPillars],
        actualFailingPillars,
        expectedPrimaryInvariants: [...spec.expectedPrimaryInvariants],
        actualFailingInvariants,
        matched,
        falsePositives: fp,
        missedFaults: missed,
      });
    }

    const precision =
      truePositives + falsePositives === 0
        ? 1
        : round2(truePositives / (truePositives + falsePositives));
    const recall =
      truePositives + falseNegatives === 0
        ? 1
        : round2(truePositives / (truePositives + falseNegatives));

    return {
      totalTargets: matrix.length,
      truePositives,
      falsePositives,
      falseNegatives,
      precision,
      recall,
      allMatched: matrix.every((m) => m.matched),
      matrix,
    };
  } finally {
    await srv.close();
  }
}

export async function runBenchmarks(
  suite: BenchSuiteId = 'all',
  seed = DEFAULT_SEED
): Promise<BenchmarkReport> {
  const report: BenchmarkReport = {
    version: HOOKANVIL_VERSION,
    nodeVersion: process.version,
    seed,
    generatedAt: new Date().toISOString(),
  };

  if (suite === 'all' || suite === 'skew') {
    report.skew = await runBurstSkewBenchmark();
  }
  if (suite === 'all' || suite === 'throughput') {
    report.throughput = await runThroughputBenchmark();
  }
  if (suite === 'all' || suite === 'campaign') {
    report.campaign = await runCampaignOverheadBenchmark(seed);
  }
  if (suite === 'all' || suite === 'accuracy') {
    report.accuracy = await runAccuracyMatrixBenchmark(seed);
  }

  return report;
}
