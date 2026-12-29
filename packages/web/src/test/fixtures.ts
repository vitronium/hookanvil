import {
  ALL_PILLAR_IDS,
  INVARIANT_DEFINITIONS,
  PILLAR_SPECS,
  type DeliveryRecord,
  type InboxCaptureDetail,
  type InboxCaptureSummary,
  type InvariantResult,
  type PillarResult,
  type RunDetail,
  type RunDiffResponse,
  type RunSummary,
} from '@hookanvil/shared';

export const XSS_PAYLOAD = '<script>alert(1)</script><img src=x onerror=alert(1)>';

export function makeMockDeliveries(runId = 'run_vuln_01'): DeliveryRecord[] {
  return [
    {
      id: 'dlv_crypto_missing',
      runId,
      pillarId: 'P1_CRYPTO',
      probeKind: 'crypto_missing_sig',
      probeLabel: 'Missing Signature Header',
      sequenceIndex: 0,
      eventId: 'evt_crypto_01',
      eventType: 'checkout.session.completed',
      causalEntityId: null,
      causalSeq: null,
      expectedCausalSeq: null,
      isOutOfOrder: false,
      burstGroupId: null,
      retryChainId: null,
      retryAttempt: 0,
      abortedMidResponse: false,
      startedOffsetUs: 1_000,
      launchSkewUs: null,
      latencyUs: 4_500,
      statusCode: 200,
      networkError: null,
      requestMethod: 'POST',
      requestUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/stripe',
      requestHeaders: {
        'Content-Type': 'application/json',
        'X-Stripe-Delivery-Id': 'dlv_header_01',
      },
      requestBodyRaw: '{"id":"evt_crypto_01","type":"checkout.session.completed"}',
      responseHeaders: {
        'content-type': 'application/json',
      },
      responseBodyRaw: '{"received":true,"accepted":true}',
      signatureMeta: {
        provider: 'stripe',
        algorithm: 'HMAC-SHA256',
        encoding: 'hex',
        headerName: 'Stripe-Signature',
        headerValue: null,
        timestampSec: 1798479000,
        canonicalPreview: '1798479000.{"id":"evt_crypto_01","type":"checkout.session.completed"}',
        canonicalByteLength: 69,
        signedWith: 'none',
        mutatedAfterSign: false,
        secretFingerprint: null,
        notes: 'Signature header intentionally omitted.',
      },
      createdAt: '2026-12-28T17:30:00.001Z',
    },
    {
      id: 'dlv_burst_1',
      runId,
      pillarId: 'P2_CONCURRENCY',
      probeKind: 'concurrency_burst',
      probeLabel: 'Concurrent Burst Duplicate #1',
      sequenceIndex: 1,
      eventId: 'evt_burst_01',
      eventType: 'checkout.session.completed',
      causalEntityId: null,
      causalSeq: null,
      expectedCausalSeq: null,
      isOutOfOrder: false,
      burstGroupId: 'burst_seed42',
      retryChainId: null,
      retryAttempt: 0,
      abortedMidResponse: false,
      startedOffsetUs: 25_000,
      launchSkewUs: 0,
      latencyUs: 24_000,
      statusCode: 200,
      networkError: null,
      requestMethod: 'POST',
      requestUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/stripe',
      requestHeaders: {
        'Content-Type': 'application/json',
        'Stripe-Signature': 't=1798479000,v1=abcdef123456',
      },
      requestBodyRaw: '{"id":"evt_burst_01","type":"checkout.session.completed"}',
      responseHeaders: { 'content-type': 'application/json' },
      responseBodyRaw: '{"received":true}',
      signatureMeta: {
        provider: 'stripe',
        algorithm: 'HMAC-SHA256',
        encoding: 'hex',
        headerName: 'Stripe-Signature',
        headerValue: 't=1798479000,v1=abcdef123456',
        timestampSec: 1798479000,
        canonicalPreview: '1798479000.{"id":"evt_burst_01"}',
        canonicalByteLength: 32,
        signedWith: 'primary',
        mutatedAfterSign: false,
        secretFingerprint: 'sha256:9f86d081884c',
      },
      createdAt: '2026-12-28T17:30:00.025Z',
    },
    {
      id: 'dlv_burst_2',
      runId,
      pillarId: 'P2_CONCURRENCY',
      probeKind: 'concurrency_burst',
      probeLabel: 'Concurrent Burst Duplicate #2',
      sequenceIndex: 2,
      eventId: 'evt_burst_01',
      eventType: 'checkout.session.completed',
      causalEntityId: null,
      causalSeq: null,
      expectedCausalSeq: null,
      isOutOfOrder: false,
      burstGroupId: 'burst_seed42',
      retryChainId: null,
      retryAttempt: 0,
      abortedMidResponse: false,
      startedOffsetUs: 25_240,
      launchSkewUs: 240,
      latencyUs: 23_800,
      statusCode: 200,
      networkError: null,
      requestMethod: 'POST',
      requestUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/stripe',
      requestHeaders: {
        'Content-Type': 'application/json',
        'Stripe-Signature': 't=1798479000,v1=abcdef123456',
      },
      requestBodyRaw: '{"id":"evt_burst_01","type":"checkout.session.completed"}',
      responseHeaders: { 'content-type': 'application/json' },
      responseBodyRaw: '{"received":true}',
      signatureMeta: {
        provider: 'stripe',
        algorithm: 'HMAC-SHA256',
        encoding: 'hex',
        headerName: 'Stripe-Signature',
        headerValue: 't=1798479000,v1=abcdef123456',
        timestampSec: 1798479000,
        canonicalPreview: '1798479000.{"id":"evt_burst_01"}',
        canonicalByteLength: 32,
        signedWith: 'primary',
        mutatedAfterSign: false,
        secretFingerprint: 'sha256:9f86d081884c',
      },
      createdAt: '2026-12-28T17:30:00.025Z',
    },
    {
      id: 'dlv_causal_ooo',
      runId,
      pillarId: 'P3_CAUSAL_ORDER',
      probeKind: 'causal_out_of_order',
      probeLabel: 'Out-of-Order Terminal Event',
      sequenceIndex: 3,
      eventId: 'evt_ord_3',
      eventType: 'customer.subscription.deleted',
      causalEntityId: 'sub_42',
      causalSeq: 3,
      expectedCausalSeq: 1,
      isOutOfOrder: true,
      burstGroupId: null,
      retryChainId: null,
      retryAttempt: 0,
      abortedMidResponse: false,
      startedOffsetUs: 70_000,
      launchSkewUs: null,
      latencyUs: 6_200,
      statusCode: 200,
      networkError: null,
      requestMethod: 'POST',
      requestUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/stripe',
      requestHeaders: {
        'Content-Type': 'application/json',
        'Stripe-Signature': 't=1798479000,v1=1234567890ab',
      },
      requestBodyRaw: '{"id":"evt_ord_3","type":"customer.subscription.deleted"}',
      responseHeaders: { 'content-type': 'application/json' },
      responseBodyRaw: '{"state":"canceled"}',
      signatureMeta: {
        provider: 'stripe',
        algorithm: 'HMAC-SHA256',
        encoding: 'hex',
        headerName: 'Stripe-Signature',
        headerValue: 't=1798479000,v1=1234567890ab',
        timestampSec: 1798479000,
        canonicalPreview: '1798479000.{"id":"evt_ord_3"}',
        canonicalByteLength: 29,
        signedWith: 'primary',
        mutatedAfterSign: false,
        secretFingerprint: 'sha256:9f86d081884c',
      },
      createdAt: '2026-12-28T17:30:00.070Z',
    },
    {
      id: 'dlv_retry_slow',
      runId,
      pillarId: 'P4_TIMEOUT_RETRY',
      probeKind: 'retry_backoff_attempt',
      probeLabel: 'Dropped-ACK Backoff Retry #1',
      sequenceIndex: 4,
      eventId: 'evt_retry_01',
      eventType: 'invoice.paid',
      causalEntityId: null,
      causalSeq: null,
      expectedCausalSeq: null,
      isOutOfOrder: false,
      burstGroupId: null,
      retryChainId: 'retry_chain_01',
      retryAttempt: 1,
      abortedMidResponse: false,
      startedOffsetUs: 100_000,
      launchSkewUs: null,
      latencyUs: 1_820_000,
      statusCode: 200,
      networkError: null,
      requestMethod: 'POST',
      requestUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/stripe',
      requestHeaders: {
        'Content-Type': 'application/json',
        'Stripe-Signature': 't=1798479001,v1=fedcba987654',
      },
      requestBodyRaw: '{"id":"evt_retry_01","type":"invoice.paid"}',
      responseHeaders: { 'content-type': 'application/json' },
      responseBodyRaw: '{"received":true}',
      signatureMeta: {
        provider: 'stripe',
        algorithm: 'HMAC-SHA256',
        encoding: 'hex',
        headerName: 'Stripe-Signature',
        headerValue: 't=1798479001,v1=fedcba987654',
        timestampSec: 1798479001,
        canonicalPreview: '1798479001.{"id":"evt_retry_01"}',
        canonicalByteLength: 32,
        signedWith: 'primary',
        mutatedAfterSign: false,
        secretFingerprint: 'sha256:9f86d081884c',
      },
      createdAt: '2026-12-28T17:30:00.100Z',
    },
  ];
}

export function makeMockRunDetail(overrides?: Partial<RunDetail>): RunDetail {
  const runId = 'run_vuln_01';
  const deliveries = makeMockDeliveries(runId);

  const invariants: InvariantResult[] = INVARIANT_DEFINITIONS.map((def, idx) => {
    const failed =
      def.id === 'INV-CRYPTO-01' ||
      def.id === 'INV-CONC-02' ||
      def.id === 'INV-ORDER-02' ||
      def.id === 'INV-RETRY-01' ||
      def.id === 'INV-STATE-01';
    return {
      id: `inv_res_${idx}`,
      runId,
      pillarId: def.pillarId,
      invariantId: def.id,
      title: def.title,
      status: failed ? 'fail' : 'pass',
      expected: def.description,
      actual: failed
        ? `Failed check on ${def.id}: vulnerable receiver violated contract`
        : `Verified cleanly on ${def.id}`,
      remediation: def.remediation,
      relatedDeliveryIds:
        def.id === 'INV-CRYPTO-01'
          ? ['dlv_crypto_missing']
          : def.id === 'INV-CONC-02'
            ? ['dlv_burst_1', 'dlv_burst_2']
            : [],
    };
  });

  const pillars: PillarResult[] = PILLAR_SPECS.map((spec) => {
    const pInvs = invariants.filter((i) => i.pillarId === spec.id);
    const passedCount = pInvs.filter((i) => i.status === 'pass').length;
    const failedCount = pInvs.filter((i) => i.status === 'fail').length;
    const score =
      pInvs.length > 0 ? Math.round((passedCount / pInvs.length) * 100) : 100;
    return {
      id: `pil_${spec.id}`,
      runId,
      pillarId: spec.id,
      status: failedCount > 0 ? 'fail' : 'pass',
      score,
      passedCount,
      failedCount,
      warnCount: 0,
      skipCount: 0,
      summary: `${passedCount}/${pInvs.length} invariants passed`,
    };
  });

  return {
    run: {
      id: runId,
      label: 'Vulnerable Sandbox Baseline',
      status: 'completed',
      verdict: 'FAIL',
      score: 38,
      provider: 'stripe',
      scenarioId: 'stripe-checkout',
      targetUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/stripe',
      stateProbeUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/state',
      seed: 42,
      secretPrefix: 'whsec_****',
      secretFingerprint: 'sha256:9f86d081884c',
      hasSecondarySecret: true,
      sourceCaptureId: null,
      totalDeliveries: deliveries.length,
      passedInvariants: 13,
      failedInvariants: 5,
      warnInvariants: 0,
      p50LatencyMs: 6.2,
      p95LatencyMs: 1820.0,
      duplicateSideEffects: 9,
      durationMs: 1950,
      createdAt: '2026-12-28T17:30:00.000Z',
      startedAt: '2026-12-28T17:30:00.000Z',
      finishedAt: '2026-12-28T17:30:01.950Z',
      config: {
        provider: 'stripe',
        scenarioId: 'stripe-checkout',
        targetUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/stripe',
        stateProbeUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/state',
        sandboxResetUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/reset',
        seed: 42,
        concurrency: 10,
        ackTimeoutMs: 1500,
        replayWindowSec: 300,
        enabledPillars: [...ALL_PILLAR_IDS],
        hasSecondarySecret: true,
        secretPrefix: 'whsec_****',
        secretFingerprint: 'sha256:9f86d081884c',
        customSigner: null,
        sourceCaptureId: null,
        label: 'Vulnerable Sandbox Baseline',
      },
      error: null,
    },
    pillars,
    invariants,
    deliveries,
    stateProbeSnapshot: null,
    metrics: {
      p50LatencyMs: 6.2,
      p95LatencyMs: 1820.0,
      p99LatencyMs: 1820.0,
      maxLatencyMs: 1820.0,
      maxBurstSkewUs: 240,
      p95BurstSkewUs: 240,
      totalDeliveries: deliveries.length,
      duplicateSideEffects: 9,
    },
    ...overrides,
  };
}

export function makeMockRunSummaries(): [RunSummary, RunSummary] {
  const baseDetail = makeMockRunDetail();
  const base: RunSummary = { ...baseDetail.run };
  const head: RunSummary = {
    ...base,
    id: 'run_hard_02',
    label: 'Hardened Reference Receiver',
    verdict: 'PASS',
    score: 100,
    targetUrl: 'http://127.0.0.1:4040/sandbox/hardened/stripe',
    stateProbeUrl: 'http://127.0.0.1:4040/sandbox/hardened/state',
    passedInvariants: 18,
    failedInvariants: 0,
    p50LatencyMs: 2.1,
    p95LatencyMs: 4.8,
    duplicateSideEffects: 0,
    durationMs: 145,
    createdAt: '2026-12-28T17:32:00.000Z',
  };
  return [base, head];
}

export function makeMockDiffResponse(): RunDiffResponse {
  const [base, head] = makeMockRunSummaries();
  return {
    base,
    head,
    deltas: {
      scoreDelta: 62,
      p50LatencyDeltaMs: -4.1,
      p95LatencyDeltaMs: -1815.2,
      duplicateSideEffectsDelta: -9,
      failedInvariantsDelta: -5,
    },
    pillarDiffs: PILLAR_SPECS.map((spec) => ({
      pillarId: spec.id,
      name: spec.name,
      baseStatus: spec.id === 'P5_SCHEMA_DRIFT' ? 'pass' : 'fail',
      headStatus: 'pass',
      baseScore: spec.id === 'P5_SCHEMA_DRIFT' ? 100 : 40,
      headScore: 100,
      scoreDelta: spec.id === 'P5_SCHEMA_DRIFT' ? 0 : 60,
    })),
    invariantDiffs: [
      {
        invariantId: 'INV-CRYPTO-01',
        pillarId: 'P1_CRYPTO',
        title: 'Missing Signature Rejected',
        baseStatus: 'fail',
        headStatus: 'pass',
        transition: 'FIXED',
        baseActual: 'HTTP 200 (accepted unsigned request)',
        headActual: 'HTTP 401 Unauthorized',
      },
      {
        invariantId: 'INV-CONC-02',
        pillarId: 'P2_CONCURRENCY',
        title: 'Atomic Deduplication Under TOCTOU Race',
        baseStatus: 'fail',
        headStatus: 'pass',
        transition: 'FIXED',
        baseActual: '10 side effects recorded for burst event',
        headActual: '1 side effect recorded (exact-once)',
      },
      {
        invariantId: 'INV-DRIFT-01',
        pillarId: 'P5_SCHEMA_DRIFT',
        title: 'Forward-Compatible Unknown Fields',
        baseStatus: 'pass',
        headStatus: 'fail',
        transition: 'REGRESSED',
        baseActual: 'HTTP 200 OK',
        headActual: 'HTTP 500 Strict Schema Crash',
      },
    ],
  };
}

export function makeMockInboxSummary(
  id = 'cap_xss_01',
  channel = 'xss_check'
): InboxCaptureSummary {
  return {
    id,
    channel,
    method: 'POST',
    path: `/inbox/${channel}`,
    byteLength: 128,
    contentType: 'application/json',
    detectedProvider: 'stripe',
    receivedAt: '2026-12-28T17:35:00.000Z',
  };
}

export function makeMockXssInboxDetail(): InboxCaptureDetail {
  return {
    ...makeMockInboxSummary('cap_xss_01', 'xss_check'),
    query: { probe: XSS_PAYLOAD },
    headers: {
      'content-type': 'application/json',
      'stripe-signature': 't=1798479000,v1=deadbeef',
      'x-evil-header': XSS_PAYLOAD,
    },
    rawBody: `{"html":"${XSS_PAYLOAD}","type":"checkout.session.completed"}`,
    parsedJson: {
      html: XSS_PAYLOAD,
      type: 'checkout.session.completed',
    },
    sourceIp: '127.0.0.1',
  };
}
