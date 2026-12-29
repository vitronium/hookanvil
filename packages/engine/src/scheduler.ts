import crypto from 'node:crypto';
import {
  ALL_PILLAR_IDS,
  DEFAULT_ACK_TIMEOUT_MS,
  DEFAULT_CONCURRENCY,
  MAX_ACK_TIMEOUT_MS,
  MAX_CONCURRENCY,
  MIN_ACK_TIMEOUT_MS,
  MIN_CONCURRENCY,
  PROVIDER_SPECS_BY_ID,
  isPillarId,
  isProviderId,
  isScenarioId,
  type CreateRunRequest,
  type CustomSignerOptions,
  type DeliveryRecord,
  type InvariantResult,
  type PillarId,
  type PillarResult,
  type ProbeKind,
  type ProviderId,
  type RunDetail,
  type SanitizedRunConfig,
  type ScenarioId,
  type SseEventPayloadMap,
  type SseEventType,
  type StateProbeSnapshot,
} from '@hookanvil/shared';
import {
  dispatchBarrierBurst,
  dispatchSingle,
  fetchStateProbe,
  postSandboxReset,
  type DispatchRequestSpec,
  type DispatchResponseResult,
} from './dispatcher.js';
import {
  computeOverallScoreAndVerdict,
  computeRunMetrics,
  evaluatePillar,
  type EvaluationContext,
} from './evaluator.js';
import { SeededPrng } from './prng.js';
import {
  makeNonCanonicalJson,
  mutateRawBodyAfterSigning,
  signWebhook,
  type SignedWebhookResult,
} from './providers.js';
import {
  applyTypeMismatchDrift,
  applyUnicodeNullsDrift,
  applyUnknownFieldsDrift,
  buildMalformedJsonRawBody,
  generateEventPayload,
  getScenarioSteps,
  getScenarioTerminalState,
} from './scenarios.js';
import {
  BUILTIN_SANDBOX_RESET_PATH,
  HookanvilError,
  SECURITY_LIMITS,
  computeSecretFingerprint,
  maskSecretPrefix,
  redactHeaders,
  validateAndResolveTargetUrl,
  validateCustomHeaders,
  validateCustomSignerOptions,
  type DnsLookupFn,
  type ValidatedTarget,
} from './security.js';
import type { HookanvilStorage } from './storage.js';

export type SseEmitFn = <K extends SseEventType>(event: K, payload: SseEventPayloadMap[K]) => void;

export interface SseBroadcastEvent<K extends SseEventType = SseEventType> {
  event: K;
  data: SseEventPayloadMap[K];
}

export type SseListener = (evt: SseBroadcastEvent) => void;

export interface CampaignRunnerOptions {
  storage: HookanvilStorage;
  allowRemote: boolean;
  localOrigin: string;
  dnsLookup?: DnsLookupFn;
  /** Optional custom headers for requests (e.g. from API request). */
  disableConcurrencyCap?: boolean;
}

export interface ExtendedCreateRunRequest extends CreateRunRequest {
  customHeaders?: Record<string, string> | null;
  /** Optional override for built-in sandbox slowDelayMs when resetting. */
  sandboxSlowDelayMs?: number;
  /** Optional override for overall campaign wall-clock timeout (clamped to MAX_CAMPAIGN_TIMEOUT_MS). */
  campaignTimeoutMs?: number;
}

export interface PreparedCampaign {
  runId: string;
  createdAt: string;
  config: SanitizedRunConfig;
  secret: string;
  secondarySecret: string | null;
  customPayload: Record<string, unknown> | string | null;
  customHeaders: Record<string, string>;
  validatedTarget: ValidatedTarget;
  validatedStateProbe: ValidatedTarget | null;
  validatedSandboxReset: ValidatedTarget | null;
  sandboxSlowDelayMs?: number;
  campaignTimeoutMs: number;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function detectBuiltinSandboxUrls(
  targetUrl: URL
): { stateProbeUrl: string; sandboxResetUrl: string } | null {
  const pathname = targetUrl.pathname;
  const vulnMatch = /^\/sandbox\/(vulnerable|hardened)\/[^/]+$/.exec(pathname);
  if (vulnMatch) {
    const mode = vulnMatch[1]!;
    return {
      stateProbeUrl: `${targetUrl.origin}/sandbox/${mode}/state`,
      sandboxResetUrl: `${targetUrl.origin}/sandbox/${mode}/reset`,
    };
  }
  const faultMatch = /^\/sandbox\/fault\/([^/]+)\/[^/]+$/.exec(pathname);
  if (faultMatch) {
    const bugId = faultMatch[1]!;
    return {
      stateProbeUrl: `${targetUrl.origin}/sandbox/fault/${bugId}/state`,
      sandboxResetUrl: `${targetUrl.origin}/sandbox/fault/${bugId}/reset`,
    };
  }
  return null;
}

function countPlannedDeliveries(
  enabledPillars: PillarId[],
  concurrency: number,
  hasSecondarySecret: boolean,
  lifecycleStepCount: number
): number {
  let total = 0;
  for (const pillar of enabledPillars) {
    switch (pillar) {
      case 'P1_CRYPTO':
        total += hasSecondarySecret ? 8 : 7;
        break;
      case 'P2_CONCURRENCY':
        total += concurrency;
        break;
      case 'P3_CAUSAL_ORDER':
        total += lifecycleStepCount;
        break;
      case 'P4_TIMEOUT_RETRY':
        total += 3;
        break;
      case 'P5_SCHEMA_DRIFT':
        total += 5;
        break;
      case 'P6_STATE_INVARIANTS':
        break;
    }
  }
  return total;
}

export class CampaignRunner {
  private readonly storage: HookanvilStorage;
  private readonly allowRemote: boolean;
  private localOrigin: string;
  private readonly dnsLookup?: DnsLookupFn;
  private readonly disableConcurrencyCap: boolean;

  private readonly activeRunIds = new Set<string>();
  private readonly activeRunEvents = new Map<string, SseBroadcastEvent[]>();
  private readonly subscribers = new Map<string, Set<SseListener>>();

  constructor(opts: CampaignRunnerOptions) {
    this.storage = opts.storage;
    this.allowRemote = opts.allowRemote;
    this.localOrigin = opts.localOrigin;
    this.dnsLookup = opts.dnsLookup;
    this.disableConcurrencyCap = opts.disableConcurrencyCap ?? false;
  }

  setLocalOrigin(origin: string): void {
    this.localOrigin = origin;
  }

  getActiveRunCount(): number {
    return this.activeRunIds.size;
  }

  isRunActive(runId: string): boolean {
    return this.activeRunIds.has(runId);
  }

  subscribe(runId: string, listener: SseListener): () => void {
    let set = this.subscribers.get(runId);
    if (!set) {
      set = new Set();
      this.subscribers.set(runId, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
      if (set && set.size === 0) {
        this.subscribers.delete(runId);
      }
    };
  }

  /**
   * Subscribes to an active run AND synchronously replays any events already emitted
   * (such as run.started or early deliveries) so live SSE clients never miss run.started (QA-02).
   */
  subscribeWithReplay(runId: string, listener: SseListener): () => void {
    const buffered = this.activeRunEvents.get(runId);
    let terminated = false;
    if (buffered) {
      for (const evt of buffered) {
        try {
          listener(evt);
        } catch {
          // ignore subscriber errors
        }
        if (evt.event === 'run.completed' || evt.event === 'run.failed') {
          terminated = true;
          break;
        }
      }
    }
    if (terminated) {
      return () => undefined;
    }
    return this.subscribe(runId, listener);
  }

  private emit<K extends SseEventType>(
    runId: string,
    event: K,
    data: SseEventPayloadMap[K]
  ): void {
    const frame: SseBroadcastEvent<K> = { event, data };
    const log = this.activeRunEvents.get(runId);
    if (log) {
      log.push(frame);
    }
    const set = this.subscribers.get(runId);
    if (!set) return;
    for (const listener of set) {
      try {
        listener(frame);
      } catch {
        // Never allow subscriber write error to disrupt campaign execution
      }
    }
  }

  async prepareCampaign(rawReq: ExtendedCreateRunRequest): Promise<PreparedCampaign> {
    if (!this.disableConcurrencyCap && this.activeRunIds.size >= SECURITY_LIMITS.MAX_ACTIVE_CAMPAIGNS) {
      throw new HookanvilError(
        'RATE_LIMITED',
        429,
        `Maximum concurrent active campaigns (${SECURITY_LIMITS.MAX_ACTIVE_CAMPAIGNS}) reached. Wait for a running campaign to finish.`
      );
    }

    if (!rawReq || typeof rawReq !== 'object') {
      throw new HookanvilError('VALIDATION_ERROR', 400, 'Request body must be a JSON object.');
    }

    if (!isProviderId(rawReq.provider)) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `Invalid provider: '${String(rawReq.provider)}'.`
      );
    }
    const provider: ProviderId = rawReq.provider;

    if (!isScenarioId(rawReq.scenarioId)) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `Invalid scenarioId: '${String(rawReq.scenarioId)}'.`
      );
    }
    const scenarioId: ScenarioId = rawReq.scenarioId;

    if (typeof rawReq.secret !== 'string' || rawReq.secret.length === 0) {
      throw new HookanvilError('VALIDATION_ERROR', 400, 'secret is required and must be a non-empty string.');
    }
    if (rawReq.secret.length > SECURITY_LIMITS.MAX_SECRET_LENGTH) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `secret exceeds maximum length of ${SECURITY_LIMITS.MAX_SECRET_LENGTH} characters.`
      );
    }

    let secondarySecret: string | null = null;
    if (rawReq.secondarySecret !== undefined && rawReq.secondarySecret !== null && rawReq.secondarySecret !== '') {
      if (typeof rawReq.secondarySecret !== 'string') {
        throw new HookanvilError('VALIDATION_ERROR', 400, 'secondarySecret must be a string.');
      }
      if (rawReq.secondarySecret.length > SECURITY_LIMITS.MAX_SECRET_LENGTH) {
        throw new HookanvilError(
          'VALIDATION_ERROR',
          400,
          `secondarySecret exceeds maximum length of ${SECURITY_LIMITS.MAX_SECRET_LENGTH} characters.`
        );
      }
      secondarySecret = rawReq.secondarySecret;
    }

    // Seed validation
    let seed: number;
    if (rawReq.seed === undefined || rawReq.seed === null) {
      seed = crypto.randomInt(0, 0xffffffff);
    } else {
      if (
        typeof rawReq.seed !== 'number' ||
        !Number.isInteger(rawReq.seed) ||
        rawReq.seed < 0 ||
        rawReq.seed > 0xffffffff
      ) {
        throw new HookanvilError('VALIDATION_ERROR', 400, 'seed must be a uint32 integer (0..4294967295).');
      }
      seed = rawReq.seed;
    }

    // Concurrency validation
    const concurrency = rawReq.concurrency ?? DEFAULT_CONCURRENCY;
    if (
      typeof concurrency !== 'number' ||
      !Number.isInteger(concurrency) ||
      concurrency < MIN_CONCURRENCY ||
      concurrency > MAX_CONCURRENCY
    ) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `concurrency must be an integer between ${MIN_CONCURRENCY} and ${MAX_CONCURRENCY}.`
      );
    }

    // ACK timeout validation
    const ackTimeoutMs = rawReq.ackTimeoutMs ?? DEFAULT_ACK_TIMEOUT_MS;
    if (
      typeof ackTimeoutMs !== 'number' ||
      !Number.isInteger(ackTimeoutMs) ||
      ackTimeoutMs < MIN_ACK_TIMEOUT_MS ||
      ackTimeoutMs > MAX_ACK_TIMEOUT_MS
    ) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `ackTimeoutMs must be an integer between ${MIN_ACK_TIMEOUT_MS} and ${MAX_ACK_TIMEOUT_MS}.`
      );
    }

    // Replay window validation
    const defaultReplay = PROVIDER_SPECS_BY_ID[provider].defaultReplayWindowSec;
    const replayWindowSec = rawReq.replayWindowSec ?? defaultReplay;
    if (
      typeof replayWindowSec !== 'number' ||
      !Number.isInteger(replayWindowSec) ||
      replayWindowSec < 10 ||
      replayWindowSec > 86_400
    ) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        'replayWindowSec must be an integer between 10 and 86400.'
      );
    }

    // Enabled pillars validation
    let enabledPillars: PillarId[];
    if (rawReq.enabledPillars === undefined || rawReq.enabledPillars === null) {
      enabledPillars = [...ALL_PILLAR_IDS];
    } else {
      if (!Array.isArray(rawReq.enabledPillars) || rawReq.enabledPillars.length === 0) {
        throw new HookanvilError('VALIDATION_ERROR', 400, 'enabledPillars must be a non-empty array.');
      }
      const unique: PillarId[] = [];
      for (const p of rawReq.enabledPillars) {
        if (!isPillarId(p)) {
          throw new HookanvilError('VALIDATION_ERROR', 400, `Invalid pillarId: '${String(p)}'.`);
        }
        if (!unique.includes(p)) unique.push(p);
      }
      enabledPillars = unique;
    }

    // Custom payload size cap (1 MiB, SEC-11)
    const customPayload = rawReq.customPayload ?? null;
    if (customPayload !== null) {
      const serialized =
        typeof customPayload === 'string' ? customPayload : JSON.stringify(customPayload);
      if (Buffer.byteLength(serialized, 'utf8') > SECURITY_LIMITS.MAX_CAMPAIGN_PAYLOAD_BYTES) {
        throw new HookanvilError(
          'PAYLOAD_TOO_LARGE',
          413,
          `customPayload exceeds maximum allowed size of ${SECURITY_LIMITS.MAX_CAMPAIGN_PAYLOAD_BYTES} bytes (1 MiB).`
        );
      }
    }

    // Custom headers validation (CRLF / forbidden header defense, SEC-10)
    const customHeaders = rawReq.customHeaders
      ? validateCustomHeaders(rawReq.customHeaders as Record<string, unknown>)
      : {};

    // SSRF & DNS-Pinning validation (SEC-01, SEC-02)
    const ssrfOpts = {
      allowRemote: this.allowRemote,
      localOrigin: this.localOrigin,
      dnsLookup: this.dnsLookup,
    };

    const validatedTarget = await validateAndResolveTargetUrl(rawReq.targetUrl, ssrfOpts);

    // Auto-fill built-in sandbox stateProbeUrl & sandboxResetUrl when omitted
    const builtinSandbox = detectBuiltinSandboxUrls(validatedTarget.url);
    const effectiveStateProbeRaw =
      rawReq.stateProbeUrl !== undefined && rawReq.stateProbeUrl !== null && rawReq.stateProbeUrl !== ''
        ? rawReq.stateProbeUrl
        : builtinSandbox?.stateProbeUrl ?? null;
    const effectiveSandboxResetRaw =
      rawReq.sandboxResetUrl !== undefined && rawReq.sandboxResetUrl !== null && rawReq.sandboxResetUrl !== ''
        ? rawReq.sandboxResetUrl
        : builtinSandbox?.sandboxResetUrl ?? null;

    const validatedStateProbe = effectiveStateProbeRaw
      ? await validateAndResolveTargetUrl(effectiveStateProbeRaw, ssrfOpts)
      : null;

    // AUDIT-01: sandboxResetUrl transmits raw signing secrets; restrict strictly to loopback /sandbox/.../reset
    let validatedSandboxReset: ValidatedTarget | null = null;
    if (effectiveSandboxResetRaw) {
      const resetCandidate = await validateAndResolveTargetUrl(effectiveSandboxResetRaw, {
        ...ssrfOpts,
        allowRemote: false,
      });
      if (!BUILTIN_SANDBOX_RESET_PATH.test(resetCandidate.url.pathname)) {
        throw new HookanvilError(
          'SSRF_BLOCKED',
          403,
          `sandboxResetUrl must target a built-in loopback /sandbox/.../reset endpoint (refusing to transmit signing secrets to '${resetCandidate.url.pathname}').`
        );
      }
      validatedSandboxReset = resetCandidate;
    }

    // Total planned deliveries cap (SEC-11)
    const steps = getScenarioSteps(scenarioId);
    const totalPlanned = countPlannedDeliveries(
      enabledPillars,
      concurrency,
      secondarySecret !== null,
      steps.length
    );
    if (totalPlanned > SECURITY_LIMITS.MAX_DELIVERIES_PER_CAMPAIGN) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `Campaign plans ${totalPlanned} deliveries, exceeding maximum cap of ${SECURITY_LIMITS.MAX_DELIVERIES_PER_CAMPAIGN}.`
      );
    }

    const runId = `run_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const createdAt = new Date().toISOString();

    // AUDIT-02: validate customSigner fields against header/CRLF/forbidden-header rules
    const customSigner: CustomSignerOptions | null = validateCustomSignerOptions(rawReq.customSigner);

    // AUDIT-07 / QA-03: clamp campaign wall-clock timeout to MAX_CAMPAIGN_TIMEOUT_MS
    const requestedCampaignTimeout = rawReq.campaignTimeoutMs ?? SECURITY_LIMITS.DEFAULT_CAMPAIGN_TIMEOUT_MS;
    const campaignTimeoutMs = Math.min(
      SECURITY_LIMITS.MAX_CAMPAIGN_TIMEOUT_MS,
      Math.max(SECURITY_LIMITS.MIN_DELIVERY_TIMEOUT_MS, Math.trunc(requestedCampaignTimeout))
    );

    const config: SanitizedRunConfig = {
      provider,
      scenarioId,
      targetUrl: validatedTarget.url.toString(),
      stateProbeUrl: validatedStateProbe ? validatedStateProbe.url.toString() : null,
      sandboxResetUrl: validatedSandboxReset ? validatedSandboxReset.url.toString() : null,
      seed,
      concurrency,
      ackTimeoutMs,
      replayWindowSec,
      enabledPillars,
      hasSecondarySecret: secondarySecret !== null,
      secretPrefix: maskSecretPrefix(rawReq.secret),
      secretFingerprint: computeSecretFingerprint(rawReq.secret),
      customSigner,
      sourceCaptureId: rawReq.sourceCaptureId ?? null,
      label: rawReq.label ? String(rawReq.label).slice(0, 120) : null,
    };

    return {
      runId,
      createdAt,
      config,
      secret: rawReq.secret,
      secondarySecret,
      customPayload,
      customHeaders,
      validatedTarget,
      validatedStateProbe,
      validatedSandboxReset,
      sandboxSlowDelayMs: rawReq.sandboxSlowDelayMs,
      campaignTimeoutMs,
    };
  }

  /**
   * Starts a campaign asynchronously (used by POST /api/runs -> 202 Accepted)
   * and returns immediately after persisting the initial 'running' row.
   * Defers executePrepared() with setImmediate so HTTP 202 returns first (QA-02).
   */
  startCampaignAsync(prepared: PreparedCampaign): Promise<RunDetail> {
    this.activeRunIds.add(prepared.runId);
    this.activeRunEvents.set(prepared.runId, []);
    this.storage.createRun({
      id: prepared.runId,
      config: prepared.config,
      status: 'running',
      createdAt: prepared.createdAt,
      startedAt: prepared.createdAt,
    });

    const promise = new Promise<RunDetail>((resolve, reject) => {
      setImmediate(() => {
        this.executePrepared(prepared).then(resolve, reject);
      });
    }).finally(() => {
      this.activeRunIds.delete(prepared.runId);
      this.activeRunEvents.delete(prepared.runId);
    });
    // Prevent unhandled rejection if caller doesn't await directly (HTTP 202 path)
    promise.catch(() => undefined);
    return promise;
  }

  /**
   * Prepares and runs a campaign to completion (used by CLI, benchmarks, and unit tests).
   */
  async runCampaign(rawReq: ExtendedCreateRunRequest): Promise<RunDetail> {
    const prepared = await this.prepareCampaign(rawReq);
    return this.startCampaignAsync(prepared);
  }

  private async executePrepared(prepared: PreparedCampaign): Promise<RunDetail> {
    const {
      runId,
      config,
      secret,
      secondarySecret,
      customPayload,
      customHeaders,
      validatedTarget,
      validatedStateProbe,
      validatedSandboxReset,
      sandboxSlowDelayMs,
    } = prepared;

    const wallStartMs = Date.now();
    const campaignOriginNs = process.hrtime.bigint();
    const startedAt = new Date(wallStartMs).toISOString();
    const runStartSec = Math.floor(wallStartMs / 1000);
    const prng = new SeededPrng(config.seed);

    const steps = getScenarioSteps(config.scenarioId);
    const firstStep = steps[0]!;
    const expectedTerminalState = getScenarioTerminalState(config.scenarioId);
    const totalPlannedDeliveries = countPlannedDeliveries(
      config.enabledPillars,
      config.concurrency,
      config.hasSecondarySecret,
      steps.length
    );

    const deliverySocketTimeoutMs = Math.min(
      SECURITY_LIMITS.MAX_DELIVERY_TIMEOUT_MS,
      Math.max(config.ackTimeoutMs + 2500, SECURITY_LIMITS.DEFAULT_DELIVERY_TIMEOUT_MS)
    );

    // AUDIT-07 / QA-03: Enforce overall wall-clock campaign deadline
    const campaignDeadlineMs = wallStartMs + prepared.campaignTimeoutMs;
    const nextDeliveryTimeoutMs = (): number => {
      const remainingMs = campaignDeadlineMs - Date.now();
      if (remainingMs <= 0) {
        throw new HookanvilError(
          'INTERNAL_ERROR',
          504,
          `Campaign exceeded maximum wall-clock timeout (${prepared.campaignTimeoutMs}ms).`
        );
      }
      return Math.max(
        SECURITY_LIMITS.MIN_DELIVERY_TIMEOUT_MS,
        Math.min(deliverySocketTimeoutMs, remainingMs)
      );
    };

    this.storage.markRunStarted(runId, startedAt);
    this.emit(runId, 'run.started', {
      runId,
      seed: config.seed,
      provider: config.provider,
      scenarioId: config.scenarioId,
      targetUrl: config.targetUrl,
      totalPlannedDeliveries,
      startedAt,
    });

    const allDeliveries: DeliveryRecord[] = [];
    const pillarResults: PillarResult[] = [];
    const invariantResults: InvariantResult[] = [];
    let sequenceIndex = 0;

    let spoofEventId: string | null = null;
    let burstEventId: string | null = null;
    let causalEntityId: string | null = null;
    let droppedEventId: string | null = null;
    let latestStateProbe: StateProbeSnapshot | null = null;

    const recordDelivery = (
      pillarId: PillarId,
      probeKind: ProbeKind,
      probeLabel: string,
      eventId: string,
      eventType: string,
      signed: SignedWebhookResult,
      res: DispatchResponseResult,
      extra: {
        causalEntityId?: string | null;
        causalSeq?: number | null;
        expectedCausalSeq?: number | null;
        isOutOfOrder?: boolean;
        burstGroupId?: string | null;
        retryChainId?: string | null;
        retryAttempt?: number;
      } = {}
    ): DeliveryRecord => {
      const rec: DeliveryRecord = {
        id: `dlv_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`,
        runId,
        pillarId,
        probeKind,
        probeLabel,
        sequenceIndex: sequenceIndex++,
        eventId,
        eventType,
        causalEntityId: extra.causalEntityId ?? null,
        causalSeq: extra.causalSeq ?? null,
        expectedCausalSeq: extra.expectedCausalSeq ?? null,
        isOutOfOrder: extra.isOutOfOrder ?? false,
        burstGroupId: extra.burstGroupId ?? null,
        retryChainId: extra.retryChainId ?? null,
        retryAttempt: extra.retryAttempt ?? 0,
        abortedMidResponse: res.abortedMidResponse,
        startedOffsetUs: res.startedOffsetUs,
        launchSkewUs: res.launchSkewUs,
        latencyUs: res.latencyUs,
        statusCode: res.statusCode,
        networkError: res.networkError,
        requestMethod: 'POST',
        requestUrl: config.targetUrl,
        requestHeaders: redactHeaders(signed.headers),
        requestBodyRaw: signed.rawBodyString,
        responseHeaders: res.responseHeaders ? redactHeaders(res.responseHeaders) : null,
        responseBodyRaw: res.responseBodyRaw,
        signatureMeta: signed.signatureMeta,
        createdAt: new Date().toISOString(),
      };
      allDeliveries.push(rec);
      return rec;
    };

    const pollStateIfConfigured = async (): Promise<StateProbeSnapshot | null> => {
      if (!validatedStateProbe) return null;
      try {
        latestStateProbe = await fetchStateProbe(validatedStateProbe);
        return latestStateProbe;
      } catch {
        return latestStateProbe;
      }
    };

    const persistAndEmitDeliveries = (batch: DeliveryRecord[]) => {
      this.storage.insertDeliveries(batch);
      // QA-05: Emit monotonically incrementing completedCount (1..N) across the batch
      const batchStartCount = allDeliveries.length - batch.length;
      for (let i = 0; i < batch.length; i++) {
        this.emit(runId, 'delivery.completed', {
          runId,
          completedCount: batchStartCount + i + 1,
          totalPlannedDeliveries,
          delivery: batch[i]!,
        });
      }
    };

    const scorePersistAndEmitPillar = (pillarId: PillarId) => {
      const evalCtx: EvaluationContext = {
        runId,
        provider: config.provider,
        ackTimeoutMs: config.ackTimeoutMs,
        hasSecondarySecret: config.hasSecondarySecret,
        enabledPillars: config.enabledPillars,
        deliveries: allDeliveries,
        stateProbe: latestStateProbe,
        expectedTerminalState,
        causalEntityId,
        burstEventId,
        spoofEventId,
        droppedEventId,
      };
      const { pillar, invariants } = evaluatePillar(pillarId, evalCtx);
      pillarResults.push(pillar);
      invariantResults.push(...invariants);
      this.storage.upsertPillarAndInvariants(pillar, invariants);
      this.emit(runId, 'pillar.scored', { runId, pillar, invariants });
    };

    try {
      // Reset built-in sandbox state & synchronize signing secrets cleanly before campaign
      if (validatedSandboxReset) {
        await postSandboxReset(validatedSandboxReset, {
          primarySecret: secret,
          secondarySecret: secondarySecret ?? '',
          ...(sandboxSlowDelayMs !== undefined ? { slowDelayMs: sandboxSlowDelayMs } : {}),
        });
      }

      // =======================================================================
      // PILLAR 1: Cryptographic Integrity & Replay Window
      // =======================================================================
      if (config.enabledPillars.includes('P1_CRYPTO')) {
        const p1Batch: DeliveryRecord[] = [];

        // 1. Missing signature
        {
          const evtId = prng.nextId('evt_nosig');
          const entId = prng.nextId('ent_nosig');
          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: runStartSec,
            prng,
            customPayload,
          });
          const signed = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: runStartSec,
            mode: 'none',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Omitted signature header intentionally (INV-CRYPTO-01)',
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p1Batch.push(
            recordDelivery('P1_CRYPTO', 'crypto_missing_sig', 'Missing Signature Header', evtId, payload.eventType, signed, res)
          );
        }

        // 2. Wrong secret
        {
          const evtId = prng.nextId('evt_wrongsec');
          const entId = prng.nextId('ent_wrongsec');
          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: runStartSec,
            prng,
            customPayload,
          });
          const signed = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: runStartSec,
            mode: 'wrong',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Signed with incorrect secret key (INV-CRYPTO-02)',
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p1Batch.push(
            recordDelivery('P1_CRYPTO', 'crypto_wrong_secret', 'Wrong Signing Secret', evtId, payload.eventType, signed, res)
          );
        }

        // 3. Tampered body after signing
        {
          const evtId = prng.nextId('evt_tamper');
          const entId = prng.nextId('ent_tamper');
          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: runStartSec,
            prng,
            customPayload,
          });
          const signed = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: runStartSec,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Raw wire bytes mutated after HMAC computation (INV-CRYPTO-03)',
          });
          const tamperedStr = mutateRawBodyAfterSigning(signed.rawBodyString, prng.nextInt(1, 999));
          const tamperedSigned: SignedWebhookResult = {
            ...signed,
            rawBodyString: tamperedStr,
            rawBodyBuffer: Buffer.from(tamperedStr, 'utf8'),
            signatureMeta: {
              ...signed.signatureMeta,
              mutatedAfterSign: true,
            },
          };
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: tamperedSigned.headers,
            rawBodyBuffer: tamperedSigned.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p1Batch.push(
            recordDelivery('P1_CRYPTO', 'crypto_tampered_body', 'Post-Sign Tampered Body', evtId, payload.eventType, tamperedSigned, res)
          );
        }

        // 4. Raw-body whitespace / key-reordered non-canonical JSON (signed validly over raw bytes)
        {
          const evtId = prng.nextId('evt_rawjson');
          const entId = prng.nextId('ent_rawjson');
          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: runStartSec,
            prng,
            customPayload,
          });
          const nonCanonicalRaw = makeNonCanonicalJson(payload.payloadObj);
          const signed = signWebhook({
            provider: config.provider,
            rawBody: nonCanonicalRaw,
            eventType: payload.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: runStartSec,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Pretty-printed & key-reordered JSON validly signed over raw bytes (INV-CRYPTO-04)',
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p1Batch.push(
            recordDelivery('P1_CRYPTO', 'crypto_raw_body_whitespace', 'Raw-Body Non-Canonical JSON', evtId, payload.eventType, signed, res)
          );
        }

        // 5. Expired timestamp outside replay window
        {
          const evtId = prng.nextId('evt_expired');
          const entId = prng.nextId('ent_expired');
          const expiredTs = runStartSec - (config.replayWindowSec + 300);
          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: expiredTs,
            prng,
            customPayload,
          });
          const signed = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: expiredTs,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: `Stale timestamp ${config.replayWindowSec + 300}s in the past (INV-CRYPTO-05)`,
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p1Batch.push(
            recordDelivery('P1_CRYPTO', 'crypto_expired_timestamp', 'Expired Replay Timestamp', evtId, payload.eventType, signed, res)
          );
        }

        // 6. Dual-secret rotation (if secondarySecret configured)
        if (secondarySecret) {
          const evtId = prng.nextId('evt_rotate');
          const entId = prng.nextId('ent_rotate');
          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: runStartSec,
            prng,
            customPayload,
          });
          const signed = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            secondarySecret,
            timestampSec: runStartSec,
            mode: 'dual',
            dualRotationProbe: true,
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Signed with active secondary/rotated secret (INV-CRYPTO-06)',
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p1Batch.push(
            recordDelivery('P1_CRYPTO', 'crypto_dual_secret_rotation', 'Dual-Secret Rotation Delivery', evtId, payload.eventType, signed, res)
          );
        }

        // 7 & 8. Unsigned delivery-ID header spoofing probe
        {
          spoofEventId = prng.nextId('evt_spoof');
          const entId = prng.nextId('ent_spoof');
          const origDeliveryId = prng.nextDeterministicUuid();
          const spoofedDeliveryId = prng.nextDeterministicUuid();

          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: spoofEventId,
            entityId: entId,
            timestampSec: runStartSec,
            prng,
            customPayload,
          });

          const signedOrig = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: origDeliveryId,
            secret,
            timestampSec: runStartSec,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Original signed event before unsigned delivery-ID spoof replay (INV-CRYPTO-07)',
          });
          const resOrig = await dispatchSingle({
            target: validatedTarget,
            headers: signedOrig.headers,
            rawBodyBuffer: signedOrig.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p1Batch.push(
            recordDelivery('P1_CRYPTO', 'crypto_unsigned_header_spoof_orig', 'Header Spoof Baseline', spoofEventId, payload.eventType, signedOrig, resOrig)
          );

          const signedSpoof = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: origDeliveryId, // signed with original ID (breaks Svix/Standard Webhooks when overridden!)
            overrideDeliveryIdHeader:
              config.provider === 'standard-webhooks'
                ? `msg_${spoofedDeliveryId}`
                : spoofedDeliveryId,
            secret,
            timestampSec: runStartSec,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Replayed exact body + MAC with mutated delivery-ID header (INV-CRYPTO-07)',
          });
          const resSpoof = await dispatchSingle({
            target: validatedTarget,
            headers: signedSpoof.headers,
            rawBodyBuffer: signedSpoof.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p1Batch.push(
            recordDelivery('P1_CRYPTO', 'crypto_unsigned_header_spoof_replay', 'Header Spoof Replay', spoofEventId, payload.eventType, signedSpoof, resSpoof)
          );
        }

        persistAndEmitDeliveries(p1Batch);
        await pollStateIfConfigured();
        scorePersistAndEmitPillar('P1_CRYPTO');
      }

      // =======================================================================
      // PILLAR 2: Barrier-Synced Concurrent Duplicate Storm
      // =======================================================================
      if (config.enabledPillars.includes('P2_CONCURRENCY')) {
        burstEventId = prng.nextId('evt_burst');
        const burstEntityId = prng.nextId('ent_burst');
        const burstGroupId = prng.nextId('grp');
        const burstTs = Math.floor(Date.now() / 1000);
        const sharedDeliveryId = prng.nextDeterministicUuid();

        const payload = generateEventPayload({
          scenarioId: config.scenarioId,
          provider: config.provider,
          step: firstStep,
          eventId: burstEventId,
          entityId: burstEntityId,
          timestampSec: burstTs,
          prng,
          customPayload,
        });

        // Pre-sign all N identical payloads before arming barrier
        const signed = signWebhook({
          provider: config.provider,
          rawBody: payload.rawBody,
          eventType: payload.eventType,
          deliveryId: sharedDeliveryId,
          secret,
          timestampSec: burstTs,
          mode: 'primary',
          customSigner: config.customSigner,
          extraHeaders: customHeaders,
          notes: `Barrier-synced duplicate #1..${config.concurrency} targeting TOCTOU races`,
        });

        const burstSpecs: DispatchRequestSpec[] = [];
        for (let i = 0; i < config.concurrency; i++) {
          burstSpecs.push({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
        }

        const burstResults = await dispatchBarrierBurst(burstSpecs);
        const p2Batch: DeliveryRecord[] = burstResults.map((res, i) =>
          recordDelivery(
            'P2_CONCURRENCY',
            'concurrency_burst',
            `Concurrent Burst #${i + 1}/${config.concurrency}`,
            burstEventId!,
            payload.eventType,
            signed,
            res,
            { burstGroupId }
          )
        );

        persistAndEmitDeliveries(p2Batch);
        await pollStateIfConfigured();
        scorePersistAndEmitPillar('P2_CONCURRENCY');
      }

      // =======================================================================
      // PILLAR 3: Out-of-Order Causal Lifecycle Permutations
      // =======================================================================
      if (config.enabledPillars.includes('P3_CAUSAL_ORDER')) {
        causalEntityId = prng.nextId('ent_causal');
        const permutedSteps = prng.outOfOrderPermutation(steps);
        const p3Batch: DeliveryRecord[] = [];
        const orderTs = Math.floor(Date.now() / 1000);

        for (let idx = 0; idx < permutedSteps.length; idx++) {
          const step = permutedSteps[idx]!;
          const expectedSeq = idx + 1;
          const evtId = prng.nextId(`evt_ord${step.seq}`);
          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step,
            eventId: evtId,
            entityId: causalEntityId,
            timestampSec: orderTs,
            prng,
            customPayload,
          });
          const signed = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: orderTs,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: `Causal step seq=${step.seq} (${step.targetState}) delivered at slot #${expectedSeq}`,
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p3Batch.push(
            recordDelivery(
              'P3_CAUSAL_ORDER',
              'causal_out_of_order',
              `Causal Seq ${step.seq} → ${step.targetState}`,
              evtId,
              payload.eventType,
              signed,
              res,
              {
                causalEntityId,
                causalSeq: step.seq,
                expectedCausalSeq: expectedSeq,
                isOutOfOrder: step.seq !== expectedSeq,
              }
            )
          );
        }

        persistAndEmitDeliveries(p3Batch);
        await pollStateIfConfigured();
        scorePersistAndEmitPillar('P3_CAUSAL_ORDER');
      }

      // =======================================================================
      // PILLAR 4: Timeout Budget, Dropped-Response & Retry Storm
      // =======================================================================
      if (config.enabledPillars.includes('P4_TIMEOUT_RETRY')) {
        const p4Batch: DeliveryRecord[] = [];
        const p4Ts = Math.floor(Date.now() / 1000);

        // 1. ACK timeout budget probe (with heavyWork hint for slow sync handlers)
        {
          const evtId = prng.nextId('evt_ack');
          const entId = prng.nextId('ent_ack');
          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: steps[1] ?? firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: p4Ts,
            prng,
            customPayload,
            heavyWork: true,
          });
          const signed = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: p4Ts,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: `ACK latency budget probe (budget <= ${config.ackTimeoutMs}ms)`,
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p4Batch.push(
            recordDelivery('P4_TIMEOUT_RETRY', 'retry_ack_budget', 'ACK Latency Budget Probe', evtId, payload.eventType, signed, res)
          );
        }

        // 2 & 3. Dropped-response mid-flight abort + compressed backoff retry
        {
          droppedEventId = prng.nextId('evt_drop');
          const entId = prng.nextId('ent_drop');
          const retryChainId = prng.nextId('rch');
          const sharedDeliveryId = prng.nextDeterministicUuid();

          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: droppedEventId,
            entityId: entId,
            timestampSec: p4Ts,
            prng,
            customPayload,
          });

          const signedDrop = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: sharedDeliveryId,
            secret,
            timestampSec: p4Ts,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Client socket destroyed mid-response to simulate dropped ACK (INV-RETRY-02)',
          });

          const resDrop = await dispatchSingle({
            target: validatedTarget,
            headers: signedDrop.headers,
            rawBodyBuffer: signedDrop.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            abortMidResponse: true,
            campaignOriginNs,
          });

          p4Batch.push(
            recordDelivery(
              'P4_TIMEOUT_RETRY',
              'retry_dropped_response',
              'Dropped-ACK Attempt #0 (Aborted)',
              droppedEventId,
              payload.eventType,
              signedDrop,
              resDrop,
              { retryChainId, retryAttempt: 0 }
            )
          );

          // Deterministic compressed backoff delay (30..65ms)
          const backoffMs = prng.nextInt(30, 65);
          await sleep(backoffMs);

          const signedRetry = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: sharedDeliveryId,
            secret,
            timestampSec: p4Ts,
            mode: 'primary',
            retryAttempt: 1,
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: `Compressed backoff retry #1 after ${backoffMs}ms (INV-RETRY-02)`,
          });

          const resRetry = await dispatchSingle({
            target: validatedTarget,
            headers: signedRetry.headers,
            rawBodyBuffer: signedRetry.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });

          p4Batch.push(
            recordDelivery(
              'P4_TIMEOUT_RETRY',
              'retry_backoff_attempt',
              'Compressed Backoff Retry #1',
              droppedEventId,
              payload.eventType,
              signedRetry,
              resRetry,
              { retryChainId, retryAttempt: 1 }
            )
          );
        }

        persistAndEmitDeliveries(p4Batch);
        await pollStateIfConfigured();
        scorePersistAndEmitPillar('P4_TIMEOUT_RETRY');
      }

      // =======================================================================
      // PILLAR 5: Schema-Drift & Malformed-Payload Fuzzing
      // =======================================================================
      if (config.enabledPillars.includes('P5_SCHEMA_DRIFT')) {
        const p5Batch: DeliveryRecord[] = [];
        const p5Ts = Math.floor(Date.now() / 1000);

        // 1. Unknown extra nested fields
        {
          const evtId = prng.nextId('evt_drift_ext');
          const entId = prng.nextId('ent_drift_ext');
          const base = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: p5Ts,
            prng,
            customPayload,
          });
          const drifted = applyUnknownFieldsDrift(base, prng);
          const signed = signWebhook({
            provider: config.provider,
            rawBody: drifted.rawBody,
            eventType: drifted.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: p5Ts,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Signed payload with unknown extra nested fields (INV-DRIFT-01)',
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p5Batch.push(
            recordDelivery('P5_SCHEMA_DRIFT', 'drift_unknown_fields', 'Unknown Nested Fields Drift', evtId, drifted.eventType, signed, res)
          );
        }

        // 2. Nulls & Unicode / emoji
        {
          const evtId = prng.nextId('evt_drift_uni');
          const entId = prng.nextId('ent_drift_uni');
          const base = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: p5Ts,
            prng,
            customPayload,
          });
          const drifted = applyUnicodeNullsDrift(base);
          const signed = signWebhook({
            provider: config.provider,
            rawBody: drifted.rawBody,
            eventType: drifted.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: p5Ts,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Signed payload with null fields, CJK, RTL, and emoji (INV-DRIFT-01)',
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p5Batch.push(
            recordDelivery('P5_SCHEMA_DRIFT', 'drift_unicode_nulls', 'Nulls & Unicode/Emoji Drift', evtId, drifted.eventType, signed, res)
          );
        }

        // 3. Invalid malformed JSON
        {
          const evtId = prng.nextId('evt_drift_json');
          const badJson = buildMalformedJsonRawBody(evtId, p5Ts);
          const signed = signWebhook({
            provider: config.provider,
            rawBody: badJson,
            eventType: firstStep.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: p5Ts,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Validly signed malformed/truncated JSON syntax (INV-DRIFT-02)',
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p5Batch.push(
            recordDelivery('P5_SCHEMA_DRIFT', 'drift_invalid_json', 'Malformed JSON Syntax', evtId, firstStep.eventType, signed, res)
          );
        }

        // 4. Wrong Content-Type (text/plain)
        {
          const evtId = prng.nextId('evt_drift_ct');
          const entId = prng.nextId('ent_drift_ct');
          const payload = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: p5Ts,
            prng,
            customPayload,
          });
          const signed = signWebhook({
            provider: config.provider,
            rawBody: payload.rawBody,
            eventType: payload.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: p5Ts,
            mode: 'primary',
            contentType: 'text/plain; charset=utf-8',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Validly signed payload with Content-Type: text/plain (INV-DRIFT-02)',
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p5Batch.push(
            recordDelivery('P5_SCHEMA_DRIFT', 'drift_wrong_content_type', 'Unexpected Content-Type (text/plain)', evtId, payload.eventType, signed, res)
          );
        }

        // 5. Type-mismatched JSON fields
        {
          const evtId = prng.nextId('evt_drift_type');
          const entId = prng.nextId('ent_drift_type');
          const base = generateEventPayload({
            scenarioId: config.scenarioId,
            provider: config.provider,
            step: firstStep,
            eventId: evtId,
            entityId: entId,
            timestampSec: p5Ts,
            prng,
            customPayload,
          });
          const drifted = applyTypeMismatchDrift(base);
          const signed = signWebhook({
            provider: config.provider,
            rawBody: drifted.rawBody,
            eventType: drifted.eventType,
            deliveryId: prng.nextDeterministicUuid(),
            secret,
            timestampSec: p5Ts,
            mode: 'primary',
            customSigner: config.customSigner,
            extraHeaders: customHeaders,
            notes: 'Signed payload with mismatched primitive/object types (INV-DRIFT-02)',
          });
          const res = await dispatchSingle({
            target: validatedTarget,
            headers: signed.headers,
            rawBodyBuffer: signed.rawBodyBuffer,
            timeoutMs: nextDeliveryTimeoutMs(),
            campaignOriginNs,
          });
          p5Batch.push(
            recordDelivery('P5_SCHEMA_DRIFT', 'drift_type_mismatch', 'Field Type Mismatch Fuzz', evtId, drifted.eventType, signed, res)
          );
        }

        persistAndEmitDeliveries(p5Batch);
        scorePersistAndEmitPillar('P5_SCHEMA_DRIFT');
      }

      // =======================================================================
      // PILLAR 6: Side-Effect & State-Probe Invariants
      // =======================================================================
      if (config.enabledPillars.includes('P6_STATE_INVARIANTS')) {
        await pollStateIfConfigured();
        scorePersistAndEmitPillar('P6_STATE_INVARIANTS');
      }

      // Finalize run metrics, score, verdict
      const metrics = computeRunMetrics(allDeliveries, latestStateProbe);
      const { score, verdict } = computeOverallScoreAndVerdict(pillarResults, invariantResults);
      const finishedAt = new Date().toISOString();
      const durationMs = Math.max(1, Date.now() - wallStartMs);

      this.storage.completeRun({
        runId,
        status: 'completed',
        verdict,
        score,
        metrics,
        stateProbe: latestStateProbe,
        error: null,
        durationMs,
        finishedAt,
      });

      this.emit(runId, 'run.completed', {
        runId,
        status: 'completed',
        verdict,
        score,
        durationMs,
        finishedAt,
      });

      const detail = this.storage.getRunDetail(runId);
      if (!detail) {
        throw new Error(`Completed run '${runId}' not found in SQLite storage.`);
      }
      return detail;
    } catch (err) {
      const finishedAt = new Date().toISOString();
      const durationMs = Math.max(1, Date.now() - wallStartMs);
      const code = err instanceof HookanvilError ? err.code : 'INTERNAL_ERROR';
      const message = err instanceof Error ? err.message : String(err);

      this.storage.completeRun({
        runId,
        status: 'failed',
        verdict: 'ERROR',
        score: 0,
        metrics: computeRunMetrics(allDeliveries, latestStateProbe),
        stateProbe: latestStateProbe,
        error: { code, message },
        durationMs,
        finishedAt,
      });

      this.emit(runId, 'run.failed', {
        runId,
        status: 'failed',
        error: { code, message },
        finishedAt,
      });

      const detail = this.storage.getRunDetail(runId);
      if (detail) return detail;
      throw err;
    }
  }
}
