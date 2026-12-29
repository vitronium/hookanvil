import {
  ALL_FAULT_BUG_IDS,
  PROVIDER_SPECS_BY_ID,
  SANDBOX_DEFAULT_PRIMARY_SECRET,
  SANDBOX_DEFAULT_SECONDARY_SECRET,
  SANDBOX_DEFAULT_SLOW_DELAY_MS,
  type EntityStateRecord,
  type FaultBugId,
  type ProviderId,
  type SandboxMode,
  type SandboxResetRequest,
  type SandboxResetResponse,
  type StateProbeSnapshot,
} from '@hookanvil/shared';
import { verifyProviderSignature } from './providers.js';
import { FORBIDDEN_KEYS, safeJsonParse } from './security.js';

const MAX_SANDBOX_EVENTS = 1_000;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getHeaderCI(
  headers: Record<string, string | string[] | undefined>,
  name: string
): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

function extractReplayTimestampSec(
  provider: ProviderId,
  headers: Record<string, string | string[] | undefined>,
  rawBody: Buffer
): number | null {
  switch (provider) {
    case 'stripe': {
      const sig = getHeaderCI(headers, 'Stripe-Signature');
      if (!sig) return null;
      for (const part of sig.split(',')) {
        const [k, v] = part.trim().split('=');
        if (k === 't' && v && /^\d+$/.test(v)) return Number(v);
      }
      return null;
    }
    case 'slack': {
      const ts = getHeaderCI(headers, 'X-Slack-Request-Timestamp');
      return ts && /^\d+$/.test(ts.trim()) ? Number(ts.trim()) : null;
    }
    case 'standard-webhooks': {
      const ts = getHeaderCI(headers, 'webhook-timestamp');
      return ts && /^\d+$/.test(ts.trim()) ? Number(ts.trim()) : null;
    }
    case 'custom': {
      const ts = getHeaderCI(headers, 'X-Webhook-Timestamp');
      return ts && /^\d+$/.test(ts.trim()) ? Number(ts.trim()) : null;
    }
    case 'linear': {
      try {
        const parsed = JSON.parse(rawBody.toString('utf8')) as Record<string, unknown>;
        if (typeof parsed['webhookTimestamp'] === 'number' && Number.isFinite(parsed['webhookTimestamp'])) {
          return Math.floor(parsed['webhookTimestamp'] / 1000);
        }
      } catch {
        return null;
      }
      return null;
    }
    case 'github': {
      const ts = getHeaderCI(headers, 'X-Hookanvil-Timestamp');
      return ts && /^\d+$/.test(ts.trim()) ? Number(ts.trim()) : null;
    }
    case 'shopify': {
      const iso = getHeaderCI(headers, 'X-Shopify-Triggered-At');
      if (!iso) return null;
      const ms = Date.parse(iso);
      return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
    }
  }
}

export interface SandboxHandleResult {
  statusCode: number;
  body: Record<string, unknown>;
}

interface ParsedEnvelope {
  eventId: string;
  eventType: string;
  entityId: string | null;
  seq: number | null;
  targetState: string | null;
  heavyWork: boolean;
  driftProbe: string | null;
  isTypeMismatch: boolean;
  hasExtraDriftFields: boolean;
}

function extractEnvelope(parsed: Record<string, unknown>): ParsedEnvelope {
  const meta =
    parsed['hookanvil'] && typeof parsed['hookanvil'] === 'object' && !Array.isArray(parsed['hookanvil'])
      ? (parsed['hookanvil'] as Record<string, unknown>)
      : null;

  const eventId =
    (meta && typeof meta['eventId'] === 'string' && meta['eventId']) ||
    (typeof parsed['id'] === 'string' && parsed['id']) ||
    (typeof parsed['event_id'] === 'string' && parsed['event_id']) ||
    `evt_anon_${Date.now()}`;

  const eventType =
    (typeof parsed['type'] === 'string' && parsed['type']) ||
    (typeof parsed['topic'] === 'string' && parsed['topic']) ||
    (typeof parsed['event_type'] === 'string' && parsed['event_type']) ||
    (typeof parsed['action'] === 'string' && parsed['action']) ||
    'unknown';

  const entityId =
    (meta && typeof meta['entityId'] === 'string' && meta['entityId']) || null;
  const seq =
    meta && typeof meta['seq'] === 'number' && Number.isFinite(meta['seq'])
      ? meta['seq']
      : null;
  const targetState =
    (meta && typeof meta['targetState'] === 'string' && meta['targetState']) || null;
  const heavyWork = Boolean(meta && meta['heavyWork'] === true);
  const driftProbe =
    meta && typeof meta['driftProbe'] === 'string' ? meta['driftProbe'] : null;

  const isTypeMismatch =
    driftProbe === 'type_mismatch' ||
    (Object.hasOwn(parsed, 'amount') &&
      typeof parsed['amount'] === 'string' &&
      Number.isNaN(Number(parsed['amount'])));

  const hasExtraDriftFields =
    driftProbe === 'unknown_fields' ||
    driftProbe === 'unicode_nulls' ||
    Object.hasOwn(parsed, 'extra_unknown_nested') ||
    Object.hasOwn(parsed, 'unannounced_top_level_v99');

  return {
    eventId,
    eventType,
    entityId,
    seq,
    targetState,
    heavyWork,
    driftProbe,
    isTypeMismatch,
    hasExtraDriftFields,
  };
}

export class ReferenceSandboxInstance {
  public readonly mode: SandboxMode;
  public readonly bugId?: FaultBugId;

  private primarySecret = SANDBOX_DEFAULT_PRIMARY_SECRET;
  private secondarySecret = SANDBOX_DEFAULT_SECONDARY_SECRET;
  private slowDelayMs = SANDBOX_DEFAULT_SLOW_DELAY_MS;

  private totalAcceptedRequests = 0;
  private totalRejectedRequests = 0;
  private processedIds = new Set<string>();
  private sideEffectsByEventId = new Map<string, number>();
  private rejectedWithSideEffectIds = new Set<string>();
  private entities = new Map<string, EntityStateRecord>();

  constructor(mode: SandboxMode, bugId?: FaultBugId) {
    this.mode = mode;
    this.bugId = bugId;
  }

  reset(opts?: SandboxResetRequest): SandboxResetResponse {
    if (opts?.primarySecret !== undefined && opts.primarySecret.length > 0) {
      this.primarySecret = opts.primarySecret;
    } else {
      this.primarySecret = SANDBOX_DEFAULT_PRIMARY_SECRET;
    }
    if (opts?.secondarySecret !== undefined) {
      this.secondarySecret = opts.secondarySecret;
    } else {
      this.secondarySecret = SANDBOX_DEFAULT_SECONDARY_SECRET;
    }
    if (
      opts?.slowDelayMs !== undefined &&
      Number.isFinite(opts.slowDelayMs) &&
      opts.slowDelayMs >= 0 &&
      opts.slowDelayMs <= 15_000
    ) {
      this.slowDelayMs = Math.trunc(opts.slowDelayMs);
    } else {
      this.slowDelayMs = SANDBOX_DEFAULT_SLOW_DELAY_MS;
    }

    this.totalAcceptedRequests = 0;
    this.totalRejectedRequests = 0;
    this.processedIds.clear();
    this.sideEffectsByEventId.clear();
    this.rejectedWithSideEffectIds.clear();
    this.entities.clear();

    return {
      reset: true,
      sandbox: this.mode,
      ...(this.bugId ? { bugId: this.bugId } : {}),
    };
  }

  getStateSnapshot(): StateProbeSnapshot {
    const sideEffectsObj: Record<string, number> = Object.create(null) as Record<string, number>;
    let duplicateSideEffectCount = 0;
    const uniqueProcessedEventIds: string[] = [];

    for (const [evtId, count] of this.sideEffectsByEventId.entries()) {
      if (FORBIDDEN_KEYS.has(evtId)) continue;
      sideEffectsObj[evtId] = count;
      uniqueProcessedEventIds.push(evtId);
      if (count > 1) {
        duplicateSideEffectCount += count - 1;
      }
    }

    const entitiesObj: Record<string, EntityStateRecord> = Object.create(null) as Record<
      string,
      EntityStateRecord
    >;
    for (const [entId, record] of this.entities.entries()) {
      if (FORBIDDEN_KEYS.has(entId)) continue;
      entitiesObj[entId] = {
        entityId: record.entityId,
        currentState: record.currentState,
        lastSeq: record.lastSeq,
        transitions: record.transitions.map((t) => ({ ...t })),
      };
    }

    return {
      totalAcceptedRequests: this.totalAcceptedRequests,
      totalRejectedRequests: this.totalRejectedRequests,
      uniqueProcessedEventIds,
      sideEffectsByEventId: Object.assign({}, sideEffectsObj),
      duplicateSideEffectCount,
      rejectedWithSideEffectIds: [...this.rejectedWithSideEffectIds],
      entities: Object.assign({}, entitiesObj),
    };
  }

  private commitSideEffect(env: ParsedEnvelope, naiveOrderOverwrite: boolean): void {
    // Enforce bounded in-memory state cap (SEC-12)
    if (
      !this.sideEffectsByEventId.has(env.eventId) &&
      this.sideEffectsByEventId.size >= MAX_SANDBOX_EVENTS
    ) {
      const oldestKey = this.sideEffectsByEventId.keys().next().value;
      if (oldestKey !== undefined) {
        this.sideEffectsByEventId.delete(oldestKey);
        this.processedIds.delete(oldestKey);
      }
    }

    const prevCount = this.sideEffectsByEventId.get(env.eventId) ?? 0;
    this.sideEffectsByEventId.set(env.eventId, prevCount + 1);

    if (env.entityId && env.seq !== null && env.targetState) {
      const existing = this.entities.get(env.entityId);
      const nowIso = new Date().toISOString();

      if (!existing) {
        if (this.entities.size >= MAX_SANDBOX_EVENTS) {
          const oldestEntity = this.entities.keys().next().value;
          if (oldestEntity !== undefined) this.entities.delete(oldestEntity);
        }
        this.entities.set(env.entityId, {
          entityId: env.entityId,
          currentState: env.targetState,
          lastSeq: env.seq,
          transitions: [
            {
              eventId: env.eventId,
              eventType: env.eventType,
              seq: env.seq,
              state: env.targetState,
              appliedAt: nowIso,
              regressed: false,
            },
          ],
        });
      } else if (naiveOrderOverwrite) {
        // BUG: Blindly overwrites currentState even when incoming seq < existing.lastSeq
        const regressed = env.seq < existing.lastSeq;
        existing.currentState = env.targetState;
        existing.lastSeq = env.seq;
        existing.transitions.push({
          eventId: env.eventId,
          eventType: env.eventType,
          seq: env.seq,
          state: env.targetState,
          appliedAt: nowIso,
          regressed,
        });
      } else {
        // HARDENED: Monotonic causal sequence guard — ignore stale out-of-order events
        if (env.seq > existing.lastSeq) {
          existing.currentState = env.targetState;
          existing.lastSeq = env.seq;
          existing.transitions.push({
            eventId: env.eventId,
            eventType: env.eventType,
            seq: env.seq,
            state: env.targetState,
            appliedAt: nowIso,
            regressed: false,
          });
        }
      }
    }
  }

  async handleWebhook(
    provider: ProviderId,
    headers: Record<string, string | string[] | undefined>,
    rawBody: Buffer
  ): Promise<SandboxHandleResult> {
    if (this.mode === 'vulnerable') {
      return this.handleVulnerable(provider, headers, rawBody);
    }
    return this.handleHardenedOrFault(provider, headers, rawBody);
  }

  /**
   * Vulnerable naive receiver: combines realistic production bugs across all 6 pillars.
   */
  private async handleVulnerable(
    _provider: ProviderId,
    headers: Record<string, string | string[] | undefined>,
    rawBody: Buffer
  ): Promise<SandboxHandleResult> {
    // BUG 1 (P1): Completely skips HMAC verification and replay-window validation!

    // BUG 5 (P5): Crashes with unhandled 500 on non-JSON Content-Type or invalid JSON
    const contentType = getHeaderCI(headers, 'content-type') ?? '';
    if (contentType && !contentType.toLowerCase().includes('application/json')) {
      return {
        statusCode: 500,
        body: { error: 'Internal Server Error: Unexpected Content-Type' },
      };
    }

    let parsed: Record<string, unknown>;
    try {
      const obj = safeJsonParse<unknown>(rawBody.toString('utf8'));
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        throw new Error('Expected JSON object');
      }
      parsed = obj as Record<string, unknown>;
    } catch {
      return {
        statusCode: 500,
        body: { error: 'Internal Server Error: Unhandled SyntaxError in JSON.parse' },
      };
    }

    const env = extractEnvelope(parsed);

    // BUG 5 (P5): Crashes with 500 on schema drift (unknown fields, nulls, type mismatches)
    if (env.hasExtraDriftFields || env.isTypeMismatch) {
      return {
        statusCode: 500,
        body: { error: 'Internal Server Error: Strict schema assertion failed on drifted payload' },
      };
    }

    // BUG 4 (P4): Slow synchronous work blocks ACK past timeout budget
    if (env.heavyWork && this.slowDelayMs > 0) {
      await sleep(this.slowDelayMs);
    }

    // BUG 2 (P2) & BUG 1.7 (P1) & BUG 4.2 (P4): No atomic idempotency guard -> every
    // duplicate burst delivery, spoofed-header replay, and post-drop retry commits again!
    await sleep(20);
    this.totalAcceptedRequests++;
    // BUG 3 (P3): Blind naive state overwrite on out-of-order events
    this.commitSideEffect(env, true);

    return {
      statusCode: 200,
      body: { received: true, mode: 'vulnerable', eventId: env.eventId },
    };
  }

  /**
   * Hardened Reference Receiver (SEC-12) and the 8 isolated single-bug fault receivers.
   */
  private async handleHardenedOrFault(
    provider: ProviderId,
    headers: Record<string, string | string[] | undefined>,
    rawBody: Buffer
  ): Promise<SandboxHandleResult> {
    const bug = this.mode === 'fault' ? this.bugId : undefined;
    const spec = PROVIDER_SPECS_BY_ID[provider];

    // -------------------------------------------------------------------------
    // Step 1: Cryptographic & Replay Verification over Raw Wire Bytes (P1)
    // -------------------------------------------------------------------------
    if (bug === 'missing-sig-check') {
      // Isolated bug: skips HMAC signature verification, while keeping replay-window check intact
      const tsSec = extractReplayTimestampSec(provider, headers, rawBody);
      if (tsSec !== null) {
        const nowSec = Math.floor(Date.now() / 1000);
        if (Math.abs(nowSec - tsSec) > spec.defaultReplayWindowSec) {
          this.totalRejectedRequests++;
          return { statusCode: 401, body: { error: 'Expired webhook timestamp' } };
        }
      }
    } else {
      let bodyForVerify = rawBody;
      if (bug === 'raw-body-reserialize') {
        // Isolated bug: parses JSON and calls JSON.stringify(parsed) before HMAC verification
        try {
          const parsedObj = JSON.parse(rawBody.toString('utf8')) as unknown;
          bodyForVerify = Buffer.from(JSON.stringify(parsedObj), 'utf8');
        } catch {
          // Leave malformed JSON as raw bytes so P5 malformed-JSON test isn't falsely affected
          bodyForVerify = rawBody;
        }
      }

      const secrets =
        bug === 'no-secret-rotation'
          ? [this.primarySecret]
          : [this.primarySecret, this.secondarySecret].filter((s) => s.length > 0);

      const verifyRes = verifyProviderSignature({
        provider,
        headers,
        rawBody: bodyForVerify,
        secrets,
        replayWindowSec: spec.defaultReplayWindowSec,
        skipReplayCheck: bug === 'no-replay-window',
      });

      if (!verifyRes.ok) {
        this.totalRejectedRequests++;
        return {
          statusCode: 401,
          body: { error: verifyRes.reason },
        };
      }
    }

    // -------------------------------------------------------------------------
    // Step 2: Content-Type, JSON Parsing & Schema-Drift Handling (P5)
    // -------------------------------------------------------------------------
    const contentType = getHeaderCI(headers, 'content-type') ?? '';
    if (contentType && !contentType.toLowerCase().includes('application/json')) {
      if (bug === 'schema-drift-500') {
        return {
          statusCode: 500,
          body: { error: 'Internal Server Error: Unhandled non-JSON Content-Type' },
        };
      }
      this.totalRejectedRequests++;
      return {
        statusCode: 415,
        body: { error: 'Unsupported Media Type: expected application/json' },
      };
    }

    let parsed: Record<string, unknown>;
    try {
      const obj = safeJsonParse<unknown>(rawBody.toString('utf8'));
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        throw new Error('JSON payload must be an object');
      }
      parsed = obj as Record<string, unknown>;
    } catch {
      if (bug === 'schema-drift-500') {
        return {
          statusCode: 500,
          body: { error: 'Internal Server Error: Unhandled JSON.parse crash' },
        };
      }
      this.totalRejectedRequests++;
      return {
        statusCode: 400,
        body: { error: 'Bad Request: malformed JSON payload' },
      };
    }

    const env = extractEnvelope(parsed);

    if (bug === 'schema-drift-500' && (env.hasExtraDriftFields || env.isTypeMismatch)) {
      return {
        statusCode: 500,
        body: { error: 'Internal Server Error: Unhandled schema drift exception' },
      };
    }

    if (env.isTypeMismatch) {
      this.totalRejectedRequests++;
      return {
        statusCode: 422,
        body: { error: 'Unprocessable Entity: schema field type mismatch' },
      };
    }

    // -------------------------------------------------------------------------
    // Step 3: Atomic Idempotency & Deduplication on Signed Event ID (P2, P4)
    // -------------------------------------------------------------------------
    if (bug === 'toctou-race') {
      // Isolated bug: non-atomic read-then-write check with async yield window
      if (!this.processedIds.has(env.eventId)) {
        await sleep(25);
        this.processedIds.add(env.eventId);
        this.totalAcceptedRequests++;
        this.commitSideEffect(env, false);
        return {
          statusCode: 200,
          body: { received: true, duplicate: false, eventId: env.eventId },
        };
      }
      this.totalAcceptedRequests++;
      return {
        statusCode: 200,
        body: { received: true, duplicate: true, eventId: env.eventId },
      };
    }

    // HARDENED: Synchronous atomic claim BEFORE any await (simulating INSERT ... ON CONFLICT DO NOTHING)
    if (this.processedIds.has(env.eventId)) {
      this.totalAcceptedRequests++;
      return {
        statusCode: 200,
        body: { received: true, duplicate: true, eventId: env.eventId },
      };
    }
    this.processedIds.add(env.eventId);

    // -------------------------------------------------------------------------
    // Step 4: ACK Timeout Budget Check (P4)
    // -------------------------------------------------------------------------
    if (bug === 'slow-sync-ack' && env.heavyWork && this.slowDelayMs > 0) {
      await sleep(this.slowDelayMs);
    }

    // -------------------------------------------------------------------------
    // Step 5: Monotonic Causal State Transition Commit (P3, P6)
    // -------------------------------------------------------------------------
    this.totalAcceptedRequests++;
    this.commitSideEffect(env, bug === 'naive-order-overwrite');

    return {
      statusCode: 200,
      body: { received: true, duplicate: false, eventId: env.eventId },
    };
  }
}

export class SandboxRegistry {
  public readonly vulnerable: ReferenceSandboxInstance;
  public readonly hardened: ReferenceSandboxInstance;
  public readonly faults: Map<FaultBugId, ReferenceSandboxInstance>;

  constructor() {
    this.vulnerable = new ReferenceSandboxInstance('vulnerable');
    this.hardened = new ReferenceSandboxInstance('hardened');
    this.faults = new Map<FaultBugId, ReferenceSandboxInstance>();
    for (const bugId of ALL_FAULT_BUG_IDS) {
      this.faults.set(bugId, new ReferenceSandboxInstance('fault', bugId));
    }
  }

  getInstance(mode: SandboxMode, bugId?: FaultBugId): ReferenceSandboxInstance | null {
    if (mode === 'vulnerable') return this.vulnerable;
    if (mode === 'hardened') return this.hardened;
    if (mode === 'fault' && bugId) return this.faults.get(bugId) ?? null;
    return null;
  }
}
