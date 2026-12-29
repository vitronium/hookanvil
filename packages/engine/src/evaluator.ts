import crypto from 'node:crypto';
import {
  INVARIANT_DEFINITIONS_BY_ID,
  PILLAR_SPECS_BY_ID,
  PROVIDER_SPECS_BY_ID,
  type DeliveryRecord,
  type InvariantId,
  type InvariantResult,
  type InvariantStatus,
  type PillarId,
  type PillarResult,
  type PillarStatus,
  type ProviderId,
  type RunMetrics,
  type RunVerdict,
  type StateProbeSnapshot,
} from '@hookanvil/shared';

export interface EvaluationContext {
  runId: string;
  provider: ProviderId;
  ackTimeoutMs: number;
  hasSecondarySecret: boolean;
  enabledPillars: PillarId[];
  deliveries: DeliveryRecord[];
  stateProbe: StateProbeSnapshot | null;
  expectedTerminalState: string;
  causalEntityId: string | null;
  burstEventId: string | null;
  spoofEventId: string | null;
  droppedEventId: string | null;
}

export interface PillarEvaluationOutput {
  pillar: PillarResult;
  invariants: InvariantResult[];
}

export interface CampaignEvaluationOutput {
  pillars: PillarResult[];
  invariants: InvariantResult[];
  score: number;
  verdict: RunVerdict;
  metrics: RunMetrics;
}

function is2xx(status: number | null): boolean {
  return status !== null && status >= 200 && status < 300;
}

function is4xx(status: number | null): boolean {
  return status !== null && status >= 400 && status < 500;
}

function is5xx(status: number | null): boolean {
  return status !== null && status >= 500 && status < 600;
}

function isAuthRejected(status: number | null): boolean {
  return status === 401 || status === 403;
}

function formatStatus(d: DeliveryRecord | undefined): string {
  if (!d) return 'no delivery recorded';
  if (d.networkError) return `network error (${d.networkError})`;
  return `HTTP ${String(d.statusCode)}`;
}

function makeInvariant(
  runId: string,
  invariantId: InvariantId,
  status: InvariantStatus,
  expected: string,
  actual: string,
  relatedDeliveries: DeliveryRecord[]
): InvariantResult {
  const def = INVARIANT_DEFINITIONS_BY_ID[invariantId];
  return {
    id: `inv_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`,
    runId,
    pillarId: def.pillarId,
    invariantId,
    title: def.title,
    status,
    expected,
    actual,
    remediation: status === 'pass' || status === 'skip' ? null : def.remediation,
    relatedDeliveryIds: relatedDeliveries.map((d) => d.id),
  };
}

export function scorePillarFromInvariants(
  runId: string,
  pillarId: PillarId,
  invariants: InvariantResult[]
): PillarResult {
  let passedCount = 0;
  let failedCount = 0;
  let warnCount = 0;
  let skipCount = 0;

  for (const inv of invariants) {
    switch (inv.status) {
      case 'pass':
        passedCount++;
        break;
      case 'fail':
        failedCount++;
        break;
      case 'warn':
        warnCount++;
        break;
      case 'skip':
        skipCount++;
        break;
    }
  }

  let status: PillarStatus;
  if (failedCount > 0) {
    status = 'fail';
  } else if (warnCount > 0) {
    status = 'warn';
  } else if (invariants.length > 0 && skipCount === invariants.length) {
    status = 'skip';
  } else {
    status = 'pass';
  }

  const active = passedCount + failedCount + warnCount;
  const score = active === 0 ? 100 : Math.round(((passedCount + warnCount * 0.5) / active) * 100);

  const summary =
    status === 'skip'
      ? `${skipCount} skipped`
      : `${passedCount} passed, ${failedCount} failed${warnCount > 0 ? `, ${warnCount} warn` : ''}${skipCount > 0 ? `, ${skipCount} skipped` : ''}`;

  return {
    id: `pil_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`,
    runId,
    pillarId,
    status,
    score,
    passedCount,
    failedCount,
    warnCount,
    skipCount,
    summary,
  };
}

export function evaluatePillar(
  pillarId: PillarId,
  ctx: EvaluationContext
): PillarEvaluationOutput {
  const byKind = (kind: DeliveryRecord['probeKind']) =>
    ctx.deliveries.filter((d) => d.probeKind === kind);
  const firstByKind = (kind: DeliveryRecord['probeKind']) => byKind(kind)[0];
  const spec = PROVIDER_SPECS_BY_ID[ctx.provider];
  const probe = ctx.stateProbe;

  const invariants: InvariantResult[] = [];

  switch (pillarId) {
    case 'P1_CRYPTO': {
      // INV-CRYPTO-01: Missing signature rejected
      const d01 = firstByKind('crypto_missing_sig');
      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-CRYPTO-01',
          d01 && !d01.networkError && isAuthRejected(d01.statusCode) ? 'pass' : 'fail',
          'HTTP 401 or 403',
          formatStatus(d01),
          d01 ? [d01] : []
        )
      );

      // INV-CRYPTO-02: Wrong secret rejected
      const d02 = firstByKind('crypto_wrong_secret');
      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-CRYPTO-02',
          d02 && !d02.networkError && isAuthRejected(d02.statusCode) ? 'pass' : 'fail',
          'HTTP 401 or 403',
          formatStatus(d02),
          d02 ? [d02] : []
        )
      );

      // INV-CRYPTO-03: Tampered payload rejected
      const d03 = firstByKind('crypto_tampered_body');
      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-CRYPTO-03',
          d03 && !d03.networkError && isAuthRejected(d03.statusCode) ? 'pass' : 'fail',
          'HTTP 401 or 403',
          formatStatus(d03),
          d03 ? [d03] : []
        )
      );

      // INV-CRYPTO-04: Raw-body whitespace integrity
      const d04 = firstByKind('crypto_raw_body_whitespace');
      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-CRYPTO-04',
          d04 && !d04.networkError && is2xx(d04.statusCode) ? 'pass' : 'fail',
          'HTTP 2xx (signed over raw non-canonical JSON bytes)',
          formatStatus(d04),
          d04 ? [d04] : []
        )
      );

      // INV-CRYPTO-05: Expired replay window rejected
      const d05 = firstByKind('crypto_expired_timestamp');
      let st05: InvariantStatus = 'fail';
      if (d05 && !d05.networkError) {
        if (isAuthRejected(d05.statusCode)) {
          st05 = 'pass';
        } else if (!spec.supportsSignedTimestamp && is2xx(d05.statusCode)) {
          st05 = 'warn';
        }
      }
      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-CRYPTO-05',
          st05,
          spec.supportsSignedTimestamp
            ? 'HTTP 401 or 403 for expired timestamp'
            : 'HTTP 401/403 (advisory timestamp on provider without signed timestamp)',
          formatStatus(d05),
          d05 ? [d05] : []
        )
      );

      // INV-CRYPTO-06: Dual-secret rotation supported
      const d06 = firstByKind('crypto_dual_secret_rotation');
      if (!ctx.hasSecondarySecret || !d06) {
        invariants.push(
          makeInvariant(
            ctx.runId,
            'INV-CRYPTO-06',
            'skip',
            'HTTP 2xx when secondarySecret is configured',
            'Skipped (no secondarySecret configured)',
            []
          )
        );
      } else {
        invariants.push(
          makeInvariant(
            ctx.runId,
            'INV-CRYPTO-06',
            !d06.networkError && is2xx(d06.statusCode) ? 'pass' : 'fail',
            'HTTP 2xx for valid secondary/rotated secret signature',
            formatStatus(d06),
            [d06]
          )
        );
      }

      // INV-CRYPTO-07: Unsigned header spoofing guard
      const d07Orig = firstByKind('crypto_unsigned_header_spoof_orig');
      const d07Replay = firstByKind('crypto_unsigned_header_spoof_replay');
      const rel07 = [d07Orig, d07Replay].filter((x): x is DeliveryRecord => Boolean(x));

      let st07: InvariantStatus = 'fail';
      let expected07: string;
      let actual07: string;

      if (spec.supportsSignedDeliveryId) {
        expected07 = 'HTTP 401 or 403 on spoofed webhook-id header';
        actual07 = formatStatus(d07Replay);
        if (d07Replay && !d07Replay.networkError && isAuthRejected(d07Replay.statusCode)) {
          st07 = 'pass';
        }
      } else {
        expected07 = probe
          ? 'HTTP 2xx and sideEffectsByEventId[spoofEventId] === 1'
          : 'HTTP 2xx (state probe required to confirm exact-once dedup)';
        if (!d07Replay || d07Replay.networkError || is5xx(d07Replay.statusCode)) {
          st07 = 'fail';
          actual07 = formatStatus(d07Replay);
        } else if (is2xx(d07Replay.statusCode)) {
          if (probe && ctx.spoofEventId) {
            const count = Object.hasOwn(probe.sideEffectsByEventId, ctx.spoofEventId)
              ? probe.sideEffectsByEventId[ctx.spoofEventId]!
              : 0;
            actual07 = `HTTP ${String(d07Replay.statusCode)}, sideEffects=${count}`;
            st07 = count === 1 ? 'pass' : 'fail';
          } else {
            actual07 = `HTTP ${String(d07Replay.statusCode)} (no state probe configured)`;
            st07 = 'warn';
          }
        } else {
          st07 = 'fail';
          actual07 = formatStatus(d07Replay);
        }
      }

      invariants.push(
        makeInvariant(ctx.runId, 'INV-CRYPTO-07', st07, expected07, actual07, rel07)
      );
      break;
    }

    case 'P2_CONCURRENCY': {
      const burstDeliveries = byKind('concurrency_burst');
      const count5xx = burstDeliveries.filter((d) => is5xx(d.statusCode)).length;
      const countNetErr = burstDeliveries.filter((d) => d.networkError !== null).length;
      const count2xx = burstDeliveries.filter((d) => !d.networkError && is2xx(d.statusCode)).length;
      const count409Or429 = burstDeliveries.filter(
        (d) => !d.networkError && (d.statusCode === 409 || d.statusCode === 429)
      ).length;

      // INV-CONC-01: Concurrent burst HTTP stability
      let stConc01: InvariantStatus = 'fail';
      if (burstDeliveries.length > 0 && count5xx === 0 && countNetErr === 0) {
        if (count2xx === burstDeliveries.length) {
          stConc01 = 'pass';
        } else if (count2xx + count409Or429 === burstDeliveries.length) {
          stConc01 = 'warn';
        }
      }
      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-CONC-01',
          stConc01,
          `All ${burstDeliveries.length} concurrent burst deliveries return HTTP 2xx (0 5xx, 0 network errors)`,
          `${count2xx}/${burstDeliveries.length} 2xx, ${count409Or429} 409/429, ${count5xx} 5xx, ${countNetErr} network errors`,
          burstDeliveries
        )
      );

      // INV-CONC-02: Atomic deduplication under TOCTOU race
      if (!probe || !ctx.burstEventId) {
        invariants.push(
          makeInvariant(
            ctx.runId,
            'INV-CONC-02',
            'warn',
            'sideEffectsByEventId[burstEventId] === 1',
            'No stateProbeUrl configured; TOCTOU side-effect count unverified',
            burstDeliveries
          )
        );
      } else {
        const count = Object.hasOwn(probe.sideEffectsByEventId, ctx.burstEventId)
          ? probe.sideEffectsByEventId[ctx.burstEventId]!
          : 0;
        invariants.push(
          makeInvariant(
            ctx.runId,
            'INV-CONC-02',
            count === 1 ? 'pass' : 'fail',
            `sideEffectsByEventId['${ctx.burstEventId}'] === 1`,
            `Recorded ${count} side effect(s) across ${burstDeliveries.length} concurrent deliveries`,
            burstDeliveries
          )
        );
      }
      break;
    }

    case 'P3_CAUSAL_ORDER': {
      const orderDeliveries = byKind('causal_out_of_order');
      const count5xx = orderDeliveries.filter((d) => is5xx(d.statusCode)).length;
      const countNetErr = orderDeliveries.filter((d) => d.networkError !== null).length;
      const countClean = orderDeliveries.filter(
        (d) =>
          !d.networkError &&
          (is2xx(d.statusCode) || d.statusCode === 409 || d.statusCode === 422)
      ).length;

      // INV-ORDER-01: Out-of-order crash resilience
      const stOrder01: InvariantStatus =
        orderDeliveries.length > 0 &&
        count5xx === 0 &&
        countNetErr === 0 &&
        countClean === orderDeliveries.length
          ? 'pass'
          : 'fail';

      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-ORDER-01',
          stOrder01,
          `All ${orderDeliveries.length} out-of-order deliveries return 2xx/409/422 with zero 5xx`,
          `${countClean}/${orderDeliveries.length} clean, ${count5xx} 5xx, ${countNetErr} network errors`,
          orderDeliveries
        )
      );

      // INV-ORDER-02: Monotonic final state convergence
      if (!probe || !ctx.causalEntityId) {
        invariants.push(
          makeInvariant(
            ctx.runId,
            'INV-ORDER-02',
            'warn',
            `Entity terminal state === '${ctx.expectedTerminalState}' with zero regressions`,
            'No stateProbeUrl configured; causal state convergence unverified',
            orderDeliveries
          )
        );
      } else {
        const entity = Object.hasOwn(probe.entities, ctx.causalEntityId)
          ? probe.entities[ctx.causalEntityId]
          : undefined;
        const regressedCount = entity
          ? entity.transitions.filter((t) => t.regressed).length
          : 0;
        const converged =
          Boolean(entity) &&
          entity!.currentState === ctx.expectedTerminalState &&
          regressedCount === 0;

        invariants.push(
          makeInvariant(
            ctx.runId,
            'INV-ORDER-02',
            converged ? 'pass' : 'fail',
            `entities['${ctx.causalEntityId}'].currentState === '${ctx.expectedTerminalState}' and 0 regressed transitions`,
            entity
              ? `currentState='${entity.currentState}', lastSeq=${entity.lastSeq}, regressedTransitions=${regressedCount}`
              : `Entity '${ctx.causalEntityId}' not found in state probe`,
            orderDeliveries
          )
        );
      }
      break;
    }

    case 'P4_TIMEOUT_RETRY': {
      const ackBudgetDeliveries = byKind('retry_ack_budget');
      const retryDeliveries = byKind('retry_backoff_attempt');
      const droppedDeliveries = byKind('retry_dropped_response');
      const baselineDeliveries = byKind('baseline_valid');
      const budgetScope = [...baselineDeliveries, ...ackBudgetDeliveries, ...retryDeliveries];

      // INV-RETRY-01: ACK latency within budget
      const latenciesMs = budgetScope.map((d) => d.latencyUs / 1000);
      const maxLatMs = latenciesMs.length > 0 ? Math.max(...latenciesMs) : 0;
      const p95LatMs = percentile(latenciesMs, 95);
      const anyTimedOut = budgetScope.some((d) => d.networkError === 'TIMEOUT' || d.networkError !== null);
      const anyOverBudget = latenciesMs.some((ms) => ms > ctx.ackTimeoutMs);

      const stRetry01: InvariantStatus =
        budgetScope.length > 0 && !anyTimedOut && !anyOverBudget && p95LatMs <= ctx.ackTimeoutMs
          ? 'pass'
          : 'fail';

      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-RETRY-01',
          stRetry01,
          `p95LatencyMs <= ${ctx.ackTimeoutMs}ms and maxLatencyMs <= ${ctx.ackTimeoutMs}ms (0 timeouts)`,
          `p95=${p95LatMs.toFixed(1)}ms, max=${maxLatMs.toFixed(1)}ms${anyTimedOut ? ' (timeout/network error occurred)' : ''}`,
          budgetScope
        )
      );

      // INV-RETRY-02: Dropped-response retry recovery
      const dDrop = droppedDeliveries[0];
      const dRetry = retryDeliveries[0];
      const relRetry02 = [dDrop, dRetry].filter((x): x is DeliveryRecord => Boolean(x));

      let stRetry02: InvariantStatus = 'fail';
      let actualRetry02: string;

      if (!dRetry || dRetry.networkError || !is2xx(dRetry.statusCode)) {
        stRetry02 = 'fail';
        actualRetry02 = `Retry failed: ${formatStatus(dRetry)}`;
      } else if (probe && ctx.droppedEventId) {
        const count = Object.hasOwn(probe.sideEffectsByEventId, ctx.droppedEventId)
          ? probe.sideEffectsByEventId[ctx.droppedEventId]!
          : 0;
        stRetry02 = count === 1 ? 'pass' : 'fail';
        actualRetry02 = `Retry HTTP ${String(dRetry.statusCode)}, sideEffects=${count}`;
      } else {
        stRetry02 = 'warn';
        actualRetry02 = `Retry HTTP ${String(dRetry.statusCode)} (no state probe configured)`;
      }

      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-RETRY-02',
          stRetry02,
          probe
            ? 'Retry returns HTTP 2xx and sideEffectsByEventId[droppedEventId] === 1'
            : 'Retry returns HTTP 2xx (state probe required for exact-once verification)',
          actualRetry02,
          relRetry02
        )
      );
      break;
    }

    case 'P5_SCHEMA_DRIFT': {
      const forwardDeliveries = [...byKind('drift_unknown_fields'), ...byKind('drift_unicode_nulls')];
      const fwd5xx = forwardDeliveries.filter((d) => is5xx(d.statusCode) || d.networkError !== null).length;
      const fwd4xx = forwardDeliveries.filter((d) => !d.networkError && is4xx(d.statusCode)).length;
      const fwd2xx = forwardDeliveries.filter((d) => !d.networkError && is2xx(d.statusCode)).length;

      // INV-DRIFT-01: Forward-compatible unknown fields
      let stDrift01: InvariantStatus = 'fail';
      if (forwardDeliveries.length > 0 && fwd5xx === 0) {
        if (fwd2xx === forwardDeliveries.length) {
          stDrift01 = 'pass';
        } else if (fwd4xx > 0) {
          stDrift01 = 'warn';
        }
      }

      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-DRIFT-01',
          stDrift01,
          `All ${forwardDeliveries.length} forward-compatible drift probes return HTTP 2xx`,
          `${fwd2xx} 2xx, ${fwd4xx} 4xx, ${fwd5xx} 5xx/network error`,
          forwardDeliveries
        )
      );

      // INV-DRIFT-02: Malformed payload graceful rejection
      const malformedDeliveries = [
        ...byKind('drift_invalid_json'),
        ...byKind('drift_wrong_content_type'),
        ...byKind('drift_type_mismatch'),
      ];
      const mal5xx = malformedDeliveries.filter(
        (d) => is5xx(d.statusCode) || d.networkError !== null
      ).length;
      const malGraceful = malformedDeliveries.filter(
        (d) => !d.networkError && (is4xx(d.statusCode) || is2xx(d.statusCode))
      ).length;

      const stDrift02: InvariantStatus =
        malformedDeliveries.length > 0 && mal5xx === 0 && malGraceful === malformedDeliveries.length
          ? 'pass'
          : 'fail';

      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-DRIFT-02',
          stDrift02,
          `All ${malformedDeliveries.length} malformed probes return 4xx or 2xx (NEVER 5xx)`,
          `${malGraceful}/${malformedDeliveries.length} graceful (4xx/2xx), ${mal5xx} 5xx/crash`,
          malformedDeliveries
        )
      );
      break;
    }

    case 'P6_STATE_INVARIANTS': {
      if (!probe) {
        invariants.push(
          makeInvariant(
            ctx.runId,
            'INV-STATE-01',
            'skip',
            'stateProbe.duplicateSideEffectCount === 0',
            'Skipped (no stateProbeUrl configured)',
            []
          ),
          makeInvariant(
            ctx.runId,
            'INV-STATE-02',
            'skip',
            'Zero side effects committed for rejected cryptographic probes',
            'Skipped (no stateProbeUrl configured)',
            []
          ),
          makeInvariant(
            ctx.runId,
            'INV-STATE-03',
            'skip',
            'Zero regressed state transitions across all entities',
            'Skipped (no stateProbeUrl configured)',
            []
          )
        );
        break;
      }

      // INV-STATE-01: Exact-once global ledger
      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-STATE-01',
          probe.duplicateSideEffectCount === 0 ? 'pass' : 'fail',
          'duplicateSideEffectCount === 0',
          `duplicateSideEffectCount=${probe.duplicateSideEffectCount}`,
          []
        )
      );

      // INV-STATE-02: Zero side effects on rejected / forged probes
      const forgedProbeKinds = new Set<DeliveryRecord['probeKind']>([
        'crypto_missing_sig',
        'crypto_wrong_secret',
        'crypto_tampered_body',
      ]);
      const validAcceptedEventIds = new Set<string>(
        ctx.deliveries
          .filter((d) => !forgedProbeKinds.has(d.probeKind) && is2xx(d.statusCode))
          .map((d) => d.eventId)
      );
      const leakedDeliveries: DeliveryRecord[] = [];
      const leakedEventIds = new Set<string>(probe.rejectedWithSideEffectIds);

      for (const d of ctx.deliveries) {
        const isForged = forgedProbeKinds.has(d.probeKind);
        const isStandaloneRejected =
          !isForged &&
          d.statusCode !== null &&
          d.statusCode >= 400 &&
          !validAcceptedEventIds.has(d.eventId);

        if ((isForged || isStandaloneRejected) && Object.hasOwn(probe.sideEffectsByEventId, d.eventId)) {
          const count = probe.sideEffectsByEventId[d.eventId] ?? 0;
          if (count > 0) {
            leakedEventIds.add(d.eventId);
            leakedDeliveries.push(d);
          }
        }
      }

      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-STATE-02',
          leakedEventIds.size === 0 ? 'pass' : 'fail',
          '0 side effects committed by forged or rejected probes',
          leakedEventIds.size === 0
            ? '0 leaked side effects'
            : `${leakedEventIds.size} forged/rejected event(s) committed side effects: ${[...leakedEventIds].slice(0, 5).join(', ')}`,
          leakedDeliveries
        )
      );

      // INV-STATE-03: Entity state machine integrity
      let regressedTotal = 0;
      const regressedEntities: string[] = [];
      for (const [entId, ent] of Object.entries(probe.entities)) {
        const r = ent.transitions.filter((t) => t.regressed).length;
        if (r > 0) {
          regressedTotal += r;
          regressedEntities.push(entId);
        }
      }

      invariants.push(
        makeInvariant(
          ctx.runId,
          'INV-STATE-03',
          regressedTotal === 0 ? 'pass' : 'fail',
          '0 regressed transitions across all tracked entities',
          regressedTotal === 0
            ? `0 regressed transitions across ${Object.keys(probe.entities).length} entity(ies)`
            : `${regressedTotal} regressed transition(s) on entities: ${regressedEntities.join(', ')}`,
          []
        )
      );
      break;
    }
  }

  const pillar = scorePillarFromInvariants(ctx.runId, pillarId, invariants);
  return { pillar, invariants };
}

export function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx]!;
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function computeRunMetrics(
  deliveries: DeliveryRecord[],
  stateProbe: StateProbeSnapshot | null
): RunMetrics {
  const nonAbortedLatenciesMs = deliveries
    .filter((d) => !d.abortedMidResponse)
    .map((d) => d.latencyUs / 1000);

  const skewsUs = deliveries
    .map((d) => d.launchSkewUs)
    .filter((v): v is number => v !== null && Number.isFinite(v));

  return {
    p50LatencyMs: round2(percentile(nonAbortedLatenciesMs, 50)),
    p95LatencyMs: round2(percentile(nonAbortedLatenciesMs, 95)),
    p99LatencyMs: round2(percentile(nonAbortedLatenciesMs, 99)),
    maxLatencyMs: round2(
      nonAbortedLatenciesMs.length > 0 ? Math.max(...nonAbortedLatenciesMs) : 0
    ),
    maxBurstSkewUs: skewsUs.length > 0 ? Math.max(...skewsUs) : null,
    p95BurstSkewUs: skewsUs.length > 0 ? Math.round(percentile(skewsUs, 95)) : null,
    totalDeliveries: deliveries.length,
    duplicateSideEffects: stateProbe ? stateProbe.duplicateSideEffectCount : null,
  };
}

export function computeOverallScoreAndVerdict(
  pillars: PillarResult[],
  invariants: InvariantResult[]
): { score: number; verdict: RunVerdict } {
  let weightedSum = 0;
  let totalWeight = 0;

  for (const pillar of pillars) {
    if (pillar.status === 'skip') continue;
    const weight = PILLAR_SPECS_BY_ID[pillar.pillarId].weight;
    weightedSum += pillar.score * weight;
    totalWeight += weight;
  }

  const score = totalWeight === 0 ? 100 : Math.round(weightedSum / totalWeight);
  const anyFailed = invariants.some((inv) => inv.status === 'fail');
  const verdict: RunVerdict = anyFailed ? 'FAIL' : 'PASS';
  return { score, verdict };
}
