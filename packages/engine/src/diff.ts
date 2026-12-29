import {
  ALL_PILLAR_IDS,
  INVARIANT_DEFINITIONS,
  PILLAR_SPECS_BY_ID,
  type InvariantDiff,
  type InvariantStatus,
  type InvariantTransition,
  type PillarDiff,
  type RunDetail,
  type RunDiffResponse,
} from '@hookanvil/shared';

function classifyTransition(
  baseStatus: InvariantStatus | null,
  headStatus: InvariantStatus | null
): InvariantTransition {
  if (baseStatus === 'fail' && headStatus === 'pass') return 'FIXED';
  if (baseStatus === 'pass' && headStatus === 'fail') return 'REGRESSED';
  if (baseStatus === 'pass' && headStatus === 'pass') return 'UNCHANGED_PASS';
  if (baseStatus === 'fail' && headStatus === 'fail') return 'UNCHANGED_FAIL';
  return 'CHANGED';
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function computeRunDiff(baseDetail: RunDetail, headDetail: RunDetail): RunDiffResponse {
  const base = baseDetail.run;
  const head = headDetail.run;

  const basePillars = new Map(baseDetail.pillars.map((p) => [p.pillarId, p]));
  const headPillars = new Map(headDetail.pillars.map((p) => [p.pillarId, p]));

  const pillarDiffs: PillarDiff[] = ALL_PILLAR_IDS.map((pillarId) => {
    const bp = basePillars.get(pillarId);
    const hp = headPillars.get(pillarId);
    const baseScore = bp ? bp.score : null;
    const headScore = hp ? hp.score : null;
    return {
      pillarId,
      name: PILLAR_SPECS_BY_ID[pillarId].name,
      baseStatus: bp ? bp.status : null,
      headStatus: hp ? hp.status : null,
      baseScore,
      headScore,
      scoreDelta: (headScore ?? 0) - (baseScore ?? 0),
    };
  });

  const baseInvs = new Map(baseDetail.invariants.map((i) => [i.invariantId, i]));
  const headInvs = new Map(headDetail.invariants.map((i) => [i.invariantId, i]));

  const invariantDiffs: InvariantDiff[] = [];
  for (const def of INVARIANT_DEFINITIONS) {
    const bi = baseInvs.get(def.id);
    const hi = headInvs.get(def.id);
    if (!bi && !hi) continue;
    const baseStatus = bi ? bi.status : null;
    const headStatus = hi ? hi.status : null;
    invariantDiffs.push({
      invariantId: def.id,
      pillarId: def.pillarId,
      title: def.title,
      baseStatus,
      headStatus,
      transition: classifyTransition(baseStatus, headStatus),
      baseActual: bi ? bi.actual : null,
      headActual: hi ? hi.actual : null,
    });
  }

  return {
    base,
    head,
    deltas: {
      scoreDelta: (head.score ?? 0) - (base.score ?? 0),
      p50LatencyDeltaMs:
        base.p50LatencyMs !== null && head.p50LatencyMs !== null
          ? round2(head.p50LatencyMs - base.p50LatencyMs)
          : null,
      p95LatencyDeltaMs:
        base.p95LatencyMs !== null && head.p95LatencyMs !== null
          ? round2(head.p95LatencyMs - base.p95LatencyMs)
          : null,
      duplicateSideEffectsDelta:
        base.duplicateSideEffects !== null && head.duplicateSideEffects !== null
          ? head.duplicateSideEffects - base.duplicateSideEffects
          : null,
      failedInvariantsDelta: head.failedInvariants - base.failedInvariants,
    },
    pillarDiffs,
    invariantDiffs,
  };
}
