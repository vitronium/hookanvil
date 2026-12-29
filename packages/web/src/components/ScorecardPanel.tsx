import { useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  Filter,
  GitCompareArrows,
  Hash,
  KeyRound,
  Layers,
  Zap,
} from 'lucide-react';
import {
  PILLAR_SPECS,
  PILLAR_SPECS_BY_ID,
  type DeliveryRecord,
  type InvariantResult,
  type PillarId,
  type PillarResult,
  type RunDetail,
} from '@hookanvil/shared';
import { getJunitExportUrl } from '../api/client';
import { ProviderBadge, StatusBadge, VerdictBadge } from './BrandMark';
import { formatMs, formatSkewUs, shortenTargetUrl } from '../utils/format';

interface ScorecardPanelProps {
  detail: RunDetail;
  selectedPillar: PillarId | null;
  onSelectPillar: (pillar: PillarId | null) => void;
  onInspectDelivery: (deliveryId: string) => void;
  onCompareRun: (runId: string) => void;
}

function ScoreRadialGauge({
  score,
  verdict,
  status,
}: {
  score: number | null;
  verdict: RunDetail['run']['verdict'];
  status: RunDetail['run']['status'];
}) {
  const numericScore = score ?? 0;
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const progress =
    status === 'running'
      ? 0.35
      : Math.max(0, Math.min(100, numericScore)) / 100;
  const dashOffset = circumference * (1 - progress);

  let strokeColor = '#10B981';
  let ambientBg = 'bg-emerald-500/20';
  let scoreTextColor = 'text-emerald-100';
  if (status === 'running' || status === 'queued') {
    strokeColor = '#22D3EE';
    ambientBg = 'bg-cyan-500/22';
    scoreTextColor = 'text-cyan-100';
  } else if (verdict === 'FAIL' || numericScore < 70) {
    strokeColor = '#F43F5E';
    ambientBg = 'bg-rose-500/22';
    scoreTextColor = 'text-rose-100';
  } else if (numericScore < 95) {
    strokeColor = '#F59E0B';
    ambientBg = 'bg-amber-500/22';
    scoreTextColor = 'text-amber-100';
  }

  return (
    <div className="relative flex h-26 w-26 shrink-0 items-center justify-center">
      {/* Status-tinted ambient backlight behind ring */}
      <div
        aria-hidden="true"
        className={`pointer-events-none absolute inset-2 rounded-full blur-xl ${ambientBg}`}
      />
      <svg
        className="relative h-26 w-26 -rotate-90"
        viewBox="0 0 104 104"
        aria-hidden="true"
      >
        {/* Outer precision calibration bezel ring */}
        <circle
          cx="52"
          cy="52"
          r="46"
          fill="none"
          stroke="rgba(148,163,184,0.16)"
          strokeWidth="1"
          strokeDasharray="2 4"
        />
        {/* Recessed track ring */}
        <circle
          cx="52"
          cy="52"
          r={radius}
          fill="rgba(6,9,15,0.72)"
          stroke="#1B2538"
          strokeWidth="7.5"
        />
        {/* Inner specular hub ring */}
        <circle
          cx="52"
          cy="52"
          r="30.5"
          fill="none"
          stroke="rgba(255,255,255,0.06)"
          strokeWidth="1"
        />
        {/* Animated primary score arc */}
        <circle
          cx="52"
          cy="52"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="7.5"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{
            filter: `drop-shadow(0 0 6px ${strokeColor}66)`,
          }}
          className="transition-all duration-700 ease-out"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span
          data-testid="overall-score-value"
          className={`font-mono text-2xl font-bold leading-none tabular-nums ${scoreTextColor}`}
        >
          {score !== null ? score : '—'}
        </span>
        <span className="mt-1 font-mono text-[9px] font-semibold uppercase tracking-widest text-slate-400">
          / 100
        </span>
      </div>
    </div>
  );
}

export function ScorecardPanel({
  detail,
  selectedPillar,
  onSelectPillar,
  onInspectDelivery,
  onCompareRun,
}: ScorecardPanelProps) {
  const [invariantsExpanded, setInvariantsExpanded] = useState(true);
  const [statusFilter, setStatusFilter] = useState<'all' | 'fail' | 'warn' | 'pass'>('all');

  const { run, pillars, invariants, deliveries, metrics } = detail;

  const pillarById = new Map<PillarId, PillarResult>(
    pillars.map((p) => [p.pillarId, p])
  );
  const deliveryById = new Map<string, DeliveryRecord>(
    deliveries.map((d) => [d.id, d])
  );

  const visibleInvariants = invariants.filter((inv) => {
    if (selectedPillar && inv.pillarId !== selectedPillar) return false;
    if (statusFilter !== 'all' && inv.status !== statusFilter) return false;
    return true;
  });

  const failedCount = invariants.filter((i) => i.status === 'fail').length;
  const warnCount = invariants.filter((i) => i.status === 'warn').length;
  const passedCount = invariants.filter((i) => i.status === 'pass').length;

  const heroAmbientGlow =
    run.status === 'running'
      ? 'from-cyan-500/[0.07]'
      : run.verdict === 'PASS'
        ? 'from-emerald-500/[0.07]'
        : run.verdict === 'FAIL'
          ? 'from-rose-500/[0.07]'
          : 'from-amber-500/[0.06]';

  return (
    <section
      aria-label="6-Pillar Resilience Scorecard"
      className="space-y-3.5"
    >
      {/* Top Hero Summary Strip */}
      <div className="ha-surface-panel relative overflow-hidden p-4 sm:p-5">
        <div
          aria-hidden="true"
          className={`pointer-events-none absolute inset-y-0 left-0 w-72 bg-gradient-to-r ${heroAmbientGlow} to-transparent`}
        />
        <div className="relative flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-center gap-4">
            <ScoreRadialGauge
              score={run.score}
              verdict={run.verdict}
              status={run.status}
            />

            <div className="min-w-0 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <VerdictBadge verdict={run.verdict} status={run.status} />
                <ProviderBadge provider={run.provider} />
                <span className="rounded-md border border-[#2B3A52] bg-[#141C2B] px-2 py-0.5 font-mono text-[10px] text-slate-200 ha-specular-top">
                  {run.scenarioId}
                </span>
                {run.label && (
                  <span className="text-sm font-semibold tracking-tight text-slate-100">
                    {run.label}
                  </span>
                )}
              </div>

              <p
                className="truncate font-mono text-xs text-slate-300"
                title={run.targetUrl}
              >
                {shortenTargetUrl(run.targetUrl)}
              </p>

              {/* Metadata Telemetry Chips */}
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-400">
                <span className="inline-flex items-center gap-1 font-mono tabular-nums text-slate-300">
                  <Hash className="h-3 w-3 text-amber-400" />
                  seed {run.seed}
                </span>
                <span className="inline-flex items-center gap-1 font-mono tabular-nums">
                  <Clock className="h-3 w-3 text-slate-400" />
                  {formatMs(run.durationMs, 0)}
                </span>
                <span className="inline-flex items-center gap-1 font-mono tabular-nums">
                  <Layers className="h-3 w-3 text-slate-400" />
                  {deliveries.length || run.totalDeliveries} deliveries
                </span>
                {metrics?.p95BurstSkewUs !== null &&
                  metrics?.p95BurstSkewUs !== undefined && (
                    <span className="inline-flex items-center gap-1 font-mono tabular-nums text-cyan-300">
                      <Zap className="h-3 w-3" />
                      Δ launch p95: {formatSkewUs(metrics.p95BurstSkewUs)}
                    </span>
                  )}
                <span
                  className="inline-flex items-center gap-1 font-mono text-[10px] text-slate-400"
                  title={`Redacted secret prefix ${run.secretPrefix}`}
                >
                  <KeyRound className="h-3 w-3" />
                  {run.secretFingerprint}
                </span>
              </div>
            </div>
          </div>

          {/* Right Key Telemetry KPIs + Actions */}
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="grid grid-cols-3 gap-2">
              <div className="ha-well px-3 py-2">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  p50 / p95 ACK
                </div>
                <div className="mt-1 font-mono text-xs font-semibold tabular-nums text-slate-100">
                  {formatMs(metrics?.p50LatencyMs ?? run.p50LatencyMs)} /{' '}
                  <span
                    className={
                      (metrics?.p95LatencyMs ?? run.p95LatencyMs ?? 0) >
                      run.config.ackTimeoutMs
                        ? 'text-rose-400'
                        : 'text-emerald-300'
                    }
                  >
                    {formatMs(metrics?.p95LatencyMs ?? run.p95LatencyMs)}
                  </span>
                </div>
              </div>

              <div className="ha-well px-3 py-2">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  Invariants
                </div>
                <div className="mt-1 font-mono text-xs font-semibold tabular-nums">
                  <span className="text-emerald-300">{passedCount}P</span>
                  <span className="mx-1 text-slate-600">/</span>
                  <span
                    className={
                      failedCount > 0 ? 'text-rose-400' : 'text-slate-300'
                    }
                  >
                    {failedCount}F
                  </span>
                  {warnCount > 0 && (
                    <>
                      <span className="mx-1 text-slate-600">/</span>
                      <span className="text-amber-300">{warnCount}W</span>
                    </>
                  )}
                </div>
              </div>

              <div className="ha-well px-3 py-2">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  Dup Effects
                </div>
                <div
                  className={`mt-1 font-mono text-xs font-semibold tabular-nums ${
                    (run.duplicateSideEffects ?? 0) > 0
                      ? 'text-rose-400'
                      : 'text-emerald-300'
                  }`}
                >
                  {run.duplicateSideEffects !== null
                    ? run.duplicateSideEffects
                    : 'N/A'}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => onCompareRun(run.id)}
                className="inline-flex items-center gap-1.5 ha-radius-control border border-[#28364E] bg-[#151D2D] px-3 py-2 text-[11px] font-medium text-slate-200 ha-specular-top transition-all duration-150 hover:border-cyan-400/50 hover:bg-[#1A2538] hover:text-cyan-200 active:scale-[0.985]"
              >
                <GitCompareArrows className="h-3.5 w-3.5 text-cyan-400" />
                Diff
              </button>

              <a
                href={getJunitExportUrl(run.id)}
                download={`hookanvil-${run.id}.xml`}
                className="inline-flex items-center gap-1.5 ha-radius-control border border-[#28364E] bg-[#151D2D] px-3 py-2 text-[11px] font-medium text-slate-200 ha-specular-top transition-all duration-150 hover:border-amber-400/50 hover:bg-[#1A2538] hover:text-amber-200 active:scale-[0.985]"
              >
                <Download className="h-3.5 w-3.5 text-amber-400" />
                JUnit XML
              </a>
            </div>
          </div>
        </div>

        {run.error && (
          <div className="relative mt-3.5 flex items-start gap-2 ha-radius-control border border-rose-500/45 bg-rose-500/12 px-3 py-2 text-xs text-rose-100">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <div>
              <span className="font-mono font-semibold">{run.error.code}:</span>{' '}
              <span>{run.error.message}</span>
            </div>
          </div>
        )}
      </div>

      {/* 6 Interactive Pillar Cards */}
      <div
        className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-6"
        role="group"
        aria-label="Filter waterfall by resilience pillar"
      >
        {PILLAR_SPECS.map((spec) => {
          const result = pillarById.get(spec.id);
          const isSelected = selectedPillar === spec.id;
          const status = result?.status ?? 'skip';
          const score = result?.score ?? 0;

          const topAccentHairline =
            status === 'pass'
              ? 'from-emerald-400/80 via-emerald-500/40 to-transparent'
              : status === 'fail'
                ? 'from-rose-400/90 via-rose-500/45 to-transparent'
                : status === 'warn'
                  ? 'from-amber-400/90 via-amber-500/45 to-transparent'
                  : 'from-slate-500/50 via-slate-600/20 to-transparent';

          const barGradient =
            status === 'pass'
              ? 'bg-gradient-to-r from-emerald-500 to-emerald-300 shadow-[0_0_10px_rgba(16,185,129,0.5)]'
              : status === 'fail'
                ? 'bg-gradient-to-r from-rose-600 to-rose-400 shadow-[0_0_10px_rgba(244,63,94,0.5)]'
                : status === 'warn'
                  ? 'bg-gradient-to-r from-amber-500 to-amber-300 shadow-[0_0_10px_rgba(245,158,11,0.45)]'
                  : 'bg-slate-600';

          return (
            <button
              key={spec.id}
              type="button"
              onClick={() => onSelectPillar(isSelected ? null : spec.id)}
              aria-pressed={isSelected}
              data-testid={`pillar-card-${spec.id}`}
              className={`ha-surface-card ha-surface-card-interactive group relative flex flex-col justify-between overflow-hidden p-3.5 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/70 ${
                isSelected
                  ? 'border-amber-400/70 ring-1 ring-amber-400/40 ha-glow-amber'
                  : ''
              }`}
            >
              {/* State-tinted top accent hairline */}
              <span
                aria-hidden="true"
                className={`pointer-events-none absolute inset-x-0 top-0 h-[2px] bg-gradient-to-r ${topAccentHairline}`}
              />

              <div>
                <div className="flex items-center justify-between gap-1">
                  <span className="font-mono text-[10px] font-semibold tracking-wide text-amber-300">
                    {spec.code} · {spec.weight}%
                  </span>
                  {result ? (
                    <StatusBadge status={result.status} compact />
                  ) : (
                    <span className="font-mono text-[10px] text-slate-400">
                      {run.status === 'running' ? 'WAIT' : 'SKIP'}
                    </span>
                  )}
                </div>

                <h3 className="mt-2 text-xs font-semibold tracking-tight text-slate-100 group-hover:text-white">
                  {spec.shortName}
                </h3>
              </div>

              <div className="mt-3.5 space-y-2">
                <div className="flex items-baseline justify-between font-mono text-[11px] tabular-nums">
                  <span className="text-lg font-bold leading-none text-slate-100">
                    {result ? score : '—'}
                  </span>
                  {result && (
                    <span className="text-[10px] text-slate-400">
                      <span className="text-emerald-300">{result.passedCount}✓</span>{' '}
                      {result.failedCount > 0 && (
                        <span className="text-rose-400">{result.failedCount}✗</span>
                      )}
                      {result.warnCount > 0 && (
                        <span className="text-amber-300"> {result.warnCount}!</span>
                      )}
                    </span>
                  )}
                </div>

                <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#080C13] shadow-[inset_0_1px_2px_rgba(0,0,0,0.75)]">
                  <div
                    className={`h-full rounded-full transition-all duration-500 ease-out ${barGradient}`}
                    style={{ width: `${result ? Math.max(4, score) : 0}%` }}
                  />
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {/* Expandable 18-Invariant Verification Matrix */}
      <div className="ha-surface-panel overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.065] bg-white/[0.015] px-4 py-2.5">
          <button
            type="button"
            onClick={() => setInvariantsExpanded((v) => !v)}
            aria-expanded={invariantsExpanded}
            className="flex items-center gap-2 rounded text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/70"
          >
            {invariantsExpanded ? (
              <ChevronDown className="h-4 w-4 text-slate-400" />
            ) : (
              <ChevronRight className="h-4 w-4 text-slate-400" />
            )}
            <span className="text-xs font-semibold uppercase tracking-[0.09em] text-slate-100">
              Invariants Verification Matrix
            </span>
            <span className="rounded-full border border-[#28364E] bg-[#141C2B] px-2 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-slate-300">
              {visibleInvariants.length}/{invariants.length}
            </span>
            {selectedPillar && (
              <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/12 px-2 py-0.5 font-mono text-[10px] font-medium text-amber-200">
                <Filter className="h-2.5 w-2.5" />
                {PILLAR_SPECS_BY_ID[selectedPillar].shortName}
              </span>
            )}
          </button>

          <div className="flex items-center gap-2">
            {selectedPillar && (
              <button
                type="button"
                onClick={() => onSelectPillar(null)}
                className="ha-radius-control border border-[#28364E] bg-[#151D2D] px-2.5 py-1 text-[10px] font-medium text-slate-200 hover:border-amber-500/45 hover:text-amber-200"
              >
                Show All Pillars
              </button>
            )}
            <div className="ha-segmented-track inline-flex items-center gap-0.5">
              {(['all', 'fail', 'warn', 'pass'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setStatusFilter(tab)}
                  className={`ha-radius-control px-2.5 py-1 font-mono text-[10px] uppercase transition-all ${
                    statusFilter === tab
                      ? 'border border-white/[0.1] bg-[#1D273B] font-semibold text-slate-100 shadow-[inset_0_1px_0_rgba(255,255,255,0.1)]'
                      : 'border border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>
        </div>

        {invariantsExpanded && (
          <div className="max-h-96 divide-y divide-white/[0.055] overflow-y-auto">
            {visibleInvariants.length === 0 ? (
              <div className="px-4 py-7 text-center text-xs text-slate-400">
                {invariants.length === 0
                  ? 'Awaiting pillar invariant evaluation...'
                  : 'No invariants match the current filter.'}
              </div>
            ) : (
              visibleInvariants.map((inv: InvariantResult) => (
                <div
                  key={inv.invariantId}
                  className={`px-4 py-3 text-xs transition-colors ${
                    inv.status === 'fail'
                      ? 'bg-rose-500/[0.045] hover:bg-rose-500/[0.075]'
                      : 'hover:bg-white/[0.025]'
                  }`}
                >
                  <div className="flex flex-col gap-2 md:flex-row md:items-start md:justify-between">
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge status={inv.status} compact />
                        <code className="font-mono text-[11px] font-semibold text-amber-300">
                          {inv.invariantId}
                        </code>
                        <span className="font-medium text-slate-100">
                          {inv.title}
                        </span>
                        <span className="font-mono text-[10px] text-slate-400">
                          [{PILLAR_SPECS_BY_ID[inv.pillarId]?.code ?? inv.pillarId}]
                        </span>
                      </div>

                      <div className="grid grid-cols-1 gap-x-4 gap-y-1.5 pt-0.5 text-[11px] lg:grid-cols-2">
                        <div className="min-w-0 break-words text-slate-300/90">
                          <span className="font-mono text-[10px] uppercase text-slate-400">
                            Expected:{' '}
                          </span>
                          <span>{inv.expected}</span>
                        </div>
                        <div
                          className={`min-w-0 break-words ${
                            inv.status === 'fail'
                              ? 'text-rose-200'
                              : inv.status === 'warn'
                                ? 'text-amber-200'
                                : 'text-slate-200'
                          }`}
                        >
                          <span className="font-mono text-[10px] uppercase text-slate-400">
                            Actual:{' '}
                          </span>
                          <span>{inv.actual}</span>
                        </div>
                      </div>

                      {inv.status !== 'pass' &&
                        inv.status !== 'skip' &&
                        inv.remediation && (
                          <div className="mt-1 ha-radius-control border border-amber-500/25 bg-amber-500/[0.06] px-2.5 py-1.5 text-[11px] text-amber-100/90">
                            <span className="font-mono text-[10px] font-semibold uppercase text-amber-300">
                              Fix:{' '}
                            </span>
                            {inv.remediation}
                          </div>
                        )}
                    </div>

                    {inv.relatedDeliveryIds.length > 0 && (
                      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                        {inv.relatedDeliveryIds.slice(0, 4).map((dlvId) => {
                          const dlv = deliveryById.get(dlvId);
                          return (
                            <button
                              key={dlvId}
                              type="button"
                              onClick={() => onInspectDelivery(dlvId)}
                              className="inline-flex items-center gap-1 ha-radius-control border border-[#2A3952] bg-[#151E2E] px-2 py-0.5 font-mono text-[10px] text-cyan-200 ha-specular-top transition-all hover:border-cyan-400/60 hover:bg-cyan-500/15 active:scale-95"
                              title={`Inspect delivery ${dlvId}`}
                            >
                              {dlv
                                ? `#${dlv.sequenceIndex + 1}`
                                : dlvId.slice(0, 8)}
                              {dlv?.statusCode ? ` (${dlv.statusCode})` : ''}
                            </button>
                          );
                        })}
                        {inv.relatedDeliveryIds.length > 4 && (
                          <span className="font-mono text-[10px] text-slate-400">
                            +{inv.relatedDeliveryIds.length - 4}
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </section>
  );
}

// Re-export icon reference guard if needed cleanly
export { CheckCircle2 };
