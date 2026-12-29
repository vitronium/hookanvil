import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeftRight,
  ArrowRight,
  CheckCircle2,
  GitCompareArrows,
  Loader2,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import type {
  InvariantDiff,
  RunDiffResponse,
  RunSummary,
} from '@hookanvil/shared';
import { getRunDiff } from '../api/client';
import { ProviderBadge, StatusBadge, VerdictBadge } from './BrandMark';
import {
  formatMs,
  formatSignedDelta,
  shortenTargetUrl,
} from '../utils/format';

interface RunDiffViewProps {
  runs: RunSummary[];
  baseRunId: string | null;
  headRunId: string | null;
  onChangeSelection: (baseId: string | null, headId: string | null) => void;
  onInspectRun: (runId: string) => void;
}

function TransitionBadge({
  transition,
}: {
  transition: InvariantDiff['transition'];
}) {
  const map: Record<
    InvariantDiff['transition'],
    { label: string; cls: string }
  > = {
    FIXED: {
      label: 'FIXED',
      cls: 'border-emerald-500/45 bg-emerald-500/16 text-emerald-200 shadow-[inset_0_1px_0_rgba(110,231,183,0.2)]',
    },
    REGRESSED: {
      label: 'REGRESSED',
      cls: 'border-rose-500/50 bg-rose-500/20 text-rose-100 shadow-[inset_0_1px_0_rgba(253,164,175,0.2)]',
    },
    UNCHANGED_PASS: {
      label: 'PASS',
      cls: 'border-emerald-500/25 bg-emerald-500/8 text-emerald-300/85',
    },
    UNCHANGED_FAIL: {
      label: 'STILL FAIL',
      cls: 'border-rose-500/35 bg-rose-500/12 text-rose-300',
    },
    CHANGED: {
      label: 'CHANGED',
      cls: 'border-amber-500/45 bg-amber-500/14 text-amber-200',
    },
  };
  const item = map[transition];
  return (
    <span
      className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${item.cls}`}
    >
      {item.label}
    </span>
  );
}

export function RunDiffView({
  runs,
  baseRunId,
  headRunId,
  onChangeSelection,
  onInspectRun,
}: RunDiffViewProps) {
  const [diff, setDiff] = useState<RunDiffResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [onlyChanged, setOnlyChanged] = useState(false);

  const completedRuns = runs.filter((r) => r.status === 'completed');

  // Auto-select two meaningful runs if none selected yet
  useEffect(() => {
    if (completedRuns.length >= 2 && (!baseRunId || !headRunId)) {
      const failRun = completedRuns.find((r) => r.verdict === 'FAIL');
      const passRun = completedRuns.find((r) => r.verdict === 'PASS');
      if (failRun && passRun) {
        onChangeSelection(failRun.id, passRun.id);
      } else {
        onChangeSelection(completedRuns[1]!.id, completedRuns[0]!.id);
      }
    }
  }, [completedRuns, baseRunId, headRunId, onChangeSelection]);

  useEffect(() => {
    if (!baseRunId || !headRunId || baseRunId === headRunId) {
      setDiff(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);

    getRunDiff(baseRunId, headRunId)
      .then((res) => {
        if (!cancelled) {
          setDiff(res);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(
            err instanceof Error ? err.message : 'Failed to load run comparison'
          );
          setDiff(null);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [baseRunId, headRunId]);

  const fixedInvariants =
    diff?.invariantDiffs.filter((i) => i.transition === 'FIXED') ?? [];
  const regressedInvariants =
    diff?.invariantDiffs.filter((i) => i.transition === 'REGRESSED') ?? [];
  const visibleInvariantDiffs = (diff?.invariantDiffs ?? []).filter((inv) => {
    if (!onlyChanged) return true;
    return (
      inv.transition === 'FIXED' ||
      inv.transition === 'REGRESSED' ||
      inv.transition === 'CHANGED'
    );
  });

  const renderRunOptionLabel = (r: RunSummary) => {
    const scoreStr = r.score !== null ? `${r.score}/100` : r.status;
    const verdictStr = r.verdict ?? r.status.toUpperCase();
    const name = r.label || shortenTargetUrl(r.targetUrl);
    return `[${verdictStr} ${scoreStr}] ${name} (${r.provider}, seed #${r.seed})`;
  };

  return (
    <div className="space-y-4">
      {/* Selector Bar */}
      <section className="ha-surface-panel p-4 sm:p-5">
        <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <span className="inline-flex h-6 w-6 items-center justify-center ha-radius-control border border-cyan-500/35 bg-cyan-500/12">
              <GitCompareArrows className="h-3.5 w-3.5 text-cyan-300" />
            </span>
            <h1 className="text-xs font-semibold uppercase tracking-[0.09em] text-slate-100">
              Run-vs-Run Regression Diff
            </h1>
          </div>
          <span className="font-mono text-[11px] text-slate-400">
            Compare Base (before fix) → Head (after fix)
          </span>
        </div>

        <div className="grid grid-cols-1 items-end gap-3 md:grid-cols-11">
          <div className="md:col-span-5">
            <label
              htmlFor="diff-base-select"
              className="mb-1.5 block font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-300"
            >
              Base Run (Baseline)
            </label>
            <select
              id="diff-base-select"
              value={baseRunId ?? ''}
              onChange={(e) =>
                onChangeSelection(e.target.value || null, headRunId)
              }
              className="ha-input w-full px-3 py-2 text-xs text-slate-100"
            >
              <option value="">Select Base Run...</option>
              {completedRuns.map((r) => (
                <option key={r.id} value={r.id}>
                  {renderRunOptionLabel(r)}
                </option>
              ))}
            </select>
          </div>

          <div className="flex justify-center md:col-span-1">
            <button
              type="button"
              onClick={() => onChangeSelection(headRunId, baseRunId)}
              disabled={!baseRunId || !headRunId}
              title="Swap Base and Head runs"
              aria-label="Swap Base and Head runs"
              className="inline-flex h-9 w-9 items-center justify-center ha-radius-control border border-[#28364E] bg-[#151D2D] text-slate-200 ha-specular-top transition-all duration-150 hover:border-amber-500/50 hover:text-amber-200 active:scale-95 disabled:opacity-40"
            >
              <ArrowLeftRight className="h-4 w-4" />
            </button>
          </div>

          <div className="md:col-span-5">
            <label
              htmlFor="diff-head-select"
              className="mb-1.5 block font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300"
            >
              Head Run (Candidate)
            </label>
            <select
              id="diff-head-select"
              value={headRunId ?? ''}
              onChange={(e) =>
                onChangeSelection(baseRunId, e.target.value || null)
              }
              className="ha-input ha-input-cyan w-full px-3 py-2 text-xs text-slate-100"
            >
              <option value="">Select Head Run...</option>
              {completedRuns.map((r) => (
                <option key={r.id} value={r.id}>
                  {renderRunOptionLabel(r)}
                </option>
              ))}
            </select>
          </div>
        </div>
      </section>

      {completedRuns.length < 2 && (
        <div className="ha-surface-panel px-6 py-12 text-center">
          <GitCompareArrows className="mx-auto h-7 w-7 text-slate-500" />
          <p className="mt-2.5 text-sm font-medium text-slate-200">
            Run at least two campaigns to unlock regression diffing
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Tip: Launch &ldquo;Load Vulnerable Demo&rdquo; then &ldquo;Load Hardened
            Demo&rdquo; in Flight Recorder to see every flipped invariant and latency
            delta.
          </p>
        </div>
      )}

      {baseRunId && headRunId && baseRunId === headRunId && (
        <div className="ha-radius-card border border-amber-500/40 bg-amber-500/12 px-4 py-3 text-xs text-amber-100">
          Select two different runs to compute a Base vs Head regression diff.
        </div>
      )}

      {loading && (
        <div className="ha-surface-panel flex items-center justify-center gap-2 py-12 text-xs text-slate-300">
          <Loader2 className="h-4 w-4 animate-spin text-amber-400" />
          Computing invariant, side-effect, and latency deltas...
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="ha-radius-card border border-rose-500/45 bg-rose-500/12 px-4 py-3 text-xs text-rose-100 ha-glow-rose"
        >
          {error}
        </div>
      )}

      {diff && !loading && (
        <>
          {/* Score Delta Hero + KPI Cards */}
          <section className="ha-fade-up grid grid-cols-1 gap-3.5 lg:grid-cols-12">
            {/* Concentric Machined Delta Hero Card with Directional Backlight */}
            <div
              data-testid="diff-score-hero"
              className={`ha-surface-panel ha-radius-shell relative overflow-hidden p-5 lg:col-span-5 ${
                diff.deltas.scoreDelta > 0
                  ? 'border-emerald-500/45 ha-glow-emerald'
                  : diff.deltas.scoreDelta < 0
                    ? 'border-rose-500/50 ha-glow-rose'
                    : ''
              }`}
            >
              {/* Directional ambient backlight */}
              <div
                aria-hidden="true"
                className={`pointer-events-none absolute -top-16 -right-12 h-44 w-56 rounded-full blur-3xl ${
                  diff.deltas.scoreDelta > 0
                    ? 'bg-emerald-500/20'
                    : diff.deltas.scoreDelta < 0
                      ? 'bg-rose-500/22'
                      : 'bg-cyan-500/10'
                }`}
              />

              <div className="relative flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-300">
                  Resilience Score Delta
                </span>
                <div className="flex items-center gap-1.5">
                  <VerdictBadge
                    verdict={diff.base.verdict}
                    status={diff.base.status}
                  />
                  <ArrowRight className="h-3.5 w-3.5 text-slate-400" />
                  <VerdictBadge
                    verdict={diff.head.verdict}
                    status={diff.head.status}
                  />
                </div>
              </div>

              <div className="relative mt-3.5 flex items-baseline gap-3">
                <span
                  data-testid="score-delta-value"
                  className={`font-mono text-4xl font-bold tracking-tight tabular-nums ${
                    diff.deltas.scoreDelta > 0
                      ? 'text-emerald-300 drop-shadow-[0_0_16px_rgba(16,185,129,0.4)]'
                      : diff.deltas.scoreDelta < 0
                        ? 'text-rose-300 drop-shadow-[0_0_16px_rgba(244,63,94,0.4)]'
                        : 'text-slate-100'
                  }`}
                >
                  {formatSignedDelta(diff.deltas.scoreDelta, ' pts')}
                </span>
                <span className="font-mono text-sm tabular-nums text-slate-300">
                  {diff.base.score ?? '—'} → {diff.head.score ?? '—'}
                </span>
              </div>

              <div className="relative mt-4 flex flex-wrap items-center gap-2.5 text-[11px] text-slate-300">
                <button
                  type="button"
                  onClick={() => onInspectRun(diff.base.id)}
                  className="inline-flex items-center gap-1.5 underline decoration-slate-600 transition-colors hover:text-amber-200 hover:decoration-amber-400"
                >
                  Base: <ProviderBadge provider={diff.base.provider} />
                  <span>
                    {diff.base.label || shortenTargetUrl(diff.base.targetUrl)}
                  </span>
                </button>
                <span className="text-slate-500">→</span>
                <button
                  type="button"
                  onClick={() => onInspectRun(diff.head.id)}
                  className="inline-flex items-center gap-1.5 underline decoration-slate-600 transition-colors hover:text-cyan-200 hover:decoration-cyan-400"
                >
                  Head: <ProviderBadge provider={diff.head.provider} />
                  <span>
                    {diff.head.label || shortenTargetUrl(diff.head.targetUrl)}
                  </span>
                </button>
              </div>
            </div>

            {/* 4 Quantitative Delta Tiles */}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:col-span-7">
              <div className="ha-surface-card min-w-0 flex flex-col justify-between p-3.5">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  Failed Invariants
                </div>
                <div
                  data-testid="failed-invariants-delta"
                  className={`mt-2 truncate font-mono text-lg xl:text-xl font-bold tracking-tight tabular-nums ${
                    diff.deltas.failedInvariantsDelta < 0
                      ? 'text-emerald-300'
                      : diff.deltas.failedInvariantsDelta > 0
                        ? 'text-rose-300'
                        : 'text-slate-100'
                  }`}
                >
                  {formatSignedDelta(diff.deltas.failedInvariantsDelta)}
                </div>
                <div className="mt-1.5 font-mono text-[10px] tabular-nums text-slate-400">
                  {diff.base.failedInvariants} → {diff.head.failedInvariants}
                </div>
              </div>

              <div className="ha-surface-card min-w-0 flex flex-col justify-between p-3.5">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  Duplicate Effects
                </div>
                <div
                  data-testid="duplicate-effects-delta"
                  className={`mt-2 truncate font-mono text-lg xl:text-xl font-bold tracking-tight tabular-nums ${
                    (diff.deltas.duplicateSideEffectsDelta ?? 0) < 0
                      ? 'text-emerald-300'
                      : (diff.deltas.duplicateSideEffectsDelta ?? 0) > 0
                        ? 'text-rose-300'
                        : 'text-slate-100'
                  }`}
                >
                  {formatSignedDelta(diff.deltas.duplicateSideEffectsDelta)}
                </div>
                <div className="mt-1.5 font-mono text-[10px] tabular-nums text-slate-400">
                  {diff.base.duplicateSideEffects ?? '—'} →{' '}
                  {diff.head.duplicateSideEffects ?? '—'}
                </div>
              </div>

              <div className="ha-surface-card min-w-0 flex flex-col justify-between p-3.5">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  p50 ACK Latency
                </div>
                <div
                  className={`mt-2 truncate font-mono text-lg xl:text-xl font-bold tracking-tight tabular-nums ${
                    (diff.deltas.p50LatencyDeltaMs ?? 0) < 0
                      ? 'text-emerald-300'
                      : (diff.deltas.p50LatencyDeltaMs ?? 0) > 10
                        ? 'text-amber-300'
                        : 'text-slate-100'
                  }`}
                >
                  {formatSignedDelta(diff.deltas.p50LatencyDeltaMs, 'ms', 1)}
                </div>
                <div className="mt-1.5 font-mono text-[10px] tabular-nums text-slate-400">
                  {formatMs(diff.base.p50LatencyMs)} →{' '}
                  {formatMs(diff.head.p50LatencyMs)}
                </div>
              </div>

              <div className="ha-surface-card min-w-0 flex flex-col justify-between p-3.5">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  p95 ACK Latency
                </div>
                <div
                  data-testid="p95-latency-delta"
                  className={`mt-2 truncate font-mono text-lg xl:text-xl font-bold tracking-tight tabular-nums ${
                    (diff.deltas.p95LatencyDeltaMs ?? 0) < 0
                      ? 'text-emerald-300'
                      : (diff.deltas.p95LatencyDeltaMs ?? 0) > 10
                        ? 'text-rose-300'
                        : 'text-slate-100'
                  }`}
                >
                  {formatSignedDelta(diff.deltas.p95LatencyDeltaMs, 'ms', 1)}
                </div>
                <div className="mt-1.5 font-mono text-[10px] tabular-nums text-slate-400">
                  {formatMs(diff.base.p95LatencyMs)} →{' '}
                  {formatMs(diff.head.p95LatencyMs)}
                </div>
              </div>
            </div>
          </section>

          {/* Flipped Invariants Callout Cards */}
          {(fixedInvariants.length > 0 || regressedInvariants.length > 0) && (
            <section className="grid grid-cols-1 gap-3.5 lg:grid-cols-2">
              {fixedInvariants.length > 0 && (
                <div
                  data-testid="fixed-invariants-card"
                  className="ha-surface-panel border-emerald-500/40 bg-emerald-500/[0.04] p-4 ha-glow-emerald"
                >
                  <div className="flex items-center gap-2 text-xs font-semibold text-emerald-200">
                    <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                    <span>
                      {fixedInvariants.length} Flipped Invariants Fixed (FAIL → PASS)
                    </span>
                  </div>
                  <ul className="mt-3 space-y-2">
                    {fixedInvariants.map((inv) => (
                      <li
                        key={inv.invariantId}
                        className="ha-well flex items-center justify-between gap-2 border-emerald-500/25 px-3 py-2 text-xs"
                      >
                        <div className="min-w-0 truncate">
                          <code className="mr-2 font-mono text-[11px] font-semibold text-emerald-300">
                            {inv.invariantId}
                          </code>
                          <span className="text-slate-100">{inv.title}</span>
                        </div>
                        <span className="shrink-0 rounded-full border border-emerald-500/35 bg-emerald-500/12 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-200">
                          FAIL → PASS
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {regressedInvariants.length > 0 && (
                <div
                  data-testid="regressed-invariants-card"
                  className="ha-surface-panel border-rose-500/45 bg-rose-500/[0.05] p-4 ha-glow-rose"
                >
                  <div className="flex items-center gap-2 text-xs font-semibold text-rose-200">
                    <AlertTriangle className="h-4 w-4 text-rose-400" />
                    <span>
                      {regressedInvariants.length} Regressions Detected (PASS → FAIL)
                    </span>
                  </div>
                  <ul className="mt-3 space-y-2">
                    {regressedInvariants.map((inv) => (
                      <li
                        key={inv.invariantId}
                        className="ha-well flex items-center justify-between gap-2 border-rose-500/30 px-3 py-2 text-xs"
                      >
                        <div className="min-w-0 truncate">
                          <code className="mr-2 font-mono text-[11px] font-semibold text-rose-300">
                            {inv.invariantId}
                          </code>
                          <span className="text-slate-100">{inv.title}</span>
                        </div>
                        <span className="shrink-0 rounded-full border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-200">
                          PASS → FAIL
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </section>
          )}

          {/* Per-Pillar Comparison Bars */}
          <section className="ha-surface-panel p-4 sm:p-5">
            <h2 className="mb-3.5 text-xs font-semibold uppercase tracking-[0.09em] text-slate-100">
              Per-Pillar Score Comparison
            </h2>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
              {diff.pillarDiffs.map((pd) => {
                const baseScore = pd.baseScore ?? 0;
                const headScore = pd.headScore ?? 0;
                return (
                  <div
                    key={pd.pillarId}
                    className="ha-well space-y-2.5 p-3.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-xs font-semibold text-slate-100">
                        {pd.name}
                      </span>
                      <span
                        className={`inline-flex items-center gap-0.5 font-mono text-xs font-bold tabular-nums ${
                          pd.scoreDelta > 0
                            ? 'text-emerald-300'
                            : pd.scoreDelta < 0
                              ? 'text-rose-300'
                              : 'text-slate-400'
                        }`}
                      >
                        {pd.scoreDelta > 0 && <TrendingUp className="h-3 w-3" />}
                        {pd.scoreDelta < 0 && <TrendingDown className="h-3 w-3" />}
                        {formatSignedDelta(pd.scoreDelta)}
                      </span>
                    </div>

                    <div className="space-y-2">
                      <div className="flex items-center gap-2 font-mono text-[10px]">
                        <span className="w-10 text-slate-400">BASE</span>
                        <div className="h-2 flex-1 overflow-hidden rounded-full bg-[#151D2D] shadow-[inset_0_1px_2px_rgba(0,0,0,0.65)]">
                          <div
                            className="h-full rounded-full bg-slate-400/80 transition-all duration-500 ease-out"
                            style={{ width: `${baseScore}%` }}
                          />
                        </div>
                        <span className="w-8 text-right tabular-nums text-slate-300">
                          {pd.baseScore ?? '—'}
                        </span>
                      </div>

                      <div className="flex items-center gap-2 font-mono text-[10px]">
                        <span className="w-10 font-semibold text-cyan-300">HEAD</span>
                        <div className="h-2 flex-1 overflow-hidden rounded-full bg-[#151D2D] shadow-[inset_0_1px_2px_rgba(0,0,0,0.65)]">
                          <div
                            className={`h-full rounded-full transition-all duration-500 ease-out ${
                              pd.headStatus === 'fail'
                                ? 'bg-gradient-to-r from-rose-600 to-rose-400'
                                : pd.headStatus === 'warn'
                                  ? 'bg-gradient-to-r from-amber-500 to-amber-300'
                                  : 'bg-gradient-to-r from-emerald-500 to-emerald-300'
                            }`}
                            style={{ width: `${headScore}%` }}
                          />
                        </div>
                        <span className="w-8 text-right font-semibold tabular-nums text-slate-100">
                          {pd.headScore ?? '—'}
                        </span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          {/* Full Invariants Diff Table */}
          <section className="ha-surface-panel overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.065] bg-white/[0.015] px-4 py-3">
              <h2 className="text-xs font-semibold uppercase tracking-[0.09em] text-slate-100">
                Invariant-by-Invariant Evidence Diff ({visibleInvariantDiffs.length})
              </h2>
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={onlyChanged}
                  onChange={(e) => setOnlyChanged(e.target.checked)}
                  className="rounded border-slate-600 bg-[#06090F] accent-amber-500"
                />
                Only changed invariants
              </label>
            </div>

            <div className="divide-y divide-white/[0.055]">
              {visibleInvariantDiffs.map((inv) => (
                <div
                  key={inv.invariantId}
                  className={`px-4 py-3 text-xs transition-colors ${
                    inv.transition === 'REGRESSED'
                      ? 'bg-rose-500/[0.06]'
                      : inv.transition === 'FIXED'
                        ? 'bg-emerald-500/[0.045]'
                        : 'hover:bg-white/[0.02]'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <TransitionBadge transition={inv.transition} />
                      <code className="font-mono text-[11px] font-semibold text-amber-300">
                        {inv.invariantId}
                      </code>
                      <span className="font-medium text-slate-100">{inv.title}</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {inv.baseStatus && <StatusBadge status={inv.baseStatus} compact />}
                      <ArrowRight className="h-3 w-3 text-slate-400" />
                      {inv.headStatus && <StatusBadge status={inv.headStatus} compact />}
                    </div>
                  </div>

                  <div className="mt-2 grid grid-cols-1 gap-2.5 text-[11px] lg:grid-cols-2">
                    <div className="ha-well px-3 py-2 text-slate-300">
                      <span className="font-mono text-[10px] uppercase text-slate-400">
                        Base:{' '}
                      </span>
                      {inv.baseActual ?? '—'}
                    </div>
                    <div className="ha-well px-3 py-2 text-slate-100">
                      <span className="font-mono text-[10px] uppercase text-cyan-300">
                        Head:{' '}
                      </span>
                      {inv.headActual ?? '—'}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
