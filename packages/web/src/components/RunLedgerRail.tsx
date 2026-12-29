import { useState } from 'react';
import {
  GitCompareArrows,
  Hash,
  History,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';
import type { RunSummary } from '@hookanvil/shared';
import { ProviderBadge, ScorePill } from './BrandMark';
import { formatRelativeTime, shortenTargetUrl } from '../utils/format';

interface RunLedgerRailProps {
  runs: RunSummary[];
  loading: boolean;
  selectedRunId: string | null;
  onSelectRun: (runId: string) => void;
  onDeleteRun: (runId: string) => void;
  onCompareRun: (runId: string) => void;
  onRefresh: () => void;
  diffBaseId: string | null;
  diffHeadId: string | null;
}

export function RunLedgerRail({
  runs,
  loading,
  selectedRunId,
  onSelectRun,
  onDeleteRun,
  onCompareRun,
  onRefresh,
  diffBaseId,
  diffHeadId,
}: RunLedgerRailProps) {
  const [filter, setFilter] = useState('');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const normalizedFilter = filter.trim().toLowerCase();
  const filteredRuns = normalizedFilter
    ? runs.filter(
        (r) =>
          (r.label ?? '').toLowerCase().includes(normalizedFilter) ||
          r.targetUrl.toLowerCase().includes(normalizedFilter) ||
          r.provider.toLowerCase().includes(normalizedFilter) ||
          r.scenarioId.toLowerCase().includes(normalizedFilter) ||
          String(r.seed).includes(normalizedFilter)
      )
    : runs;

  return (
    <aside
      aria-label="Run Ledger"
      className="flex h-full w-74 shrink-0 flex-col border-r border-white/[0.065] bg-[#0A0E16]/95 shadow-[inset_-1px_0_0_rgba(255,255,255,0.025)]"
    >
      <div className="flex items-center justify-between border-b border-white/[0.06] px-3.5 py-3">
        <div className="flex items-center gap-2">
          <History className="h-3.5 w-3.5 text-amber-400" />
          <h2 className="text-[11px] font-semibold uppercase tracking-[0.09em] text-slate-200">
            Run Ledger
          </h2>
          <span className="rounded-full border border-[#28364E] bg-[#141C2B] px-2 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-slate-300">
            {runs.length}
          </span>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          title="Refresh run history"
          aria-label="Refresh run history"
          className="ha-radius-control border border-transparent p-1.5 text-slate-400 transition-all hover:border-[#2C3B54] hover:bg-[#151D2D] hover:text-slate-100 active:scale-95 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/70"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      <div className="border-b border-white/[0.06] p-2.5">
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter target, provider, seed..."
            aria-label="Filter saved runs"
            className="ha-input w-full py-1.5 pr-2.5 pl-8 text-xs text-slate-100 placeholder:text-slate-500"
          />
        </div>
      </div>

      <div className="flex-1 space-y-2 overflow-y-auto p-2.5">
        {loading && runs.length === 0 ? (
          <div className="space-y-2 p-0.5">
            {[1, 2, 3].map((n) => (
              <div
                key={n}
                className="ha-surface-card h-22 animate-pulse opacity-65"
              />
            ))}
          </div>
        ) : filteredRuns.length === 0 ? (
          <div className="ha-well px-3.5 py-7 text-center">
            <p className="text-xs font-medium text-slate-200">
              {runs.length === 0 ? 'No campaigns recorded yet' : 'No matching runs'}
            </p>
            <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
              {runs.length === 0
                ? 'Launch Vulnerable or Hardened Demo to populate your flight recorder.'
                : 'Adjust your search query.'}
            </p>
          </div>
        ) : (
          filteredRuns.map((run) => {
            const isSelected = run.id === selectedRunId;
            const isDiffBase = run.id === diffBaseId;
            const isDiffHead = run.id === diffHeadId;
            const isConfirming = confirmDeleteId === run.id;

            const accentClasses = isSelected
              ? 'border-amber-500/55 bg-gradient-to-b from-[#1C2436] to-[#131A28] ha-glow-amber'
              : isDiffHead
                ? 'border-cyan-500/45 bg-gradient-to-b from-[#132232] to-[#0F1725] ha-glow-cyan'
                : isDiffBase
                  ? 'border-slate-500/50 bg-gradient-to-b from-[#182030] to-[#111724]'
                  : '';

            return (
              <div
                key={run.id}
                className={`group relative overflow-hidden ha-surface-card ha-surface-card-interactive ${accentClasses}`}
              >
                {/* Left optical indicator bar for selected / diff runs */}
                {(isSelected || isDiffHead || isDiffBase) && (
                  <span
                    aria-hidden="true"
                    className={`pointer-events-none absolute top-2 bottom-2 left-0 w-[3px] rounded-r-full ${
                      isSelected
                        ? 'bg-amber-400 shadow-[0_0_8px_rgba(245,158,11,0.85)]'
                        : isDiffHead
                          ? 'bg-cyan-400 shadow-[0_0_8px_rgba(34,211,238,0.85)]'
                          : 'bg-slate-400'
                    }`}
                  />
                )}

                <button
                  type="button"
                  onClick={() => onSelectRun(run.id)}
                  className="w-full rounded-t-[11px] p-2.5 pl-3 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-amber-500/70"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <ProviderBadge provider={run.provider} />
                        {isDiffBase && (
                          <span className="rounded-md border border-slate-500/60 bg-slate-700/75 px-1.5 py-0.2 font-mono text-[9px] font-bold tracking-wider text-slate-100">
                            BASE
                          </span>
                        )}
                        {isDiffHead && (
                          <span className="rounded-md border border-cyan-400/50 bg-cyan-500/20 px-1.5 py-0.2 font-mono text-[9px] font-bold tracking-wider text-cyan-200">
                            HEAD
                          </span>
                        )}
                      </div>
                      <p
                        className="mt-1.5 truncate text-xs font-semibold text-slate-100"
                        title={run.label ?? run.targetUrl}
                      >
                        {run.label || shortenTargetUrl(run.targetUrl)}
                      </p>
                      <p
                        className="mt-0.5 truncate font-mono text-[10px] text-slate-400"
                        title={run.targetUrl}
                      >
                        {shortenTargetUrl(run.targetUrl)}
                      </p>
                    </div>
                    <ScorePill
                      score={run.score}
                      verdict={run.verdict}
                      status={run.status}
                    />
                  </div>

                  <div className="mt-2.5 flex items-center justify-between text-[10px] text-slate-400">
                    <span className="inline-flex items-center gap-1 font-mono tabular-nums">
                      <Hash className="h-2.5 w-2.5 text-amber-400/80" />
                      {run.seed}
                      <span className="mx-1 text-slate-600">·</span>
                      {run.totalDeliveries} req
                    </span>
                    <span className="tabular-nums text-slate-400">
                      {formatRelativeTime(run.createdAt)}
                    </span>
                  </div>
                </button>

                <div className="flex items-center justify-between border-t border-white/[0.055] bg-[#0B101A]/65 px-2.5 py-1.5">
                  <button
                    type="button"
                    onClick={() => onCompareRun(run.id)}
                    className="inline-flex items-center gap-1 ha-radius-control px-2 py-0.5 text-[10px] font-medium text-slate-300 transition-colors hover:bg-cyan-500/15 hover:text-cyan-200"
                    title="Compare this run in Run Diff view"
                  >
                    <GitCompareArrows className="h-3 w-3 text-cyan-400/85" />
                    Compare
                  </button>

                  {isConfirming ? (
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() => {
                          onDeleteRun(run.id);
                          setConfirmDeleteId(null);
                        }}
                        className="ha-radius-control border border-rose-500/45 bg-rose-500/20 px-2 py-0.5 text-[10px] font-semibold text-rose-200 hover:bg-rose-500/30"
                      >
                        Confirm
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(null)}
                        className="ha-radius-control px-1.5 py-0.5 text-[10px] text-slate-400 hover:text-slate-100"
                      >
                        Cancel
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteId(run.id)}
                      aria-label={`Delete run ${run.label ?? run.id}`}
                      className="ha-radius-control p-1 text-slate-400 opacity-70 transition-colors hover:bg-rose-500/15 hover:text-rose-300 group-hover:opacity-100"
                      title="Delete run"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>
    </aside>
  );
}
