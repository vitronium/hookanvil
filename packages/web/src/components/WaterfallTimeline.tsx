import { useMemo, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  Clock,
  Filter,
  GitFork,
  RotateCcw,
  Scissors,
  Zap,
} from 'lucide-react';
import {
  PILLAR_SPECS,
  PILLAR_SPECS_BY_ID,
  type DeliveryRecord,
  type PillarId,
} from '@hookanvil/shared';
import { formatLatencyUs, formatMs, formatSkewUs } from '../utils/format';

export type WaterfallOutcomeFilter =
  | 'all'
  | 'issues'
  | '2xx'
  | 'auth'
  | '5xx_slow';

interface WaterfallTimelineProps {
  deliveries: DeliveryRecord[];
  ackTimeoutMs: number;
  selectedPillar: PillarId | null;
  selectedDeliveryId: string | null;
  onSelectDelivery: (deliveryId: string) => void;
  onClearPillarFilter: () => void;
  isRunning: boolean;
}

function isCausalInversionDelivery(delivery: DeliveryRecord): boolean {
  return (
    delivery.isOutOfOrder ||
    (delivery.causalSeq !== null &&
      delivery.expectedCausalSeq !== null &&
      delivery.causalSeq !== delivery.expectedCausalSeq)
  );
}

function matchesOutcomeFilter(
  delivery: DeliveryRecord,
  filter: WaterfallOutcomeFilter,
  ackTimeoutUs: number
): boolean {
  if (filter === 'all') return true;

  const exceededBudget =
    !delivery.abortedMidResponse && delivery.latencyUs > ackTimeoutUs;
  const code = delivery.statusCode;
  const isAuthGuard = code === 401 || code === 403;
  const is2xx =
    !delivery.abortedMidResponse &&
    delivery.networkError === null &&
    code !== null &&
    code >= 200 &&
    code < 300;
  const is5xxOrSlow =
    delivery.abortedMidResponse ||
    delivery.networkError !== null ||
    code === null ||
    code >= 500 ||
    exceededBudget;

  if (filter === '2xx') return is2xx;
  if (filter === 'auth') return isAuthGuard;
  if (filter === '5xx_slow') return is5xxOrSlow;

  // 'issues' => Alerts / Issues: 5xx/slow/network/drop, causal inversion, retries, or unexpected 4xx
  const isOther4xx = code !== null && code >= 400 && code < 500 && !isAuthGuard;
  return (
    is5xxOrSlow ||
    isCausalInversionDelivery(delivery) ||
    delivery.retryAttempt > 0 ||
    isOther4xx
  );
}

function getDeliveryStatusStyle(
  delivery: DeliveryRecord,
  ackTimeoutUs: number
): {
  barBg: string;
  badgeCls: string;
  statusLabel: string;
  exceededBudget: boolean;
} {
  const exceededBudget =
    !delivery.abortedMidResponse && delivery.latencyUs > ackTimeoutUs;

  if (delivery.abortedMidResponse) {
    return {
      barBg:
        'bg-gradient-to-r from-amber-500 to-amber-400 border border-amber-200/75 shadow-[0_0_10px_rgba(245,158,11,0.45)]',
      badgeCls: 'border-amber-500/45 bg-amber-500/15 text-amber-200',
      statusLabel: 'ABORTED',
      exceededBudget: false,
    };
  }

  if (delivery.networkError || delivery.statusCode === null) {
    const isTimeout = (delivery.networkError ?? '')
      .toLowerCase()
      .includes('timeout');
    return {
      barBg:
        'bg-gradient-to-r from-rose-600 to-rose-400 border border-rose-200/75 shadow-[0_0_10px_rgba(244,63,94,0.55)]',
      badgeCls: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
      statusLabel: isTimeout ? 'TIMEOUT' : 'NET_ERR',
      exceededBudget: true,
    };
  }

  const code = delivery.statusCode;
  if (code >= 500) {
    return {
      barBg:
        'bg-gradient-to-r from-rose-600 to-rose-400 border border-rose-200/65 shadow-[0_0_10px_rgba(244,63,94,0.5)]',
      badgeCls: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
      statusLabel: String(code),
      exceededBudget,
    };
  }

  if (code === 401 || code === 403) {
    return {
      barBg:
        'bg-gradient-to-r from-sky-500 to-cyan-400 border border-sky-200/60 shadow-[0_0_9px_rgba(56,189,248,0.42)]',
      badgeCls: 'border-sky-500/45 bg-sky-500/15 text-sky-200',
      statusLabel: String(code),
      exceededBudget,
    };
  }

  if (code >= 400) {
    return {
      barBg:
        'bg-gradient-to-r from-amber-500 to-amber-400 border border-amber-200/60 shadow-[0_0_9px_rgba(245,158,11,0.4)]',
      badgeCls: 'border-amber-500/45 bg-amber-500/15 text-amber-200',
      statusLabel: String(code),
      exceededBudget,
    };
  }

  // 2xx
  if (exceededBudget) {
    return {
      barBg:
        'bg-gradient-to-r from-rose-600 via-rose-500 to-amber-400 border border-amber-200/80 shadow-[0_0_12px_rgba(244,63,94,0.55)]',
      badgeCls: 'border-rose-500/50 bg-rose-500/15 text-rose-200',
      statusLabel: `${code} SLOW`,
      exceededBudget: true,
    };
  }

  return {
    barBg:
      'bg-gradient-to-r from-emerald-500 to-emerald-400 border border-emerald-200/55 shadow-[0_0_9px_rgba(16,185,129,0.4)]',
    badgeCls: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200',
    statusLabel: String(code),
    exceededBudget: false,
  };
}

interface SwimlaneItem {
  kind: 'single' | 'burst';
  burstGroupId?: string;
  deliveries: DeliveryRecord[];
  maxSkewUs?: number | null;
}

function groupLaneDeliveries(laneDeliveries: DeliveryRecord[]): SwimlaneItem[] {
  const items: SwimlaneItem[] = [];
  let idx = 0;

  while (idx < laneDeliveries.length) {
    const current = laneDeliveries[idx]!;
    if (current.burstGroupId) {
      const groupId = current.burstGroupId;
      const group: DeliveryRecord[] = [current];
      idx += 1;
      while (
        idx < laneDeliveries.length &&
        laneDeliveries[idx]!.burstGroupId === groupId
      ) {
        group.push(laneDeliveries[idx]!);
        idx += 1;
      }
      const skews = group
        .map((g) => g.launchSkewUs)
        .filter((v): v is number => v !== null && v !== undefined);
      const maxSkewUs = skews.length > 0 ? Math.max(...skews) : null;
      items.push({
        kind: 'burst',
        burstGroupId: groupId,
        deliveries: group,
        maxSkewUs,
      });
    } else {
      items.push({ kind: 'single', deliveries: [current] });
      idx += 1;
    }
  }

  return items;
}

const OUTCOME_FILTER_OPTIONS: Array<{
  id: WaterfallOutcomeFilter;
  label: string;
  activeTone: string;
}> = [
  {
    id: 'all',
    label: 'All',
    activeTone: 'border-white/[0.14] bg-[#1D273B] text-slate-100',
  },
  {
    id: 'issues',
    label: 'Alerts / Issues',
    activeTone: 'border-amber-400/50 bg-amber-500/18 text-amber-100',
  },
  {
    id: '2xx',
    label: '2xx',
    activeTone: 'border-emerald-400/45 bg-emerald-500/16 text-emerald-100',
  },
  {
    id: 'auth',
    label: '401/403',
    activeTone: 'border-sky-400/50 bg-sky-500/18 text-sky-100',
  },
  {
    id: '5xx_slow',
    label: '5xx / Slow',
    activeTone: 'border-rose-400/55 bg-rose-500/18 text-rose-100',
  },
];

export function WaterfallTimeline({
  deliveries,
  ackTimeoutMs,
  selectedPillar,
  selectedDeliveryId,
  onSelectDelivery,
  onClearPillarFilter,
  isRunning,
}: WaterfallTimelineProps) {
  const [scaleToBudget, setScaleToBudget] = useState(false);
  const [outcomeFilter, setOutcomeFilter] =
    useState<WaterfallOutcomeFilter>('all');

  const ackTimeoutUs = Math.max(100_000, ackTimeoutMs * 1000);

  const pillarFilteredDeliveries = useMemo(() => {
    const sorted = [...deliveries].sort(
      (a, b) => a.sequenceIndex - b.sequenceIndex
    );
    if (!selectedPillar) return sorted;
    return sorted.filter((d) => d.pillarId === selectedPillar);
  }, [deliveries, selectedPillar]);

  const outcomeCounts = useMemo(() => {
    const counts: Record<WaterfallOutcomeFilter, number> = {
      all: pillarFilteredDeliveries.length,
      issues: 0,
      '2xx': 0,
      auth: 0,
      '5xx_slow': 0,
    };
    for (const d of pillarFilteredDeliveries) {
      if (matchesOutcomeFilter(d, 'issues', ackTimeoutUs)) counts.issues += 1;
      if (matchesOutcomeFilter(d, '2xx', ackTimeoutUs)) counts['2xx'] += 1;
      if (matchesOutcomeFilter(d, 'auth', ackTimeoutUs)) counts.auth += 1;
      if (matchesOutcomeFilter(d, '5xx_slow', ackTimeoutUs))
        counts['5xx_slow'] += 1;
    }
    return counts;
  }, [pillarFilteredDeliveries, ackTimeoutUs]);

  const visibleDeliveries = useMemo(() => {
    if (outcomeFilter === 'all') return pillarFilteredDeliveries;
    return pillarFilteredDeliveries.filter((d) =>
      matchesOutcomeFilter(d, outcomeFilter, ackTimeoutUs)
    );
  }, [pillarFilteredDeliveries, outcomeFilter, ackTimeoutUs]);

  const { totalSpanUs, ackMarkerPercent, budgetVisibleInScale } = useMemo(() => {
    const maxDeliveryEndUs = visibleDeliveries.reduce(
      (max, d) => Math.max(max, d.startedOffsetUs + Math.max(d.latencyUs, 500)),
      10_000
    );
    const naturalSpan = Math.max(maxDeliveryEndUs * 1.08, 10_000);
    const span = scaleToBudget
      ? Math.max(naturalSpan, ackTimeoutUs * 1.1)
      : naturalSpan;
    const inScale = ackTimeoutUs <= span;
    const pct = inScale ? (ackTimeoutUs / span) * 100 : 100;
    return {
      totalSpanUs: span,
      ackMarkerPercent: pct,
      budgetVisibleInScale: inScale,
    };
  }, [visibleDeliveries, ackTimeoutUs, scaleToBudget]);

  // Build swimlanes by pillar in canonical order
  const swimlanes = useMemo(() => {
    const map = new Map<PillarId, DeliveryRecord[]>();
    for (const d of visibleDeliveries) {
      const list = map.get(d.pillarId) ?? [];
      list.push(d);
      map.set(d.pillarId, list);
    }

    return PILLAR_SPECS.filter((spec) => map.has(spec.id)).map((spec) => ({
      pillar: spec,
      items: groupLaneDeliveries(map.get(spec.id) ?? []),
      count: (map.get(spec.id) ?? []).length,
    }));
  }, [visibleDeliveries]);

  const rulerTicks = useMemo(() => {
    const count = 4;
    return Array.from({ length: count + 1 }, (_, i) => {
      const ratio = i / count;
      const us = totalSpanUs * ratio;
      return {
        pct: ratio * 100,
        label: i === 0 ? '0ms' : formatMs(us / 1000, us < 100_000 ? 1 : 0),
      };
    });
  }, [totalSpanUs]);

  const renderDeliveryRow = (delivery: DeliveryRecord, inBurst: boolean) => {
    const isSelected = delivery.id === selectedDeliveryId;
    const style = getDeliveryStatusStyle(delivery, ackTimeoutUs);
    const leftPct = Math.min(
      98,
      Math.max(0, (delivery.startedOffsetUs / totalSpanUs) * 100)
    );
    const rawWidthPct = (delivery.latencyUs / totalSpanUs) * 100;
    const widthPct = Math.min(100 - leftPct, Math.max(1.3, rawWidthPct));

    const isCausalInversion = isCausalInversionDelivery(delivery);
    const isRetryAttempt = delivery.retryAttempt > 0;

    return (
      <button
        key={delivery.id}
        type="button"
        data-testid={`waterfall-delivery-${delivery.id}`}
        onClick={() => onSelectDelivery(delivery.id)}
        className={`group grid w-full grid-cols-12 items-center gap-2 px-3.5 py-2 text-left transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-amber-500/70 ${
          isSelected
            ? 'bg-amber-500/14 ring-1 ring-inset ring-amber-400/55 shadow-[inset_3px_0_0_#F59E0B]'
            : inBurst
              ? 'hover:bg-cyan-500/[0.07]'
              : 'hover:bg-white/[0.03]'
        }`}
      >
        {/* Left Metadata Column (5 cols) */}
        <div className="col-span-12 flex min-w-0 items-center gap-2 md:col-span-5">
          <span className="w-6 shrink-0 font-mono text-[10px] tabular-nums text-slate-400">
            #{delivery.sequenceIndex + 1}
          </span>

          <span
            className={`inline-flex w-16 shrink-0 items-center justify-center rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums ${style.badgeCls}`}
          >
            {style.statusLabel}
          </span>

          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <span className="truncate text-xs font-medium text-slate-200 transition-colors group-hover:text-white">
                {delivery.probeLabel}
              </span>

              {isCausalInversion && (
                <span
                  data-testid="causal-inversion-badge"
                  className="inline-flex shrink-0 items-center gap-1 rounded-full border border-rose-400/55 bg-rose-500/18 px-2 py-0.2 font-mono text-[9px] font-semibold text-rose-100 shadow-[0_0_8px_rgba(244,63,94,0.3)]"
                  title={`Out-of-order causal delivery: expected seq #${delivery.expectedCausalSeq ?? '?'} -> delivered #${delivery.causalSeq ?? '?'}`}
                >
                  <GitFork className="h-2.5 w-2.5 text-rose-300" />
                  exp #{delivery.expectedCausalSeq ?? '?'} → #
                  {delivery.causalSeq ?? '?'}
                </span>
              )}

              {delivery.abortedMidResponse && (
                <span className="inline-flex shrink-0 items-center gap-0.5 rounded-full border border-amber-400/50 bg-amber-500/16 px-1.5 py-0.2 font-mono text-[9px] font-semibold text-amber-200">
                  <Scissors className="h-2.5 w-2.5" />
                  drop
                </span>
              )}

              {isRetryAttempt && (
                <span
                  data-testid="retry-chain-badge"
                  className="inline-flex shrink-0 items-center gap-0.5 rounded-full border border-amber-500/40 bg-amber-500/12 px-1.5 py-0.2 font-mono text-[9px] font-medium text-amber-200"
                >
                  <RotateCcw className="h-2.5 w-2.5" />
                  retry #{delivery.retryAttempt}
                </span>
              )}
            </div>

            <div className="flex items-center gap-2 font-mono text-[10px] text-slate-400">
              <span className="truncate">{delivery.eventType}</span>
              {delivery.launchSkewUs !== null && (
                <span className="shrink-0 tabular-nums text-cyan-300">
                  +{formatSkewUs(delivery.launchSkewUs)}
                </span>
              )}
            </div>
          </div>
        </div>

        {/* Right Timeline Waterfall Track (7 cols) */}
        <div className="col-span-12 flex items-center gap-2.5 md:col-span-7">
          <div className="ha-well waterfall-grid relative h-6 flex-1 overflow-hidden">
            {/* Vertical Glowing Dashed Crimson ACK Timeout Budget Line */}
            {budgetVisibleInScale && (
              <div
                aria-hidden="true"
                className="pointer-events-none absolute top-0 bottom-0 z-10 border-l border-dashed border-rose-400/90 shadow-[0_0_8px_rgba(244,63,94,0.75)]"
                style={{ left: `${ackMarkerPercent}%` }}
              />
            )}

            {/* Delivery Latency Span Bar */}
            <div
              className={`absolute top-1 bottom-1 rounded-[4px] transition-all duration-150 group-hover:brightness-125 ${style.barBg} ${
                isSelected
                  ? 'ring-2 ring-amber-300 shadow-[0_0_12px_rgba(245,158,11,0.7)]'
                  : ''
              }`}
              style={{
                left: `${leftPct}%`,
                width: `${widthPct}%`,
              }}
              title={`Start: +${formatMs(delivery.startedOffsetUs / 1000)} · Latency: ${formatLatencyUs(delivery.latencyUs)}`}
            />
          </div>

          <span
            className={`w-16 shrink-0 text-right font-mono text-[11px] font-medium tabular-nums ${
              style.exceededBudget
                ? 'font-semibold text-rose-300'
                : 'text-slate-200'
            }`}
          >
            {formatLatencyUs(delivery.latencyUs)}
          </span>
        </div>
      </button>
    );
  };

  return (
    <section
      aria-label="Millisecond Causality and Delivery Swimlane Waterfall"
      className="ha-surface-panel overflow-hidden"
    >
      {/* Waterfall Header + Inline Outcome Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-white/[0.065] bg-white/[0.015] px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex h-6 w-6 items-center justify-center ha-radius-control border border-cyan-500/35 bg-cyan-500/12">
            <Activity className="h-3.5 w-3.5 text-cyan-300" />
          </span>
          <h2 className="text-xs font-semibold uppercase tracking-[0.09em] text-slate-100">
            Causality & Delivery Swimlane Waterfall
          </h2>
          <span
            data-testid="waterfall-frame-count"
            className="rounded-full border border-[#28364E] bg-[#141C2B] px-2 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-slate-300"
          >
            {visibleDeliveries.length} frames
          </span>

          {selectedPillar && (
            <button
              type="button"
              onClick={onClearPillarFilter}
              className="inline-flex items-center gap-1 rounded-full border border-amber-500/45 bg-amber-500/14 px-2.5 py-0.5 font-mono text-[10px] font-medium text-amber-200 transition-colors hover:bg-amber-500/22"
            >
              <Filter className="h-2.5 w-2.5" />
              {PILLAR_SPECS_BY_ID[selectedPillar].shortName} ×
            </button>
          )}

          {isRunning && (
            <span className="inline-flex items-center gap-2 rounded-full border border-cyan-400/45 bg-cyan-500/12 px-2.5 py-0.5 font-mono text-[10px] font-medium text-cyan-200 ha-glow-cyan">
              <span className="ha-pulse-ring h-1.5 w-1.5 rounded-full bg-cyan-400 text-cyan-400" />
              Live SSE Stream
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Fast 1-Click Outcome Filter Bar */}
          <div
            role="group"
            aria-label="Filter deliveries by outcome"
            className="ha-segmented-track inline-flex flex-wrap items-center gap-0.5"
          >
            {OUTCOME_FILTER_OPTIONS.map((opt) => {
              const active = outcomeFilter === opt.id;
              const count = outcomeCounts[opt.id];
              return (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={active}
                  data-testid={`waterfall-outcome-filter-${opt.id}`}
                  onClick={() => setOutcomeFilter(opt.id)}
                  className={`inline-flex items-center gap-1.5 ha-radius-control border px-2 py-1 text-[10px] font-medium transition-all duration-150 active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/70 ${
                    active
                      ? `${opt.activeTone} shadow-[inset_0_1px_0_rgba(255,255,255,0.12)]`
                      : 'border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'
                  }`}
                >
                  <span>{opt.label}</span>
                  <span
                    className={`font-mono text-[9px] tabular-nums ${
                      active ? 'opacity-95' : 'text-slate-500'
                    }`}
                  >
                    {count}
                  </span>
                </button>
              );
            })}
          </div>

          <div
            data-testid="ack-budget-indicator"
            className="inline-flex items-center gap-1.5 ha-radius-control border border-rose-500/40 bg-rose-500/12 px-2.5 py-1 font-mono text-[10px] font-medium tabular-nums text-rose-200 shadow-[inset_0_1px_0_rgba(253,164,175,0.18)]"
          >
            <Clock className="h-3 w-3 text-rose-400" />
            ACK Budget: {ackTimeoutMs}ms
          </div>

          <button
            type="button"
            onClick={() => setScaleToBudget((s) => !s)}
            className={`ha-radius-control border px-2.5 py-1 font-mono text-[10px] font-medium transition-all duration-150 active:scale-[0.98] ${
              scaleToBudget
                ? 'border-amber-400/55 bg-amber-500/18 text-amber-100 ha-specular-top'
                : 'border-[#28364E] bg-[#151D2D] text-slate-300 ha-specular-top hover:border-[#3A4D6D] hover:text-white'
            }`}
            title="Toggle full ACK timeout budget scale"
          >
            {scaleToBudget ? 'Auto Zoom' : 'Scale to Budget'}
          </button>
        </div>
      </div>

      {/* Legend Strip */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-white/[0.055] bg-[#0A0E16]/85 px-4 py-1.5 text-[10px] text-slate-400">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-xs bg-emerald-400 shadow-[0_0_5px_rgba(16,185,129,0.7)]" />{' '}
          2xx Accepted
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-xs bg-sky-400 shadow-[0_0_5px_rgba(56,189,248,0.7)]" />{' '}
          401/403 Auth Guard
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-xs bg-amber-400 shadow-[0_0_5px_rgba(245,158,11,0.7)]" />{' '}
          4xx / Drop / Retry
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-xs bg-rose-500 shadow-[0_0_5px_rgba(244,63,94,0.8)]" />{' '}
          5xx / Timeout / Slow
        </span>
        <span className="inline-flex items-center gap-1.5 text-cyan-300">
          <Zap className="h-3 w-3" /> Barrier Burst Cluster
        </span>
        <span className="inline-flex items-center gap-1.5 text-rose-300">
          <GitFork className="h-3 w-3" /> Causal Inversion
        </span>
        <span className="ml-auto hidden font-mono text-slate-400 sm:inline">
          Click any delivery bar to open Wire &amp; HMAC Inspector
        </span>
      </div>

      {visibleDeliveries.length === 0 ? (
        <div className="px-4 py-12 text-center">
          <AlertOctagon className="mx-auto h-6 w-6 text-slate-500" />
          <p className="mt-2 text-xs font-medium text-slate-200">
            {isRunning
              ? 'Streaming webhook deliveries from chaos scheduler...'
              : 'No deliveries recorded for this filter.'}
          </p>
          <div className="mt-3 flex flex-wrap items-center justify-center gap-2">
            {outcomeFilter !== 'all' && (
              <button
                type="button"
                onClick={() => setOutcomeFilter('all')}
                className="ha-radius-control border border-[#2E3E59] bg-[#151D2D] px-3 py-1 text-xs text-slate-100 ha-specular-top hover:border-amber-500/50"
              >
                Clear outcome filter
              </button>
            )}
            {selectedPillar && (
              <button
                type="button"
                onClick={onClearPillarFilter}
                className="ha-radius-control border border-[#2E3E59] bg-[#151D2D] px-3 py-1 text-xs text-slate-100 ha-specular-top hover:border-amber-500/50"
              >
                Show all deliveries
              </button>
            )}
          </div>
        </div>
      ) : (
        <div>
          {/* Millisecond Ruler Header */}
          <div className="hidden grid-cols-12 items-center gap-2 border-b border-white/[0.06] bg-[#090D15] px-3.5 py-2 font-mono text-[10px] text-slate-400 md:grid">
            <div className="col-span-5 flex items-center gap-2">
              <span className="w-6">#</span>
              <span className="w-16 text-center">STATUS</span>
              <span>PROBE / EVENT / CAUSALITY</span>
            </div>
            <div className="col-span-7 flex items-center gap-2.5">
              <div className="relative h-4 flex-1">
                {rulerTicks.map((tick, idx) => (
                  <span
                    key={tick.pct}
                    className={`absolute top-0 tabular-nums ${
                      idx === 0
                        ? 'left-0'
                        : idx === rulerTicks.length - 1
                          ? 'right-0'
                          : '-translate-x-1/2'
                    }`}
                    style={
                      idx === 0 || idx === rulerTicks.length - 1
                        ? undefined
                        : { left: `${tick.pct}%` }
                    }
                  >
                    {tick.label}
                  </span>
                ))}
                {budgetVisibleInScale && (
                  <span
                    data-testid="ack-budget-line-label"
                    className="absolute -top-0.5 -translate-x-1/2 rounded-full border border-rose-400/55 bg-rose-500/22 px-1.5 py-0.2 text-[9px] font-semibold text-rose-100 shadow-[0_0_10px_rgba(244,63,94,0.45)]"
                    style={{ left: `${ackMarkerPercent}%` }}
                  >
                    ACK {ackTimeoutMs}ms
                  </span>
                )}
              </div>
              <span className="w-16 text-right">LATENCY</span>
            </div>
          </div>

          {/* Pillar Swimlanes */}
          <div className="divide-y divide-white/[0.065]">
            {swimlanes.map(({ pillar, items, count }) => (
              <div key={pillar.id} data-testid={`swimlane-${pillar.id}`}>
                {/* Swimlane Header */}
                <div className="flex items-center justify-between border-b border-white/[0.05] bg-gradient-to-r from-[#141C2B] via-[#111826] to-[#0E1420] px-3.5 py-2">
                  <div className="flex items-center gap-2">
                    <span className="rounded-md border border-amber-500/35 bg-amber-500/14 px-1.5 py-0.5 font-mono text-[10px] font-bold text-amber-300 shadow-[inset_0_1px_0_rgba(253,230,138,0.18)]">
                      {pillar.code}
                    </span>
                    <span className="text-[11px] font-semibold tracking-tight text-slate-100">
                      {pillar.name}
                    </span>
                  </div>
                  <span className="font-mono text-[10px] tabular-nums text-slate-400">
                    {count} {count === 1 ? 'delivery' : 'deliveries'}
                  </span>
                </div>

                {/* Swimlane Deliveries & Burst Brackets */}
                <div className="divide-y divide-white/[0.045]">
                  {items.map((item) => {
                    if (item.kind === 'burst') {
                      return (
                        <div
                          key={item.burstGroupId}
                          data-testid="barrier-burst-cluster"
                          className="relative border-l-2 border-cyan-400 bg-cyan-500/[0.035] shadow-[inset_4px_0_16px_-8px_rgba(34,211,238,0.45)]"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-cyan-500/20 bg-cyan-500/[0.08] px-3.5 py-1.5">
                            <div className="flex items-center gap-2 font-mono text-[10px] text-cyan-100">
                              <Zap className="h-3 w-3 text-cyan-300" />
                              <span className="font-semibold uppercase tracking-wider">
                                Barrier-Synced Burst ×{item.deliveries.length}
                              </span>
                              <span className="text-cyan-300/75">
                                ({item.burstGroupId})
                              </span>
                            </div>
                            <span
                              data-testid="barrier-skew-callout"
                              className="rounded-full border border-cyan-400/45 bg-[#06090F] px-2.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-cyan-200 shadow-[0_0_10px_rgba(34,211,238,0.28)]"
                            >
                              Δ launch: {formatSkewUs(item.maxSkewUs)}
                            </span>
                          </div>
                          <div className="divide-y divide-cyan-500/12">
                            {item.deliveries.map((d) =>
                              renderDeliveryRow(d, true)
                            )}
                          </div>
                        </div>
                      );
                    }
                    return renderDeliveryRow(item.deliveries[0]!, false);
                  })}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
