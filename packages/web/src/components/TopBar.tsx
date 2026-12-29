import {
  Activity,
  GitCompareArrows,
  Inbox,
  PanelLeft,
  ShieldCheck,
  ShieldAlert,
  Database,
} from 'lucide-react';
import type { HealthResponse } from '@hookanvil/shared';
import { HOOKANVIL_VERSION } from '@hookanvil/shared';
import { HookanvilLogo } from './BrandMark';

export type WorkbenchView = 'recorder' | 'diff' | 'inbox';

interface TopBarProps {
  activeView: WorkbenchView;
  onSelectView: (view: WorkbenchView) => void;
  health: HealthResponse | null;
  healthError: boolean;
  ledgerOpen: boolean;
  onToggleLedger: () => void;
  inboxCount: number;
  runCount: number;
}

export function TopBar({
  activeView,
  onSelectView,
  health,
  healthError,
  ledgerOpen,
  onToggleLedger,
  inboxCount,
  runCount,
}: TopBarProps) {
  const navItems: Array<{
    id: WorkbenchView;
    label: string;
    icon: typeof Activity;
    badge?: number;
  }> = [
    { id: 'recorder', label: 'Flight Recorder', icon: Activity },
    {
      id: 'diff',
      label: 'Run Diff',
      icon: GitCompareArrows,
      badge: runCount >= 2 ? undefined : undefined,
    },
    {
      id: 'inbox',
      label: 'Capture Inbox',
      icon: Inbox,
      badge: inboxCount > 0 ? inboxCount : undefined,
    },
  ];

  return (
    <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between border-b border-white/[0.07] bg-[#090C12]/80 px-3 shadow-[0_6px_24px_-12px_rgba(0,0,0,0.85),inset_0_-1px_0_rgba(255,255,255,0.03)] backdrop-blur-xl sm:px-4">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onToggleLedger}
          title={ledgerOpen ? 'Collapse Run Ledger' : 'Expand Run Ledger'}
          aria-label={ledgerOpen ? 'Collapse Run Ledger' : 'Expand Run Ledger'}
          className={`inline-flex h-8 w-8 items-center justify-center ha-radius-control border transition-all duration-150 active:scale-[0.96] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/70 ${
            ledgerOpen
              ? 'border-[#303F58] bg-[#151C2A] text-amber-300 ha-specular-top'
              : 'border-[#1F293B] bg-[#0E1420] text-slate-400 hover:border-[#303F58] hover:text-slate-100'
          }`}
        >
          <PanelLeft className="h-4 w-4" />
        </button>

        <div className="flex items-center gap-2.5">
          <div className="relative flex items-center justify-center">
            <div
              aria-hidden="true"
              className="pointer-events-none absolute -inset-1 rounded-xl bg-amber-500/18 blur-md"
            />
            <HookanvilLogo className="relative h-8 w-8 shrink-0 drop-shadow-[0_2px_8px_rgba(245,158,11,0.28)]" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-sm font-semibold tracking-tight text-slate-100">
              Hookanvil
            </span>
            <span className="hidden rounded-full border border-amber-500/35 bg-amber-500/12 px-2 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-amber-300 shadow-[inset_0_1px_0_rgba(253,230,138,0.18)] sm:inline-block">
              v{health?.version ?? HOOKANVIL_VERSION}
            </span>
          </div>
        </div>

        <div className="mx-1 hidden h-5 w-px bg-white/[0.08] md:block" />

        {/* Concentric Segmented View-Switcher Track (12px track / 3px pad / 8px active pill) */}
        <nav aria-label="Primary workbench views">
          <div
            role="tablist"
            aria-label="Workbench views"
            className="ha-segmented-track flex items-center gap-0.5"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => onSelectView(item.id)}
                  className={`inline-flex items-center gap-1.5 ha-radius-control px-2.5 py-1.5 text-xs font-medium transition-all duration-150 active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/70 ${
                    isActive
                      ? 'border border-amber-500/40 bg-gradient-to-b from-[#1E273B] to-[#151D2E] text-amber-100 shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_2px_8px_-2px_rgba(0,0,0,0.65)]'
                      : 'border border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-100'
                  }`}
                >
                  <Icon
                    className={`h-3.5 w-3.5 transition-colors ${
                      isActive ? 'text-amber-400' : 'text-slate-400'
                    }`}
                  />
                  <span className="hidden sm:inline">{item.label}</span>
                  {item.badge !== undefined && (
                    <span className="rounded-full border border-cyan-500/35 bg-cyan-500/14 px-1.5 py-0.2 font-mono text-[10px] font-semibold tabular-nums text-cyan-200">
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </nav>
      </div>

      {/* Engine & Security Posture Telemetry */}
      <div className="flex items-center gap-2 text-[11px]">
        {health ? (
          <>
            <div
              className="hidden items-center gap-1.5 ha-radius-control border border-[#243247] bg-[#0F1522]/90 px-2.5 py-1 text-slate-300 ha-specular-top lg:flex"
              title={`SQLite ${health.sqlite.mode.toUpperCase()} (${health.sqlite.path})`}
            >
              <Database className="h-3 w-3 text-slate-400" />
              <span className="font-mono text-[10px] uppercase text-slate-300">
                SQLite {health.sqlite.mode}
              </span>
            </div>

            <div
              className={`hidden items-center gap-1.5 ha-radius-control border px-2.5 py-1 ha-specular-top md:flex ${
                health.allowRemoteTargets
                  ? 'border-amber-500/35 bg-amber-500/12 text-amber-200'
                  : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200'
              }`}
              title={
                health.allowRemoteTargets
                  ? 'Remote target delivery enabled (--allow-remote). Metadata CIDRs remain permanently blocked.'
                  : 'Loopback-only SSRF guard active (127.0.0.1 / ::1).'
              }
            >
              {health.allowRemoteTargets ? (
                <ShieldAlert className="h-3 w-3 text-amber-300" />
              ) : (
                <ShieldCheck className="h-3 w-3 text-emerald-400" />
              )}
              <span className="font-mono text-[10px] font-medium">
                {health.allowRemoteTargets ? 'Remote Opt-In' : 'Loopback Guard'}
              </span>
            </div>

            <div className="flex items-center gap-2 ha-radius-control border border-emerald-500/30 bg-[#0E1622] px-2.5 py-1 shadow-[inset_0_1px_0_rgba(110,231,183,0.12)]">
              <span
                className={`ha-pulse-ring h-2 w-2 rounded-full ${
                  health.activeRuns > 0
                    ? 'bg-cyan-400 text-cyan-400'
                    : 'bg-emerald-400 text-emerald-400'
                }`}
              />
              <span className="font-mono text-[10px] font-medium text-slate-200 tabular-nums">
                {health.activeRuns > 0
                  ? `${health.activeRuns} active`
                  : 'Engine Ready'}
              </span>
            </div>
          </>
        ) : (
          <div className="flex items-center gap-2 ha-radius-control border border-rose-500/40 bg-rose-500/12 px-2.5 py-1 text-rose-200 ha-specular-top">
            <span
              className={`h-2 w-2 rounded-full ${
                healthError
                  ? 'bg-rose-400'
                  : 'ha-pulse-ring bg-amber-400 text-amber-400'
              }`}
            />
            <span className="font-mono text-[10px] font-medium">
              {healthError ? 'Engine Offline' : 'Connecting...'}
            </span>
          </div>
        )}
      </div>
    </header>
  );
}
