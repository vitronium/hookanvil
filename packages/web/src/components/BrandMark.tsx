import type {
  InvariantStatus,
  PillarStatus,
  ProviderId,
  RunStatus,
  RunVerdict,
} from '@hookanvil/shared';

export function HookanvilLogo({ className = 'h-7 w-7' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="ha-logo-bg" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1B2436" />
          <stop offset="100%" stopColor="#090C12" />
        </linearGradient>
        <linearGradient id="ha-logo-amber" x1="6" y1="12" x2="29" y2="28" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FCD34D" />
          <stop offset="55%" stopColor="#F59E0B" />
          <stop offset="100%" stopColor="#D97706" />
        </linearGradient>
        <linearGradient id="ha-logo-arc" x1="15" y1="6" x2="23" y2="18" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#67E8F9" />
          <stop offset="100%" stopColor="#06B6D4" />
        </linearGradient>
      </defs>
      <rect
        x="1"
        y="1"
        width="34"
        height="34"
        rx="9"
        fill="url(#ha-logo-bg)"
        stroke="#303F58"
        strokeWidth="1.25"
      />
      {/* Top specular inner hairline */}
      <path
        d="M9 2.2H27"
        stroke="rgba(255,255,255,0.22)"
        strokeWidth="1"
        strokeLinecap="round"
      />
      {/* Forged anvil horn & deck */}
      <path
        d="M6.5 15.5H23.5L29.5 12.5L26.5 20.5H11.5L6.5 15.5Z"
        fill="url(#ha-logo-amber)"
      />
      {/* Anvil pedestal base */}
      <path d="M13 22H23.5L26 28.5H10.5L13 22Z" fill="#B45309" />
      <path d="M13.5 22H23L24.5 26H12L13.5 22Z" fill="#D97706" />
      {/* Forged highlight line */}
      <path
        d="M11 16.8H23"
        stroke="#FEF3C7"
        strokeWidth="1.15"
        strokeLinecap="round"
        strokeOpacity="0.72"
      />
      {/* High-voltage webhook arc */}
      <path
        d="M19.5 5.5L15 12.8H19L16.5 18.5L23.5 10.8H19.2L21.5 5.5H19.5Z"
        fill="url(#ha-logo-arc)"
      />
    </svg>
  );
}

export function StatusBadge({
  status,
  compact = false,
}: {
  status: InvariantStatus | PillarStatus;
  compact?: boolean;
}) {
  const styles: Record<InvariantStatus, string> = {
    pass: 'bg-emerald-500/14 text-emerald-300 border-emerald-500/35 shadow-[inset_0_1px_0_rgba(110,231,183,0.16)]',
    fail: 'bg-rose-500/16 text-rose-300 border-rose-500/40 shadow-[inset_0_1px_0_rgba(253,164,175,0.18)]',
    warn: 'bg-amber-500/16 text-amber-300 border-amber-500/40 shadow-[inset_0_1px_0_rgba(253,230,138,0.18)]',
    skip: 'bg-slate-500/15 text-slate-300 border-slate-600/45',
  };
  const labels: Record<InvariantStatus, string> = {
    pass: 'PASS',
    fail: 'FAIL',
    warn: 'WARN',
    skip: 'SKIP',
  };

  return (
    <span
      className={`inline-flex items-center rounded-md border font-mono font-semibold uppercase tracking-wider ${
        compact ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-[11px]'
      } ${styles[status]}`}
    >
      {labels[status]}
    </span>
  );
}

export function VerdictBadge({
  verdict,
  status,
}: {
  verdict: RunVerdict | null;
  status: RunStatus;
}) {
  if (status === 'running' || status === 'queued') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/45 bg-cyan-500/12 px-2.5 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-cyan-200 ha-glow-cyan">
        <span className="ha-pulse-ring h-1.5 w-1.5 rounded-full bg-cyan-400 text-cyan-400" />
        RUNNING
      </span>
    );
  }

  if (verdict === 'PASS') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/45 bg-emerald-500/14 px-2.5 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-emerald-200 shadow-[inset_0_1px_0_rgba(110,231,183,0.22)]">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.9)]" />
        PASS
      </span>
    );
  }

  if (verdict === 'FAIL') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/50 bg-rose-500/16 px-2.5 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-rose-200 shadow-[inset_0_1px_0_rgba(253,164,175,0.22)]">
        <span className="h-1.5 w-1.5 rounded-full bg-rose-400 shadow-[0_0_6px_rgba(251,113,133,0.9)]" />
        FAIL
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/45 bg-amber-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-amber-200 shadow-[inset_0_1px_0_rgba(253,230,138,0.2)]">
      <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
      {verdict ?? 'ERROR'}
    </span>
  );
}

export function ScorePill({
  score,
  verdict,
  status,
}: {
  score: number | null;
  verdict: RunVerdict | null;
  status: RunStatus;
}) {
  if (status === 'running' || status === 'queued') {
    return (
      <span className="inline-flex min-w-[44px] items-center justify-center ha-radius-control border border-cyan-500/45 bg-cyan-500/12 px-2 py-0.5 font-mono text-xs font-bold tabular-nums text-cyan-200 shadow-[inset_0_1px_0_rgba(165,243,252,0.2)]">
        ...
      </span>
    );
  }
  const value = score ?? 0;
  let colorClass =
    'border-emerald-500/45 bg-emerald-500/14 text-emerald-200 shadow-[inset_0_1px_0_rgba(110,231,183,0.18)]';
  if (verdict === 'ERROR' || status === 'failed') {
    colorClass =
      'border-amber-500/45 bg-amber-500/14 text-amber-200 shadow-[inset_0_1px_0_rgba(253,230,138,0.18)]';
  } else if (verdict === 'FAIL' || value < 70) {
    colorClass =
      'border-rose-500/45 bg-rose-500/14 text-rose-200 shadow-[inset_0_1px_0_rgba(253,164,175,0.18)]';
  } else if (value < 95) {
    colorClass =
      'border-amber-500/45 bg-amber-500/14 text-amber-200 shadow-[inset_0_1px_0_rgba(253,230,138,0.18)]';
  }

  return (
    <span
      className={`inline-flex min-w-[44px] items-center justify-center ha-radius-control border px-2 py-0.5 font-mono text-xs font-bold tabular-nums ${colorClass}`}
    >
      {score !== null ? value : '—'}
    </span>
  );
}

const PROVIDER_SHORT_LABELS: Record<ProviderId, string> = {
  stripe: 'Stripe',
  github: 'GitHub',
  shopify: 'Shopify',
  slack: 'Slack',
  'standard-webhooks': 'Svix/Std',
  linear: 'Linear',
  custom: 'Custom',
};

export function ProviderBadge({ provider }: { provider: ProviderId | null }) {
  if (!provider) {
    return (
      <span className="inline-flex items-center rounded-md border border-slate-700/80 bg-slate-800/70 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-300">
        unknown
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded-md border border-[#2D3C54] bg-[#161F30] px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-200 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]">
      {PROVIDER_SHORT_LABELS[provider] ?? provider}
    </span>
  );
}
