import { useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Dices,
  Eye,
  EyeOff,
  Flame,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react';
import {
  ALL_PILLAR_IDS,
  DEFAULT_ACK_TIMEOUT_MS,
  DEFAULT_CONCURRENCY,
  DEFAULT_SEED,
  FAULT_BUG_SPECS,
  MAX_ACK_TIMEOUT_MS,
  MAX_CONCURRENCY,
  MIN_ACK_TIMEOUT_MS,
  MIN_CONCURRENCY,
  PILLAR_SPECS,
  PROVIDER_SPECS,
  PROVIDER_SPECS_BY_ID,
  SANDBOX_DEFAULT_PRIMARY_SECRET,
  SANDBOX_DEFAULT_SECONDARY_SECRET,
  SCENARIO_SPECS,
  type CreateRunRequest,
  type FaultBugId,
  type PillarId,
  type ProviderId,
  type ProviderSpec,
  type ScenarioId,
  type ScenarioSpec,
} from '@hookanvil/shared';
import {
  buildSandboxUrls,
  inferSandboxTarget,
  randomSeed,
  type TargetPreset,
} from '../utils/format';

export interface ComposerFormState {
  preset: TargetPreset;
  faultBugId: FaultBugId;
  provider: ProviderId;
  scenarioId: ScenarioId;
  targetUrl: string;
  stateProbeUrl: string;
  sandboxResetUrl: string;
  secret: string;
  secondarySecret: string;
  seed: number;
  concurrency: number;
  ackTimeoutMs: number;
  replayWindowSec: number;
  enabledPillars: PillarId[];
  label: string;
  customPayload: Record<string, unknown> | string | null;
  sourceCaptureId: string | null;
}

export function createInitialComposerState(
  primarySecret = SANDBOX_DEFAULT_PRIMARY_SECRET,
  secondarySecret = SANDBOX_DEFAULT_SECONDARY_SECRET
): ComposerFormState {
  const urls = buildSandboxUrls('vulnerable', 'stripe');
  return {
    preset: 'vulnerable',
    faultBugId: 'toctou-race',
    provider: 'stripe',
    scenarioId: 'stripe-checkout',
    targetUrl: urls.targetUrl,
    stateProbeUrl: urls.stateProbeUrl,
    sandboxResetUrl: urls.sandboxResetUrl,
    secret: primarySecret,
    secondarySecret,
    seed: DEFAULT_SEED,
    concurrency: DEFAULT_CONCURRENCY,
    ackTimeoutMs: DEFAULT_ACK_TIMEOUT_MS,
    replayWindowSec: 300,
    enabledPillars: [...ALL_PILLAR_IDS],
    label: 'Vulnerable Sandbox Demo',
    customPayload: null,
    sourceCaptureId: null,
  };
}

interface CampaignComposerProps {
  form: ComposerFormState;
  onChange: (next: ComposerFormState) => void;
  providers: ProviderSpec[];
  scenarios: ScenarioSpec[];
  sandboxSecrets: { primary: string; secondary: string };
  isRunning: boolean;
  progress: { completed: number; total: number } | null;
  submitError: string | null;
  onClearError: () => void;
  onLaunch: (req: CreateRunRequest) => void;
  collapsed: boolean;
  onToggleCollapsed: () => void;
}

export function CampaignComposer({
  form,
  onChange,
  providers,
  scenarios,
  sandboxSecrets,
  isRunning,
  progress,
  submitError,
  onClearError,
  onLaunch,
  collapsed,
  onToggleCollapsed,
}: CampaignComposerProps) {
  const [showPrimarySecret, setShowPrimarySecret] = useState(false);
  const [showSecondarySecret, setShowSecondarySecret] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const effectiveProviders = providers.length > 0 ? providers : [...PROVIDER_SPECS];
  const effectiveScenarios = scenarios.length > 0 ? scenarios : [...SCENARIO_SPECS];
  const activeProviderSpec =
    effectiveProviders.find((p) => p.id === form.provider) ??
    PROVIDER_SPECS_BY_ID[form.provider];

  const applyPreset = (
    preset: TargetPreset,
    overrideProvider?: ProviderId,
    overrideFaultBug?: FaultBugId
  ) => {
    const provider = overrideProvider ?? form.provider;
    const faultBugId = overrideFaultBug ?? form.faultBugId;
    if (preset === 'custom') {
      onChange({
        ...form,
        preset: 'custom',
        stateProbeUrl: '',
        sandboxResetUrl: '',
        label: '',
      });
      return;
    }

    const urls = buildSandboxUrls(preset, provider, faultBugId);
    const labelMap: Record<Exclude<TargetPreset, 'custom'>, string> = {
      vulnerable: 'Vulnerable Sandbox Demo',
      hardened: 'Hardened Sandbox Demo',
      fault: `Fault Sandbox: ${faultBugId}`,
    };

    onChange({
      ...form,
      preset,
      faultBugId,
      provider,
      targetUrl: urls.targetUrl,
      stateProbeUrl: urls.stateProbeUrl,
      sandboxResetUrl: urls.sandboxResetUrl,
      secret: form.secret || sandboxSecrets.primary,
      secondarySecret: form.secondarySecret || sandboxSecrets.secondary,
      label: labelMap[preset],
    });
  };

  const handleLoadDemo = (mode: 'vulnerable' | 'hardened') => {
    const provider: ProviderId = 'stripe';
    const urls = buildSandboxUrls(mode, provider);
    onClearError();
    onChange({
      ...form,
      preset: mode,
      provider,
      scenarioId: 'stripe-checkout',
      targetUrl: urls.targetUrl,
      stateProbeUrl: urls.stateProbeUrl,
      sandboxResetUrl: urls.sandboxResetUrl,
      secret: sandboxSecrets.primary,
      secondarySecret: sandboxSecrets.secondary,
      seed: DEFAULT_SEED,
      concurrency: DEFAULT_CONCURRENCY,
      ackTimeoutMs: DEFAULT_ACK_TIMEOUT_MS,
      replayWindowSec: 300,
      enabledPillars: [...ALL_PILLAR_IDS],
      label: mode === 'vulnerable' ? 'Vulnerable Sandbox Demo' : 'Hardened Sandbox Demo',
      customPayload: null,
      sourceCaptureId: null,
    });
    if (collapsed) {
      onToggleCollapsed();
    }
  };

  const handleProviderChange = (provider: ProviderId) => {
    const spec = effectiveProviders.find((p) => p.id === provider);
    const next: ComposerFormState = {
      ...form,
      provider,
      replayWindowSec: spec?.defaultReplayWindowSec ?? form.replayWindowSec,
    };
    if (form.preset !== 'custom') {
      const urls = buildSandboxUrls(form.preset, provider, form.faultBugId);
      next.targetUrl = urls.targetUrl;
      next.stateProbeUrl = urls.stateProbeUrl;
      next.sandboxResetUrl = urls.sandboxResetUrl;
    }
    onChange(next);
  };

  const handleScenarioChange = (scenarioId: ScenarioId) => {
    const spec = effectiveScenarios.find((s) => s.id === scenarioId);
    const nextProvider =
      scenarioId === 'custom-replay'
        ? form.provider
        : (spec?.defaultProvider ?? form.provider);
    const provSpec = effectiveProviders.find((p) => p.id === nextProvider);
    const next: ComposerFormState = {
      ...form,
      scenarioId,
      provider: nextProvider,
      replayWindowSec: provSpec?.defaultReplayWindowSec ?? form.replayWindowSec,
    };
    if (form.preset !== 'custom') {
      const urls = buildSandboxUrls(form.preset, nextProvider, form.faultBugId);
      next.targetUrl = urls.targetUrl;
      next.stateProbeUrl = urls.stateProbeUrl;
      next.sandboxResetUrl = urls.sandboxResetUrl;
    }
    onChange(next);
  };

  const togglePillar = (pillarId: PillarId) => {
    const exists = form.enabledPillars.includes(pillarId);
    if (exists && form.enabledPillars.length === 1) {
      return; // Require at least 1 pillar enabled
    }
    const next = exists
      ? form.enabledPillars.filter((p) => p !== pillarId)
      : ALL_PILLAR_IDS.filter(
          (p) => form.enabledPillars.includes(p) || p === pillarId
        );
    onChange({ ...form, enabledPillars: next });
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onClearError();
    const request: CreateRunRequest = {
      provider: form.provider,
      scenarioId: form.scenarioId,
      targetUrl: form.targetUrl.trim(),
      stateProbeUrl: form.stateProbeUrl.trim() || null,
      sandboxResetUrl: form.sandboxResetUrl.trim() || null,
      secret: form.secret,
      secondarySecret: form.secondarySecret.trim() || null,
      seed: Number.isFinite(form.seed) ? Math.max(0, Math.floor(form.seed)) : DEFAULT_SEED,
      concurrency: Math.min(
        MAX_CONCURRENCY,
        Math.max(MIN_CONCURRENCY, Math.floor(form.concurrency))
      ),
      ackTimeoutMs: Math.min(
        MAX_ACK_TIMEOUT_MS,
        Math.max(MIN_ACK_TIMEOUT_MS, Math.floor(form.ackTimeoutMs))
      ),
      replayWindowSec: Math.max(10, Math.floor(form.replayWindowSec)),
      enabledPillars: form.enabledPillars,
      customPayload: form.customPayload,
      sourceCaptureId: form.sourceCaptureId,
      label: form.label.trim() || null,
    };
    onLaunch(request);
  };

  return (
    <section
      aria-label="Campaign Composer"
      className="ha-surface-panel overflow-hidden"
    >
      {/* Composer Header & 1-Click Demo Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.065] bg-white/[0.015] px-4 py-3">
        <div className="flex items-center gap-2.5">
          <span className="inline-flex h-6 w-6 items-center justify-center ha-radius-control border border-amber-500/35 bg-amber-500/12 shadow-[inset_0_1px_0_rgba(253,230,138,0.2)]">
            <Flame className="h-3.5 w-3.5 text-amber-400" />
          </span>
          <h2 className="text-xs font-semibold uppercase tracking-[0.09em] text-slate-100">
            Chaos Campaign Composer
          </h2>
          {form.sourceCaptureId && (
            <span className="inline-flex items-center gap-1 rounded-full border border-cyan-500/40 bg-cyan-500/12 px-2 py-0.5 font-mono text-[10px] font-medium text-cyan-200">
              <Sparkles className="h-3 w-3 text-cyan-300" />
              Promoted Capture
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleLoadDemo('vulnerable')}
            className="inline-flex items-center gap-1.5 ha-radius-control border border-rose-500/35 bg-rose-500/10 px-2.5 py-1 text-[11px] font-medium text-rose-200 shadow-[inset_0_1px_0_rgba(253,164,175,0.16)] transition-all duration-150 hover:border-rose-400/60 hover:bg-rose-500/20 active:scale-[0.985] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500/60"
          >
            <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
            Load Vulnerable Demo
          </button>

          <button
            type="button"
            onClick={() => handleLoadDemo('hardened')}
            className="inline-flex items-center gap-1.5 ha-radius-control border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-200 shadow-[inset_0_1px_0_rgba(110,231,183,0.16)] transition-all duration-150 hover:border-emerald-400/60 hover:bg-emerald-500/20 active:scale-[0.985] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/60"
          >
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            Load Hardened Demo
          </button>

          <button
            type="button"
            onClick={onToggleCollapsed}
            aria-expanded={!collapsed}
            className="inline-flex items-center gap-1 ha-radius-control border border-[#28364E] bg-[#151D2D] px-2.5 py-1 text-[11px] font-medium text-slate-300 ha-specular-top transition-all duration-150 hover:border-[#3A4D6D] hover:text-white active:scale-[0.985]"
          >
            {collapsed ? (
              <>
                Expand
                <ChevronDown className="h-3.5 w-3.5" />
              </>
            ) : (
              <>
                Compact
                <ChevronUp className="h-3.5 w-3.5" />
              </>
            )}
          </button>
        </div>
      </div>

      {collapsed ? (
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-300">
            <span className="ha-radius-control border border-[#293750] bg-[#151D2D] px-2 py-0.5 text-amber-300 ha-specular-top">
              {form.provider}
            </span>
            <span className="text-slate-500">→</span>
            <span className="max-w-xs truncate text-slate-100">{form.targetUrl}</span>
            <span className="text-slate-600">·</span>
            <span className="tabular-nums text-slate-400">seed #{form.seed}</span>
            <span className="text-slate-600">·</span>
            <span className="tabular-nums text-cyan-300">
              {form.concurrency}x burst
            </span>
          </div>

          <button
            type="button"
            disabled={isRunning || !form.targetUrl.trim() || !form.secret}
            onClick={(e) => handleSubmit(e)}
            className="ha-btn-forge inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold active:scale-[0.985] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isRunning ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                Running
                {progress ? ` (${progress.completed}/${progress.total})` : '...'}
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5 fill-current" />
                Run Chaos Campaign
              </>
            )}
          </button>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4 p-4">
          {submitError && (
            <div
              role="alert"
              className="ha-fade-up flex items-start justify-between gap-3 ha-radius-card border border-rose-500/45 bg-rose-500/12 px-3.5 py-2.5 text-xs text-rose-100 ha-glow-rose"
            >
              <div className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                <span className="font-mono text-[11px] leading-relaxed">
                  {submitError}
                </span>
              </div>
              <button
                type="button"
                onClick={onClearError}
                aria-label="Dismiss error"
                className="ha-radius-control p-0.5 text-rose-300 hover:bg-rose-500/20"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {form.sourceCaptureId && (
            <div className="ha-fade-up flex items-center justify-between gap-2 ha-radius-card border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs text-cyan-100 ha-glow-cyan">
              <div className="flex min-w-0 items-center gap-2">
                <Sparkles className="h-3.5 w-3.5 shrink-0 text-cyan-300" />
                <span className="truncate">
                  Campaign seeded from Inbox Capture{' '}
                  <code className="font-mono text-cyan-200">{form.sourceCaptureId}</code>{' '}
                  (custom payload attached)
                </span>
              </div>
              <button
                type="button"
                onClick={() =>
                  onChange({
                    ...form,
                    sourceCaptureId: null,
                    customPayload: null,
                  })
                }
                className="shrink-0 ha-radius-control border border-cyan-400/35 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/20"
              >
                Clear Payload
              </button>
            </div>
          )}

          {/* Concentric Segmented Target Preset Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <div
                className="ha-segmented-track inline-flex flex-wrap items-center gap-0.5"
                role="group"
                aria-label="Target presets"
              >
                {(
                  [
                    { id: 'vulnerable', label: 'Vulnerable Sandbox' },
                    { id: 'hardened', label: 'Hardened Sandbox' },
                    { id: 'fault', label: 'Isolated Fault' },
                    { id: 'custom', label: 'Custom URL' },
                  ] as const
                ).map((p) => {
                  const active = form.preset === p.id;
                  return (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => applyPreset(p.id)}
                      className={`ha-radius-control px-2.5 py-1 text-[11px] font-medium transition-all duration-150 active:scale-[0.98] ${
                        active
                          ? 'border border-amber-500/45 bg-gradient-to-b from-[#232D42] to-[#171F30] text-amber-200 shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_2px_6px_-2px_rgba(0,0,0,0.6)]'
                          : 'border border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-100'
                      }`}
                    >
                      {p.label}
                    </button>
                  );
                })}
              </div>

              {form.preset === 'fault' && (
                <select
                  aria-label="Isolated fault bug target"
                  value={form.faultBugId}
                  onChange={(e) =>
                    applyPreset('fault', form.provider, e.target.value as FaultBugId)
                  }
                  className="ha-input border-amber-500/45 px-2.5 py-1.5 font-mono text-[11px] text-amber-200"
                >
                  {FAULT_BUG_SPECS.map((bug) => (
                    <option key={bug.id} value={bug.id}>
                      {bug.id} — {bug.name}
                    </option>
                  ))}
                </select>
              )}
            </div>

            <div className="ha-well inline-flex items-center gap-1.5 px-2.5 py-1 font-mono text-[11px] text-slate-400">
              <span>Header:</span>
              <span className="text-slate-200">{activeProviderSpec.signatureHeader}</span>
              <span className="text-slate-600">·</span>
              <span className="text-cyan-300/90">{activeProviderSpec.encoding}</span>
            </div>
          </div>

          {/* Primary Grid: Target URL + Provider + Scenario */}
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
            <div className="lg:col-span-6">
              <label
                htmlFor="ha-target-url"
                className="mb-1.5 block text-[11px] font-medium text-slate-300"
              >
                Target Webhook URL
              </label>
              <input
                id="ha-target-url"
                type="text"
                inputMode="url"
                autoComplete="off"
                required
                value={form.targetUrl}
                onChange={(e) => {
                  const val = e.target.value;
                  const inferred = inferSandboxTarget(val);
                  onChange({
                    ...form,
                    targetUrl: val,
                    preset: inferred.preset,
                    faultBugId: inferred.faultBugId ?? form.faultBugId,
                  });
                }}
                placeholder="http://127.0.0.1:3000/webhooks/stripe or /sandbox/hardened/stripe"
                className="ha-input w-full px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500"
              />
            </div>

            <div className="lg:col-span-3">
              <label
                htmlFor="ha-provider"
                className="mb-1.5 block text-[11px] font-medium text-slate-300"
              >
                Provider Signer (7)
              </label>
              <select
                id="ha-provider"
                value={form.provider}
                onChange={(e) => handleProviderChange(e.target.value as ProviderId)}
                className="ha-input w-full px-2.5 py-2 text-xs text-slate-100"
              >
                {effectiveProviders.map((prov) => (
                  <option key={prov.id} value={prov.id}>
                    {prov.name} ({prov.signatureHeader})
                  </option>
                ))}
              </select>
            </div>

            <div className="lg:col-span-3">
              <label
                htmlFor="ha-scenario"
                className="mb-1.5 block text-[11px] font-medium text-slate-300"
              >
                Chaos Scenario (6)
              </label>
              <select
                id="ha-scenario"
                value={form.scenarioId}
                onChange={(e) => handleScenarioChange(e.target.value as ScenarioId)}
                className="ha-input w-full px-2.5 py-2 text-xs text-slate-100"
              >
                {effectiveScenarios.map((sc) => (
                  <option key={sc.id} value={sc.id}>
                    {sc.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Secondary Grid: Secrets + Seed + Concurrency + Timeout */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-12">
            <div className="lg:col-span-4">
              <label
                htmlFor="ha-primary-secret"
                className="mb-1.5 flex items-center justify-between text-[11px] font-medium text-slate-300"
              >
                <span>Primary Signing Secret</span>
                <span className="font-mono text-[10px] text-slate-400">
                  memory-only
                </span>
              </label>
              <div className="relative">
                <input
                  id="ha-primary-secret"
                  type={showPrimarySecret ? 'text' : 'password'}
                  required
                  autoComplete="off"
                  value={form.secret}
                  onChange={(e) => onChange({ ...form, secret: e.target.value })}
                  placeholder="whsec_..."
                  className="ha-input w-full py-2 pr-8 pl-3 font-mono text-xs text-slate-100 placeholder:text-slate-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPrimarySecret((s) => !s)}
                  aria-label={showPrimarySecret ? 'Hide primary secret' : 'Show primary secret'}
                  className="absolute top-1/2 right-2 -translate-y-1/2 rounded p-0.5 text-slate-400 transition-colors hover:text-slate-100"
                >
                  {showPrimarySecret ? (
                    <EyeOff className="h-3.5 w-3.5" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
            </div>

            <div className="lg:col-span-3">
              <label
                htmlFor="ha-secondary-secret"
                className="mb-1.5 flex items-center justify-between text-[11px] font-medium text-slate-300"
              >
                <span>Rotated Secret</span>
                <span className="text-[10px] text-slate-400">optional</span>
              </label>
              <div className="relative">
                <input
                  id="ha-secondary-secret"
                  type={showSecondarySecret ? 'text' : 'password'}
                  autoComplete="off"
                  value={form.secondarySecret}
                  onChange={(e) =>
                    onChange({ ...form, secondarySecret: e.target.value })
                  }
                  placeholder="Dual-secret rotation key"
                  className="ha-input w-full py-2 pr-8 pl-3 font-mono text-xs text-slate-100 placeholder:text-slate-500"
                />
                <button
                  type="button"
                  onClick={() => setShowSecondarySecret((s) => !s)}
                  aria-label={
                    showSecondarySecret
                      ? 'Hide secondary secret'
                      : 'Show secondary secret'
                  }
                  className="absolute top-1/2 right-2 -translate-y-1/2 rounded p-0.5 text-slate-400 transition-colors hover:text-slate-100"
                >
                  {showSecondarySecret ? (
                    <EyeOff className="h-3.5 w-3.5" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
            </div>

            <div className="lg:col-span-2">
              <label
                htmlFor="ha-seed"
                className="mb-1.5 block text-[11px] font-medium text-slate-300"
              >
                PRNG Seed
              </label>
              <div className="flex items-center gap-1.5">
                <input
                  id="ha-seed"
                  type="number"
                  min={0}
                  max={4294967295}
                  value={form.seed}
                  onChange={(e) =>
                    onChange({
                      ...form,
                      seed: Number.parseInt(e.target.value || '0', 10),
                    })
                  }
                  className="ha-input w-full px-2.5 py-2 font-mono text-xs tabular-nums text-slate-100"
                />
                <button
                  type="button"
                  onClick={() => onChange({ ...form, seed: randomSeed() })}
                  title="Randomize deterministic seed"
                  aria-label="Randomize seed"
                  className="inline-flex h-[34px] w-8 shrink-0 items-center justify-center ha-radius-control border border-[#28364E] bg-[#151D2D] text-slate-300 ha-specular-top transition-all hover:border-amber-500/45 hover:text-amber-300 active:scale-95"
                >
                  <Dices className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            <div className="lg:col-span-3">
              <div className="mb-1.5 flex items-center justify-between text-[11px] font-medium text-slate-300">
                <label htmlFor="ha-concurrency">Burst Concurrency</label>
                <span className="font-mono font-semibold text-cyan-300 tabular-nums">
                  {form.concurrency}x
                </span>
              </div>
              <div className="flex items-center gap-2">
                <input
                  id="ha-concurrency"
                  type="range"
                  min={MIN_CONCURRENCY}
                  max={MAX_CONCURRENCY}
                  value={form.concurrency}
                  onChange={(e) =>
                    onChange({
                      ...form,
                      concurrency: Number.parseInt(e.target.value, 10),
                    })
                  }
                  className="ha-range h-1.5 w-full cursor-pointer"
                />
                <input
                  type="number"
                  aria-label="Burst concurrency value"
                  min={MIN_CONCURRENCY}
                  max={MAX_CONCURRENCY}
                  value={form.concurrency}
                  onChange={(e) =>
                    onChange({
                      ...form,
                      concurrency: Math.min(
                        MAX_CONCURRENCY,
                        Math.max(
                          MIN_CONCURRENCY,
                          Number.parseInt(e.target.value || '2', 10)
                        )
                      ),
                    })
                  }
                  className="ha-input w-14 px-2 py-1.5 font-mono text-xs tabular-nums text-slate-100"
                />
              </div>
            </div>
          </div>

          {/* Pillar Toggle Chips & Advanced Controls */}
          <div className="flex flex-wrap items-center justify-between gap-2.5 border-t border-white/[0.06] pt-3">
            <div
              className="flex flex-wrap items-center gap-1.5"
              role="group"
              aria-label="Enabled chaos pillars"
            >
              {PILLAR_SPECS.map((pillar) => {
                const enabled = form.enabledPillars.includes(pillar.id);
                return (
                  <button
                    key={pillar.id}
                    type="button"
                    aria-pressed={enabled}
                    onClick={() => togglePillar(pillar.id)}
                    title={pillar.description}
                    className={`inline-flex items-center gap-1.5 ha-radius-control border px-2.5 py-1 text-[11px] font-medium transition-all duration-150 active:scale-[0.98] ${
                      enabled
                        ? 'border-amber-500/40 bg-amber-500/12 text-slate-100 shadow-[inset_0_1px_0_rgba(253,230,138,0.18)] hover:border-amber-400/60'
                        : 'border-[#1F293B] bg-[#080C13] text-slate-500 line-through opacity-75 hover:border-[#2E3C54] hover:text-slate-300'
                    }`}
                  >
                    <span
                      className={`font-mono text-[10px] font-semibold ${
                        enabled ? 'text-amber-300' : 'text-slate-500'
                      }`}
                    >
                      {pillar.code}
                    </span>
                    <span>{pillar.shortName}</span>
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="inline-flex items-center gap-1.5 ha-radius-control border border-[#243247] bg-[#121926] px-2.5 py-1 text-[11px] font-medium text-slate-300 transition-colors hover:border-[#364A6A] hover:text-white"
            >
              <Wrench className="h-3 w-3 text-amber-400/80" />
              {showAdvanced ? 'Hide' : 'Probe & Budget'}
            </button>
          </div>

          {showAdvanced && (
            <div className="ha-well ha-fade-up grid grid-cols-1 gap-3 p-3.5 md:grid-cols-12">
              <div className="md:col-span-5">
                <label
                  htmlFor="ha-state-probe"
                  className="mb-1.5 block text-[11px] font-medium text-slate-300"
                >
                  State Probe URL (optional, unlocks P2/P3/P6 ledger audit)
                </label>
                <input
                  id="ha-state-probe"
                  type="text"
                  inputMode="url"
                  autoComplete="off"
                  value={form.stateProbeUrl}
                  onChange={(e) =>
                    onChange({ ...form, stateProbeUrl: e.target.value })
                  }
                  placeholder="http://127.0.0.1:4040/sandbox/hardened/state or /sandbox/hardened/state"
                  className="ha-input w-full bg-[#0C121D] px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500"
                />
              </div>

              <div className="md:col-span-2">
                <label
                  htmlFor="ha-timeout"
                  className="mb-1.5 block text-[11px] font-medium text-slate-300"
                >
                  ACK Budget (ms)
                </label>
                <input
                  id="ha-timeout"
                  type="number"
                  min={MIN_ACK_TIMEOUT_MS}
                  max={MAX_ACK_TIMEOUT_MS}
                  step={100}
                  value={form.ackTimeoutMs}
                  onChange={(e) =>
                    onChange({
                      ...form,
                      ackTimeoutMs: Number.parseInt(e.target.value || '1500', 10),
                    })
                  }
                  className="ha-input w-full bg-[#0C121D] px-2.5 py-1.5 font-mono text-xs tabular-nums text-slate-100"
                />
              </div>

              <div className="md:col-span-2">
                <label
                  htmlFor="ha-replay-window"
                  className="mb-1.5 block text-[11px] font-medium text-slate-300"
                >
                  Replay Window (s)
                </label>
                <input
                  id="ha-replay-window"
                  type="number"
                  min={10}
                  max={86400}
                  value={form.replayWindowSec}
                  onChange={(e) =>
                    onChange({
                      ...form,
                      replayWindowSec: Number.parseInt(e.target.value || '300', 10),
                    })
                  }
                  className="ha-input w-full bg-[#0C121D] px-2.5 py-1.5 font-mono text-xs tabular-nums text-slate-100"
                />
              </div>

              <div className="md:col-span-3">
                <label
                  htmlFor="ha-label"
                  className="mb-1.5 block text-[11px] font-medium text-slate-300"
                >
                  Run Label
                </label>
                <input
                  id="ha-label"
                  type="text"
                  value={form.label}
                  onChange={(e) => onChange({ ...form, label: e.target.value })}
                  placeholder="e.g. Stripe Staging Fix"
                  className="ha-input w-full bg-[#0C121D] px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
                />
              </div>
            </div>
          )}

          {/* Footer CTA Row */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
              <span>
                Timeout budget:{' '}
                <strong className="font-mono tabular-nums text-slate-200">
                  {form.ackTimeoutMs}ms
                </strong>
              </span>
              <span className="text-slate-600">·</span>
              <span>
                State probe:{' '}
                <strong className="font-mono text-slate-200">
                  {form.stateProbeUrl.trim() ? 'active' : 'off'}
                </strong>
              </span>
              <span className="text-slate-600">·</span>
              <span>
                Pillars:{' '}
                <strong className="font-mono tabular-nums text-amber-300">
                  {form.enabledPillars.length}/6
                </strong>
              </span>
            </div>

            <button
              type="submit"
              disabled={isRunning || !form.targetUrl.trim() || !form.secret}
              className="ha-btn-forge inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold active:scale-[0.985] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-300 focus-visible:ring-offset-2 focus-visible:ring-offset-[#0F141E] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isRunning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>
                    Executing Chaos Campaign
                    {progress
                      ? ` · ${progress.completed}/${progress.total}`
                      : '...'}
                  </span>
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5 fill-current" />
                  <span>Run Chaos Campaign</span>
                </>
              )}
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
