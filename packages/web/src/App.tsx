import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Flame,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  ALL_PILLAR_IDS,
  DEFAULT_ACK_TIMEOUT_MS,
  DEFAULT_CONCURRENCY,
  DEFAULT_SEED,
  PROVIDER_SPECS,
  SANDBOX_DEFAULT_PRIMARY_SECRET,
  SANDBOX_DEFAULT_SECONDARY_SECRET,
  SCENARIO_SPECS,
  type CreateRunRequest,
  type DeliveryRecord,
  type HealthResponse,
  type InvariantResult,
  type PillarId,
  type PillarResult,
  type PromoteCaptureResponse,
  type ProviderSpec,
  type RunDetail,
  type RunSummary,
  type ScenarioSpec,
} from '@hookanvil/shared';
import {
  createRun,
  deleteRun,
  getHealth,
  getProviders,
  getRunDetail,
  getScenarios,
  listInbox,
  listRuns,
  subscribeRunStream,
} from './api/client';
import { TopBar, type WorkbenchView } from './components/TopBar';
import { RunLedgerRail } from './components/RunLedgerRail';
import {
  CampaignComposer,
  createInitialComposerState,
  type ComposerFormState,
} from './components/CampaignComposer';
import { ScorecardPanel } from './components/ScorecardPanel';
import { WaterfallTimeline } from './components/WaterfallTimeline';
import { DeliveryInspector } from './components/DeliveryInspector';
import { RunDiffView } from './components/RunDiffView';
import { CaptureInboxView } from './components/CaptureInboxView';
import { buildSandboxUrls, inferSandboxTarget } from './utils/format';

function upsertByKey<T>(items: T[], item: T, getKey: (v: T) => string): T[] {
  const key = getKey(item);
  const idx = items.findIndex((x) => getKey(x) === key);
  if (idx === -1) return [...items, item];
  const copy = [...items];
  copy[idx] = item;
  return copy;
}

export function App() {
  const [activeView, setActiveView] = useState<WorkbenchView>('recorder');
  const [ledgerOpen, setLedgerOpen] = useState(true);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState(false);
  const [providers, setProviders] = useState<ProviderSpec[]>([...PROVIDER_SPECS]);
  const [scenarios, setScenarios] = useState<ScenarioSpec[]>([...SCENARIO_SPECS]);
  const [sandboxSecrets, setSandboxSecrets] = useState({
    primary: SANDBOX_DEFAULT_PRIMARY_SECRET,
    secondary: SANDBOX_DEFAULT_SECONDARY_SECRET,
  });

  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [runsLoading, setRunsLoading] = useState(false);
  const [inboxCount, setInboxCount] = useState(0);

  const [composer, setComposer] = useState<ComposerFormState>(() =>
    createInitialComposerState()
  );
  const [composerCollapsed, setComposerCollapsed] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [activeRunDetail, setActiveRunDetail] = useState<RunDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const [isRunning, setIsRunning] = useState(false);
  const [streamProgress, setStreamProgress] = useState<{
    completed: number;
    total: number;
  } | null>(null);

  const [selectedPillar, setSelectedPillar] = useState<PillarId | null>(null);
  const [selectedDeliveryId, setSelectedDeliveryId] = useState<string | null>(null);

  const [diffBaseId, setDiffBaseId] = useState<string | null>(null);
  const [diffHeadId, setDiffHeadId] = useState<string | null>(null);

  const streamCleanupRef = useRef<(() => void) | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const inspectorAnchorRef = useRef<HTMLDivElement | null>(null);

  const stopLiveListeners = useCallback(() => {
    if (streamCleanupRef.current) {
      streamCleanupRef.current();
      streamCleanupRef.current = null;
    }
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const refreshRuns = useCallback(async () => {
    setRunsLoading(true);
    try {
      const res = await listRuns({ limit: 100 });
      setRuns(res.runs);
      return res.runs;
    } catch {
      return [];
    } finally {
      setRunsLoading(false);
    }
  }, []);

  const fetchRunDetailSafe = useCallback(async (runId: string) => {
    setDetailLoading(true);
    try {
      const detail = await getRunDetail(runId);
      setActiveRunDetail(detail);
      return detail;
    } catch (err) {
      setSubmitError(
        err instanceof Error ? err.message : 'Failed to load run details'
      );
      return null;
    } finally {
      setDetailLoading(false);
    }
  }, []);

  const attachLiveStream = useCallback(
    (runId: string) => {
      stopLiveListeners();

      const startFallbackPolling = () => {
        if (pollTimerRef.current !== null) return;
        pollTimerRef.current = window.setInterval(async () => {
          try {
            const detail = await getRunDetail(runId);
            setActiveRunDetail(detail);
            if (detail.run.status === 'completed' || detail.run.status === 'failed') {
              stopLiveListeners();
              setIsRunning(false);
              setStreamProgress(null);
              void refreshRuns();
            }
          } catch {
            // Keep trying until stopped
          }
        }, 650);
      };

      const finishRun = () => {
        stopLiveListeners();
        setIsRunning(false);
        setStreamProgress(null);
        void fetchRunDetailSafe(runId);
        void refreshRuns();
        void getHealth().then(setHealth).catch(() => {});
      };

      streamCleanupRef.current = subscribeRunStream(runId, {
        onStarted: (ev) => {
          setStreamProgress({ completed: 0, total: ev.totalPlannedDeliveries });
          setActiveRunDetail((prev) =>
            prev && prev.run.id === runId
              ? {
                  ...prev,
                  run: {
                    ...prev.run,
                    status: 'running',
                    startedAt: ev.startedAt,
                  },
                }
              : prev
          );
        },
        onDeliveryCompleted: (ev) => {
          setStreamProgress({
            completed: ev.completedCount,
            total: ev.totalPlannedDeliveries,
          });
          setActiveRunDetail((prev) => {
            if (!prev || prev.run.id !== runId) return prev;
            const nextDeliveries = upsertByKey<DeliveryRecord>(
              prev.deliveries,
              ev.delivery,
              (d) => d.id
            ).sort((a, b) => a.sequenceIndex - b.sequenceIndex);
            return {
              ...prev,
              run: {
                ...prev.run,
                totalDeliveries: nextDeliveries.length,
              },
              deliveries: nextDeliveries,
            };
          });
        },
        onPillarScored: (ev) => {
          setActiveRunDetail((prev) => {
            if (!prev || prev.run.id !== runId) return prev;
            const nextPillars = upsertByKey<PillarResult>(
              prev.pillars,
              ev.pillar,
              (p) => p.pillarId
            );
            let nextInvariants = prev.invariants;
            for (const inv of ev.invariants) {
              nextInvariants = upsertByKey<InvariantResult>(
                nextInvariants,
                inv,
                (x) => x.invariantId
              );
            }
            return {
              ...prev,
              pillars: nextPillars,
              invariants: nextInvariants,
            };
          });
        },
        onCompleted: (ev) => {
          setActiveRunDetail((prev) =>
            prev && prev.run.id === runId
              ? {
                  ...prev,
                  run: {
                    ...prev.run,
                    status: 'completed',
                    verdict: ev.verdict,
                    score: ev.score,
                    durationMs: ev.durationMs,
                    finishedAt: ev.finishedAt,
                  },
                }
              : prev
          );
          finishRun();
        },
        onFailed: (ev) => {
          setActiveRunDetail((prev) =>
            prev && prev.run.id === runId
              ? {
                  ...prev,
                  run: {
                    ...prev.run,
                    status: 'failed',
                    verdict: 'ERROR',
                    error: ev.error,
                    finishedAt: ev.finishedAt,
                  },
                }
              : prev
          );
          finishRun();
        },
        onError: () => {
          // Gracefully degrade to polling if SSE closes unexpectedly
          startFallbackPolling();
        },
      });
    },
    [fetchRunDetailSafe, refreshRuns, stopLiveListeners]
  );

  // Initial load
  useEffect(() => {
    let mounted = true;

    const bootstrap = async () => {
      const [healthRes, provRes, scenRes, runsRes, inboxRes] =
        await Promise.allSettled([
          getHealth(),
          getProviders(),
          getScenarios(),
          listRuns({ limit: 100 }),
          listInbox({ limit: 10 }),
        ]);

      if (!mounted) return;

      if (healthRes.status === 'fulfilled') {
        setHealth(healthRes.value);
        setHealthError(false);
        const primary = healthRes.value.sandboxDefaults.primarySecret;
        const secondary = healthRes.value.sandboxDefaults.secondarySecret;
        setSandboxSecrets({ primary, secondary });
        setComposer((prev) => ({
          ...prev,
          secret: prev.secret || primary,
          secondarySecret: prev.secondarySecret || secondary,
        }));
      } else {
        setHealthError(true);
      }

      if (provRes.status === 'fulfilled' && provRes.value.length > 0) {
        setProviders(provRes.value);
      }
      if (scenRes.status === 'fulfilled' && scenRes.value.length > 0) {
        setScenarios(scenRes.value);
      }
      if (inboxRes.status === 'fulfilled') {
        setInboxCount(inboxRes.value.total);
      }
      if (runsRes.status === 'fulfilled') {
        setRuns(runsRes.value.runs);
        const latest = runsRes.value.runs[0];
        if (latest) {
          setSelectedRunId(latest.id);
          const detail = await getRunDetail(latest.id).catch(() => null);
          if (mounted && detail) {
            setActiveRunDetail(detail);
            if (detail.run.status === 'running' || detail.run.status === 'queued') {
              setIsRunning(true);
              attachLiveStream(latest.id);
            }
          }
        }
      }
    };

    void bootstrap();

    return () => {
      mounted = false;
      stopLiveListeners();
    };
  }, [attachLiveStream, stopLiveListeners]);

  const handleSelectRun = useCallback(
    async (runId: string) => {
      stopLiveListeners();
      setIsRunning(false);
      setStreamProgress(null);
      setSelectedRunId(runId);
      setSelectedPillar(null);
      setSelectedDeliveryId(null);
      setActiveView('recorder');

      const detail = await fetchRunDetailSafe(runId);
      if (detail && (detail.run.status === 'running' || detail.run.status === 'queued')) {
        setIsRunning(true);
        attachLiveStream(runId);
      }
    },
    [attachLiveStream, fetchRunDetailSafe, stopLiveListeners]
  );

  const handleLaunchCampaign = useCallback(
    async (req: CreateRunRequest) => {
      stopLiveListeners();
      setSubmitError(null);
      setIsRunning(true);
      setSelectedPillar(null);
      setSelectedDeliveryId(null);
      setStreamProgress({ completed: 0, total: 0 });

      try {
        const created = await createRun(req);
        setSelectedRunId(created.runId);

        // Seed immediate live Flight Recorder shell while SSE streams frames
        const optimisticDetail: RunDetail = {
          run: {
            id: created.runId,
            label: req.label ?? null,
            status: 'running',
            verdict: null,
            score: null,
            provider: req.provider,
            scenarioId: req.scenarioId,
            targetUrl: req.targetUrl,
            stateProbeUrl: req.stateProbeUrl ?? null,
            seed: created.seed,
            secretPrefix: '****',
            secretFingerprint: 'sha256:pending',
            hasSecondarySecret: Boolean(req.secondarySecret),
            sourceCaptureId: req.sourceCaptureId ?? null,
            totalDeliveries: 0,
            passedInvariants: 0,
            failedInvariants: 0,
            warnInvariants: 0,
            p50LatencyMs: null,
            p95LatencyMs: null,
            duplicateSideEffects: null,
            durationMs: null,
            createdAt: created.createdAt,
            startedAt: created.createdAt,
            finishedAt: null,
            config: {
              provider: req.provider,
              scenarioId: req.scenarioId,
              targetUrl: req.targetUrl,
              stateProbeUrl: req.stateProbeUrl ?? null,
              sandboxResetUrl: req.sandboxResetUrl ?? null,
              seed: created.seed,
              concurrency: req.concurrency ?? DEFAULT_CONCURRENCY,
              ackTimeoutMs: req.ackTimeoutMs ?? DEFAULT_ACK_TIMEOUT_MS,
              replayWindowSec: req.replayWindowSec ?? 300,
              enabledPillars: req.enabledPillars ?? [...ALL_PILLAR_IDS],
              hasSecondarySecret: Boolean(req.secondarySecret),
              secretPrefix: '****',
              secretFingerprint: 'sha256:pending',
              customSigner: req.customSigner ?? null,
              sourceCaptureId: req.sourceCaptureId ?? null,
              label: req.label ?? null,
            },
            error: null,
          },
          pillars: [],
          invariants: [],
          deliveries: [],
          stateProbeSnapshot: null,
          metrics: null,
        };

        setActiveRunDetail(optimisticDetail);
        attachLiveStream(created.runId);
        void refreshRuns();
      } catch (err) {
        setIsRunning(false);
        setStreamProgress(null);
        setSubmitError(
          err instanceof Error ? err.message : 'Failed to start chaos campaign'
        );
      }
    },
    [attachLiveStream, refreshRuns, stopLiveListeners]
  );

  const handleDeleteRun = useCallback(
    async (runId: string) => {
      try {
        await deleteRun(runId);
        if (selectedRunId === runId) {
          stopLiveListeners();
          setSelectedRunId(null);
          setActiveRunDetail(null);
          setSelectedDeliveryId(null);
        }
        if (diffBaseId === runId) setDiffBaseId(null);
        if (diffHeadId === runId) setDiffHeadId(null);
        const remaining = await refreshRuns();
        if (selectedRunId === runId && remaining[0]) {
          void handleSelectRun(remaining[0].id);
        }
      } catch (err) {
        setSubmitError(
          err instanceof Error ? err.message : 'Failed to delete run'
        );
      }
    },
    [
      diffBaseId,
      diffHeadId,
      handleSelectRun,
      refreshRuns,
      selectedRunId,
      stopLiveListeners,
    ]
  );

  const handleCompareRun = useCallback(
    (runId: string) => {
      if (!diffBaseId) {
        setDiffBaseId(runId);
        const other = runs.find(
          (r) => r.id !== runId && r.status === 'completed'
        );
        if (other) setDiffHeadId(other.id);
      } else if (diffBaseId === runId) {
        // Keep as base
      } else {
        setDiffHeadId(runId);
      }
      setActiveView('diff');
    },
    [diffBaseId, runs]
  );

  const handleInspectDelivery = useCallback((deliveryId: string) => {
    setSelectedDeliveryId(deliveryId);
    setTimeout(() => {
      inspectorAnchorRef.current?.scrollIntoView({
        behavior: 'smooth',
        block: 'nearest',
      });
    }, 30);
  }, []);

  const handlePromoteCapture = useCallback(
    (promoted: PromoteCaptureResponse) => {
      const cfg = promoted.suggestedConfig;
      const trimmedTarget = (cfg.targetUrl ?? '').trim();
      const hasTarget = trimmedTarget.length > 0;
      const fallbackHardened = buildSandboxUrls('hardened', cfg.provider);
      const effectiveTargetUrl = hasTarget
        ? trimmedTarget
        : fallbackHardened.targetUrl;
      const inferred = inferSandboxTarget(effectiveTargetUrl);

      setComposer((prev) => ({
        ...prev,
        preset: inferred.preset,
        faultBugId: inferred.faultBugId ?? prev.faultBugId,
        provider: cfg.provider,
        scenarioId: cfg.scenarioId,
        targetUrl: effectiveTargetUrl,
        stateProbeUrl:
          cfg.stateProbeUrl !== undefined
            ? (cfg.stateProbeUrl ?? '')
            : inferred.defaultStateProbeUrl,
        sandboxResetUrl:
          cfg.sandboxResetUrl !== undefined
            ? (cfg.sandboxResetUrl ?? '')
            : inferred.defaultSandboxResetUrl,
        seed: cfg.seed ?? DEFAULT_SEED,
        concurrency: cfg.concurrency ?? DEFAULT_CONCURRENCY,
        ackTimeoutMs: cfg.ackTimeoutMs ?? DEFAULT_ACK_TIMEOUT_MS,
        replayWindowSec: cfg.replayWindowSec ?? prev.replayWindowSec,
        enabledPillars: cfg.enabledPillars ?? [...ALL_PILLAR_IDS],
        customPayload: cfg.customPayload ?? null,
        sourceCaptureId: promoted.captureId,
        label: cfg.label ?? `Promoted Capture (${cfg.provider})`,
        secret: prev.secret || sandboxSecrets.primary,
      }));
      setComposerCollapsed(false);
      setActiveView('recorder');
    },
    [sandboxSecrets.primary]
  );

  const handleQuickLaunchDemo = (mode: 'vulnerable' | 'hardened') => {
    const urls = buildSandboxUrls(mode, 'stripe');
    const label =
      mode === 'vulnerable' ? 'Vulnerable Sandbox Demo' : 'Hardened Sandbox Demo';
    const nextForm: ComposerFormState = {
      ...composer,
      preset: mode,
      provider: 'stripe',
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
      label,
      customPayload: null,
      sourceCaptureId: null,
    };
    setComposer(nextForm);
    void handleLaunchCampaign({
      provider: 'stripe',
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
      label,
    });
  };

  const selectedDelivery =
    activeRunDetail?.deliveries.find((d) => d.id === selectedDeliveryId) ?? null;

  return (
    <div className="ha-canvas-grid flex min-h-screen flex-col text-slate-100">
      <TopBar
        activeView={activeView}
        onSelectView={setActiveView}
        health={health}
        healthError={healthError}
        ledgerOpen={ledgerOpen}
        onToggleLedger={() => setLedgerOpen((o) => !o)}
        inboxCount={inboxCount}
        runCount={runs.length}
      />

      <div className="flex min-h-[calc(100vh-3.5rem)] flex-1">
        {ledgerOpen && (
          <div className="hidden md:block">
            <RunLedgerRail
              runs={runs}
              loading={runsLoading}
              selectedRunId={selectedRunId}
              onSelectRun={(id) => void handleSelectRun(id)}
              onDeleteRun={(id) => void handleDeleteRun(id)}
              onCompareRun={handleCompareRun}
              onRefresh={() => void refreshRuns()}
              diffBaseId={diffBaseId}
              diffHeadId={diffHeadId}
            />
          </div>
        )}

        <main className="min-w-0 flex-1 overflow-y-auto p-3.5 sm:p-5">
          <div className="mx-auto max-w-[1460px] space-y-4">
            {activeView === 'recorder' && (
              <>
                <CampaignComposer
                  form={composer}
                  onChange={setComposer}
                  providers={providers}
                  scenarios={scenarios}
                  sandboxSecrets={sandboxSecrets}
                  isRunning={isRunning}
                  progress={streamProgress}
                  submitError={submitError}
                  onClearError={() => setSubmitError(null)}
                  onLaunch={(req) => void handleLaunchCampaign(req)}
                  collapsed={composerCollapsed}
                  onToggleCollapsed={() => setComposerCollapsed((c) => !c)}
                />

                {detailLoading && !activeRunDetail ? (
                  <div className="space-y-3.5">
                    <div className="ha-surface-panel h-32 animate-pulse opacity-75" />
                    <div className="grid grid-cols-2 gap-3 xl:grid-cols-6">
                      {[1, 2, 3, 4, 5, 6].map((n) => (
                        <div
                          key={n}
                          className="ha-surface-card h-28 animate-pulse opacity-75"
                        />
                      ))}
                    </div>
                  </div>
                ) : activeRunDetail ? (
                  <>
                    <ScorecardPanel
                      detail={activeRunDetail}
                      selectedPillar={selectedPillar}
                      onSelectPillar={setSelectedPillar}
                      onInspectDelivery={handleInspectDelivery}
                      onCompareRun={handleCompareRun}
                    />

                    <WaterfallTimeline
                      deliveries={activeRunDetail.deliveries}
                      ackTimeoutMs={
                        activeRunDetail.run.config?.ackTimeoutMs ??
                        DEFAULT_ACK_TIMEOUT_MS
                      }
                      selectedPillar={selectedPillar}
                      selectedDeliveryId={selectedDeliveryId}
                      onSelectDelivery={handleInspectDelivery}
                      onClearPillarFilter={() => setSelectedPillar(null)}
                      isRunning={
                        isRunning || activeRunDetail.run.status === 'running'
                      }
                    />

                    <div ref={inspectorAnchorRef}>
                      {selectedDelivery && (
                        <DeliveryInspector
                          delivery={selectedDelivery}
                          onClose={() => setSelectedDeliveryId(null)}
                        />
                      )}
                    </div>
                  </>
                ) : (
                  <section className="ha-surface-panel ha-radius-shell ha-fade-up relative overflow-hidden px-6 py-14 text-center">
                    <div
                      aria-hidden="true"
                      className="pointer-events-none absolute -top-24 left-1/2 h-48 w-96 -translate-x-1/2 rounded-full bg-amber-500/12 blur-3xl"
                    />
                    <div className="relative mx-auto flex h-14 w-14 items-center justify-center ha-radius-panel border border-amber-500/40 bg-gradient-to-b from-amber-500/18 to-amber-500/5 ha-glow-amber">
                      <Activity className="h-6 w-6 text-amber-300" />
                    </div>
                    <h1 className="relative mt-4 text-lg font-semibold tracking-tight text-slate-100">
                      Deterministic Webhook Chaos Flight Recorder
                    </h1>
                    <p className="relative mx-auto mt-2 max-w-xl text-xs leading-relaxed text-slate-300/90">
                      Verify HMAC cryptography, barrier-synced TOCTOU duplicate storms,
                      out-of-order causal lifecycles, dropped-ACK retries, schema drift,
                      and exact-once state invariants against your local handler or
                      built-in reference sandboxes.
                    </p>

                    <div className="relative mt-6 flex flex-wrap items-center justify-center gap-3">
                      <button
                        type="button"
                        onClick={() => handleQuickLaunchDemo('vulnerable')}
                        className="inline-flex items-center gap-2 ha-radius-control border border-rose-500/45 bg-rose-500/15 px-4 py-2 text-xs font-semibold text-rose-100 shadow-[inset_0_1px_0_rgba(253,164,175,0.2)] transition-all duration-150 hover:-translate-y-0.5 hover:bg-rose-500/25 active:scale-[0.985]"
                      >
                        <ShieldAlert className="h-4 w-4 text-rose-400" />
                        Run Vulnerable Sandbox Baseline
                      </button>

                      <button
                        type="button"
                        onClick={() => handleQuickLaunchDemo('hardened')}
                        className="inline-flex items-center gap-2 ha-radius-control border border-emerald-500/45 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-100 shadow-[inset_0_1px_0_rgba(110,231,183,0.2)] transition-all duration-150 hover:-translate-y-0.5 hover:bg-emerald-500/25 active:scale-[0.985]"
                      >
                        <ShieldCheck className="h-4 w-4 text-emerald-400" />
                        Run Hardened Reference Receiver
                      </button>
                    </div>

                    <div className="ha-well relative mx-auto mt-6 inline-flex items-center gap-2 px-3.5 py-2 font-mono text-[11px] text-slate-300">
                      <Terminal className="h-3.5 w-3.5 text-amber-400" />
                      <span>
                        CLI Gate: hookanvil run --target sandbox:hardened --seed 42
                      </span>
                    </div>
                  </section>
                )}
              </>
            )}

            {activeView === 'diff' && (
              <RunDiffView
                runs={runs}
                baseRunId={diffBaseId}
                headRunId={diffHeadId}
                onChangeSelection={(b, h) => {
                  setDiffBaseId(b);
                  setDiffHeadId(h);
                }}
                onInspectRun={(id) => void handleSelectRun(id)}
              />
            )}

            {activeView === 'inbox' && (
              <CaptureInboxView
                onPromoteToComposer={handlePromoteCapture}
                onInboxCountChange={setInboxCount}
              />
            )}
          </div>
        </main>
      </div>
    </div>
  );
}

export default App;
export { Flame };
