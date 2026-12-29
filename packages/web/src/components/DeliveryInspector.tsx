import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Code2,
  Copy,
  KeyRound,
  Loader2,
  Lock,
  Terminal,
  X,
} from 'lucide-react';
import {
  PILLAR_SPECS_BY_ID,
  type CurlReproducerResponse,
  type DeliveryRecord,
} from '@hookanvil/shared';
import { getCurlReproducer } from '../api/client';
import {
  copyToClipboard,
  formatLatencyUs,
  formatMs,
  formatSkewUs,
  formatUnixSec,
  tryPrettyJson,
} from '../utils/format';

interface DeliveryInspectorProps {
  delivery: DeliveryRecord;
  onClose: () => void;
}

const SIGNED_WITH_STYLES: Record<
  DeliveryRecord['signatureMeta']['signedWith'],
  { label: string; cls: string; tileRim: string }
> = {
  primary: {
    label: 'Primary Secret',
    cls: 'border-emerald-500/45 bg-emerald-500/14 text-emerald-200',
    tileRim: 'border-emerald-500/30',
  },
  secondary: {
    label: 'Rotated Secondary',
    cls: 'border-cyan-500/45 bg-cyan-500/14 text-cyan-200',
    tileRim: 'border-cyan-500/30',
  },
  dual: {
    label: 'Dual-Secret Rotation',
    cls: 'border-cyan-500/45 bg-cyan-500/14 text-cyan-200',
    tileRim: 'border-cyan-500/30',
  },
  wrong: {
    label: 'Wrong Secret (Adversarial)',
    cls: 'border-rose-500/45 bg-rose-500/16 text-rose-200',
    tileRim: 'border-rose-500/35',
  },
  none: {
    label: 'Unsigned (Missing Header)',
    cls: 'border-amber-500/45 bg-amber-500/16 text-amber-200',
    tileRim: 'border-amber-500/35',
  },
};

export function DeliveryInspector({ delivery, onClose }: DeliveryInspectorProps) {
  const [activeTab, setActiveTab] = useState<'hmac' | 'request' | 'response'>('hmac');
  const [prettyBody, setPrettyBody] = useState(true);
  const [curlLoading, setCurlLoading] = useState(false);
  const [curlData, setCurlData] = useState<CurlReproducerResponse | null>(null);
  const [curlError, setCurlError] = useState<string | null>(null);
  const [copiedCurl, setCopiedCurl] = useState(false);

  // Reset curl preview when switching to a different delivery
  useEffect(() => {
    setCurlData(null);
    setCurlError(null);
    setCopiedCurl(false);
  }, [delivery.id]);

  // Escape key closes inspector
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  const handleCopyCurl = async () => {
    setCurlLoading(true);
    setCurlError(null);
    try {
      const res =
        curlData ?? (await getCurlReproducer(delivery.runId, delivery.id));
      setCurlData(res);
      await copyToClipboard(res.command);
      setCopiedCurl(true);
      setTimeout(() => setCopiedCurl(false), 2400);
    } catch (err) {
      setCurlError(
        err instanceof Error ? err.message : 'Failed to generate curl reproducer'
      );
    } finally {
      setCurlLoading(false);
    }
  };

  const sig = delivery.signatureMeta;
  const sigStyle = SIGNED_WITH_STYLES[sig.signedWith] ?? SIGNED_WITH_STYLES.none;
  const reqBodyDisplay = prettyBody
    ? tryPrettyJson(delivery.requestBodyRaw).formatted
    : delivery.requestBodyRaw;
  const resBodyDisplay = prettyBody
    ? tryPrettyJson(delivery.responseBodyRaw).formatted
    : (delivery.responseBodyRaw ?? '');

  const reqHeaderEntries = Object.entries(delivery.requestHeaders ?? {});
  const resHeaderEntries = Object.entries(delivery.responseHeaders ?? {});

  return (
    <aside
      aria-label="Wire and Cryptographic Drill-Down Inspector"
      data-testid="delivery-inspector"
      className="ha-surface-panel ha-fade-up ha-glow-amber overflow-hidden border-amber-500/45"
    >
      {/* Inspector Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/[0.065] bg-gradient-to-r from-[#172033] via-[#131B2A] to-[#0F1522] px-4 py-3.5">
        <div className="min-w-0 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-bold text-amber-200 shadow-[inset_0_1px_0_rgba(253,230,138,0.2)]">
              #{delivery.sequenceIndex + 1} ·{' '}
              {PILLAR_SPECS_BY_ID[delivery.pillarId]?.code ?? delivery.pillarId}
            </span>
            <h3 className="text-sm font-semibold tracking-tight text-slate-100">
              {delivery.probeLabel}
            </h3>
            <span
              className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums ${
                delivery.abortedMidResponse
                  ? 'border-amber-500/45 bg-amber-500/15 text-amber-200'
                  : delivery.statusCode !== null && delivery.statusCode < 300
                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                    : delivery.statusCode === 401 || delivery.statusCode === 403
                      ? 'border-sky-500/45 bg-sky-500/15 text-sky-200'
                      : 'border-rose-500/45 bg-rose-500/15 text-rose-200'
              }`}
            >
              {delivery.abortedMidResponse
                ? 'ABORTED MID-RESPONSE'
                : delivery.statusCode !== null
                  ? `HTTP ${delivery.statusCode}`
                  : delivery.networkError ?? 'NETWORK ERROR'}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-slate-400">
            <span className="text-slate-300">
              {delivery.requestMethod} {delivery.requestUrl}
            </span>
            <span className="text-slate-600">·</span>
            <span className="tabular-nums text-slate-100">
              latency {formatLatencyUs(delivery.latencyUs)}
            </span>
            <span className="text-slate-600">·</span>
            <span className="tabular-nums">
              offset +{formatMs(delivery.startedOffsetUs / 1000)}
            </span>
            {delivery.launchSkewUs !== null && (
              <>
                <span className="text-slate-600">·</span>
                <span className="tabular-nums text-cyan-300">
                  Δ skew {formatSkewUs(delivery.launchSkewUs)}
                </span>
              </>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleCopyCurl}
            disabled={curlLoading}
            className="inline-flex items-center gap-1.5 ha-radius-control border border-amber-500/45 bg-amber-500/14 px-3 py-1.5 text-xs font-medium text-amber-100 shadow-[inset_0_1px_0_rgba(253,230,138,0.22)] transition-all duration-150 hover:border-amber-400/70 hover:bg-amber-500/22 active:scale-[0.98] disabled:opacity-60"
          >
            {curlLoading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : copiedCurl ? (
              <Check className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <Terminal className="h-3.5 w-3.5 text-amber-300" />
            )}
            {copiedCurl ? 'Copied Safe curl!' : 'Copy Safe curl'}
          </button>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close delivery inspector"
            className="ha-radius-control border border-[#28364E] bg-[#151D2D] p-1.5 text-slate-300 ha-specular-top transition-all hover:border-[#3A4D6D] hover:text-white active:scale-95"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Safe curl Preview Banner (when fetched) */}
      {(curlData || curlError) && (
        <div className="ha-fade-up border-b border-white/[0.06] bg-[#070B12] px-4 py-3">
          {curlError ? (
            <p className="font-mono text-[11px] text-rose-300">{curlError}</p>
          ) : (
            curlData && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-300">
                    Shell-Escaped Reproducer (Secrets Redacted)
                  </span>
                  <button
                    type="button"
                    onClick={() => copyToClipboard(curlData.command)}
                    className="inline-flex items-center gap-1 ha-radius-control border border-[#26344B] bg-[#131B2A] px-2 py-0.5 text-[10px] text-slate-300 hover:border-amber-500/45 hover:text-white"
                  >
                    <Copy className="h-3 w-3" /> Copy again
                  </button>
                </div>
                <pre className="ha-well max-h-36 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-emerald-200 whitespace-pre-wrap break-all">
                  {curlData.command}
                </pre>
                {curlData.notes.map((note, idx) => (
                  <p key={idx} className="text-[11px] text-slate-400">
                    • {note}
                  </p>
                ))}
              </div>
            )
          )}
        </div>
      )}

      {/* Metadata Pills Row */}
      <div className="flex flex-wrap items-center gap-2 border-b border-white/[0.06] bg-[#0A0E16]/85 px-4 py-2 font-mono text-[11px]">
        <span className="text-slate-400">
          probe: <span className="text-slate-200">{delivery.probeKind}</span>
        </span>
        <span className="text-slate-700">|</span>
        <span className="text-slate-400">
          event_id: <span className="text-slate-100">{delivery.eventId}</span>
        </span>
        <span className="text-slate-700">|</span>
        <span className="text-slate-400">
          type: <span className="text-slate-100">{delivery.eventType}</span>
        </span>
        {delivery.causalEntityId && (
          <>
            <span className="text-slate-700">|</span>
            <span className="text-slate-400">
              entity: <span className="text-cyan-300">{delivery.causalEntityId}</span>{' '}
              (seq #{delivery.causalSeq ?? '?'}
              {delivery.expectedCausalSeq !== null
                ? ` / exp #${delivery.expectedCausalSeq}`
                : ''}
              )
            </span>
          </>
        )}
        {delivery.burstGroupId && (
          <>
            <span className="text-slate-700">|</span>
            <span className="text-cyan-300">burst: {delivery.burstGroupId}</span>
          </>
        )}
        {delivery.retryChainId && (
          <>
            <span className="text-slate-700">|</span>
            <span className="text-amber-300">
              retry chain: {delivery.retryChainId} (attempt #{delivery.retryAttempt})
            </span>
          </>
        )}
      </div>

      {/* Concentric Segmented Sub-Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] bg-white/[0.015] px-4 py-2">
        <div
          className="ha-segmented-track inline-flex items-center gap-0.5"
          role="tablist"
        >
          {(
            [
              { id: 'hmac', label: 'HMAC & Signature Inspector', icon: KeyRound },
              {
                id: 'request',
                label: `Request Wire (${reqHeaderEntries.length} hdrs)`,
                icon: Code2,
              },
              {
                id: 'response',
                label: `Response Wire (${resHeaderEntries.length} hdrs)`,
                icon: Lock,
              },
            ] as const
          ).map((t) => {
            const Icon = t.icon;
            const active = activeTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveTab(t.id)}
                className={`inline-flex items-center gap-1.5 ha-radius-control border px-3 py-1.5 text-xs font-medium transition-all duration-150 ${
                  active
                    ? 'border-amber-500/45 bg-gradient-to-b from-[#202A3E] to-[#161E2F] text-amber-100 shadow-[inset_0_1px_0_rgba(255,255,255,0.12)]'
                    : 'border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-100'
                }`}
              >
                <Icon
                  className={`h-3.5 w-3.5 ${active ? 'text-amber-400' : 'text-slate-400'}`}
                />
                {t.label}
              </button>
            );
          })}
        </div>

        {activeTab !== 'hmac' && (
          <button
            type="button"
            onClick={() => setPrettyBody((p) => !p)}
            className="ha-radius-control border border-[#28364E] bg-[#151D2D] px-2.5 py-1 font-mono text-[10px] font-medium text-slate-200 ha-specular-top transition-colors hover:border-[#3A4D6D] hover:text-white"
          >
            {prettyBody ? 'Raw Wire Bytes' : 'Format JSON'}
          </button>
        )}
      </div>

      {/* Tab Content */}
      <div className="p-4">
        {activeTab === 'hmac' && (
          <div className="space-y-3.5" data-testid="hmac-inspector-panel">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="ha-well p-3">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  Algorithm &amp; Encoding
                </div>
                <div className="mt-1.5 font-mono text-xs font-semibold text-slate-100">
                  {sig.algorithm} · {sig.encoding}
                </div>
              </div>

              <div className={`ha-well p-3 ${sigStyle.tileRim}`}>
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  Signing Mode
                </div>
                <div className="mt-1.5">
                  <span
                    className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${sigStyle.cls}`}
                  >
                    {sigStyle.label}
                  </span>
                </div>
              </div>

              <div className="ha-well p-3">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  Timestamp (Unix sec)
                </div>
                <div className="mt-1.5 truncate font-mono text-[11px] tabular-nums text-slate-100">
                  {formatUnixSec(sig.timestampSec)}
                </div>
              </div>

              <div className="ha-well p-3">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                  Key Fingerprint
                </div>
                <div className="mt-1.5 truncate font-mono text-[11px] text-slate-200">
                  {sig.secretFingerprint ?? 'none (unsigned)'}
                </div>
              </div>
            </div>

            {sig.mutatedAfterSign && (
              <div className="flex items-center gap-2 ha-radius-card border border-rose-500/45 bg-rose-500/12 px-3.5 py-2.5 text-xs text-rose-100 ha-glow-rose">
                <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                <span>
                  <strong>Post-Sign Payload Mutation Applied:</strong> Wire body bytes
                  were intentionally altered after HMAC computation to verify tampering
                  rejection.
                </span>
              </div>
            )}

            <div className="ha-surface-card space-y-2 p-3.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Signature Header ({sig.headerName})
                </span>
                <span className="font-mono text-[10px] text-slate-400">
                  provider: {sig.provider}
                </span>
              </div>
              <pre className="ha-well overflow-x-auto p-2.5 font-mono text-[11px] text-cyan-200 whitespace-pre-wrap break-all">
                {sig.headerValue ?? '<omitted — missing signature probe>'}
              </pre>
            </div>

            <div className="ha-surface-card space-y-2 p-3.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Canonical Signed String Preview
                </span>
                <span className="font-mono text-[10px] tabular-nums text-slate-300">
                  {sig.canonicalByteLength} UTF-8 bytes
                </span>
              </div>
              <pre className="ha-well max-h-44 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-slate-100 whitespace-pre-wrap break-all">
                {sig.canonicalPreview || '<empty>'}
              </pre>
              {sig.notes && (
                <p className="text-[11px] text-amber-200/95">
                  Note: {sig.notes}
                </p>
              )}
            </div>
          </div>
        )}

        {activeTab === 'request' && (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="lg:col-span-5">
              <h4 className="mb-2 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Wire Request Headers
              </h4>
              <div className="ha-well max-h-72 divide-y divide-white/[0.05] overflow-auto">
                {reqHeaderEntries.length === 0 ? (
                  <p className="p-3 text-xs text-slate-400">No headers captured.</p>
                ) : (
                  reqHeaderEntries.map(([k, v]) => (
                    <div
                      key={k}
                      className="flex flex-col gap-0.5 px-3 py-2 font-mono text-[11px]"
                    >
                      <span className="text-slate-400">{k}</span>
                      <span
                        className={`break-all ${
                          v === '[REDACTED]' ? 'text-amber-300' : 'text-slate-100'
                        }`}
                      >
                        {v}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="lg:col-span-7">
              <h4 className="mb-2 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Raw Wire Request Body ({delivery.requestBodyRaw.length} chars)
              </h4>
              <pre className="ha-well max-h-72 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-slate-100 whitespace-pre-wrap break-all">
                {reqBodyDisplay || '<empty body>'}
              </pre>
            </div>
          </div>
        )}

        {activeTab === 'response' && (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="lg:col-span-5">
              <h4 className="mb-2 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Target Response Headers
              </h4>
              <div className="ha-well max-h-72 divide-y divide-white/[0.05] overflow-auto">
                {resHeaderEntries.length === 0 ? (
                  <p className="p-3 text-xs text-slate-400">
                    {delivery.networkError
                      ? `No HTTP response (${delivery.networkError})`
                      : 'No response headers received.'}
                  </p>
                ) : (
                  resHeaderEntries.map(([k, v]) => (
                    <div
                      key={k}
                      className="flex flex-col gap-0.5 px-3 py-2 font-mono text-[11px]"
                    >
                      <span className="text-slate-400">{k}</span>
                      <span
                        className={`break-all ${
                          v === '[REDACTED]' ? 'text-amber-300' : 'text-slate-100'
                        }`}
                      >
                        {v}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="lg:col-span-7">
              <h4 className="mb-2 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Target Response Body (Escaped Raw Text Only)
              </h4>
              <pre
                data-testid="inspector-response-body"
                className="ha-well max-h-72 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-slate-100 whitespace-pre-wrap break-all"
              >
                {resBodyDisplay ||
                  (delivery.networkError
                    ? `Network error: ${delivery.networkError}`
                    : '<empty response body>')}
              </pre>
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
