import { useCallback, useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Flame,
  Inbox,
  Loader2,
  Radio,
  RefreshCw,
  Send,
  Trash2,
  AlertTriangle,
} from 'lucide-react';
import type {
  InboxCaptureDetail,
  InboxCaptureSummary,
  InboxChannelSummary,
  PromoteCaptureResponse,
  ProviderId,
} from '@hookanvil/shared';
import {
  deleteInboxCapture,
  getInboxCapture,
  listInbox,
  promoteInboxCapture,
  sendSampleInboxWebhook,
} from '../api/client';
import { ProviderBadge } from './BrandMark';
import {
  copyToClipboard,
  formatBytes,
  formatClockTime,
  formatRelativeTime,
  getEngineOrigin,
  isValidChannel,
  tryPrettyJson,
} from '../utils/format';

interface CaptureInboxViewProps {
  onPromoteToComposer: (promoted: PromoteCaptureResponse) => void;
  onInboxCountChange?: (total: number) => void;
}

const SAMPLE_PRESETS: Record<
  'stripe' | 'github' | 'slack' | 'custom',
  {
    label: string;
    headers: Record<string, string>;
    body: () => string;
  }
> = {
  stripe: {
    label: 'Stripe checkout.session.completed',
    headers: {
      'Content-Type': 'application/json',
      'Stripe-Signature':
        't=1798479000,v1=5257a869e7ecebeda32affa62cdca3fa51cad7e77a0e56ff536d0ce8e108d8bd',
      'X-Stripe-Delivery-Id': 'dlv_sample_stripe_01',
    },
    body: () =>
      JSON.stringify({
        id: `evt_sample_${Date.now()}`,
        object: 'event',
        type: 'checkout.session.completed',
        created: Math.floor(Date.now() / 1000),
        data: {
          object: {
            id: 'cs_live_demo_1042',
            amount_total: 4900,
            currency: 'usd',
            payment_status: 'paid',
          },
        },
      }),
  },
  github: {
    label: 'GitHub pull_request.opened',
    headers: {
      'Content-Type': 'application/json',
      'X-GitHub-Event': 'pull_request',
      'X-GitHub-Delivery': '7b8c9d0e-1234-5678-9abc-def012345678',
      'X-Hub-Signature-256':
        'sha256=d57c68ca6f92289e6987922ff26938930f6e66a2d161ef06abdf1859230aa23c',
    },
    body: () =>
      JSON.stringify({
        action: 'opened',
        number: 42,
        pull_request: {
          id: 990042,
          title: 'Harden webhook HMAC verification',
          state: 'open',
        },
        repository: { full_name: 'acme/hookanvil-demo' },
      }),
  },
  slack: {
    label: 'Slack event_callback',
    headers: {
      'Content-Type': 'application/json',
      'X-Slack-Request-Timestamp': String(Math.floor(Date.now() / 1000)),
      'X-Slack-Signature':
        'v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503',
    },
    body: () =>
      JSON.stringify({
        type: 'event_callback',
        event_id: `EvSample${Date.now()}`,
        event: {
          type: 'message',
          channel: 'C01ANVIL',
          text: 'Deploy verification succeeded',
        },
      }),
  },
  custom: {
    label: 'Custom JSON webhook',
    headers: {
      'Content-Type': 'application/json',
      'X-Webhook-Timestamp': String(Math.floor(Date.now() / 1000)),
      'X-Webhook-Signature':
        'sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    },
    body: () =>
      JSON.stringify({
        id: `evt_custom_${Date.now()}`,
        event: 'order.created',
        amount: 129.5,
        currency: 'USD',
      }),
  },
};

export function CaptureInboxView({
  onPromoteToComposer,
  onInboxCountChange,
}: CaptureInboxViewProps) {
  const [channelInput, setChannelInput] = useState('stripe-dev');
  const [filterChannel, setFilterChannel] = useState<string>('');
  const [sampleProvider, setSampleProvider] = useState<
    'stripe' | 'github' | 'slack' | 'custom'
  >('stripe');

  const [channels, setChannels] = useState<InboxChannelSummary[]>([]);
  const [captures, setCaptures] = useState<InboxCaptureSummary[]>([]);
  const [selectedCaptureId, setSelectedCaptureId] = useState<string | null>(null);
  const [captureDetail, setCaptureDetail] = useState<InboxCaptureDetail | null>(
    null
  );

  const [listLoading, setListLoading] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [sendingSample, setSendingSample] = useState(false);
  const [promoting, setPromoting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [prettyBody, setPrettyBody] = useState(true);
  const [copiedKey, setCopiedKey] = useState<'url' | 'curl' | null>(null);

  const channelValid = isValidChannel(channelInput);
  const captureUrl = `${getEngineOrigin()}/inbox/${channelValid ? channelInput : 'stripe-dev'}`;
  const curlSnippet = `curl -X POST '${captureUrl}' \\\n  -H 'Content-Type: application/json' \\\n  -H 'Stripe-Signature: t=1798479000,v1=demo' \\\n  --data-raw '{"id":"evt_live_1","type":"checkout.session.completed"}'`;

  const loadInboxList = useCallback(async () => {
    setListLoading(true);
    setError(null);
    try {
      const res = await listInbox({
        channel: filterChannel || undefined,
        limit: 100,
      });
      setChannels(res.channels);
      setCaptures(res.captures);
      onInboxCountChange?.(res.total);
      setSelectedCaptureId((prev) => {
        if (prev && res.captures.some((c) => c.id === prev)) return prev;
        return res.captures[0]?.id ?? null;
      });
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to load capture inbox'
      );
    } finally {
      setListLoading(false);
    }
  }, [filterChannel, onInboxCountChange]);

  useEffect(() => {
    void loadInboxList();
  }, [loadInboxList]);

  useEffect(() => {
    if (!selectedCaptureId) {
      setCaptureDetail(null);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    getInboxCapture(selectedCaptureId)
      .then((detail) => {
        if (!cancelled) setCaptureDetail(detail);
      })
      .catch((err) => {
        if (!cancelled) {
          setError(
            err instanceof Error ? err.message : 'Failed to fetch capture details'
          );
        }
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedCaptureId]);

  const handleSendSample = async () => {
    if (!channelValid) return;
    setSendingSample(true);
    setError(null);
    try {
      const preset = SAMPLE_PRESETS[sampleProvider];
      const ingest = await sendSampleInboxWebhook(
        channelInput,
        preset.body(),
        preset.headers
      );
      await loadInboxList();
      setSelectedCaptureId(ingest.captureId);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to send sample webhook'
      );
    } finally {
      setSendingSample(false);
    }
  };

  const handleDelete = async (id: string) => {
    setError(null);
    try {
      await deleteInboxCapture(id);
      if (selectedCaptureId === id) {
        setSelectedCaptureId(null);
        setCaptureDetail(null);
      }
      await loadInboxList();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to delete captured webhook'
      );
    }
  };

  const handlePromote = async (capture: InboxCaptureDetail) => {
    setPromoting(true);
    setError(null);
    try {
      const provider: ProviderId | undefined =
        capture.detectedProvider ?? undefined;
      const promoted = await promoteInboxCapture(capture.id, { provider });
      onPromoteToComposer(promoted);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to promote capture to chaos campaign'
      );
    } finally {
      setPromoting(false);
    }
  };

  const handleCopy = async (key: 'url' | 'curl', text: string) => {
    await copyToClipboard(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const bodyText = captureDetail
    ? prettyBody
      ? tryPrettyJson(captureDetail.rawBody).formatted
      : captureDetail.rawBody
    : '';

  return (
    <div className="space-y-4">
      {/* Live Capture Endpoint Control Panel (Preserving Clean Non-Overlapping xl:col-span-2 / 5 / 5 Grid) */}
      <section className="ha-surface-panel space-y-3.5 p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex h-6 w-6 items-center justify-center ha-radius-control border border-cyan-500/35 bg-cyan-500/12">
              <Radio className="h-3.5 w-3.5 text-cyan-300" />
            </span>
            <h1 className="text-xs font-semibold uppercase tracking-[0.09em] text-slate-100">
              Live Capture-to-Chaos Inbox
            </h1>
            <span className="rounded-full border border-emerald-500/35 bg-emerald-500/12 px-2.5 py-0.5 font-mono text-[10px] font-medium text-emerald-200">
              Raw Wire Bytes · Escaped Text Only
            </span>
          </div>

          <button
            type="button"
            onClick={() => void loadInboxList()}
            className="inline-flex items-center gap-1.5 ha-radius-control border border-[#28364E] bg-[#151D2D] px-2.5 py-1 text-[11px] font-medium text-slate-200 ha-specular-top transition-all hover:border-[#3A4D6D] hover:text-white active:scale-[0.98]"
          >
            <RefreshCw className={`h-3 w-3 ${listLoading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
          <div className="xl:col-span-2">
            <label
              htmlFor="inbox-channel-input"
              className="mb-1.5 block text-[11px] font-medium text-slate-300"
            >
              Capture Channel
            </label>
            <input
              id="inbox-channel-input"
              type="text"
              value={channelInput}
              onChange={(e) => setChannelInput(e.target.value)}
              placeholder="stripe-dev"
              className={`ha-input w-full px-2.5 py-1.5 font-mono text-xs text-slate-100 ${
                channelValid
                  ? 'ha-input-cyan'
                  : 'border-rose-500/65 focus:border-rose-400'
              }`}
            />
            {!channelValid && (
              <p className="mt-1 text-[10px] text-rose-300">
                Use 1–64 chars matching [a-zA-Z0-9_-]
              </p>
            )}
          </div>

          <div className="xl:col-span-5">
            <label className="mb-1.5 block text-[11px] font-medium text-slate-300">
              Local Capture Endpoint URL
            </label>
            <div className="flex items-center gap-1.5">
              <div className="ha-well min-w-0 flex-1 truncate px-3 py-1.5 font-mono text-xs text-cyan-200">
                {captureUrl}
              </div>
              <button
                type="button"
                onClick={() => void handleCopy('url', captureUrl)}
                className="inline-flex h-[32px] shrink-0 items-center gap-1 ha-radius-control border border-[#28364E] bg-[#151D2D] px-2.5 text-[11px] font-medium text-slate-200 ha-specular-top transition-all hover:border-cyan-400/50 hover:text-cyan-100 active:scale-[0.98]"
              >
                {copiedKey === 'url' ? (
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                URL
              </button>
              <button
                type="button"
                onClick={() => void handleCopy('curl', curlSnippet)}
                className="inline-flex h-[32px] shrink-0 items-center gap-1 ha-radius-control border border-[#28364E] bg-[#151D2D] px-2.5 text-[11px] font-medium text-slate-200 ha-specular-top transition-all hover:border-amber-400/50 hover:text-amber-100 active:scale-[0.98]"
              >
                {copiedKey === 'curl' ? (
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                curl
              </button>
            </div>
          </div>

          <div className="xl:col-span-5">
            <label
              htmlFor="inbox-sample-preset"
              className="mb-1.5 block text-[11px] font-medium text-slate-300"
            >
              Instant Capture Self-Test
            </label>
            <div className="flex items-center gap-1.5">
              <select
                id="inbox-sample-preset"
                value={sampleProvider}
                onChange={(e) =>
                  setSampleProvider(
                    e.target.value as 'stripe' | 'github' | 'slack' | 'custom'
                  )
                }
                className="ha-input w-0 min-w-0 flex-1 truncate px-2.5 py-1.5 text-xs text-slate-100"
              >
                {Object.entries(SAMPLE_PRESETS).map(([k, v]) => (
                  <option key={k} value={k}>
                    {v.label}
                  </option>
                ))}
              </select>

              <button
                type="button"
                disabled={!channelValid || sendingSample}
                onClick={() => void handleSendSample()}
                className="inline-flex shrink-0 items-center gap-1.5 ha-radius-control border border-cyan-300/45 bg-gradient-to-b from-cyan-400 to-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_6px_16px_-6px_rgba(34,211,238,0.5)] transition-all duration-150 hover:brightness-110 active:scale-[0.985] disabled:opacity-50"
              >
                {sendingSample ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Send className="h-3.5 w-3.5" />
                )}
                Send Sample Webhook
              </button>
            </div>
          </div>
        </div>

        {/* Channel Filter Chips */}
        {channels.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-1">
            <button
              type="button"
              onClick={() => setFilterChannel('')}
              className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-medium transition-colors ${
                filterChannel === ''
                  ? 'border-amber-500/50 bg-amber-500/16 text-amber-100'
                  : 'border-[#253349] bg-[#090D15] text-slate-400 hover:text-slate-100'
              }`}
            >
              All channels
            </button>
            {channels.map((ch) => (
              <button
                key={ch.channel}
                type="button"
                onClick={() => {
                  setFilterChannel(ch.channel);
                  setChannelInput(ch.channel);
                }}
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-medium transition-colors ${
                  filterChannel === ch.channel
                    ? 'border-cyan-400/55 bg-cyan-500/16 text-cyan-100'
                    : 'border-[#253349] bg-[#090D15] text-slate-400 hover:text-slate-100'
                }`}
              >
                <span>/{ch.channel}</span>
                <span className="tabular-nums text-slate-400">({ch.count})</span>
              </button>
            ))}
          </div>
        )}
      </section>

      {error && (
        <div
          role="alert"
          className="ha-fade-up flex items-center gap-2 ha-radius-card border border-rose-500/45 bg-rose-500/12 px-4 py-2.5 text-xs text-rose-100 ha-glow-rose"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {/* Split Master-Detail Capture Ledger */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left List */}
        <section
          aria-label="Captured Webhooks"
          className="ha-surface-panel overflow-hidden lg:col-span-5"
        >
          <div className="flex items-center justify-between border-b border-white/[0.065] bg-white/[0.015] px-4 py-3">
            <span className="text-[11px] font-semibold uppercase tracking-[0.09em] text-slate-200">
              Captured Requests ({captures.length})
            </span>
          </div>

          <div className="max-h-[540px] divide-y divide-white/[0.05] overflow-y-auto">
            {captures.length === 0 ? (
              <div className="px-4 py-12 text-center">
                <Inbox className="mx-auto h-7 w-7 text-slate-500" />
                <p className="mt-2.5 text-xs font-medium text-slate-200">
                  No captured webhooks yet
                </p>
                <p className="mt-1 text-[11px] text-slate-400">
                  Click &ldquo;Send Sample Webhook&rdquo; above or point a local
                  tunnel to{' '}
                  <code className="font-mono text-cyan-300">
                    /inbox/{channelInput}
                  </code>
                  .
                </p>
              </div>
            ) : (
              captures.map((cap) => {
                const selected = cap.id === selectedCaptureId;
                return (
                  <button
                    key={cap.id}
                    type="button"
                    data-testid={`inbox-capture-${cap.id}`}
                    onClick={() => setSelectedCaptureId(cap.id)}
                    className={`w-full px-4 py-3 text-left transition-colors duration-150 ${
                      selected
                        ? 'bg-amber-500/12 shadow-[inset_3px_0_0_#F59E0B]'
                        : 'hover:bg-white/[0.03]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <span className="rounded-md border border-emerald-500/35 bg-emerald-500/12 px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-300">
                          {cap.method}
                        </span>
                        <span className="font-mono text-xs font-medium text-slate-100">
                          /{cap.channel}
                        </span>
                        <ProviderBadge provider={cap.detectedProvider} />
                      </div>
                      <span className="font-mono text-[10px] tabular-nums text-slate-400">
                        {formatRelativeTime(cap.receivedAt)}
                      </span>
                    </div>

                    <div className="mt-1.5 flex items-center justify-between font-mono text-[10px] text-slate-400">
                      <span className="truncate">{cap.contentType ?? 'raw'}</span>
                      <span className="tabular-nums">
                        {formatBytes(cap.byteLength)} · {formatClockTime(cap.receivedAt)}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </section>

        {/* Right Detail Wire Inspector */}
        <section
          aria-label="Captured Webhook Inspector"
          className="ha-surface-panel overflow-hidden lg:col-span-7"
        >
          {detailLoading ? (
            <div className="flex items-center justify-center gap-2 py-20 text-xs text-slate-300">
              <Loader2 className="h-4 w-4 animate-spin text-amber-400" />
              Loading raw wire capture...
            </div>
          ) : !captureDetail ? (
            <div className="px-6 py-20 text-center text-xs text-slate-400">
              Select a captured webhook on the left to inspect its exact raw wire
              headers &amp; body or promote it into a 6-pillar Chaos Campaign.
            </div>
          ) : (
            <div className="ha-fade-up flex flex-col">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.065] bg-gradient-to-r from-[#161F31] to-[#101725] px-4 py-3.5">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded-md border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-200">
                      {captureDetail.method}
                    </span>
                    <code className="font-mono text-xs font-medium text-slate-100">
                      {captureDetail.path}
                    </code>
                    <ProviderBadge provider={captureDetail.detectedProvider} />
                  </div>
                  <div className="font-mono text-[10px] tabular-nums text-slate-400">
                    id: {captureDetail.id} · {formatBytes(captureDetail.byteLength)} ·{' '}
                    {captureDetail.receivedAt}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={promoting}
                    onClick={() => void handlePromote(captureDetail)}
                    className="ha-btn-forge inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold active:scale-[0.985] disabled:opacity-50"
                  >
                    {promoting ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Flame className="h-3.5 w-3.5" />
                    )}
                    Promote to Chaos Campaign
                  </button>

                  <button
                    type="button"
                    onClick={() => void handleDelete(captureDetail.id)}
                    aria-label="Delete captured webhook"
                    className="ha-radius-control border border-[#28364E] bg-[#151D2D] p-1.5 text-slate-300 ha-specular-top transition-colors hover:border-rose-500/50 hover:bg-rose-500/15 hover:text-rose-200"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              <div className="space-y-4 p-4">
                {/* Wire Headers (Strictly Escaped React Text) */}
                <div>
                  <h3 className="mb-2 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    Captured Wire Headers ({Object.keys(captureDetail.headers).length})
                  </h3>
                  <div
                    data-testid="inbox-detail-headers"
                    className="ha-well max-h-48 divide-y divide-white/[0.05] overflow-auto"
                  >
                    {Object.entries(captureDetail.headers).map(([k, v]) => (
                      <div
                        key={k}
                        className="grid grid-cols-12 gap-2 px-3 py-2 font-mono text-[11px]"
                      >
                        <span className="col-span-4 truncate text-slate-400">{k}</span>
                        <span
                          className={`col-span-8 break-all ${
                            v === '[REDACTED]' ? 'text-amber-300' : 'text-slate-100'
                          }`}
                        >
                          {v}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Raw Body (Strictly Escaped React Text — Zero HTML Injection) */}
                <div>
                  <div className="mb-2 flex items-center justify-between">
                    <h3 className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      Raw Wire Body (Plain Text — Untrusted Input Escaped)
                    </h3>
                    <button
                      type="button"
                      onClick={() => setPrettyBody((p) => !p)}
                      className="ha-radius-control border border-[#28364E] bg-[#151D2D] px-2.5 py-0.5 font-mono text-[10px] font-medium text-slate-200 ha-specular-top hover:border-[#3A4D6D] hover:text-white"
                    >
                      {prettyBody ? 'Raw Bytes' : 'Format JSON'}
                    </button>
                  </div>
                  <pre
                    data-testid="inbox-detail-body"
                    className="ha-well max-h-72 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-slate-100 whitespace-pre-wrap break-all"
                  >
                    {bodyText || '<empty body>'}
                  </pre>
                </div>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
