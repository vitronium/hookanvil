import type {
  ApiErrorCode,
  ApiErrorEnvelope,
  CreateRunRequest,
  CreateRunResponse,
  CurlReproducerResponse,
  HealthResponse,
  InboxCaptureDetail,
  InboxIngestResponse,
  ListInboxResponse,
  ListRunsResponse,
  PromoteCaptureRequest,
  PromoteCaptureResponse,
  ProviderSpec,
  RunDetail,
  RunDiffResponse,
  ScenarioSpec,
  SseDeliveryCompletedEvent,
  SsePillarScoredEvent,
  SseRunCompletedEvent,
  SseRunFailedEvent,
  SseRunStartedEvent,
} from '@hookanvil/shared';

export class ApiError extends Error {
  readonly status: number;
  readonly code: ApiErrorCode | string;
  readonly details?: Record<string, unknown>;

  constructor(
    status: number,
    code: ApiErrorCode | string,
    message: string,
    details?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set('Accept', 'application/json');
  if (init?.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const response = await fetch(url, {
    ...init,
    headers,
  });

  const contentType = response.headers.get('content-type') ?? '';
  let parsed: unknown = null;
  if (contentType.includes('application/json')) {
    try {
      parsed = await response.json();
    } catch {
      parsed = null;
    }
  } else {
    const text = await response.text();
    parsed = text ? { message: text } : null;
  }

  if (!response.ok) {
    const envelope = parsed as Partial<ApiErrorEnvelope> | null;
    if (envelope && typeof envelope === 'object' && envelope.error) {
      if (typeof envelope.error === 'string') {
        throw new ApiError(response.status, envelope.error, envelope.error);
      }
      throw new ApiError(
        response.status,
        envelope.error.code ?? 'INTERNAL_ERROR',
        envelope.error.message ?? `HTTP ${response.status}`,
        envelope.error.details
      );
    }
    throw new ApiError(
      response.status,
      'INTERNAL_ERROR',
      `Request failed with HTTP ${response.status}`
    );
  }

  return parsed as T;
}

export async function getHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/api/health');
}

export async function getProviders(): Promise<ProviderSpec[]> {
  const res = await requestJson<{ providers: ProviderSpec[] }>('/api/providers');
  return res.providers;
}

export async function getScenarios(): Promise<ScenarioSpec[]> {
  const res = await requestJson<{ scenarios: ScenarioSpec[] }>('/api/scenarios');
  return res.scenarios;
}

export async function listRuns(params?: {
  limit?: number;
  offset?: number;
  provider?: string;
  status?: string;
}): Promise<ListRunsResponse> {
  const query = new URLSearchParams();
  if (params?.limit !== undefined) query.set('limit', String(params.limit));
  if (params?.offset !== undefined) query.set('offset', String(params.offset));
  if (params?.provider) query.set('provider', params.provider);
  if (params?.status) query.set('status', params.status);
  const qs = query.toString();
  return requestJson<ListRunsResponse>(`/api/runs${qs ? `?${qs}` : ''}`);
}

export async function createRun(body: CreateRunRequest): Promise<CreateRunResponse> {
  return requestJson<CreateRunResponse>('/api/runs', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export async function getRunDetail(runId: string): Promise<RunDetail> {
  return requestJson<RunDetail>(`/api/runs/${encodeURIComponent(runId)}`);
}

export async function deleteRun(
  runId: string
): Promise<{ deleted: true; runId: string }> {
  return requestJson<{ deleted: true; runId: string }>(
    `/api/runs/${encodeURIComponent(runId)}`,
    { method: 'DELETE' }
  );
}

export async function getCurlReproducer(
  runId: string,
  deliveryId: string
): Promise<CurlReproducerResponse> {
  return requestJson<CurlReproducerResponse>(
    `/api/runs/${encodeURIComponent(runId)}/curl/${encodeURIComponent(deliveryId)}?includeSecretPlaceholder=true`
  );
}

export function getJunitExportUrl(runId: string): string {
  return `/api/runs/${encodeURIComponent(runId)}/junit`;
}

export async function getRunDiff(
  baseId: string,
  headId: string
): Promise<RunDiffResponse> {
  const query = new URLSearchParams({ base: baseId, head: headId });
  return requestJson<RunDiffResponse>(`/api/diff?${query.toString()}`);
}

export async function listInbox(params?: {
  channel?: string;
  limit?: number;
}): Promise<ListInboxResponse> {
  const query = new URLSearchParams();
  if (params?.channel) query.set('channel', params.channel);
  if (params?.limit !== undefined) query.set('limit', String(params.limit));
  const qs = query.toString();
  return requestJson<ListInboxResponse>(`/api/inbox${qs ? `?${qs}` : ''}`);
}

export async function getInboxCapture(
  captureId: string
): Promise<InboxCaptureDetail> {
  const res = await requestJson<{ capture: InboxCaptureDetail }>(
    `/api/inbox/${encodeURIComponent(captureId)}`
  );
  return res.capture;
}

export async function deleteInboxCapture(
  captureId: string
): Promise<{ deleted: true; captureId: string }> {
  return requestJson<{ deleted: true; captureId: string }>(
    `/api/inbox/${encodeURIComponent(captureId)}`,
    { method: 'DELETE' }
  );
}

export async function promoteInboxCapture(
  captureId: string,
  body?: PromoteCaptureRequest
): Promise<PromoteCaptureResponse> {
  return requestJson<PromoteCaptureResponse>(
    `/api/inbox/${encodeURIComponent(captureId)}/promote`,
    {
      method: 'POST',
      body: JSON.stringify(body ?? {}),
    }
  );
}

export async function sendSampleInboxWebhook(
  channel: string,
  rawBody: string,
  headers: Record<string, string>
): Promise<InboxIngestResponse> {
  return requestJson<InboxIngestResponse>(
    `/inbox/${encodeURIComponent(channel)}`,
    {
      method: 'POST',
      headers,
      body: rawBody,
    }
  );
}

export interface RunStreamHandlers {
  onStarted?: (event: SseRunStartedEvent) => void;
  onDeliveryCompleted?: (event: SseDeliveryCompletedEvent) => void;
  onPillarScored?: (event: SsePillarScoredEvent) => void;
  onCompleted?: (event: SseRunCompletedEvent) => void;
  onFailed?: (event: SseRunFailedEvent) => void;
  onError?: () => void;
}

export function subscribeRunStream(
  runId: string,
  handlers: RunStreamHandlers
): () => void {
  if (typeof EventSource === 'undefined') {
    handlers.onError?.();
    return () => {};
  }

  const es = new EventSource(`/api/runs/${encodeURIComponent(runId)}/stream`);
  let closed = false;

  const close = () => {
    if (!closed) {
      closed = true;
      es.close();
    }
  };

  const safeParse = <T,>(raw: string): T | null => {
    try {
      return JSON.parse(raw) as T;
    } catch {
      return null;
    }
  };

  es.addEventListener('run.started', (ev: Event) => {
    const data = safeParse<SseRunStartedEvent>((ev as MessageEvent<string>).data);
    if (data) handlers.onStarted?.(data);
  });

  es.addEventListener('delivery.completed', (ev: Event) => {
    const data = safeParse<SseDeliveryCompletedEvent>(
      (ev as MessageEvent<string>).data
    );
    if (data) handlers.onDeliveryCompleted?.(data);
  });

  es.addEventListener('pillar.scored', (ev: Event) => {
    const data = safeParse<SsePillarScoredEvent>((ev as MessageEvent<string>).data);
    if (data) handlers.onPillarScored?.(data);
  });

  es.addEventListener('run.completed', (ev: Event) => {
    const data = safeParse<SseRunCompletedEvent>((ev as MessageEvent<string>).data);
    if (data) handlers.onCompleted?.(data);
    close();
  });

  es.addEventListener('run.failed', (ev: Event) => {
    const data = safeParse<SseRunFailedEvent>((ev as MessageEvent<string>).data);
    if (data) handlers.onFailed?.(data);
    close();
  });

  es.onerror = () => {
    if (!closed) {
      handlers.onError?.();
    }
  };

  return close;
}
