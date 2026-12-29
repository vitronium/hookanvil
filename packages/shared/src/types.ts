// =============================================================================
// Hookanvil — Canonical Shared Type Contracts (@hookanvil/shared)
// Zero runtime dependencies. Single source of truth for Engine & Web UI.
// =============================================================================

export type ProviderId =
  | 'stripe'
  | 'github'
  | 'shopify'
  | 'slack'
  | 'standard-webhooks'
  | 'linear'
  | 'custom';

export type SignatureEncoding = 'hex' | 'base64';

export interface ProviderSpec {
  id: ProviderId;
  name: string;
  signatureHeader: string;
  timestampHeader: string | null;
  deliveryIdHeader: string | null;
  encoding: SignatureEncoding;
  algorithm: 'HMAC-SHA256';
  canonicalFormat: string;
  headerFormat: string;
  dualSecretFormat: string;
  supportsSignedTimestamp: boolean;
  supportsSignedDeliveryId: boolean;
  defaultReplayWindowSec: number;
  recommendedAckTimeoutMs: number;
  description: string;
}

export interface CustomSignerOptions {
  signatureHeader?: string;
  timestampHeader?: string;
  deliveryIdHeader?: string;
  signaturePrefix?: string;
  encoding?: SignatureEncoding;
  includeTimestampInPayload?: boolean;
}

export type SignatureMode = 'primary' | 'secondary' | 'dual' | 'wrong' | 'none';

export interface SignatureMeta {
  provider: ProviderId;
  algorithm: 'HMAC-SHA256';
  encoding: SignatureEncoding;
  headerName: string;
  headerValue: string | null;
  timestampSec: number | null;
  canonicalPreview: string;
  canonicalByteLength: number;
  signedWith: SignatureMode;
  mutatedAfterSign: boolean;
  secretFingerprint: string | null;
  notes?: string;
}

// -----------------------------------------------------------------------------
// Pillars, Scenarios & Invariants
// -----------------------------------------------------------------------------

export type PillarId =
  | 'P1_CRYPTO'
  | 'P2_CONCURRENCY'
  | 'P3_CAUSAL_ORDER'
  | 'P4_TIMEOUT_RETRY'
  | 'P5_SCHEMA_DRIFT'
  | 'P6_STATE_INVARIANTS';

export interface PillarSpec {
  id: PillarId;
  code: string;
  name: string;
  shortName: string;
  weight: number;
  description: string;
}

export type ScenarioId =
  | 'stripe-checkout'
  | 'github-pr'
  | 'ecommerce-order'
  | 'slack-events'
  | 'standard-invoice'
  | 'custom-replay';

export interface CausalLifecycleStep {
  seq: number;
  eventType: string;
  targetState: string;
  description: string;
}

export interface ScenarioSpec {
  id: ScenarioId;
  name: string;
  defaultProvider: ProviderId;
  description: string;
  lifecycleSteps: CausalLifecycleStep[];
  terminalState: string;
}

export type InvariantId =
  | 'INV-CRYPTO-01'
  | 'INV-CRYPTO-02'
  | 'INV-CRYPTO-03'
  | 'INV-CRYPTO-04'
  | 'INV-CRYPTO-05'
  | 'INV-CRYPTO-06'
  | 'INV-CRYPTO-07'
  | 'INV-CONC-01'
  | 'INV-CONC-02'
  | 'INV-ORDER-01'
  | 'INV-ORDER-02'
  | 'INV-RETRY-01'
  | 'INV-RETRY-02'
  | 'INV-DRIFT-01'
  | 'INV-DRIFT-02'
  | 'INV-STATE-01'
  | 'INV-STATE-02'
  | 'INV-STATE-03';

export type InvariantStatus = 'pass' | 'fail' | 'warn' | 'skip';
export type PillarStatus = 'pass' | 'fail' | 'warn' | 'skip';

export interface InvariantDefinition {
  id: InvariantId;
  pillarId: PillarId;
  title: string;
  description: string;
  remediation: string;
}

export interface InvariantResult {
  id: string;
  runId: string;
  pillarId: PillarId;
  invariantId: InvariantId;
  title: string;
  status: InvariantStatus;
  expected: string;
  actual: string;
  remediation: string | null;
  relatedDeliveryIds: string[];
}

export interface PillarResult {
  id: string;
  runId: string;
  pillarId: PillarId;
  status: PillarStatus;
  score: number;
  passedCount: number;
  failedCount: number;
  warnCount: number;
  skipCount: number;
  summary: string;
}

// -----------------------------------------------------------------------------
// Probes & Deliveries
// -----------------------------------------------------------------------------

export type ProbeKind =
  | 'baseline_valid'
  | 'crypto_missing_sig'
  | 'crypto_wrong_secret'
  | 'crypto_tampered_body'
  | 'crypto_raw_body_whitespace'
  | 'crypto_expired_timestamp'
  | 'crypto_dual_secret_rotation'
  | 'crypto_unsigned_header_spoof_orig'
  | 'crypto_unsigned_header_spoof_replay'
  | 'concurrency_burst'
  | 'causal_out_of_order'
  | 'retry_ack_budget'
  | 'retry_dropped_response'
  | 'retry_backoff_attempt'
  | 'drift_unknown_fields'
  | 'drift_unicode_nulls'
  | 'drift_invalid_json'
  | 'drift_wrong_content_type'
  | 'drift_type_mismatch';

export interface DeliveryRecord {
  id: string;
  runId: string;
  pillarId: PillarId;
  probeKind: ProbeKind;
  probeLabel: string;
  sequenceIndex: number;
  eventId: string;
  eventType: string;
  causalEntityId: string | null;
  causalSeq: number | null;
  expectedCausalSeq: number | null;
  isOutOfOrder: boolean;
  burstGroupId: string | null;
  retryChainId: string | null;
  retryAttempt: number;
  abortedMidResponse: boolean;
  startedOffsetUs: number;
  launchSkewUs: number | null;
  latencyUs: number;
  statusCode: number | null;
  networkError: string | null;
  requestMethod: string;
  requestUrl: string;
  requestHeaders: Record<string, string>;
  requestBodyRaw: string;
  responseHeaders: Record<string, string> | null;
  responseBodyRaw: string | null;
  signatureMeta: SignatureMeta;
  createdAt: string;
}

// -----------------------------------------------------------------------------
// Built-in Reference Sandboxes & State-Probe Contract
// -----------------------------------------------------------------------------

export type SandboxMode = 'vulnerable' | 'hardened' | 'fault';

export type FaultBugId =
  | 'missing-sig-check'
  | 'raw-body-reserialize'
  | 'no-replay-window'
  | 'no-secret-rotation'
  | 'toctou-race'
  | 'naive-order-overwrite'
  | 'slow-sync-ack'
  | 'schema-drift-500';

export interface FaultBugSpec {
  id: FaultBugId;
  name: string;
  description: string;
  expectedPrimaryInvariants: InvariantId[];
  expectedFailingPillars: PillarId[];
}

export interface EntityTransition {
  eventId: string;
  eventType: string;
  seq: number;
  state: string;
  appliedAt: string;
  regressed: boolean;
}

export interface EntityStateRecord {
  entityId: string;
  currentState: string;
  lastSeq: number;
  transitions: EntityTransition[];
}

export interface StateProbeSnapshot {
  totalAcceptedRequests: number;
  totalRejectedRequests: number;
  uniqueProcessedEventIds: string[];
  sideEffectsByEventId: Record<string, number>;
  duplicateSideEffectCount: number;
  rejectedWithSideEffectIds: string[];
  entities: Record<string, EntityStateRecord>;
}

export interface SandboxResetRequest {
  primarySecret?: string;
  secondarySecret?: string;
  slowDelayMs?: number;
}

export interface SandboxResetResponse {
  reset: true;
  sandbox: SandboxMode;
  bugId?: FaultBugId;
}

// -----------------------------------------------------------------------------
// Campaign Runs
// -----------------------------------------------------------------------------

export type RunStatus = 'queued' | 'running' | 'completed' | 'failed';
export type RunVerdict = 'PASS' | 'FAIL' | 'ERROR';

export interface CreateRunRequest {
  provider: ProviderId;
  scenarioId: ScenarioId;
  targetUrl: string;
  stateProbeUrl?: string | null;
  sandboxResetUrl?: string | null;
  secret: string;
  secondarySecret?: string | null;
  seed?: number;
  concurrency?: number;
  ackTimeoutMs?: number;
  replayWindowSec?: number;
  enabledPillars?: PillarId[];
  customPayload?: Record<string, unknown> | string | null;
  customSigner?: CustomSignerOptions | null;
  sourceCaptureId?: string | null;
  label?: string | null;
}

export interface SanitizedRunConfig {
  provider: ProviderId;
  scenarioId: ScenarioId;
  targetUrl: string;
  stateProbeUrl: string | null;
  sandboxResetUrl: string | null;
  seed: number;
  concurrency: number;
  ackTimeoutMs: number;
  replayWindowSec: number;
  enabledPillars: PillarId[];
  hasSecondarySecret: boolean;
  secretPrefix: string;
  secretFingerprint: string;
  customSigner: CustomSignerOptions | null;
  sourceCaptureId: string | null;
  label: string | null;
}

export interface CreateRunResponse {
  runId: string;
  status: RunStatus;
  seed: number;
  createdAt: string;
}

export interface RunMetrics {
  p50LatencyMs: number;
  p95LatencyMs: number;
  p99LatencyMs: number;
  maxLatencyMs: number;
  maxBurstSkewUs: number | null;
  p95BurstSkewUs: number | null;
  totalDeliveries: number;
  duplicateSideEffects: number | null;
}

export interface RunSummary {
  id: string;
  label: string | null;
  status: RunStatus;
  verdict: RunVerdict | null;
  score: number | null;
  provider: ProviderId;
  scenarioId: ScenarioId;
  targetUrl: string;
  stateProbeUrl: string | null;
  seed: number;
  secretPrefix: string;
  secretFingerprint: string;
  hasSecondarySecret: boolean;
  sourceCaptureId: string | null;
  totalDeliveries: number;
  passedInvariants: number;
  failedInvariants: number;
  warnInvariants: number;
  p50LatencyMs: number | null;
  p95LatencyMs: number | null;
  duplicateSideEffects: number | null;
  durationMs: number | null;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
}

export interface RunDetail {
  run: RunSummary & {
    config: SanitizedRunConfig;
    error: { code: string; message: string } | null;
  };
  pillars: PillarResult[];
  invariants: InvariantResult[];
  deliveries: DeliveryRecord[];
  stateProbeSnapshot: StateProbeSnapshot | null;
  metrics: RunMetrics | null;
}

export interface ListRunsResponse {
  runs: RunSummary[];
  total: number;
}

// -----------------------------------------------------------------------------
// SSE Telemetry Events
// -----------------------------------------------------------------------------

export type SseEventType =
  | 'run.started'
  | 'delivery.completed'
  | 'pillar.scored'
  | 'run.completed'
  | 'run.failed';

export interface SseRunStartedEvent {
  runId: string;
  seed: number;
  provider: ProviderId;
  scenarioId: ScenarioId;
  targetUrl: string;
  totalPlannedDeliveries: number;
  startedAt: string;
}

export interface SseDeliveryCompletedEvent {
  runId: string;
  completedCount: number;
  totalPlannedDeliveries: number;
  delivery: DeliveryRecord;
}

export interface SsePillarScoredEvent {
  runId: string;
  pillar: PillarResult;
  invariants: InvariantResult[];
}

export interface SseRunCompletedEvent {
  runId: string;
  status: 'completed';
  verdict: RunVerdict;
  score: number;
  durationMs: number;
  finishedAt: string;
}

export interface SseRunFailedEvent {
  runId: string;
  status: 'failed';
  error: {
    code: string;
    message: string;
  };
  finishedAt: string;
}

export interface SseEventPayloadMap {
  'run.started': SseRunStartedEvent;
  'delivery.completed': SseDeliveryCompletedEvent;
  'pillar.scored': SsePillarScoredEvent;
  'run.completed': SseRunCompletedEvent;
  'run.failed': SseRunFailedEvent;
}

// -----------------------------------------------------------------------------
// Run-vs-Run Regression Diff
// -----------------------------------------------------------------------------

export type InvariantTransition =
  | 'FIXED'
  | 'REGRESSED'
  | 'UNCHANGED_PASS'
  | 'UNCHANGED_FAIL'
  | 'CHANGED';

export interface PillarDiff {
  pillarId: PillarId;
  name: string;
  baseStatus: PillarStatus | null;
  headStatus: PillarStatus | null;
  baseScore: number | null;
  headScore: number | null;
  scoreDelta: number;
}

export interface InvariantDiff {
  invariantId: InvariantId;
  pillarId: PillarId;
  title: string;
  baseStatus: InvariantStatus | null;
  headStatus: InvariantStatus | null;
  transition: InvariantTransition;
  baseActual: string | null;
  headActual: string | null;
}

export interface RunDiffResponse {
  base: RunSummary;
  head: RunSummary;
  deltas: {
    scoreDelta: number;
    p50LatencyDeltaMs: number | null;
    p95LatencyDeltaMs: number | null;
    duplicateSideEffectsDelta: number | null;
    failedInvariantsDelta: number;
  };
  pillarDiffs: PillarDiff[];
  invariantDiffs: InvariantDiff[];
}

// -----------------------------------------------------------------------------
// Live Capture-to-Chaos Inbox
// -----------------------------------------------------------------------------

export interface InboxIngestResponse {
  captured: true;
  captureId: string;
  channel: string;
  receivedAt: string;
  detectedProvider: ProviderId | null;
  byteLength: number;
}

export interface InboxChannelSummary {
  channel: string;
  count: number;
  latestReceivedAt: string;
}

export interface InboxCaptureSummary {
  id: string;
  channel: string;
  method: string;
  path: string;
  byteLength: number;
  contentType: string | null;
  detectedProvider: ProviderId | null;
  receivedAt: string;
}

export interface InboxCaptureDetail extends InboxCaptureSummary {
  query: Record<string, string>;
  headers: Record<string, string>;
  rawBody: string;
  parsedJson: unknown | null;
  sourceIp: string | null;
}

export interface ListInboxResponse {
  channels: InboxChannelSummary[];
  captures: InboxCaptureSummary[];
  total: number;
}

export interface PromoteCaptureRequest {
  targetUrl?: string;
  provider?: ProviderId;
}

export interface PromoteCaptureResponse {
  captureId: string;
  suggestedConfig: Omit<CreateRunRequest, 'secret'> & {
    secretPlaceholder: string;
  };
}

// -----------------------------------------------------------------------------
// Exports, Health & Error Envelope
// -----------------------------------------------------------------------------

export interface CurlReproducerResponse {
  runId: string;
  deliveryId: string;
  command: string;
  notes: string[];
}

export type ApiErrorCode =
  | 'VALIDATION_ERROR'
  | 'SSRF_BLOCKED'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'PAYLOAD_TOO_LARGE'
  | 'INTERNAL_ERROR';

export interface ApiErrorEnvelope {
  error: {
    code: ApiErrorCode;
    message: string;
    details?: Record<string, unknown>;
  };
}

export interface HealthResponse {
  status: 'ok';
  version: string;
  uptimeMs: number;
  sqlite: {
    ok: boolean;
    mode: string;
    path: string;
  };
  allowRemoteTargets: boolean;
  activeRuns: number;
  sandboxDefaults: {
    primarySecret: string;
    secondarySecret: string;
  };
}

// -----------------------------------------------------------------------------
// Benchmarks & CLI
// -----------------------------------------------------------------------------

export type BenchSuiteId = 'all' | 'skew' | 'throughput' | 'campaign' | 'accuracy';

export interface BurstSkewLevelResult {
  concurrency: number;
  iterations: number;
  p50SkewUs: number;
  p95SkewUs: number;
  p99SkewUs: number;
  maxSkewUs: number;
}

export interface BurstSkewBenchResult {
  levels: BurstSkewLevelResult[];
}

export interface ThroughputSizeResult {
  payloadBytes: number;
  signingOpsPerSec: number;
  signedDeliveriesPerSec: number;
  p50DeliveryMs: number;
  p95DeliveryMs: number;
}

export interface ThroughputBenchResult {
  results: ThroughputSizeResult[];
}

export interface CampaignOverheadBenchResult {
  provider: ProviderId;
  scenarioId: ScenarioId;
  totalDeliveries: number;
  wallClockMs: number;
  sqlitePersistMs: number;
  perDeliveryPersistUs: number;
}

export interface AccuracyMatrixEntry {
  target: 'hardened' | FaultBugId;
  verdict: RunVerdict;
  expectedFailingPillars: PillarId[];
  actualFailingPillars: PillarId[];
  expectedPrimaryInvariants: InvariantId[];
  actualFailingInvariants: InvariantId[];
  matched: boolean;
  falsePositives: PillarId[];
  missedFaults: InvariantId[];
}

export interface AccuracyBenchResult {
  totalTargets: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
  allMatched: boolean;
  matrix: AccuracyMatrixEntry[];
}

export interface BenchmarkReport {
  version: string;
  nodeVersion: string;
  seed: number;
  generatedAt: string;
  skew?: BurstSkewBenchResult;
  throughput?: ThroughputBenchResult;
  campaign?: CampaignOverheadBenchResult;
  accuracy?: AccuracyBenchResult;
}

export const CLI_EXIT_CODES = {
  PASS: 0,
  INVARIANT_FAILURE: 1,
  CONFIG_OR_RUNTIME_ERROR: 2,
} as const;

export type CliExitCode = (typeof CLI_EXIT_CODES)[keyof typeof CLI_EXIT_CODES];
