import type {
  FaultBugId,
  FaultBugSpec,
  InvariantDefinition,
  InvariantId,
  PillarId,
  PillarSpec,
  ProviderId,
  ProviderSpec,
  ScenarioId,
  ScenarioSpec,
} from './types.js';

export const HOOKANVIL_VERSION = '1.0.0';

export const DEFAULT_SERVER_HOST = '127.0.0.1';
export const DEFAULT_SERVER_PORT = 4040;
export const DEFAULT_DB_PATH = './data/hookanvil.db';

export const DEFAULT_SEED = 42;
export const DEFAULT_CONCURRENCY = 10;
export const MIN_CONCURRENCY = 2;
export const MAX_CONCURRENCY = 100;

export const DEFAULT_ACK_TIMEOUT_MS = 1500;
export const MIN_ACK_TIMEOUT_MS = 100;
export const MAX_ACK_TIMEOUT_MS = 30000;

export const MAX_INBOX_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB
export const SANDBOX_DEFAULT_SLOW_DELAY_MS = 1800;

// Non-production deterministic secrets for built-in local reference sandboxes only.
export const SANDBOX_DEFAULT_PRIMARY_SECRET = 'whsec_hookanvil_sandbox_primary_v1';
export const SANDBOX_DEFAULT_SECONDARY_SECRET = 'whsec_hookanvil_sandbox_secondary_v1';

// -----------------------------------------------------------------------------
// Provider Specifications (7 Providers)
// -----------------------------------------------------------------------------

export const ALL_PROVIDER_IDS: readonly ProviderId[] = [
  'stripe',
  'github',
  'shopify',
  'slack',
  'standard-webhooks',
  'linear',
  'custom',
] as const;

export const PROVIDER_SPECS: readonly ProviderSpec[] = [
  {
    id: 'stripe',
    name: 'Stripe',
    signatureHeader: 'Stripe-Signature',
    timestampHeader: null,
    deliveryIdHeader: 'X-Stripe-Delivery-Id',
    encoding: 'hex',
    algorithm: 'HMAC-SHA256',
    canonicalFormat: '${timestamp}.${rawBody}',
    headerFormat: 't=${timestamp},v1=${hex}',
    dualSecretFormat: 't=${timestamp},v1=${hexPrimary},v1=${hexSecondary}',
    supportsSignedTimestamp: true,
    supportsSignedDeliveryId: false,
    defaultReplayWindowSec: 300,
    recommendedAckTimeoutMs: 5000,
    description: 'Stripe webhook signature with embedded Unix timestamp and multi-v1 rotation support.',
  },
  {
    id: 'github',
    name: 'GitHub',
    signatureHeader: 'X-Hub-Signature-256',
    timestampHeader: 'X-Hookanvil-Timestamp',
    deliveryIdHeader: 'X-GitHub-Delivery',
    encoding: 'hex',
    algorithm: 'HMAC-SHA256',
    canonicalFormat: '${rawBody}',
    headerFormat: 'sha256=${hex}',
    dualSecretFormat: 'sha256=${hexSecondary}',
    supportsSignedTimestamp: false,
    supportsSignedDeliveryId: false,
    defaultReplayWindowSec: 300,
    recommendedAckTimeoutMs: 10000,
    description: 'GitHub raw-body SHA-256 HMAC with unsigned X-GitHub-Delivery header.',
  },
  {
    id: 'shopify',
    name: 'Shopify',
    signatureHeader: 'X-Shopify-Hmac-Sha256',
    timestampHeader: 'X-Shopify-Triggered-At',
    deliveryIdHeader: 'X-Shopify-Webhook-Id',
    encoding: 'base64',
    algorithm: 'HMAC-SHA256',
    canonicalFormat: '${rawBody}',
    headerFormat: '${base64}',
    dualSecretFormat: '${base64Secondary}',
    supportsSignedTimestamp: false,
    supportsSignedDeliveryId: false,
    defaultReplayWindowSec: 300,
    recommendedAckTimeoutMs: 5000,
    description: 'Shopify Base64-encoded raw-body HMAC-SHA256 signature.',
  },
  {
    id: 'slack',
    name: 'Slack',
    signatureHeader: 'X-Slack-Signature',
    timestampHeader: 'X-Slack-Request-Timestamp',
    deliveryIdHeader: 'X-Slack-Delivery-Id',
    encoding: 'hex',
    algorithm: 'HMAC-SHA256',
    canonicalFormat: 'v0:${timestamp}:${rawBody}',
    headerFormat: 'v0=${hex}',
    dualSecretFormat: 'v0=${hexSecondary}',
    supportsSignedTimestamp: true,
    supportsSignedDeliveryId: false,
    defaultReplayWindowSec: 300,
    recommendedAckTimeoutMs: 3000,
    description: 'Slack v0 signature binding Unix timestamp and raw payload with strict 3s ACK budget.',
  },
  {
    id: 'standard-webhooks',
    name: 'Standard Webhooks / Svix',
    signatureHeader: 'webhook-signature',
    timestampHeader: 'webhook-timestamp',
    deliveryIdHeader: 'webhook-id',
    encoding: 'base64',
    algorithm: 'HMAC-SHA256',
    canonicalFormat: '${webhookId}.${timestamp}.${rawBody}',
    headerFormat: 'v1,${base64}',
    dualSecretFormat: 'v1,${base64Primary} v1,${base64Secondary}',
    supportsSignedTimestamp: true,
    supportsSignedDeliveryId: true,
    defaultReplayWindowSec: 300,
    recommendedAckTimeoutMs: 5000,
    description: 'Standard Webhooks / Svix spec signing webhook-id, timestamp, and body with space-delimited dual rotation.',
  },
  {
    id: 'linear',
    name: 'Linear',
    signatureHeader: 'Linear-Signature',
    timestampHeader: null,
    deliveryIdHeader: 'Linear-Delivery',
    encoding: 'hex',
    algorithm: 'HMAC-SHA256',
    canonicalFormat: '${rawBody}',
    headerFormat: '${hex}',
    dualSecretFormat: '${hexSecondary}',
    supportsSignedTimestamp: true,
    supportsSignedDeliveryId: false,
    defaultReplayWindowSec: 60,
    recommendedAckTimeoutMs: 5000,
    description: 'Linear raw-body hex HMAC with JSON body webhookTimestamp (60s freshness window).',
  },
  {
    id: 'custom',
    name: 'Custom HMAC-SHA256',
    signatureHeader: 'X-Webhook-Signature',
    timestampHeader: 'X-Webhook-Timestamp',
    deliveryIdHeader: 'X-Webhook-Id',
    encoding: 'hex',
    algorithm: 'HMAC-SHA256',
    canonicalFormat: '${timestamp}.${rawBody}',
    headerFormat: 'sha256=${hex}',
    dualSecretFormat: 'sha256=${hexPrimary},sha256=${hexSecondary}',
    supportsSignedTimestamp: true,
    supportsSignedDeliveryId: false,
    defaultReplayWindowSec: 300,
    recommendedAckTimeoutMs: 5000,
    description: 'Configurable HMAC-SHA256 signer with timestamp binding and dual-secret rotation.',
  },
] as const;

export const PROVIDER_SPECS_BY_ID: Readonly<Record<ProviderId, ProviderSpec>> =
  Object.fromEntries(PROVIDER_SPECS.map((spec) => [spec.id, spec])) as Record<
    ProviderId,
    ProviderSpec
  >;

// -----------------------------------------------------------------------------
// 6 Pillars
// -----------------------------------------------------------------------------

export const ALL_PILLAR_IDS: readonly PillarId[] = [
  'P1_CRYPTO',
  'P2_CONCURRENCY',
  'P3_CAUSAL_ORDER',
  'P4_TIMEOUT_RETRY',
  'P5_SCHEMA_DRIFT',
  'P6_STATE_INVARIANTS',
] as const;

export const PILLAR_SPECS: readonly PillarSpec[] = [
  {
    id: 'P1_CRYPTO',
    code: 'P1',
    name: 'Cryptographic Integrity & Replay Window',
    shortName: 'Crypto & Replay',
    weight: 25,
    description:
      'Verifies strict rejection of missing/invalid/tampered signatures, raw-body whitespace fidelity, timestamp freshness, dual-secret rotation, and unsigned header spoofing.',
  },
  {
    id: 'P2_CONCURRENCY',
    code: 'P2',
    name: 'Barrier-Synced Concurrent Duplicate Storm',
    shortName: 'Concurrency Race',
    weight: 20,
    description:
      'Releases N identical signed deliveries behind a sub-millisecond synchronization barrier to expose TOCTOU idempotency race conditions.',
  },
  {
    id: 'P3_CAUSAL_ORDER',
    code: 'P3',
    name: 'Out-of-Order Causal Lifecycle Permutations',
    shortName: 'Causal Order',
    weight: 15,
    description:
      'Delivers multi-step entity lifecycles in deterministic reversed and swapped order to verify crash resilience and monotonic final state convergence.',
  },
  {
    id: 'P4_TIMEOUT_RETRY',
    code: 'P4',
    name: 'Timeout Budget, Dropped-Response & Retry Storm',
    shortName: 'Timeout & Retry',
    weight: 15,
    description:
      'Enforces provider ACK timeout budgets, aborts client sockets mid-response to test dropped-ACK ambiguity, and replays compressed backoff retries.',
  },
  {
    id: 'P5_SCHEMA_DRIFT',
    code: 'P5',
    name: 'Schema-Drift & Malformed-Payload Fuzzing',
    shortName: 'Schema Drift',
    weight: 10,
    description:
      'Injects unknown extra JSON fields, nulls, Unicode/emoji, type mismatches, invalid JSON, and wrong Content-Types to verify zero unhandled 5xx crash loops.',
  },
  {
    id: 'P6_STATE_INVARIANTS',
    code: 'P6',
    name: 'Side-Effect & State-Probe Invariants',
    shortName: 'State Invariants',
    weight: 15,
    description:
      'Audits target state probe snapshots for exact-once ledger accounting, zero side effects on rejected probes, and monotonic entity state transitions.',
  },
] as const;

export const PILLAR_SPECS_BY_ID: Readonly<Record<PillarId, PillarSpec>> =
  Object.fromEntries(PILLAR_SPECS.map((spec) => [spec.id, spec])) as Record<
    PillarId,
    PillarSpec
  >;

// -----------------------------------------------------------------------------
// Built-In Scenarios (6 Scenarios)
// -----------------------------------------------------------------------------

export const ALL_SCENARIO_IDS: readonly ScenarioId[] = [
  'stripe-checkout',
  'github-pr',
  'ecommerce-order',
  'slack-events',
  'standard-invoice',
  'custom-replay',
] as const;

export const SCENARIO_SPECS: readonly ScenarioSpec[] = [
  {
    id: 'stripe-checkout',
    name: 'Stripe Checkout & Subscription Lifecycle',
    defaultProvider: 'stripe',
    description:
      'Simulates a Stripe payment checkout through invoice settlement and subscription cancellation.',
    lifecycleSteps: [
      {
        seq: 1,
        eventType: 'checkout.session.completed',
        targetState: 'checkout_completed',
        description: 'Customer completes checkout session',
      },
      {
        seq: 2,
        eventType: 'invoice.paid',
        targetState: 'paid',
        description: 'Subscription invoice settles',
      },
      {
        seq: 3,
        eventType: 'customer.subscription.deleted',
        targetState: 'canceled',
        description: 'Subscription is canceled (terminal state)',
      },
    ],
    terminalState: 'canceled',
  },
  {
    id: 'github-pr',
    name: 'GitHub Pull Request Lifecycle',
    defaultProvider: 'github',
    description:
      'Simulates a GitHub pull_request opened, synchronized with commits, and closed.',
    lifecycleSteps: [
      {
        seq: 1,
        eventType: 'pull_request.opened',
        targetState: 'opened',
        description: 'Pull request opened',
      },
      {
        seq: 2,
        eventType: 'pull_request.synchronize',
        targetState: 'synchronized',
        description: 'New commits pushed to PR branch',
      },
      {
        seq: 3,
        eventType: 'pull_request.closed',
        targetState: 'closed',
        description: 'Pull request merged/closed (terminal state)',
      },
    ],
    terminalState: 'closed',
  },
  {
    id: 'ecommerce-order',
    name: 'E-Commerce Order & Refund Lifecycle',
    defaultProvider: 'shopify',
    description:
      'Simulates an e-commerce order creation, payment capture, and full refund.',
    lifecycleSteps: [
      {
        seq: 1,
        eventType: 'orders/create',
        targetState: 'created',
        description: 'Order placed by shopper',
      },
      {
        seq: 2,
        eventType: 'orders/paid',
        targetState: 'paid',
        description: 'Payment captured',
      },
      {
        seq: 3,
        eventType: 'refunds/create',
        targetState: 'refunded',
        description: 'Order refunded (terminal state)',
      },
    ],
    terminalState: 'refunded',
  },
  {
    id: 'slack-events',
    name: 'Slack Event Callback Lifecycle',
    defaultProvider: 'slack',
    description:
      'Simulates Slack message posting, edit update, and deletion callbacks.',
    lifecycleSteps: [
      {
        seq: 1,
        eventType: 'message.created',
        targetState: 'posted',
        description: 'Message posted to channel',
      },
      {
        seq: 2,
        eventType: 'message.changed',
        targetState: 'edited',
        description: 'Message text edited',
      },
      {
        seq: 3,
        eventType: 'message.deleted',
        targetState: 'deleted',
        description: 'Message deleted (terminal state)',
      },
    ],
    terminalState: 'deleted',
  },
  {
    id: 'standard-invoice',
    name: 'Standard Webhooks Invoice Lifecycle',
    defaultProvider: 'standard-webhooks',
    description:
      'Simulates a Standard Webhooks / Svix invoice lifecycle from draft through paid.',
    lifecycleSteps: [
      {
        seq: 1,
        eventType: 'invoice.created',
        targetState: 'draft',
        description: 'Draft invoice created',
      },
      {
        seq: 2,
        eventType: 'invoice.finalized',
        targetState: 'open',
        description: 'Invoice finalized and open for payment',
      },
      {
        seq: 3,
        eventType: 'invoice.paid',
        targetState: 'paid',
        description: 'Invoice paid (terminal state)',
      },
    ],
    terminalState: 'paid',
  },
  {
    id: 'custom-replay',
    name: 'Custom / Captured Inbox Replay',
    defaultProvider: 'custom',
    description:
      'Replays a custom JSON payload or promoted live inbox capture across all enabled chaos pillars.',
    lifecycleSteps: [
      {
        seq: 1,
        eventType: 'custom.created',
        targetState: 'created',
        description: 'Entity created',
      },
      {
        seq: 2,
        eventType: 'custom.updated',
        targetState: 'updated',
        description: 'Entity updated',
      },
      {
        seq: 3,
        eventType: 'custom.completed',
        targetState: 'completed',
        description: 'Entity completed (terminal state)',
      },
    ],
    terminalState: 'completed',
  },
] as const;

export const SCENARIO_SPECS_BY_ID: Readonly<Record<ScenarioId, ScenarioSpec>> =
  Object.fromEntries(SCENARIO_SPECS.map((spec) => [spec.id, spec])) as Record<
    ScenarioId,
    ScenarioSpec
  >;

// -----------------------------------------------------------------------------
// Invariant Catalog (18 Invariants across 6 Pillars)
// -----------------------------------------------------------------------------

export const INVARIANT_DEFINITIONS: readonly InvariantDefinition[] = [
  {
    id: 'INV-CRYPTO-01',
    pillarId: 'P1_CRYPTO',
    title: 'Missing Signature Rejected',
    description: 'Requests omitting the provider signature header must be rejected with HTTP 401 or 403.',
    remediation: 'Require the signature header before parsing or dispatching webhook handlers; return 401 immediately when absent.',
  },
  {
    id: 'INV-CRYPTO-02',
    pillarId: 'P1_CRYPTO',
    title: 'Wrong Secret Rejected',
    description: 'Requests signed with an incorrect secret must be rejected with HTTP 401 or 403.',
    remediation: 'Verify HMAC digests with constant-time comparison (crypto.timingSafeEqual) against configured signing secrets.',
  },
  {
    id: 'INV-CRYPTO-03',
    pillarId: 'P1_CRYPTO',
    title: 'Tampered Payload Rejected',
    description: 'Requests with modified payload bytes after signing must be rejected with HTTP 401 or 403.',
    remediation: 'Compute HMAC strictly over the raw incoming request body bytes prior to any transformation.',
  },
  {
    id: 'INV-CRYPTO-04',
    pillarId: 'P1_CRYPTO',
    title: 'Raw-Body Whitespace Integrity',
    description: 'Validly signed non-canonical JSON (pretty-printed/reordered keys) must be accepted with HTTP 2xx.',
    remediation: 'Do not run JSON.stringify(req.body) to reconstruct the signed payload; capture the raw Buffer before JSON parsing middleware.',
  },
  {
    id: 'INV-CRYPTO-05',
    pillarId: 'P1_CRYPTO',
    title: 'Expired Replay Window Rejected',
    description: 'Requests with timestamps older than the replay window must be rejected with HTTP 401 or 403.',
    remediation: 'Enforce |now - timestamp| <= replayWindowSec (e.g., 300s for Stripe/Slack/Svix, 60s for Linear) alongside HMAC verification.',
  },
  {
    id: 'INV-CRYPTO-06',
    pillarId: 'P1_CRYPTO',
    title: 'Dual-Secret Rotation Supported',
    description: 'Requests signed with an active secondary/rotated secret must be accepted with HTTP 2xx.',
    remediation: 'Validate incoming signatures against every active signing secret (and every v1 tag in multi-signature headers) during key rotation windows.',
  },
  {
    id: 'INV-CRYPTO-07',
    pillarId: 'P1_CRYPTO',
    title: 'Unsigned Header Spoofing Guard',
    description: 'Swapping an unsigned delivery-ID header on a replayed signed payload must not trigger duplicate side effects (and must fail 401/403 when delivery ID is signed, as in Standard Webhooks).',
    remediation: 'Deduplicate on the cryptographically signed payload event ID (e.g., body.id / event_id), never solely on unsigned transport headers.',
  },
  {
    id: 'INV-CONC-01',
    pillarId: 'P2_CONCURRENCY',
    title: 'Concurrent Burst HTTP Stability',
    description: 'Barrier-synchronized concurrent duplicate deliveries must complete cleanly without 5xx errors or dropped connections.',
    remediation: 'Handle unique-constraint conflicts gracefully by catching duplicate key errors and returning HTTP 200 OK.',
  },
  {
    id: 'INV-CONC-02',
    pillarId: 'P2_CONCURRENCY',
    title: 'Atomic Deduplication Under TOCTOU Race',
    description: 'Concurrent identical deliveries must commit exactly one side effect (no SELECT-then-INSERT race).',
    remediation: 'Use an atomic UNIQUE constraint (INSERT ... ON CONFLICT DO NOTHING) or transactional lock keyed by signed event ID.',
  },
  {
    id: 'INV-ORDER-01',
    pillarId: 'P3_CAUSAL_ORDER',
    title: 'Out-of-Order Crash Resilience',
    description: 'Lifecycle events arriving in reversed or swapped order must never trigger HTTP 5xx server crashes.',
    remediation: 'Avoid assuming parent records already exist; use idempotent upserts or state-machine guards instead of throwing unhandled foreign-key exceptions.',
  },
  {
    id: 'INV-ORDER-02',
    pillarId: 'P3_CAUSAL_ORDER',
    title: 'Monotonic Final State Convergence',
    description: 'After out-of-order lifecycle delivery completes, entity state must equal the terminal state without stale overwrites.',
    remediation: 'Track monotonic event sequence/version or timestamps per entity and ignore older state transitions (WHERE seq > current_seq).',
  },
  {
    id: 'INV-RETRY-01',
    pillarId: 'P4_TIMEOUT_RETRY',
    title: 'ACK Latency Within Budget',
    description: 'Valid webhook deliveries must be acknowledged within the configured provider ACK timeout budget.',
    remediation: 'Verify signature, enqueue the raw event durably, and return HTTP 200 immediately; execute downstream work asynchronously.',
  },
  {
    id: 'INV-RETRY-02',
    pillarId: 'P4_TIMEOUT_RETRY',
    title: 'Dropped-Response Retry Recovery',
    description: 'Replaying a signed event after a mid-response socket abort must succeed with 2xx without duplicating side effects.',
    remediation: 'Record event processing atomically in the same transaction as business side effects so post-drop retries short-circuit cleanly.',
  },
  {
    id: 'INV-DRIFT-01',
    pillarId: 'P5_SCHEMA_DRIFT',
    title: 'Forward-Compatible Unknown Fields',
    description: 'Signed payloads containing extra unknown fields, nulls, or Unicode/emoji must be accepted with HTTP 2xx.',
    remediation: 'Parse payloads permissively (ignore unknown fields rather than rejecting strict schemas) to survive upstream provider API additions.',
  },
  {
    id: 'INV-DRIFT-02',
    pillarId: 'P5_SCHEMA_DRIFT',
    title: 'Malformed Payload Graceful Rejection',
    description: 'Malformed JSON, unexpected Content-Type, and type-mismatched payloads must return 4xx/2xx and never 5xx.',
    remediation: 'Wrap JSON parsing and schema validation in explicit error handling returning 400/415/422 instead of uncaught 500s that induce provider retry storms.',
  },
  {
    id: 'INV-STATE-01',
    pillarId: 'P6_STATE_INVARIANTS',
    title: 'Exact-Once Global Ledger',
    description: 'Zero duplicate side effects may be recorded across all valid, concurrent, spoofed, and retried deliveries.',
    remediation: 'Enforce database-level unique idempotency keys across all webhook side-effect commits.',
  },
  {
    id: 'INV-STATE-02',
    pillarId: 'P6_STATE_INVARIANTS',
    title: 'Zero Side Effects on Rejected Probes',
    description: 'No rejected cryptographic probe (missing sig, wrong secret, tampered body, expired timestamp) may commit any side effect.',
    remediation: 'Execute authentication and replay checks strictly before any state mutation or queue insertion.',
  },
  {
    id: 'INV-STATE-03',
    pillarId: 'P6_STATE_INVARIANTS',
    title: 'Entity State Machine Integrity',
    description: 'No tracked entity may undergo a regressed state transition during the campaign.',
    remediation: 'Guard state transitions with monotonic version checks and explicit state-machine transition rules.',
  },
] as const;

export const INVARIANT_DEFINITIONS_BY_ID: Readonly<
  Record<InvariantId, InvariantDefinition>
> = Object.fromEntries(
  INVARIANT_DEFINITIONS.map((def) => [def.id, def])
) as Record<InvariantId, InvariantDefinition>;

// -----------------------------------------------------------------------------
// 8 Isolated Single-Bug Reference Targets (Fault-Detection Accuracy Matrix)
// -----------------------------------------------------------------------------

export const ALL_FAULT_BUG_IDS: readonly FaultBugId[] = [
  'missing-sig-check',
  'raw-body-reserialize',
  'no-replay-window',
  'no-secret-rotation',
  'toctou-race',
  'naive-order-overwrite',
  'slow-sync-ack',
  'schema-drift-500',
] as const;

export const FAULT_BUG_SPECS: readonly FaultBugSpec[] = [
  {
    id: 'missing-sig-check',
    name: 'Missing Signature Verification',
    description: 'Accepts unsigned, wrong-secret, and tampered payloads without HMAC verification.',
    expectedPrimaryInvariants: [
      'INV-CRYPTO-01',
      'INV-CRYPTO-02',
      'INV-CRYPTO-03',
      'INV-STATE-02',
    ],
    expectedFailingPillars: ['P1_CRYPTO', 'P6_STATE_INVARIANTS'],
  },
  {
    id: 'raw-body-reserialize',
    name: 'Raw-Body JSON Re-Serialization Bug',
    description: 'Parses JSON and calls JSON.stringify(parsed) before verifying the HMAC signature.',
    expectedPrimaryInvariants: ['INV-CRYPTO-04'],
    expectedFailingPillars: ['P1_CRYPTO'],
  },
  {
    id: 'no-replay-window',
    name: 'Missing Replay-Window Check',
    description: 'Verifies HMAC properly but ignores stale/expired timestamps.',
    expectedPrimaryInvariants: ['INV-CRYPTO-05'],
    expectedFailingPillars: ['P1_CRYPTO'],
  },
  {
    id: 'no-secret-rotation',
    name: 'Broken Dual-Secret Rotation',
    description: 'Only validates against primarySecret, rejecting valid secondarySecret deliveries.',
    expectedPrimaryInvariants: ['INV-CRYPTO-06'],
    expectedFailingPillars: ['P1_CRYPTO'],
  },
  {
    id: 'toctou-race',
    name: 'Non-Atomic TOCTOU Idempotency Race',
    description: 'Performs non-atomic read-then-write deduplication with an async yield window.',
    expectedPrimaryInvariants: ['INV-CONC-02', 'INV-STATE-01'],
    expectedFailingPillars: ['P2_CONCURRENCY', 'P6_STATE_INVARIANTS'],
  },
  {
    id: 'naive-order-overwrite',
    name: 'Naive Out-of-Order State Overwrite',
    description: 'Blindly overwrites entity state with incoming payload regardless of causal sequence.',
    expectedPrimaryInvariants: ['INV-ORDER-02', 'INV-STATE-03'],
    expectedFailingPillars: ['P3_CAUSAL_ORDER', 'P6_STATE_INVARIANTS'],
  },
  {
    id: 'slow-sync-ack',
    name: 'Slow Synchronous ACK Handler',
    description: 'Blocks synchronously past the provider ACK timeout budget before responding 200 OK.',
    expectedPrimaryInvariants: ['INV-RETRY-01'],
    expectedFailingPillars: ['P4_TIMEOUT_RETRY'],
  },
  {
    id: 'schema-drift-500',
    name: 'Unhandled 500 on Schema Drift / Malformed Input',
    description: 'Crashes with HTTP 500 Internal Server Error on extra fields, nulls, or invalid JSON.',
    expectedPrimaryInvariants: ['INV-DRIFT-01', 'INV-DRIFT-02'],
    expectedFailingPillars: ['P5_SCHEMA_DRIFT'],
  },
] as const;

export const FAULT_BUG_SPECS_BY_ID: Readonly<Record<FaultBugId, FaultBugSpec>> =
  Object.fromEntries(FAULT_BUG_SPECS.map((spec) => [spec.id, spec])) as Record<
    FaultBugId,
    FaultBugSpec
  >;

// -----------------------------------------------------------------------------
// Runtime Type Guards (Zero External Dependencies)
// -----------------------------------------------------------------------------

const PROVIDER_SET = new Set<string>(ALL_PROVIDER_IDS);
const PILLAR_SET = new Set<string>(ALL_PILLAR_IDS);
const SCENARIO_SET = new Set<string>(ALL_SCENARIO_IDS);
const FAULT_BUG_SET = new Set<string>(ALL_FAULT_BUG_IDS);

export function isProviderId(value: unknown): value is ProviderId {
  return typeof value === 'string' && PROVIDER_SET.has(value);
}

export function isPillarId(value: unknown): value is PillarId {
  return typeof value === 'string' && PILLAR_SET.has(value);
}

export function isScenarioId(value: unknown): value is ScenarioId {
  return typeof value === 'string' && SCENARIO_SET.has(value);
}

export function isFaultBugId(value: unknown): value is FaultBugId {
  return typeof value === 'string' && FAULT_BUG_SET.has(value);
}
