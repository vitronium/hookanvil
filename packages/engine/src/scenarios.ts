import {
  SCENARIO_SPECS_BY_ID,
  type CausalLifecycleStep,
  type ProviderId,
  type ScenarioId,
} from '@hookanvil/shared';
import type { SeededPrng } from './prng.js';
import { safeJsonParse, stripForbiddenKeys } from './security.js';

export interface HookanvilMetadataEnvelope {
  eventId: string;
  entityId: string;
  seq: number;
  targetState: string;
  heavyWork?: boolean;
  driftProbe?: 'unknown_fields' | 'unicode_nulls' | 'type_mismatch';
}

export interface GeneratedEventPayload {
  eventId: string;
  eventType: string;
  entityId: string;
  seq: number;
  targetState: string;
  payloadObj: Record<string, unknown>;
  rawBody: string;
}

export interface BuildPayloadOptions {
  scenarioId: ScenarioId;
  provider: ProviderId;
  step: CausalLifecycleStep;
  eventId: string;
  entityId: string;
  timestampSec: number;
  prng: SeededPrng;
  customPayload?: Record<string, unknown> | string | null;
  heavyWork?: boolean;
}

function buildCustomBase(customPayload: Record<string, unknown> | string | null | undefined): Record<string, unknown> {
  if (!customPayload) return {};
  if (typeof customPayload === 'string') {
    try {
      const parsed = safeJsonParse<unknown>(customPayload);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return { ...(parsed as Record<string, unknown>) };
      }
      return { raw_replay_text: customPayload };
    } catch {
      return { raw_replay_text: customPayload };
    }
  }
  return { ...(stripForbiddenKeys(customPayload) as Record<string, unknown>) };
}

export function generateEventPayload(opts: BuildPayloadOptions): GeneratedEventPayload {
  const { scenarioId, provider, step, eventId, entityId, timestampSec, prng, heavyWork } = opts;
  const isoTs = new Date(timestampSec * 1000).toISOString();
  const amountCents = 4900 + prng.nextInt(0, 50) * 100;

  const hookanvil: HookanvilMetadataEnvelope = {
    eventId,
    entityId,
    seq: step.seq,
    targetState: step.targetState,
    ...(heavyWork ? { heavyWork: true } : {}),
  };

  let payloadObj: Record<string, unknown>;

  switch (scenarioId) {
    case 'stripe-checkout': {
      payloadObj = {
        id: eventId,
        object: 'event',
        api_version: '2025-11-17.acacia',
        created: timestampSec,
        type: step.eventType,
        livemode: false,
        pending_webhooks: 1,
        request: { id: `req_${prng.nextHex(10)}`, idempotency_key: `idem_${eventId}` },
        data: {
          object: {
            id: entityId,
            object:
              step.seq === 1
                ? 'checkout.session'
                : step.seq === 2
                  ? 'invoice'
                  : 'subscription',
            customer: `cus_${prng.nextHex(10)}`,
            currency: 'usd',
            amount: amountCents,
            amount_total: amountCents,
            status: step.targetState,
            metadata: { order_ref: entityId },
          },
        },
        hookanvil,
      };
      break;
    }

    case 'github-pr': {
      const prNumber = prng.nextInt(100, 999);
      const action = step.eventType.includes('.') ? step.eventType.split('.')[1] : step.targetState;
      payloadObj = {
        id: eventId,
        action,
        number: prNumber,
        pull_request: {
          id: entityId,
          number: prNumber,
          state: step.targetState === 'closed' ? 'closed' : 'open',
          title: `feat: harden webhook verifier #${prNumber}`,
          merged: step.targetState === 'closed',
          head: { sha: prng.nextHex(40), ref: 'feat/webhook-hardening' },
          base: { sha: prng.nextHex(40), ref: 'main' },
          updated_at: isoTs,
        },
        repository: {
          id: 40401001,
          full_name: 'acme/payments-gateway',
          private: true,
        },
        sender: { login: 'hookanvil-bot', id: 1001 },
        hookanvil,
      };
      break;
    }

    case 'ecommerce-order': {
      payloadObj = {
        id: eventId,
        order_id: entityId,
        topic: step.eventType,
        order_number: 1000 + prng.nextInt(1, 8999),
        currency: 'USD',
        amount: amountCents,
        total_price: (amountCents / 100).toFixed(2),
        financial_status: step.targetState,
        created_at: isoTs,
        updated_at: isoTs,
        customer: {
          id: `cust_${prng.nextHex(8)}`,
          email: 'buyer@example.test',
        },
        line_items: [
          {
            sku: 'ANVIL-PRO-01',
            quantity: 1,
            price: (amountCents / 100).toFixed(2),
          },
        ],
        hookanvil,
      };
      break;
    }

    case 'slack-events': {
      const subType = step.eventType.split('.')[1] ?? step.targetState;
      payloadObj = {
        token: 'redacted_verification_placeholder',
        team_id: 'T01HOOKANVIL',
        api_app_id: 'A01HOOKANVIL',
        type: 'event_callback',
        event_id: eventId,
        id: eventId,
        event_time: timestampSec,
        event: {
          type: 'message',
          subtype: subType,
          channel: 'C01WEBHOOKS',
          user: 'U01ENGINEER',
          text: `Deployment state transition: ${step.targetState}`,
          ts: `${timestampSec}.${prng.nextHex(6)}`,
          client_msg_id: entityId,
        },
        hookanvil,
      };
      break;
    }

    case 'standard-invoice': {
      payloadObj = {
        id: eventId,
        type: step.eventType,
        timestamp: isoTs,
        data: {
          invoice_id: entityId,
          customer_id: `cus_${prng.nextHex(8)}`,
          amount: amountCents,
          currency: 'usd',
          status: step.targetState,
          seq: step.seq,
        },
        hookanvil,
      };
      break;
    }

    case 'custom-replay': {
      const base = buildCustomBase(opts.customPayload);
      payloadObj = {
        ...base,
        id: eventId,
        event_type: step.eventType,
        entity_id: entityId,
        status: step.targetState,
        timestamp: isoTs,
        amount: typeof base['amount'] === 'number' ? base['amount'] : amountCents,
        hookanvil,
      };
      break;
    }
  }

  // Linear verifies timestamp freshness via JSON body `webhookTimestamp` (unix ms)
  if (provider === 'linear') {
    payloadObj['webhookTimestamp'] = timestampSec * 1000;
    payloadObj['action'] = step.targetState;
    payloadObj['type'] = 'Issue';
  }

  const rawBody = JSON.stringify(payloadObj);

  return {
    eventId,
    eventType: step.eventType,
    entityId,
    seq: step.seq,
    targetState: step.targetState,
    payloadObj,
    rawBody,
  };
}

export function getScenarioSteps(scenarioId: ScenarioId): readonly CausalLifecycleStep[] {
  return SCENARIO_SPECS_BY_ID[scenarioId].lifecycleSteps;
}

export function getScenarioTerminalState(scenarioId: ScenarioId): string {
  return SCENARIO_SPECS_BY_ID[scenarioId].terminalState;
}

// =============================================================================
// Schema-Drift & Malformed-Payload Fuzzing Mutations (Pillar 5)
// =============================================================================

export function applyUnknownFieldsDrift(base: GeneratedEventPayload, prng: SeededPrng): GeneratedEventPayload {
  const clone: Record<string, unknown> = {
    ...base.payloadObj,
    hookanvil: {
      ...(base.payloadObj['hookanvil'] as Record<string, unknown>),
      driftProbe: 'unknown_fields',
    },
    extra_unknown_nested: {
      api_preview_flag: true,
      experimental_score: prng.nextInt(1, 100),
      deep: {
        nested_array: ['alpha', 42, { unexpected: 'v2_field' }],
        feature_matrix: { enabled: true, region: 'us-east-1' },
      },
    },
    unannounced_top_level_v99: `drift_${prng.nextHex(8)}`,
  };
  return {
    ...base,
    payloadObj: clone,
    rawBody: JSON.stringify(clone),
  };
}

export function applyUnicodeNullsDrift(base: GeneratedEventPayload): GeneratedEventPayload {
  const clone: Record<string, unknown> = {
    ...base.payloadObj,
    hookanvil: {
      ...(base.payloadObj['hookanvil'] as Record<string, unknown>),
      driftProbe: 'unicode_nulls',
    },
    optional_note: null,
    nullable_nested: { reason: null, code: null },
    unicode_label: 'Hookanvil ⚡ 検証テスト — Café naïve 🚀🔥',
    rtl_text: 'مرحبا بالعالم',
  };
  return {
    ...base,
    payloadObj: clone,
    rawBody: JSON.stringify(clone),
  };
}

export function applyTypeMismatchDrift(base: GeneratedEventPayload): GeneratedEventPayload {
  const clone: Record<string, unknown> = {
    ...base.payloadObj,
    hookanvil: {
      ...(base.payloadObj['hookanvil'] as Record<string, unknown>),
      driftProbe: 'type_mismatch',
    },
    amount: 'NOT_A_NUMBER_TYPE_MISMATCH',
    created: { unexpected: ['object', 'instead', 'of', 'timestamp'] },
    data: ['array_instead_of_object', 123, null],
  };
  return {
    ...base,
    payloadObj: clone,
    rawBody: JSON.stringify(clone),
  };
}

export function buildMalformedJsonRawBody(eventId: string, timestampSec: number): string {
  // Signed deliberately truncated / invalid JSON syntax
  return `{"id":"${eventId}","webhookTimestamp":${timestampSec * 1000},"data":{"broken": [1, 2, `;
}
