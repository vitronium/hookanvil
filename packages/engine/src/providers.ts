import crypto from 'node:crypto';
import {
  PROVIDER_SPECS_BY_ID,
  type CustomSignerOptions,
  type ProviderId,
  type SignatureEncoding,
  type SignatureMeta,
  type SignatureMode,
} from '@hookanvil/shared';
import { FORBIDDEN_KEYS, computeSecretFingerprint } from './security.js';

// =============================================================================
// Timing-Safe Signature Comparators (THREAT_MODEL.md Surface 6 / SEC-12)
// =============================================================================

export function timingSafeHexEqual(expectedHex: string, receivedHex: string): boolean {
  const trimmed = receivedHex.trim();
  if (!/^[0-9a-fA-F]+$/.test(trimmed) || trimmed.length % 2 !== 0) {
    return false;
  }
  const a = Buffer.from(expectedHex, 'hex');
  const b = Buffer.from(trimmed, 'hex');
  if (a.length === 0 || a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

export function timingSafeBase64Equal(expectedB64: string, receivedB64: string): boolean {
  const trimmed = receivedB64.trim();
  if (!trimmed || !/^[A-Za-z0-9+/]+=*$/.test(trimmed)) {
    return false;
  }
  const a = Buffer.from(expectedB64, 'base64');
  const b = Buffer.from(trimmed, 'base64');
  if (a.length === 0 || a.length !== b.length) {
    return false;
  }
  // Ensure canonical re-encoding matches to prevent non-canonical padding bypasses
  if (b.toString('base64') !== trimmed) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

// =============================================================================
// Standard Webhooks Key Derivation (CONTRACTS.md Section 1)
// =============================================================================

export function deriveSigningKey(provider: ProviderId, secret: string): Buffer {
  if (provider === 'standard-webhooks' && secret.startsWith('whsec_')) {
    const remainder = secret.slice('whsec_'.length);
    if (
      remainder.length > 0 &&
      remainder.length % 4 === 0 &&
      /^[A-Za-z0-9+/]+=*$/.test(remainder)
    ) {
      const decoded = Buffer.from(remainder, 'base64');
      if (decoded.length > 0 && decoded.toString('base64') === remainder) {
        return decoded;
      }
    }
  }
  return Buffer.from(secret, 'utf8');
}

function computeHmac(
  provider: ProviderId,
  secret: string,
  canonicalBytes: Buffer,
  encoding: SignatureEncoding
): string {
  const key = deriveSigningKey(provider, secret);
  const digest = crypto.createHmac('sha256', key).update(canonicalBytes).digest();
  return encoding === 'base64' ? digest.toString('base64') : digest.toString('hex');
}

// =============================================================================
// Signing Request & Result Contracts
// =============================================================================

export interface SignWebhookInput {
  provider: ProviderId;
  rawBody: string | Buffer;
  eventType: string;
  deliveryId: string;
  secret: string;
  secondarySecret?: string | null;
  timestampSec?: number;
  mode?: SignatureMode;
  /**
   * When mode === 'dual' and dualRotationProbe === true, the first signature in
   * multi-sig headers (stripe / standard-webhooks / custom) is signed with an
   * unrelated rotated-out key and the second with `secondarySecret`, guaranteeing
   * that receivers checking only `primarySecret` or only the first tag fail INV-CRYPTO-06.
   */
  dualRotationProbe?: boolean;
  /** Override delivery-ID header AFTER signing (for unsigned header spoofing probe). */
  overrideDeliveryIdHeader?: string;
  /** Optional retry metadata (e.g. X-Slack-Retry-Num). */
  retryAttempt?: number;
  /** Optional Content-Type override (default application/json). */
  contentType?: string;
  /** Optional Custom provider overrides. */
  customSigner?: CustomSignerOptions | null;
  /** Extra custom headers to merge (already validated). */
  extraHeaders?: Record<string, string>;
  /** Notes attached to SignatureMeta for flight recorder UI. */
  notes?: string;
}

export interface SignedWebhookResult {
  headers: Record<string, string>;
  rawBodyBuffer: Buffer;
  rawBodyString: string;
  canonicalString: string;
  signatureMeta: SignatureMeta;
}

function buildCanonicalBytes(
  provider: ProviderId,
  rawBodyBuf: Buffer,
  timestampSec: number,
  deliveryId: string,
  customSigner?: CustomSignerOptions | null
): { canonicalBytes: Buffer; canonicalPreview: string; canonicalByteLength: number; canonicalString: string } {
  let prefix = '';
  switch (provider) {
    case 'stripe':
      prefix = `${timestampSec}.`;
      break;
    case 'github':
    case 'shopify':
    case 'linear':
      prefix = '';
      break;
    case 'slack':
      prefix = `v0:${timestampSec}:`;
      break;
    case 'standard-webhooks':
      prefix = `${deliveryId}.${timestampSec}.`;
      break;
    case 'custom':
      prefix = customSigner?.includeTimestampInPayload === false ? '' : `${timestampSec}.`;
      break;
  }

  const prefixBuf = Buffer.from(prefix, 'utf8');
  const canonicalBytes = prefixBuf.length > 0 ? Buffer.concat([prefixBuf, rawBodyBuf]) : rawBodyBuf;
  const canonicalString = canonicalBytes.toString('utf8');
  const previewLimit = 256;
  const canonicalPreview =
    canonicalString.length > previewLimit
      ? `${canonicalString.slice(0, previewLimit)}...`
      : canonicalString;

  return {
    canonicalBytes,
    canonicalPreview,
    canonicalByteLength: canonicalBytes.byteLength,
    canonicalString,
  };
}

export function signWebhook(input: SignWebhookInput): SignedWebhookResult {
  const spec = PROVIDER_SPECS_BY_ID[input.provider];
  const mode: SignatureMode = input.mode ?? 'primary';
  const timestampSec = input.timestampSec ?? Math.floor(Date.now() / 1000);
  const rawBodyBuf = Buffer.isBuffer(input.rawBody)
    ? input.rawBody
    : Buffer.from(input.rawBody, 'utf8');
  const rawBodyString = rawBodyBuf.toString('utf8');

  const encoding: SignatureEncoding =
    input.provider === 'custom' && input.customSigner?.encoding
      ? input.customSigner.encoding
      : spec.encoding;

  const sigHeaderName =
    input.provider === 'custom' && input.customSigner?.signatureHeader
      ? input.customSigner.signatureHeader
      : spec.signatureHeader;

  const customTsHeader = input.customSigner?.timestampHeader ?? 'X-Webhook-Timestamp';
  const customIdHeader = input.customSigner?.deliveryIdHeader ?? 'X-Webhook-Id';
  const customPrefix = input.customSigner?.signaturePrefix ?? 'sha256=';

  const webhookDeliveryId =
    input.provider === 'standard-webhooks' && !input.deliveryId.startsWith('msg_')
      ? `msg_${input.deliveryId}`
      : input.deliveryId;

  const { canonicalBytes, canonicalPreview, canonicalByteLength, canonicalString } =
    buildCanonicalBytes(
      input.provider,
      rawBodyBuf,
      timestampSec,
      webhookDeliveryId,
      input.customSigner
    );

  // Build provider-specific base headers
  const headers: Record<string, string> = {
    'Content-Type': input.contentType ?? 'application/json',
  };

  if (input.extraHeaders) {
    for (const [k, v] of Object.entries(input.extraHeaders)) {
      headers[k] = v;
    }
  }

  const effectiveDeliveryIdHeader = input.overrideDeliveryIdHeader ?? webhookDeliveryId;

  switch (input.provider) {
    case 'stripe':
      headers['X-Stripe-Delivery-Id'] = effectiveDeliveryIdHeader;
      break;
    case 'github':
      headers['X-GitHub-Event'] = input.eventType;
      headers['X-GitHub-Delivery'] = effectiveDeliveryIdHeader;
      headers['X-GitHub-Hook-ID'] = '1001';
      headers['X-Hookanvil-Timestamp'] = String(timestampSec);
      break;
    case 'shopify':
      headers['X-Shopify-Topic'] = input.eventType;
      headers['X-Shopify-Webhook-Id'] = effectiveDeliveryIdHeader;
      headers['X-Shopify-Shop-Domain'] = 'anvil-demo.myshopify.com';
      headers['X-Shopify-Triggered-At'] = new Date(timestampSec * 1000).toISOString();
      break;
    case 'slack':
      headers['X-Slack-Request-Timestamp'] = String(timestampSec);
      headers['X-Slack-Delivery-Id'] = effectiveDeliveryIdHeader;
      if (input.retryAttempt && input.retryAttempt > 0) {
        headers['X-Slack-Retry-Num'] = String(input.retryAttempt);
        headers['X-Slack-Retry-Reason'] = 'http_timeout';
      }
      break;
    case 'standard-webhooks':
      headers['webhook-id'] = effectiveDeliveryIdHeader;
      headers['webhook-timestamp'] = String(timestampSec);
      break;
    case 'linear':
      headers['Linear-Delivery'] = effectiveDeliveryIdHeader;
      headers['Linear-Event'] = input.eventType;
      break;
    case 'custom':
      headers[customIdHeader] = effectiveDeliveryIdHeader;
      headers[customTsHeader] = String(timestampSec);
      break;
  }

  // Compute signature header value according to mode
  let sigHeaderValue: string | null = null;
  let fingerprintSecret: string | null = null;

  const wrongSecret = `${input.secret}_wrong_key_invalid`;
  const rotatedOutSecret = `whsec_rotated_out_inactive_key_v0`;

  if (mode !== 'none') {
    const primaryKey = mode === 'wrong' ? wrongSecret : input.secret;
    const secondaryKey = input.secondarySecret ?? input.secret;

    if (mode === 'primary' || mode === 'wrong') {
      fingerprintSecret = mode === 'wrong' ? wrongSecret : input.secret;
      const sig1 = computeHmac(input.provider, primaryKey, canonicalBytes, encoding);
      sigHeaderValue = formatSingleSignature(input.provider, sig1, timestampSec, customPrefix);
    } else if (mode === 'secondary') {
      fingerprintSecret = secondaryKey;
      const sig2 = computeHmac(input.provider, secondaryKey, canonicalBytes, encoding);
      sigHeaderValue = formatSingleSignature(input.provider, sig2, timestampSec, customPrefix);
    } else if (mode === 'dual') {
      fingerprintSecret = secondaryKey;
      const firstKey = input.dualRotationProbe ? rotatedOutSecret : input.secret;
      const sig1 = computeHmac(input.provider, firstKey, canonicalBytes, encoding);
      const sig2 = computeHmac(input.provider, secondaryKey, canonicalBytes, encoding);
      sigHeaderValue = formatDualSignature(input.provider, sig1, sig2, timestampSec, customPrefix);
    }

    if (sigHeaderValue !== null) {
      headers[sigHeaderName] = sigHeaderValue;
    }
  }

  const signatureMeta: SignatureMeta = {
    provider: input.provider,
    algorithm: 'HMAC-SHA256',
    encoding,
    headerName: sigHeaderName,
    headerValue: sigHeaderValue,
    timestampSec,
    canonicalPreview,
    canonicalByteLength,
    signedWith: mode,
    mutatedAfterSign: false,
    secretFingerprint: fingerprintSecret ? computeSecretFingerprint(fingerprintSecret) : null,
    ...(input.notes ? { notes: input.notes } : {}),
  };

  return {
    headers,
    rawBodyBuffer: rawBodyBuf,
    rawBodyString,
    canonicalString,
    signatureMeta,
  };
}

function formatSingleSignature(
  provider: ProviderId,
  sig: string,
  timestampSec: number,
  customPrefix: string
): string {
  switch (provider) {
    case 'stripe':
      return `t=${timestampSec},v1=${sig}`;
    case 'github':
      return `sha256=${sig}`;
    case 'shopify':
      return sig;
    case 'slack':
      return `v0=${sig}`;
    case 'standard-webhooks':
      return `v1,${sig}`;
    case 'linear':
      return sig;
    case 'custom':
      return `${customPrefix}${sig}`;
  }
}

function formatDualSignature(
  provider: ProviderId,
  sig1: string,
  sig2: string,
  timestampSec: number,
  customPrefix: string
): string {
  switch (provider) {
    case 'stripe':
      return `t=${timestampSec},v1=${sig1},v1=${sig2}`;
    case 'standard-webhooks':
      return `v1,${sig1} v1,${sig2}`;
    case 'custom':
      return `${customPrefix}${sig1},${customPrefix}${sig2}`;
    case 'github':
      return `sha256=${sig2}`;
    case 'shopify':
      return sig2;
    case 'slack':
      return `v0=${sig2}`;
    case 'linear':
      return sig2;
  }
}

// =============================================================================
// Cryptographic Mutation Helpers (Tampered Body & Raw-Body Whitespace)
// =============================================================================

/**
 * Mutates a single byte inside a JSON payload AFTER signing so that the payload
 * remains valid JSON (testing pure HMAC rejection rather than JSON parse failure)
 * while invalidating the MAC.
 */
export function mutateRawBodyAfterSigning(rawBody: string, byteHint = 0): string {
  // Try mutating a safe character inside a JSON string value first (e.g. amount or note)
  const numericMatch = /("amount"\s*:\s*)(\d+)/.exec(rawBody);
  if (numericMatch && numericMatch.index !== undefined) {
    const start = numericMatch.index + numericMatch[1]!.length;
    const origNum = numericMatch[2]!;
    const mutatedNum = String(Number(origNum) + 1);
    return rawBody.slice(0, start) + mutatedNum + rawBody.slice(start + origNum.length);
  }

  // Fallback: mutate a trailing JSON closing brace by injecting a space + field or flipping last char
  const lastBrace = rawBody.lastIndexOf('}');
  if (lastBrace > 0) {
    const marker = `,"_tampered":${(byteHint % 9) + 1}`;
    return rawBody.slice(0, lastBrace) + marker + rawBody.slice(lastBrace);
  }
  return `${rawBody} `;
}

function reorderObjectKeysDesc(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => reorderObjectKeysDesc(item));
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).reverse();
  const reordered: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of keys) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    reordered[key] = reorderObjectKeysDesc(obj[key]);
  }
  return reordered;
}

/**
 * Produces pretty-printed, key-reordered JSON whose semantic JSON value is identical
 * but whose raw UTF-8 wire bytes differ from `JSON.stringify(JSON.parse(body))`.
 * Used for INV-CRYPTO-04 to catch receivers that re-serialize parsed JSON before HMAC check.
 */
export function makeNonCanonicalJson(payload: unknown): string {
  const reordered = reorderObjectKeysDesc(payload);
  return `${JSON.stringify(reordered, null, 2)}\n`;
}

// =============================================================================
// Spec-Accurate Timing-Safe Verifier (Used by Hardened & Fault Sandboxes)
// =============================================================================

export interface VerifyWebhookOptions {
  provider: ProviderId;
  headers: Record<string, string | string[] | undefined>;
  rawBody: Buffer;
  secrets: string[];
  nowSec?: number;
  replayWindowSec?: number;
  skipReplayCheck?: boolean;
  customSigner?: CustomSignerOptions | null;
}

export interface VerifyWebhookResult {
  ok: boolean;
  statusCode: 200 | 401;
  reason: string;
  matchedSecretIndex?: number;
  parsedTimestampSec?: number;
}

function getHeaderCI(
  headers: Record<string, string | string[] | undefined>,
  name: string
): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

export function verifyProviderSignature(opts: VerifyWebhookOptions): VerifyWebhookResult {
  const spec = PROVIDER_SPECS_BY_ID[opts.provider];
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const replayWindowSec = opts.replayWindowSec ?? spec.defaultReplayWindowSec;

  const sigHeaderName =
    opts.provider === 'custom' && opts.customSigner?.signatureHeader
      ? opts.customSigner.signatureHeader
      : spec.signatureHeader;

  const encoding: SignatureEncoding =
    opts.provider === 'custom' && opts.customSigner?.encoding
      ? opts.customSigner.encoding
      : spec.encoding;

  const rawSigHeader = getHeaderCI(opts.headers, sigHeaderName);
  if (!rawSigHeader || rawSigHeader.trim().length === 0) {
    return {
      ok: false,
      statusCode: 401,
      reason: `Missing required signature header '${sigHeaderName}'.`,
    };
  }

  let tsSec: number | null = null;
  let candidateSigs: string[] = [];
  let canonicalBytes: Buffer = opts.rawBody;

  switch (opts.provider) {
    case 'stripe': {
      // Format: t=<unix_sec>,v1=<hex>[,v1=<hex2>...]
      const parts = rawSigHeader.split(',').map((p) => p.trim());
      let tStr: string | null = null;
      for (const part of parts) {
        const eqIdx = part.indexOf('=');
        if (eqIdx === -1) continue;
        const k = part.slice(0, eqIdx).trim();
        const v = part.slice(eqIdx + 1).trim();
        if (k === 't') tStr = v;
        if (k === 'v1' && v.length > 0) candidateSigs.push(v);
      }
      if (!tStr || !/^\d+$/.test(tStr) || candidateSigs.length === 0) {
        return { ok: false, statusCode: 401, reason: 'Malformed Stripe-Signature header.' };
      }
      tsSec = Number(tStr);
      canonicalBytes = Buffer.concat([Buffer.from(`${tStr}.`, 'utf8'), opts.rawBody]);
      break;
    }

    case 'github': {
      if (!rawSigHeader.startsWith('sha256=')) {
        return { ok: false, statusCode: 401, reason: 'Malformed X-Hub-Signature-256 header.' };
      }
      candidateSigs = [rawSigHeader.slice('sha256='.length)];
      const advisoryTs = getHeaderCI(opts.headers, 'X-Hookanvil-Timestamp');
      if (advisoryTs && /^\d+$/.test(advisoryTs.trim())) {
        tsSec = Number(advisoryTs.trim());
      }
      canonicalBytes = opts.rawBody;
      break;
    }

    case 'shopify': {
      candidateSigs = [rawSigHeader.trim()];
      const triggeredAt = getHeaderCI(opts.headers, 'X-Shopify-Triggered-At');
      if (triggeredAt) {
        const parsedMs = Date.parse(triggeredAt);
        if (Number.isFinite(parsedMs)) {
          tsSec = Math.floor(parsedMs / 1000);
        }
      }
      canonicalBytes = opts.rawBody;
      break;
    }

    case 'slack': {
      const tsHeader = getHeaderCI(opts.headers, 'X-Slack-Request-Timestamp');
      if (!tsHeader || !/^\d+$/.test(tsHeader.trim())) {
        return { ok: false, statusCode: 401, reason: 'Missing or invalid X-Slack-Request-Timestamp.' };
      }
      if (!rawSigHeader.startsWith('v0=')) {
        return { ok: false, statusCode: 401, reason: 'Malformed X-Slack-Signature header.' };
      }
      const tStr = tsHeader.trim();
      tsSec = Number(tStr);
      candidateSigs = [rawSigHeader.slice('v0='.length)];
      canonicalBytes = Buffer.concat([Buffer.from(`v0:${tStr}:`, 'utf8'), opts.rawBody]);
      break;
    }

    case 'standard-webhooks': {
      const idHeader = getHeaderCI(opts.headers, 'webhook-id');
      const tsHeader = getHeaderCI(opts.headers, 'webhook-timestamp');
      if (!idHeader || !tsHeader || !/^\d+$/.test(tsHeader.trim())) {
        return {
          ok: false,
          statusCode: 401,
          reason: 'Missing or invalid webhook-id / webhook-timestamp headers.',
        };
      }
      const tStr = tsHeader.trim();
      tsSec = Number(tStr);
      const tokens = rawSigHeader.trim().split(/\s+/);
      for (const token of tokens) {
        if (token.startsWith('v1,')) {
          const val = token.slice('v1,'.length);
          if (val.length > 0) candidateSigs.push(val);
        }
      }
      if (candidateSigs.length === 0) {
        return { ok: false, statusCode: 401, reason: 'Malformed webhook-signature header.' };
      }
      canonicalBytes = Buffer.concat([
        Buffer.from(`${idHeader.trim()}.${tStr}.`, 'utf8'),
        opts.rawBody,
      ]);
      break;
    }

    case 'linear': {
      candidateSigs = [rawSigHeader.trim()];
      canonicalBytes = opts.rawBody;
      // Extract webhookTimestamp (ms) from raw JSON body if valid JSON
      try {
        const parsed = JSON.parse(opts.rawBody.toString('utf8')) as Record<string, unknown>;
        if (typeof parsed['webhookTimestamp'] === 'number' && Number.isFinite(parsed['webhookTimestamp'])) {
          tsSec = Math.floor(parsed['webhookTimestamp'] / 1000);
        }
      } catch {
        // Malformed JSON still goes through HMAC check first
      }
      break;
    }

    case 'custom': {
      const tsHeaderName = opts.customSigner?.timestampHeader ?? 'X-Webhook-Timestamp';
      const prefix = opts.customSigner?.signaturePrefix ?? 'sha256=';
      const tsHeader = getHeaderCI(opts.headers, tsHeaderName);
      if (opts.customSigner?.includeTimestampInPayload !== false) {
        if (!tsHeader || !/^\d+$/.test(tsHeader.trim())) {
          return { ok: false, statusCode: 401, reason: `Missing or invalid ${tsHeaderName}.` };
        }
        const tStr = tsHeader.trim();
        tsSec = Number(tStr);
        canonicalBytes = Buffer.concat([Buffer.from(`${tStr}.`, 'utf8'), opts.rawBody]);
      } else {
        if (tsHeader && /^\d+$/.test(tsHeader.trim())) {
          tsSec = Number(tsHeader.trim());
        }
        canonicalBytes = opts.rawBody;
      }

      const items = rawSigHeader.split(',').map((s) => s.trim());
      for (const item of items) {
        if (prefix && item.startsWith(prefix)) {
          candidateSigs.push(item.slice(prefix.length));
        } else if (!prefix && item.length > 0) {
          candidateSigs.push(item);
        }
      }
      if (candidateSigs.length === 0) {
        return { ok: false, statusCode: 401, reason: `Malformed ${sigHeaderName} header.` };
      }
      break;
    }
  }

  // Enforce replay freshness window if enabled and timestamp is present
  if (!opts.skipReplayCheck && tsSec !== null) {
    const skewSec = Math.abs(nowSec - tsSec);
    if (skewSec > replayWindowSec) {
      return {
        ok: false,
        statusCode: 401,
        reason: `Timestamp skew (${skewSec}s) exceeds replay window (${replayWindowSec}s).`,
        parsedTimestampSec: tsSec,
      };
    }
  }

  // Evaluate EVERY candidate signature against EVERY active secret with constant-time compare
  const activeSecrets = opts.secrets.filter((s) => typeof s === 'string' && s.length > 0);
  if (activeSecrets.length === 0) {
    return { ok: false, statusCode: 401, reason: 'No active signing secrets configured.' };
  }

  let matchedSecretIndex: number | undefined;
  for (let sIdx = 0; sIdx < activeSecrets.length; sIdx++) {
    const expected = computeHmac(opts.provider, activeSecrets[sIdx]!, canonicalBytes, encoding);
    for (const candidate of candidateSigs) {
      const equal =
        encoding === 'base64'
          ? timingSafeBase64Equal(expected, candidate)
          : timingSafeHexEqual(expected, candidate);
      if (equal && matchedSecretIndex === undefined) {
        matchedSecretIndex = sIdx;
      }
    }
  }

  if (matchedSecretIndex !== undefined) {
    return {
      ok: true,
      statusCode: 200,
      reason: 'Signature verified.',
      matchedSecretIndex,
      ...(tsSec !== null ? { parsedTimestampSec: tsSec } : {}),
    };
  }

  return {
    ok: false,
    statusCode: 401,
    reason: 'HMAC signature verification failed.',
    ...(tsSec !== null ? { parsedTimestampSec: tsSec } : {}),
  };
}

// =============================================================================
// Auto-Detect Provider From Inbound Headers (/inbox/:channel)
// =============================================================================

export function detectProviderFromHeaders(
  headers: Record<string, string | string[] | undefined>
): ProviderId | null {
  const lowerKeys = new Set(Object.keys(headers).map((k) => k.toLowerCase()));
  if (lowerKeys.has('stripe-signature')) return 'stripe';
  if (lowerKeys.has('x-hub-signature-256')) return 'github';
  if (lowerKeys.has('x-shopify-hmac-sha256')) return 'shopify';
  if (lowerKeys.has('x-slack-signature')) return 'slack';
  if (lowerKeys.has('webhook-signature')) return 'standard-webhooks';
  if (lowerKeys.has('linear-signature')) return 'linear';
  if (lowerKeys.has('x-webhook-signature')) return 'custom';
  return null;
}
