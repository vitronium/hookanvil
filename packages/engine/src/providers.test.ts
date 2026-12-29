import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import {
  ALL_PROVIDER_IDS,
  SANDBOX_DEFAULT_PRIMARY_SECRET,
  SANDBOX_DEFAULT_SECONDARY_SECRET,
} from '@hookanvil/shared';
import { SeededPrng } from './prng.js';
import {
  deriveSigningKey,
  detectProviderFromHeaders,
  makeNonCanonicalJson,
  mutateRawBodyAfterSigning,
  signWebhook,
  timingSafeBase64Equal,
  timingSafeHexEqual,
  verifyProviderSignature,
} from './providers.js';

describe('SeededPrng determinism', () => {
  it('produces identical outputs for identical seeds and diverges for different seeds', () => {
    const a = new SeededPrng(42);
    const b = new SeededPrng(42);
    const c = new SeededPrng(43);

    const seqA = Array.from({ length: 10 }, () => a.nextUint32());
    const seqB = Array.from({ length: 10 }, () => b.nextUint32());
    const seqC = Array.from({ length: 10 }, () => c.nextUint32());

    assert.deepEqual(seqA, seqB);
    assert.notDeepEqual(seqA, seqC);
    assert.equal(a.nextDeterministicUuid(), b.nextDeterministicUuid());
  });

  it('always produces an out-of-order permutation where terminal element is not last', () => {
    for (let seed = 0; seed < 25; seed++) {
      const prng = new SeededPrng(seed);
      const perm = prng.outOfOrderPermutation([1, 2, 3]);
      assert.equal(perm.length, 3);
      assert.notEqual(perm[2], 3, `Expected terminal element 3 not to be last for seed ${seed}`);
      assert.deepEqual([...perm].sort(), [1, 2, 3]);
    }
  });
});

describe('Provider cryptographic signers & verifiers (all 7 providers)', () => {
  const fixedTs = 1798479000;
  const sampleBody = JSON.stringify({
    id: 'evt_vector_001',
    webhookTimestamp: fixedTs * 1000,
    amount: 4900,
  });

  it('matches exact known-answer HMAC vectors for Stripe', () => {
    const secret = 'whsec_test_stripe_key';
    const signed = signWebhook({
      provider: 'stripe',
      rawBody: sampleBody,
      eventType: 'invoice.paid',
      deliveryId: 'dlv_stripe_1',
      secret,
      timestampSec: fixedTs,
    });
    const expectedHmac = crypto
      .createHmac('sha256', secret)
      .update(`${fixedTs}.${sampleBody}`, 'utf8')
      .digest('hex');

    assert.equal(signed.headers['Stripe-Signature'], `t=${fixedTs},v1=${expectedHmac}`);
    const verified = verifyProviderSignature({
      provider: 'stripe',
      headers: signed.headers,
      rawBody: signed.rawBodyBuffer,
      secrets: [secret],
      nowSec: fixedTs,
    });
    assert.equal(verified.ok, true);
  });

  it('matches exact known-answer HMAC vectors for GitHub, Shopify, Slack, Linear, Custom', () => {
    const secret = 'my_super_secret_signing_key_1234';

    // GitHub
    const gh = signWebhook({
      provider: 'github',
      rawBody: sampleBody,
      eventType: 'pull_request.opened',
      deliveryId: 'gh-1',
      secret,
      timestampSec: fixedTs,
    });
    const ghExpected = crypto.createHmac('sha256', secret).update(sampleBody, 'utf8').digest('hex');
    assert.equal(gh.headers['X-Hub-Signature-256'], `sha256=${ghExpected}`);
    assert.equal(gh.headers['X-GitHub-Event'], 'pull_request.opened');

    // Shopify (base64)
    const sh = signWebhook({
      provider: 'shopify',
      rawBody: sampleBody,
      eventType: 'orders/paid',
      deliveryId: 'sh-1',
      secret,
      timestampSec: fixedTs,
    });
    const shExpected = crypto.createHmac('sha256', secret).update(sampleBody, 'utf8').digest('base64');
    assert.equal(sh.headers['X-Shopify-Hmac-Sha256'], shExpected);

    // Slack (v0:ts:body)
    const sl = signWebhook({
      provider: 'slack',
      rawBody: sampleBody,
      eventType: 'message.created',
      deliveryId: 'sl-1',
      secret,
      timestampSec: fixedTs,
      retryAttempt: 1,
    });
    const slExpected = crypto
      .createHmac('sha256', secret)
      .update(`v0:${fixedTs}:${sampleBody}`, 'utf8')
      .digest('hex');
    assert.equal(sl.headers['X-Slack-Signature'], `v0=${slExpected}`);
    assert.equal(sl.headers['X-Slack-Retry-Num'], '1');
    assert.equal(sl.headers['X-Slack-Retry-Reason'], 'http_timeout');

    // Linear (raw hex, 60s window)
    const ln = signWebhook({
      provider: 'linear',
      rawBody: sampleBody,
      eventType: 'Issue.update',
      deliveryId: 'ln-1',
      secret,
      timestampSec: fixedTs,
    });
    const lnExpected = crypto.createHmac('sha256', secret).update(sampleBody, 'utf8').digest('hex');
    assert.equal(ln.headers['Linear-Signature'], lnExpected);

    // Custom (ts.body, sha256=hex)
    const cu = signWebhook({
      provider: 'custom',
      rawBody: sampleBody,
      eventType: 'custom.created',
      deliveryId: 'cu-1',
      secret,
      timestampSec: fixedTs,
    });
    const cuExpected = crypto
      .createHmac('sha256', secret)
      .update(`${fixedTs}.${sampleBody}`, 'utf8')
      .digest('hex');
    assert.equal(cu.headers['X-Webhook-Signature'], `sha256=${cuExpected}`);
  });

  it('derives Base64 whsec_ keys properly for Standard Webhooks / Svix', () => {
    const rawKeyBytes = Buffer.from('0123456789abcdef0123456789abcdef', 'utf8');
    const svixSecret = `whsec_${rawKeyBytes.toString('base64')}`;
    assert.deepEqual(deriveSigningKey('standard-webhooks', svixSecret), rawKeyBytes);

    const signed = signWebhook({
      provider: 'standard-webhooks',
      rawBody: sampleBody,
      eventType: 'invoice.paid',
      deliveryId: 'abc123',
      secret: svixSecret,
      timestampSec: fixedTs,
    });

    assert.equal(signed.headers['webhook-id'], 'msg_abc123');
    assert.equal(signed.headers['webhook-timestamp'], String(fixedTs));
    const expectedB64 = crypto
      .createHmac('sha256', rawKeyBytes)
      .update(`msg_abc123.${fixedTs}.${sampleBody}`, 'utf8')
      .digest('base64');
    assert.equal(signed.headers['webhook-signature'], `v1,${expectedB64}`);

    const verified = verifyProviderSignature({
      provider: 'standard-webhooks',
      headers: signed.headers,
      rawBody: signed.rawBodyBuffer,
      secrets: [svixSecret],
      nowSec: fixedTs,
    });
    assert.equal(verified.ok, true);
  });

  it('round-trips sign + verify, dual rotation, tampered body, and non-canonical JSON across all 7 providers', () => {
    for (const provider of ALL_PROVIDER_IDS) {
      // 1. Primary valid
      const signed = signWebhook({
        provider,
        rawBody: sampleBody,
        eventType: 'test.event',
        deliveryId: `dlv_${provider}`,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
        timestampSec: fixedTs,
      });
      const okRes = verifyProviderSignature({
        provider,
        headers: signed.headers,
        rawBody: signed.rawBodyBuffer,
        secrets: [SANDBOX_DEFAULT_PRIMARY_SECRET, SANDBOX_DEFAULT_SECONDARY_SECRET],
        nowSec: fixedTs,
      });
      assert.equal(okRes.ok, true, `${provider} primary sign/verify failed`);

      // 2. Dual-secret rotation probe must pass with secondarySecret and fail with primarySecret only
      const rot = signWebhook({
        provider,
        rawBody: sampleBody,
        eventType: 'test.event',
        deliveryId: `dlv_rot_${provider}`,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
        timestampSec: fixedTs,
        mode: 'dual',
        dualRotationProbe: true,
      });
      assert.equal(
        verifyProviderSignature({
          provider,
          headers: rot.headers,
          rawBody: rot.rawBodyBuffer,
          secrets: [SANDBOX_DEFAULT_PRIMARY_SECRET, SANDBOX_DEFAULT_SECONDARY_SECRET],
          nowSec: fixedTs,
        }).ok,
        true,
        `${provider} rotation should succeed with secondary secret`
      );
      assert.equal(
        verifyProviderSignature({
          provider,
          headers: rot.headers,
          rawBody: rot.rawBodyBuffer,
          secrets: [SANDBOX_DEFAULT_PRIMARY_SECRET],
          nowSec: fixedTs,
        }).ok,
        false,
        `${provider} rotation must fail when secondary secret is missing`
      );

      // 3. Tampered body rejected
      const tampered = mutateRawBodyAfterSigning(signed.rawBodyString, 7);
      assert.notEqual(tampered, signed.rawBodyString);
      assert.equal(
        verifyProviderSignature({
          provider,
          headers: signed.headers,
          rawBody: Buffer.from(tampered, 'utf8'),
          secrets: [SANDBOX_DEFAULT_PRIMARY_SECRET],
          nowSec: fixedTs,
        }).ok,
        false,
        `${provider} must reject tampered body`
      );

      // 4. Non-canonical pretty-printed JSON accepted on raw bytes, rejected if re-serialized
      const nonCanon = makeNonCanonicalJson(JSON.parse(sampleBody));
      const signedNonCanon = signWebhook({
        provider,
        rawBody: nonCanon,
        eventType: 'test.event',
        deliveryId: `dlv_nc_${provider}`,
        secret: SANDBOX_DEFAULT_PRIMARY_SECRET,
        timestampSec: fixedTs,
      });
      assert.equal(
        verifyProviderSignature({
          provider,
          headers: signedNonCanon.headers,
          rawBody: signedNonCanon.rawBodyBuffer,
          secrets: [SANDBOX_DEFAULT_PRIMARY_SECRET],
          nowSec: fixedTs,
        }).ok,
        true
      );
      const reserialized = Buffer.from(JSON.stringify(JSON.parse(nonCanon)), 'utf8');
      assert.equal(
        verifyProviderSignature({
          provider,
          headers: signedNonCanon.headers,
          rawBody: reserialized,
          secrets: [SANDBOX_DEFAULT_PRIMARY_SECRET],
          nowSec: fixedTs,
        }).ok,
        false
      );
    }
  });

  it('rejects malformed hex/base64 digests safely in timing-safe comparators without throwing', () => {
    const validHex = crypto.createHash('sha256').update('a').digest('hex');
    const validB64 = crypto.createHash('sha256').update('a').digest('base64');

    assert.equal(timingSafeHexEqual(validHex, validHex), true);
    assert.equal(timingSafeHexEqual(validHex, 'not-hex!'), false);
    assert.equal(timingSafeHexEqual(validHex, 'abc'), false); // odd length
    assert.equal(timingSafeHexEqual(validHex, '001122'), false); // short length

    assert.equal(timingSafeBase64Equal(validB64, validB64), true);
    assert.equal(timingSafeBase64Equal(validB64, ''), false);
    assert.equal(timingSafeBase64Equal(validB64, '$$$invalid$$$'), false);
    assert.equal(timingSafeBase64Equal(validB64, validB64.slice(0, -1)), false);
  });

  it('auto-detects providers from signature headers', () => {
    assert.equal(detectProviderFromHeaders({ 'Stripe-Signature': 't=1,v1=a' }), 'stripe');
    assert.equal(detectProviderFromHeaders({ 'x-hub-signature-256': 'sha256=a' }), 'github');
    assert.equal(detectProviderFromHeaders({ 'X-Shopify-Hmac-Sha256': 'abc=' }), 'shopify');
    assert.equal(detectProviderFromHeaders({ 'X-Slack-Signature': 'v0=a' }), 'slack');
    assert.equal(detectProviderFromHeaders({ 'webhook-signature': 'v1,abc=' }), 'standard-webhooks');
    assert.equal(detectProviderFromHeaders({ 'Linear-Signature': 'abc' }), 'linear');
    assert.equal(detectProviderFromHeaders({ 'X-Webhook-Signature': 'sha256=a' }), 'custom');
    assert.equal(detectProviderFromHeaders({ 'Content-Type': 'application/json' }), null);
  });
});
