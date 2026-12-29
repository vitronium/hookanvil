import http from 'node:http';
import https from 'node:https';
import type { SandboxResetRequest, StateProbeSnapshot } from '@hookanvil/shared';
import {
  SECURITY_LIMITS,
  createPinnedLookup,
  redactHeaders,
  safeJsonParse,
  type ValidatedTarget,
} from './security.js';

export interface DispatchRequestSpec {
  target: ValidatedTarget;
  method?: 'POST' | 'GET' | 'PUT';
  headers: Record<string, string>;
  rawBodyBuffer: Buffer;
  timeoutMs: number;
  abortMidResponse?: boolean;
  campaignOriginNs: bigint;
}

export interface DispatchResponseResult {
  startedOffsetUs: number;
  launchSkewUs: number | null;
  latencyUs: number;
  statusCode: number | null;
  networkError: string | null;
  abortedMidResponse: boolean;
  responseHeaders: Record<string, string> | null;
  responseBodyRaw: string | null;
  responseTruncated: boolean;
}

function executeHttpRequest(
  spec: DispatchRequestSpec,
  agent: http.Agent | https.Agent | undefined,
  launchSkewUs: number | null
): Promise<DispatchResponseResult> {
  return new Promise<DispatchResponseResult>((resolve) => {
    const startNs = process.hrtime.bigint();
    const startedOffsetUs = Math.max(0, Number((startNs - spec.campaignOriginNs) / 1000n));
    const isHttps = spec.target.url.protocol === 'https:';
    const transport = isHttps ? https : http;
    const pinnedLookup = createPinnedLookup(spec.target.pinnedIp, spec.target.pinnedFamily);

    const requestHeaders: Record<string, string | number> = {
      ...spec.headers,
      'Content-Length': spec.rawBodyBuffer.byteLength,
    };

    let settled = false;
    let timedOut = false;
    let abortedMid = false;

    const finish = (result: DispatchResponseResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    const req = transport.request(
      {
        protocol: spec.target.url.protocol,
        hostname: spec.target.url.hostname.replace(/^\[|\]$/g, ''),
        port: spec.target.url.port || (isHttps ? 443 : 80),
        path: `${spec.target.url.pathname}${spec.target.url.search}`,
        method: spec.method ?? 'POST',
        headers: requestHeaders,
        agent,
        lookup: pinnedLookup,
      },
      (res) => {
        if (spec.abortMidResponse) {
          abortedMid = true;
          const elapsedUs = Math.max(1, Number((process.hrtime.bigint() - startNs) / 1000n));
          // Destroy socket immediately on first response headers before ACK completes
          res.destroy();
          req.destroy();
          finish({
            startedOffsetUs,
            launchSkewUs,
            latencyUs: elapsedUs,
            statusCode: null,
            networkError: 'CLIENT_ABORTED_MID_RESPONSE',
            abortedMidResponse: true,
            responseHeaders: null,
            responseBodyRaw: null,
            responseTruncated: false,
          });
          return;
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let truncated = false;

        res.on('data', (chunk: Buffer | string) => {
          if (truncated) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          const remaining = SECURITY_LIMITS.MAX_RESPONSE_BODY_BYTES - totalBytes;
          if (buf.byteLength <= remaining) {
            chunks.push(buf);
            totalBytes += buf.byteLength;
          } else {
            if (remaining > 0) {
              chunks.push(buf.subarray(0, remaining));
              totalBytes += remaining;
            }
            truncated = true;
            // Stop reading oversized response body cleanly (SEC-11)
            res.destroy();
            const elapsedUs = Math.max(1, Number((process.hrtime.bigint() - startNs) / 1000n));
            finish({
              startedOffsetUs,
              launchSkewUs,
              latencyUs: elapsedUs,
              statusCode: res.statusCode ?? null,
              networkError: null,
              abortedMidResponse: false,
              responseHeaders: redactHeaders(res.headers as Record<string, string | string[] | undefined>),
              responseBodyRaw: Buffer.concat(chunks).toString('utf8'),
              responseTruncated: true,
            });
          }
        });

        res.on('end', () => {
          const elapsedUs = Math.max(1, Number((process.hrtime.bigint() - startNs) / 1000n));
          finish({
            startedOffsetUs,
            launchSkewUs,
            latencyUs: elapsedUs,
            statusCode: res.statusCode ?? null,
            networkError: null,
            abortedMidResponse: false,
            responseHeaders: redactHeaders(res.headers as Record<string, string | string[] | undefined>),
            responseBodyRaw: Buffer.concat(chunks).toString('utf8'),
            responseTruncated: truncated,
          });
        });

        res.on('error', (err) => {
          if (truncated || abortedMid) return;
          const elapsedUs = Math.max(1, Number((process.hrtime.bigint() - startNs) / 1000n));
          finish({
            startedOffsetUs,
            launchSkewUs,
            latencyUs: elapsedUs,
            statusCode: res.statusCode ?? null,
            networkError: err.message || 'RESPONSE_STREAM_ERROR',
            abortedMidResponse: false,
            responseHeaders: redactHeaders(res.headers as Record<string, string | string[] | undefined>),
            responseBodyRaw: chunks.length > 0 ? Buffer.concat(chunks).toString('utf8') : null,
            responseTruncated: truncated,
          });
        });
      }
    );

    const effectiveTimeoutMs = Math.min(
      SECURITY_LIMITS.MAX_DELIVERY_TIMEOUT_MS,
      Math.max(SECURITY_LIMITS.MIN_DELIVERY_TIMEOUT_MS, spec.timeoutMs)
    );

    const timer = setTimeout(() => {
      timedOut = true;
      req.destroy(new Error('TIMEOUT'));
      const elapsedUs = Math.max(1, Number((process.hrtime.bigint() - startNs) / 1000n));
      finish({
        startedOffsetUs,
        launchSkewUs,
        latencyUs: elapsedUs,
        statusCode: null,
        networkError: 'TIMEOUT',
        abortedMidResponse: false,
        responseHeaders: null,
        responseBodyRaw: null,
        responseTruncated: false,
      });
    }, effectiveTimeoutMs);

    req.on('error', (err) => {
      if (abortedMid || timedOut) return;
      const elapsedUs = Math.max(1, Number((process.hrtime.bigint() - startNs) / 1000n));
      finish({
        startedOffsetUs,
        launchSkewUs,
        latencyUs: elapsedUs,
        statusCode: null,
        networkError: err.message || 'NETWORK_ERROR',
        abortedMidResponse: false,
        responseHeaders: null,
        responseBodyRaw: null,
        responseTruncated: false,
      });
    });

    // Write full raw wire payload bytes without re-serialization
    req.end(spec.rawBodyBuffer);
  });
}

export async function dispatchSingle(
  spec: DispatchRequestSpec,
  agent?: http.Agent | https.Agent
): Promise<DispatchResponseResult> {
  return executeHttpRequest(spec, agent, null);
}

/**
 * Barrier-synchronized concurrent burst dispatcher (ADR-003).
 * Pre-arms all N coroutines behind a single Promise gate and releases them
 * on the same tick via setImmediate, recording exact hrtime.bigint() launch skew.
 */
export async function dispatchBarrierBurst(
  specs: DispatchRequestSpec[]
): Promise<DispatchResponseResult[]> {
  if (specs.length === 0) return [];
  const isHttps = specs[0]!.target.url.protocol === 'https:';
  const agent = isHttps
    ? new https.Agent({ keepAlive: false, maxSockets: Math.max(specs.length + 8, 128) })
    : new http.Agent({ keepAlive: false, maxSockets: Math.max(specs.length + 8, 128) });

  let releaseBarrier!: () => void;
  let barrierOriginNs = 0n;
  const barrierPromise = new Promise<void>((resolve) => {
    releaseBarrier = resolve;
  });

  const tasks = specs.map(async (spec) => {
    await barrierPromise;
    const dispatchNs = process.hrtime.bigint();
    const launchSkewUs = Math.max(0, Number((dispatchNs - barrierOriginNs) / 1000n));
    return executeHttpRequest(spec, agent, launchSkewUs);
  });

  // Yield once so every task is parked at `await barrierPromise`, then release simultaneously
  await new Promise<void>((resolve) => {
    setImmediate(() => {
      barrierOriginNs = process.hrtime.bigint();
      releaseBarrier();
      resolve();
    });
  });

  try {
    return await Promise.all(tasks);
  } finally {
    agent.destroy();
  }
}

// =============================================================================
// State-Probe & Sandbox Reset Helpers (DNS-Pinned, No-Redirect)
// =============================================================================

export async function fetchStateProbe(
  target: ValidatedTarget,
  timeoutMs = SECURITY_LIMITS.DEFAULT_STATE_PROBE_TIMEOUT_MS
): Promise<StateProbeSnapshot> {
  const res = await dispatchSingle({
    target,
    method: 'GET',
    headers: { Accept: 'application/json' },
    rawBodyBuffer: Buffer.alloc(0),
    timeoutMs: Math.min(timeoutMs, SECURITY_LIMITS.MAX_STATE_PROBE_TIMEOUT_MS),
    campaignOriginNs: process.hrtime.bigint(),
  });

  if (res.networkError || res.statusCode === null) {
    throw new Error(`State probe request failed: ${res.networkError ?? 'no status'}`);
  }
  if (res.statusCode < 200 || res.statusCode >= 300) {
    throw new Error(`State probe returned HTTP ${res.statusCode}`);
  }
  if (!res.responseBodyRaw) {
    throw new Error('State probe returned empty body');
  }

  const parsed = safeJsonParse<StateProbeSnapshot>(res.responseBodyRaw);
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    typeof parsed.duplicateSideEffectCount !== 'number' ||
    typeof parsed.sideEffectsByEventId !== 'object'
  ) {
    throw new Error('State probe response does not conform to StateProbeSnapshot schema');
  }
  return parsed;
}

export async function postSandboxReset(
  target: ValidatedTarget,
  body: SandboxResetRequest,
  timeoutMs = SECURITY_LIMITS.DEFAULT_STATE_PROBE_TIMEOUT_MS
): Promise<void> {
  const payload = Buffer.from(JSON.stringify(body), 'utf8');
  const res = await dispatchSingle({
    target,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    rawBodyBuffer: payload,
    timeoutMs: Math.min(timeoutMs, SECURITY_LIMITS.MAX_STATE_PROBE_TIMEOUT_MS),
    campaignOriginNs: process.hrtime.bigint(),
  });

  if (res.networkError || res.statusCode === null || res.statusCode < 200 || res.statusCode >= 300) {
    throw new Error(
      `Sandbox reset failed: ${res.networkError ?? `HTTP ${String(res.statusCode)}`}`
    );
  }
}
