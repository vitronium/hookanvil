import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_CONCURRENCY,
  DEFAULT_ACK_TIMEOUT_MS,
  DEFAULT_SEED,
  DEFAULT_SERVER_HOST,
  DEFAULT_SERVER_PORT,
  HOOKANVIL_VERSION,
  PROVIDER_SPECS,
  SANDBOX_DEFAULT_PRIMARY_SECRET,
  SANDBOX_DEFAULT_SECONDARY_SECRET,
  SCENARIO_SPECS,
  isFaultBugId,
  isProviderId,
  type CreateRunResponse,
  type HealthResponse,
  type InboxIngestResponse,
  type PromoteCaptureRequest,
  type PromoteCaptureResponse,
  type ProviderId,
  type SandboxResetRequest,
} from '@hookanvil/shared';
import { computeRunDiff } from './diff.js';
import { generateJUnitXml, generateSafeCurlReproducer } from './junit.js';
import { detectProviderFromHeaders } from './providers.js';
import { SandboxRegistry } from './sandboxes.js';
import {
  CampaignRunner,
  type ExtendedCreateRunRequest,
  type SseBroadcastEvent,
} from './scheduler.js';
import {
  BUILTIN_SANDBOX_RESET_PATH,
  FORBIDDEN_KEYS,
  HookanvilError,
  SECURITY_LIMITS,
  SlidingWindowRateLimiter,
  applySecurityHeaders,
  buildAllowedHostSet,
  buildAllowedOriginSet,
  isAllowedHostHeader,
  isValidChannelName,
  redactHeaders,
  safeJsonParse,
  type DnsLookupFn,
} from './security.js';
import { HookanvilStorage } from './storage.js';

export interface ServerOptions {
  host?: string;
  port?: number;
  sandboxPort?: number;
  dbPath?: string;
  storage?: HookanvilStorage;
  allowRemote?: boolean;
  devMode?: boolean;
  webDistDir?: string;
  disableRateLimits?: boolean;
  disableConcurrencyCap?: boolean;
  dnsLookup?: DnsLookupFn;
  extraAllowedHosts?: string[];
  extraCorsOrigins?: string[];
}

export interface HookanvilServerHandle {
  server: http.Server;
  sandboxServer: http.Server | null;
  host: string;
  port: number;
  sandboxPort: number | null;
  origin: string;
  storage: HookanvilStorage;
  runner: CampaignRunner;
  sandboxes: SandboxRegistry;
  close: () => Promise<void>;
}

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

function resolveDefaultWebDistDir(): string {
  const thisDir = path.dirname(fileURLToPath(import.meta.url));
  // packages/engine/dist -> packages/web/dist
  return path.resolve(thisDir, '../../web/dist');
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders?: Record<string, string>
): void {
  const payload = JSON.stringify(body);
  applySecurityHeaders(res, false);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Length', Buffer.byteLength(payload, 'utf8'));
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      res.setHeader(k, v);
    }
  }
  res.end(payload);
}

function safeDecodeUriComponent(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new HookanvilError('VALIDATION_ERROR', 400, 'Malformed URL path parameter.');
  }
}

function sendError(res: http.ServerResponse, err: HookanvilError, extraHeaders?: Record<string, string>): void {
  const headers: Record<string, string> = { ...(extraHeaders ?? {}) };
  // AUDIT-08: Close keep-alive connection cleanly when aborting oversized 413 bodies
  if (err.statusCode === 413) {
    headers['Connection'] = 'close';
  }
  sendJson(res, err.statusCode, err.toEnvelope(), headers);
}

/**
 * Reads an HTTP request body as a raw Buffer while enforcing a strict streaming byte cap.
 * Immediately stops reading and throws 413 PAYLOAD_TOO_LARGE if maxBytes is exceeded (SEC-11).
 */
function readRawBodyLimited(req: http.IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const contentLengthHeader = req.headers['content-length'];
    if (contentLengthHeader) {
      const declared = Number(contentLengthHeader);
      if (Number.isFinite(declared) && declared > maxBytes) {
        req.resume();
        reject(
          new HookanvilError(
            'PAYLOAD_TOO_LARGE',
            413,
            `Request payload (${declared} bytes) exceeds limit of ${maxBytes} bytes.`
          )
        );
        return;
      }
    }

    const chunks: Buffer[] = [];
    let total = 0;
    let failed = false;

    req.on('data', (chunk: Buffer | string) => {
      if (failed) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.byteLength;
      if (total > maxBytes) {
        failed = true;
        req.pause();
        reject(
          new HookanvilError(
            'PAYLOAD_TOO_LARGE',
            413,
            `Request payload exceeded maximum allowed size of ${maxBytes} bytes.`
          )
        );
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (failed) return;
      resolve(Buffer.concat(chunks, total));
    });

    req.on('error', (err) => {
      if (failed) return;
      failed = true;
      reject(err);
    });
  });
}

async function readJsonBody<T>(req: http.IncomingMessage, maxBytes: number): Promise<T> {
  const raw = await readRawBodyLimited(req, maxBytes);
  if (raw.byteLength === 0) {
    return {} as T;
  }
  try {
    return safeJsonParse<T>(raw.toString('utf8'));
  } catch {
    throw new HookanvilError('VALIDATION_ERROR', 400, 'Malformed JSON request body.');
  }
}

function writeSseFrame(res: http.ServerResponse, event: string, data: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function getHeaderSingle(req: http.IncomingMessage, name: string): string | undefined {
  const val = req.headers[name.toLowerCase()];
  return Array.isArray(val) ? val[0] : val;
}

function requestHasBody(req: http.IncomingMessage): boolean {
  const cl = getHeaderSingle(req, 'content-length');
  if (cl && Number(cl) > 0) return true;
  if (getHeaderSingle(req, 'transfer-encoding')) return true;
  return false;
}

export async function createHookanvilServer(
  opts: ServerOptions = {}
): Promise<HookanvilServerHandle> {
  const host = opts.host ?? DEFAULT_SERVER_HOST;
  const requestedPort = opts.port ?? DEFAULT_SERVER_PORT;
  const allowRemote = opts.allowRemote ?? false;
  const startedAtMs = Date.now();
  const ownsStorage = !opts.storage;
  const storage = opts.storage ?? new HookanvilStorage(opts.dbPath ?? ':memory:');
  const sandboxes = new SandboxRegistry();
  const webDistDir = opts.webDistDir ?? resolveDefaultWebDistDir();

  // Temporary localOrigin updated once server binds its actual port (supports port: 0)
  const runner = new CampaignRunner({
    storage,
    allowRemote,
    localOrigin: `http://127.0.0.1:${requestedPort}`,
    dnsLookup: opts.dnsLookup,
    disableConcurrencyCap: opts.disableConcurrencyCap,
  });

  const runsLimiter = new SlidingWindowRateLimiter(SECURITY_LIMITS.RUNS_RATE_LIMIT_PER_MIN, 60_000);
  const inboxLimiter = new SlidingWindowRateLimiter(SECURITY_LIMITS.INBOX_RATE_LIMIT_PER_MIN, 60_000);
  const openSseStreams = new Set<http.ServerResponse>();

  let allowedHosts = new Set<string>();
  let allowedOrigins = new Set<string>();
  let actualPort = requestedPort;
  let origin = `http://127.0.0.1:${requestedPort}`;

  const handleSandboxRoute = async (
    req: http.IncomingMessage,
    res: http.ServerResponse,
    pathname: string,
    method: string
  ): Promise<boolean> => {
    if (!pathname.startsWith('/sandbox/')) return false;

    const parts = pathname.split('/').filter(Boolean);
    // /sandbox/(vulnerable|hardened)/(state|reset|:provider)
    if (parts.length === 3 && (parts[1] === 'vulnerable' || parts[1] === 'hardened')) {
      const mode = parts[1];
      const action = parts[2]!;
      const instance = sandboxes.getInstance(mode)!;

      if (action === 'state' && method === 'GET') {
        sendJson(res, 200, instance.getStateSnapshot());
        return true;
      }
      if (action === 'reset' && method === 'POST') {
        const body = await readJsonBody<SandboxResetRequest>(req, 64 * 1024);
        sendJson(res, 200, instance.reset(body));
        return true;
      }
      if (method === 'POST' && isProviderId(action)) {
        const rawBody = await readRawBodyLimited(req, SECURITY_LIMITS.MAX_CAMPAIGN_PAYLOAD_BYTES);
        const result = await instance.handleWebhook(
          action,
          req.headers as Record<string, string | string[] | undefined>,
          rawBody
        );
        sendJson(res, result.statusCode, result.body);
        return true;
      }
    }

    // /sandbox/fault/:bugId/(state|reset|:provider)
    if (parts.length === 4 && parts[1] === 'fault') {
      const bugIdRaw = parts[2]!;
      const action = parts[3]!;
      if (!isFaultBugId(bugIdRaw)) {
        sendError(
          res,
          new HookanvilError('NOT_FOUND', 404, `Unknown fault sandbox bugId: '${bugIdRaw}'.`)
        );
        return true;
      }
      const instance = sandboxes.getInstance('fault', bugIdRaw)!;

      if (action === 'state' && method === 'GET') {
        sendJson(res, 200, instance.getStateSnapshot());
        return true;
      }
      if (action === 'reset' && method === 'POST') {
        const body = await readJsonBody<SandboxResetRequest>(req, 64 * 1024);
        sendJson(res, 200, instance.reset(body));
        return true;
      }
      if (method === 'POST' && isProviderId(action)) {
        const rawBody = await readRawBodyLimited(req, SECURITY_LIMITS.MAX_CAMPAIGN_PAYLOAD_BYTES);
        const result = await instance.handleWebhook(
          action,
          req.headers as Record<string, string | string[] | undefined>,
          rawBody
        );
        sendJson(res, result.statusCode, result.body);
        return true;
      }
    }

    sendError(res, new HookanvilError('NOT_FOUND', 404, `Sandbox endpoint not found: ${pathname}`));
    return true;
  };

  const handleRequest = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    const method = (req.method ?? 'GET').toUpperCase();
    const rawUrl = req.url ?? '/';

    // -------------------------------------------------------------------------
    // 1. Strict Host Header Allowlist (SEC-04: DNS Rebinding Defense)
    // -------------------------------------------------------------------------
    const hostHeader = getHeaderSingle(req, 'host');
    if (!isAllowedHostHeader(hostHeader, allowedHosts)) {
      sendError(
        res,
        new HookanvilError(
          'INVALID_HOST',
          403,
          `Host header '${hostHeader ?? ''}' is not in the Hookanvil allowlist.`
        )
      );
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl, origin);
    } catch {
      sendError(res, new HookanvilError('VALIDATION_ERROR', 400, 'Malformed request URL.'));
      return;
    }
    const pathname = parsedUrl.pathname;

    // -------------------------------------------------------------------------
    // 2. Strict CORS & Origin Validation (SEC-05, AUDIT-04)
    // -------------------------------------------------------------------------
    res.setHeader('Vary', 'Origin');
    const originHeader = getHeaderSingle(req, 'origin');
    const isApiRoute = pathname.startsWith('/api/');
    const isSandboxResetRoute = BUILTIN_SANDBOX_RESET_PATH.test(pathname);
    const isProtectedControlRoute = isApiRoute || isSandboxResetRoute;
    const isStateChanging = method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';

    if (originHeader) {
      if (allowedOrigins.has(originHeader)) {
        res.setHeader('Access-Control-Allow-Origin', originHeader);
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept');
      } else if (isProtectedControlRoute && (isStateChanging || method === 'OPTIONS')) {
        sendError(
          res,
          new HookanvilError(
            'INVALID_ORIGIN',
            403,
            `Cross-origin request from '${originHeader}' is forbidden.`
          )
        );
        return;
      }
    }

    if (method === 'OPTIONS') {
      applySecurityHeaders(res, false);
      res.statusCode = 204;
      res.end();
      return;
    }

    // Require Content-Type: application/json on state-changing /api/* and /sandbox/*/reset routes with a body (SEC-05, AUDIT-04)
    if (isProtectedControlRoute && isStateChanging && requestHasBody(req)) {
      const ct = (getHeaderSingle(req, 'content-type') ?? '').toLowerCase();
      if (!ct.includes('application/json')) {
        sendError(
          res,
          new HookanvilError(
            'VALIDATION_ERROR',
            415,
            'State-changing control-plane endpoints require Content-Type: application/json.'
          )
        );
        return;
      }
    }

    try {
      // -----------------------------------------------------------------------
      // 3. Built-in Reference Sandboxes (/sandbox/*)
      // -----------------------------------------------------------------------
      if (pathname.startsWith('/sandbox/')) {
        await handleSandboxRoute(req, res, pathname, method);
        return;
      }

      // -----------------------------------------------------------------------
      // 4. Live Capture-to-Chaos Inbox Ingestion (ALL /inbox/:channel)
      // -----------------------------------------------------------------------
      if (pathname.startsWith('/inbox/')) {
        // Validate raw path segment before decoding so %2f / .. / <script> fail with 400 (SEC-10)
        const rawPathOnly = rawUrl.split('?')[0] ?? '';
        const rawChannel = rawPathOnly.slice('/inbox/'.length);
        if (!isValidChannelName(rawChannel)) {
          sendError(
            res,
            new HookanvilError(
              'VALIDATION_ERROR',
              400,
              `Invalid inbox channel name. Must match /^[a-zA-Z0-9_-]{1,64}$/.`
            )
          );
          return;
        }

        if (!opts.disableRateLimits) {
          const rl = inboxLimiter.check('inbox');
          if (!rl.allowed) {
            sendError(
              res,
              new HookanvilError(
                'RATE_LIMITED',
                429,
                'Inbox capture rate limit exceeded (120 req/min).'
              ),
              { 'Retry-After': String(rl.retryAfterSec) }
            );
            return;
          }
        }

        // Strict 512 KiB streaming cap before buffering (SEC-11)
        const rawBodyBuf = await readRawBodyLimited(req, SECURITY_LIMITS.MAX_INBOX_BODY_BYTES);
        const rawBodyStr = rawBodyBuf.toString('utf8');
        const captureId = `cap_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
        const receivedAt = new Date().toISOString();
        const detectedProvider = detectProviderFromHeaders(
          req.headers as Record<string, string | string[] | undefined>
        );

        const queryDict: Record<string, string> = Object.create(null) as Record<string, string>;
        for (const [k, v] of parsedUrl.searchParams.entries()) {
          if (FORBIDDEN_KEYS.has(k)) continue;
          queryDict[k] = v;
        }
        const queryObj = Object.assign({}, queryDict);

        storage.insertInboxCapture({
          id: captureId,
          channel: rawChannel,
          method,
          path: pathname,
          query: queryObj,
          headers: redactHeaders(req.headers as Record<string, string | string[] | undefined>),
          rawBody: rawBodyStr,
          byteLength: rawBodyBuf.byteLength,
          contentType: getHeaderSingle(req, 'content-type') ?? null,
          detectedProvider,
          sourceIp: req.socket.remoteAddress ?? null,
          receivedAt,
        });

        const payload: InboxIngestResponse = {
          captured: true,
          captureId,
          channel: rawChannel,
          receivedAt,
          detectedProvider,
          byteLength: rawBodyBuf.byteLength,
        };
        sendJson(res, 200, payload);
        return;
      }

      // -----------------------------------------------------------------------
      // 5. Control Plane REST & SSE API (/api/*)
      // -----------------------------------------------------------------------
      if (isApiRoute) {
        // GET /api/health
        if (pathname === '/api/health' && method === 'GET') {
          const health: HealthResponse = {
            status: 'ok',
            version: HOOKANVIL_VERSION,
            uptimeMs: Date.now() - startedAtMs,
            sqlite: storage.getHealth(),
            allowRemoteTargets: allowRemote,
            activeRuns: runner.getActiveRunCount(),
            sandboxDefaults: {
              primarySecret: SANDBOX_DEFAULT_PRIMARY_SECRET,
              secondarySecret: SANDBOX_DEFAULT_SECONDARY_SECRET,
            },
          };
          sendJson(res, 200, health);
          return;
        }

        // GET /api/providers
        if (pathname === '/api/providers' && method === 'GET') {
          sendJson(res, 200, { providers: PROVIDER_SPECS });
          return;
        }

        // GET /api/scenarios
        if (pathname === '/api/scenarios' && method === 'GET') {
          sendJson(res, 200, { scenarios: SCENARIO_SPECS });
          return;
        }

        // GET /api/runs
        if (pathname === '/api/runs' && method === 'GET') {
          const limitParam = parsedUrl.searchParams.get('limit');
          const offsetParam = parsedUrl.searchParams.get('offset');
          const providerParam = parsedUrl.searchParams.get('provider') ?? undefined;
          const statusParam = parsedUrl.searchParams.get('status') ?? undefined;

          const limit = limitParam ? Math.min(200, Math.max(1, Number(limitParam) || 50)) : 50;
          const offset = offsetParam ? Math.max(0, Number(offsetParam) || 0) : 0;
          sendJson(
            res,
            200,
            storage.listRuns({ limit, offset, provider: providerParam, status: statusParam })
          );
          return;
        }

        // POST /api/runs -> 202 Accepted
        if (pathname === '/api/runs' && method === 'POST') {
          if (!opts.disableRateLimits) {
            const rl = runsLimiter.check('runs');
            if (!rl.allowed) {
              sendError(
                res,
                new HookanvilError(
                  'RATE_LIMITED',
                  429,
                  'Campaign launch rate limit exceeded (20 runs/min).'
                ),
                { 'Retry-After': String(rl.retryAfterSec) }
              );
              return;
            }
          }

          // Allow slight envelope overhead above 1 MiB customPayload; prepareCampaign enforces exact 1 MiB payload cap
          const body = await readJsonBody<ExtendedCreateRunRequest>(
            req,
            SECURITY_LIMITS.MAX_CAMPAIGN_PAYLOAD_BYTES + 64 * 1024
          );
          const prepared = await runner.prepareCampaign(body);
          runner.startCampaignAsync(prepared);

          const response: CreateRunResponse = {
            runId: prepared.runId,
            status: 'running',
            seed: prepared.config.seed,
            createdAt: prepared.createdAt,
          };
          sendJson(res, 202, response);
          return;
        }

        // GET /api/diff?base=:idA&head=:idB
        if (pathname === '/api/diff' && method === 'GET') {
          const baseId = parsedUrl.searchParams.get('base');
          const headId = parsedUrl.searchParams.get('head');
          if (!baseId || !headId) {
            sendError(
              res,
              new HookanvilError('VALIDATION_ERROR', 400, 'Both base and head query params are required.')
            );
            return;
          }
          const baseDetail = storage.getRunDetail(baseId);
          if (!baseDetail) {
            sendError(res, new HookanvilError('NOT_FOUND', 404, `Base run '${baseId}' not found.`));
            return;
          }
          const headDetail = storage.getRunDetail(headId);
          if (!headDetail) {
            sendError(res, new HookanvilError('NOT_FOUND', 404, `Head run '${headId}' not found.`));
            return;
          }
          sendJson(res, 200, computeRunDiff(baseDetail, headDetail));
          return;
        }

        // GET /api/inbox
        if (pathname === '/api/inbox' && method === 'GET') {
          const channelParam = parsedUrl.searchParams.get('channel') ?? undefined;
          const limitParam = parsedUrl.searchParams.get('limit');
          const limit = limitParam ? Math.min(200, Math.max(1, Number(limitParam) || 50)) : 50;
          sendJson(res, 200, storage.listInboxCaptures({ channel: channelParam, limit }));
          return;
        }

        // /api/inbox/:id and /api/inbox/:id/promote
        const inboxMatch = /^\/api\/inbox\/([^/]+)(?:\/(promote))?$/.exec(pathname);
        if (inboxMatch) {
          const captureId = safeDecodeUriComponent(inboxMatch[1]!);
          const sub = inboxMatch[2];

          if (!sub && method === 'GET') {
            const capture = storage.getInboxCapture(captureId);
            if (!capture) {
              sendError(res, new HookanvilError('NOT_FOUND', 404, `Capture '${captureId}' not found.`));
              return;
            }
            sendJson(res, 200, { capture });
            return;
          }

          if (!sub && method === 'DELETE') {
            const deleted = storage.deleteInboxCapture(captureId);
            if (!deleted) {
              sendError(res, new HookanvilError('NOT_FOUND', 404, `Capture '${captureId}' not found.`));
              return;
            }
            sendJson(res, 200, { deleted: true, captureId });
            return;
          }

          if (sub === 'promote' && method === 'POST') {
            const capture = storage.getInboxCapture(captureId);
            if (!capture) {
              sendError(res, new HookanvilError('NOT_FOUND', 404, `Capture '${captureId}' not found.`));
              return;
            }
            const reqBody = await readJsonBody<PromoteCaptureRequest>(req, 64 * 1024);
            const chosenProvider: ProviderId =
              reqBody.provider && isProviderId(reqBody.provider)
                ? reqBody.provider
                : capture.detectedProvider ?? 'custom';

            const targetUrl =
              reqBody.targetUrl && reqBody.targetUrl.trim().length > 0
                ? reqBody.targetUrl.trim()
                : `${origin}/sandbox/hardened/${chosenProvider}`;

            // QA-01: Populate matching stateProbeUrl & sandboxResetUrl for built-in sandbox targets (null for custom)
            let stateProbeUrl: string | null = null;
            let sandboxResetUrl: string | null = null;
            try {
              const targetParsed = new URL(targetUrl, origin);
              const sandboxVh = /^\/sandbox\/(vulnerable|hardened)\/[^/]+$/.exec(targetParsed.pathname);
              const sandboxFault = /^\/sandbox\/fault\/([^/]+)\/[^/]+$/.exec(targetParsed.pathname);
              const basePrefix = targetUrl.startsWith('/sandbox/') ? '' : targetParsed.origin;
              if (sandboxVh) {
                stateProbeUrl = `${basePrefix}/sandbox/${sandboxVh[1]!}/state`;
                sandboxResetUrl = `${basePrefix}/sandbox/${sandboxVh[1]!}/reset`;
              } else if (sandboxFault) {
                stateProbeUrl = `${basePrefix}/sandbox/fault/${sandboxFault[1]!}/state`;
                sandboxResetUrl = `${basePrefix}/sandbox/fault/${sandboxFault[1]!}/reset`;
              }
            } catch {
              // Non-sandbox / malformed custom target keeps null stateProbeUrl & sandboxResetUrl
            }

            const customPayload =
              capture.parsedJson && typeof capture.parsedJson === 'object' && !Array.isArray(capture.parsedJson)
                ? (capture.parsedJson as Record<string, unknown>)
                : capture.rawBody;

            const response: PromoteCaptureResponse = {
              captureId,
              suggestedConfig: {
                provider: chosenProvider,
                scenarioId: 'custom-replay',
                targetUrl,
                stateProbeUrl,
                sandboxResetUrl,
                seed: DEFAULT_SEED,
                concurrency: DEFAULT_CONCURRENCY,
                ackTimeoutMs: DEFAULT_ACK_TIMEOUT_MS,
                customPayload,
                sourceCaptureId: captureId,
                label: `Replay ${capture.channel} (${captureId.slice(0, 10)})`,
                secretPlaceholder: '$HOOKANVIL_SECRET',
              },
            };
            sendJson(res, 200, response);
            return;
          }
        }

        // /api/runs/:id, /stream, /junit, /curl/:deliveryId
        const runCurlMatch = /^\/api\/runs\/([^/]+)\/curl\/([^/]+)$/.exec(pathname);
        if (runCurlMatch && method === 'GET') {
          const runId = safeDecodeUriComponent(runCurlMatch[1]!);
          const deliveryId = safeDecodeUriComponent(runCurlMatch[2]!);
          const delivery = storage.getDelivery(runId, deliveryId);
          if (!delivery) {
            sendError(
              res,
              new HookanvilError(
                'NOT_FOUND',
                404,
                `Delivery '${deliveryId}' not found in run '${runId}'.`
              )
            );
            return;
          }
          const includePlaceholder =
            parsedUrl.searchParams.get('includeSecretPlaceholder') !== 'false';
          sendJson(res, 200, generateSafeCurlReproducer(runId, delivery, includePlaceholder));
          return;
        }

        const runSubMatch = /^\/api\/runs\/([^/]+)(?:\/(stream|junit))?$/.exec(pathname);
        if (runSubMatch) {
          const runId = safeDecodeUriComponent(runSubMatch[1]!);
          const sub = runSubMatch[2];

          if (!sub && method === 'GET') {
            const detail = storage.getRunDetail(runId);
            if (!detail) {
              sendError(res, new HookanvilError('NOT_FOUND', 404, `Run '${runId}' not found.`));
              return;
            }
            sendJson(res, 200, detail);
            return;
          }

          if (!sub && method === 'DELETE') {
            const deleted = storage.deleteRun(runId);
            if (!deleted) {
              sendError(res, new HookanvilError('NOT_FOUND', 404, `Run '${runId}' not found.`));
              return;
            }
            sendJson(res, 200, { deleted: true, runId });
            return;
          }

          if (sub === 'junit' && method === 'GET') {
            const detail = storage.getRunDetail(runId);
            if (!detail) {
              sendError(res, new HookanvilError('NOT_FOUND', 404, `Run '${runId}' not found.`));
              return;
            }
            const xml = generateJUnitXml(detail);
            applySecurityHeaders(res, false);
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/xml; charset=utf-8');
            res.setHeader('Content-Length', Buffer.byteLength(xml, 'utf8'));
            res.end(xml);
            return;
          }

          if (sub === 'stream' && method === 'GET') {
            const detail = storage.getRunDetail(runId);
            if (!detail) {
              sendError(res, new HookanvilError('NOT_FOUND', 404, `Run '${runId}' not found.`));
              return;
            }

            applySecurityHeaders(res, false);
            res.statusCode = 200;
            res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
            res.setHeader('Cache-Control', 'no-cache, no-transform');
            res.setHeader('Connection', 'keep-alive');
            res.flushHeaders?.();

            // If run already finished, replay summary events immediately and close (CONTRACTS.md 3.2)
            if (detail.run.status === 'completed' || detail.run.status === 'failed') {
              writeSseFrame(res, 'run.started', {
                runId: detail.run.id,
                seed: detail.run.seed,
                provider: detail.run.provider,
                scenarioId: detail.run.scenarioId,
                targetUrl: detail.run.targetUrl,
                totalPlannedDeliveries: detail.deliveries.length,
                startedAt: detail.run.startedAt ?? detail.run.createdAt,
              });
              for (const pillar of detail.pillars) {
                const invs = detail.invariants.filter((i) => i.pillarId === pillar.pillarId);
                writeSseFrame(res, 'pillar.scored', { runId, pillar, invariants: invs });
              }
              if (detail.run.status === 'completed') {
                writeSseFrame(res, 'run.completed', {
                  runId,
                  status: 'completed',
                  verdict: detail.run.verdict ?? 'FAIL',
                  score: detail.run.score ?? 0,
                  durationMs: detail.run.durationMs ?? 0,
                  finishedAt: detail.run.finishedAt ?? new Date().toISOString(),
                });
              } else {
                writeSseFrame(res, 'run.failed', {
                  runId,
                  status: 'failed',
                  error: detail.run.error ?? { code: 'INTERNAL_ERROR', message: 'Run failed.' },
                  finishedAt: detail.run.finishedAt ?? new Date().toISOString(),
                });
              }
              res.end();
              return;
            }

            // Live subscription with replay of buffered in-progress events (QA-02)
            openSseStreams.add(res);
            let streamEnded = false;
            const unsubscribe = runner.subscribeWithReplay(runId, (evt: SseBroadcastEvent) => {
              if (streamEnded) return;
              writeSseFrame(res, evt.event, evt.data);
              if (evt.event === 'run.completed' || evt.event === 'run.failed') {
                streamEnded = true;
                unsubscribe();
                openSseStreams.delete(res);
                res.end();
              }
            });

            if (streamEnded) {
              return;
            }

            // Re-check race in case run completed right between DB read and subscribeWithReplay
            const afterSub = storage.getRunDetail(runId);
            if (afterSub && (afterSub.run.status === 'completed' || afterSub.run.status === 'failed')) {
              streamEnded = true;
              unsubscribe();
              openSseStreams.delete(res);
              writeSseFrame(res, 'run.started', {
                runId: afterSub.run.id,
                seed: afterSub.run.seed,
                provider: afterSub.run.provider,
                scenarioId: afterSub.run.scenarioId,
                targetUrl: afterSub.run.targetUrl,
                totalPlannedDeliveries: afterSub.deliveries.length,
                startedAt: afterSub.run.startedAt ?? afterSub.run.createdAt,
              });
              for (const pillar of afterSub.pillars) {
                const invs = afterSub.invariants.filter((i) => i.pillarId === pillar.pillarId);
                writeSseFrame(res, 'pillar.scored', { runId, pillar, invariants: invs });
              }
              if (afterSub.run.status === 'completed') {
                writeSseFrame(res, 'run.completed', {
                  runId,
                  status: 'completed',
                  verdict: afterSub.run.verdict ?? 'FAIL',
                  score: afterSub.run.score ?? 0,
                  durationMs: afterSub.run.durationMs ?? 0,
                  finishedAt: afterSub.run.finishedAt ?? new Date().toISOString(),
                });
              } else {
                writeSseFrame(res, 'run.failed', {
                  runId,
                  status: 'failed',
                  error: afterSub.run.error ?? { code: 'INTERNAL_ERROR', message: 'Run failed.' },
                  finishedAt: afterSub.run.finishedAt ?? new Date().toISOString(),
                });
              }
              res.end();
              return;
            }

            req.on('close', () => {
              streamEnded = true;
              unsubscribe();
              openSseStreams.delete(res);
            });
            return;
          }
        }

        sendError(res, new HookanvilError('NOT_FOUND', 404, `API route not found: ${method} ${pathname}`));
        return;
      }

      // -----------------------------------------------------------------------
      // 6. Static Web UI Serving + SPA Fallback (packages/web/dist)
      // -----------------------------------------------------------------------
      if (method === 'GET' || method === 'HEAD') {
        const served = serveStaticWebAsset(res, webDistDir, pathname, method === 'HEAD');
        if (served) return;
      }

      sendError(res, new HookanvilError('NOT_FOUND', 404, `Route not found: ${method} ${pathname}`));
    } catch (err) {
      if (err instanceof HookanvilError) {
        sendError(res, err);
        return;
      }
      const message = err instanceof Error ? err.message : 'Unexpected internal error';
      sendError(res, new HookanvilError('INTERNAL_ERROR', 500, message));
    }
  };

  const server = http.createServer((req, res) => {
    void handleRequest(req, res);
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(requestedPort, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  actualPort = typeof addr === 'object' && addr ? addr.port : requestedPort;
  const loopbackHost = host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host;
  origin = `http://${loopbackHost.includes(':') ? `[${loopbackHost}]` : loopbackHost}:${actualPort}`;
  runner.setLocalOrigin(origin);

  allowedHosts = buildAllowedHostSet({
    bindHost: host,
    port: actualPort,
    devMode: opts.devMode,
    extraAllowedHosts: opts.extraAllowedHosts,
  });
  allowedOrigins = buildAllowedOriginSet({
    bindHost: host,
    port: actualPort,
    devMode: opts.devMode,
    extraCorsOrigins: opts.extraCorsOrigins,
  });

  // Optional standalone sandbox listener (--sandbox-port)
  let sandboxServer: http.Server | null = null;
  let actualSandboxPort: number | null = null;

  if (opts.sandboxPort !== undefined) {
    let sandboxAllowedHosts = new Set<string>();
    let sandboxAllowedOrigins = new Set<string>();
    sandboxServer = http.createServer((req, res) => {
      const hostHeader = getHeaderSingle(req, 'host');
      if (!isAllowedHostHeader(hostHeader, sandboxAllowedHosts)) {
        sendError(
          res,
          new HookanvilError(
            'INVALID_HOST',
            403,
            `Host header '${hostHeader ?? ''}' is not allowed on sandbox listener.`
          )
        );
        return;
      }
      const method = (req.method ?? 'GET').toUpperCase();
      let pathname = '/';
      try {
        pathname = new URL(req.url ?? '/', `http://127.0.0.1:${actualSandboxPort ?? opts.sandboxPort}`).pathname;
      } catch {
        sendError(res, new HookanvilError('VALIDATION_ERROR', 400, 'Malformed URL.'));
        return;
      }

      // AUDIT-04: Enforce Origin allowlist and Content-Type: application/json on /sandbox/*/reset
      const isReset = BUILTIN_SANDBOX_RESET_PATH.test(pathname);
      res.setHeader('Vary', 'Origin');
      const originHdr = getHeaderSingle(req, 'origin');
      if (originHdr && isReset && !sandboxAllowedOrigins.has(originHdr)) {
        sendError(
          res,
          new HookanvilError(
            'INVALID_ORIGIN',
            403,
            `Cross-origin request from '${originHdr}' to sandbox reset is forbidden.`
          )
        );
        return;
      }
      if (isReset && method === 'POST' && requestHasBody(req)) {
        const ct = (getHeaderSingle(req, 'content-type') ?? '').toLowerCase();
        if (!ct.includes('application/json')) {
          sendError(
            res,
            new HookanvilError(
              'VALIDATION_ERROR',
              415,
              'Sandbox reset endpoint requires Content-Type: application/json.'
            )
          );
          return;
        }
      }

      // AUDIT-03: Catch rejections cleanly so malformed JSON / 413 never crash Node
      void handleSandboxRoute(req, res, pathname, method)
        .then((handled) => {
          if (!handled) {
            sendError(res, new HookanvilError('NOT_FOUND', 404, `Not found: ${pathname}`));
          }
        })
        .catch((err: unknown) => {
          if (err instanceof HookanvilError) {
            sendError(res, err);
            return;
          }
          const message = err instanceof Error ? err.message : 'Unexpected internal error';
          sendError(res, new HookanvilError('INTERNAL_ERROR', 500, message));
        });
    });

    await new Promise<void>((resolve, reject) => {
      sandboxServer!.once('error', reject);
      sandboxServer!.listen(opts.sandboxPort, '127.0.0.1', () => {
        sandboxServer!.removeListener('error', reject);
        resolve();
      });
    });

    const sAddr = sandboxServer.address();
    actualSandboxPort = typeof sAddr === 'object' && sAddr ? sAddr.port : opts.sandboxPort;
    sandboxAllowedHosts = buildAllowedHostSet({
      bindHost: '127.0.0.1',
      port: actualSandboxPort,
    });
    sandboxAllowedOrigins = buildAllowedOriginSet({
      bindHost: '127.0.0.1',
      port: actualSandboxPort,
      devMode: opts.devMode,
      extraCorsOrigins: opts.extraCorsOrigins,
    });
  }

  const close = async (): Promise<void> => {
    for (const stream of openSseStreams) {
      try {
        stream.end();
      } catch {
        // ignore
      }
    }
    openSseStreams.clear();

    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    });

    if (sandboxServer) {
      await new Promise<void>((resolve) => {
        sandboxServer!.close(() => resolve());
        sandboxServer!.closeAllConnections?.();
      });
    }

    if (ownsStorage) {
      storage.close();
    }
  };

  return {
    server,
    sandboxServer,
    host,
    port: actualPort,
    sandboxPort: actualSandboxPort,
    origin,
    storage,
    runner,
    sandboxes,
    close,
  };
}

function serveStaticWebAsset(
  res: http.ServerResponse,
  webDistDir: string,
  pathname: string,
  headOnly: boolean
): boolean {
  if (!fs.existsSync(webDistDir)) return false;

  const rootResolved = path.resolve(webDistDir);
  const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const candidate = path.resolve(rootResolved, relPath);

  // Strict path traversal guard
  if (!candidate.startsWith(rootResolved + path.sep) && candidate !== rootResolved) {
    return false;
  }

  let filePath: string | null = null;
  if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
    filePath = candidate;
  } else if (!path.extname(pathname)) {
    const indexHtml = path.join(rootResolved, 'index.html');
    if (fs.existsSync(indexHtml) && fs.statSync(indexHtml).isFile()) {
      filePath = indexHtml;
    }
  }

  if (!filePath) return false;

  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
  const isHtml = ext === '.html';
  const content = fs.readFileSync(filePath);

  applySecurityHeaders(res, isHtml);
  res.statusCode = 200;
  res.setHeader('Content-Type', contentType);
  res.setHeader('Content-Length', content.byteLength);
  if (!isHtml) {
    res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
  } else {
    res.setHeader('Cache-Control', 'no-cache');
  }
  if (headOnly) {
    res.end();
  } else {
    res.end(content);
  }
  return true;
}
