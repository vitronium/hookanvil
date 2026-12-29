import crypto from 'node:crypto';
import dns from 'node:dns';
import net from 'node:net';
import type http from 'node:http';
import type { ApiErrorCode, CustomSignerOptions } from '@hookanvil/shared';

// =============================================================================
// Hard Resource Caps (THREAT_MODEL.md Surface 5 & SEC-11)
// =============================================================================

export const SECURITY_LIMITS = {
  MIN_CONCURRENCY: 2,
  MAX_CONCURRENCY: 100,
  MAX_DELIVERIES_PER_CAMPAIGN: 500,
  MAX_ACTIVE_CAMPAIGNS: 4,
  MAX_CAMPAIGN_PAYLOAD_BYTES: 1_048_576, // 1 MiB
  MAX_INBOX_BODY_BYTES: 524_288, // 512 KiB
  MAX_RESPONSE_BODY_BYTES: 262_144, // 256 KiB
  MAX_STORED_INBOX_TOTAL: 500,
  MAX_STORED_INBOX_PER_CHANNEL: 100,
  MAX_STORED_RUNS: 200,
  MIN_DELIVERY_TIMEOUT_MS: 100,
  DEFAULT_DELIVERY_TIMEOUT_MS: 5_000,
  MAX_DELIVERY_TIMEOUT_MS: 30_000,
  DEFAULT_STATE_PROBE_TIMEOUT_MS: 2_000,
  MAX_STATE_PROBE_TIMEOUT_MS: 5_000,
  DEFAULT_CAMPAIGN_TIMEOUT_MS: 60_000,
  MAX_CAMPAIGN_TIMEOUT_MS: 120_000,
  MAX_RETRIES_PER_DELIVERY: 5,
  MAX_CUSTOM_HEADERS: 50,
  MAX_HEADER_VALUE_BYTES: 8_192,
  MAX_SECRET_LENGTH: 512,
  RUNS_RATE_LIMIT_PER_MIN: 20,
  INBOX_RATE_LIMIT_PER_MIN: 120,
} as const;

export const FORBIDDEN_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

export const CHANNEL_NAME_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;
export const HEADER_NAME_REGEX = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/;
export const BUILTIN_SANDBOX_RESET_PATH = /^\/sandbox\/(?:vulnerable|hardened|fault\/[a-z0-9-]+)\/reset$/;

export const FORBIDDEN_CUSTOM_HEADERS = new Set<string>([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'upgrade',
  'te',
  'trailer',
]);

export const SENSITIVE_HEADER_NAMES = new Set<string>([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-secret-key',
]);

const KNOWN_SECRET_PREFIXES = [
  'whsec_',
  'shpss_',
  'ghsec_',
  'lin_wh_',
  'slk_',
  'sk_live_',
  'sk_test_',
  'sk_',
] as const;

const BLOCKED_HOSTNAMES = new Set<string>([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

// =============================================================================
// Structured Security / API Error
// =============================================================================

export type ExtendedErrorCode =
  | ApiErrorCode
  | 'INVALID_HOST'
  | 'INVALID_ORIGIN'
  | 'RATE_LIMITED';

export class HookanvilError extends Error {
  public readonly statusCode: number;
  public readonly code: ExtendedErrorCode;
  public readonly details?: Record<string, unknown>;

  constructor(
    code: ExtendedErrorCode,
    statusCode: number,
    message: string,
    details?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'HookanvilError';
    this.code = code;
    this.statusCode = statusCode;
    this.details = details;
  }

  toEnvelope(): { error: { code: ExtendedErrorCode; message: string; details?: Record<string, unknown> } } {
    return {
      error: {
        code: this.code,
        message: this.message,
        ...(this.details ? { details: this.details } : {}),
      },
    };
  }
}

// =============================================================================
// Secret Redaction & Header Sanitization (SEC-06, SEC-07)
// =============================================================================

export function computeSecretFingerprint(secret: string): string {
  const hash = crypto.createHash('sha256').update(secret, 'utf8').digest('hex').slice(0, 12);
  return `sha256:${hash}`;
}

export function maskSecretPrefix(secret: string): string {
  if (secret.length < 12) {
    return '***';
  }
  const suffix = secret.slice(-4);
  for (const prefix of KNOWN_SECRET_PREFIXES) {
    if (secret.startsWith(prefix)) {
      return `${prefix}***${suffix}`;
    }
  }
  return `***${suffix}`;
}

export function isSensitiveHeader(name: string): boolean {
  return SENSITIVE_HEADER_NAMES.has(name.toLowerCase());
}

export function redactHeaders(
  headers: Record<string, string | string[] | undefined> | null | undefined
): Record<string, string> {
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  if (!headers) return { ...out };
  for (const [key, rawVal] of Object.entries(headers)) {
    if (FORBIDDEN_KEYS.has(key) || rawVal === undefined) continue;
    const val = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal);
    out[key] = isSensitiveHeader(key) ? '[REDACTED]' : val;
  }
  return Object.assign({}, out);
}

/**
 * Strict POSIX single-quote shell escaping (SEC-07).
 * Strips NUL bytes and wraps in single quotes where no shell expansion occurs.
 */
export function shellQuote(value: string): string {
  const sanitized = value.replace(/\0/g, '');
  return `'${sanitized.replace(/'/g, `'\\''`)}'`;
}

// =============================================================================
// Prototype-Pollution Prevention & Input Validation (SEC-09, SEC-10)
// =============================================================================

export function isValidChannelName(channel: string): boolean {
  return CHANNEL_NAME_REGEX.test(channel);
}

export function stripForbiddenKeys<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => stripForbiddenKeys(item)) as unknown as T;
  }
  const clean: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of Object.keys(value as Record<string, unknown>)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    clean[key] = stripForbiddenKeys((value as Record<string, unknown>)[key]);
  }
  return clean as T;
}

export function safeJsonParse<T = unknown>(raw: string): T {
  const parsed = JSON.parse(raw, (key, val: unknown) => {
    if (FORBIDDEN_KEYS.has(key)) {
      return undefined;
    }
    return val;
  }) as T;
  return stripForbiddenKeys(parsed);
}

export function validateCustomHeaders(headers: Record<string, unknown>): Record<string, string> {
  const entries = Object.entries(headers);
  if (entries.length > SECURITY_LIMITS.MAX_CUSTOM_HEADERS) {
    throw new HookanvilError(
      'VALIDATION_ERROR',
      400,
      `Too many custom headers (max ${SECURITY_LIMITS.MAX_CUSTOM_HEADERS}).`
    );
  }
  const validated: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [name, rawValue] of entries) {
    if (FORBIDDEN_KEYS.has(name)) {
      throw new HookanvilError('VALIDATION_ERROR', 400, `Forbidden header key: '${name}'.`);
    }
    if (!HEADER_NAME_REGEX.test(name)) {
      throw new HookanvilError('VALIDATION_ERROR', 400, `Invalid HTTP header name: '${name}'.`);
    }
    if (FORBIDDEN_CUSTOM_HEADERS.has(name.toLowerCase())) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `Header '${name}' is forbidden in custom headers.`
      );
    }
    if (typeof rawValue !== 'string') {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `Header '${name}' value must be a string.`
      );
    }
    if (/[\r\n\0]/.test(rawValue)) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `Header '${name}' contains forbidden CR/LF/NUL characters.`
      );
    }
    if (Buffer.byteLength(rawValue, 'utf8') > SECURITY_LIMITS.MAX_HEADER_VALUE_BYTES) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `Header '${name}' exceeds maximum value size of ${SECURITY_LIMITS.MAX_HEADER_VALUE_BYTES} bytes.`
      );
    }
    validated[name] = rawValue;
  }
  return Object.assign({}, validated);
}

/**
 * Validates user-supplied CustomSignerOptions against SEC-10 header name,
 * forbidden framing header, prototype-pollution, and CRLF rules (AUDIT-02).
 */
export function validateCustomSignerOptions(raw: unknown): CustomSignerOptions | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new HookanvilError('VALIDATION_ERROR', 400, 'customSigner must be a JSON object.');
  }
  const obj = raw as Record<string, unknown>;

  const validateHeaderField = (field: string, val: unknown): string | undefined => {
    if (val === undefined) return undefined;
    if (typeof val !== 'string' || !HEADER_NAME_REGEX.test(val) || FORBIDDEN_KEYS.has(val)) {
      throw new HookanvilError('VALIDATION_ERROR', 400, `Invalid customSigner.${field} header name.`);
    }
    if (FORBIDDEN_CUSTOM_HEADERS.has(val.toLowerCase())) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        `customSigner.${field} cannot override forbidden header '${val}'.`
      );
    }
    return val;
  };

  const signatureHeader = validateHeaderField('signatureHeader', obj['signatureHeader']);
  const timestampHeader = validateHeaderField('timestampHeader', obj['timestampHeader']);
  const deliveryIdHeader = validateHeaderField('deliveryIdHeader', obj['deliveryIdHeader']);

  let signaturePrefix: string | undefined;
  if (obj['signaturePrefix'] !== undefined) {
    if (
      typeof obj['signaturePrefix'] !== 'string' ||
      obj['signaturePrefix'].length > 64 ||
      /[\r\n\0]/.test(obj['signaturePrefix'])
    ) {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        'Invalid customSigner.signaturePrefix (must be string <= 64 chars without CR/LF/NUL).'
      );
    }
    signaturePrefix = obj['signaturePrefix'];
  }

  let encoding: 'hex' | 'base64' | undefined;
  if (obj['encoding'] !== undefined) {
    if (obj['encoding'] !== 'hex' && obj['encoding'] !== 'base64') {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        "customSigner.encoding must be 'hex' or 'base64'."
      );
    }
    encoding = obj['encoding'];
  }

  let includeTimestampInPayload: boolean | undefined;
  if (obj['includeTimestampInPayload'] !== undefined) {
    if (typeof obj['includeTimestampInPayload'] !== 'boolean') {
      throw new HookanvilError(
        'VALIDATION_ERROR',
        400,
        'customSigner.includeTimestampInPayload must be a boolean.'
      );
    }
    includeTimestampInPayload = obj['includeTimestampInPayload'];
  }

  return {
    ...(signatureHeader !== undefined ? { signatureHeader } : {}),
    ...(timestampHeader !== undefined ? { timestampHeader } : {}),
    ...(deliveryIdHeader !== undefined ? { deliveryIdHeader } : {}),
    ...(signaturePrefix !== undefined ? { signaturePrefix } : {}),
    ...(encoding !== undefined ? { encoding } : {}),
    ...(includeTimestampInPayload !== undefined ? { includeTimestampInPayload } : {}),
  };
}

// =============================================================================
// IP Address & CIDR Policy Engine (SEC-01, SEC-02)
// =============================================================================

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = ((num << 8) | octet) >>> 0;
  }
  return num;
}

function ipv4InCidr(ipNum: number, networkStr: string, prefixLen: number): boolean {
  const netNum = parseIpv4ToUint32(networkStr);
  if (netNum === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

function parseIpv6ToGroups(rawIp: string): number[] | null {
  // Strip optional zone ID (e.g. %eth0)
  const ip = rawIp.split('%')[0]!.toLowerCase();
  if (!ip) return null;

  // Handle IPv4-embedded suffix (e.g. ::ffff:169.254.169.254)
  let normalized = ip;
  const lastColon = ip.lastIndexOf(':');
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
    const ipv4Part = ip.slice(lastColon + 1);
    const v4 = parseIpv4ToUint32(ipv4Part);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    normalized = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = normalized.split('::');
  if (doubleColonParts.length > 2) return null;

  const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
  const right = doubleColonParts.length === 2 && doubleColonParts[1] ? doubleColonParts[1].split(':') : [];

  if (doubleColonParts.length === 1) {
    if (left.length !== 8) return null;
  } else {
    if (left.length + right.length >= 8) return null;
  }

  const parseGroup = (g: string): number | null => {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    return parseInt(g, 16);
  };

  const groups: number[] = [];
  for (const g of left) {
    const val = parseGroup(g);
    if (val === null) return null;
    groups.push(val);
  }
  const zerosNeeded = 8 - (left.length + right.length);
  for (let i = 0; i < zerosNeeded; i++) {
    groups.push(0);
  }
  for (const g of right) {
    const val = parseGroup(g);
    if (val === null) return null;
    groups.push(val);
  }
  return groups.length === 8 ? groups : null;
}

function extractEmbeddedIpv4FromIpv6(groups: number[]): number | null {
  const g0 = groups[0]!;
  const g1 = groups[1]!;
  const g2 = groups[2]!;
  const g3 = groups[3]!;
  const g4 = groups[4]!;
  const g5 = groups[5]!;
  const g6 = groups[6]!;
  const g7 = groups[7]!;
  const embeddedV4 = (((g6 & 0xffff) << 16) | (g7 & 0xffff)) >>> 0;

  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return embeddedV4;
  }
  // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated IPv6)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
    return embeddedV4;
  }
  // 64:ff9b::/96 (RFC 6052 Well-Known NAT64 prefix)
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return embeddedV4;
  }
  // ::/96 (deprecated IPv4-compatible IPv6, excluding :: and ::1)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && embeddedV4 > 1) {
    return embeddedV4;
  }
  return null;
}

export interface IpClassification {
  ip: string;
  family: 4 | 6;
  isLoopback: boolean;
  isUnconditionallyBlocked: boolean;
  reason?: string;
}

export function classifyIpAddress(rawIp: string): IpClassification {
  const ip = rawIp.trim().replace(/^\[|\]$/g, '');
  const v4Num = parseIpv4ToUint32(ip);
  if (v4Num !== null) {
    return classifyIpv4Num(ip, v4Num, 4);
  }

  const v6Groups = parseIpv6ToGroups(ip);
  if (v6Groups !== null) {
    // Check IPv4-embedded IPv6 prefixes (::ffff:0:0/96, ::ffff:0:0:0/96, 64:ff9b::/96, ::/96) first (AUDIT-06)
    const embeddedV4 = extractEmbeddedIpv4FromIpv6(v6Groups);
    if (embeddedV4 !== null) {
      return classifyIpv4Num(ip, embeddedV4, 6);
    }

    // 64:ff9b:1::/48 (RFC 8215 local-use NAT64 prefix)
    if (v6Groups[0] === 0x0064 && v6Groups[1] === 0xff9b && v6Groups[2] === 0x0001) {
      return {
        ip,
        family: 6,
        isLoopback: false,
        isUnconditionallyBlocked: true,
        reason: 'Local-use NAT64 prefix (64:ff9b:1::/48) is permanently blocked.',
      };
    }

    // 100::/64 (RFC 6666 discard-only prefix)
    if (
      v6Groups[0] === 0x0100 &&
      v6Groups[1] === 0 &&
      v6Groups[2] === 0 &&
      v6Groups[3] === 0
    ) {
      return {
        ip,
        family: 6,
        isLoopback: false,
        isUnconditionallyBlocked: true,
        reason: 'IPv6 discard prefix (100::/64) is permanently blocked.',
      };
    }

    // ::/128 (unspecified)
    if (v6Groups.every((g) => g === 0)) {
      return {
        ip,
        family: 6,
        isLoopback: false,
        isUnconditionallyBlocked: true,
        reason: 'Unspecified IPv6 address (::/128) is permanently blocked.',
      };
    }

    // ::1 (loopback)
    if (
      v6Groups[0] === 0 &&
      v6Groups[1] === 0 &&
      v6Groups[2] === 0 &&
      v6Groups[3] === 0 &&
      v6Groups[4] === 0 &&
      v6Groups[5] === 0 &&
      v6Groups[6] === 0 &&
      v6Groups[7] === 1
    ) {
      return {
        ip,
        family: 6,
        isLoopback: true,
        isUnconditionallyBlocked: false,
      };
    }

    // fe80::/10 (link-local)
    if ((v6Groups[0]! & 0xffc0) === 0xfe80) {
      return {
        ip,
        family: 6,
        isLoopback: false,
        isUnconditionallyBlocked: true,
        reason: 'IPv6 link-local range (fe80::/10) is permanently blocked.',
      };
    }

    // fd00:ec2::254/128 (AWS IPv6 IMDS)
    if (
      v6Groups[0] === 0xfd00 &&
      v6Groups[1] === 0x0ec2 &&
      v6Groups[2] === 0 &&
      v6Groups[3] === 0 &&
      v6Groups[4] === 0 &&
      v6Groups[5] === 0 &&
      v6Groups[6] === 0 &&
      v6Groups[7] === 0x0254
    ) {
      return {
        ip,
        family: 6,
        isLoopback: false,
        isUnconditionallyBlocked: true,
        reason: 'AWS IPv6 metadata endpoint (fd00:ec2::254) is permanently blocked.',
      };
    }

    // ff00::/8 (multicast)
    if ((v6Groups[0]! & 0xff00) === 0xff00) {
      return {
        ip,
        family: 6,
        isLoopback: false,
        isUnconditionallyBlocked: true,
        reason: 'IPv6 multicast range (ff00::/8) is permanently blocked.',
      };
    }

    return {
      ip,
      family: 6,
      isLoopback: false,
      isUnconditionallyBlocked: false,
    };
  }

  return {
    ip,
    family: 4,
    isLoopback: false,
    isUnconditionallyBlocked: true,
    reason: `Unparseable IP address '${ip}'.`,
  };
}

function classifyIpv4Num(displayIp: string, v4Num: number, family: 4 | 6): IpClassification {
  if (ipv4InCidr(v4Num, '127.0.0.0', 8)) {
    return {
      ip: displayIp,
      family,
      isLoopback: true,
      isUnconditionallyBlocked: false,
    };
  }
  if (ipv4InCidr(v4Num, '169.254.0.0', 16)) {
    return {
      ip: displayIp,
      family,
      isLoopback: false,
      isUnconditionallyBlocked: true,
      reason: 'Cloud metadata / link-local range (169.254.0.0/16) is permanently blocked.',
    };
  }
  if (ipv4InCidr(v4Num, '0.0.0.0', 8)) {
    return {
      ip: displayIp,
      family,
      isLoopback: false,
      isUnconditionallyBlocked: true,
      reason: 'Unspecified IPv4 range (0.0.0.0/8) is permanently blocked.',
    };
  }
  if (ipv4InCidr(v4Num, '100.64.0.0', 10)) {
    return {
      ip: displayIp,
      family,
      isLoopback: false,
      isUnconditionallyBlocked: true,
      reason: 'CGNAT / cloud metadata range (100.64.0.0/10) is permanently blocked.',
    };
  }
  if (ipv4InCidr(v4Num, '224.0.0.0', 4)) {
    return {
      ip: displayIp,
      family,
      isLoopback: false,
      isUnconditionallyBlocked: true,
      reason: 'Multicast IPv4 range (224.0.0.0/4) is permanently blocked.',
    };
  }
  if (ipv4InCidr(v4Num, '240.0.0.0', 4)) {
    return {
      ip: displayIp,
      family,
      isLoopback: false,
      isUnconditionallyBlocked: true,
      reason: 'Reserved/broadcast IPv4 range (240.0.0.0/4) is permanently blocked.',
    };
  }
  return {
    ip: displayIp,
    family,
    isLoopback: false,
    isUnconditionallyBlocked: false,
  };
}

export interface DnsAddressRecord {
  address: string;
  family: number;
}

export type DnsLookupFn = (hostname: string) => Promise<DnsAddressRecord[]>;

export const defaultDnsLookup: DnsLookupFn = async (hostname: string) => {
  const results = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({ address: r.address, family: r.family }));
};

export interface SsrfPolicyOptions {
  allowRemote: boolean;
  localOrigin?: string;
  dnsLookup?: DnsLookupFn;
}

export interface ValidatedTarget {
  url: URL;
  pinnedIp: string;
  pinnedFamily: 4 | 6;
}

/**
 * Validates a target or state-probe URL against SEC-01 and SEC-02 SSRF policy,
 * resolves DNS (when not an IP literal), validates EVERY returned A/AAAA record,
 * and returns a pinned IP + family for socket-level DNS pinning.
 */
export async function validateAndResolveTargetUrl(
  rawInput: string,
  options: SsrfPolicyOptions
): Promise<ValidatedTarget> {
  if (typeof rawInput !== 'string' || rawInput.trim().length === 0) {
    throw new HookanvilError('VALIDATION_ERROR', 400, 'Target URL is required.');
  }

  const trimmed = rawInput.trim();
  const localOriginStr = options.localOrigin ?? 'http://127.0.0.1:4040';
  const localOriginUrl = new URL(localOriginStr);
  let parsed: URL;

  if (trimmed.startsWith('/sandbox/')) {
    try {
      parsed = new URL(trimmed, localOriginUrl);
    } catch {
      throw new HookanvilError('VALIDATION_ERROR', 400, `Invalid relative sandbox URL: '${trimmed}'.`);
    }
    // Block relative path escapes like /sandbox/../api/runs or /sandbox/../../inbox/leak (AUDIT-05)
    if (parsed.origin !== localOriginUrl.origin || !parsed.pathname.startsWith('/sandbox/')) {
      throw new HookanvilError(
        'SSRF_BLOCKED',
        403,
        `Relative sandbox target '${trimmed}' resolved outside /sandbox/.`,
        { url: trimmed }
      );
    }
  } else {
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new HookanvilError('VALIDATION_ERROR', 400, `Malformed URL: '${trimmed}'.`, {
        url: trimmed,
      });
    }
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new HookanvilError(
      'SSRF_BLOCKED',
      403,
      `Protocol '${parsed.protocol}' is forbidden; only http: and https: are permitted.`,
      { url: parsed.toString() }
    );
  }

  if (parsed.username || parsed.password) {
    throw new HookanvilError(
      'VALIDATION_ERROR',
      400,
      'URLs with embedded userinfo (username/password) are not permitted.',
      { url: parsed.origin + parsed.pathname }
    );
  }

  const rawHostname = parsed.hostname.replace(/^\[|\]$/g, '');
  const normalizedHost = rawHostname.toLowerCase().replace(/\.+$/, '');

  if (!normalizedHost) {
    throw new HookanvilError('VALIDATION_ERROR', 400, 'URL hostname is empty.');
  }

  if (BLOCKED_HOSTNAMES.has(normalizedHost)) {
    throw new HookanvilError(
      'SSRF_BLOCKED',
      403,
      `Hostname '${normalizedHost}' is permanently blocked (cloud metadata endpoint).`,
      { url: parsed.toString(), hostname: normalizedHost }
    );
  }

  // Determine whether hostname is an IP literal (IPv4 or IPv6)
  const ipVersion = net.isIP(rawHostname);
  let records: DnsAddressRecord[];

  if (ipVersion === 4 || ipVersion === 6) {
    records = [{ address: rawHostname, family: ipVersion }];
  } else {
    const lookup = options.dnsLookup ?? defaultDnsLookup;
    try {
      records = await lookup(rawHostname);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new HookanvilError(
        'SSRF_BLOCKED',
        403,
        `DNS resolution failed for host '${rawHostname}': ${msg}`,
        { url: parsed.toString(), hostname: rawHostname }
      );
    }
    if (!records || records.length === 0) {
      throw new HookanvilError(
        'SSRF_BLOCKED',
        403,
        `DNS resolution returned no addresses for host '${rawHostname}'.`,
        { url: parsed.toString(), hostname: rawHostname }
      );
    }
  }

  // Validate EVERY returned A/AAAA record; abort if ANY violates policy
  let selected: { address: string; family: 4 | 6 } | null = null;
  for (const rec of records) {
    const info = classifyIpAddress(rec.address);
    if (info.isUnconditionallyBlocked) {
      throw new HookanvilError(
        'SSRF_BLOCKED',
        403,
        `Target host '${rawHostname}' resolved to blocked address '${rec.address}': ${info.reason}`,
        { url: parsed.toString(), address: rec.address }
      );
    }
    if (!options.allowRemote && !info.isLoopback) {
      throw new HookanvilError(
        'SSRF_BLOCKED',
        403,
        `Target host '${rawHostname}' (${rec.address}) is not a loopback address. Start Hookanvil with --allow-remote to permit non-loopback targets.`,
        { url: parsed.toString(), address: rec.address }
      );
    }
    // Prefer IPv4 loopback when both 127.0.0.1 and ::1 exist (avoids ECONNREFUSED on IPv4-only listeners)
    const family: 4 | 6 = rec.family === 6 ? 6 : 4;
    if (!selected || (selected.family === 6 && family === 4)) {
      selected = { address: rec.address, family };
    }
  }

  if (!selected) {
    throw new HookanvilError('SSRF_BLOCKED', 403, `No valid IP address resolved for '${rawHostname}'.`);
  }

  // Prevent self-targeting Hookanvil's own /api/* control plane on localOrigin (AUDIT-05)
  const targetPort = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
  const localPort = localOriginUrl.port || (localOriginUrl.protocol === 'https:' ? '443' : '80');
  if (
    targetPort === localPort &&
    parsed.pathname.startsWith('/api/') &&
    classifyIpAddress(selected.address).isLoopback
  ) {
    throw new HookanvilError(
      'SSRF_BLOCKED',
      403,
      `Targeting Hookanvil's own control-plane API ('${parsed.pathname}') is forbidden.`,
      { url: parsed.toString() }
    );
  }

  return {
    url: parsed,
    pinnedIp: selected.address,
    pinnedFamily: selected.family,
  };
}

/**
 * Creates a Node `http.request` / `https.request` custom `lookup` function
 * that pins the TCP connection to the exact pre-validated IP address (SEC-02).
 */
export function createPinnedLookup(pinnedIp: string, pinnedFamily: 4 | 6) {
  return (
    _hostname: string,
    options: dns.LookupOptions | ((err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void),
    callback?: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void
  ): void => {
    const cb = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'function' ? {} : options;
    if (!cb) return;
    if (opts && opts.all) {
      cb(null, [{ address: pinnedIp, family: pinnedFamily }]);
    } else {
      cb(null, pinnedIp, pinnedFamily);
    }
  };
}

// =============================================================================
// HTTP Control-Plane Guards: Host, Origin/CORS, CSP, Security Headers (SEC-04, SEC-05)
// =============================================================================

export interface HttpGuardConfig {
  bindHost: string;
  port: number;
  devMode?: boolean;
  extraAllowedHosts?: string[];
  extraCorsOrigins?: string[];
}

export function buildAllowedHostSet(config: HttpGuardConfig): Set<string> {
  const p = config.port;
  const set = new Set<string>([
    `127.0.0.1:${p}`,
    `localhost:${p}`,
    `[::1]:${p}`,
  ]);

  if (p === 80 || p === 443) {
    set.add('127.0.0.1');
    set.add('localhost');
    set.add('[::1]');
  }

  const normalizedBind = config.bindHost.toLowerCase();
  if (
    normalizedBind !== '0.0.0.0' &&
    normalizedBind !== '::' &&
    normalizedBind !== '127.0.0.1' &&
    normalizedBind !== 'localhost' &&
    normalizedBind !== '::1'
  ) {
    const formatted = normalizedBind.includes(':') ? `[${normalizedBind}]` : normalizedBind;
    set.add(`${formatted}:${p}`);
  }

  const envHosts = process.env['HOOKANVIL_ALLOWED_HOSTS'];
  if (envHosts) {
    for (const h of envHosts.split(',')) {
      const t = h.trim().toLowerCase();
      if (t) set.add(t);
    }
  }
  if (config.extraAllowedHosts) {
    for (const h of config.extraAllowedHosts) {
      const t = h.trim().toLowerCase();
      if (t) set.add(t);
    }
  }

  return set;
}

export function buildAllowedOriginSet(config: HttpGuardConfig): Set<string> {
  const p = config.port;
  const set = new Set<string>([
    `http://127.0.0.1:${p}`,
    `http://localhost:${p}`,
    `http://[::1]:${p}`,
  ]);

  if (config.devMode || process.env['NODE_ENV'] === 'development') {
    set.add('http://127.0.0.1:5173');
    set.add('http://localhost:5173');
    set.add('http://[::1]:5173');
  }

  const envOrigins = process.env['HOOKANVIL_CORS_ORIGIN'];
  if (envOrigins) {
    for (const o of envOrigins.split(',')) {
      const t = o.trim();
      if (t) set.add(t);
    }
  }
  if (config.extraCorsOrigins) {
    for (const o of config.extraCorsOrigins) {
      const t = o.trim();
      if (t) set.add(t);
    }
  }

  return set;
}

export function isAllowedHostHeader(hostHeader: string | undefined, allowedHosts: Set<string>): boolean {
  if (!hostHeader) return false;
  return allowedHosts.has(hostHeader.trim().toLowerCase());
}

export const WEB_UI_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

export const API_CSP = "default-src 'none'; frame-ancestors 'none'";

export function applySecurityHeaders(res: http.ServerResponse, isHtml = false): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy', isHtml ? WEB_UI_CSP : API_CSP);
}

// =============================================================================
// Sliding-Window Rate Limiter (SEC-11)
// =============================================================================

export class SlidingWindowRateLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly buckets = new Map<string, number[]>();

  constructor(maxRequests: number, windowMs = 60_000) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
  }

  check(key: string, nowMs = Date.now()): { allowed: boolean; retryAfterSec: number } {
    const cutoff = nowMs - this.windowMs;
    const timestamps = this.buckets.get(key) ?? [];
    const recent = timestamps.filter((ts) => ts > cutoff);

    if (recent.length >= this.maxRequests) {
      const oldest = recent[0] ?? nowMs;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      this.buckets.set(key, recent);
      return { allowed: false, retryAfterSec };
    }

    recent.push(nowMs);
    this.buckets.set(key, recent);
    return { allowed: true, retryAfterSec: 0 };
  }

  reset(): void {
    this.buckets.clear();
  }
}
