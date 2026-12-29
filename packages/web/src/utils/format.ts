import {
  isFaultBugId,
  type FaultBugId,
  type ProviderId,
} from '@hookanvil/shared';

export function formatMs(ms: number | null | undefined, digits = 1): string {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return '—';
  if (ms >= 1000) {
    return `${(ms / 1000).toFixed(2)}s`;
  }
  if (ms < 1 && ms > 0) {
    return `${(ms * 1000).toFixed(0)}µs`;
  }
  return `${ms.toFixed(digits)}ms`;
}

export function formatLatencyUs(us: number | null | undefined): string {
  if (us === null || us === undefined || Number.isNaN(us)) return '—';
  if (us < 1000) {
    return `${Math.round(us)}µs`;
  }
  const ms = us / 1000;
  if (ms >= 1000) {
    return `${(ms / 1000).toFixed(2)}s`;
  }
  return `${ms.toFixed(ms < 10 ? 2 : 1)}ms`;
}

export function formatSkewUs(us: number | null | undefined): string {
  if (us === null || us === undefined || Number.isNaN(us)) return '—';
  if (us < 1000) {
    return `${Math.round(us)} µs`;
  }
  return `${(us / 1000).toFixed(2)} ms`;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.round((Date.now() - ts) / 1000);
  if (diffSec < 5) return 'just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function formatClockTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function formatUnixSec(tsSec: number | null | undefined): string {
  if (tsSec === null || tsSec === undefined) return '—';
  const d = new Date(tsSec * 1000);
  if (Number.isNaN(d.getTime())) return String(tsSec);
  return `${tsSec} (${d.toISOString()})`;
}

export function tryPrettyJson(raw: string | null | undefined): {
  formatted: string;
  isJson: boolean;
} {
  if (!raw) return { formatted: '', isJson: false };
  try {
    const parsed: unknown = JSON.parse(raw);
    return { formatted: JSON.stringify(parsed, null, 2), isJson: true };
  } catch {
    return { formatted: raw, isJson: false };
  }
}

export function shortenTargetUrl(url: string): string {
  try {
    const u = new URL(url);
    const path = u.pathname === '/' ? '' : u.pathname;
    return `${u.host}${path}`;
  } catch {
    return url;
  }
}

export function isValidChannel(channel: string): boolean {
  return /^[a-zA-Z0-9_-]{1,64}$/.test(channel);
}

export function getEngineOrigin(): string {
  if (typeof window === 'undefined') {
    return 'http://127.0.0.1:4040';
  }
  const { protocol, hostname, port, origin } = window.location;
  // When running Vite dev server locally, API/sandbox endpoints live on 127.0.0.1:4040
  if (port === '5173' && (hostname === '127.0.0.1' || hostname === 'localhost')) {
    return `${protocol}//127.0.0.1:4040`;
  }
  if (origin && origin !== 'null') {
    return origin;
  }
  return 'http://127.0.0.1:4040';
}

export type TargetPreset = 'vulnerable' | 'hardened' | 'fault' | 'custom';

export function buildSandboxUrls(
  preset: Exclude<TargetPreset, 'custom'>,
  provider: ProviderId,
  faultBugId: FaultBugId = 'toctou-race'
): { targetUrl: string; stateProbeUrl: string; sandboxResetUrl: string } {
  const base = getEngineOrigin();
  if (preset === 'fault') {
    return {
      targetUrl: `${base}/sandbox/fault/${faultBugId}/${provider}`,
      stateProbeUrl: `${base}/sandbox/fault/${faultBugId}/state`,
      sandboxResetUrl: `${base}/sandbox/fault/${faultBugId}/reset`,
    };
  }
  return {
    targetUrl: `${base}/sandbox/${preset}/${provider}`,
    stateProbeUrl: `${base}/sandbox/${preset}/state`,
    sandboxResetUrl: `${base}/sandbox/${preset}/reset`,
  };
}

export interface InferredSandboxTarget {
  preset: TargetPreset;
  faultBugId?: FaultBugId;
  defaultStateProbeUrl: string;
  defaultSandboxResetUrl: string;
}

export function inferSandboxTarget(
  targetUrl: string | null | undefined
): InferredSandboxTarget {
  const trimmed = (targetUrl ?? '').trim();
  if (!trimmed) {
    return {
      preset: 'custom',
      defaultStateProbeUrl: '',
      defaultSandboxResetUrl: '',
    };
  }

  let originPrefix = '';
  let pathname = trimmed;

  if (trimmed.startsWith('/')) {
    const qIdx = trimmed.indexOf('?');
    pathname = qIdx >= 0 ? trimmed.slice(0, qIdx) : trimmed;
  } else {
    try {
      const parsed = new URL(trimmed);
      originPrefix = parsed.origin;
      pathname = parsed.pathname;
    } catch {
      return {
        preset: 'custom',
        defaultStateProbeUrl: '',
        defaultSandboxResetUrl: '',
      };
    }
  }

  if (/^\/sandbox\/hardened(?:\/|$)/.test(pathname)) {
    return {
      preset: 'hardened',
      defaultStateProbeUrl: `${originPrefix}/sandbox/hardened/state`,
      defaultSandboxResetUrl: `${originPrefix}/sandbox/hardened/reset`,
    };
  }

  if (/^\/sandbox\/vulnerable(?:\/|$)/.test(pathname)) {
    return {
      preset: 'vulnerable',
      defaultStateProbeUrl: `${originPrefix}/sandbox/vulnerable/state`,
      defaultSandboxResetUrl: `${originPrefix}/sandbox/vulnerable/reset`,
    };
  }

  const faultMatch = /^\/sandbox\/fault\/([^/]+)(?:\/|$)/.exec(pathname);
  if (faultMatch && faultMatch[1] && isFaultBugId(faultMatch[1])) {
    const bugId = faultMatch[1];
    return {
      preset: 'fault',
      faultBugId: bugId,
      defaultStateProbeUrl: `${originPrefix}/sandbox/fault/${bugId}/state`,
      defaultSandboxResetUrl: `${originPrefix}/sandbox/fault/${bugId}/reset`,
    };
  }

  return {
    preset: 'custom',
    defaultStateProbeUrl: '',
    defaultSandboxResetUrl: '',
  };
}

export function randomSeed(): number {
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    return (buf[0] ?? 42) % 1000000;
  }
  return Math.floor(Math.random() * 999999) + 1;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', 'true');
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export function formatSignedDelta(
  value: number | null | undefined,
  suffix = '',
  digits = 0
): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '—';
  const rounded = digits > 0 ? value.toFixed(digits) : String(Math.round(value));
  if (value > 0) return `+${rounded}${suffix}`;
  return `${rounded}${suffix}`;
}
