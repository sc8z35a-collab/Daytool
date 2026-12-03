import { HttpError, type RateLimitBinding } from '../env.js';
import type { Storage } from '../adapters/storage.js';

export interface RateLimiter {
  /** Returns true when the request may proceed. */
  allow(key: string): Promise<boolean>;
}

/** Workers Rate Limiting binding (fast, per-location; configure "ratelimits" in wrangler.jsonc). */
export class BindingRateLimiter implements RateLimiter {
  constructor(private readonly binding: RateLimitBinding) {}

  async allow(key: string): Promise<boolean> {
    try {
      const { success } = await this.binding.limit({ key });
      return success === true;
    } catch {
      throw new HttpError(503, 'RATE_LIMITER_UNAVAILABLE', 'Rate limiter temporarily unavailable.');
    }
  }
}

/**
 * Storage-backed fixed window (exact across locations, costs one write per call).
 * Use it only for low-volume sensitive routes (sign-in, refresh, account deletion).
 */
export class StorageRateLimiter implements RateLimiter {
  private readonly safeLimit: number;
  private readonly safeWindowSeconds: number;

  constructor(
    private readonly storage: Storage,
    limit: number,
    windowSeconds: number,
    private readonly nowSeconds: () => number = () => Math.floor(Date.now() / 1000),
  ) {
    this.safeLimit = Number.isFinite(limit) ? Math.max(0, Math.floor(limit)) : 0;
    this.safeWindowSeconds = Number.isFinite(windowSeconds) && windowSeconds >= 1 ? Math.floor(windowSeconds) : 60;
  }

  async allow(key: string): Promise<boolean> {
    if (this.safeLimit <= 0) return false;
    const now = this.nowSeconds();
    const windowStart = now - (now % this.safeWindowSeconds);
    const count = await this.storage.incrementCounter(`rl:${key}`, windowStart);
    return count <= this.safeLimit;
  }
}

function shortHash(input: string): string {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

function extractClientIp(request: Request): string {
  const raw = request.headers.get('cf-connecting-ip') ?? request.headers.get('x-forwarded-for')?.split(',')[0] ?? '';
  const cleaned = raw.trim().replace(/[^0-9a-fA-F:.,%-]/g, '').slice(0, 64);
  return cleaned || 'unknown';
}

/** Legacy IP-only key (retained for backwards compatibility). Prefer authenticatedClientKey or unauthenticatedClientKey. */
export function clientKey(request: Request, scope: string): string {
  return `${scope}:${extractClientIp(request)}`;
}

/**
 * CG-NAT-aware pre-auth key: combines IP with a short hash of client hints/UA so unrelated
 * mobile devices sharing a carrier NAT IP are less likely to throttle each other.
 */
export function unauthenticatedClientKey(request: Request, scope: string, extraHint?: string): string {
  const ip = extractClientIp(request);
  const ua = (request.headers.get('user-agent') ?? '').slice(0, 256);
  const hint = extraHint ? `${ua}|${extraHint.slice(0, 256)}` : ua;
  return `${scope}:${ip}:${shortHash(hint)}`;
}

/** Preferred rate-limit key after authentication (Cloudflare recommends keying by user/device ID rather than IP). */
export function authenticatedClientKey(userId: string, deviceId: string, scope: string): string {
  return `${scope}:u:${userId}:d:${deviceId}`;
}
