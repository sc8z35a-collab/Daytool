import type { RateLimitBinding } from '../env.js';
import type { Storage } from '../adapters/storage.js';

export interface RateLimiter {
  /** Returns true when the request may proceed. */
  allow(key: string): Promise<boolean>;
}

/** Workers Rate Limiting binding (fast, per-location; configure "ratelimits" in wrangler.jsonc). */
export class BindingRateLimiter implements RateLimiter {
  constructor(private readonly binding: RateLimitBinding) {}

  async allow(key: string): Promise<boolean> {
    const { success } = await this.binding.limit({ key });
    return success;
  }
}

/**
 * Storage-backed fixed window (exact across locations, costs one write per call).
 * Use it only for low-volume sensitive routes (sign-in, refresh, account deletion).
 */
export class StorageRateLimiter implements RateLimiter {
  constructor(
    private readonly storage: Storage,
    private readonly limit: number,
    private readonly windowSeconds: number,
    private readonly nowSeconds: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  async allow(key: string): Promise<boolean> {
    const now = this.nowSeconds();
    const windowStart = now - (now % this.windowSeconds);
    const count = await this.storage.incrementCounter(`rl:${key}`, windowStart);
    return count <= this.limit;
  }
}

export function clientKey(request: Request, scope: string): string {
  const ip = request.headers.get('cf-connecting-ip') ?? request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ?? 'unknown';
  return `${scope}:${ip}`;
}
