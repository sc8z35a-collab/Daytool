import { applyD1Migrations, env } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';
import { routeRequest } from '../src/index.js';

function refreshRequest(ip?: string): Request {
  return new Request('https://api.daytool.test/v1/auth/refresh', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(ip ? { 'cf-connecting-ip': ip } : {}),
    },
    body: JSON.stringify({ refreshToken: 'not-a-real-refresh-token', deviceId: 'dev-rl' }),
  });
}

describe('Secua Z1 sign-in rate limit', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  });

  it('answers 429 with Retry-After once one IP exceeds 20 sign-in requests a minute', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 20; i++) {
      statuses.push((await routeRequest(refreshRequest('203.0.113.7'), env)).status);
    }
    expect(statuses.every((s) => s === 401)).toBe(true); // invalid token, but not limited

    const limited = await routeRequest(refreshRequest('203.0.113.7'), env);
    expect(limited.status).toBe(429);
    expect(limited.headers.get('retry-after')).toBe('60');
    const body = (await limited.json()) as { error: { code: string } };
    expect(body.error.code).toBe('RATE_LIMITED');

    // Another client is not affected
    expect((await routeRequest(refreshRequest('198.51.100.9'), env)).status).toBe(401);
  });

  it('does not limit requests without a client IP (local tools)', async () => {
    for (let i = 0; i < 25; i++) {
      expect((await routeRequest(refreshRequest(), env)).status).toBe(401);
    }
  });

  it('fails closed with 503 when the rate limiter throws', async () => {
    const brokenLimiter: RateLimit = {
      async limit() {
        throw new Error('simulated limiter outage');
      },
    };
    const res = await routeRequest(refreshRequest('203.0.113.99'), {
      ...env,
      AUTH_RATE_LIMITER: brokenLimiter,
    });
    expect(res.status).toBe(503);
    expect(res.headers.get('retry-after')).toBe('30');
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe('RATE_LIMITER_UNAVAILABLE');
  });

  it('enforces rate limiting on /v1/sync', async () => {
    let count = 0;
    const strictSyncLimiter: RateLimit = {
      async limit() {
        count++;
        return { success: count <= 2 };
      },
    };
    const syncReq = () =>
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'cf-connecting-ip': '198.51.100.55',
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      });

    expect((await routeRequest(syncReq(), { ...env, SYNC_RATE_LIMITER: strictSyncLimiter })).status).toBe(401);
    expect((await routeRequest(syncReq(), { ...env, SYNC_RATE_LIMITER: strictSyncLimiter })).status).toBe(401);
    const blocked = await routeRequest(syncReq(), { ...env, SYNC_RATE_LIMITER: strictSyncLimiter });
    expect(blocked.status).toBe(429);
    expect(((await blocked.json()) as { error: { code: string } }).error.code).toBe('RATE_LIMITED');
  });
});
