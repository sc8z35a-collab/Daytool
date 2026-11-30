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
});
