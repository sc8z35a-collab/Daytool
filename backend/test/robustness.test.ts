import { applyD1Migrations, env } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';
import { routeRequest } from '../src/index.js';
import { generateOpaqueRefreshToken, sha256Hex, signAccessToken } from '../src/auth/jwt.js';
import { DELTA_PAGE_LIMIT } from '../src/routes/sync.js';

async function seedUser(userId: string): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT OR IGNORE INTO users (id, google_sub, email, display_name, avatar_url, created_at, updated_at, last_login_at)
     VALUES (?1, ?2, ?3, NULL, NULL, ?4, ?4, ?4)`,
  )
    .bind(userId, `sub-${userId}`, `${userId}@example.com`, now)
    .run();
}

async function bearer(userId: string, deviceId: string): Promise<string> {
  const { token } = await signAccessToken(
    { userId, deviceId, email: `${userId}@example.com`, ttlSeconds: 3600 },
    env.JWT_SECRET,
  );
  return `Bearer ${token}`;
}

function syncRequest(auth: string, lastSyncedAt: number): Request {
  return new Request('https://api.daytool.test/v1/sync', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: auth },
    body: JSON.stringify({ lastSyncedAt, settings: [], exportLogs: [] }),
  });
}

function refreshRequest(refreshToken: string, deviceId: string): Request {
  return new Request('https://api.daytool.test/v1/auth/refresh', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ refreshToken, deviceId }),
  });
}

describe('Delta pagination, rotation race and malformed tokens', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
    await seedUser('user-page');
    await seedUser('user-race');
  });

  it('never skips rows when a delta page is full (hasMore + cursor at the cut)', async () => {
    const total = DELTA_PAGE_LIMIT + 37;
    const base = 1_000_000;
    const statements = [];
    for (let i = 0; i < total; i++) {
      statements.push(
        env.DB.prepare(
          `INSERT INTO user_settings (user_id, setting_key, setting_value, updated_at, deleted_at)
           VALUES ('user-page', ?1, '"v"', ?2, NULL)`,
        ).bind(`k${String(i).padStart(4, '0')}`, base + i),
      );
    }
    await env.DB.batch(statements);
    const auth = await bearer('user-page', 'dev-page');

    const seen = new Set<string>();
    let cursor = 0;
    let rounds = 0;
    for (;;) {
      rounds++;
      const res = await routeRequest(syncRequest(auth, cursor), env);
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        serverTimeMs: number;
        hasMore: boolean;
        settings: { settingKey: string }[];
      };
      for (const s of body.settings) seen.add(s.settingKey);
      expect(body.serverTimeMs).toBeGreaterThanOrEqual(cursor);
      cursor = body.serverTimeMs;
      if (!body.hasMore) break;
      expect(rounds).toBeLessThan(5);
    }

    expect(rounds).toBe(2);
    expect(seen.size).toBe(total);
  });

  it('lets only one of two concurrent refreshes with the same token rotate it', async () => {
    const token = generateOpaqueRefreshToken();
    const now = Date.now();
    await env.DB.prepare(
      `INSERT INTO refresh_tokens (token_hash, user_id, device_id, expires_at, revoked_at, created_at)
       VALUES (?1, 'user-race', 'dev-race', ?2, NULL, ?3)`,
    )
      .bind(await sha256Hex(token), now + 3_600_000, now)
      .run();

    const [a, b] = await Promise.all([
      routeRequest(refreshRequest(token, 'dev-race'), env),
      routeRequest(refreshRequest(token, 'dev-race'), env),
    ]);
    const statuses = [a.status, b.status].sort();
    expect(statuses).not.toEqual([200, 200]);

    const live = await env.DB.prepare(
      `SELECT COUNT(*) AS n FROM refresh_tokens
       WHERE user_id = 'user-race' AND device_id = 'dev-race' AND revoked_at IS NULL`,
    ).first<{ n: number }>();
    expect(live?.n ?? 0).toBeLessThanOrEqual(1);
  });

  it('answers a malformed access-token signature with 401, not 500', async () => {
    const b64url = (s: string) =>
      btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const token = `${b64url('{"alg":"HS256","typ":"JWT"}')}.${b64url('{"sub":"x"}')}.!!!`;
    const res = await routeRequest(syncRequest(`Bearer ${token}`, 0), env);
    expect(res.status).toBe(401);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe('INVALID_ACCESS_TOKEN');
  });
});
