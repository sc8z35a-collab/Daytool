import { beforeEach, describe, expect, it } from 'vitest';
import { MemoryStorage } from '../src/adapters/memory_storage.js';
import { MemoryTelemetry } from '../src/adapters/telemetry.js';
import { clearGoogleJwksCache } from '../src/auth/google_jwks.js';
import { routeRequest } from '../src/index.js';
import { verifyAuditChain } from '../src/security/audit_log.js';
import { WEB_CLIENT_ID, createDeviceKey, createGoogleSigner, makeEnv } from './helpers.js';

const BASE = 'https://api.example.com';
const NOW = 1_800_000_000;
const allowAll = { allow: async () => true };

describe('end-to-end: sign-in → DPoP API → refresh → app-config → deletion', () => {
  beforeEach(() => clearGoogleJwksCache());

  it('runs the full session lifecycle', async () => {
    const env = makeEnv();
    const storage = new MemoryStorage();
    const telemetry = new MemoryTelemetry();
    const google = await createGoogleSigner();
    const deviceId = 'device-abcdef0123456789';
    const device = await createDeviceKey(deviceId);
    const opts = { storage, telemetry, fetcher: google.fetcher, nowSeconds: () => NOW, rateLimiter: allowAll };

    const nonce = 'nonce-0123456789abcdef';
    const idToken = await google.signIdToken({
      iss: 'https://accounts.google.com', aud: WEB_CLIENT_ID, sub: 'google-sub-1', email: 'alice@example.com',
      email_verified: true, name: 'Alice', iat: NOW - 10, exp: NOW + 3600, nonce,
    });
    const signIn = (n: string, token: string) =>
      routeRequest(new Request(`${BASE}/v1/auth/google`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: token, nonce: n, deviceId, devicePublicKey: device.publicJwk }),
      }), env, opts);

    const res = await signIn(nonce, idToken);
    expect(res.status).toBe(200);
    const session = (await res.json()) as { accessToken: string; refreshToken: string; user: { id: string } };

    // Replaying the same sign-in request (same nonce) is rejected.
    expect((await signIn(nonce, idToken)).status).toBe(401);

    // Authenticated call requires both the bearer token and a fresh DPoP proof.
    const meUrl = `${BASE}/v1/me`;
    const noProof = await routeRequest(new Request(meUrl, { headers: { authorization: `Bearer ${session.accessToken}` } }), env, opts);
    expect(noProof.status).toBe(401);
    const me = await routeRequest(new Request(meUrl, {
      headers: { authorization: `Bearer ${session.accessToken}`, 'dpop-proof': await device.proof('GET', meUrl, NOW, session.accessToken) },
    }), env, opts);
    expect(me.status).toBe(200);
    expect(await me.json()).toEqual({ userId: session.user.id, deviceId });

    // Refresh rotation; reusing the old refresh token revokes the family.
    const refresh = (token: string) => routeRequest(new Request(`${BASE}/v1/auth/refresh`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ refreshToken: token }),
    }), env, opts);
    const r1 = await refresh(session.refreshToken);
    expect(r1.status).toBe(200);
    const rotated = (await r1.json()) as { refreshToken: string };
    expect((await refresh(session.refreshToken)).status).toBe(401);
    expect((await refresh(rotated.refreshToken)).status).toBe(401);
    expect(telemetry.events.some((e) => e.event === 'refresh_reuse_detected')).toBe(true);

    // Remote config: forced update for old versions, reachable without auth.
    const put = await routeRequest(new Request(`${BASE}/v1/admin/app-config`, {
      method: 'PUT', headers: { authorization: `Bearer ${env.ADMIN_TOKEN}`, 'content-type': 'application/json' },
      body: JSON.stringify({ minVersionCode: 10, latestVersionCode: 12, updatePolicy: 'soft', killedVersionCodes: [], features: {} }),
    }), env, opts);
    expect(put.status).toBe(200);
    const cfg = await routeRequest(new Request(`${BASE}/v1/app-config`, { headers: { 'x-app-version-code': '9' } }), env, opts);
    expect(((await cfg.json()) as { update: string }).update).toBe('forced');
    const badAdmin = await routeRequest(new Request(`${BASE}/v1/admin/app-config`, { method: 'PUT', headers: { authorization: 'Bearer nope' }, body: '{}' }), env, opts);
    expect(badAdmin.status).toBe(401);

    // In-app account deletion removes the user and their sessions.
    const del = await routeRequest(new Request(`${BASE}/v1/account`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${session.accessToken}`, 'dpop-proof': await device.proof('DELETE', `${BASE}/v1/account`, NOW, session.accessToken) },
    }), env, opts);
    expect(del.status).toBe(200);
    expect(storage.users.size).toBe(0);
    expect(storage.refreshTokens.size).toBe(0);

    // The audit trail stayed intact and PII-free.
    expect(await verifyAuditChain(storage.audit)).toEqual({ ok: true });
    expect(storage.audit.map((a) => a.detail).join(' ')).not.toContain('alice@example.com');
  });

  it('rejects ID tokens for other audiences, unverified e-mails and wrong nonces', async () => {
    const env = makeEnv();
    const google = await createGoogleSigner();
    const device = await createDeviceKey('device-abcdef0123456789');
    const opts = { storage: new MemoryStorage(), fetcher: google.fetcher, nowSeconds: () => NOW, rateLimiter: allowAll };
    const base = { iss: 'accounts.google.com', sub: 's', email: 'b@example.com', email_verified: true, iat: NOW, exp: NOW + 600, nonce: 'nonce-0123456789abcdef' };
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ ...base, aud: 'evil.apps.googleusercontent.com' }, 'nonce-0123456789abcdef'],
      [{ ...base, aud: WEB_CLIENT_ID, email_verified: false }, 'nonce-0123456789abcdef'],
      [{ ...base, aud: WEB_CLIENT_ID }, 'nonce-ffffffffffffffff'],
    ];
    for (const [claims, nonce] of cases) {
      const res = await routeRequest(new Request(`${BASE}/v1/auth/google`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: await google.signIdToken(claims), nonce, deviceId: 'device-abcdef0123456789', devicePublicKey: device.publicJwk }),
      }), env, opts);
      expect(res.status).toBe(401);
    }
  });

  it('serves the web account-deletion page with a strict CSP', async () => {
    const res = await routeRequest(new Request(`${BASE}/account/delete`), makeEnv(), { storage: new MemoryStorage() });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toContain("default-src 'none'");
    const html = await res.text();
    expect(html).toContain(WEB_CLIENT_ID);
    expect(html).toContain('アカウントとデータの削除');
  });

  it('applies rate limiting to sensitive routes', async () => {
    const res = await routeRequest(new Request(`${BASE}/v1/auth/refresh`, { method: 'POST', body: '{}' }), makeEnv(), {
      storage: new MemoryStorage(),
      rateLimiter: { allow: async () => false },
    });
    expect(res.status).toBe(429);
  });
});
