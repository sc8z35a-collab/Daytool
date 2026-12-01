import { applyD1Migrations, env } from 'cloudflare:test';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { routeRequest } from '../src/index.js';
import { clearJwksCacheForTesting } from '../src/auth/google_jwks.js';
import { sha256Hex, verifyAccessToken } from '../src/auth/jwt.js';

interface RsaKeyBundle {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JsonWebKey & { kid: string; alg: string; use: string };
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function generateRsaKeyBundle(kid: string): Promise<RsaKeyBundle> {
  const keyPair = (await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;

  const publicJwk = (await crypto.subtle.exportKey('jwk', keyPair.publicKey)) as JsonWebKey;
  return {
    kid,
    privateKey: keyPair.privateKey,
    publicJwk: {
      ...publicJwk,
      kid,
      alg: 'RS256',
      use: 'sig',
    },
  };
}

async function signGoogleIdToken(
  bundle: RsaKeyBundle,
  claims: Record<string, unknown>,
): Promise<string> {
  const header = toBase64Url(
    new TextEncoder().encode(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: bundle.kid })),
  );
  const payload = toBase64Url(new TextEncoder().encode(JSON.stringify(claims)));
  const input = `${header}.${payload}`;
  const sigBuf = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    bundle.privateKey,
    new TextEncoder().encode(input),
  );
  return `${input}.${toBase64Url(new Uint8Array(sigBuf))}`;
}

function createJwksFetcher(getKeys: () => Array<JsonWebKey & { kid: string }>) {
  let fetchCount = 0;
  const fetcher: typeof fetch = async () => {
    fetchCount++;
    return new Response(JSON.stringify({ keys: getKeys() }), {
      status: 200,
      headers: {
        'content-type': 'application/json',
        'cache-control': 'public, max-age=3600',
      },
    });
  };
  return { fetcher, getFetchCount: () => fetchCount };
}

describe('DAYTOOL Auth (Real RS256 JWKS + HS256 JWT + Refresh Rotation)', () => {
  let keyV1: RsaKeyBundle;
  let keyV2: RsaKeyBundle;

  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
    keyV1 = await generateRsaKeyBundle('google-key-v1');
    keyV2 = await generateRsaKeyBundle('google-key-v2');
  });

  beforeEach(async () => {
    await clearJwksCacheForTesting(env.GOOGLE_JWKS_URL);
  });

  it('verifies a valid Google ID token, creates D1 user, and issues HS256 JWT + Refresh Token', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const idToken = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-001',
      email: 'alice@example.com',
      email_verified: true,
      name: 'Alice',
      picture: 'https://example.com/alice.png',
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });

    const { fetcher, getFetchCount } = createJwksFetcher(() => [keyV1.publicJwk]);

    const req = new Request('https://api.daytool.test/v1/auth/google', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ idToken, deviceId: 'device-pixel-9' }),
    });
    const res = await routeRequest(req, env, fetcher);
    expect(res.status).toBe(200);
    expect(getFetchCount()).toBe(1);

    const data = (await res.json()) as {
      accessToken: string;
      refreshToken: string;
      user: { id: string; email: string; displayName: string };
    };
    expect(data.user.email).toBe('alice@example.com');
    expect(data.user.displayName).toBe('Alice');
    expect(data.refreshToken.length).toBeGreaterThan(20);

    const verifiedJwt = await verifyAccessToken(data.accessToken, env.JWT_SECRET);
    expect(verifiedJwt.sub).toBe(data.user.id);
    expect(verifiedJwt.deviceId).toBe('device-pixel-9');

    // Second sign-in reuses cached JWKS without re-fetching
    const res2 = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken, deviceId: 'device-pixel-9' }),
      }),
      env,
      fetcher,
    );
    expect(res2.status).toBe(200);
    expect(getFetchCount()).toBe(1);
  });

  it('rejects tampered signature, expired token, and wrong audience', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const { fetcher } = createJwksFetcher(() => [keyV1.publicJwk]);

    const validToken = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-002',
      email: 'bob@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });

    // Tamper signature
    const parts = validToken.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${parts[2]!.slice(0, -4)}AAAA`;
    const tamperedRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: tampered, deviceId: 'dev-1' }),
      }),
      env,
      fetcher,
    );
    expect(tamperedRes.status).toBe(401);
    expect(((await tamperedRes.json()) as { error: { code: string } }).error.code).toBe(
      'INVALID_SIGNATURE',
    );

    // Expired token
    const expiredToken = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-002',
      email: 'bob@example.com',
      email_verified: true,
      iat: nowSec - 7200,
      exp: nowSec - 3600,
    });
    const expiredRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: expiredToken, deviceId: 'dev-1' }),
      }),
      env,
      fetcher,
    );
    expect(expiredRes.status).toBe(401);
    expect(((await expiredRes.json()) as { error: { code: string } }).error.code).toBe(
      'TOKEN_EXPIRED',
    );

    // Wrong audience
    const wrongAudToken = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'other-app.apps.googleusercontent.com',
      sub: 'google-sub-002',
      email: 'bob@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const wrongAudRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: wrongAudToken, deviceId: 'dev-1' }),
      }),
      env,
      fetcher,
    );
    expect(wrongAudRes.status).toBe(401);
    expect(((await wrongAudRes.json()) as { error: { code: string } }).error.code).toBe(
      'INVALID_AUDIENCE',
    );
  });

  it('automatically refreshes JWKS once when encountering a rotated kid', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    let activeKeys = [keyV1.publicJwk];
    const { fetcher, getFetchCount } = createJwksFetcher(() => activeKeys);

    // Seed cache with keyV1
    const tokenV1 = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-rot',
      email: 'rot@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const r1 = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: tokenV1, deviceId: 'dev-rot' }),
      }),
      env,
      fetcher,
    );
    expect(r1.status).toBe(200);
    expect(getFetchCount()).toBe(1);

    // Rotate server JWKS to keyV2 and send token signed by keyV2
    activeKeys = [keyV2.publicJwk];
    const tokenV2 = await signGoogleIdToken(keyV2, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-rot',
      email: 'rot@example.com',
      email_verified: true,
      iat: nowSec - 5,
      exp: nowSec + 3600,
    });
    const r2 = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: tokenV2, deviceId: 'dev-rot' }),
      }),
      env,
      fetcher,
    );
    expect(r2.status).toBe(200);
    expect(getFetchCount()).toBe(2);
  });

  it('rotates refresh tokens, rejects revoked/expired refresh tokens cleanly, and supports logout', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const idToken = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-refresh',
      email: 'refresh@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const { fetcher } = createJwksFetcher(() => [keyV1.publicJwk]);

    const loginRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken, deviceId: 'dev-ref' }),
      }),
      env,
      fetcher,
    );
    const loginBody = (await loginRes.json()) as {
      accessToken: string;
      refreshToken: string;
    };

    // Refresh once -> rotates token
    const refreshRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          refreshToken: loginBody.refreshToken,
          deviceId: 'dev-ref',
        }),
      }),
      env,
    );
    expect(refreshRes.status).toBe(200);
    const rotated = (await refreshRes.json()) as {
      accessToken: string;
      refreshToken: string;
    };
    expect(rotated.refreshToken).not.toBe(loginBody.refreshToken);

    // Force-expire rotated token in D1 to test long-offline expiration handling
    const rotatedHash = await sha256Hex(rotated.refreshToken);
    await env.DB.prepare('UPDATE refresh_tokens SET expires_at = ?1 WHERE token_hash = ?2')
      .bind(Date.now() - 1000, rotatedHash)
      .run();

    const expiredRefreshRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          refreshToken: rotated.refreshToken,
          deviceId: 'dev-ref',
        }),
      }),
      env,
    );
    expect(expiredRefreshRes.status).toBe(401);
    expect(((await expiredRefreshRes.json()) as { error: { code: string } }).error.code).toBe(
      'REFRESH_TOKEN_EXPIRED',
    );

    // Logout with valid access token
    const logoutRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/logout', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${rotated.accessToken}`,
        },
        body: JSON.stringify({ deviceId: 'dev-ref' }),
      }),
      env,
    );
    expect(logoutRes.status).toBe(200);
  });

  it('enforces enterprise security headers, 512KB DoS guard, and RFC 9700 reuse revocation', async () => {
    const healthRes = await routeRequest(new Request('https://api.daytool.test/v1/health'), env);
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers.get('strict-transport-security')).toContain('max-age=');
    expect(healthRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(healthRes.headers.get('x-frame-options')).toBe('DENY');
    expect(healthRes.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(healthRes.headers.get('cache-control')).toBe('no-store');

    // Oversized body > 512KB -> 413 PAYLOAD_TOO_LARGE
    const hugeBody = JSON.stringify({ idToken: 'x'.repeat(600_000), deviceId: 'dev-dos' });
    const dosRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: hugeBody,
      }),
      env,
    );
    expect(dosRes.status).toBe(413);
    expect(((await dosRes.json()) as { error: { code: string } }).error.code).toBe(
      'PAYLOAD_TOO_LARGE',
    );

    // RFC 9700 Token Theft Detection: replaying an already-rotated token revokes the active rotated successor
    const nowSec = Math.floor(Date.now() / 1000);
    const idToken = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-theft',
      email: 'theft@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const { fetcher } = createJwksFetcher(() => [keyV1.publicJwk]);

    const loginRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken, deviceId: 'dev-theft' }),
      }),
      env,
      fetcher,
    );
    const { refreshToken: token1 } = (await loginRes.json()) as { refreshToken: string };

    const rotRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: token1, deviceId: 'dev-theft' }),
      }),
      env,
    );
    expect(rotRes.status).toBe(200);
    const { refreshToken: token2 } = (await rotRes.json()) as { refreshToken: string };

    // Attacker replays revoked token1 -> rejected AND revokes active token2
    const replayRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: token1, deviceId: 'dev-theft' }),
      }),
      env,
    );
    expect(replayRes.status).toBe(401);
    expect(((await replayRes.json()) as { error: { code: string } }).error.code).toBe(
      'REFRESH_TOKEN_REVOKED',
    );

    // Legitimate successor token2 is now also revoked to contain theft
    const afterTheftRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: token2, deviceId: 'dev-theft' }),
      }),
      env,
    );
    expect(afterTheftRes.status).toBe(401);
    expect(((await afterTheftRes.json()) as { error: { code: string } }).error.code).toBe(
      'REFRESH_TOKEN_REVOKED',
    );
  });

  it('treats two simultaneous first logins of one Google account as the same user', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const idToken = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-concurrent',
      email: 'concurrent@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const { fetcher } = createJwksFetcher(() => [keyV1.publicJwk]);
    const login = (deviceId: string) =>
      routeRequest(
        new Request('https://api.daytool.test/v1/auth/google', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ idToken, deviceId }),
        }),
        env,
        fetcher,
      );

    const [a, b] = await Promise.all([login('dev-c1'), login('dev-c2')]);
    expect(a.status).toBe(200);
    expect(b.status).toBe(200);
    const userA = ((await a.json()) as { user: { id: string } }).user.id;
    const userB = ((await b.json()) as { user: { id: string } }).user.id;
    expect(userA).toBe(userB);
    const count = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM users WHERE google_sub = 'google-sub-concurrent'",
    ).first<{ n: number }>();
    expect(count?.n).toBe(1);
  });

  it('revokes the refresh token on logout even when the access token has expired', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const idToken = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-logout',
      email: 'logout@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const { fetcher } = createJwksFetcher(() => [keyV1.publicJwk]);
    const loginRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken, deviceId: 'dev-logout' }),
      }),
      env,
      fetcher,
    );
    const { refreshToken } = (await loginRes.json()) as { refreshToken: string };

    // No (or an expired) access token: the refresh token itself authorises its revocation
    const logoutRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/logout', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer expired.jwt.value' },
        body: JSON.stringify({ refreshToken, deviceId: 'dev-logout' }),
      }),
      env,
    );
    expect(logoutRes.status).toBe(200);

    const refreshRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken, deviceId: 'dev-logout' }),
      }),
      env,
    );
    expect(refreshRes.status).toBe(401);

    // Device-wide logout still requires a valid access token
    const deviceWide = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/logout', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-logout' }),
      }),
      env,
    );
    expect(deviceWide.status).toBe(401);
  });

  it('Secua Z2 L20: rejects unverified emails, malformed Google signatures, kid floods, short JWT secrets, wildcard CORS, and oversized logout fields', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const { fetcher, getFetchCount } = createJwksFetcher(() => [keyV1.publicJwk]);

    // 1. Unverified email -> 401 EMAIL_NOT_VERIFIED
    const unverifiedToken = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-unverified',
      email: 'unverified@example.com',
      email_verified: false,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const unverRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: unverifiedToken, deviceId: 'dev-unver' }),
      }),
      env,
      fetcher,
    );
    expect(unverRes.status).toBe(401);
    expect(((await unverRes.json()) as { error: { code: string } }).error.code).toBe(
      'EMAIL_NOT_VERIFIED',
    );

    // 2. Malformed base64url signature in Google ID token -> 401 INVALID_SIGNATURE (not 500)
    const parts = unverifiedToken.split('.');
    const badSigToken = `${parts[0]}.${parts[1]}.!!!not-base64!!!`;
    const badSigRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: badSigToken, deviceId: 'dev-badsig' }),
      }),
      env,
      fetcher,
    );
    expect(badSigRes.status).toBe(401);
    expect(((await badSigRes.json()) as { error: { code: string } }).error.code).toBe(
      'INVALID_SIGNATURE',
    );

    // 3. Unknown kid flood does not amplify outbound JWKS fetches past cooldown
    const beforeFlood = getFetchCount();
    for (let i = 0; i < 5; i++) {
      const unknownHeader = toBase64Url(
        new TextEncoder().encode(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: `unknown-${i}` })),
      );
      const unknownToken = `${unknownHeader}.${parts[1]}.${parts[2]}`;
      const r = await routeRequest(
        new Request('https://api.daytool.test/v1/auth/google', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ idToken: unknownToken, deviceId: 'dev-flood' }),
        }),
        env,
        fetcher,
      );
      expect(r.status).toBe(401);
      expect(((await r.json()) as { error: { code: string } }).error.code).toBe('UNKNOWN_KID');
    }
    expect(getFetchCount() - beforeFlood).toBe(1);

    // 4. Short JWT_SECRET (< 32 bytes) -> 500 SERVER_MISCONFIGURED
    const goodToken = await signGoogleIdToken(keyV1, {
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'google-sub-short-secret',
      email: 'short@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const shortSecretRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: goodToken, deviceId: 'dev-short' }),
      }),
      { ...env, JWT_SECRET: 'only-24-bytes-too-short!' },
      fetcher,
    );
    expect(shortSecretRes.status).toBe(500);
    expect(((await shortSecretRes.json()) as { error: { code: string } }).error.code).toBe(
      'SERVER_MISCONFIGURED',
    );

    // 5. Wildcard CORS is never emitted; only explicitly configured origins are echoed
    const noCorsRes = await routeRequest(
      new Request('https://api.daytool.test/v1/health', {
        headers: { origin: 'https://evil.example' },
      }),
      env,
    );
    expect(noCorsRes.headers.get('access-control-allow-origin')).toBeNull();
    const allowedCorsRes = await routeRequest(
      new Request('https://api.daytool.test/v1/health', {
        headers: { origin: 'https://admin.daytool.test' },
      }),
      { ...env, ALLOWED_ORIGINS: 'https://admin.daytool.test' },
    );
    expect(allowedCorsRes.headers.get('access-control-allow-origin')).toBe(
      'https://admin.daytool.test',
    );

    // 6. Oversized logout refreshToken -> 400 VALIDATION_ERROR
    const badLogoutRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/logout', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: 'x'.repeat(513) }),
      }),
      env,
    );
    expect(badLogoutRes.status).toBe(400);
  });
});
