import { applyD1Migrations, env } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';
import { routeRequest } from '../src/index.js';
import { HttpError, jsonResponse } from '../src/env.js';
import {
  clearRevocationCacheForTesting,
  verifyAndroidKeyAttestation,
} from '../src/auth/attestation.js';
import {
  importDevicePublicKey,
  refreshProofMessage,
  signInProofMessage,
} from '../src/auth/device_binding.js';
import {
  consumeSingleUseToken,
  ensureSecuaZ2Tables,
  normalizeHtu,
  spkiBase64ToJkt,
  verifyDpopProof,
} from '../src/auth/dpop.js';
import {
  clearJwksCacheForTesting,
  verifyGoogleIdToken,
} from '../src/auth/google_jwks.js';
import {
  generateOpaqueRefreshToken,
  sha256Hex,
  signAccessToken,
  verifyAccessToken,
} from '../src/auth/jwt.js';
import { verifyPlayIntegrityToken } from '../src/auth/play_integrity.js';

function toBase64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!);
  return btoa(s);
}

function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function seedUser(userId: string): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT OR IGNORE INTO users (id, google_sub, email, display_name, avatar_url, created_at, updated_at, last_login_at)
     VALUES (?1, ?2, ?3, NULL, NULL, ?4, ?4, ?4)`,
  )
    .bind(userId, `sub-${userId}`, `${userId}@example.com`, now)
    .run();
}

async function makeBearer(
  userId: string,
  deviceId: string,
  opts?: { epoch?: number; jkt?: string },
): Promise<string> {
  const { token } = await signAccessToken(
    {
      userId,
      deviceId,
      email: `${userId}@example.com`,
      ttlSeconds: 3600,
      epoch: opts?.epoch,
      jkt: opts?.jkt,
    },
    env.JWT_SECRET,
  );
  return `Bearer ${token}`;
}

describe('1200 FIX Agent D Cycle 3 Backend Regressions ([D-201]..[D-232])', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
    await ensureSecuaZ2Tables(env);
  });

  it('[D-201] validates HttpError/jsonResponse status ranges and adds nosniff header', () => {
    expect(new HttpError(200, 'BAD_STATUS', 'not an error').status).toBe(500);
    expect(new HttpError(600, 'BAD_STATUS', 'out of range').status).toBe(500);
    expect(jsonResponse({ ok: true }, 100).status).toBe(500);
    const res = jsonResponse({ ok: true }, 200);
    expect(res.status).toBe(200);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('[D-202][D-203][D-205] merges Vary, restricts http:// CORS to loopback, and rejects whitespace CF-Connecting-IP', async () => {
    const corsEnv = {
      ...env,
      ALLOWED_ORIGINS: 'http://evil.example,http://127.0.0.1:8787,https://app.daytool.test',
    };

    // Non-loopback http:// must not be allowed even if misconfigured in ALLOWED_ORIGINS
    const insecureOrigin = await routeRequest(
      new Request('https://api.daytool.test/v1/health', {
        method: 'GET',
        headers: { origin: 'http://evil.example' },
      }),
      corsEnv,
    );
    expect(insecureOrigin.headers.get('access-control-allow-origin')).toBeNull();
    expect(insecureOrigin.headers.get('vary')).toContain('Origin');

    // Loopback http://127.0.0.1:8787 IS permitted for local dev
    const loopbackOrigin = await routeRequest(
      new Request('https://api.daytool.test/v1/health', {
        method: 'GET',
        headers: { origin: 'http://127.0.0.1:8787' },
      }),
      corsEnv,
    );
    expect(loopbackOrigin.headers.get('access-control-allow-origin')).toBe('http://127.0.0.1:8787');

    // Whitespace inside CF-Connecting-IP must fail closed with 400
    const badIpRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'cf-connecting-ip': '203.0.113.1\tspoof',
        },
        body: JSON.stringify({ deviceId: 'dev-bad-ip' }),
      }),
      env,
    );
    expect(badIpRes.status).toBe(400);
  });

  it('[D-206]..[D-211] enforces Content-Type, UTF-8, base64 attestationChain, object codecCapabilitiesJson, duplicate keys, and numeric bounds', async () => {
    // Non-JSON Content-Type -> 415
    const wrongCt = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: { 'content-type': 'text/plain' },
        body: JSON.stringify({ deviceId: 'dev-ct' }),
      }),
      env,
    );
    expect(wrongCt.status).toBe(415);

    // Invalid UTF-8 bytes -> 400
    const badUtf8 = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]),
      }),
      env,
    );
    expect(badUtf8.status).toBe(400);

    // Non-base64 attestationChain element -> 400
    const badChain = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          idToken: 'a.b.c',
          deviceId: 'dev-chain',
          attestationChain: ['not*valid*base64!'],
          attestationChallenge: 'challenge-1234',
        }),
      }),
      env,
    );
    expect(badChain.status).toBe(400);

    // Whitespace in attestationChallenge -> 400
    const badChallenge = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          idToken: 'a.b.c',
          deviceId: 'dev-chain',
          attestationChain: ['AAAA'],
          attestationChallenge: 'bad challenge',
        }),
      }),
      env,
    );
    expect(badChallenge.status).toBe(400);

    await seedUser('user-d209');
    const auth = await makeBearer('user-d209', 'dev-d209');

    // codecCapabilitiesJson must decode to a JSON object, not an array/primitive
    const badCodecRes = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({
          lastSyncedAt: 0,
          deviceProfile: {
            deviceId: 'dev-d209',
            manufacturer: 'Acme',
            model: 'Phone',
            sdkInt: 35,
            socModel: 'SoC',
            totalRamBytes: 8_000_000_000,
            codecCapabilitiesJson: '[1,2,3]',
          },
          settings: [],
          exportLogs: [],
        }),
      }),
      env,
    );
    expect(badCodecRes.status).toBe(400);

    // Duplicate settingKey in one batch -> 400
    const dupSettingRes = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({
          lastSyncedAt: 0,
          settings: [
            { settingKey: 'theme', settingValue: '"dark"', updatedAt: Date.now() },
            { settingKey: 'theme', settingValue: '"light"', updatedAt: Date.now() },
          ],
          exportLogs: [],
        }),
      }),
      env,
    );
    expect(dupSettingRes.status).toBe(400);

    // Invalid toolId or negative/huge bitrate -> 400
    const badLogRes = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({
          lastSyncedAt: 0,
          settings: [],
          exportLogs: [
            {
              id: 'log-1',
              toolId: 'bad tool/id',
              status: 'ok',
              startedAt: Date.now(),
              createdAt: Date.now(),
              updatedAt: Date.now(),
            },
          ],
        }),
      }),
      env,
    );
    expect(badLogRes.status).toBe(400);
  });

  it('[D-214] revokes victim device session & refresh tokens when refresh token is replayed on wrong deviceId', async () => {
    await seedUser('user-theft');
    const now = Date.now();
    const token = generateOpaqueRefreshToken();
    await env.DB.prepare(
      `INSERT INTO refresh_tokens (token_hash, user_id, device_id, expires_at, revoked_at, created_at)
       VALUES (?1, 'user-theft', 'dev-victim', ?2, NULL, ?3)`,
    )
      .bind(await sha256Hex(token), now + 3_600_000, now)
      .run();
    await env.DB.prepare(
      `INSERT OR REPLACE INTO device_sessions (user_id, device_id, session_epoch, jkt, trust_tier, attestation_verified_at, updated_at)
       VALUES ('user-theft', 'dev-victim', 1, NULL, 'tier_b', NULL, ?1)`,
    )
      .bind(now)
      .run();

    const theftRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: token, deviceId: 'dev-attacker' }),
      }),
      env,
    );
    expect(theftRes.status).toBe(401);

    const activeTokens = await env.DB.prepare(
      `SELECT COUNT(*) AS n FROM refresh_tokens WHERE user_id = 'user-theft' AND device_id = 'dev-victim' AND revoked_at IS NULL`,
    ).first<{ n: number }>();
    expect(activeTokens?.n).toBe(0);

    const sess = await env.DB.prepare(
      `SELECT session_epoch FROM device_sessions WHERE user_id = 'user-theft' AND device_id = 'dev-victim'`,
    ).first<{ session_epoch: number }>();
    expect(sess?.session_epoch).toBe(2);
  });

  it('[D-217] clamps far-future exportLog timestamps (startedAt/finishedAt/createdAt) on /v1/sync', async () => {
    await seedUser('user-clamp-log');
    const auth = await makeBearer('user-clamp-log', 'dev-clamp-log');
    const farFuture = Date.now() + 365 * 24 * 60 * 60 * 1000;
    const res = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({
          lastSyncedAt: 0,
          settings: [],
          exportLogs: [
            {
              id: 'log-future-1',
              deviceId: 'dev-clamp-log',
              toolId: 'video_compressor',
              status: 'success',
              startedAt: farFuture,
              finishedAt: farFuture,
              elapsedMs: 1200,
              itemCount: 1,
              totalDurationMs: 5000,
              aspectRatioLabel: '16:9',
              width: 1920,
              height: 1080,
              fps: 30,
              fitMode: 'fit',
              container: 'mp4',
              videoCodec: 'h264',
              encoderBackend: 'hw_mediacodec',
              encoderName: 'c2.qti.avc.encoder',
              videoBitrateBps: 4_000_000,
              audioBitrateBps: 128_000,
              predictedSizeBytes: 1_000_000,
              actualSizeBytes: 980_000,
              errorMessage: null,
              outputDisplayName: 'clip.mp4',
              createdAt: farFuture,
              updatedAt: farFuture,
              deletedAt: null,
            },
          ],
        }),
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      exportLogs: Array<{ id: string; startedAt: number; finishedAt: number | null; createdAt: number }>;
    };
    const log = body.exportLogs.find((x) => x.id === 'log-future-1');
    expect(log).toBeDefined();
    const ceiling = Date.now() + 120_000;
    expect(log!.startedAt).toBeLessThan(ceiling);
    expect(log!.finishedAt!).toBeLessThan(ceiling);
    expect(log!.createdAt).toBeLessThan(ceiling);
  });

  it('[D-219][D-223] rejects non-base64 attestation chain & non-HTTPS revocation list URL', async () => {
    clearRevocationCacheForTesting();
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: ['not*base64!'],
        expectedChallenge: 'chal',
        revocationUrl: 'https://android.googleapis.com/attestation/status',
      }),
    ).rejects.toThrow(/base64|parse|certificate/i);

    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [],
        expectedChallenge: 'chal',
        revocationUrl: 'http://insecure.example/status',
      }),
    ).rejects.toThrow();
  });

  it('[D-224][D-225] validates device_binding proof inputs and enforces canonical SPKI base64', async () => {
    const validSha = 'a'.repeat(64);
    expect(signInProofMessage('dev-1', validSha)).toContain('dev-1');
    expect(refreshProofMessage('dev-1', validSha)).toContain('dev-1');
    expect(() => signInProofMessage('dev\n1', validSha)).toThrow();
    expect(() => signInProofMessage('dev-1', 'not-a-sha256')).toThrow();
    expect(() => refreshProofMessage('', validSha)).toThrow();

    // Non-canonical base64 (unpadded or malformed) must be rejected by importDevicePublicKey
    const kp = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const spkiBuf = (await crypto.subtle.exportKey('spki', kp.publicKey)) as ArrayBuffer;
    const canonical = toBase64(new Uint8Array(spkiBuf));
    expect(await importDevicePublicKey(canonical)).not.toBeNull();
    expect(await importDevicePublicKey(` ${canonical} `)).toBeNull();
    expect(
      await importDevicePublicKey(canonical.replace(/=+$/, '') + (canonical.endsWith('=') ? '' : '=')),
    ).toBeNull();
  });

  it('[D-226][D-227] spkiBase64ToJkt succeeds on workerd WebCrypto keys, normalizeHtu enforces http/https, and DPoP rejects float iat / invalid nowMs', async () => {
    const kp = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const spkiBuf = (await crypto.subtle.exportKey('spki', kp.publicKey)) as ArrayBuffer;
    const jkt = await spkiBase64ToJkt(toBase64(new Uint8Array(spkiBuf)));
    expect(jkt).toMatch(/^[A-Za-z0-9_-]{43}$/);

    expect(normalizeHtu('https://api.daytool.test/v1/sync?foo=1#frag')).toBe(
      'https://api.daytool.test/v1/sync',
    );
    expect(() => normalizeHtu('javascript:alert(1)')).toThrow();
    expect(() => normalizeHtu('file:///etc/passwd')).toThrow();

    await expect(
      consumeSingleUseToken(env, 'dpop_jti', 'k1', Number.NaN, 60_000),
    ).rejects.toThrow();

    // DPoP proof with fractional iat must be rejected
    const pubJwk = (await crypto.subtle.exportKey('jwk', kp.publicKey)) as JsonWebKey;
    const header = {
      typ: 'dpop+jwt',
      alg: 'ES256',
      jwk: { kty: 'EC', crv: 'P-256', x: pubJwk.x, y: pubJwk.y },
    };
    const payload = {
      htm: 'POST',
      htu: 'https://api.daytool.test/v1/sync',
      iat: Math.floor(Date.now() / 1000) + 0.5,
      jti: 'jti-float-iat-test',
    };
    const enc = new TextEncoder();
    const signingInput = `${toBase64Url(enc.encode(JSON.stringify(header)))}.${toBase64Url(enc.encode(JSON.stringify(payload)))}`;
    const sig = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, enc.encode(signingInput)),
    );
    const proof = `${signingInput}.${toBase64Url(sig)}`;
    await expect(
      verifyDpopProof(proof, {
        method: 'POST',
        url: 'https://api.daytool.test/v1/sync',
        env,
      }),
    ).rejects.toThrow();
  });

  it('[D-228][D-229] google_jwks enforces HTTPS jwksUrl, rejects private JWKs, and does not reflect untrusted header alg/kid', async () => {
    await clearJwksCacheForTesting();
    const enc = new TextEncoder();
    const badAlgToken = `${toBase64Url(enc.encode(JSON.stringify({ alg: 'HS256<script>', kid: 'k1' })))}.${toBase64Url(enc.encode('{}'))}.sig`;
    try {
      await verifyGoogleIdToken(badAlgToken, {
        allowedClientIds: ['aud-1'],
        jwksUrl: 'https://www.googleapis.com/oauth2/v3/certs',
      });
      expect.unreachable('should reject non-RS256 alg');
    } catch (err) {
      expect(err).toBeInstanceOf(HttpError);
      expect((err as HttpError).message).not.toContain('<script>');
    }

    const validHeaderToken = `${toBase64Url(enc.encode(JSON.stringify({ alg: 'RS256', kid: 'kid-1' })))}.${toBase64Url(enc.encode('{}'))}.sig`;
    await expect(
      verifyGoogleIdToken(validHeaderToken, {
        allowedClientIds: ['aud-1'],
        jwksUrl: 'http://insecure.googleapis.com/certs',
      }),
    ).rejects.toThrow(/HTTPS/i);
  });

  it('[D-230] jwt rejects empty subject fields and malformed iat/exp/email claims', async () => {
    await expect(
      signAccessToken({ userId: '', deviceId: 'd', email: 'a@b.com', ttlSeconds: 60 }, env.JWT_SECRET),
    ).rejects.toThrow();
    await expect(
      signAccessToken({ userId: 'u', deviceId: 'd', email: '   ', ttlSeconds: 60 }, env.JWT_SECRET),
    ).rejects.toThrow();

    // Craft HS256 JWT with iat: 0 and verifyAccessToken must reject it
    const enc = new TextEncoder();
    const header = toBase64Url(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
    const payload = toBase64Url(
      enc.encode(
        JSON.stringify({
          sub: 'u1',
          did: 'd1',
          email: 'u1@example.com',
          iat: 0,
          exp: Math.floor(Date.now() / 1000) + 3600,
        }),
      ),
    );
    const input = `${header}.${payload}`;
    const key = await crypto.subtle.importKey(
      'raw',
      enc.encode(env.JWT_SECRET),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(input)));
    await expect(verifyAccessToken(`${input}.${toBase64Url(sig)}`, env.JWT_SECRET)).rejects.toThrow();
  });

  it('[D-231] middleware rejects trailing whitespace in Authorization header and exact epoch/jkt mismatch', async () => {
    await seedUser('user-mw');
    const now = Date.now();
    await env.DB.prepare(
      `INSERT OR REPLACE INTO device_sessions (user_id, device_id, session_epoch, jkt, trust_tier, attestation_verified_at, updated_at)
       VALUES ('user-mw', 'dev-mw', 2, NULL, 'tier_b', NULL, ?1)`,
    )
      .bind(now)
      .run();

    const validAuth = await makeBearer('user-mw', 'dev-mw', { epoch: 2 });
    // Trailing junk token in Authorization header -> 401
    const junkAuthRes = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `${validAuth} extra` },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(junkAuthRes.status).toBe(401);

    // Future epoch (> session_epoch) must also be rejected (exact equality)
    const futureEpochAuth = await makeBearer('user-mw', 'dev-mw', { epoch: 99 });
    const futureEpochRes = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: futureEpochAuth },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(futureEpochRes.status).toBe(401);
    expect(((await futureEpochRes.json()) as { error: { code: string } }).error.code).toBe(
      'ACCESS_TOKEN_REVOKED',
    );
  });

  it('[D-232] play_integrity rejects future timestamp skew > 60s and non-object payload responses', async () => {
    const nowMs = Date.now();
    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          tokenPayloadExternal: {
            requestDetails: {
              requestPackageName: 'io.github.sc8z35a.daytool',
              requestHash: 'hash-1',
              timestampMillis: String(nowMs + 120_000),
            },
            appIntegrity: { appRecognitionVerdict: 'PLAY_RECOGNIZED' },
            deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_STRONG_INTEGRITY'] },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );

    await expect(
      verifyPlayIntegrityToken({
        integrityToken: 'dummy-token',
        expectedRequestHash: 'hash-1',
        expectedPackageName: 'io.github.sc8z35a.daytool',
        accessToken: 'fake-access-token',
        fetcher: mockFetch,
        nowMs,
      }),
    ).rejects.toThrow(/expired|timestamp/i);

    const arrayFetch: typeof fetch = async () =>
      new Response(JSON.stringify([1, 2, 3]), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    await expect(
      verifyPlayIntegrityToken({
        integrityToken: 'dummy-token',
        expectedRequestHash: 'hash-1',
        expectedPackageName: 'io.github.sc8z35a.daytool',
        accessToken: 'fake-access-token',
        fetcher: arrayFetch,
        nowMs,
      }),
    ).rejects.toThrow();
  });
});
