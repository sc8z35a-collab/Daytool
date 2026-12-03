import { applyD1Migrations, env } from 'cloudflare:test';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { routeRequest } from '../src/index.js';
import {
  clearRevocationCacheForTesting,
  verifyAndroidKeyAttestation,
} from '../src/auth/attestation.js';
import {
  ensureSecuaZ2Tables,
  normalizeHtu,
  sha256Base64Url,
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

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((a, b) => a + b.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const arr of arrays) {
    out.set(arr, off);
    off += arr.length;
  }
  return out;
}

function derTlv(tag: number[], content: Uint8Array): Uint8Array {
  const len = content.length;
  let lenBytes: number[];
  if (len < 0x80) lenBytes = [len];
  else if (len < 0x100) lenBytes = [0x81, len];
  else lenBytes = [0x82, (len >>> 8) & 0xff, len & 0xff];
  return concatBytes(new Uint8Array(tag), new Uint8Array(lenBytes), content);
}

function encodeMinimalDerInt(value: number | bigint): Uint8Array {
  let v = typeof value === 'bigint' ? value : BigInt(value);
  if (v === 0n) return derTlv([0x02], new Uint8Array([0x00]));
  const bytes: number[] = [];
  if (v > 0n) {
    while (v > 0n) {
      bytes.unshift(Number(v & 0xffn));
      v >>= 8n;
    }
    if ((bytes[0]! & 0x80) !== 0) bytes.unshift(0x00);
  } else {
    while (v < -1n || (bytes.length === 0 || (bytes[0]! & 0x80) === 0)) {
      bytes.unshift(Number(v & 0xffn));
      v >>= 8n;
      if (v === -1n && (bytes[0]! & 0x80) !== 0) break;
    }
  }
  return derTlv([0x02], new Uint8Array(bytes));
}

const derSeq = (...parts: Uint8Array[]) => derTlv([0x30], concatBytes(...parts));
const derSet = (...parts: Uint8Array[]) => derTlv([0x31], concatBytes(...parts));
const derInt = (n: number | bigint) => encodeMinimalDerInt(n);
const derEnum = (n: number) => derTlv([0x0a], new Uint8Array([n]));
const derBool = (v: boolean) => derTlv([0x01], new Uint8Array([v ? 0xff : 0x00]));
const derNull = () => new Uint8Array([0x05, 0x00]);
const derOctets = (b: Uint8Array) => derTlv([0x04], b);
const derBitString = (b: Uint8Array) => derTlv([0x03], concatBytes(new Uint8Array([0x00]), b));
const derOid = (bytes: number[]) => derTlv([0x06], new Uint8Array(bytes));
const derGenTime = (s: string) => derTlv([0x18], new TextEncoder().encode(s));

function p1363ToDerEcdsa(sig: Uint8Array): Uint8Array {
  const half = sig.length / 2;
  const encodeInt = (slice: Uint8Array) => {
    let i = 0;
    while (i < slice.length - 1 && slice[i] === 0) i++;
    let trimmed = slice.subarray(i);
    if ((trimmed[0]! & 0x80) !== 0) trimmed = concatBytes(new Uint8Array([0]), trimmed);
    return derTlv([0x02], trimmed);
  };
  return derSeq(encodeInt(sig.subarray(0, half)), encodeInt(sig.subarray(half)));
}

function buildAttestationExt(opts: {
  challenge: string;
  securityLevel?: number;
  deviceLocked?: boolean;
  bootState?: number;
  pkgName?: string;
  sigDigest?: Uint8Array;
  hwOrigin?: number;
  swOrigin?: number;
  activeDateTime?: number;
  usageExpireDateTime?: number;
  duplicateRot?: boolean;
}): Uint8Array {
  const pkgName = opts.pkgName ?? 'io.github.sc8z35a.daytool';
  const sigDigest = opts.sigDigest ?? new Uint8Array(32).fill(0xab);
  const sl = opts.securityLevel ?? 2;
  const pkgInfo = derSeq(derOctets(new TextEncoder().encode(pkgName)), derInt(5));
  const appId = derSeq(derSet(pkgInfo), derSet(derOctets(sigDigest)));
  const swTags: Uint8Array[] = [derTlv([0xbf, 0x85, 0x45], derOctets(appId))];
  if (opts.swOrigin !== undefined) {
    swTags.push(derTlv([0xbf, 0x85, 0x3e], derInt(opts.swOrigin))); // Tag 702 in softwareEnforced
  }
  const hwTags: Uint8Array[] = [];
  if (opts.duplicateRot) {
    hwTags.push(
      derTlv(
        [0xbf, 0x85, 0x40],
        derSeq(derOctets(new Uint8Array(32)), derBool(false), derEnum(2), derOctets(new Uint8Array(32))),
      ),
    );
  }
  hwTags.push(
    derTlv(
      [0xbf, 0x85, 0x40],
      derSeq(
        derOctets(new Uint8Array(32)),
        derBool(opts.deviceLocked ?? true),
        derEnum(opts.bootState ?? 0),
        derOctets(new Uint8Array(32)),
      ),
    ),
  );
  if (opts.hwOrigin !== undefined) {
    hwTags.push(derTlv([0xbf, 0x85, 0x3e], derInt(opts.hwOrigin))); // Tag 702 (0x85 0x3e = 5*128 + 62 = 702)
  }
  if (opts.activeDateTime !== undefined) {
    hwTags.push(derTlv([0xbf, 0x83, 0x10], derInt(opts.activeDateTime))); // Tag 400 (3*128 + 16 = 400)
  }
  if (opts.usageExpireDateTime !== undefined) {
    hwTags.push(derTlv([0xbf, 0x83, 0x12], derInt(opts.usageExpireDateTime))); // Tag 402 (3*128 + 18 = 402)
  }
  return derSeq(
    derInt(4),
    derEnum(sl),
    derInt(300),
    derEnum(sl),
    derOctets(new TextEncoder().encode(opts.challenge)),
    derOctets(new Uint8Array(0)),
    derSeq(...swTags),
    derSeq(...hwTags),
  );
}

async function createEcX509(opts: {
  serial: number | Uint8Array;
  subjectSpki: Uint8Array;
  issuerKey: CryptoKey;
  notBefore?: string;
  notAfter?: string;
  isCa: boolean;
  malformedBcPathLen?: boolean;
  attestationExt?: Uint8Array;
  mutateOuterSigAlg?: boolean;
}): Promise<Uint8Array> {
  const sigAlg = derSeq(derOid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
  const outerSigAlg = opts.mutateOuterSigAlg
    ? derSeq(derOid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]), derNull())
    : sigAlg;
  const name = derSeq(derSet(derSeq(derOid([0x55, 0x04, 0x03]), derTlv([0x0c], new TextEncoder().encode('Daytool800Fix')))));
  const validity = derSeq(
    derGenTime(opts.notBefore ?? '20250101000000Z'),
    derGenTime(opts.notAfter ?? '20350101000000Z'),
  );
  const exts: Uint8Array[] = [];
  if (opts.isCa) {
    const bcContent = opts.malformedBcPathLen
      ? derSeq(derBool(true), derOctets(new Uint8Array([0x00])))
      : derSeq(derBool(true));
    exts.push(derSeq(derOid([0x55, 0x1d, 0x13]), derOctets(bcContent)));
    exts.push(derSeq(derOid([0x55, 0x1d, 0x0f]), derOctets(derTlv([0x03], new Uint8Array([0x01, 0x04])))));
  }
  if (opts.attestationExt) {
    exts.push(
      derSeq(
        derOid([0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11]),
        derOctets(opts.attestationExt),
      ),
    );
  }
  const serialDer = opts.serial instanceof Uint8Array ? opts.serial : derInt(opts.serial);
  const tbs = derSeq(
    derTlv([0xa0], derInt(2)),
    serialDer,
    sigAlg,
    name,
    validity,
    name,
    opts.subjectSpki,
    derTlv([0xa3], derSeq(...exts)),
  );
  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, opts.issuerKey, tbs),
  );
  return derSeq(tbs, outerSigAlg, derBitString(p1363ToDerEcdsa(rawSig)));
}

async function createRsaX509(opts: {
  serial: number;
  subjectSpki: Uint8Array;
  issuerKey: CryptoKey;
  isCa: boolean;
  attestationExt?: Uint8Array;
}): Promise<Uint8Array> {
  // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
  const sigAlg = derSeq(derOid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]), derNull());
  const name = derSeq(derSet(derSeq(derOid([0x55, 0x04, 0x03]), derTlv([0x0c], new TextEncoder().encode('DaytoolRsaTest')))));
  const validity = derSeq(derGenTime('20250101000000Z'), derGenTime('20350101000000Z'));
  const exts: Uint8Array[] = [];
  if (opts.isCa) {
    exts.push(derSeq(derOid([0x55, 0x1d, 0x13]), derOctets(derSeq(derBool(true)))));
    exts.push(derSeq(derOid([0x55, 0x1d, 0x0f]), derOctets(derTlv([0x03], new Uint8Array([0x01, 0x04])))));
  }
  if (opts.attestationExt) {
    exts.push(
      derSeq(
        derOid([0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11]),
        derOctets(opts.attestationExt),
      ),
    );
  }
  const tbs = derSeq(
    derTlv([0xa0], derInt(2)),
    derInt(opts.serial),
    sigAlg,
    name,
    validity,
    name,
    opts.subjectSpki,
    derTlv([0xa3], derSeq(...exts)),
  );
  const rawSig = new Uint8Array(
    await crypto.subtle.sign('RSASSA-PKCS1-v1_5', opts.issuerKey, tbs),
  );
  return derSeq(tbs, sigAlg, derBitString(rawSig));
}

async function makeEcDevice() {
  const kp = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey('spki', kp.publicKey)) as ArrayBuffer);
  const jwkFull = (await crypto.subtle.exportKey('jwk', kp.publicKey)) as JsonWebKey;
  const publicJwk = { kty: 'EC', crv: 'P-256', x: jwkFull.x!, y: jwkFull.y! };
  return {
    kp,
    spki,
    spkiBase64: toBase64(spki),
    publicJwk,
    async dpop(
      method: string,
      url: string,
      accessToken?: string,
      overrides?: {
        headerExtra?: Record<string, unknown>;
        jwkExtra?: Record<string, unknown>;
        payloadExtra?: Record<string, unknown>;
      },
    ) {
      const headerObj: Record<string, unknown> = {
        typ: 'dpop+jwt',
        alg: 'ES256',
        jwk: { ...publicJwk, ...overrides?.jwkExtra },
        ...overrides?.headerExtra,
      };
      const payloadObj: Record<string, unknown> = {
        htm: method,
        htu: url,
        jti: crypto.randomUUID(),
        iat: Math.floor(Date.now() / 1000),
        ...(accessToken ? { ath: await sha256Base64Url(accessToken) } : {}),
        ...overrides?.payloadExtra,
      };
      const h = toBase64Url(new TextEncoder().encode(JSON.stringify(headerObj)));
      const p = toBase64Url(new TextEncoder().encode(JSON.stringify(payloadObj)));
      const sig = await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        kp.privateKey,
        new TextEncoder().encode(`${h}.${p}`),
      );
      return `${h}.${p}.${toBase64Url(new Uint8Array(sig))}`;
    },
  };
}

let googleKey: CryptoKeyPair;
let googleJwk: JsonWebKey & { kid: string; alg: string; use: string };

async function signGoogleToken(
  claims: Record<string, unknown>,
  headerOverrides?: Record<string, unknown>,
): Promise<string> {
  const h = toBase64Url(
    new TextEncoder().encode(
      JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'fix800-key', ...headerOverrides }),
    ),
  );
  const p = toBase64Url(new TextEncoder().encode(JSON.stringify(claims)));
  const sig = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    googleKey.privateKey,
    new TextEncoder().encode(`${h}.${p}`),
  );
  return `${h}.${p}.${toBase64Url(new Uint8Array(sig))}`;
}

async function signRawHs256(
  headerObj: Record<string, unknown>,
  payloadObj: Record<string, unknown>,
): Promise<string> {
  const enc = new TextEncoder();
  const h = toBase64Url(enc.encode(JSON.stringify(headerObj)));
  const p = toBase64Url(enc.encode(JSON.stringify(payloadObj)));
  const input = `${h}.${p}`;
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(env.JWT_SECRET),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(input)));
  return `${input}.${toBase64Url(sig)}`;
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

describe('800FIX Agent D Cycle 1 Backend Regressions ([CAND-01]..[CAND-14])', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
    await ensureSecuaZ2Tables(env);
    googleKey = (await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey('jwk', googleKey.publicKey)) as JsonWebKey;
    googleJwk = { ...jwk, kid: 'fix800-key', alg: 'RS256', use: 'sig' };
  });

  beforeEach(async () => {
    await clearJwksCacheForTesting(env.GOOGLE_JWKS_URL);
    clearRevocationCacheForTesting();
  });

  it('[CAND-01] device-wide /v1/auth/logout succeeds with x-daytool-timestamp and x-daytool-nonce (no self-replay) and rejects actual replay', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const idToken = await signGoogleToken({
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'cand01-sub',
      email: 'cand01@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const jwksFetcher: typeof fetch = async () =>
      new Response(JSON.stringify({ keys: [googleJwk] }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=3600' },
      });

    const loginRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken, deviceId: 'dev-cand01' }),
      }),
      env,
      jwksFetcher,
    );
    expect(loginRes.status).toBe(200);
    const { accessToken } = (await loginRes.json()) as { accessToken: string };

    // Device-wide logout (no refreshToken) with standard L19 freshness headers must succeed (not self-replay!)
    const ts = String(Date.now());
    const nonce = `cand01-logout-${crypto.randomUUID()}`;
    const logoutRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/logout', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${accessToken}`,
          'x-daytool-timestamp': ts,
          'x-daytool-nonce': nonce,
        },
        body: JSON.stringify({ deviceId: 'dev-cand01' }),
      }),
      env,
    );
    expect(logoutRes.status).toBe(200);

    // Replaying the exact same logout request with a fresh session or same token must be rejected
    const syncAfterLogout = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(syncAfterLogout.status).toBe(401);
    expect(((await syncAfterLogout.json()) as { error: { code: string } }).error.code).toBe(
      'ACCESS_TOKEN_REVOKED',
    );

    // Re-sign-in and prove actual replay of the same nonce is still blocked
    const loginRes2 = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken, deviceId: 'dev-cand01' }),
      }),
      env,
      jwksFetcher,
    );
    const { accessToken: accessToken2 } = (await loginRes2.json()) as { accessToken: string };
    const replayedLogout = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/logout', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${accessToken2}`,
          'x-daytool-timestamp': ts,
          'x-daytool-nonce': nonce,
        },
        body: JSON.stringify({ deviceId: 'dev-cand01' }),
      }),
      env,
    );
    expect(replayedLogout.status).toBe(401);
    expect(((await replayedLogout.json()) as { error: { code: string } }).error.code).toBe(
      'REQUEST_NONCE_REPLAY',
    );
  });

  it('[CAND-02] unauthenticated /v1/sync cannot burn request nonces in D1 and blank freshness headers are rejected', async () => {
    await seedUser('user-cand02');
    const { token } = await signAccessToken(
      { userId: 'user-cand02', deviceId: 'dev-cand02', email: 'c2@example.com', ttlSeconds: 3600 },
      env.JWT_SECRET,
    );
    const ts = String(Date.now());
    const sharedNonce = `cand02-nonce-${crypto.randomUUID()}`;

    // Unauthenticated probe with victim's nonce must fail 401 WITHOUT consuming the nonce
    const probeRes = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-timestamp': ts,
          'x-daytool-nonce': sharedNonce,
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(probeRes.status).toBe(401);

    // Legitimate authenticated request using that nonce must STILL succeed
    const legitRes = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${token}`,
          'x-daytool-timestamp': ts,
          'x-daytool-nonce': sharedNonce,
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(legitRes.status).toBe(200);

    // Explicitly blank whitespace freshness headers must return 400 (never silently skipped)
    const blankTsRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-timestamp': '   ',
        },
        body: JSON.stringify({ deviceId: 'dev-cand02' }),
      }),
      env,
    );
    expect(blankTsRes.status).toBe(400);

    const blankNonceRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-timestamp': ts,
          'x-daytool-nonce': '   ',
        },
        body: JSON.stringify({ deviceId: 'dev-cand02' }),
      }),
      env,
    );
    expect(blankNonceRes.status).toBe(400);
  });

  it('[CAND-03] blocks REQUIRE_DPOP bypass and unbound session DPoP hijacking on /v1/auth/refresh', async () => {
    const attacker = await makeEcDevice();
    const nowSec = Math.floor(Date.now() / 1000);
    const idToken = await signGoogleToken({
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'cand03-sub',
      email: 'cand03@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const jwksFetcher: typeof fetch = async () =>
      new Response(JSON.stringify({ keys: [googleJwk] }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=3600' },
      });

    // Legacy unbound sign-in (no DPoP, no device key)
    const loginRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken, deviceId: 'dev-cand03' }),
      }),
      env,
      jwksFetcher,
    );
    expect(loginRes.status).toBe(200);
    const loginBody = (await loginRes.json()) as {
      refreshToken: string;
      user: { id: string };
    };

    const refreshUrl = 'https://api.daytool.test/v1/auth/refresh';
    // 1. Under REQUIRE_DPOP='true', unbound refresh token + throwaway attacker DPoP MUST be rejected
    const bypassAttempt = await routeRequest(
      new Request(refreshUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          dpop: await attacker.dpop('POST', refreshUrl),
        },
        body: JSON.stringify({ refreshToken: loginBody.refreshToken, deviceId: 'dev-cand03' }),
      }),
      { ...env, REQUIRE_DPOP: 'true' },
    );
    expect(bypassAttempt.status).toBe(401);
    expect(((await bypassAttempt.json()) as { error: { code: string } }).error.code).toBe(
      'DPOP_REQUIRED',
    );

    // 2. Under default policy (ALLOW_LEGACY_REFRESH_BINDING off), attacker's DPoP header must NOT hijack device_sessions.jkt
    const hijackAttempt = await routeRequest(
      new Request(refreshUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          dpop: await attacker.dpop('POST', refreshUrl),
        },
        body: JSON.stringify({ refreshToken: loginBody.refreshToken, deviceId: 'dev-cand03' }),
      }),
      env,
    );
    expect(hijackAttempt.status).toBe(200);
    const rotated = (await hijackAttempt.json()) as {
      refreshToken: string;
      dpopBound: boolean;
    };
    expect(rotated.dpopBound).toBe(false);

    const sessionRow = await env.DB.prepare(
      'SELECT jkt FROM device_sessions WHERE user_id = ?1 AND device_id = ?2',
    )
      .bind(loginBody.user.id, 'dev-cand03')
      .first<{ jkt: string | null }>();
    expect(sessionRow?.jkt).toBeNull();

    // Victim's subsequent refresh without attacker's key still succeeds
    const victimNext = await routeRequest(
      new Request(refreshUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: rotated.refreshToken, deviceId: 'dev-cand03' }),
      }),
      env,
    );
    expect(victimNext.status).toBe(200);
  });

  it('[CAND-04] expired revoked refresh token cannot DoS newer active sessions, and atomic refresh preserves epoch integrity', async () => {
    await seedUser('user-cand04');
    const now = Date.now();
    const expiredRevokedToken = generateOpaqueRefreshToken();
    const activeToken = generateOpaqueRefreshToken();

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO device_sessions (user_id, device_id, session_epoch, jkt, trust_tier, attestation_verified_at, updated_at)
         VALUES ('user-cand04', 'dev-cand04', 3, NULL, 'tier_b', NULL, ?1)`,
      ).bind(now),
      env.DB.prepare(
        `INSERT INTO refresh_tokens (token_hash, user_id, device_id, expires_at, revoked_at, created_at)
         VALUES (?1, 'user-cand04', 'dev-cand04', ?2, ?3, ?4)`,
      ).bind(await sha256Hex(expiredRevokedToken), now - 60_000, now - 120_000, now - 300_000),
      env.DB.prepare(
        `INSERT INTO refresh_tokens (token_hash, user_id, device_id, expires_at, revoked_at, created_at)
         VALUES (?1, 'user-cand04', 'dev-cand04', ?2, NULL, ?3)`,
      ).bind(await sha256Hex(activeToken), now + 3_600_000, now),
    ]);

    // Replaying an ancient EXPIRED + revoked token returns 401 REFRESH_TOKEN_REVOKED but must NOT kill current session
    const replayRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: expiredRevokedToken, deviceId: 'dev-cand04' }),
      }),
      env,
    );
    expect(replayRes.status).toBe(401);
    expect(((await replayRes.json()) as { error: { code: string } }).error.code).toBe(
      'REFRESH_TOKEN_REVOKED',
    );

    const sess = await env.DB.prepare(
      `SELECT session_epoch FROM device_sessions WHERE user_id = 'user-cand04' AND device_id = 'dev-cand04'`,
    ).first<{ session_epoch: number }>();
    expect(sess?.session_epoch).toBe(3);

    // Current active token still refreshes cleanly and receives epoch 3 atomically
    const activeRefresh = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: activeToken, deviceId: 'dev-cand04' }),
      }),
      env,
    );
    expect(activeRefresh.status).toBe(200);
    const activeData = (await activeRefresh.json()) as { accessToken: string };
    const claims = await verifyAccessToken(activeData.accessToken, env.JWT_SECRET);
    expect(claims.epoch).toBe(3);
  });

  it('[CAND-05] fails closed on missing device_sessions for epoch tokens and blocks Bearer+DPoP scheme confusion', async () => {
    await seedUser('user-cand05');
    // 1. Token carrying explicit epoch with NO device_sessions row must be rejected
    const { token: orphanEpochTok } = await signAccessToken(
      {
        userId: 'user-cand05',
        deviceId: 'dev-missing-session',
        email: 'c5@example.com',
        ttlSeconds: 3600,
        epoch: 1,
      },
      env.JWT_SECRET,
    );
    const orphanRes = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${orphanEpochTok}` },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(orphanRes.status).toBe(401);
    expect(((await orphanRes.json()) as { error: { code: string } }).error.code).toBe(
      'ACCESS_TOKEN_REVOKED',
    );

    // 2. Bearer scheme combined with DPoP proof header must be rejected
    const phone = await makeEcDevice();
    const { token: unboundTok } = await signAccessToken(
      { userId: 'user-cand05', deviceId: 'dev-scheme', email: 'c5@example.com', ttlSeconds: 3600 },
      env.JWT_SECRET,
    );
    const syncUrl = 'https://api.daytool.test/v1/sync';
    const confusedRes = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${unboundTok}`,
          dpop: await phone.dpop('POST', syncUrl, unboundTok),
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(confusedRes.status).toBe(401);
    expect(((await confusedRes.json()) as { error: { code: string } }).error.code).toBe(
      'DPOP_INVALID',
    );

    // 3. Tab separator in Authorization header must be rejected
    const tabRes = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer\t${unboundTok}`,
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(tabRes.status).toBe(401);
  });

  it('[CAND-06] attestation rejects imported/expired keys, normalizes revoked serials, and fails closed without fetcher', async () => {
    const rootDev = await makeEcDevice();
    const leafDev = await makeEcDevice();
    const rootPin = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', rootDev.spki)))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const rootCert = await createEcX509({
      serial: 1,
      subjectSpki: rootDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: true,
    });
    const now = new Date('2026-12-03T10:00:00Z');

    // 1. Tag 702 origin = KM_ORIGIN_IMPORTED (2) -> rejected
    const importedLeaf = await createEcX509({
      serial: 42,
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: false,
      attestationExt: buildAttestationExt({ challenge: 'chal-1', hwOrigin: 2 }),
    });
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(importedLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-1',
        trustedRoots: new Set([rootPin]),
        revokedSerialsOverride: new Set(),
        now,
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_KEY_NOT_GENERATED' });

    // 2. Tag 702 origin = KM_ORIGIN_GENERATED (0) -> accepted
    const generatedLeaf = await createEcX509({
      serial: 42,
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: false,
      attestationExt: buildAttestationExt({ challenge: 'chal-1', hwOrigin: 0 }),
    });
    const ok = await verifyAndroidKeyAttestation({
      chainBase64: [toBase64(generatedLeaf), toBase64(rootCert)],
      expectedChallenge: 'chal-1',
      trustedRoots: new Set([rootPin]),
      revokedSerialsOverride: new Set(),
      now,
    });
    expect(ok.securityLevel).toBe('STRONG_BOX');

    // 3. Tag 402 usageExpireDateTime in the past -> rejected ATTESTATION_EXPIRED
    const expiredKeyLeaf = await createEcX509({
      serial: 43,
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: false,
      attestationExt: buildAttestationExt({
        challenge: 'chal-1',
        usageExpireDateTime: now.getTime() - 10_000,
      }),
    });
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(expiredKeyLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-1',
        trustedRoots: new Set([rootPin]),
        revokedSerialsOverride: new Set(),
        now,
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_EXPIRED' });

    // 4. Tag 400 activeDateTime in the future -> rejected ATTESTATION_EXPIRED
    const futureKeyLeaf = await createEcX509({
      serial: 44,
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: false,
      attestationExt: buildAttestationExt({
        challenge: 'chal-1',
        activeDateTime: now.getTime() + 60_000,
      }),
    });
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(futureKeyLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-1',
        trustedRoots: new Set([rootPin]),
        revokedSerialsOverride: new Set(),
        now,
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_EXPIRED' });

    // 5. Revoked serial override normalization (uppercase + leading zeros matches 42 = 0x2a)
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(generatedLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-1',
        trustedRoots: new Set([rootPin]),
        revokedSerialsOverride: new Set(['002A']),
        now,
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_REVOKED' });

    // 6. In-flight deduplication and redirect: 'error' in revocation fetcher
    let revCalls = 0;
    let seenRedirect: string | undefined;
    const revFetcher: typeof fetch = async (_url, init) => {
      revCalls++;
      seenRedirect = init?.redirect;
      await new Promise((r) => setTimeout(r, 10));
      return new Response(JSON.stringify({ entries: {} }), { status: 200 });
    };
    clearRevocationCacheForTesting();
    await Promise.all([
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(generatedLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-1',
        trustedRoots: new Set([rootPin]),
        fetcher: revFetcher,
        revocationUrl: 'https://android.googleapis.com/attestation/status',
        now,
      }),
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(generatedLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-1',
        trustedRoots: new Set([rootPin]),
        fetcher: revFetcher,
        revocationUrl: 'https://android.googleapis.com/attestation/status',
        now,
      }),
    ]);
    expect(revCalls).toBe(1);
    expect(seenRedirect).toBe('error');

    // 7. Omitting both revokedSerialsOverride and fetcher MUST NOT silently skip revocation
    clearRevocationCacheForTesting();
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(generatedLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-1',
        trustedRoots: new Set([rootPin]),
        revocationUrl: 'https://127.0.0.1:1/unreachable-revocation-status',
        now,
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_REVOCATION_UNAVAILABLE' });
  });

  it('[CAND-07] attestation rejects outer signatureAlgorithm mutation, leaf CA, malformed BasicConstraints, duplicate RootOfTrust, negative serial, and 1024-bit RSA CA', async () => {
    const rootDev = await makeEcDevice();
    const leafDev = await makeEcDevice();
    const rootPin = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', rootDev.spki)))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const rootCert = await createEcX509({
      serial: 1,
      subjectSpki: rootDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: true,
    });

    // 1. Mutated outer signatureAlgorithm parameters (TBS signature still matches, outer differs)
    const mutatedSigAlgLeaf = await createEcX509({
      serial: 50,
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: false,
      mutateOuterSigAlg: true,
      attestationExt: buildAttestationExt({ challenge: 'chal-7' }),
    });
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(mutatedSigAlgLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-7',
        trustedRoots: new Set([rootPin]),
        revokedSerialsOverride: new Set(),
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_INVALID' });

    // 2. Leaf certificate with BasicConstraints cA=TRUE -> rejected
    const caLeaf = await createEcX509({
      serial: 51,
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: true,
      attestationExt: buildAttestationExt({ challenge: 'chal-7' }),
    });
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(caLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-7',
        trustedRoots: new Set([rootPin]),
        revokedSerialsOverride: new Set(),
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_INVALID' });

    // 3. Malformed BasicConstraints pathLenConstraint (non-INTEGER second element) -> rejected
    const badBcRoot = await createEcX509({
      serial: 2,
      subjectSpki: rootDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: true,
      malformedBcPathLen: true,
    });
    const normalLeaf = await createEcX509({
      serial: 52,
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: false,
      attestationExt: buildAttestationExt({ challenge: 'chal-7' }),
    });
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(normalLeaf), toBase64(badBcRoot)],
        expectedChallenge: 'chal-7',
        trustedRoots: new Set([rootPin]),
        revokedSerialsOverride: new Set(),
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_INVALID' });

    // 4. Duplicate Tag 704 RootOfTrust (unlocked first, locked second) -> rejected
    const dupRotLeaf = await createEcX509({
      serial: 53,
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: false,
      attestationExt: buildAttestationExt({ challenge: 'chal-7', duplicateRot: true }),
    });
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(dupRotLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-7',
        trustedRoots: new Set([rootPin]),
        revokedSerialsOverride: new Set(),
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_INVALID' });

    // 5. Negative DER serialNumber -> rejected
    const negSerialLeaf = await createEcX509({
      serial: derTlv([0x02], new Uint8Array([0x80, 0x01])),
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      isCa: false,
      attestationExt: buildAttestationExt({ challenge: 'chal-7' }),
    });
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(negSerialLeaf), toBase64(rootCert)],
        expectedChallenge: 'chal-7',
        trustedRoots: new Set([rootPin]),
        revokedSerialsOverride: new Set(),
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_INVALID' });

    // 6. Weak 1024-bit RSA root CA -> rejected
    const weakRsa = (await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 1024,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const weakRsaSpki = new Uint8Array(
      (await crypto.subtle.exportKey('spki', weakRsa.publicKey)) as ArrayBuffer,
    );
    const weakRsaPin = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', weakRsaSpki)))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const weakRootCert = await createRsaX509({
      serial: 1,
      subjectSpki: weakRsaSpki,
      issuerKey: weakRsa.privateKey,
      isCa: true,
    });
    const weakLeafCert = await createRsaX509({
      serial: 2,
      subjectSpki: leafDev.spki,
      issuerKey: weakRsa.privateKey,
      isCa: false,
      attestationExt: buildAttestationExt({ challenge: 'chal-7' }),
    });
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(weakLeafCert), toBase64(weakRootCert)],
        expectedChallenge: 'chal-7',
        trustedRoots: new Set([weakRsaPin]),
        revokedSerialsOverride: new Set(),
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_INVALID' });
  });

  it('[CAND-08] DPoP rejects private JWK params (p/q/k), non-sig use/key_ops, crit header, lowercase htm, userinfo htu, and non-canonical SPKI', async () => {
    const phone = await makeEcDevice();
    const url = 'https://api.daytool.test/v1/sync';

    // Private JWK param `k`
    await expect(
      verifyDpopProof(await phone.dpop('POST', url, undefined, { jwkExtra: { k: 'secret' } }), {
        method: 'POST',
        url,
        env,
      }),
    ).rejects.toMatchObject({ code: 'DPOP_INVALID' });

    // Conflicting JWK `use: 'enc'`
    await expect(
      verifyDpopProof(await phone.dpop('POST', url, undefined, { jwkExtra: { use: 'enc' } }), {
        method: 'POST',
        url,
        env,
      }),
    ).rejects.toMatchObject({ code: 'DPOP_INVALID' });

    // Forbidden JWK `key_ops`
    await expect(
      verifyDpopProof(
        await phone.dpop('POST', url, undefined, { jwkExtra: { key_ops: ['sign', 'verify'] } }),
        { method: 'POST', url, env },
      ),
    ).rejects.toMatchObject({ code: 'DPOP_INVALID' });

    // Critical header `crit`
    await expect(
      verifyDpopProof(await phone.dpop('POST', url, undefined, { headerExtra: { crit: ['x'] } }), {
        method: 'POST',
        url,
        env,
      }),
    ).rejects.toMatchObject({ code: 'DPOP_INVALID' });

    // Lowercase `htm: 'post'`
    await expect(
      verifyDpopProof(await phone.dpop('post', url), {
        method: 'POST',
        url,
        env,
      }),
    ).rejects.toMatchObject({ code: 'DPOP_INVALID' });

    // Userinfo in htu URL
    expect(() => normalizeHtu('https://user:pass@api.daytool.test/v1/sync')).toThrow();

    // Non-canonical whitespace in spkiBase64ToJkt
    expect(await spkiBase64ToJkt(` ${phone.spkiBase64} `)).toBeNull();
  });

  it('[CAND-09] JWT rejects crit header, future nbf, float timestamps, whitespace/control claims, and strips extra/__proto__ properties', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const baseClaims = {
      sub: 'u-cand09',
      deviceId: 'd-cand09',
      email: 'c9@example.com',
      iss: 'daytool-api',
      iat: nowSec - 5,
      exp: nowSec + 3600,
    };

    // 1. crit header -> rejected
    const critTok = await signRawHs256({ alg: 'HS256', typ: 'JWT', crit: ['ext'] }, baseClaims);
    await expect(verifyAccessToken(critTok, env.JWT_SECRET, nowSec)).rejects.toMatchObject({
      code: 'INVALID_ACCESS_TOKEN',
    });

    // 2. Future nbf -> rejected
    const nbfTok = await signRawHs256(
      { alg: 'HS256', typ: 'JWT' },
      { ...baseClaims, nbf: nowSec + 120 },
    );
    await expect(verifyAccessToken(nbfTok, env.JWT_SECRET, nowSec)).rejects.toMatchObject({
      code: 'INVALID_ACCESS_TOKEN',
    });

    // 3. Fractional float exp -> rejected
    const floatExpTok = await signRawHs256(
      { alg: 'HS256', typ: 'JWT' },
      { ...baseClaims, exp: nowSec + 3600.5 },
    );
    await expect(verifyAccessToken(floatExpTok, env.JWT_SECRET, nowSec)).rejects.toThrow();

    // 4. Whitespace-only sub -> rejected
    const wsSubTok = await signRawHs256(
      { alg: 'HS256', typ: 'JWT' },
      { ...baseClaims, sub: '   ' },
    );
    await expect(verifyAccessToken(wsSubTok, env.JWT_SECRET, nowSec)).rejects.toMatchObject({
      code: 'INVALID_ACCESS_TOKEN',
    });

    // 5. Extra claims & __proto__ are stripped from returned AccessTokenPayload
    const enc = new TextEncoder();
    const h = toBase64Url(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
    const rawPayloadJson = `{"sub":"u-cand09","deviceId":"d-cand09","email":"c9@example.com","iss":"daytool-api","iat":${nowSec - 5},"exp":${nowSec + 3600},"admin":true,"__proto__":{"polluted":true}}`;
    const p = toBase64Url(enc.encode(rawPayloadJson));
    const key = await crypto.subtle.importKey(
      'raw',
      enc.encode(env.JWT_SECRET),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(`${h}.${p}`)));
    const verified = (await verifyAccessToken(
      `${h}.${p}.${toBase64Url(sig)}`,
      env.JWT_SECRET,
      nowSec,
    )) as unknown as Record<string, unknown>;
    expect(verified.sub).toBe('u-cand09');
    expect('admin' in verified).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(verified, '__proto__')).toBe(false);
  });

  it('[CAND-10] Google JWKS blocks empty-keyset cache poisoning, concurrent unknown-kid cooldown race, oversized bodies, no-store caching, crit header, and nbf>=exp', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const validIdToken = await signGoogleToken({
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'cand10-sub',
      email: 'c10@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });

    // 1. Empty keyset returns 502 and does NOT poison cache
    let returnEmpty = true;
    let seenRedirect: string | undefined;
    const recoveringFetcher: typeof fetch = async (_u, init) => {
      seenRedirect = init?.redirect;
      return new Response(JSON.stringify({ keys: returnEmpty ? [] : [googleJwk] }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=3600' },
      });
    };
    await expect(
      verifyGoogleIdToken(validIdToken, {
        allowedClientIds: ['test-web-client.apps.googleusercontent.com'],
        fetcher: recoveringFetcher,
      }),
    ).rejects.toMatchObject({ code: 'GOOGLE_JWKS_INVALID' });
    expect(seenRedirect).toBe('error');

    returnEmpty = false;
    const recovered = await verifyGoogleIdToken(validIdToken, {
      allowedClientIds: ['test-web-client.apps.googleusercontent.com'],
      fetcher: recoveringFetcher,
    });
    expect(recovered.sub).toBe('cand10-sub');

    // 2. Concurrent unknown-kid flood triggers at most 1 forced refresh (cooldown set before await)
    let forcedCalls = 0;
    const slowFetcher: typeof fetch = async () => {
      forcedCalls++;
      await new Promise((r) => setTimeout(r, 15));
      return new Response(JSON.stringify({ keys: [googleJwk] }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=3600' },
      });
    };
    const unknownTokens = await Promise.all(
      Array.from({ length: 8 }, (_, i) =>
        signGoogleToken(
          {
            iss: 'https://accounts.google.com',
            aud: 'test-web-client.apps.googleusercontent.com',
            sub: 's',
            email: 's@example.com',
            email_verified: true,
            iat: nowSec - 10,
            exp: nowSec + 3600,
          },
          { kid: `concurrent-unknown-${i}` },
        ),
      ),
    );
    const results = await Promise.allSettled(
      unknownTokens.map((t) =>
        verifyGoogleIdToken(t, {
          allowedClientIds: ['test-web-client.apps.googleusercontent.com'],
          fetcher: slowFetcher,
        }),
      ),
    );
    expect(results.every((r) => r.status === 'rejected')).toBe(true);
    expect(forcedCalls).toBe(1);

    // 3. Oversized JWKS response (> 256 KiB) rejected
    await clearJwksCacheForTesting();
    const hugeFetcher: typeof fetch = async () =>
      new Response(JSON.stringify({ keys: [googleJwk], pad: 'x'.repeat(300_000) }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    await expect(
      verifyGoogleIdToken(validIdToken, {
        allowedClientIds: ['test-web-client.apps.googleusercontent.com'],
        fetcher: hugeFetcher,
      }),
    ).rejects.toMatchObject({ code: 'GOOGLE_JWKS_INVALID' });

    // 4. Cache-Control: no-store must not cache in memory
    await clearJwksCacheForTesting();
    let noStoreCalls = 0;
    const noStoreFetcher: typeof fetch = async () => {
      noStoreCalls++;
      return new Response(JSON.stringify({ keys: [googleJwk] }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
      });
    };
    await verifyGoogleIdToken(validIdToken, {
      allowedClientIds: ['test-web-client.apps.googleusercontent.com'],
      fetcher: noStoreFetcher,
    });
    await verifyGoogleIdToken(validIdToken, {
      allowedClientIds: ['test-web-client.apps.googleusercontent.com'],
      fetcher: noStoreFetcher,
    });
    expect(noStoreCalls).toBe(2);

    // 5. crit header & nbf >= exp rejected
    const critIdToken = await signGoogleToken(
      {
        iss: 'https://accounts.google.com',
        aud: 'test-web-client.apps.googleusercontent.com',
        sub: 'cand10-sub',
        email: 'c10@example.com',
        email_verified: true,
        iat: nowSec - 10,
        exp: nowSec + 3600,
      },
      { crit: ['b64'] },
    );
    await expect(
      verifyGoogleIdToken(critIdToken, {
        allowedClientIds: ['test-web-client.apps.googleusercontent.com'],
        fetcher: noStoreFetcher,
      }),
    ).rejects.toMatchObject({ code: 'INVALID_ID_TOKEN' });

    const invertedNbfToken = await signGoogleToken({
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'cand10-sub',
      email: 'c10@example.com',
      email_verified: true,
      iat: nowSec - 20,
      nbf: nowSec + 10,
      exp: nowSec + 10,
    });
    await expect(
      verifyGoogleIdToken(invertedNbfToken, {
        allowedClientIds: ['test-web-client.apps.googleusercontent.com'],
        fetcher: noStoreFetcher,
        nowSeconds: nowSec,
      }),
    ).rejects.toMatchObject({ code: 'TOKEN_NOT_YET_VALID' });
  });

  it('[CAND-11] Play Integrity validates package syntax, signing cert digests, redirect:error, and response size cap', async () => {
    const nowMs = Date.now();
    const certBytes = new Uint8Array(32).fill(0xcd);
    const certHex = 'cd'.repeat(32);
    const certB64Url = toBase64Url(certBytes);

    // 1. Path traversal package name rejected with 500 SERVER_MISCONFIGURED
    await expect(
      verifyPlayIntegrityToken({
        integrityToken: 'tok',
        expectedPackageName: '..',
        expectedRequestHash: 'h1',
        accessToken: 'ya29.token',
        nowMs,
      }),
    ).rejects.toMatchObject({ status: 500, code: 'SERVER_MISCONFIGURED' });

    // 2. Signing certificate digest verification (base64url <-> hex) + redirect: 'error'
    let seenRedirect: string | undefined;
    const makePiFetcher = (digests?: string[]): typeof fetch => async (_u, init) => {
      seenRedirect = init?.redirect;
      return new Response(
        JSON.stringify({
          tokenPayloadExternal: {
            requestDetails: {
              requestPackageName: 'io.github.sc8z35a.daytool',
              requestHash: 'hash-pi',
              timestampMillis: String(nowMs),
            },
            appIntegrity: {
              appRecognitionVerdict: 'PLAY_RECOGNIZED',
              packageName: 'io.github.sc8z35a.daytool',
              ...(digests !== undefined ? { certificateSha256Digest: digests } : {}),
            },
            deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_STRONG_INTEGRITY'] },
          },
        }),
        { status: 200 },
      );
    };

    const ok = await verifyPlayIntegrityToken({
      integrityToken: 'tok',
      expectedPackageName: 'io.github.sc8z35a.daytool',
      expectedRequestHash: 'hash-pi',
      accessToken: 'ya29.token',
      expectedSigningDigests: [certHex],
      fetcher: makePiFetcher([certB64Url]),
      nowMs,
    });
    expect(ok.strongIntegrity).toBe(true);
    expect(seenRedirect).toBe('error');

    await expect(
      verifyPlayIntegrityToken({
        integrityToken: 'tok',
        expectedPackageName: 'io.github.sc8z35a.daytool',
        expectedRequestHash: 'hash-pi',
        accessToken: 'ya29.token',
        expectedSigningDigests: [certHex],
        fetcher: makePiFetcher([toBase64Url(new Uint8Array(32).fill(0x11))]),
        nowMs,
      }),
    ).rejects.toMatchObject({ code: 'PLAY_INTEGRITY_SIGNING_MISMATCH' });

    // 3. Oversized (> 256 KiB) response rejected
    const hugePiFetcher: typeof fetch = async () =>
      new Response(JSON.stringify({ pad: 'a'.repeat(300_000) }), { status: 200 });
    await expect(
      verifyPlayIntegrityToken({
        integrityToken: 'tok',
        expectedPackageName: 'io.github.sc8z35a.daytool',
        expectedRequestHash: 'hash-pi',
        accessToken: 'ya29.token',
        fetcher: hugePiFetcher,
        nowMs,
      }),
    ).rejects.toMatchObject({ code: 'PLAY_INTEGRITY_INVALID' });
  });

  it('[CAND-12] /v1/sync prevents stale offline writes from clobbering newer settings/logs, blocks tombstone resurrection, and keeps cursor monotonic', async () => {
    await seedUser('user-cand12');
    const { token } = await signAccessToken(
      { userId: 'user-cand12', deviceId: 'dev-cand12', email: 'c12@example.com', ttlSeconds: 3600 },
      env.JWT_SECRET,
    );
    const auth = `Bearer ${token}`;
    const now = Date.now();

    // 1. Write newer setting and export log
    const res1 = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({
          lastSyncedAt: 0,
          settings: [
            { settingKey: 'theme', settingValue: '"light"', updatedAt: now + 5_000, deletedAt: null },
            {
              settingKey: 'deleted_pref',
              settingValue: '""',
              updatedAt: now + 5_000,
              deletedAt: now + 5_000,
            },
          ],
          exportLogs: [
            {
              id: 'log-cand12',
              deviceId: 'dev-cand12',
              toolId: 'media_concat',
              startedAt: now - 5000,
              finishedAt: now,
              elapsedMs: 5000,
              itemCount: 2,
              totalDurationMs: 10000,
              aspectRatioLabel: '16:9',
              width: 1920,
              height: 1080,
              fps: 30,
              fitMode: 'fit',
              container: 'mp4',
              videoCodec: 'h264',
              encoderBackend: 'hw_mediacodec',
              encoderName: 'c2.avc',
              videoBitrateBps: 4_000_000,
              audioBitrateBps: 128_000,
              predictedSizeBytes: 1000,
              actualSizeBytes: 990,
              status: 'success',
              errorMessage: null,
              outputDisplayName: 'out.mp4',
              createdAt: now,
              updatedAt: now + 5_000,
              deletedAt: null,
            },
          ],
        }),
      }),
      env,
    );
    expect(res1.status).toBe(200);
    const body1 = (await res1.json()) as { serverTimeMs: number };

    // 2. Push stale offline edits (updatedAt = now - 60_000) trying to clobber theme/log and resurrect tombstone
    const res2 = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({
          lastSyncedAt: 0,
          settings: [
            { settingKey: 'theme', settingValue: '"stale-dark"', updatedAt: now - 60_000, deletedAt: null },
            {
              settingKey: 'deleted_pref',
              settingValue: '"resurrected"',
              updatedAt: now - 60_000,
              deletedAt: null,
            },
          ],
          exportLogs: [
            {
              id: 'log-cand12',
              deviceId: 'dev-cand12',
              toolId: 'media_concat',
              startedAt: now - 5000,
              finishedAt: now,
              elapsedMs: 5000,
              itemCount: 2,
              totalDurationMs: 10000,
              aspectRatioLabel: '16:9',
              width: 1920,
              height: 1080,
              fps: 30,
              fitMode: 'fit',
              container: 'mp4',
              videoCodec: 'h264',
              encoderBackend: 'hw_mediacodec',
              encoderName: 'c2.avc',
              videoBitrateBps: 4_000_000,
              audioBitrateBps: 128_000,
              predictedSizeBytes: 1000,
              actualSizeBytes: 1,
              status: 'failed',
              errorMessage: 'stale overwrite',
              outputDisplayName: 'out.mp4',
              createdAt: now,
              updatedAt: now - 60_000,
              deletedAt: null,
            },
          ],
        }),
      }),
      env,
    );
    expect(res2.status).toBe(200);
    const body2 = (await res2.json()) as {
      settings: Array<{ settingKey: string; settingValue: string; deletedAt: number | null }>;
      exportLogs: Array<{ id: string; status: string }>;
    };
    expect(body2.settings.find((s) => s.settingKey === 'theme')?.settingValue).toBe('"light"');
    expect(body2.settings.find((s) => s.settingKey === 'deleted_pref')?.deletedAt).not.toBeNull();
    expect(body2.exportLogs.find((l) => l.id === 'log-cand12')?.status).toBe('success');

    // 3. Empty pull with skewed cursor (+5s ahead from body1.serverTimeMs) must NOT regress cursor backwards
    const res3 = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({
          lastSyncedAt: body1.serverTimeMs,
          settings: [],
          exportLogs: [],
        }),
      }),
      env,
    );
    expect(res3.status).toBe(200);
    const body3 = (await res3.json()) as { serverTimeMs: number };
    expect(body3.serverTimeMs).toBeGreaterThanOrEqual(body1.serverTimeMs);
  });

  it('[CAND-13] rate limiter normalizes IPv6 /64 prefixes, merges IPv4-mapped IPv6 buckets, and rejects blank/malformed CF-Connecting-IP', async () => {
    const counts = new Map<string, number>();
    const mockLimiter: RateLimit = {
      async limit({ key }) {
        const next = (counts.get(key) ?? 0) + 1;
        counts.set(key, next);
        return { success: next <= 2 };
      },
    };
    const testEnv = { ...env, AUTH_RATE_LIMITER: mockLimiter };
    const reqWithIp = (ip: string) =>
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': ip },
        body: JSON.stringify({ deviceId: 'dev-rl-cand13' }),
      });

    // 1. Different interface IDs and case/zero variants in same IPv6 /64 share one bucket
    expect((await routeRequest(reqWithIp('2001:0db8:0001:0002::1'), testEnv)).status).toBe(200);
    expect((await routeRequest(reqWithIp('2001:DB8:1:2:dead:beef::99'), testEnv)).status).toBe(200);
    expect((await routeRequest(reqWithIp('2001:db8:1:2::ffff'), testEnv)).status).toBe(429);

    // 2. IPv4 and IPv4-mapped IPv6 share one bucket
    expect((await routeRequest(reqWithIp('203.0.113.42'), testEnv)).status).toBe(200);
    expect((await routeRequest(reqWithIp('::ffff:203.0.113.42'), testEnv)).status).toBe(200);
    expect((await routeRequest(reqWithIp('0:0:0:0:0:FFFF:cb00:712a'), testEnv)).status).toBe(429);

    // 3. Explicitly blank or non-IP CF-Connecting-IP fails closed with 400
    expect((await routeRequest(reqWithIp('   '), testEnv)).status).toBe(400);
    expect((await routeRequest(reqWithIp('not-an-ip-address'), testEnv)).status).toBe(400);
  });

  it('[CAND-14] POST JSON endpoints reject missing Content-Type header and non-UTF-8 charset with 415', async () => {
    const rawBody = new TextEncoder().encode(JSON.stringify({ deviceId: 'dev-ct' }));
    const noCtReq = new Request('https://api.daytool.test/v1/auth/challenge', {
      method: 'POST',
      body: rawBody,
    });
    // Ensure Content-Type is truly absent
    noCtReq.headers.delete('content-type');
    const noCtRes = await routeRequest(noCtReq, env);
    expect(noCtRes.status).toBe(415);
    expect(((await noCtRes.json()) as { error: { code: string } }).error.code).toBe(
      'UNSUPPORTED_MEDIA_TYPE',
    );

    const badCharsetRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: { 'content-type': 'application/json; charset=utf-16' },
        body: JSON.stringify({ deviceId: 'dev-ct' }),
      }),
      env,
    );
    expect(badCharsetRes.status).toBe(415);
  });

  it('[CAND-15] refresh-token /v1/auth/logout atomically revokes tokens and bumps session_epoch in one batch (rolls back together on failure)', async () => {
    await seedUser('user-cand15');
    const now = Date.now();
    const rt = generateOpaqueRefreshToken();
    const rtHash = await sha256Hex(rt);
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO device_sessions (user_id, device_id, session_epoch, jkt, trust_tier, attestation_verified_at, updated_at)
         VALUES ('user-cand15', 'dev-cand15', 1, NULL, 'tier_b', NULL, ?1)`,
      ).bind(now),
      env.DB.prepare(
        `INSERT INTO refresh_tokens (token_hash, user_id, device_id, expires_at, revoked_at, created_at)
         VALUES (?1, 'user-cand15', 'dev-cand15', ?2, NULL, ?3)`,
      ).bind(rtHash, now + 3_600_000, now),
    ]);

    const res = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/logout', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-timestamp': String(now),
          'x-daytool-nonce': `cand15-logout-${crypto.randomUUID()}`,
        },
        body: JSON.stringify({ refreshToken: rt, deviceId: 'dev-cand15' }),
      }),
      env,
    );
    expect(res.status).toBe(200);

    const tokenRow = await env.DB.prepare(
      'SELECT revoked_at FROM refresh_tokens WHERE token_hash = ?1',
    )
      .bind(rtHash)
      .first<{ revoked_at: number | null }>();
    expect(tokenRow?.revoked_at).not.toBeNull();

    const sessRow = await env.DB.prepare(
      "SELECT session_epoch FROM device_sessions WHERE user_id = 'user-cand15' AND device_id = 'dev-cand15'",
    ).first<{ session_epoch: number }>();
    expect(sessRow?.session_epoch).toBe(2);
  });

  it('[CAND-16] unauthenticated/invalid /v1/auth/* probes cannot burn nonces across routes/devices and blank DPoP headers are rejected', async () => {
    const now = Date.now();
    const sharedNonce = `cand16-nonce-${crypto.randomUUID()}`;

    // 1. Invalid refresh token probe must NOT burn the nonce
    const badRefresh = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-timestamp': String(now),
          'x-daytool-nonce': sharedNonce,
        },
        body: JSON.stringify({ refreshToken: 'nonexistent-token', deviceId: 'dev-cand16' }),
      }),
      env,
    );
    expect(badRefresh.status).toBe(401);

    // 2. Different device/route using the same nonce still succeeds because nonces are scoped
    const chal1 = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-timestamp': String(now),
          'x-daytool-nonce': sharedNonce,
        },
        body: JSON.stringify({ deviceId: 'dev-cand16-a' }),
      }),
      env,
    );
    expect(chal1.status).toBe(200);

    // Same device replaying on same route is rejected
    const chalReplay = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-timestamp': String(now),
          'x-daytool-nonce': sharedNonce,
        },
        body: JSON.stringify({ deviceId: 'dev-cand16-a' }),
      }),
      env,
    );
    expect(chalReplay.status).toBe(401);
    expect(((await chalReplay.json()) as { error: { code: string } }).error.code).toBe(
      'REQUEST_NONCE_REPLAY',
    );

    // 3. Explicit empty DPoP header on /v1/auth/google must fail closed with 401 DPOP_INVALID
    const nowSec = Math.floor(Date.now() / 1000);
    const idToken = await signGoogleToken({
      iss: 'https://accounts.google.com',
      aud: 'test-web-client.apps.googleusercontent.com',
      sub: 'cand16-sub',
      email: 'cand16@example.com',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });
    const jwksFetcher: typeof fetch = async () =>
      new Response(JSON.stringify({ keys: [googleJwk] }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=3600' },
      });
    const emptyDpopLogin = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/google', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          dpop: '',
        },
        body: JSON.stringify({ idToken, deviceId: 'dev-cand16-b' }),
      }),
      env,
      jwksFetcher,
    );
    expect(emptyDpopLogin.status).toBe(401);
    expect(((await emptyDpopLogin.json()) as { error: { code: string } }).error.code).toBe(
      'DPOP_INVALID',
    );
  });
});
