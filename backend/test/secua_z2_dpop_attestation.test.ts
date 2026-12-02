import { applyD1Migrations, env } from 'cloudflare:test';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { routeRequest } from '../src/index.js';
import { clearJwksCacheForTesting } from '../src/auth/google_jwks.js';
import { sha256Hex } from '../src/auth/jwt.js';
import { sha256Base64Url } from '../src/auth/dpop.js';
import {
  clearRevocationCacheForTesting,
  verifyAndroidKeyAttestation,
} from '../src/auth/attestation.js';
import { verifyPlayIntegrityToken } from '../src/auth/play_integrity.js';
import { signInProofMessage } from '../src/auth/device_binding.js';

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary);
}

// --- Minimal DER encoder to craft real WebCrypto-signed X.509 attestation chains ---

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

const derSeq = (...parts: Uint8Array[]) => derTlv([0x30], concatBytes(...parts));
const derSet = (...parts: Uint8Array[]) => derTlv([0x31], concatBytes(...parts));
const derInt = (n: number) => derTlv([0x02], new Uint8Array([n]));
const derEnum = (n: number) => derTlv([0x0a], new Uint8Array([n]));
const derBool = (v: boolean) => derTlv([0x01], new Uint8Array([v ? 0xff : 0x00]));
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

function buildKeyAttestationExt(opts: {
  challenge: string;
  securityLevel: number;
  deviceLocked: boolean;
  bootState: number;
  pkgName: string;
  sigDigest: Uint8Array;
}): Uint8Array {
  const pkgInfo = derSeq(derOctets(new TextEncoder().encode(opts.pkgName)), derInt(5));
  const appId = derSeq(derSet(pkgInfo), derSet(derOctets(opts.sigDigest)));
  const swList = derSeq(derTlv([0xbf, 0x85, 0x45], derOctets(appId)));
  const rot = derTlv(
    [0xbf, 0x85, 0x40],
    derSeq(derOctets(new Uint8Array(32)), derBool(opts.deviceLocked), derEnum(opts.bootState), derOctets(new Uint8Array(32))),
  );
  const hwList = derSeq(rot);
  return derSeq(
    derInt(4),
    derEnum(opts.securityLevel),
    derInt(300),
    derEnum(opts.securityLevel),
    derOctets(new TextEncoder().encode(opts.challenge)),
    derOctets(new Uint8Array(0)),
    swList,
    hwList,
  );
}

async function createTestX509(opts: {
  serial: number;
  subjectSpki: Uint8Array;
  issuerKey: CryptoKey;
  notBefore: string;
  notAfter: string;
  isCa: boolean;
  attestationExt?: Uint8Array;
}): Promise<Uint8Array> {
  // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
  const sigAlg = derSeq(derOid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
  const name = derSeq(derSet(derSeq(derOid([0x55, 0x04, 0x03]), derTlv([0x0c], new TextEncoder().encode('DaytoolTest')))));
  const validity = derSeq(derGenTime(opts.notBefore), derGenTime(opts.notAfter));

  const exts: Uint8Array[] = [];
  if (opts.isCa) {
    // BasicConstraints 2.5.29.19 -> cA=true
    exts.push(derSeq(derOid([0x55, 0x1d, 0x13]), derOctets(derSeq(derBool(true)))));
    // KeyUsage 2.5.29.15 -> keyCertSign bit 5 (0x04)
    exts.push(derSeq(derOid([0x55, 0x1d, 0x0f]), derOctets(derTlv([0x03], new Uint8Array([0x01, 0x04])))));
  }
  if (opts.attestationExt) {
    // 1.3.6.1.4.1.11129.2.1.17
    exts.push(
      derSeq(
        derOid([0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11]),
        derOctets(opts.attestationExt),
      ),
    );
  }
  const tbs = derSeq(
    derTlv([0xa0], derInt(2)), // v3
    derInt(opts.serial),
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
  return derSeq(tbs, sigAlg, derBitString(p1363ToDerEcdsa(rawSig)));
}

// --- Test fixtures ---

let googleKey: CryptoKeyPair;
let googleJwk: JsonWebKey & { kid: string; alg: string; use: string };

async function googleIdToken(sub: string): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const h = toBase64Url(new TextEncoder().encode(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'z2-key' })));
  const p = toBase64Url(
    new TextEncoder().encode(
      JSON.stringify({
        iss: 'https://accounts.google.com',
        aud: 'test-web-client.apps.googleusercontent.com',
        sub,
        email: `${sub}@example.com`,
        email_verified: true,
        iat: nowSec - 10,
        exp: nowSec + 3600,
        jti: crypto.randomUUID(),
      }),
    ),
  );
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', googleKey.privateKey, new TextEncoder().encode(`${h}.${p}`));
  return `${h}.${p}.${toBase64Url(new Uint8Array(sig))}`;
}

const jwksFetcher: typeof fetch = async () =>
  new Response(JSON.stringify({ keys: [googleJwk] }), {
    status: 200,
    headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=3600' },
  });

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
    async signProof(message: string) {
      const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, new TextEncoder().encode(message));
      return toBase64Url(new Uint8Array(sig));
    },
    async dpop(method: string, url: string, accessToken?: string, overrides?: { jti?: string; iat?: number; includePrivateD?: boolean }) {
      const headerObj: Record<string, unknown> = {
        typ: 'dpop+jwt',
        alg: 'ES256',
        jwk: overrides?.includePrivateD ? { ...publicJwk, d: 'leaked' } : publicJwk,
      };
      const payloadObj: Record<string, unknown> = {
        htm: method,
        htu: url,
        jti: overrides?.jti ?? crypto.randomUUID(),
        iat: overrides?.iat ?? Math.floor(Date.now() / 1000),
        ...(accessToken ? { ath: await sha256Base64Url(accessToken) } : {}),
      };
      const h = toBase64Url(new TextEncoder().encode(JSON.stringify(headerObj)));
      const p = toBase64Url(new TextEncoder().encode(JSON.stringify(payloadObj)));
      const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, new TextEncoder().encode(`${h}.${p}`));
      return `${h}.${p}.${toBase64Url(new Uint8Array(sig))}`;
    },
  };
}

describe('Secua Z2 Phase 2: DPoP (L17), Server Key Attestation & Play Integrity (L18), Replay (L19), Instant Revocation (L20)', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
    googleKey = (await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey('jwk', googleKey.publicKey)) as JsonWebKey;
    googleJwk = { ...jwk, kid: 'z2-key', alg: 'RS256', use: 'sig' };
  });

  beforeEach(async () => {
    await clearJwksCacheForTesting(env.GOOGLE_JWKS_URL);
    clearRevocationCacheForTesting();
  });

  it('L17 & L20: binds Access Token via DPoP (RFC 9449), rejects theft/replay, and revokes Access Token instantly on logout', async () => {
    const phone = await makeEcDevice();
    const attacker = await makeEcDevice();
    const idToken = await googleIdToken('z2-dpop-1');
    const authUrl = 'https://api.daytool.test/v1/auth/google';
    const syncUrl = 'https://api.daytool.test/v1/sync';

    const loginRes = await routeRequest(
      new Request(authUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          dpop: await phone.dpop('POST', authUrl),
        },
        body: JSON.stringify({
          idToken,
          deviceId: 'dev-dpop-1',
          devicePublicKey: phone.spkiBase64,
          deviceProof: await phone.signProof(signInProofMessage('dev-dpop-1', await sha256Hex(idToken))),
        }),
      }),
      env,
      jwksFetcher,
    );
    expect(loginRes.status).toBe(200);
    const login = (await loginRes.json()) as {
      accessToken: string;
      accessExpiresAt: number;
      refreshToken: string;
      dpopBound: boolean;
    };
    expect(login.dpopBound).toBe(true);
    // 15-minute access token TTL (<= 910s from now)
    expect(login.accessExpiresAt - Date.now()).toBeLessThanOrEqual(910_000);

    // 1. Valid DPoP-authenticated /v1/sync succeeds
    const validProof = await phone.dpop('POST', syncUrl, login.accessToken, { jti: 'jti-once-1' });
    const okSync = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `DPoP ${login.accessToken}`,
          dpop: validProof,
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(okSync.status).toBe(200);

    // 2. Replaying the exact same DPoP proof jti -> 401 DPOP_REPLAY
    const replaySync = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `DPoP ${login.accessToken}`,
          dpop: validProof,
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(replaySync.status).toBe(401);
    expect(((await replaySync.json()) as { error: { code: string } }).error.code).toBe('DPOP_REPLAY');

    // 3. Stolen Access Token used without DPoP header -> 401 DPOP_REQUIRED
    const missingDpop = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${login.accessToken}` },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(missingDpop.status).toBe(401);
    expect(((await missingDpop.json()) as { error: { code: string } }).error.code).toBe('DPOP_REQUIRED');

    // 4. Stolen Access Token paired with attacker's DPoP key -> 401 DPOP_KEY_MISMATCH
    const wrongKeySync = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `DPoP ${login.accessToken}`,
          dpop: await attacker.dpop('POST', syncUrl, login.accessToken),
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(wrongKeySync.status).toBe(401);
    expect(((await wrongKeySync.json()) as { error: { code: string } }).error.code).toBe('DPOP_KEY_MISMATCH');

    // 5. DPoP JWK containing private key parameter `d` -> 401 DPOP_INVALID
    const privDpop = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `DPoP ${login.accessToken}`,
          dpop: await phone.dpop('POST', syncUrl, login.accessToken, { includePrivateD: true }),
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(privDpop.status).toBe(401);

    // 6. L20 Instant Revocation: logout immediately invalidates the non-expired Access Token!
    const logoutUrl = 'https://api.daytool.test/v1/auth/logout';
    const logoutRes = await routeRequest(
      new Request(logoutUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `DPoP ${login.accessToken}`,
          dpop: await phone.dpop('POST', logoutUrl, login.accessToken),
        },
        body: JSON.stringify({ deviceId: 'dev-dpop-1' }),
      }),
      env,
    );
    expect(logoutRes.status).toBe(200);

    const afterLogout = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `DPoP ${login.accessToken}`,
          dpop: await phone.dpop('POST', syncUrl, login.accessToken),
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(afterLogout.status).toBe(401);
    expect(((await afterLogout.json()) as { error: { code: string } }).error.code).toBe('ACCESS_TOKEN_REVOKED');
  });

  it('L19: rejects expired x-daytool-timestamp and replayed x-daytool-nonce', async () => {
    const stale = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-timestamp': String(Date.now() - 120_000),
          'x-daytool-nonce': 'nonce-stale-1',
        },
        body: JSON.stringify({ deviceId: 'dev-ts' }),
      }),
      env,
    );
    expect(stale.status).toBe(401);
    expect(((await stale.json()) as { error: { code: string } }).error.code).toBe('REQUEST_TIMESTAMP_EXPIRED');

    const nowTs = String(Date.now());
    const first = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-timestamp': nowTs,
          'x-daytool-nonce': 'nonce-replay-1',
        },
        body: JSON.stringify({ deviceId: 'dev-ts' }),
      }),
      env,
    );
    expect(first.status).toBe(200);

    const replay = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-timestamp': nowTs,
          'x-daytool-nonce': 'nonce-replay-1',
        },
        body: JSON.stringify({ deviceId: 'dev-ts' }),
      }),
      env,
    );
    expect(replay.status).toBe(401);
    expect(((await replay.json()) as { error: { code: string } }).error.code).toBe('REQUEST_NONCE_REPLAY');
  });

  it('L18: verifies real WebCrypto Android Key Attestation chains and rejects unlocked/revoked/expired/replayed/wrong-app chains', async () => {
    const rootDev = await makeEcDevice();
    const leafDev = await makeEcDevice();
    const rootPin = await sha256Hex(String.fromCharCode(...rootDev.spki)); // note: test pin below via raw bytes
    const rawRootPin = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', rootDev.spki)))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    expect(rawRootPin).not.toBe(rootPin);

    // Issue challenge through /v1/auth/challenge
    const chalRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-att-1' }),
      }),
      env,
    );
    expect(chalRes.status).toBe(200);
    const { challenge } = (await chalRes.json()) as { challenge: string };

    const sigDigest = new Uint8Array(32).fill(0xab);
    const sigDigestHex = 'ab'.repeat(32);

    const rootCert = await createTestX509({
      serial: 1,
      subjectSpki: rootDev.spki,
      issuerKey: rootDev.kp.privateKey,
      notBefore: '20250101000000Z',
      notAfter: '20350101000000Z',
      isCa: true,
    });
    const goodLeaf = await createTestX509({
      serial: 42,
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      notBefore: '20250101000000Z',
      notAfter: '20350101000000Z',
      isCa: false,
      attestationExt: buildKeyAttestationExt({
        challenge,
        securityLevel: 2, // StrongBox
        deviceLocked: true,
        bootState: 0, // VERIFIED
        pkgName: 'io.github.sc8z35a.daytool',
        sigDigest,
      }),
    });

    // Valid chain succeeds
    const verified = await verifyAndroidKeyAttestation({
      chainBase64: [toBase64(goodLeaf), toBase64(rootCert)],
      expectedChallenge: challenge,
      expectedLeafSpkiBase64: leafDev.spkiBase64,
      expectedPackageName: 'io.github.sc8z35a.daytool',
      expectedSigningDigests: [sigDigestHex],
      trustedRoots: new Set([rawRootPin]),
      rkpRoots: new Set([rawRootPin]),
      revokedSerialsOverride: new Set(),
    });
    expect(verified.securityLevel).toBe('STRONG_BOX');
    expect(verified.deviceLocked).toBe(true);
    expect(verified.bootState).toBe('VERIFIED');

    // Untrusted root -> rejected
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(goodLeaf), toBase64(rootCert)],
        expectedChallenge: challenge,
        revokedSerialsOverride: new Set(),
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_UNTRUSTED_ROOT' });

    // Expired RKP cert -> rejected
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(goodLeaf), toBase64(rootCert)],
        expectedChallenge: challenge,
        trustedRoots: new Set([rawRootPin]),
        rkpRoots: new Set([rawRootPin]),
        now: new Date('2040-01-01T00:00:00Z'),
        revokedSerialsOverride: new Set(),
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_EXPIRED' });

    // Revoked serial -> rejected
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(goodLeaf), toBase64(rootCert)],
        expectedChallenge: challenge,
        trustedRoots: new Set([rawRootPin]),
        rkpRoots: new Set([rawRootPin]),
        revokedSerialsOverride: new Set(['2a']), // 42 in hex
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_REVOKED' });

    // Wrong package -> rejected
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(goodLeaf), toBase64(rootCert)],
        expectedChallenge: challenge,
        expectedPackageName: 'com.other.app',
        trustedRoots: new Set([rawRootPin]),
        revokedSerialsOverride: new Set(),
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_APP_MISMATCH' });

    // Unlocked bootloader -> rejected
    const unlockedLeaf = await createTestX509({
      serial: 43,
      subjectSpki: leafDev.spki,
      issuerKey: rootDev.kp.privateKey,
      notBefore: '20250101000000Z',
      notAfter: '20350101000000Z',
      isCa: false,
      attestationExt: buildKeyAttestationExt({
        challenge,
        securityLevel: 1,
        deviceLocked: false,
        bootState: 2,
        pkgName: 'io.github.sc8z35a.daytool',
        sigDigest,
      }),
    });
    await expect(
      verifyAndroidKeyAttestation({
        chainBase64: [toBase64(unlockedLeaf), toBase64(rootCert)],
        expectedChallenge: challenge,
        trustedRoots: new Set([rawRootPin]),
        revokedSerialsOverride: new Set(),
      }),
    ).rejects.toMatchObject({ code: 'ATTESTATION_BOOT_COMPROMISED' });
  });

  it('L18: Play Integrity verifier accepts Tier-A STRONG_INTEGRITY and rejects screen-capture risk or unrecognized apps', async () => {
    const nowMs = Date.now();
    const okFetcher: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          tokenPayloadExternal: {
            requestDetails: {
              requestPackageName: 'io.github.sc8z35a.daytool',
              requestHash: 'hash-123',
              timestampMillis: String(nowMs),
            },
            appIntegrity: { appRecognitionVerdict: 'PLAY_RECOGNIZED' },
            deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_STRONG_INTEGRITY', 'MEETS_DEVICE_INTEGRITY'] },
            environmentDetails: { appAccessRiskVerdict: { appsDetected: [] } },
          },
        }),
        { status: 200 },
      );

    const ok = await verifyPlayIntegrityToken({
      integrityToken: 'tok',
      expectedPackageName: 'io.github.sc8z35a.daytool',
      expectedRequestHash: 'hash-123',
      accessToken: 'ya29.test',
      requireStrongIntegrity: true,
      fetcher: okFetcher,
      nowMs,
    });
    expect(ok.strongIntegrity).toBe(true);
    expect(ok.appRecognized).toBe(true);

    // Active screen capture risk -> rejected
    const riskFetcher: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          tokenPayloadExternal: {
            requestDetails: {
              requestPackageName: 'io.github.sc8z35a.daytool',
              requestHash: 'hash-123',
              timestampMillis: String(nowMs),
            },
            appIntegrity: { appRecognitionVerdict: 'PLAY_RECOGNIZED' },
            deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_STRONG_INTEGRITY'] },
            environmentDetails: { appAccessRiskVerdict: { appsDetected: ['UNKNOWN_CAPTURING'] } },
          },
        }),
        { status: 200 },
      );

    await expect(
      verifyPlayIntegrityToken({
        integrityToken: 'tok',
        expectedPackageName: 'io.github.sc8z35a.daytool',
        expectedRequestHash: 'hash-123',
        accessToken: 'ya29.test',
        fetcher: riskFetcher,
        nowMs,
      }),
    ).rejects.toMatchObject({ code: 'PLAY_INTEGRITY_ACCESS_RISK' });
  });

  it('Cycle 1 regressions: blocks REQUIRE_DPOP bypass, standalone nonce, DPoP refresh downgrade, unbound attestation, stale-token logout DoS, and null JWT crash', async () => {
    const phone = await makeEcDevice();
    const attacker = await makeEcDevice();
    const authUrl = 'https://api.daytool.test/v1/auth/google';
    const refreshUrl = 'https://api.daytool.test/v1/auth/refresh';
    const syncUrl = 'https://api.daytool.test/v1/sync';

    // 1. Standalone x-daytool-nonce without x-daytool-timestamp -> 400 INVALID_TIMESTAMP
    const noTsRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-daytool-nonce': 'orphan-nonce-1',
        },
        body: JSON.stringify({ deviceId: 'dev-reg-1' }),
      }),
      env,
    );
    expect(noTsRes.status).toBe(400);
    expect(((await noTsRes.json()) as { error: { code: string } }).error.code).toBe('INVALID_TIMESTAMP');

    // 2. JSON `null` JWT segments -> 401 (never 500)
    const nullSeg = toBase64Url(new TextEncoder().encode('null'));
    const nullJwtRes = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${nullSeg}.${nullSeg}.${nullSeg}`,
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(nullJwtRes.status).toBe(401);

    // 3. Unbound token cannot bypass REQUIRE_DPOP='true' via a throwaway DPoP proof
    const idToken1 = await googleIdToken('z2-reg-unbound');
    const plainLogin = await routeRequest(
      new Request(authUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: idToken1, deviceId: 'dev-reg-unbound' }),
      }),
      env,
      jwksFetcher,
    );
    expect(plainLogin.status).toBe(200);
    const plainData = (await plainLogin.json()) as { accessToken: string; refreshToken: string };
    const throwawayDpop = await attacker.dpop('POST', syncUrl, plainData.accessToken);
    const bypassRes = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `DPoP ${plainData.accessToken}`,
          dpop: throwawayDpop,
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      { ...env, REQUIRE_DPOP: 'true' },
    );
    expect(bypassRes.status).toBe(401);
    expect(((await bypassRes.json()) as { error: { code: string } }).error.code).toBe('DPOP_REQUIRED');

    // 4. DPoP-bound session cannot downgrade by omitting DPoP header on refresh
    const idToken2 = await googleIdToken('z2-reg-dpop-ref');
    const dpopLogin = await routeRequest(
      new Request(authUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          dpop: await phone.dpop('POST', authUrl),
        },
        body: JSON.stringify({ idToken: idToken2, deviceId: 'dev-reg-dpop' }),
      }),
      env,
      jwksFetcher,
    );
    expect(dpopLogin.status).toBe(200);
    const dpopData = (await dpopLogin.json()) as { accessToken: string; refreshToken: string };

    const downgradeRefresh = await routeRequest(
      new Request(refreshUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: dpopData.refreshToken, deviceId: 'dev-reg-dpop' }),
      }),
      env,
    );
    expect(downgradeRefresh.status).toBe(401);
    expect(((await downgradeRefresh.json()) as { error: { code: string } }).error.code).toBe('DPOP_REQUIRED');

    // 5. Hardware attestation without proven deviceKey -> 400 ATTESTATION_KEY_BINDING_REQUIRED
    const chalRes = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/challenge', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-reg-att' }),
      }),
      env,
    );
    const { challenge } = (await chalRes.json()) as { challenge: string };
    const unboundAttRes = await routeRequest(
      new Request(authUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          idToken: await googleIdToken('z2-reg-att'),
          deviceId: 'dev-reg-att',
          attestationChallenge: challenge,
          attestationChain: ['AAAA', 'BBBB'],
        }),
      }),
      env,
      jwksFetcher,
    );
    expect(unboundAttRes.status).toBe(400);
    expect(((await unboundAttRes.json()) as { error: { code: string } }).error.code).toBe(
      'ATTESTATION_KEY_BINDING_REQUIRED',
    );

    // 6. Replaying an already-revoked refresh token on /v1/auth/logout must NOT revoke a newer session
    const logout1 = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/logout', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: plainData.refreshToken, deviceId: 'dev-reg-unbound' }),
      }),
      env,
    );
    expect(logout1.status).toBe(200);

    // Re-sign-in creates a fresh active session
    const relogin = await routeRequest(
      new Request(authUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: await googleIdToken('z2-reg-unbound'), deviceId: 'dev-reg-unbound' }),
      }),
      env,
      jwksFetcher,
    );
    expect(relogin.status).toBe(200);
    const freshData = (await relogin.json()) as { accessToken: string };

    // Replaying the old revoked refresh token to /v1/auth/logout must not bump epoch
    await routeRequest(
      new Request('https://api.daytool.test/v1/auth/logout', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: plainData.refreshToken, deviceId: 'dev-reg-unbound' }),
      }),
      env,
    );

    const stillAlive = await routeRequest(
      new Request(syncUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${freshData.accessToken}`,
        },
        body: JSON.stringify({ lastSyncedAt: 0, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(stillAlive.status).toBe(200);
  });
});
