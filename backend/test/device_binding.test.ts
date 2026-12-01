import { applyD1Migrations, env } from 'cloudflare:test';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { routeRequest } from '../src/index.js';
import { clearJwksCacheForTesting } from '../src/auth/google_jwks.js';
import { sha256Hex } from '../src/auth/jwt.js';
import {
  importDevicePublicKey,
  refreshProofMessage,
  resetDeviceKeysTableCacheForTesting,
  signInProofMessage,
} from '../src/auth/device_binding.js';

// --- Google ID tokens (RS256) ---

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

let googleKey: CryptoKeyPair;
let googleJwk: JsonWebKey & { kid: string; alg: string; use: string };

async function googleIdToken(sub: string): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = toBase64Url(
    new TextEncoder().encode(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'bind-key' })),
  );
  const payload = toBase64Url(
    new TextEncoder().encode(
      JSON.stringify({
        iss: 'https://accounts.google.com',
        aud: 'test-web-client.apps.googleusercontent.com',
        sub,
        email: `${sub}@example.com`,
        email_verified: true,
        iat: nowSec - 10,
        exp: nowSec + 3600,
        // Each token differs, like real ones (nonce-free tokens would repeat within a second)
        jti: crypto.randomUUID(),
      }),
    ),
  );
  const input = `${header}.${payload}`;
  const sig = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    googleKey.privateKey,
    new TextEncoder().encode(input),
  );
  return `${input}.${toBase64Url(new Uint8Array(sig))}`;
}

const fetcher: typeof fetch = async () =>
  new Response(JSON.stringify({ keys: [googleJwk] }), {
    status: 200,
    headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=3600' },
  });

// --- the phone's device key (P-256, like Android Keystore) ---

interface DeviceKey {
  publicKey: string; // base64 SPKI, as DeviceBindingKeys.publicKeySpkiBase64()
  sign(message: string): Promise<string>; // base64url raw r||s, as signProof()
}

async function deviceKey(curve: 'P-256' | 'P-384' = 'P-256'): Promise<DeviceKey> {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const spki = new Uint8Array(
    (await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer,
  );
  return {
    publicKey: toBase64(spki),
    async sign(message: string) {
      const hash = curve === 'P-256' ? 'SHA-256' : 'SHA-384';
      const sig = await crypto.subtle.sign(
        { name: 'ECDSA', hash },
        pair.privateKey,
        new TextEncoder().encode(message),
      );
      return toBase64Url(new Uint8Array(sig));
    },
  };
}

interface AuthBody {
  refreshToken: string;
  deviceBound: boolean;
}

async function post(path: string, body: unknown): Promise<Response> {
  return routeRequest(
    new Request(`https://api.daytool.test${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    }),
    env,
    fetcher,
  );
}

async function signIn(sub: string, deviceId: string, key?: DeviceKey): Promise<AuthBody> {
  const idToken = await googleIdToken(sub);
  const binding = key
    ? {
        devicePublicKey: key.publicKey,
        deviceProof: await key.sign(signInProofMessage(deviceId, await sha256Hex(idToken))),
      }
    : {};
  const res = await post('/v1/auth/google', { idToken, deviceId, ...binding });
  expect(res.status).toBe(200);
  return (await res.json()) as AuthBody;
}

async function refresh(
  refreshToken: string,
  deviceId: string,
  key?: DeviceKey,
  extra: Record<string, unknown> = {},
): Promise<Response> {
  const binding = key
    ? {
        devicePublicKey: key.publicKey,
        deviceProof: await key.sign(refreshProofMessage(deviceId, await sha256Hex(refreshToken))),
      }
    : {};
  return post('/v1/auth/refresh', { refreshToken, deviceId, ...binding, ...extra });
}

async function errorCode(res: Response): Promise<string> {
  return ((await res.json()) as { error: { code: string } }).error.code;
}

describe('Secua Z1 / TEPPEKI L15: device-bound sessions', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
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
    googleJwk = { ...jwk, kid: 'bind-key', alg: 'RS256', use: 'sig' };
  });

  beforeEach(async () => {
    await clearJwksCacheForTesting(env.GOOGLE_JWKS_URL);
  });

  it('binds the session at sign-in and refreshes it only with the device signature', async () => {
    const phone = await deviceKey();
    const login = await signIn('bind-1', 'dev-b1', phone);
    expect(login.deviceBound).toBe(true);

    const ok = await refresh(login.refreshToken, 'dev-b1', phone);
    expect(ok.status).toBe(200);
    const rotated = (await ok.json()) as AuthBody;
    expect(rotated.deviceBound).toBe(true);

    // The same token without a proof: refused, and the device's sessions revoked
    const noProof = await refresh(rotated.refreshToken, 'dev-b1');
    expect(noProof.status).toBe(401);
    expect(await errorCode(noProof)).toBe('DEVICE_PROOF_INVALID');
    const after = await refresh(rotated.refreshToken, 'dev-b1', phone);
    expect(after.status).toBe(401);
    expect(await errorCode(after)).toBe('REFRESH_TOKEN_REVOKED');
  });

  it('makes a copied refresh token useless on another phone', async () => {
    const phone = await deviceKey();
    const thief = await deviceKey();
    const login = await signIn('bind-2', 'dev-b2', phone);

    // The thief presents its own key and a valid signature made with it
    const stolen = await refresh(login.refreshToken, 'dev-b2', thief);
    expect(stolen.status).toBe(401);
    expect(await errorCode(stolen)).toBe('DEVICE_PROOF_INVALID');

    // The binding still names the phone's key, and the stolen token is dead
    const row = await env.DB.prepare(
      'SELECT public_key_spki FROM device_keys WHERE device_id = ?1',
    )
      .bind('dev-b2')
      .first<{ public_key_spki: string }>();
    expect(row?.public_key_spki).toBe(phone.publicKey);
    expect((await refresh(login.refreshToken, 'dev-b2', phone)).status).toBe(401);

    // Signing in again on the phone restores access
    const again = await signIn('bind-2', 'dev-b2', phone);
    expect(again.deviceBound).toBe(true);
    expect((await refresh(again.refreshToken, 'dev-b2', phone)).status).toBe(200);
  });

  it('rejects a proof made for another token (no replay)', async () => {
    const phone = await deviceKey();
    const login = await signIn('bind-3', 'dev-b3', phone);
    const replayed = await phone.sign(refreshProofMessage('dev-b3', await sha256Hex('older-token')));
    const res = await post('/v1/auth/refresh', {
      refreshToken: login.refreshToken,
      deviceId: 'dev-b3',
      deviceProof: replayed,
    });
    expect(res.status).toBe(401);
    expect(await errorCode(res)).toBe('DEVICE_PROOF_INVALID');
  });

  it('keeps a session unbound when the key is missing, malformed or unproven', async () => {
    const phone = await deviceKey();
    const p384 = await deviceKey('P-384');
    const idToken = await googleIdToken('bind-4');
    const wrongMessage = await phone.sign(signInProofMessage('dev-b4', await sha256Hex('another-id-token')));
    for (const binding of [
      {},
      { devicePublicKey: 'not base64 !!', deviceProof: 'x' },
      { devicePublicKey: phone.publicKey }, // no proof of possession
      { devicePublicKey: phone.publicKey, deviceProof: wrongMessage },
      {
        devicePublicKey: p384.publicKey,
        deviceProof: await p384.sign(signInProofMessage('dev-b4', await sha256Hex(idToken))),
      },
    ]) {
      const res = await post('/v1/auth/google', { idToken, deviceId: 'dev-b4', ...binding });
      expect(res.status).toBe(200);
      const body = (await res.json()) as AuthBody;
      expect(body.deviceBound).toBe(false);
      // Unbound: refreshes without a proof, as before
      const refreshed = await refresh(body.refreshToken, 'dev-b4');
      expect(refreshed.status).toBe(200);
      expect(((await refreshed.json()) as AuthBody).deviceBound).toBe(false);
    }
  });

  it('refuses silent downgrade when an already-bound device signs in again without a valid proof', async () => {
    const phone = await deviceKey();
    expect((await signIn('bind-5', 'dev-b5', phone)).deviceBound).toBe(true);

    // Silent downgrade without proof is rejected with 403
    const idToken = await googleIdToken('bind-5');
    const denied = await post('/v1/auth/google', { idToken, deviceId: 'dev-b5' });
    expect(denied.status).toBe(403);
    expect(await errorCode(denied)).toBe('DEVICE_BINDING_DOWNGRADE_DENIED');

    // Explicit allowUnbind opt-in permits controlled recovery
    const recovered = await post('/v1/auth/google', {
      idToken: await googleIdToken('bind-5'),
      deviceId: 'dev-b5',
      allowUnbind: true,
    });
    expect(recovered.status).toBe(200);
    const body = (await recovered.json()) as AuthBody;
    expect(body.deviceBound).toBe(false);
    expect((await refresh(body.refreshToken, 'dev-b5')).status).toBe(200);
  });

  it('prevents an attacker from hijacking an unbound refresh token by attaching their own key', async () => {
    const attacker = await deviceKey();
    const legacy = await signIn('bind-6', 'dev-b6');
    expect(legacy.deviceBound).toBe(false);

    // Default policy refuses silent key registration during refresh
    const attempt = await refresh(legacy.refreshToken, 'dev-b6', attacker);
    expect(attempt.status).toBe(200);
    const body = (await attempt.json()) as AuthBody;
    expect(body.deviceBound).toBe(false);

    // Victim's next refresh still works (attacker did not hijack the binding)
    const victimRefresh = await refresh(body.refreshToken, 'dev-b6');
    expect(victimRefresh.status).toBe(200);
    const current = (await victimRefresh.json()) as AuthBody;
    expect(current.deviceBound).toBe(false);

    // Explicit migration flag ALLOW_LEGACY_REFRESH_BINDING='true' still supports bounded migration if opted in
    const migrated = await routeRequest(
      new Request('https://api.daytool.test/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          refreshToken: current.refreshToken,
          deviceId: 'dev-b6',
          devicePublicKey: attacker.publicKey,
          deviceProof: await attacker.sign(
            refreshProofMessage('dev-b6', await sha256Hex(current.refreshToken)),
          ),
        }),
      }),
      { ...env, ALLOW_LEGACY_REFRESH_BINDING: 'true' },
      fetcher,
    );
    expect(migrated.status).toBe(200);
    expect(((await migrated.json()) as AuthBody).deviceBound).toBe(true);
  });

  it('validates the binding fields', async () => {
    const idToken = await googleIdToken('bind-7');
    const tooLong = await post('/v1/auth/google', {
      idToken,
      deviceId: 'dev-b7',
      devicePublicKey: 'A'.repeat(513),
      deviceProof: 'x',
    });
    expect(tooLong.status).toBe(400);
    const notString = await post('/v1/auth/google', {
      idToken,
      deviceId: 'dev-b7',
      deviceProof: 42,
    });
    expect(notString.status).toBe(400);
    expect(await importDevicePublicKey('AAAA')).toBeNull();
  });

  it('creates the device_keys table itself when the migration was not applied', async () => {
    await env.DB.prepare('DROP TABLE IF EXISTS device_keys').run();
    resetDeviceKeysTableCacheForTesting();

    const phone = await deviceKey();
    const login = await signIn('bind-8', 'dev-b8', phone);
    expect(login.deviceBound).toBe(true);
    expect((await refresh(login.refreshToken, 'dev-b8', phone)).status).toBe(200);
  });
});
