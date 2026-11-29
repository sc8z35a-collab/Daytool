import type { Env } from '../src/env.js';
import { bytesToBase64Url, jsonToBase64Url, sha256Base64Url, utf8 } from '../src/util/encoding.js';

export const WEB_CLIENT_ID = 'test-web-client.apps.googleusercontent.com';
export const JWKS_URL = 'https://jwks.test/certs';

export function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    DB: undefined as unknown as D1Database,
    APP_PACKAGE_NAME: 'com.example.forge',
    API_ISSUER: 'forge-test',
    GOOGLE_JWKS_URL: JWKS_URL,
    GOOGLE_CLIENT_IDS: WEB_CLIENT_ID,
    JWT_SECRET_CURRENT: 'current-secret-with-at-least-32-characters-0001', // android-play-forge: allow-secret (test fixture)
    JWT_SECRET_PREVIOUS: 'previous-secret-with-at-least-32-characters-0000', // android-play-forge: allow-secret (test fixture)
    JWT_KID_CURRENT: 'k1',
    JWT_KID_PREVIOUS: 'k0',
    ACCESS_TOKEN_TTL_SECONDS: '900',
    REFRESH_TOKEN_TTL_SECONDS: '2592000',
    ADMIN_TOKEN: 'admin-token-with-at-least-32-characters-xyz',
    TURNSTILE_SITE_KEY: 'site-key',
    ...overrides,
  };
}

/** Fake Google: RSA key pair + JWKS endpoint + ID token signer. */
export async function createGoogleSigner(kid = 'test-kid-1') {
  const pair = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const publicJwk = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
  const jwks = { keys: [{ ...publicJwk, kid, alg: 'RS256', use: 'sig' }] };

  async function signIdToken(claims: Record<string, unknown>): Promise<string> {
    const input = `${jsonToBase64Url({ alg: 'RS256', kid, typ: 'JWT' })}.${jsonToBase64Url(claims)}`;
    const sig = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, utf8(input)));
    return `${input}.${bytesToBase64Url(sig)}`;
  }

  const fetcher: typeof fetch = async (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url === JWKS_URL) {
      return new Response(JSON.stringify(jwks), { headers: { 'content-type': 'application/json', 'cache-control': 'max-age=300' } });
    }
    return new Response('not found', { status: 404 });
  };

  return { signIdToken, fetcher, jwks };
}

/** Fake Android Keystore device key (EC P-256). WebCrypto ECDSA already emits raw R||S. */
export async function createDeviceKey(deviceId: string) {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
  const publicJwk: JsonWebKey = { kty: 'EC', crv: 'P-256', x: jwk.x!, y: jwk.y! };

  async function proof(method: string, url: string, iat: number, accessToken?: string, jti = crypto.randomUUID()): Promise<string> {
    const payload: Record<string, unknown> = { htm: method, htu: url, iat, jti };
    if (accessToken) payload.ath = await sha256Base64Url(accessToken);
    const input = `${jsonToBase64Url({ typ: 'dpop+jwt', alg: 'ES256', kid: deviceId })}.${jsonToBase64Url(payload)}`;
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, utf8(input)));
    return `${input}.${bytesToBase64Url(sig)}`;
  }

  return { publicJwk, proof };
}
