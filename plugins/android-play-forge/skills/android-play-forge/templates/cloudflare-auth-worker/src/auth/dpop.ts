import { HttpError } from '../env.js';
import type { Storage } from '../adapters/storage.js';
import { base64UrlToBytes, base64UrlToJson, sha256Base64Url, utf8 } from '../util/encoding.js';

/**
 * DPoP-style proof of possession (RFC 9449 inspired) using a pre-registered device key.
 *
 * The Android app keeps an EC P-256 key in the Keystore (TEE, or StrongBox when available) and
 * sends `DPoP-Proof: <compact JWS>` on every API call:
 *   header  { "typ": "dpop+jwt", "alg": "ES256", "kid": "<deviceId>" }
 *   payload { "htm": "POST", "htu": "https://api.example.com/v1/x", "iat": 1764400000,
 *             "jti": "<uuid>", "ath": "<base64url(sha256(access_token))>" }
 * Signature: raw R||S (64 bytes). Android's SHA256withECDSA returns DER → convert (see Kotlin template).
 */
export interface DpopPayload {
  htm: string;
  htu: string;
  iat: number;
  jti: string;
  ath?: string;
}

const MAX_SKEW_SECONDS = 60;
const REPLAY_WINDOW_SECONDS = 300;

export function normalizeHtu(url: string): string {
  const u = new URL(url);
  return `${u.protocol}//${u.host}${u.pathname}`;
}

export function validatePublicJwk(jwk: unknown): JsonWebKey {
  const k = jwk as JsonWebKey | null;
  if (!k || k.kty !== 'EC' || k.crv !== 'P-256' || typeof k.x !== 'string' || typeof k.y !== 'string' || 'd' in k) {
    throw new HttpError(400, 'INVALID_DEVICE_KEY', 'Device key must be a public EC P-256 JWK.');
  }
  return { kty: 'EC', crv: 'P-256', x: k.x, y: k.y };
}

export async function verifyDpopProof(params: {
  proof: string | null;
  method: string;
  url: string;
  accessToken?: string;
  publicJwk: JsonWebKey;
  expectedKid: string;
  storage: Storage;
  nowSeconds?: number;
}): Promise<DpopPayload> {
  if (!params.proof) throw new HttpError(401, 'DPOP_REQUIRED', 'DPoP-Proof header is required.');
  const parts = params.proof.split('.');
  if (parts.length !== 3) throw new HttpError(401, 'INVALID_DPOP', 'Malformed DPoP proof.');
  const [h, p, s] = parts as [string, string, string];

  let header: { typ?: string; alg?: string; kid?: string };
  let payload: DpopPayload;
  let signature: Uint8Array;
  try {
    header = base64UrlToJson(h);
    payload = base64UrlToJson(p);
    signature = base64UrlToBytes(s);
  } catch {
    throw new HttpError(401, 'INVALID_DPOP', 'Undecodable DPoP proof.');
  }
  if (header.typ !== 'dpop+jwt' || header.alg !== 'ES256' || header.kid !== params.expectedKid) {
    throw new HttpError(401, 'INVALID_DPOP', 'Unexpected DPoP header.');
  }
  if (signature.length !== 64) throw new HttpError(401, 'INVALID_DPOP', 'ES256 signature must be raw R||S (64 bytes).');

  const key = await crypto.subtle.importKey('jwk', params.publicJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, utf8(`${h}.${p}`));
  if (!ok) throw new HttpError(401, 'INVALID_DPOP', 'DPoP signature mismatch.');

  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (payload.htm !== params.method.toUpperCase()) throw new HttpError(401, 'INVALID_DPOP', 'htm mismatch.');
  if (payload.htu !== normalizeHtu(params.url)) throw new HttpError(401, 'INVALID_DPOP', 'htu mismatch.');
  if (typeof payload.iat !== 'number' || Math.abs(now - payload.iat) > MAX_SKEW_SECONDS) {
    throw new HttpError(401, 'INVALID_DPOP', 'DPoP proof is too old or from the future.');
  }
  if (typeof payload.jti !== 'string' || payload.jti.length < 16 || payload.jti.length > 64) {
    throw new HttpError(401, 'INVALID_DPOP', 'Invalid jti.');
  }
  if (params.accessToken !== undefined) {
    const ath = await sha256Base64Url(params.accessToken);
    if (payload.ath !== ath) throw new HttpError(401, 'INVALID_DPOP', 'ath does not match the access token.');
  }
  const fresh = await params.storage.consumeOnce(`dpop:${params.expectedKid}:${payload.jti}`, now + REPLAY_WINDOW_SECONDS, now);
  if (!fresh) throw new HttpError(401, 'DPOP_REPLAY', 'DPoP proof was already used.');
  return payload;
}
