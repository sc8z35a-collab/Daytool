import { HttpError } from '../env.js';
import { base64UrlToBytes, base64UrlToJson, bytesToBase64Url, jsonToBase64Url, utf8 } from '../util/encoding.js';

/**
 * Access tokens: HS256 with Dual-Key `kid` rotation.
 * - sign with CURRENT, verify with CURRENT or PREVIOUS (selected by the `kid` header)
 * - rotation: put the new secret in PREVIOUS → swap → remove the old one after the token TTL
 */
export interface SigningKeys {
  current: { kid: string; secret: string };
  previous?: { kid: string; secret: string } | undefined;
}

export interface AccessClaims {
  iss: string;
  sub: string;
  did: string;
  iat: number;
  exp: number;
  jti: string;
  scope?: string;
}

const keyCache = new Map<string, CryptoKey>();

async function hmacKey(secret: string): Promise<CryptoKey> {
  if (!secret || secret.length < 32) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'JWT secret missing or shorter than 32 chars.');
  }
  const cached = keyCache.get(secret);
  if (cached) return cached;
  const key = await crypto.subtle.importKey('raw', utf8(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  keyCache.set(secret, key);
  return key;
}

export async function signAccessToken(
  claims: Omit<AccessClaims, 'iat' | 'exp' | 'jti'> & { ttlSeconds: number; nowSeconds?: number },
  keys: SigningKeys,
): Promise<{ token: string; expiresAt: number }> {
  const iat = claims.nowSeconds ?? Math.floor(Date.now() / 1000);
  const exp = iat + claims.ttlSeconds;
  const body: AccessClaims = { iss: claims.iss, sub: claims.sub, did: claims.did, iat, exp, jti: crypto.randomUUID() };
  if (claims.scope) body.scope = claims.scope;
  const input = `${jsonToBase64Url({ alg: 'HS256', typ: 'at+jwt', kid: keys.current.kid })}.${jsonToBase64Url(body)}`;
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(keys.current.secret), utf8(input)));
  return { token: `${input}.${bytesToBase64Url(sig)}`, expiresAt: exp };
}

export async function verifyAccessToken(token: string, keys: SigningKeys, expectedIssuer: string, nowSeconds?: number): Promise<AccessClaims> {
  const parts = token.split('.');
  if (parts.length !== 3) throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Malformed access token.');
  const [h, p, s] = parts as [string, string, string];

  let header: { alg?: string; kid?: string };
  let claims: AccessClaims;
  try {
    header = base64UrlToJson(h);
    claims = base64UrlToJson(p);
  } catch {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Undecodable access token.');
  }
  if (header.alg !== 'HS256') throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Unexpected alg.');

  const secret =
    header.kid === keys.current.kid
      ? keys.current.secret
      : keys.previous && header.kid === keys.previous.kid
        ? keys.previous.secret
        : null;
  if (!secret) throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Unknown key id.');

  let sig: Uint8Array;
  try {
    sig = base64UrlToBytes(s);
  } catch {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Bad signature encoding.');
  }
  // crypto.subtle.verify compares MACs in constant time.
  const ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), sig, utf8(`${h}.${p}`));
  if (!ok) throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Signature mismatch.');

  const now = nowSeconds ?? Math.floor(Date.now() / 1000);
  if (claims.iss !== expectedIssuer || !claims.sub || !claims.did) throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid claims.');
  if (typeof claims.exp !== 'number' || claims.exp <= now) throw new HttpError(401, 'ACCESS_TOKEN_EXPIRED', 'Access token expired.');
  if (typeof claims.iat !== 'number' || claims.iat > now + 60) throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'iat in the future.');
  return claims;
}

export function signingKeysFromEnv(env: { JWT_SECRET_CURRENT: string; JWT_SECRET_PREVIOUS?: string; JWT_KID_CURRENT?: string; JWT_KID_PREVIOUS?: string }): SigningKeys {
  const currentKid = env.JWT_KID_CURRENT || 'k1';
  const previousKid = env.JWT_KID_PREVIOUS || 'k0';
  return {
    current: { kid: currentKid, secret: env.JWT_SECRET_CURRENT },
    previous:
      env.JWT_SECRET_PREVIOUS && previousKid !== currentKid ? { kid: previousKid, secret: env.JWT_SECRET_PREVIOUS } : undefined,
  };
}
