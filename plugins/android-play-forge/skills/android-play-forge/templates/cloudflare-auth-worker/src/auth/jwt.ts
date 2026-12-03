import { HttpError } from '../env.js';
import { base64UrlToBytes, base64UrlToJson, bytesToBase64Url, jsonToBase64Url, utf8 } from '../util/encoding.js';

/**
 * Access tokens: HS256 with atomic `kid` rotation via a single secret (`JWT_KEYS_JSON`).
 * - Put `[{"kid":"k2","secret":"..."},{"kid":"k1","secret":"..."}]` into `JWT_KEYS_JSON`:
 *   index 0 signs new tokens, all entries verify existing tokens — zero-downtime in one secret update.
 * - Legacy `JWT_SECRET_CURRENT` / `JWT_SECRET_PREVIOUS` remains supported as fallback.
 */
export interface KeyEntry {
  kid: string;
  secret: string;
}

export interface SigningKeys {
  current: KeyEntry;
  previous?: KeyEntry | undefined;
  /** Optional full verification keyring (when loaded from JWT_KEYS_JSON). */
  verifyKeys?: KeyEntry[] | undefined;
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

const MAX_KEY_CACHE_ENTRIES = 16;
const MAX_TOKEN_LENGTH = 8192;
const keyCache = new Map<string, CryptoKey>();

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  if (!secret || secret.length < 32) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'JWT secret missing or shorter than 32 chars.');
  }
  const cached = keyCache.get(secret);
  if (cached) return cached;
  const key = await crypto.subtle.importKey('raw', utf8(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  if (keyCache.size >= MAX_KEY_CACHE_ENTRIES) {
    const oldest = keyCache.keys().next().value;
    if (oldest !== undefined) keyCache.delete(oldest);
  }
  keyCache.set(secret, key);
  return key;
}

export async function signAccessToken(
  claims: Omit<AccessClaims, 'iat' | 'exp' | 'jti'> & { ttlSeconds: number; nowSeconds?: number },
  keys: SigningKeys,
): Promise<{ token: string; expiresAt: number }> {
  if (!Number.isFinite(claims.ttlSeconds) || claims.ttlSeconds <= 0) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Access token TTL must be a positive finite number.');
  }
  const iat = claims.nowSeconds ?? Math.floor(Date.now() / 1000);
  const exp = iat + claims.ttlSeconds;
  const body: AccessClaims = { iss: claims.iss, sub: claims.sub, did: claims.did, iat, exp, jti: crypto.randomUUID() };
  if (claims.scope) body.scope = claims.scope;
  const input = `${jsonToBase64Url({ alg: 'HS256', typ: 'at+jwt', kid: keys.current.kid })}.${jsonToBase64Url(body)}`;
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(keys.current.secret), utf8(input)));
  return { token: `${input}.${bytesToBase64Url(sig)}`, expiresAt: exp };
}

export async function verifyAccessToken(token: string, keys: SigningKeys, expectedIssuer: string, nowSeconds?: number): Promise<AccessClaims> {
  if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_LENGTH) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Malformed access token.');
  }
  const parts = token.split('.');
  if (parts.length !== 3) throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Malformed access token.');
  const [h, p, s] = parts as [string, string, string];

  let headerRaw: unknown;
  let claimsRaw: unknown;
  try {
    headerRaw = base64UrlToJson(h);
    claimsRaw = base64UrlToJson(p);
  } catch {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Undecodable access token.');
  }
  if (!isPlainObject(headerRaw) || !isPlainObject(claimsRaw)) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Access token header and payload must be JSON objects.');
  }
  const header = headerRaw as { alg?: unknown; typ?: unknown; kid?: unknown };
  const claims = claimsRaw as unknown as AccessClaims;

  if (header.alg !== 'HS256' || header.typ !== 'at+jwt' || typeof header.kid !== 'string' || !header.kid) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Unexpected alg or typ.');
  }

  const ring = keys.verifyKeys && keys.verifyKeys.length > 0 ? keys.verifyKeys : keys.previous ? [keys.current, keys.previous] : [keys.current];
  const matched = ring.find((entry) => entry.kid === header.kid);
  if (!matched) throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Unknown key id.');

  let sig: Uint8Array;
  try {
    sig = base64UrlToBytes(s);
  } catch {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Bad signature encoding.');
  }
  // crypto.subtle.verify compares MACs in constant time.
  const ok = await crypto.subtle.verify('HMAC', await hmacKey(matched.secret), sig, utf8(`${h}.${p}`));
  if (!ok) throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Signature mismatch.');

  const now = nowSeconds ?? Math.floor(Date.now() / 1000);
  if (
    claims.iss !== expectedIssuer ||
    typeof claims.sub !== 'string' || !claims.sub ||
    typeof claims.did !== 'string' || !claims.did ||
    typeof claims.jti !== 'string' || !claims.jti
  ) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid claims.');
  }
  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp) || claims.exp <= now) {
    throw new HttpError(401, 'ACCESS_TOKEN_EXPIRED', 'Access token expired.');
  }
  if (typeof claims.iat !== 'number' || !Number.isFinite(claims.iat) || claims.iat > now + 60) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'iat in the future.');
  }
  return claims;
}

export function signingKeysFromEnv(env: {
  JWT_KEYS_JSON?: string;
  JWT_SECRET_CURRENT?: string;
  JWT_SECRET_PREVIOUS?: string;
  JWT_KID_CURRENT?: string;
  JWT_KID_PREVIOUS?: string;
}): SigningKeys {
  if (env.JWT_KEYS_JSON) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(env.JWT_KEYS_JSON);
    } catch {
      throw new HttpError(500, 'SERVER_MISCONFIGURED', 'JWT_KEYS_JSON must be valid JSON.');
    }
    if (!Array.isArray(parsed) || parsed.length === 0) {
      throw new HttpError(500, 'SERVER_MISCONFIGURED', 'JWT_KEYS_JSON must be a non-empty array of {kid, secret}.');
    }
    const entries: KeyEntry[] = [];
    const seen = new Set<string>();
    for (const raw of parsed) {
      const e = raw as Partial<KeyEntry> | null;
      if (!e || typeof e.kid !== 'string' || !e.kid || typeof e.secret !== 'string' || e.secret.length < 32) {
        throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Each JWT_KEYS_JSON entry requires non-empty kid and >= 32-char secret.');
      }
      if (seen.has(e.kid)) throw new HttpError(500, 'SERVER_MISCONFIGURED', `Duplicate kid in JWT_KEYS_JSON: ${e.kid}`);
      seen.add(e.kid);
      entries.push({ kid: e.kid, secret: e.secret });
    }
    return { current: entries[0]!, previous: entries[1], verifyKeys: entries };
  }

  if (!env.JWT_SECRET_CURRENT) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Set JWT_KEYS_JSON (recommended) or JWT_SECRET_CURRENT.');
  }
  const currentKid = env.JWT_KID_CURRENT || 'k1';
  const previousKid = env.JWT_KID_PREVIOUS || 'k0';
  const previous = env.JWT_SECRET_PREVIOUS && previousKid !== currentKid ? { kid: previousKid, secret: env.JWT_SECRET_PREVIOUS } : undefined;
  return {
    current: { kid: currentKid, secret: env.JWT_SECRET_CURRENT },
    previous,
    verifyKeys: previous ? [{ kid: currentKid, secret: env.JWT_SECRET_CURRENT }, previous] : [{ kid: currentKid, secret: env.JWT_SECRET_CURRENT }],
  };
}
