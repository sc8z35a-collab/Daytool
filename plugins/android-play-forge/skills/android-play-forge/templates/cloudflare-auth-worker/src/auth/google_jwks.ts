import { HttpError } from '../env.js';
import { base64UrlToBytes, base64UrlToJson, timingSafeEqual, utf8 } from '../util/encoding.js';

export interface VerifiedGoogleClaims {
  sub: string;
  email: string;
  emailVerified: boolean;
  name: string | null;
  aud: string;
  iss: string;
  exp: number;
  iat: number;
  nonce: string | null;
}

export interface VerifyGoogleTokenOptions {
  allowedClientIds: string[];
  /** When set, the token's nonce claim must match (Credential Manager setNonce). */
  expectedNonce?: string;
  jwksUrl?: string;
  nowSeconds?: number;
  fetcher?: typeof fetch;
}

interface Jwk extends JsonWebKey {
  kid?: string;
}

const VALID_ISSUERS = new Set(['accounts.google.com', 'https://accounts.google.com']);
const DEFAULT_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const DEFAULT_TTL_MS = 5 * 60 * 1000;
const MAX_TTL_MS = 6 * 60 * 60 * 1000;
const CLOCK_SKEW_SECONDS = 60;
const MAX_JWKS_CACHE_ENTRIES = 16;
const MAX_ID_TOKEN_LENGTH = 16384;
const JWKS_FETCH_TIMEOUT_MS = 10_000;

const jwksCache = new Map<string, { keys: Map<string, Jwk>; expiresAtMs: number }>();

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function clearGoogleJwksCache(): void {
  jwksCache.clear();
}

function maxAgeMs(header: string | null): number {
  const match = /max-age=(\d+)/i.exec(header ?? '');
  if (!match?.[1]) return DEFAULT_TTL_MS;
  return Math.min(Number.parseInt(match[1], 10) * 1000, MAX_TTL_MS);
}

async function loadJwks(url: string, force: boolean, fetcher: typeof fetch): Promise<Map<string, Jwk>> {
  const now = Date.now();
  const cached = jwksCache.get(url);
  if (!force && cached && cached.expiresAtMs > now) return cached.keys;

  const init: RequestInit = { headers: { accept: 'application/json' } };
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    init.signal = AbortSignal.timeout(JWKS_FETCH_TIMEOUT_MS);
  }
  const res = await fetcher(url, init);
  if (!res.ok) throw new HttpError(502, 'GOOGLE_JWKS_UNAVAILABLE', `Google JWKS HTTP ${res.status}`);
  const bodyRaw = (await res.json()) as unknown;
  if (!isPlainObject(bodyRaw) || !Array.isArray(bodyRaw.keys)) {
    throw new HttpError(502, 'GOOGLE_JWKS_INVALID', 'JWKS without keys');
  }

  const keys = new Map<string, Jwk>();
  for (const raw of bodyRaw.keys) {
    if (!isPlainObject(raw)) continue;
    const k = raw as unknown as Jwk;
    if (
      typeof k.kid === 'string' &&
      k.kid &&
      k.kty === 'RSA' &&
      typeof k.n === 'string' &&
      typeof k.e === 'string' &&
      (k.use === undefined || k.use === 'sig') &&
      (k.alg === undefined || k.alg === 'RS256')
    ) {
      keys.set(k.kid, k);
    }
  }
  if (jwksCache.size >= MAX_JWKS_CACHE_ENTRIES && !jwksCache.has(url)) {
    const oldest = jwksCache.keys().next().value;
    if (oldest !== undefined) jwksCache.delete(oldest);
  }
  jwksCache.set(url, { keys, expiresAtMs: now + maxAgeMs(res.headers.get('cache-control')) });
  return keys;
}

/** Verifies a Google ID token (RS256) against Google's JWKS with full claim validation. */
export async function verifyGoogleIdToken(idToken: string, options: VerifyGoogleTokenOptions): Promise<VerifiedGoogleClaims> {
  if (options.allowedClientIds.length === 0) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'GOOGLE_CLIENT_IDS is not configured.');
  }
  if (typeof idToken !== 'string' || idToken.length === 0 || idToken.length > MAX_ID_TOKEN_LENGTH) {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Malformed Google ID token.');
  }
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new HttpError(401, 'INVALID_ID_TOKEN', 'Malformed Google ID token.');
  const [h, p, s] = parts as [string, string, string];

  let headerRaw: unknown;
  let payloadRaw: unknown;
  try {
    headerRaw = base64UrlToJson(h);
    payloadRaw = base64UrlToJson(p);
  } catch {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Undecodable Google ID token.');
  }
  if (!isPlainObject(headerRaw) || !isPlainObject(payloadRaw)) {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Google ID token header and payload must be JSON objects.');
  }
  const header = headerRaw as { alg?: unknown; kid?: unknown };
  const payload = payloadRaw;

  if (header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Unsupported token header.');
  }

  const url = options.jwksUrl ?? DEFAULT_JWKS_URL;
  const fetcher = options.fetcher ?? fetch;
  let jwk = (await loadJwks(url, false, fetcher)).get(header.kid);
  if (!jwk) jwk = (await loadJwks(url, true, fetcher)).get(header.kid); // key rotation
  if (!jwk) throw new HttpError(401, 'UNKNOWN_KID', 'Signing key not found.');

  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  } catch {
    throw new HttpError(502, 'GOOGLE_JWKS_INVALID', 'Malformed RSA JWK from Google JWKS.');
  }
  let signature: Uint8Array;
  try {
    signature = base64UrlToBytes(s);
  } catch {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Bad signature encoding.');
  }
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature, utf8(`${h}.${p}`));
  if (!valid) throw new HttpError(401, 'INVALID_SIGNATURE', 'Google ID token signature mismatch.');

  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const iss = typeof payload.iss === 'string' ? payload.iss : '';
  const aud = typeof payload.aud === 'string' ? payload.aud : '';
  const sub = typeof payload.sub === 'string' ? payload.sub : '';
  const email = typeof payload.email === 'string' ? payload.email : '';
  const exp = typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : 0;
  const iat = typeof payload.iat === 'number' && Number.isFinite(payload.iat) ? payload.iat : 0;
  const nonce = typeof payload.nonce === 'string' ? payload.nonce : null;
  const emailVerified = payload.email_verified === true || payload.email_verified === 'true';

  if (!VALID_ISSUERS.has(iss)) throw new HttpError(401, 'INVALID_ISSUER', 'Invalid issuer.');
  if (!options.allowedClientIds.includes(aud)) throw new HttpError(401, 'INVALID_AUDIENCE', 'Audience not allowed.');
  if (!sub || !email) throw new HttpError(401, 'MISSING_CLAIMS', 'sub/email missing.');
  if (!emailVerified) throw new HttpError(401, 'EMAIL_NOT_VERIFIED', 'Google account email is not verified.');
  if (exp <= 0 || exp <= now - CLOCK_SKEW_SECONDS) throw new HttpError(401, 'TOKEN_EXPIRED', 'Google ID token expired.');
  if (iat <= 0 || iat > now + CLOCK_SKEW_SECONDS) throw new HttpError(401, 'INVALID_IAT', 'Token issued in the future.');
  if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || payload.nbf > now + CLOCK_SKEW_SECONDS)) {
    throw new HttpError(401, 'TOKEN_NOT_YET_VALID', 'Google ID token not yet valid.');
  }
  if (options.expectedNonce !== undefined && (nonce === null || !timingSafeEqual(nonce, options.expectedNonce))) {
    throw new HttpError(401, 'NONCE_MISMATCH', 'Google ID token nonce mismatch.');
  }

  return {
    sub,
    email,
    emailVerified,
    name: typeof payload.name === 'string' ? payload.name : null,
    aud,
    iss,
    exp,
    iat,
    nonce,
  };
}
