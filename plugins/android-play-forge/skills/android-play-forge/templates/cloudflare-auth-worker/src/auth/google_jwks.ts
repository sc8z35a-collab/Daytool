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

const jwksCache = new Map<string, { keys: Map<string, Jwk>; expiresAtMs: number }>();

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

  const res = await fetcher(url, { headers: { accept: 'application/json' } });
  if (!res.ok) throw new HttpError(502, 'GOOGLE_JWKS_UNAVAILABLE', `Google JWKS HTTP ${res.status}`);
  const body = (await res.json()) as { keys?: Jwk[] };
  if (!Array.isArray(body.keys)) throw new HttpError(502, 'GOOGLE_JWKS_INVALID', 'JWKS without keys');

  const keys = new Map<string, Jwk>();
  for (const k of body.keys) if (k.kid && k.kty === 'RSA') keys.set(k.kid, k);
  jwksCache.set(url, { keys, expiresAtMs: now + maxAgeMs(res.headers.get('cache-control')) });
  return keys;
}

/** Verifies a Google ID token (RS256) against Google's JWKS with full claim validation. */
export async function verifyGoogleIdToken(idToken: string, options: VerifyGoogleTokenOptions): Promise<VerifiedGoogleClaims> {
  if (options.allowedClientIds.length === 0) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'GOOGLE_CLIENT_IDS is not configured.');
  }
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new HttpError(401, 'INVALID_ID_TOKEN', 'Malformed Google ID token.');
  const [h, p, s] = parts as [string, string, string];

  let header: { alg?: string; kid?: string };
  let payload: Record<string, unknown>;
  try {
    header = base64UrlToJson(h);
    payload = base64UrlToJson(p);
  } catch {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Undecodable Google ID token.');
  }
  if (header.alg !== 'RS256' || !header.kid) throw new HttpError(401, 'INVALID_ID_TOKEN', 'Unsupported token header.');

  const url = options.jwksUrl ?? DEFAULT_JWKS_URL;
  const fetcher = options.fetcher ?? fetch;
  let jwk = (await loadJwks(url, false, fetcher)).get(header.kid);
  if (!jwk) jwk = (await loadJwks(url, true, fetcher)).get(header.kid); // key rotation
  if (!jwk) throw new HttpError(401, 'UNKNOWN_KID', 'Signing key not found.');

  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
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
  const exp = typeof payload.exp === 'number' ? payload.exp : 0;
  const iat = typeof payload.iat === 'number' ? payload.iat : 0;
  const nonce = typeof payload.nonce === 'string' ? payload.nonce : null;
  const emailVerified = payload.email_verified === true || payload.email_verified === 'true';

  if (!VALID_ISSUERS.has(iss)) throw new HttpError(401, 'INVALID_ISSUER', 'Invalid issuer.');
  if (!options.allowedClientIds.includes(aud)) throw new HttpError(401, 'INVALID_AUDIENCE', 'Audience not allowed.');
  if (!sub || !email) throw new HttpError(401, 'MISSING_CLAIMS', 'sub/email missing.');
  if (!emailVerified) throw new HttpError(401, 'EMAIL_NOT_VERIFIED', 'Google account email is not verified.');
  if (exp <= now - CLOCK_SKEW_SECONDS) throw new HttpError(401, 'TOKEN_EXPIRED', 'Google ID token expired.');
  if (iat > now + CLOCK_SKEW_SECONDS) throw new HttpError(401, 'INVALID_IAT', 'Token issued in the future.');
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
