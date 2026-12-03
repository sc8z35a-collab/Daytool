import { HttpError } from '../env.js';

export interface GoogleJwksKey extends JsonWebKey {
  kid: string;
  alg?: string;
  use?: string;
  kty: string;
  n?: string;
  e?: string;
}

interface JwksResponse {
  keys: GoogleJwksKey[];
}

export interface VerifiedGoogleClaims {
  sub: string;
  email: string;
  emailVerified: boolean;
  name: string | null;
  picture: string | null;
  aud: string;
  iss: string;
  exp: number;
  iat: number;
}

interface CachedJwks {
  keys: Map<string, GoogleJwksKey>;
  expiresAtMs: number;
}

const VALID_ISSUERS = new Set([
  'accounts.google.com',
  'https://accounts.google.com',
]);

const DEFAULT_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const DEFAULT_CACHE_TTL_MS = 5 * 60 * 1000;
const CLOCK_SKEW_SECONDS = 60;
const FORCED_REFRESH_COOLDOWN_MS = 30 * 1000;
const MAX_JWKS_CACHE_ENTRIES = 32;
const MAX_ID_TOKEN_LENGTH = 16_384;

// Per-isolate memory cache keyed by JWKS URL
const memoryJwksCache = new Map<string, CachedJwks>();
const lastForcedRefreshMs = new Map<string, number>();

function setBoundedMap<K, V>(map: Map<K, V>, key: K, value: V, maxSize: number): void {
  if (!map.has(key) && map.size >= maxSize) {
    const oldest = map.keys().next();
    if (!oldest.done) {
      map.delete(oldest.value);
    }
  }
  map.set(key, value);
}

export async function clearJwksCacheForTesting(
  jwksUrl: string = DEFAULT_JWKS_URL,
): Promise<void> {
  const urls = new Set<string>([jwksUrl, ...memoryJwksCache.keys()]);
  memoryJwksCache.clear();
  lastForcedRefreshMs.clear();
  const cfCache =
    typeof caches !== 'undefined' && 'default' in caches
      ? (caches as CacheStorage & { default?: Cache }).default
      : undefined;
  if (cfCache) {
    for (const url of urls) {
      await cfCache.delete(new Request(url, { method: 'GET' }));
    }
  }
}

function uint8ArrayToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToUint8Array(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error('Invalid base64url characters');
  }
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4;
  if (pad === 1) {
    throw new Error('Invalid base64url length');
  }
  const padded = pad === 0 ? normalized : normalized + '='.repeat(4 - pad);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  if (uint8ArrayToBase64Url(bytes) !== input) {
    throw new Error('Non-canonical base64url encoding');
  }
  return bytes;
}

function decodeJwtPart<T>(segment: string, label: string): T {
  try {
    const bytes = base64UrlToUint8Array(segment);
    const json = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes);
    const parsed: unknown = JSON.parse(json);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error('Non-object JWT segment');
    }
    return parsed as T;
  } catch {
    throw new HttpError(401, 'INVALID_ID_TOKEN', `Malformed Google ID token ${label}.`);
  }
}

function sanitizePictureUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 2048 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return null;
  }
  try {
    const u = new URL(trimmed);
    return u.protocol === 'https:' ? trimmed : null;
  } catch {
    return null;
  }
}

function parseMaxAgeMs(cacheControlHeader: string | null): number {
  if (!cacheControlHeader) return DEFAULT_CACHE_TTL_MS;
  const match = /max-age=(\d+)/i.exec(cacheControlHeader);
  if (!match?.[1]) return DEFAULT_CACHE_TTL_MS;
  const seconds = Number.parseInt(match[1], 10);
  if (!Number.isFinite(seconds) || seconds <= 0) return DEFAULT_CACHE_TTL_MS;
  // Cap at 6 hours to keep rotation responsive
  return Math.min(seconds * 1000, 6 * 60 * 60 * 1000);
}

const JWKS_FETCH_TIMEOUT_MS = 10_000;

async function fetchJwks(
  jwksUrl: string,
  forceRefresh: boolean,
  fetcher: typeof fetch = fetch,
): Promise<Map<string, GoogleJwksKey>> {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(jwksUrl);
  } catch {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'GOOGLE_JWKS_URL is not a valid URL.');
  }
  if (parsedUrl.protocol !== 'https:') {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'GOOGLE_JWKS_URL must use https.');
  }

  const now = Date.now();
  if (!forceRefresh) {
    const memHit = memoryJwksCache.get(jwksUrl);
    if (memHit && memHit.expiresAtMs > now) {
      return memHit.keys;
    }
  }

  // Try Cloudflare Cache API if available in runtime
  let response: Response | undefined;
  let fetchedFresh = false;
  const cfCache =
    typeof caches !== 'undefined' && 'default' in caches
      ? (caches as CacheStorage & { default?: Cache }).default
      : undefined;
  const cacheKey = new Request(jwksUrl, { method: 'GET' });

  if (!forceRefresh && cfCache) {
    response = await cfCache.match(cacheKey);
  }

  if (!response) {
    let fetched: Response;
    try {
      const fetchInit: RequestInit = {
        headers: { accept: 'application/json' },
        ...(typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
          ? { signal: AbortSignal.timeout(JWKS_FETCH_TIMEOUT_MS) }
          : {}),
      };
      fetched = await fetcher(jwksUrl, fetchInit);
    } catch {
      throw new HttpError(
        502,
        'GOOGLE_JWKS_UNAVAILABLE',
        'Failed to contact Google JWKS endpoint.',
      );
    }
    if (!fetched.ok) {
      throw new HttpError(
        502,
        'GOOGLE_JWKS_UNAVAILABLE',
        `Failed to fetch Google JWKS (HTTP ${fetched.status}).`,
      );
    }
    response = fetched;
    fetchedFresh = true;
  }

  const maxAgeMs = parseMaxAgeMs(response.headers.get('cache-control'));
  const cacheClone = fetchedFresh && cfCache ? response.clone() : undefined;
  let parsed: JwksResponse;
  try {
    parsed = (await response.json()) as JwksResponse;
  } catch {
    throw new HttpError(502, 'GOOGLE_JWKS_INVALID', 'Invalid JSON from Google JWKS endpoint.');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !Array.isArray(parsed.keys)) {
    throw new HttpError(502, 'GOOGLE_JWKS_INVALID', 'Missing keys array in Google JWKS.');
  }

  if (cacheClone && cfCache) {
    try {
      await cfCache.put(cacheKey, cacheClone);
    } catch {
      // Ignore cache storage errors in isolated test environments
    }
  }

  const keyMap = new Map<string, GoogleJwksKey>();
  for (const key of parsed.keys) {
    if (
      key &&
      typeof key === 'object' &&
      !Array.isArray(key) &&
      key.d === undefined &&
      typeof key.kid === 'string' &&
      key.kid.length > 0 &&
      key.kty === 'RSA' &&
      typeof key.n === 'string' &&
      key.n.length > 0 &&
      typeof key.e === 'string' &&
      key.e.length > 0 &&
      (key.use === undefined || key.use === 'sig') &&
      (key.alg === undefined || key.alg === 'RS256')
    ) {
      keyMap.set(key.kid, key);
    }
  }

  setBoundedMap(
    memoryJwksCache,
    jwksUrl,
    {
      keys: keyMap,
      expiresAtMs: now + maxAgeMs,
    },
    MAX_JWKS_CACHE_ENTRIES,
  );

  return keyMap;
}

export interface VerifyGoogleTokenOptions {
  allowedClientIds: string[];
  jwksUrl?: string;
  nowSeconds?: number;
  fetcher?: typeof fetch;
}

export async function verifyGoogleIdToken(
  idToken: string,
  options: VerifyGoogleTokenOptions,
): Promise<VerifiedGoogleClaims> {
  if (options.allowedClientIds.length === 0) {
    throw new HttpError(
      500,
      'SERVER_MISCONFIGURED',
      'GOOGLE_CLIENT_IDS is not configured on the server.',
    );
  }

  if (idToken.length === 0 || idToken.length > MAX_ID_TOKEN_LENGTH) {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Malformed Google ID token length.');
  }

  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Google ID token must have 3 segments.');
  }

  const [headerB64, payloadB64, signatureB64] = parts as [string, string, string];
  const header = decodeJwtPart<{ alg?: string; kid?: string; typ?: string }>(
    headerB64,
    'header',
  );
  const payload = decodeJwtPart<Record<string, unknown>>(payloadB64, 'payload');

  if (header.alg !== 'RS256') {
    throw new HttpError(401, 'UNSUPPORTED_ALG', 'Unsupported Google ID token alg.');
  }
  if (header.typ !== undefined && header.typ !== 'JWT') {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Unsupported Google ID token typ.');
  }
  if (!header.kid || typeof header.kid !== 'string' || header.kid.length > 128 || /[\x00-\x1f\x7f]/.test(header.kid)) {
    throw new HttpError(401, 'MISSING_KID', 'Google ID token header missing or invalid kid.');
  }

  const jwksUrl = options.jwksUrl || DEFAULT_JWKS_URL;
  const fetcher = options.fetcher ?? fetch;

  let keys = await fetchJwks(jwksUrl, false, fetcher);
  let jwk = keys.get(header.kid);
  if (!jwk) {
    // Handle key rotation by forcing a refresh, bounded by a per-isolate cooldown so
    // an attacker flooding unknown kids cannot amplify outbound JWKS fetches.
    const nowMs = Date.now();
    const lastForced = lastForcedRefreshMs.get(jwksUrl) ?? 0;
    if (nowMs - lastForced >= FORCED_REFRESH_COOLDOWN_MS) {
      keys = await fetchJwks(jwksUrl, true, fetcher);
      setBoundedMap(lastForcedRefreshMs, jwksUrl, nowMs, MAX_JWKS_CACHE_ENTRIES);
      jwk = keys.get(header.kid);
    }
  }
  if (!jwk) {
    throw new HttpError(401, 'UNKNOWN_KID', 'Google signing key not found.');
  }

  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
  } catch {
    throw new HttpError(502, 'GOOGLE_JWK_IMPORT_FAILED', 'Unable to import Google JWK.');
  }

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  let signature: Uint8Array;
  try {
    signature = base64UrlToUint8Array(signatureB64);
  } catch {
    throw new HttpError(401, 'INVALID_SIGNATURE', 'Malformed Google ID token signature.');
  }

  const valid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    cryptoKey,
    signature,
    signingInput,
  );
  if (!valid) {
    throw new HttpError(401, 'INVALID_SIGNATURE', 'Google ID token signature verification failed.');
  }

  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const iss = typeof payload.iss === 'string' ? payload.iss : '';
  const aud = typeof payload.aud === 'string' ? payload.aud : '';
  const sub = typeof payload.sub === 'string' ? payload.sub : '';
  const email = typeof payload.email === 'string' ? payload.email : '';
  const emailVerified =
    payload.email_verified === true || payload.email_verified === 'true';
  const exp = typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : Number.NaN;
  const iat = typeof payload.iat === 'number' && Number.isFinite(payload.iat) ? payload.iat : Number.NaN;
  if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf))) {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Invalid Google ID token nbf claim.');
  }
  const nbf = typeof payload.nbf === 'number' ? payload.nbf : undefined;

  if (!VALID_ISSUERS.has(iss)) {
    throw new HttpError(401, 'INVALID_ISSUER', 'Invalid Google ID token issuer.');
  }
  if (!options.allowedClientIds.includes(aud)) {
    throw new HttpError(401, 'INVALID_AUDIENCE', 'Google ID token audience does not match allowed client IDs.');
  }
  if (!sub.trim() || sub.length > 255 || /[\x00-\x1f\x7f]/.test(sub)) {
    throw new HttpError(401, 'MISSING_SUB', 'Google ID token missing or invalid sub claim.');
  }
  if (!email.trim() || email.length > 320 || /[\x00-\x1f\x7f]/.test(email) || !email.includes('@')) {
    throw new HttpError(401, 'MISSING_EMAIL', 'Google ID token missing or invalid email claim.');
  }
  if (!emailVerified) {
    throw new HttpError(401, 'EMAIL_NOT_VERIFIED', 'Google account email address is not verified.');
  }
  if (!Number.isFinite(exp) || exp <= nowSeconds - CLOCK_SKEW_SECONDS) {
    throw new HttpError(401, 'TOKEN_EXPIRED', 'Google ID token has expired.');
  }
  if (nbf !== undefined && nbf > nowSeconds + CLOCK_SKEW_SECONDS) {
    throw new HttpError(401, 'TOKEN_NOT_YET_VALID', 'Google ID token is not yet valid.');
  }
  if (!Number.isFinite(iat) || iat <= 0 || iat > nowSeconds + CLOCK_SKEW_SECONDS || exp <= iat) {
    throw new HttpError(401, 'INVALID_IAT', 'Google ID token iat is invalid or in the future.');
  }

  const rawName = typeof payload.name === 'string' ? payload.name.replace(/[\x00-\x1f\x7f]/g, '').trim() : '';
  const name = rawName.length > 0 ? rawName.slice(0, 256) : null;

  return {
    sub,
    email,
    emailVerified,
    name,
    picture: sanitizePictureUrl(payload.picture),
    aud,
    iss,
    exp,
    iat,
  };
}
