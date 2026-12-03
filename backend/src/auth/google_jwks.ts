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
const MAX_JWKS_RESPONSE_BYTES = 256 * 1024; // 256 KiB DoS guard
const RSA_PRIVATE_JWK_PARAMS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'] as const;
const FORBIDDEN_RSA_KEY_OPS = new Set([
  'sign',
  'decrypt',
  'encrypt',
  'wrapKey',
  'unwrapKey',
  'deriveKey',
  'deriveBits',
]);

// Per-isolate memory cache keyed by JWKS URL
const memoryJwksCache = new Map<string, CachedJwks>();
const lastForcedRefreshMs = new Map<string, number>();
const inFlightJwksFetches = new Map<string, Promise<Map<string, GoogleJwksKey>>>();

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
  inFlightJwksFetches.clear();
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

function parseCacheTtlMs(cacheControlHeader: string | null, ageHeader: string | null): number {
  let maxAgeMs = DEFAULT_CACHE_TTL_MS;
  if (cacheControlHeader) {
    if (/(?:^|,|\s)(?:no-store|no-cache)(?:$|,|\s)/i.test(cacheControlHeader)) {
      return 0;
    }
    const match = /(?:^|,|\s)max-age=(\d+)/i.exec(cacheControlHeader);
    if (match?.[1]) {
      const seconds = Number.parseInt(match[1], 10);
      if (!Number.isFinite(seconds) || seconds <= 0) {
        return 0;
      }
      // Cap at 6 hours to keep rotation responsive
      maxAgeMs = Math.min(seconds * 1000, 6 * 60 * 60 * 1000);
    }
  }
  if (ageHeader) {
    const trimmedAge = ageHeader.trim();
    if (/^\d+$/.test(trimmedAge)) {
      const ageSec = Number.parseInt(trimmedAge, 10);
      if (Number.isFinite(ageSec) && ageSec > 0) {
        maxAgeMs = Math.max(0, maxAgeMs - ageSec * 1000);
      }
    }
  }
  return maxAgeMs;
}

async function readBoundedResponseText(res: Response, maxBytes: number): Promise<string> {
  if (res.body) {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel();
            throw new Error('Response body exceeds size limit');
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(merged);
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new Error('Response body exceeds size limit');
  }
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(buf);
}

function sanitizeRsaJwk(rawKey: unknown): GoogleJwksKey | null {
  if (!rawKey || typeof rawKey !== 'object' || Array.isArray(rawKey)) {
    return null;
  }
  const key = rawKey as Record<string, unknown>;
  for (const param of RSA_PRIVATE_JWK_PARAMS) {
    if (key[param] !== undefined) return null;
  }
  if (
    typeof key.kid !== 'string' ||
    key.kid.length === 0 ||
    key.kid.length > 128 ||
    /[\x00-\x1f\x7f]/.test(key.kid) ||
    key.kty !== 'RSA' ||
    typeof key.n !== 'string' ||
    key.n.length === 0 ||
    typeof key.e !== 'string' ||
    key.e.length === 0 ||
    (key.use !== undefined && key.use !== 'sig') ||
    (key.alg !== undefined && key.alg !== 'RS256')
  ) {
    return null;
  }
  if (key.key_ops !== undefined) {
    if (
      !Array.isArray(key.key_ops) ||
      !key.key_ops.every((op) => typeof op === 'string' && !FORBIDDEN_RSA_KEY_OPS.has(op)) ||
      !key.key_ops.includes('verify')
    ) {
      return null;
    }
  }
  try {
    const nBytes = base64UrlToUint8Array(key.n);
    const eBytes = base64UrlToUint8Array(key.e);
    // Require at least 2048-bit RSA modulus and an odd exponent >= 3
    if (nBytes.byteLength < 256 || (nBytes[0] ?? 0) === 0) return null;
    if (eBytes.byteLength === 0 || eBytes.byteLength > 8) return null;
    const isOne = eBytes.every((b, idx) => (idx === eBytes.length - 1 ? b === 1 : b === 0));
    const isOdd = (eBytes[eBytes.length - 1]! & 1) === 1;
    if (isOne || !isOdd) return null;
  } catch {
    return null;
  }
  return {
    kty: 'RSA',
    kid: key.kid,
    n: key.n,
    e: key.e,
    alg: 'RS256',
    use: 'sig',
  };
}

const JWKS_FETCH_TIMEOUT_MS = 10_000;

async function fetchJwksUncached(
  jwksUrl: string,
  forceRefresh: boolean,
  fetcher: typeof fetch,
): Promise<Map<string, GoogleJwksKey>> {
  const now = Date.now();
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
        redirect: 'error',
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

  const cacheTtlMs = parseCacheTtlMs(
    response.headers.get('cache-control'),
    fetchedFresh ? null : response.headers.get('age'),
  );
  const cacheClone = fetchedFresh && cfCache && cacheTtlMs > 0 ? response.clone() : undefined;
  let parsed: JwksResponse;
  try {
    const text = await readBoundedResponseText(response, MAX_JWKS_RESPONSE_BYTES);
    parsed = JSON.parse(text) as JwksResponse;
  } catch {
    throw new HttpError(502, 'GOOGLE_JWKS_INVALID', 'Invalid JSON from Google JWKS endpoint.');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !Array.isArray(parsed.keys)) {
    throw new HttpError(502, 'GOOGLE_JWKS_INVALID', 'Missing keys array in Google JWKS.');
  }

  const keyMap = new Map<string, GoogleJwksKey>();
  for (const rawKey of parsed.keys) {
    const clean = sanitizeRsaJwk(rawKey);
    if (clean) {
      keyMap.set(clean.kid, clean);
    }
  }
  if (keyMap.size === 0) {
    throw new HttpError(502, 'GOOGLE_JWKS_INVALID', 'Google JWKS contained no valid RSA signing keys.');
  }

  if (cacheClone && cfCache) {
    try {
      await cfCache.put(cacheKey, cacheClone);
    } catch {
      // Ignore cache storage errors in isolated test environments
    }
  }

  if (cacheTtlMs > 0) {
    setBoundedMap(
      memoryJwksCache,
      jwksUrl,
      {
        keys: keyMap,
        expiresAtMs: now + cacheTtlMs,
      },
      MAX_JWKS_CACHE_ENTRIES,
    );
  }

  return keyMap;
}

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

  const inFlightKey = `${jwksUrl}|${forceRefresh ? 'force' : 'normal'}`;
  const existing = inFlightJwksFetches.get(inFlightKey);
  if (existing) {
    return existing;
  }

  const pending = fetchJwksUncached(jwksUrl, forceRefresh, fetcher).finally(() => {
    if (inFlightJwksFetches.get(inFlightKey) === pending) {
      inFlightJwksFetches.delete(inFlightKey);
    }
  });
  setBoundedMap(inFlightJwksFetches, inFlightKey, pending, MAX_JWKS_CACHE_ENTRIES);
  return pending;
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
  const allowedClientIds = options.allowedClientIds.map((c) => c.trim()).filter((c) => c.length > 0);
  if (allowedClientIds.length === 0) {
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
  const header = decodeJwtPart<{ alg?: string; kid?: string; typ?: string; crit?: unknown }>(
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
  if (header.crit !== undefined) {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Unsupported critical header in Google ID token.');
  }
  if (!header.kid || typeof header.kid !== 'string' || header.kid.length > 128 || /[\x00-\x1f\x7f]/.test(header.kid)) {
    throw new HttpError(401, 'MISSING_KID', 'Google ID token header missing or invalid kid.');
  }

  const jwksUrl = options.jwksUrl || DEFAULT_JWKS_URL;
  const fetcher = options.fetcher ?? fetch;

  let keys = await fetchJwks(jwksUrl, false, fetcher);
  let jwk = keys.get(header.kid);
  if (!jwk) {
    // Handle key rotation by forcing a refresh, bounded by a per-isolate cooldown recorded
    // BEFORE awaiting fetch so concurrent unknown kids cannot race past the cooldown.
    const nowMs = Date.now();
    const lastForced = lastForcedRefreshMs.get(jwksUrl) ?? 0;
    if (nowMs - lastForced >= FORCED_REFRESH_COOLDOWN_MS) {
      setBoundedMap(lastForcedRefreshMs, jwksUrl, nowMs, MAX_JWKS_CACHE_ENTRIES);
      keys = await fetchJwks(jwksUrl, true, fetcher);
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
  if (
    payload.azp !== undefined &&
    (typeof payload.azp !== 'string' ||
      payload.azp.trim().length === 0 ||
      payload.azp.length > 255 ||
      /[\x00-\x1f\x7f]/.test(payload.azp))
  ) {
    throw new HttpError(401, 'INVALID_ID_TOKEN', 'Invalid Google ID token azp claim.');
  }

  if (!VALID_ISSUERS.has(iss)) {
    throw new HttpError(401, 'INVALID_ISSUER', 'Invalid Google ID token issuer.');
  }
  if (aud.length === 0 || !allowedClientIds.includes(aud)) {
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
  if (nbf !== undefined && (nbf >= exp || nbf > nowSeconds + CLOCK_SKEW_SECONDS)) {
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
