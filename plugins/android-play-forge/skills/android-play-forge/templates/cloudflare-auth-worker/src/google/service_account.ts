import { HttpError } from '../env.js';
import { bytesToBase64Url, jsonToBase64Url, sha256Hex, utf8 } from '../util/encoding.js';

/**
 * OAuth 2.0 JWT-bearer flow for a Google service account, implemented with WebCrypto so it
 * runs on Workers without Node APIs. The key JSON lives only in the PLAY_SERVICE_ACCOUNT_JSON secret.
 */
interface ServiceAccountKey {
  client_email: string;
  private_key: string;
  token_uri?: string;
}

const TOKEN_URI = 'https://oauth2.googleapis.com/token';
const ALLOWED_TOKEN_URIS = new Set([
  'https://oauth2.googleapis.com/token',
  'https://www.googleapis.com/oauth2/v4/token',
  'https://accounts.google.com/o/oauth2/token',
]);
const MAX_KEY_CACHE = 8;
const MAX_TOKEN_CACHE = 32;
const tokenCache = new Map<string, { token: string; expiresAtMs: number }>();
const keyCache = new Map<string, CryptoKey>();

function pemToPkcs8(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN PRIVATE KEY-----/, '')
    .replace(/-----END PRIVATE KEY-----/, '')
    .replace(/\\n/g, '')
    .replace(/\s+/g, '');
  const binary = atob(body);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function parseKey(json: string | undefined): ServiceAccountKey {
  if (!json) throw new HttpError(500, 'SERVER_MISCONFIGURED', 'PLAY_SERVICE_ACCOUNT_JSON is not configured.');
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'PLAY_SERVICE_ACCOUNT_JSON is not valid JSON.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'PLAY_SERVICE_ACCOUNT_JSON must be a JSON object.');
  }
  const sa = parsed as Partial<ServiceAccountKey>;
  if (typeof sa.client_email !== 'string' || !sa.client_email || typeof sa.private_key !== 'string' || !sa.private_key) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Service account JSON lacks client_email/private_key.');
  }
  if (sa.token_uri !== undefined && (typeof sa.token_uri !== 'string' || !ALLOWED_TOKEN_URIS.has(sa.token_uri))) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Service account token_uri is not an allowed Google OAuth endpoint.');
  }
  return sa as ServiceAccountKey;
}

export async function getGoogleAccessToken(serviceAccountJson: string | undefined, scope: string, fetcher: typeof fetch = fetch): Promise<string> {
  const sa = parseKey(serviceAccountJson);
  const keyId = `${sa.client_email}|${await sha256Hex(sa.private_key)}`;
  const cacheKey = `${keyId}|${scope}`;
  const cached = tokenCache.get(cacheKey);
  if (cached && cached.expiresAtMs - 60_000 > Date.now()) return cached.token;

  let key = keyCache.get(keyId);
  if (!key) {
    key = await crypto.subtle.importKey('pkcs8', pemToPkcs8(sa.private_key), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
    if (keyCache.size >= MAX_KEY_CACHE) {
      const oldest = keyCache.keys().next().value;
      if (oldest !== undefined) keyCache.delete(oldest);
    }
    keyCache.set(keyId, key);
  }

  const now = Math.floor(Date.now() / 1000);
  const tokenUri = sa.token_uri || TOKEN_URI;
  const input = `${jsonToBase64Url({ alg: 'RS256', typ: 'JWT' })}.${jsonToBase64Url({ iss: sa.client_email, scope, aud: tokenUri, iat: now, exp: now + 3600 })}`;
  const sig = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, utf8(input)));
  const assertion = `${input}.${bytesToBase64Url(sig)}`;

  const init: RequestInit = {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }).toString(),
  };
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    init.signal = AbortSignal.timeout(10_000);
  }
  const res = await fetcher(tokenUri, init);
  if (!res.ok) throw new HttpError(502, 'GOOGLE_OAUTH_FAILED', `Service account token exchange failed (HTTP ${res.status}).`);
  const bodyRaw = (await res.json()) as unknown;
  if (!bodyRaw || typeof bodyRaw !== 'object' || Array.isArray(bodyRaw)) {
    throw new HttpError(502, 'GOOGLE_OAUTH_FAILED', 'Invalid OAuth token response.');
  }
  const body = bodyRaw as { access_token?: unknown; expires_in?: unknown };
  if (typeof body.access_token !== 'string' || !body.access_token) {
    throw new HttpError(502, 'GOOGLE_OAUTH_FAILED', 'No access_token in response.');
  }
  const rawExpires = typeof body.expires_in === 'number' && Number.isFinite(body.expires_in) ? body.expires_in : 3600;
  const expiresSec = Math.min(86_400, Math.max(60, rawExpires));
  if (tokenCache.size >= MAX_TOKEN_CACHE && !tokenCache.has(cacheKey)) {
    const oldest = tokenCache.keys().next().value;
    if (oldest !== undefined) tokenCache.delete(oldest);
  }
  tokenCache.set(cacheKey, { token: body.access_token, expiresAtMs: Date.now() + expiresSec * 1000 });
  return body.access_token;
}
