import { HttpError } from '../env.js';
import { bytesToBase64Url, jsonToBase64Url, utf8 } from '../util/encoding.js';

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
  let parsed: ServiceAccountKey;
  try {
    parsed = JSON.parse(json) as ServiceAccountKey;
  } catch {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'PLAY_SERVICE_ACCOUNT_JSON is not valid JSON.');
  }
  if (!parsed.client_email || !parsed.private_key) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Service account JSON lacks client_email/private_key.');
  }
  return parsed;
}

export async function getGoogleAccessToken(serviceAccountJson: string | undefined, scope: string, fetcher: typeof fetch = fetch): Promise<string> {
  const sa = parseKey(serviceAccountJson);
  const cacheKey = `${sa.client_email}|${scope}`;
  const cached = tokenCache.get(cacheKey);
  if (cached && cached.expiresAtMs - 60_000 > Date.now()) return cached.token;

  let key = keyCache.get(sa.client_email);
  if (!key) {
    key = await crypto.subtle.importKey('pkcs8', pemToPkcs8(sa.private_key), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
    keyCache.set(sa.client_email, key);
  }

  const now = Math.floor(Date.now() / 1000);
  const tokenUri = sa.token_uri || TOKEN_URI;
  const input = `${jsonToBase64Url({ alg: 'RS256', typ: 'JWT' })}.${jsonToBase64Url({ iss: sa.client_email, scope, aud: tokenUri, iat: now, exp: now + 3600 })}`;
  const sig = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, utf8(input)));
  const assertion = `${input}.${bytesToBase64Url(sig)}`;

  const res = await fetcher(tokenUri, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }).toString(),
  });
  if (!res.ok) throw new HttpError(502, 'GOOGLE_OAUTH_FAILED', `Service account token exchange failed (HTTP ${res.status}).`);
  const body = (await res.json()) as { access_token?: string; expires_in?: number };
  if (!body.access_token) throw new HttpError(502, 'GOOGLE_OAUTH_FAILED', 'No access_token in response.');
  tokenCache.set(cacheKey, { token: body.access_token, expiresAtMs: Date.now() + (body.expires_in ?? 3600) * 1000 });
  return body.access_token;
}
