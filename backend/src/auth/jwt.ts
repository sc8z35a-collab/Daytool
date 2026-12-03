import { HttpError } from '../env.js';

export interface AccessTokenPayload {
  sub: string;
  deviceId: string;
  email: string;
  iss: string;
  iat: number;
  exp: number;
  jti?: string;
  epoch?: number;
  cnf?: { jkt: string };
}

const TOKEN_ISSUER = 'daytool-api';
const MIN_JWT_SECRET_BYTES = 32;
const MAX_ACCESS_TOKEN_LENGTH = 8192;
const MAX_ACCESS_TOKEN_TTL_SECONDS = 86_400;
const MAX_IAT_FUTURE_SKEW_SECONDS = 60;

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

function encodeJsonBase64Url(value: unknown): string {
  return uint8ArrayToBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

async function importHmacKey(
  secret: string,
  usages: ('sign' | 'verify')[],
): Promise<CryptoKey> {
  const encoded = new TextEncoder().encode(secret ?? '');
  if (!secret || encoded.byteLength < MIN_JWT_SECRET_BYTES) {
    throw new HttpError(
      500,
      'SERVER_MISCONFIGURED',
      `JWT_SECRET is missing or shorter than ${MIN_JWT_SECRET_BYTES} bytes.`,
    );
  }
  return crypto.subtle.importKey(
    'raw',
    encoded,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    usages,
  );
}

export async function signAccessToken(
  params: {
    userId: string;
    deviceId: string;
    email: string;
    ttlSeconds: number;
    nowSeconds?: number;
    epoch?: number;
    jkt?: string;
  },
  secret: string,
): Promise<{ token: string; expiresAtMs: number }> {
  if (!params.userId.trim() || !params.deviceId.trim() || !params.email.trim()) {
    throw new HttpError(
      500,
      'SERVER_MISCONFIGURED',
      'Access token userId, deviceId, and email must be non-empty.',
    );
  }
  if (
    !Number.isSafeInteger(params.ttlSeconds) ||
    params.ttlSeconds < 1 ||
    params.ttlSeconds > MAX_ACCESS_TOKEN_TTL_SECONDS
  ) {
    throw new HttpError(
      500,
      'SERVER_MISCONFIGURED',
      `Access token TTL must be an integer between 1 and ${MAX_ACCESS_TOKEN_TTL_SECONDS} seconds.`,
    );
  }
  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const expSec = nowSec + params.ttlSeconds;

  const header = encodeJsonBase64Url({ alg: 'HS256', typ: 'JWT' });
  const payload: AccessTokenPayload = {
    sub: params.userId,
    deviceId: params.deviceId,
    email: params.email,
    iss: TOKEN_ISSUER,
    iat: nowSec,
    exp: expSec,
    jti: crypto.randomUUID(),
    ...(params.epoch !== undefined ? { epoch: params.epoch } : {}),
    ...(params.jkt ? { cnf: { jkt: params.jkt } } : {}),
  };
  const payloadB64 = encodeJsonBase64Url(payload);
  const signingInput = `${header}.${payloadB64}`;

  const key = await importHmacKey(secret, ['sign']);
  const sigBuf = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(signingInput),
  );
  const sigB64 = uint8ArrayToBase64Url(new Uint8Array(sigBuf));

  return {
    token: `${signingInput}.${sigB64}`,
    expiresAtMs: expSec * 1000,
  };
}

export async function verifyAccessToken(
  token: string,
  secret: string,
  nowSeconds?: number,
): Promise<AccessTokenPayload> {
  if (token.length === 0 || token.length > MAX_ACCESS_TOKEN_LENGTH) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Malformed access token.');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Malformed access token.');
  }
  const [headerB64, payloadB64, signatureB64] = parts as [string, string, string];

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    const parsedHeader: unknown = JSON.parse(
      new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(base64UrlToUint8Array(headerB64)),
    );
    const parsedPayload: unknown = JSON.parse(
      new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(base64UrlToUint8Array(payloadB64)),
    );
    if (
      typeof parsedHeader !== 'object' ||
      parsedHeader === null ||
      Array.isArray(parsedHeader) ||
      typeof parsedPayload !== 'object' ||
      parsedPayload === null ||
      Array.isArray(parsedPayload)
    ) {
      throw new Error('Non-object JWT segment');
    }
    header = parsedHeader as Record<string, unknown>;
    payload = parsedPayload as Record<string, unknown>;
  } catch {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Unable to decode access token.');
  }

  if (header.alg !== 'HS256' || header.typ !== 'JWT') {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Unsupported JWT algorithm or type.');
  }

  const key = await importHmacKey(secret, ['verify']);
  let signature: Uint8Array;
  try {
    signature = base64UrlToUint8Array(signatureB64);
  } catch {
    // atob() throws on non-base64url input: a malformed token is a 401, not a 500.
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Malformed access token signature.');
  }
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);

  // crypto.subtle.verify performs constant-time MAC verification
  const valid = await crypto.subtle.verify('HMAC', key, signature, signingInput);
  if (!valid) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Access token signature mismatch.');
  }

  if (
    payload.iss !== TOKEN_ISSUER ||
    typeof payload.sub !== 'string' ||
    payload.sub.length === 0 ||
    typeof payload.deviceId !== 'string' ||
    payload.deviceId.length === 0 ||
    typeof payload.email !== 'string' ||
    payload.email.trim().length === 0
  ) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token claims.');
  }

  const nowSec = nowSeconds ?? Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= nowSec) {
    throw new HttpError(401, 'ACCESS_TOKEN_EXPIRED', 'Access token has expired.');
  }
  if (
    typeof payload.iat !== 'number' ||
    !Number.isFinite(payload.iat) ||
    payload.iat <= 0 ||
    payload.iat > nowSec + MAX_IAT_FUTURE_SKEW_SECONDS ||
    payload.exp <= payload.iat
  ) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token issued-at claim.');
  }
  if (
    payload.epoch !== undefined &&
    (typeof payload.epoch !== 'number' || !Number.isSafeInteger(payload.epoch) || payload.epoch < 1)
  ) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token session epoch.');
  }
  if (payload.cnf !== undefined) {
    if (typeof payload.cnf !== 'object' || payload.cnf === null || Array.isArray(payload.cnf)) {
      throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token cnf claim.');
    }
    const jkt = (payload.cnf as Record<string, unknown>).jkt;
    if (
      typeof jkt !== 'string' ||
      jkt.length < 32 ||
      jkt.length > 128 ||
      !/^[A-Za-z0-9_-]+$/.test(jkt)
    ) {
      throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token cnf.jkt claim.');
    }
  }

  return payload as unknown as AccessTokenPayload;
}

export function generateOpaqueRefreshToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return uint8ArrayToBase64Url(bytes);
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(input),
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}
