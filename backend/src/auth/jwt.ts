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

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const JKT_RE = /^[A-Za-z0-9_-]{32,128}$/;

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
  if (
    !params.userId.trim() ||
    !params.deviceId.trim() ||
    !params.email.trim() ||
    CONTROL_CHAR_RE.test(params.userId) ||
    CONTROL_CHAR_RE.test(params.deviceId) ||
    CONTROL_CHAR_RE.test(params.email)
  ) {
    throw new HttpError(
      500,
      'SERVER_MISCONFIGURED',
      'Access token userId, deviceId, and email must be non-empty without control characters.',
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
  if (
    params.nowSeconds !== undefined &&
    (!Number.isSafeInteger(params.nowSeconds) || params.nowSeconds <= 0)
  ) {
    throw new HttpError(
      500,
      'SERVER_MISCONFIGURED',
      'Access token nowSeconds must be a positive safe integer.',
    );
  }
  if (
    params.epoch !== undefined &&
    (!Number.isSafeInteger(params.epoch) || params.epoch < 1)
  ) {
    throw new HttpError(
      500,
      'SERVER_MISCONFIGURED',
      'Access token epoch must be a positive safe integer.',
    );
  }
  if (params.jkt !== undefined && !JKT_RE.test(params.jkt)) {
    throw new HttpError(
      500,
      'SERVER_MISCONFIGURED',
      'Access token jkt must be a valid base64url thumbprint.',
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

  if (header.alg !== 'HS256' || header.typ !== 'JWT' || header.crit !== undefined) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Unsupported JWT algorithm, type, or critical header.');
  }

  const key = await importHmacKey(secret, ['verify']);
  let signature: Uint8Array;
  try {
    signature = base64UrlToUint8Array(signatureB64);
  } catch {
    // atob() throws on non-base64url input: a malformed token is a 401, not a 500.
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Malformed access token signature.');
  }
  if (signature.byteLength !== 32) {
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
    payload.sub.trim().length === 0 ||
    CONTROL_CHAR_RE.test(payload.sub) ||
    typeof payload.deviceId !== 'string' ||
    payload.deviceId.trim().length === 0 ||
    CONTROL_CHAR_RE.test(payload.deviceId) ||
    typeof payload.email !== 'string' ||
    payload.email.trim().length === 0 ||
    CONTROL_CHAR_RE.test(payload.email)
  ) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token claims.');
  }

  const nowSec = nowSeconds ?? Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || !Number.isSafeInteger(payload.exp) || payload.exp <= nowSec) {
    throw new HttpError(401, 'ACCESS_TOKEN_EXPIRED', 'Access token has expired.');
  }
  if (
    typeof payload.iat !== 'number' ||
    !Number.isSafeInteger(payload.iat) ||
    payload.iat <= 0 ||
    payload.iat > nowSec + MAX_IAT_FUTURE_SKEW_SECONDS ||
    payload.exp <= payload.iat
  ) {
    throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token issued-at claim.');
  }
  if (payload.nbf !== undefined) {
    if (
      typeof payload.nbf !== 'number' ||
      !Number.isSafeInteger(payload.nbf) ||
      payload.nbf <= 0 ||
      payload.nbf >= payload.exp ||
      payload.nbf > nowSec
    ) {
      throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Access token is not yet valid.');
    }
  }
  let jti: string | undefined;
  if (payload.jti !== undefined) {
    if (
      typeof payload.jti !== 'string' ||
      payload.jti.trim().length === 0 ||
      payload.jti.length > 128 ||
      CONTROL_CHAR_RE.test(payload.jti)
    ) {
      throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token jti claim.');
    }
    jti = payload.jti;
  }
  let epoch: number | undefined;
  if (payload.epoch !== undefined) {
    if (typeof payload.epoch !== 'number' || !Number.isSafeInteger(payload.epoch) || payload.epoch < 1) {
      throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token session epoch.');
    }
    epoch = payload.epoch;
  }
  let cnf: { jkt: string } | undefined;
  if (payload.cnf !== undefined) {
    if (typeof payload.cnf !== 'object' || payload.cnf === null || Array.isArray(payload.cnf)) {
      throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token cnf claim.');
    }
    const jkt = (payload.cnf as Record<string, unknown>).jkt;
    if (typeof jkt !== 'string' || !JKT_RE.test(jkt)) {
      throw new HttpError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token cnf.jkt claim.');
    }
    cnf = { jkt };
  }

  return {
    sub: payload.sub,
    deviceId: payload.deviceId,
    email: payload.email,
    iss: payload.iss,
    iat: payload.iat,
    exp: payload.exp,
    ...(jti !== undefined ? { jti } : {}),
    ...(epoch !== undefined ? { epoch } : {}),
    ...(cnf !== undefined ? { cnf } : {}),
  };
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
