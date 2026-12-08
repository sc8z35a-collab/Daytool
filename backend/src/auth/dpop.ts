import { Env, HttpError } from '../env.js';
import { sha256Hex } from './jwt.js';

/**
 * Secua Z2 / TEPPEKI L17 & L20:
 * - RFC 9449 DPoP (Demonstrating Proof-of-Possession) proof verification (ES256 / P-256)
 * - RFC 7638 JWK SHA-256 thumbprint (`jkt`) computation from JWK or X.509 SPKI
 * - D1-backed single-use `jti` replay cache and monotonic `session_epoch` store
 */

const DPOP_MAX_SKEW_SECONDS = 60;
const DPOP_REPLAY_TTL_MS = 5 * 60 * 1000;
const MAX_DPOP_HEADER_LENGTH = 8192;

let ensuredDbs = new WeakSet<D1Database>();

export function resetSecuaZ2TablesCacheForTesting(): void {
  ensuredDbs = new WeakSet<D1Database>();
}

export async function ensureSecuaZ2Tables(env: Env): Promise<void> {
  if (ensuredDbs.has(env.DB)) return;
  await env.DB.batch([
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS device_sessions (
         user_id TEXT NOT NULL,
         device_id TEXT NOT NULL,
         session_epoch INTEGER NOT NULL DEFAULT 1,
         jkt TEXT,
         trust_tier TEXT NOT NULL DEFAULT 'tier_b',
         attestation_verified_at INTEGER,
         updated_at INTEGER NOT NULL,
         PRIMARY KEY (user_id, device_id),
         FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
       )`,
    ),
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS dpop_jti_replay (
         jti_hash TEXT PRIMARY KEY,
         expires_at INTEGER NOT NULL
       )`,
    ),
    env.DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_dpop_jti_expires
       ON dpop_jti_replay (expires_at)`,
    ),
  ]);
  ensuredDbs.add(env.DB);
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

export function constantTimeStringEqual(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return uint8ArrayToBase64Url(new Uint8Array(digest));
}

export interface EcP256PublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

const PRIVATE_JWK_PARAMS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'] as const;
const FORBIDDEN_PUBLIC_KEY_OPS = new Set([
  'sign',
  'decrypt',
  'deriveKey',
  'deriveBits',
  'unwrapKey',
  'encrypt',
  'wrapKey',
]);

function validateEcP256PublicJwk(raw: unknown): EcP256PublicJwk {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP header must contain a public JWK.');
  }
  const jwk = raw as Record<string, unknown>;
  // RFC 9449 §4.2: private key parameters MUST NOT be present in the DPoP header.
  // Use `!== undefined` rather than `'d' in jwk` because workerd WebCrypto's exported
  // JWK dictionary exposes own property `d: undefined` on public keys.
  for (const param of PRIVATE_JWK_PARAMS) {
    if (jwk[param] !== undefined) {
      throw new HttpError(401, 'DPOP_INVALID', 'DPoP JWK must not contain private key material.');
    }
  }
  if (jwk.use !== undefined && jwk.use !== 'sig') {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP JWK use must be sig.');
  }
  if (jwk.alg !== undefined && jwk.alg !== 'ES256') {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP JWK alg must be ES256.');
  }
  if (jwk.key_ops !== undefined) {
    if (
      !Array.isArray(jwk.key_ops) ||
      !jwk.key_ops.every((op) => typeof op === 'string' && !FORBIDDEN_PUBLIC_KEY_OPS.has(op)) ||
      !jwk.key_ops.includes('verify')
    ) {
      throw new HttpError(401, 'DPOP_INVALID', 'DPoP JWK key_ops must allow verify only.');
    }
  }
  if (
    jwk.kty !== 'EC' ||
    jwk.crv !== 'P-256' ||
    typeof jwk.x !== 'string' ||
    typeof jwk.y !== 'string'
  ) {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP JWK must be an EC P-256 public key.');
  }
  let xBytes: Uint8Array;
  let yBytes: Uint8Array;
  try {
    xBytes = base64UrlToUint8Array(jwk.x);
    yBytes = base64UrlToUint8Array(jwk.y);
  } catch {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP JWK coordinates must be canonical base64url.');
  }
  // RFC 7518 §6.2.1.2/3: P-256 coordinates MUST be exactly 32 octets (256 bits).
  if (xBytes.byteLength !== 32 || yBytes.byteLength !== 32) {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP JWK coordinates must be 32-byte P-256 values.');
  }
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

/** RFC 7638 JWK SHA-256 thumbprint (`jkt`) for an EC P-256 public key. */
export async function computeEcJwkThumbprint(jwk: EcP256PublicJwk): Promise<string> {
  // Lexicographical member order per RFC 7638 §3.2: crv, kty, x, y
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  return sha256Base64Url(canonical);
}

function uint8ArrayToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

/** Computes the RFC 7638 `jkt` directly from a base64-encoded X.509 SPKI EC P-256 key. */
export async function spkiBase64ToJkt(spkiBase64: string): Promise<string | null> {
  try {
    if (
      spkiBase64.length === 0 ||
      spkiBase64.length > 512 ||
      spkiBase64.length % 4 !== 0 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(spkiBase64)
    ) {
      return null;
    }
    const binary = atob(spkiBase64);
    if (binary.length < 59 || binary.length > 128) {
      return null;
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    if (uint8ArrayToBase64(bytes) !== spkiBase64) {
      return null;
    }
    const key = await crypto.subtle.importKey(
      'spki',
      bytes,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify'],
    );
    const exported = (await crypto.subtle.exportKey('jwk', key)) as JsonWebKey;
    const jwk = validateEcP256PublicJwk({
      kty: exported.kty,
      crv: exported.crv,
      x: exported.x,
      y: exported.y,
    });
    return await computeEcJwkThumbprint(jwk);
  } catch {
    return null;
  }
}

/** Normalizes request URL per RFC 9449 §4.2 (scheme + authority + path, no query or fragment). */
export function normalizeHtu(requestUrl: string): string {
  const u = new URL(requestUrl);
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error('DPoP htu must use http or https scheme');
  }
  if (u.username !== '' || u.password !== '') {
    throw new Error('DPoP htu must not contain userinfo');
  }
  return `${u.protocol}//${u.host}${u.pathname}`;
}

export interface VerifiedDpopProof {
  jkt: string;
  jti: string;
  iat: number;
  htm: string;
  htu: string;
  ath?: string;
}

/**
 * Consumes a single-use nonce/jti in D1. Returns false if the identifier was already seen
 * before its expiry (replay attack).
 */
export async function consumeSingleUseToken(
  env: Env,
  namespace: string,
  rawToken: string,
  ttlMs: number = DPOP_REPLAY_TTL_MS,
  nowMs: number = Date.now(),
): Promise<boolean> {
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Single-use token TTL must be positive.');
  }
  if (!Number.isFinite(nowMs) || nowMs < 0) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Single-use token timestamp must be finite.');
  }
  await ensureSecuaZ2Tables(env);
  const hash = await sha256Hex(`${namespace}:${rawToken}`);
  const expiresAt = nowMs + ttlMs;

  // Prune colliding expired entry + bounded opportunistic GC of stale rows, then atomic INSERT OR IGNORE.
  const [, insertRes] = await env.DB.batch([
    env.DB.prepare('DELETE FROM dpop_jti_replay WHERE jti_hash = ?1 AND expires_at <= ?2').bind(
      hash,
      nowMs,
    ),
    env.DB.prepare(
      'INSERT OR IGNORE INTO dpop_jti_replay (jti_hash, expires_at) VALUES (?1, ?2)',
    ).bind(hash, expiresAt),
    env.DB.prepare(
      `DELETE FROM dpop_jti_replay
       WHERE jti_hash IN (
         SELECT jti_hash FROM dpop_jti_replay WHERE expires_at <= ?1 LIMIT 64
       )`,
    ).bind(nowMs),
  ]);
  return (insertRes?.meta.changes ?? 0) === 1;
}

/**
 * Verifies an RFC 9449 DPoP proof JWT presented in the `DPoP` HTTP header.
 */
export async function verifyDpopProof(
  dpopHeader: string,
  options: {
    method: string;
    url: string;
    env: Env;
    expectedAccessToken?: string;
    expectedJkt?: string;
    nowSeconds?: number;
  },
): Promise<VerifiedDpopProof> {
  const trimmed = dpopHeader.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_DPOP_HEADER_LENGTH) {
    throw new HttpError(401, 'DPOP_INVALID', 'Malformed DPoP proof JWT.');
  }
  const parts = trimmed.split('.');
  if (parts.length !== 3) {
    throw new HttpError(401, 'DPOP_INVALID', 'Malformed DPoP proof JWT.');
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  let signature: Uint8Array;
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
      throw new Error('Non-object DPoP JWT segment');
    }
    header = parsedHeader as Record<string, unknown>;
    payload = parsedPayload as Record<string, unknown>;
    signature = base64UrlToUint8Array(sigB64);
  } catch {
    throw new HttpError(401, 'DPOP_INVALID', 'Unable to decode DPoP proof.');
  }

  if (header.typ !== 'dpop+jwt' || header.alg !== 'ES256' || header.crit !== undefined) {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP proof must use typ=dpop+jwt, alg=ES256, and no critical headers.');
  }

  const jwk = validateEcP256PublicJwk(header.jwk);
  const jkt = await computeEcJwkThumbprint(jwk);
  if (options.expectedJkt && !constantTimeStringEqual(jkt, options.expectedJkt)) {
    throw new HttpError(401, 'DPOP_KEY_MISMATCH', 'DPoP proof key does not match bound token key.');
  }

  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
  } catch {
    throw new HttpError(401, 'DPOP_INVALID', 'Unable to import DPoP JWK.');
  }

  if (signature.byteLength !== 64) {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP ES256 signature must be 64 bytes (P1363).');
  }

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const sigValid = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    cryptoKey,
    signature,
    signingInput,
  );
  if (!sigValid) {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP proof signature verification failed.');
  }

  const htm = typeof payload.htm === 'string' ? payload.htm : '';
  const htu = typeof payload.htu === 'string' ? payload.htu : '';
  const jti = typeof payload.jti === 'string' ? payload.jti : '';
  const iat = typeof payload.iat === 'number' ? payload.iat : Number.NaN;
  if (payload.ath !== undefined && (typeof payload.ath !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(payload.ath))) {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP ath claim is malformed.');
  }
  const ath = typeof payload.ath === 'string' ? payload.ath : undefined;

  if (htm !== options.method) {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP htm does not match HTTP method.');
  }
  let expectedHtu: string;
  try {
    expectedHtu = normalizeHtu(options.url);
  } catch {
    throw new HttpError(401, 'DPOP_INVALID', 'Invalid request URL for DPoP verification.');
  }
  if (htu !== expectedHtu) {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP htu does not match request URL.');
  }
  if (!jti.trim() || jti.length > 128 || /[\x00-\x1f\x7f]/.test(jti)) {
    throw new HttpError(401, 'DPOP_INVALID', 'DPoP jti is missing or invalid.');
  }

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(iat) || iat <= 0 || Math.abs(nowSec - iat) > DPOP_MAX_SKEW_SECONDS) {
    throw new HttpError(401, 'DPOP_EXPIRED', 'DPoP proof iat is outside allowed clock skew.');
  }

  if (options.expectedAccessToken !== undefined) {
    const expectedAth = await sha256Base64Url(options.expectedAccessToken);
    if (!ath || !constantTimeStringEqual(ath, expectedAth)) {
      throw new HttpError(401, 'DPOP_ATH_MISMATCH', 'DPoP ath does not match access token hash.');
    }
  }

  const fresh = await consumeSingleUseToken(
    options.env,
    'dpop',
    `${jkt}:${jti}`,
    DPOP_REPLAY_TTL_MS,
    nowSec * 1000,
  );
  if (!fresh) {
    throw new HttpError(401, 'DPOP_REPLAY', 'DPoP proof jti has already been used.');
  }

  return { jkt, jti, iat, htm, htu, ath };
}

export interface DeviceSessionRecord {
  sessionEpoch: number;
  jkt: string | null;
  trustTier: string;
  attestationVerifiedAt: number | null;
}

export async function getDeviceSession(
  env: Env,
  userId: string,
  deviceId: string,
): Promise<DeviceSessionRecord | null> {
  await ensureSecuaZ2Tables(env);
  const row = await env.DB.prepare(
    `SELECT session_epoch, jkt, trust_tier, attestation_verified_at
     FROM device_sessions
     WHERE user_id = ?1 AND device_id = ?2`,
  )
    .bind(userId, deviceId)
    .first<{
      session_epoch: number;
      jkt: string | null;
      trust_tier: string;
      attestation_verified_at: number | null;
    }>();
  if (!row) return null;
  const epoch = Number(row.session_epoch);
  if (!Number.isSafeInteger(epoch) || epoch < 1) {
    throw new HttpError(500, 'SESSION_STATE_CORRUPT', 'Stored device session epoch is invalid.');
  }
  return {
    sessionEpoch: epoch,
    jkt: row.jkt,
    trustTier: row.trust_tier,
    attestationVerifiedAt: row.attestation_verified_at,
  };
}

export function buildBumpSessionEpochStatement(
  env: Env,
  userId: string,
  deviceId: string,
  nowMs: number = Date.now(),
): D1PreparedStatement {
  return env.DB.prepare(
    `INSERT INTO device_sessions (user_id, device_id, session_epoch, jkt, trust_tier, attestation_verified_at, updated_at)
     VALUES (?1, ?2, 2, NULL, 'tier_b', NULL, ?3)
     ON CONFLICT(user_id, device_id) DO UPDATE SET
       session_epoch = device_sessions.session_epoch + 1,
       updated_at = excluded.updated_at
     RETURNING session_epoch`,
  ).bind(userId, deviceId, nowMs);
}

/**
 * Increments the device's `session_epoch` so any previously issued Access Tokens for this
 * (user, device) are immediately rejected by `authenticateRequest` (instant revocation).
 */
export async function bumpSessionEpoch(
  env: Env,
  userId: string,
  deviceId: string,
  nowMs: number = Date.now(),
): Promise<number> {
  await ensureSecuaZ2Tables(env);
  const row = await buildBumpSessionEpochStatement(env, userId, deviceId, nowMs).first<{
    session_epoch: number;
  }>();
  return row?.session_epoch ?? 2;
}

export function buildUpsertDeviceSessionStatement(
  env: Env,
  params: {
    userId: string;
    deviceId: string;
    jkt: string | null;
    trustTier: string;
    attestationVerifiedAt?: number | null;
    nowMs: number;
    advanceEpoch: boolean;
  },
): D1PreparedStatement {
  const sql = params.advanceEpoch
    ? `INSERT INTO device_sessions (user_id, device_id, session_epoch, jkt, trust_tier, attestation_verified_at, updated_at)
       VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6)
       ON CONFLICT(user_id, device_id) DO UPDATE SET
         session_epoch = device_sessions.session_epoch + 1,
         jkt = excluded.jkt,
         trust_tier = excluded.trust_tier,
         attestation_verified_at = excluded.attestation_verified_at,
         updated_at = excluded.updated_at
       RETURNING session_epoch`
    : `INSERT INTO device_sessions (user_id, device_id, session_epoch, jkt, trust_tier, attestation_verified_at, updated_at)
       VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6)
       ON CONFLICT(user_id, device_id) DO UPDATE SET
         jkt = COALESCE(excluded.jkt, device_sessions.jkt),
         trust_tier = excluded.trust_tier,
         attestation_verified_at = COALESCE(excluded.attestation_verified_at, device_sessions.attestation_verified_at),
         updated_at = excluded.updated_at
       RETURNING session_epoch`;

  return env.DB.prepare(sql).bind(
    params.userId,
    params.deviceId,
    params.jkt,
    params.trustTier,
    params.attestationVerifiedAt ?? null,
    params.nowMs,
  );
}

/**
 * Atomically upserts device_sessions inside a refresh CAS batch ONLY when the newly
 * rotated refresh token exists and is unrevoked, preventing losing concurrent refreshes
 * or concurrent logouts from minting post-revocation epochs.
 */
export function buildConditionalUpsertDeviceSessionStatement(
  env: Env,
  params: {
    userId: string;
    deviceId: string;
    jkt: string | null;
    trustTier: string;
    attestationVerifiedAt?: number | null;
    nowMs: number;
    requiredActiveRefreshHash: string;
  },
): D1PreparedStatement {
  return env.DB.prepare(
    `INSERT INTO device_sessions (user_id, device_id, session_epoch, jkt, trust_tier, attestation_verified_at, updated_at)
     SELECT ?1, ?2, 1, ?3, ?4, ?5, ?6
     WHERE EXISTS (
       SELECT 1 FROM refresh_tokens
       WHERE token_hash = ?7 AND user_id = ?1 AND device_id = ?2 AND revoked_at IS NULL
     )
     ON CONFLICT(user_id, device_id) DO UPDATE SET
       jkt = COALESCE(excluded.jkt, device_sessions.jkt),
       trust_tier = excluded.trust_tier,
       attestation_verified_at = COALESCE(excluded.attestation_verified_at, device_sessions.attestation_verified_at),
       updated_at = excluded.updated_at
     RETURNING session_epoch`,
  ).bind(
    params.userId,
    params.deviceId,
    params.jkt,
    params.trustTier,
    params.attestationVerifiedAt ?? null,
    params.nowMs,
    params.requiredActiveRefreshHash,
  );
}

/**
 * Upserts a new session epoch (advancing on sign-in) and binds the DPoP `jkt` and trust tier.
 */
export async function upsertDeviceSession(
  env: Env,
  params: {
    userId: string;
    deviceId: string;
    jkt: string | null;
    trustTier: string;
    attestationVerifiedAt?: number | null;
    nowMs: number;
    advanceEpoch: boolean;
  },
): Promise<number> {
  await ensureSecuaZ2Tables(env);
  const row = await buildUpsertDeviceSessionStatement(env, params).first<{
    session_epoch: number;
  }>();
  return row?.session_epoch ?? 1;
}
