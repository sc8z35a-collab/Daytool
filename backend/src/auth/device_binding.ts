import type { Env } from '../env.js';

/**
 * Secua Z1 / TEPPEKI L15 (server side): sessions bound to a device key.
 *
 * At sign-in the app registers the public half of a P-256 key that lives in the
 * phone's secure hardware (Android Keystore: TEE or StrongBox) and proves it holds
 * the private half. A bound session's refresh token is then only rotated with a
 * fresh signature from that key, so a refresh token copied off the phone is useless
 * anywhere else. The app builds the same messages (lib/core/security/device_binding.dart)
 * and its key signs nothing else (TeppekiCrypto.isProofMessage).
 */

const SIGN_IN_PREFIX = 'daytool-bind-v1';
const REFRESH_PREFIX = 'daytool-refresh-v1';

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

function assertValidProofDeviceId(deviceId: string): void {
  if (!deviceId || deviceId.trim().length === 0 || /[\x00-\x1f\x7f]/.test(deviceId)) {
    throw new Error('Invalid deviceId: must be non-empty without control characters');
  }
}

function assertValidProofSha256Hex(label: string, value: string): void {
  if (!SHA256_HEX_RE.test(value)) {
    throw new Error(`Invalid ${label}: expected 64-character SHA-256 hex digest`);
  }
}

/** Proof of possession at sign-in, over the SHA-256 (hex) of the Google ID token. */
export function signInProofMessage(deviceId: string, idTokenSha256Hex: string): string {
  assertValidProofDeviceId(deviceId);
  assertValidProofSha256Hex('idTokenSha256Hex', idTokenSha256Hex);
  return `${SIGN_IN_PREFIX}\n${deviceId}\n${idTokenSha256Hex}`;
}

/** Proof at refresh, over the SHA-256 (hex) of the presented refresh token. */
export function refreshProofMessage(deviceId: string, refreshTokenSha256Hex: string): string {
  assertValidProofDeviceId(deviceId);
  assertValidProofSha256Hex('refreshTokenSha256Hex', refreshTokenSha256Hex);
  return `${REFRESH_PREFIX}\n${deviceId}\n${refreshTokenSha256Hex}`;
}

const CREATE_TABLE_SQL = `CREATE TABLE IF NOT EXISTS device_keys (
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  public_key_spki TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, device_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
)`;

let readyDbs = new WeakSet<D1Database>();

/**
 * Creates the table on first use as well (migrations/0002 has the same statement):
 * Workers Builds deploys the code, not the D1 migrations.
 */
export async function ensureDeviceKeysTable(env: Env): Promise<void> {
  if (readyDbs.has(env.DB)) return;
  await env.DB.prepare(CREATE_TABLE_SQL).run();
  readyDbs.add(env.DB);
}

export function resetDeviceKeysTableCacheForTesting(): void {
  readyDbs = new WeakSet<D1Database>();
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary);
}

function encodeBase64Url(bytes: Uint8Array): string {
  return encodeBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeBase64(value: string, urlSafe: boolean): Uint8Array | null {
  let normalized = value;
  if (urlSafe) {
    if (!/^[A-Za-z0-9_-]+$/.test(normalized)) return null;
    const pad = normalized.length % 4;
    if (pad === 1) return null;
    normalized = normalized.replace(/-/g, '+').replace(/_/g, '/');
    if (pad !== 0) normalized += '='.repeat(4 - pad);
  } else if (normalized.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) {
    return null;
  }
  try {
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    if (urlSafe ? encodeBase64Url(bytes) !== value : encodeBase64(bytes) !== value) {
      return null;
    }
    return bytes;
  } catch {
    return null;
  }
}

/** Imports a base64 X.509 SubjectPublicKeyInfo; null unless it is an EC P-256 key. */
export async function importDevicePublicKey(spkiBase64: string): Promise<CryptoKey | null> {
  const der = decodeBase64(spkiBase64, false);
  // An uncompressed P-256 SPKI is 91 bytes; anything far off is not one
  if (!der || der.length < 59 || der.length > 128) return null;
  try {
    return await crypto.subtle.importKey(
      'spki',
      der,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
  } catch {
    return null;
  }
}

/** Verifies a base64url raw (r || s, 64 bytes) ECDSA P-256 / SHA-256 signature. */
export async function verifyDeviceProof(
  key: CryptoKey,
  message: string,
  proofBase64Url: string,
): Promise<boolean> {
  const signature = decodeBase64(proofBase64Url, true);
  if (!signature || signature.length !== 64) return false;
  try {
    return await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      signature,
      new TextEncoder().encode(message),
    );
  } catch {
    return false;
  }
}

/**
 * The key the client presents, when its proof over [message] verifies with it
 * (proof of possession); null otherwise. A client whose key store is broken
 * simply stays unbound instead of being locked out.
 */
export async function provenPresentedKey(
  publicKey: string | undefined,
  proof: string | undefined,
  message: string,
): Promise<string | null> {
  if (!publicKey || !proof) return null;
  const key = await importDevicePublicKey(publicKey);
  if (!key) return null;
  return (await verifyDeviceProof(key, message, proof)) ? publicKey : null;
}

/** The public key a (user, device) session is bound to, or null when unbound. */
export async function boundDeviceKey(
  env: Env,
  userId: string,
  deviceId: string,
): Promise<string | null> {
  await ensureDeviceKeysTable(env);
  const row = await env.DB.prepare(
    'SELECT public_key_spki FROM device_keys WHERE user_id = ?1 AND device_id = ?2',
  )
    .bind(userId, deviceId)
    .first<{ public_key_spki: string }>();
  return row?.public_key_spki ?? null;
}
