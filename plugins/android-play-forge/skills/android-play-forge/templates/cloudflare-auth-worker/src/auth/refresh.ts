import { HttpError } from '../env.js';
import type { Storage } from '../adapters/storage.js';
import { randomToken, sha256Hex } from '../util/encoding.js';

/**
 * Refresh Token Rotation with reuse detection (token families).
 * Every refresh returns a brand-new token; presenting an already-used token means it was
 * stolen or replayed, so the whole family is revoked immediately.
 */
export interface IssuedRefreshToken {
  token: string;
  expiresAt: number;
  familyId: string;
}

export async function issueRefreshToken(
  storage: Storage,
  params: { userId: string; deviceId: string; ttlSeconds: number; now: number; familyId?: string },
): Promise<IssuedRefreshToken> {
  if (!params.userId || !params.deviceId || !Number.isFinite(params.ttlSeconds) || params.ttlSeconds <= 0) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Invalid refresh token issuance parameters.');
  }
  const token = randomToken(32);
  const familyId = params.familyId ?? crypto.randomUUID();
  const expiresAt = params.now + params.ttlSeconds;
  await storage.insertRefreshToken({
    tokenHash: await sha256Hex(token),
    userId: params.userId,
    deviceId: params.deviceId,
    familyId,
    expiresAt,
    usedAt: null,
    replacedBy: null,
    revokedAt: null,
    revokeReason: null,
    createdAt: params.now,
  });
  return { token, expiresAt, familyId };
}

export interface RotationResult {
  userId: string;
  deviceId: string;
  next: IssuedRefreshToken;
}

export async function rotateRefreshToken(
  storage: Storage,
  presented: string,
  params: { ttlSeconds: number; now: number; onReuse?: (familyId: string, userId: string) => Promise<void> | void },
): Promise<RotationResult> {
  if (typeof presented !== 'string' || presented.length < 20 || presented.length > 200) {
    throw new HttpError(401, 'INVALID_REFRESH_TOKEN', 'Malformed refresh token.');
  }
  if (!Number.isFinite(params.ttlSeconds) || params.ttlSeconds <= 0) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Refresh token TTL must be positive.');
  }
  const hash = await sha256Hex(presented);
  const record = await storage.getRefreshToken(hash);
  if (!record) throw new HttpError(401, 'INVALID_REFRESH_TOKEN', 'Unknown refresh token.');

  if (record.revokedAt !== null) throw new HttpError(401, 'REFRESH_TOKEN_REVOKED', 'Session was revoked. Please sign in again.');
  if (record.usedAt !== null) {
    await storage.revokeFamily(record.familyId, 'reuse_detected', params.now);
    await params.onReuse?.(record.familyId, record.userId);
    throw new HttpError(401, 'REFRESH_TOKEN_REUSED', 'Refresh token reuse detected. All sessions of this login were revoked.');
  }
  if (record.expiresAt <= params.now) throw new HttpError(401, 'REFRESH_TOKEN_EXPIRED', 'Refresh token expired.');

  const nextToken = randomToken(32);
  const nextHash = await sha256Hex(nextToken);
  const claimed = await storage.markRefreshTokenUsed(hash, nextHash, params.now);
  if (!claimed) {
    // Lost a race with a concurrent refresh of the same token → treat as reuse.
    await storage.revokeFamily(record.familyId, 'concurrent_reuse', params.now);
    await params.onReuse?.(record.familyId, record.userId);
    throw new HttpError(401, 'REFRESH_TOKEN_REUSED', 'Refresh token reuse detected.');
  }

  const expiresAt = params.now + params.ttlSeconds;
  await storage.insertRefreshToken({
    tokenHash: nextHash,
    userId: record.userId,
    deviceId: record.deviceId,
    familyId: record.familyId,
    expiresAt,
    usedAt: null,
    replacedBy: null,
    revokedAt: null,
    revokeReason: null,
    createdAt: params.now,
  });
  return { userId: record.userId, deviceId: record.deviceId, next: { token: nextToken, expiresAt, familyId: record.familyId } };
}

export async function revokeRefreshToken(storage: Storage, presented: string, now: number): Promise<void> {
  if (typeof presented !== 'string' || presented.length < 20 || presented.length > 200) return;
  const record = await storage.getRefreshToken(await sha256Hex(presented));
  if (record) await storage.revokeFamily(record.familyId, 'logout', now);
}
