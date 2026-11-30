import { Env, HttpError, jsonResponse } from '../env.js';
import { verifyGoogleIdToken } from '../auth/google_jwks.js';
import {
  generateOpaqueRefreshToken,
  sha256Hex,
  signAccessToken,
} from '../auth/jwt.js';
import { authenticateRequest } from '../auth/middleware.js';
import {
  parseJsonBody,
  validateGoogleAuthRequest,
  validateLogoutAuthRequest,
  validateRefreshAuthRequest,
} from '../validation/schemas.js';

const DEFAULT_ACCESS_TTL_SECONDS = 3600; // 1 hour
const DEFAULT_REFRESH_TTL_SECONDS = 90 * 24 * 60 * 60; // 90 days

function parseAllowedClientIds(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parseTtl(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

interface UserRow {
  id: string;
  google_sub: string;
  email: string;
  display_name: string | null;
  avatar_url: string | null;
}

interface RefreshTokenRow {
  token_hash: string;
  user_id: string;
  device_id: string;
  expires_at: number;
  revoked_at: number | null;
}

export async function handleGoogleAuth(
  request: Request,
  env: Env,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  const body = validateGoogleAuthRequest(await parseJsonBody(request));
  const allowedClientIds = parseAllowedClientIds(env.GOOGLE_CLIENT_IDS);
  const claims = await verifyGoogleIdToken(body.idToken, {
    allowedClientIds,
    jwksUrl: env.GOOGLE_JWKS_URL,
    fetcher,
  });

  const nowMs = Date.now();
  // One atomic upsert keyed by the Google `sub`: a SELECT-then-INSERT let two
  // concurrent first logins both INSERT, and the loser failed on UNIQUE(google_sub).
  const upserted = await env.DB.prepare(
    `INSERT INTO users (id, google_sub, email, display_name, avatar_url, created_at, updated_at, last_login_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?6)
     ON CONFLICT(google_sub) DO UPDATE SET
       email = excluded.email,
       display_name = excluded.display_name,
       avatar_url = excluded.avatar_url,
       updated_at = excluded.updated_at,
       last_login_at = excluded.last_login_at
     RETURNING id`,
  )
    .bind(crypto.randomUUID(), claims.sub, claims.email, claims.name, claims.picture, nowMs)
    .first<{ id: string }>();
  if (!upserted) {
    throw new HttpError(500, 'USER_UPSERT_FAILED', 'Unable to create or update the user.');
  }
  const userId = upserted.id;

  const accessTtl = parseTtl(env.ACCESS_TOKEN_TTL_SECONDS, DEFAULT_ACCESS_TTL_SECONDS);
  const refreshTtl = parseTtl(env.REFRESH_TOKEN_TTL_SECONDS, DEFAULT_REFRESH_TTL_SECONDS);

  const { token: accessToken, expiresAtMs: accessExpiresAt } = await signAccessToken(
    {
      userId,
      deviceId: body.deviceId,
      email: claims.email,
      ttlSeconds: accessTtl,
    },
    env.JWT_SECRET,
  );

  const refreshToken = generateOpaqueRefreshToken();
  const refreshHash = await sha256Hex(refreshToken);
  const refreshExpiresAt = nowMs + refreshTtl * 1000;

  // Revoke previous active tokens for the same user+device and insert the fresh token atomically
  await env.DB.batch([
    env.DB.prepare(
      `UPDATE refresh_tokens
       SET revoked_at = ?1
       WHERE user_id = ?2 AND device_id = ?3 AND revoked_at IS NULL`,
    ).bind(nowMs, userId, body.deviceId),
    env.DB.prepare(
      `INSERT INTO refresh_tokens (token_hash, user_id, device_id, expires_at, revoked_at, created_at)
       VALUES (?1, ?2, ?3, ?4, NULL, ?5)`,
    ).bind(refreshHash, userId, body.deviceId, refreshExpiresAt, nowMs),
  ]);

  return jsonResponse({
    accessToken,
    accessExpiresAt,
    refreshToken,
    refreshExpiresAt,
    user: {
      id: userId,
      email: claims.email,
      displayName: claims.name,
      avatarUrl: claims.picture,
    },
  });
}

export async function handleRefreshAuth(
  request: Request,
  env: Env,
): Promise<Response> {
  const body = validateRefreshAuthRequest(await parseJsonBody(request));
  const tokenHash = await sha256Hex(body.refreshToken);
  const nowMs = Date.now();

  const row = await env.DB.prepare(
    `SELECT token_hash, user_id, device_id, expires_at, revoked_at
     FROM refresh_tokens
     WHERE token_hash = ?1`,
  )
    .bind(tokenHash)
    .first<RefreshTokenRow>();

  if (!row || row.device_id !== body.deviceId) {
    throw new HttpError(401, 'REFRESH_TOKEN_INVALID', 'Refresh token is invalid.');
  }
  if (row.revoked_at !== null) {
    // RFC 9700 Refresh Token Reuse Detection (Token Theft Mitigation):
    // Replay of an already-rotated token indicates potential theft -> revoke all active tokens for this user+device.
    await env.DB.prepare(
      `UPDATE refresh_tokens
       SET revoked_at = ?1
       WHERE user_id = ?2 AND device_id = ?3 AND revoked_at IS NULL`,
    )
      .bind(nowMs, row.user_id, row.device_id)
      .run();
    throw new HttpError(
      401,
      'REFRESH_TOKEN_REVOKED',
      'Refresh token has been revoked (all active device sessions invalidated for security).',
    );
  }
  if (row.expires_at <= nowMs) {
    throw new HttpError(401, 'REFRESH_TOKEN_EXPIRED', 'Refresh token has expired.');
  }

  const user = await env.DB.prepare(
    'SELECT id, email, display_name, avatar_url FROM users WHERE id = ?1',
  )
    .bind(row.user_id)
    .first<Omit<UserRow, 'google_sub'>>();

  if (!user) {
    throw new HttpError(401, 'USER_NOT_FOUND', 'User associated with token no longer exists.');
  }

  const accessTtl = parseTtl(env.ACCESS_TOKEN_TTL_SECONDS, DEFAULT_ACCESS_TTL_SECONDS);
  const refreshTtl = parseTtl(env.REFRESH_TOKEN_TTL_SECONDS, DEFAULT_REFRESH_TTL_SECONDS);

  const { token: accessToken, expiresAtMs: accessExpiresAt } = await signAccessToken(
    {
      userId: user.id,
      deviceId: body.deviceId,
      email: user.email,
      ttlSeconds: accessTtl,
    },
    env.JWT_SECRET,
  );

  // Rotate refresh token atomically
  const nextRefreshToken = generateOpaqueRefreshToken();
  const nextRefreshHash = await sha256Hex(nextRefreshToken);
  const nextRefreshExpiresAt = nowMs + refreshTtl * 1000;

  // Compare-and-swap rotation in one transaction: the successor is only inserted when
  // this request is the one that revoked the presented token (`changes() = 1`). Two
  // concurrent refreshes with the same token can therefore no longer both succeed and
  // leave two live refresh tokens behind.
  const [, insertResult] = await env.DB.batch([
    env.DB.prepare(
      'UPDATE refresh_tokens SET revoked_at = ?1 WHERE token_hash = ?2 AND revoked_at IS NULL',
    ).bind(nowMs, tokenHash),
    env.DB.prepare(
      `INSERT INTO refresh_tokens (token_hash, user_id, device_id, expires_at, revoked_at, created_at)
       SELECT ?1, ?2, ?3, ?4, NULL, ?5 WHERE changes() = 1`,
    ).bind(nextRefreshHash, user.id, body.deviceId, nextRefreshExpiresAt, nowMs),
  ]);
  if ((insertResult?.meta.changes ?? 0) !== 1) {
    // Lost a rotation race: indistinguishable from a replay, so apply reuse detection.
    await env.DB.prepare(
      `UPDATE refresh_tokens
       SET revoked_at = ?1
       WHERE user_id = ?2 AND device_id = ?3 AND revoked_at IS NULL`,
    )
      .bind(nowMs, row.user_id, row.device_id)
      .run();
    throw new HttpError(
      401,
      'REFRESH_TOKEN_REVOKED',
      'Refresh token was already used (all active device sessions invalidated for security).',
    );
  }

  return jsonResponse({
    accessToken,
    accessExpiresAt,
    refreshToken: nextRefreshToken,
    refreshExpiresAt: nextRefreshExpiresAt,
    user: {
      id: user.id,
      email: user.email,
      displayName: user.display_name,
      avatarUrl: user.avatar_url,
    },
  });
}

export async function handleLogout(
  request: Request,
  env: Env,
): Promise<Response> {
  const body = validateLogoutAuthRequest(await parseJsonBody(request));
  const nowMs = Date.now();

  if (body.refreshToken) {
    // Holding the refresh token is proof enough to revoke that one token, so a
    // sign-out still revokes it after the 1-hour access token has expired (before,
    // that 401 left the refresh token valid on the server for up to 90 days).
    const tokenHash = await sha256Hex(body.refreshToken);
    await env.DB.prepare(
      'UPDATE refresh_tokens SET revoked_at = ?1 WHERE token_hash = ?2 AND revoked_at IS NULL',
    )
      .bind(nowMs, tokenHash)
      .run();
    return jsonResponse({ ok: true });
  }

  // Revoking every token of a device needs a valid access token.
  const auth = await authenticateRequest(request, env);
  const targetDeviceId = body.deviceId ?? auth.deviceId;
  await env.DB.prepare(
    `UPDATE refresh_tokens
     SET revoked_at = ?1
     WHERE user_id = ?2 AND device_id = ?3 AND revoked_at IS NULL`,
  )
    .bind(nowMs, auth.userId, targetDeviceId)
    .run();

  return jsonResponse({ ok: true });
}
