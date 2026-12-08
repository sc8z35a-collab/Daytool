import { Env, HttpError, jsonResponse } from '../env.js';
import {
  issueAttestationChallenge,
  verifyAndConsumeAttestationChallenge,
  verifyAndroidKeyAttestation,
} from '../auth/attestation.js';
import {
  buildBumpSessionEpochStatement,
  buildConditionalUpsertDeviceSessionStatement,
  buildUpsertDeviceSessionStatement,
  constantTimeStringEqual,
  consumeSingleUseToken,
  ensureSecuaZ2Tables,
  getDeviceSession,
  spkiBase64ToJkt,
  verifyDpopProof,
} from '../auth/dpop.js';
import { verifyGoogleIdToken } from '../auth/google_jwks.js';
import {
  generateOpaqueRefreshToken,
  sha256Hex,
  signAccessToken,
} from '../auth/jwt.js';
import {
  authenticateRequest,
  validateRequestFreshnessHeaders,
  verifyRequestFreshnessHeaders,
} from '../auth/middleware.js';
import { verifyPlayIntegrityToken } from '../auth/play_integrity.js';
import {
  boundDeviceKey,
  ensureDeviceKeysTable,
  importDevicePublicKey,
  provenPresentedKey,
  refreshProofMessage,
  signInProofMessage,
  verifyDeviceProof,
} from '../auth/device_binding.js';
import {
  parseJsonBody,
  validateAuthChallengeRequest,
  validateGoogleAuthRequest,
  validateLogoutAuthRequest,
  validateRefreshAuthRequest,
} from '../validation/schemas.js';

const DEFAULT_ACCESS_TTL_SECONDS = 900; // 15 minutes (Secua Z2 L17)
const MAX_ACCESS_TTL_SECONDS = 24 * 60 * 60; // 24 hours
const DEFAULT_REFRESH_TTL_SECONDS = 90 * 24 * 60 * 60; // 90 days
const MAX_REFRESH_TTL_SECONDS = 365 * 24 * 60 * 60; // 365 days
// Must exceed MAX_INTEGRITY_AGE_MS (5m) + MAX_INTEGRITY_FUTURE_SKEW_MS (1m)
const PLAY_INTEGRITY_REPLAY_TTL_MS = 7 * 60 * 1000;

async function revokeDeviceSessionAtomically(
  env: Env,
  userId: string,
  deviceId: string,
  nowMs: number,
): Promise<void> {
  await ensureSecuaZ2Tables(env);
  await env.DB.batch([
    env.DB.prepare(
      `UPDATE refresh_tokens
       SET revoked_at = ?1
       WHERE user_id = ?2 AND device_id = ?3 AND revoked_at IS NULL`,
    ).bind(nowMs, userId, deviceId),
    buildBumpSessionEpochStatement(env, userId, deviceId, nowMs),
  ]);
}

function parseAllowedList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parseTtl(raw: string | undefined, fallback: number, maxSeconds: number): number {
  if (!raw) return fallback;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return fallback;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1) return fallback;
  return Math.min(parsed, maxSeconds);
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

/** Secua Z2 L18: issues a short-lived HMAC-signed challenge for Key Attestation & Play Integrity. */
export async function handleAuthChallenge(request: Request, env: Env): Promise<Response> {
  const nowMs = Date.now();
  validateRequestFreshnessHeaders(request, nowMs);
  const body = validateAuthChallengeRequest(await parseJsonBody(request));
  await verifyRequestFreshnessHeaders(request, env, nowMs, `challenge:${body.deviceId}`);
  const issued = await issueAttestationChallenge(body.deviceId, env.JWT_SECRET);
  return jsonResponse(issued);
}

export async function handleGoogleAuth(
  request: Request,
  env: Env,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  const nowMs = Date.now();
  validateRequestFreshnessHeaders(request, nowMs);
  const body = validateGoogleAuthRequest(await parseJsonBody(request));
  const allowedClientIds = parseAllowedList(env.GOOGLE_CLIENT_IDS);
  const claims = await verifyGoogleIdToken(body.idToken, {
    allowedClientIds,
    jwksUrl: env.GOOGLE_JWKS_URL,
    fetcher,
  });
  await verifyRequestFreshnessHeaders(request, env, nowMs, `google:${claims.sub}:${body.deviceId}`);

  // Look up existing user without mutating `users` until all device, DPoP,
  // attestation, and Play Integrity checks succeed.
  await ensureDeviceKeysTable(env);
  const existingUser = await env.DB.prepare('SELECT id FROM users WHERE google_sub = ?1')
    .bind(claims.sub)
    .first<{ id: string }>();
  const existingBoundKey = existingUser
    ? await boundDeviceKey(env, existingUser.id, body.deviceId)
    : null;

  // TEPPEKI L17: verify device key possession & optional RFC 9449 DPoP proof.
  const deviceKey = await provenPresentedKey(
    body.devicePublicKey,
    body.deviceProof,
    signInProofMessage(body.deviceId, await sha256Hex(body.idToken)),
  );
  if (existingBoundKey !== null && deviceKey === null && !body.allowUnbind) {
    throw new HttpError(
      403,
      'DEVICE_BINDING_DOWNGRADE_DENIED',
      'This device is already bound to a hardware key; signing in without a valid device proof is refused.',
    );
  }

  const deviceKeyJkt = deviceKey ? await spkiBase64ToJkt(deviceKey) : null;
  if (deviceKey !== null && deviceKeyJkt === null) {
    throw new HttpError(
      401,
      'DPOP_KEY_MISMATCH',
      'Unable to derive JWK thumbprint for bound device key.',
    );
  }
  const dpopHeader = request.headers.get('dpop');
  let dpopJkt: string | undefined;
  if (dpopHeader !== null) {
    const verifiedDpop = await verifyDpopProof(dpopHeader, {
      method: request.method,
      url: request.url,
      env,
      expectedJkt: deviceKeyJkt ?? undefined,
    });
    dpopJkt = verifiedDpop.jkt;
  } else if (env.REQUIRE_DPOP === 'true') {
    throw new HttpError(401, 'DPOP_REQUIRED', 'Server policy requires a DPoP proof at sign-in.');
  }

  // TEPPEKI L18: server-side Android Key Attestation & optional Play Integrity verification.
  let attestationVerified = false;
  let challengeConsumed = false;
  let trustTier = 'tier_b';
  if (body.attestationChain && body.attestationChain.length > 0) {
    if (!body.attestationChallenge) {
      throw new HttpError(
        400,
        'ATTESTATION_CHALLENGE_REQUIRED',
        'attestationChallenge is required when attestationChain is provided.',
      );
    }
    if (!deviceKey) {
      throw new HttpError(
        400,
        'ATTESTATION_KEY_BINDING_REQUIRED',
        'Hardware key attestation requires a proven devicePublicKey and deviceProof.',
      );
    }
    await verifyAndConsumeAttestationChallenge(body.attestationChallenge, body.deviceId, env);
    challengeConsumed = true;
    await verifyAndroidKeyAttestation({
      chainBase64: body.attestationChain,
      expectedChallenge: body.attestationChallenge,
      expectedLeafSpkiBase64: deviceKey,
      expectedPackageName: env.EXPECTED_ANDROID_PACKAGE?.trim() || undefined,
      expectedSigningDigests: parseAllowedList(env.EXPECTED_SIGNING_SHA256),
      fetcher,
      revocationUrl: env.ATTESTATION_REVOCATION_URL,
    });
    attestationVerified = true;
  } else if (env.REQUIRE_ATTESTATION === 'true') {
    throw new HttpError(
      401,
      'ATTESTATION_REQUIRED',
      'Server policy requires hardware Key Attestation at sign-in.',
    );
  }

  if (body.playIntegrityToken && env.PLAY_INTEGRITY_ACCESS_TOKEN) {
    const expectedPkg = env.EXPECTED_ANDROID_PACKAGE?.trim() || 'io.github.sc8z35a.daytool';
    if (body.attestationChallenge && !challengeConsumed) {
      await verifyAndConsumeAttestationChallenge(body.attestationChallenge, body.deviceId, env);
      challengeConsumed = true;
    }
    const expectedHash = body.attestationChallenge ?? (await sha256Hex(`${body.deviceId}:${body.idToken}`));
    const pi = await verifyPlayIntegrityToken({
      integrityToken: body.playIntegrityToken,
      expectedPackageName: expectedPkg,
      expectedRequestHash: expectedHash,
      accessToken: env.PLAY_INTEGRITY_ACCESS_TOKEN,
      expectedSigningDigests: parseAllowedList(env.EXPECTED_SIGNING_SHA256),
      fetcher,
    });
    const piTokenHash = await sha256Hex(body.playIntegrityToken);
    const piFresh = await consumeSingleUseToken(
      env,
      'play_integrity',
      piTokenHash,
      PLAY_INTEGRITY_REPLAY_TTL_MS,
      nowMs,
    );
    if (!piFresh) {
      throw new HttpError(401, 'PLAY_INTEGRITY_REPLAY', 'Play Integrity token has already been used.');
    }
    if (pi.strongIntegrity && pi.appRecognized) {
      trustTier = 'tier_a';
    }
  }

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

  const accessTtl = parseTtl(
    env.ACCESS_TOKEN_TTL_SECONDS,
    DEFAULT_ACCESS_TTL_SECONDS,
    MAX_ACCESS_TTL_SECONDS,
  );
  const refreshTtl = parseTtl(
    env.REFRESH_TOKEN_TTL_SECONDS,
    DEFAULT_REFRESH_TTL_SECONDS,
    MAX_REFRESH_TTL_SECONDS,
  );

  const refreshToken = generateOpaqueRefreshToken();
  const refreshHash = await sha256Hex(refreshToken);
  const refreshExpiresAt = nowMs + refreshTtl * 1000;

  // Advance session epoch, revoke previous active tokens for the same user+device,
  // insert the fresh refresh token, and update the device binding atomically.
  await ensureSecuaZ2Tables(env);
  const authStatements: D1PreparedStatement[] = [
    buildUpsertDeviceSessionStatement(env, {
      userId,
      deviceId: body.deviceId,
      jkt: dpopJkt ?? null,
      trustTier,
      attestationVerifiedAt: attestationVerified ? nowMs : null,
      nowMs,
      advanceEpoch: true,
    }),
    env.DB.prepare(
      `UPDATE refresh_tokens
       SET revoked_at = ?1
       WHERE user_id = ?2 AND device_id = ?3 AND revoked_at IS NULL`,
    ).bind(nowMs, userId, body.deviceId),
    env.DB.prepare(
      `INSERT INTO refresh_tokens (token_hash, user_id, device_id, expires_at, revoked_at, created_at)
       VALUES (?1, ?2, ?3, ?4, NULL, ?5)`,
    ).bind(refreshHash, userId, body.deviceId, refreshExpiresAt, nowMs),
  ];
  if (deviceKey) {
    authStatements.push(
      env.DB.prepare(
        `INSERT INTO device_keys (user_id, device_id, public_key_spki, created_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(user_id, device_id) DO UPDATE SET
           public_key_spki = excluded.public_key_spki,
           created_at = excluded.created_at`,
      ).bind(userId, body.deviceId, deviceKey, nowMs),
    );
  } else if (existingBoundKey !== null && body.allowUnbind) {
    authStatements.push(
      env.DB.prepare('DELETE FROM device_keys WHERE user_id = ?1 AND device_id = ?2').bind(
        userId,
        body.deviceId,
      ),
    );
  }
  const [sessionResult] = await env.DB.batch(authStatements);
  const sessionRow = (sessionResult?.results?.[0] ?? undefined) as
    | { session_epoch?: number }
    | undefined;
  const sessionEpoch = sessionRow?.session_epoch;
  if (typeof sessionEpoch !== 'number' || !Number.isSafeInteger(sessionEpoch) || sessionEpoch < 1) {
    throw new HttpError(500, 'SESSION_UPSERT_FAILED', 'Unable to establish device session epoch.');
  }

  const { token: accessToken, expiresAtMs: accessExpiresAt } = await signAccessToken(
    {
      userId,
      deviceId: body.deviceId,
      email: claims.email,
      ttlSeconds: accessTtl,
      epoch: sessionEpoch,
      jkt: dpopJkt,
    },
    env.JWT_SECRET,
  );

  return jsonResponse({
    accessToken,
    accessExpiresAt,
    refreshToken,
    refreshExpiresAt,
    deviceBound: deviceKey !== null,
    dpopBound: dpopJkt !== undefined,
    attestationVerified,
    trustTier,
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
  const nowMs = Date.now();
  validateRequestFreshnessHeaders(request, nowMs);
  const body = validateRefreshAuthRequest(await parseJsonBody(request));
  const tokenHash = await sha256Hex(body.refreshToken);

  const row = await env.DB.prepare(
    `SELECT token_hash, user_id, device_id, expires_at, revoked_at
     FROM refresh_tokens
     WHERE token_hash = ?1`,
  )
    .bind(tokenHash)
    .first<RefreshTokenRow>();

  if (!row) {
    throw new HttpError(401, 'REFRESH_TOKEN_INVALID', 'Refresh token is invalid.');
  }
  if (row.device_id !== body.deviceId) {
    // Cross-device refresh token presentation indicates token theft; revoke active device sessions atomically.
    if (row.revoked_at === null && row.expires_at > nowMs) {
      await revokeDeviceSessionAtomically(env, row.user_id, row.device_id, nowMs);
    }
    throw new HttpError(401, 'REFRESH_TOKEN_INVALID', 'Refresh token is invalid.');
  }
  if (row.revoked_at !== null) {
    // RFC 9700 Refresh Token Reuse Detection + L20 instant Access Token revocation.
    // Only revoke active sessions when the replayed revoked token has not already expired
    // so ancient expired tokens cannot permanently DoS future sessions.
    if (row.expires_at > nowMs) {
      await revokeDeviceSessionAtomically(env, row.user_id, row.device_id, nowMs);
    }
    throw new HttpError(
      401,
      'REFRESH_TOKEN_REVOKED',
      'Refresh token has been revoked (all active device sessions invalidated for security).',
    );
  }
  if (row.expires_at <= nowMs) {
    throw new HttpError(401, 'REFRESH_TOKEN_EXPIRED', 'Refresh token has expired.');
  }
  await verifyRequestFreshnessHeaders(request, env, nowMs, `refresh:${row.user_id}:${row.device_id}`);

  // TEPPEKI L17: a bound session is only refreshed with a signature from its device
  // key. A missing or wrong proof immediately revokes refresh AND active access tokens.
  const proofMessage = refreshProofMessage(body.deviceId, tokenHash);
  const boundKey = await boundDeviceKey(env, row.user_id, row.device_id);
  const allowLegacyBinding = env.ALLOW_LEGACY_REFRESH_BINDING === 'true';
  let newDeviceKey: string | null = null;
  if (boundKey !== null) {
    const key = await importDevicePublicKey(boundKey);
    const proven =
      key !== null &&
      body.deviceProof !== undefined &&
      (await verifyDeviceProof(key, proofMessage, body.deviceProof));
    if (!proven) {
      await revokeDeviceSessionAtomically(env, row.user_id, row.device_id, nowMs);
      throw new HttpError(
        401,
        'DEVICE_PROOF_INVALID',
        'This session is bound to its device key and the proof is missing or wrong (device sessions revoked).',
      );
    }
  } else if (allowLegacyBinding) {
    newDeviceKey = await provenPresentedKey(body.devicePublicKey, body.deviceProof, proofMessage);
  }

  const existingSession = await getDeviceSession(env, row.user_id, body.deviceId);
  const effectiveSpki = boundKey ?? newDeviceKey;
  const spkiJkt = effectiveSpki ? await spkiBase64ToJkt(effectiveSpki) : null;
  if (effectiveSpki !== null && spkiJkt === null) {
    throw new HttpError(
      401,
      'DPOP_KEY_MISMATCH',
      'Unable to derive JWK thumbprint for bound device key.',
    );
  }
  if (
    spkiJkt !== null &&
    existingSession?.jkt != null &&
    !constantTimeStringEqual(spkiJkt, existingSession.jkt)
  ) {
    throw new HttpError(
      401,
      'DPOP_KEY_MISMATCH',
      'Bound device key thumbprint conflicts with active DPoP session thumbprint.',
    );
  }
  const expectedJkt = spkiJkt ?? existingSession?.jkt ?? null;
  const dpopHeader = request.headers.get('dpop');
  let dpopJkt: string | undefined;
  if (expectedJkt !== null) {
    if (dpopHeader !== null) {
      const verifiedDpop = await verifyDpopProof(dpopHeader, {
        method: request.method,
        url: request.url,
        env,
        expectedJkt,
      });
      dpopJkt = verifiedDpop.jkt;
    } else if (env.REQUIRE_DPOP === 'true' || existingSession?.jkt != null) {
      throw new HttpError(401, 'DPOP_REQUIRED', 'Server policy requires a DPoP proof on refresh.');
    }
  } else if (env.REQUIRE_DPOP === 'true' && !allowLegacyBinding) {
    throw new HttpError(
      401,
      'DPOP_REQUIRED',
      'Unbound sessions cannot be upgraded via refresh when REQUIRE_DPOP is enabled; please sign in again.',
    );
  } else if (dpopHeader !== null) {
    // Verify proof integrity if sent, but refuse to silently bind an arbitrary DPoP key onto
    // an unbound refresh session unless explicit legacy migration is enabled.
    const verifiedDpop = await verifyDpopProof(dpopHeader, {
      method: request.method,
      url: request.url,
      env,
      expectedJkt: undefined,
    });
    if (allowLegacyBinding) {
      dpopJkt = verifiedDpop.jkt;
    }
  }

  const user = await env.DB.prepare(
    'SELECT id, email, display_name, avatar_url FROM users WHERE id = ?1',
  )
    .bind(row.user_id)
    .first<Omit<UserRow, 'google_sub'>>();

  if (!user) {
    throw new HttpError(401, 'USER_NOT_FOUND', 'User associated with token no longer exists.');
  }

  const accessTtl = parseTtl(
    env.ACCESS_TOKEN_TTL_SECONDS,
    DEFAULT_ACCESS_TTL_SECONDS,
    MAX_ACCESS_TTL_SECONDS,
  );
  const refreshTtl = parseTtl(
    env.REFRESH_TOKEN_TTL_SECONDS,
    DEFAULT_REFRESH_TTL_SECONDS,
    MAX_REFRESH_TTL_SECONDS,
  );

  // Rotate refresh token and upsert device_sessions atomically in a single D1 transaction
  const nextRefreshToken = generateOpaqueRefreshToken();
  const nextRefreshHash = await sha256Hex(nextRefreshToken);
  const nextRefreshExpiresAt = nowMs + refreshTtl * 1000;

  await ensureSecuaZ2Tables(env);
  const rotation: D1PreparedStatement[] = [
    env.DB.prepare(
      'UPDATE refresh_tokens SET revoked_at = ?1 WHERE token_hash = ?2 AND revoked_at IS NULL AND expires_at > ?1',
    ).bind(nowMs, tokenHash),
    env.DB.prepare(
      `INSERT INTO refresh_tokens (token_hash, user_id, device_id, expires_at, revoked_at, created_at)
       SELECT ?1, ?2, ?3, ?4, NULL, ?5 WHERE changes() = 1`,
    ).bind(nextRefreshHash, user.id, body.deviceId, nextRefreshExpiresAt, nowMs),
  ];
  if (newDeviceKey !== null) {
    rotation.push(
      env.DB.prepare(
        `INSERT OR IGNORE INTO device_keys (user_id, device_id, public_key_spki, created_at)
         SELECT ?1, ?2, ?3, ?4 WHERE changes() = 1`,
      ).bind(user.id, body.deviceId, newDeviceKey, nowMs),
    );
  }
  rotation.push(
    buildConditionalUpsertDeviceSessionStatement(env, {
      userId: user.id,
      deviceId: body.deviceId,
      jkt: dpopJkt ?? existingSession?.jkt ?? null,
      trustTier: existingSession?.trustTier ?? 'tier_b',
      nowMs,
      requiredActiveRefreshHash: nextRefreshHash,
    }),
  );

  const rotationResults = await env.DB.batch(rotation);
  const insertResult = rotationResults[1];
  if ((insertResult?.meta.changes ?? 0) !== 1) {
    await revokeDeviceSessionAtomically(env, row.user_id, row.device_id, nowMs);
    throw new HttpError(
      401,
      'REFRESH_TOKEN_REVOKED',
      'Refresh token was already used (all active device sessions invalidated for security).',
    );
  }

  const sessionResult = rotationResults[rotationResults.length - 1];
  const sessionRow = (sessionResult?.results?.[0] ?? undefined) as
    | { session_epoch?: number }
    | undefined;
  const sessionEpoch = sessionRow?.session_epoch;
  if (typeof sessionEpoch !== 'number' || !Number.isSafeInteger(sessionEpoch) || sessionEpoch < 1) {
    throw new HttpError(500, 'SESSION_UPSERT_FAILED', 'Unable to establish device session epoch.');
  }

  const { token: accessToken, expiresAtMs: accessExpiresAt } = await signAccessToken(
    {
      userId: user.id,
      deviceId: body.deviceId,
      email: user.email,
      ttlSeconds: accessTtl,
      epoch: sessionEpoch,
      jkt: dpopJkt,
    },
    env.JWT_SECRET,
  );

  return jsonResponse({
    accessToken,
    accessExpiresAt,
    refreshToken: nextRefreshToken,
    refreshExpiresAt: nextRefreshExpiresAt,
    deviceBound: boundKey !== null || newDeviceKey !== null,
    dpopBound: dpopJkt !== undefined,
    trustTier: existingSession?.trustTier ?? 'tier_b',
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
  const nowMs = Date.now();
  // Validate freshness headers syntax/skew first without consuming the nonce twice;
  // each branch consumes the nonce exactly once after authenticating the token.
  validateRequestFreshnessHeaders(request, nowMs);
  const body = validateLogoutAuthRequest(await parseJsonBody(request));

  if (body.refreshToken) {
    const tokenHash = await sha256Hex(body.refreshToken);
    const activeToken = await env.DB.prepare(
      `SELECT user_id, device_id
       FROM refresh_tokens
       WHERE token_hash = ?1
         AND revoked_at IS NULL
         AND expires_at > ?2
         AND (?3 IS NULL OR device_id = ?3)`,
    )
      .bind(tokenHash, nowMs, body.deviceId ?? null)
      .first<{ user_id: string; device_id: string }>();
    if (activeToken) {
      await verifyRequestFreshnessHeaders(
        request,
        env,
        nowMs,
        `logout:${activeToken.user_id}:${activeToken.device_id}`,
      );
      await ensureSecuaZ2Tables(env);
      // Atomically bump session_epoch and revoke all active refresh tokens for this device
      // in a single D1 batch guarded by the presented token still being active.
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO device_sessions (user_id, device_id, session_epoch, jkt, trust_tier, attestation_verified_at, updated_at)
           SELECT user_id, device_id, 2, NULL, 'tier_b', NULL, ?1
           FROM refresh_tokens
           WHERE token_hash = ?2
             AND revoked_at IS NULL
             AND expires_at > ?1
             AND (?3 IS NULL OR device_id = ?3)
           ON CONFLICT(user_id, device_id) DO UPDATE SET
             session_epoch = device_sessions.session_epoch + 1,
             updated_at = excluded.updated_at`,
        ).bind(nowMs, tokenHash, body.deviceId ?? null),
        env.DB.prepare(
          `UPDATE refresh_tokens
           SET revoked_at = ?1
           WHERE revoked_at IS NULL
             AND (user_id, device_id) IN (
               SELECT user_id, device_id
               FROM refresh_tokens
               WHERE token_hash = ?2
                 AND revoked_at IS NULL
                 AND expires_at > ?1
                 AND (?3 IS NULL OR device_id = ?3)
             )`,
        ).bind(nowMs, tokenHash, body.deviceId ?? null),
      ]);
    }
    return jsonResponse({ ok: true });
  }

  // Revoking every token of a device needs a valid access token (consumes nonce once inside authenticateRequest).
  const auth = await authenticateRequest(request, env);
  const targetDeviceId = body.deviceId ?? auth.deviceId;
  await revokeDeviceSessionAtomically(env, auth.userId, targetDeviceId, nowMs);

  return jsonResponse({ ok: true });
}
