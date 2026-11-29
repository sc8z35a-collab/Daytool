import { type Env, HttpError, intVar, jsonResponse, listVar, readJson } from '../env.js';
import type { Storage } from '../adapters/storage.js';
import type { Telemetry } from '../adapters/telemetry.js';
import { verifyGoogleIdToken } from '../auth/google_jwks.js';
import { signAccessToken, signingKeysFromEnv } from '../auth/jwt.js';
import { issueRefreshToken, revokeRefreshToken, rotateRefreshToken } from '../auth/refresh.js';
import { validatePublicJwk } from '../auth/dpop.js';
import { appendAudit } from '../security/audit_log.js';
import { decodeIntegrityToken, evaluateIntegrity, type RiskLevel } from '../security/integrity.js';
import { canonicalJson, sha256Base64Url } from '../util/encoding.js';

export interface Deps {
  env: Env;
  storage: Storage;
  telemetry: Telemetry;
  fetcher: typeof fetch;
  nowSeconds: () => number;
}

interface GoogleSignInBody {
  idToken: string;
  nonce: string;
  deviceId: string;
  devicePublicKey: JsonWebKey;
  integrityToken?: string;
}

const DEVICE_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;

/** requestHash the Android client must pass to the Play Integrity standard request at sign-in. */
export async function signInRequestHash(nonce: string, deviceId: string, devicePublicKey: JsonWebKey): Promise<string> {
  return sha256Base64Url(`signin|${nonce}|${deviceId}|${canonicalJson(validatePublicJwk(devicePublicKey))}`);
}

export async function handleGoogleSignIn(request: Request, deps: Deps): Promise<Response> {
  const { env, storage } = deps;
  const body = await readJson<GoogleSignInBody>(request);
  if (typeof body.idToken !== 'string' || typeof body.nonce !== 'string' || body.nonce.length < 16) {
    throw new HttpError(400, 'INVALID_REQUEST', 'idToken and nonce are required.');
  }
  if (typeof body.deviceId !== 'string' || !DEVICE_ID_RE.test(body.deviceId)) {
    throw new HttpError(400, 'INVALID_DEVICE_ID', 'deviceId must be 16-64 url-safe characters.');
  }
  const publicKey = validatePublicJwk(body.devicePublicKey);
  const now = deps.nowSeconds();

  const google = await verifyGoogleIdToken(body.idToken, {
    allowedClientIds: listVar(env.GOOGLE_CLIENT_IDS),
    expectedNonce: body.nonce,
    nowSeconds: now,
    fetcher: deps.fetcher,
    ...(env.GOOGLE_JWKS_URL ? { jwksUrl: env.GOOGLE_JWKS_URL } : {}),
  });

  // The nonce is single-use: replaying a captured sign-in request fails.
  if (!(await storage.consumeOnce(`signin-nonce:${body.nonce}`, now + 600, now))) {
    throw new HttpError(401, 'NONCE_REPLAY', 'Sign-in nonce was already used.');
  }

  let risk: RiskLevel = 'low';
  let reasons: string[] = [];
  if (env.PLAY_SERVICE_ACCOUNT_JSON) {
    if (!body.integrityToken) throw new HttpError(401, 'INTEGRITY_REQUIRED', 'Play Integrity token is required.');
    const payload = await decodeIntegrityToken(body.integrityToken, env.APP_PACKAGE_NAME, env.PLAY_SERVICE_ACCOUNT_JSON, deps.fetcher);
    const decision = evaluateIntegrity(payload, {
      packageName: env.APP_PACKAGE_NAME,
      expectedRequestHash: await signInRequestHash(body.nonce, body.deviceId, publicKey),
      allowedCertDigests: listVar(env.ALLOWED_CERT_SHA256),
      mode: env.INTEGRITY_MODE === 'sideload-test' ? 'sideload-test' : 'play',
      nowMs: now * 1000,
    });
    risk = decision.risk;
    reasons = decision.reasons;
    if (!decision.accepted) {
      await appendAudit(storage, { actor: `google:${google.sub}`, action: 'signin_rejected_integrity', detail: { reasons } });
      deps.telemetry.log('security', 'signin_rejected_integrity', { reasons });
      throw new HttpError(403, 'INTEGRITY_REJECTED', 'This app or device failed the integrity check.');
    }
  }

  const user = await storage.upsertUserByGoogleSub({
    googleSub: google.sub,
    email: google.email,
    displayName: google.name,
    now,
    newId: crypto.randomUUID(),
  });
  const existingDevice = await storage.getDevice(user.id, body.deviceId);
  if (existingDevice?.killed) throw new HttpError(403, 'DEVICE_BLOCKED', 'This device has been blocked.');
  await storage.upsertDevice({
    userId: user.id,
    deviceId: body.deviceId,
    publicKeyJwk: publicKey,
    riskLevel: risk,
    killed: false,
    createdAt: existingDevice?.createdAt ?? now,
    lastSeenAt: now,
  });

  const access = await signAccessToken(
    { iss: env.API_ISSUER || 'android-play-forge', sub: user.id, did: body.deviceId, ttlSeconds: intVar(env.ACCESS_TOKEN_TTL_SECONDS, 900), nowSeconds: now },
    signingKeysFromEnv(env),
  );
  const refresh = await issueRefreshToken(storage, { userId: user.id, deviceId: body.deviceId, ttlSeconds: intVar(env.REFRESH_TOKEN_TTL_SECONDS, 2_592_000), now });
  await appendAudit(storage, { actor: user.id, action: 'signin', detail: { deviceId: body.deviceId, risk, reasons } });

  return jsonResponse({
    user: { id: user.id, email: user.email, displayName: user.displayName },
    accessToken: access.token,
    accessTokenExpiresAt: access.expiresAt,
    refreshToken: refresh.token,
    refreshTokenExpiresAt: refresh.expiresAt,
    risk,
  });
}

export async function handleRefresh(request: Request, deps: Deps): Promise<Response> {
  const { env, storage } = deps;
  const body = await readJson<{ refreshToken?: string }>(request);
  const now = deps.nowSeconds();
  const rotated = await rotateRefreshToken(storage, body.refreshToken ?? '', {
    ttlSeconds: intVar(env.REFRESH_TOKEN_TTL_SECONDS, 2_592_000),
    now,
    onReuse: async (familyId, userId) => {
      await appendAudit(storage, { actor: userId, action: 'refresh_reuse_detected', detail: { familyId } });
      deps.telemetry.log('security', 'refresh_reuse_detected', { familyId });
    },
  });
  const device = await storage.getDevice(rotated.userId, rotated.deviceId);
  if (!device || device.killed) throw new HttpError(403, 'DEVICE_BLOCKED', 'This device has been blocked.');

  const access = await signAccessToken(
    { iss: env.API_ISSUER || 'android-play-forge', sub: rotated.userId, did: rotated.deviceId, ttlSeconds: intVar(env.ACCESS_TOKEN_TTL_SECONDS, 900), nowSeconds: now },
    signingKeysFromEnv(env),
  );
  return jsonResponse({
    accessToken: access.token,
    accessTokenExpiresAt: access.expiresAt,
    refreshToken: rotated.next.token,
    refreshTokenExpiresAt: rotated.next.expiresAt,
  });
}

export async function handleLogout(request: Request, deps: Deps): Promise<Response> {
  const body = await readJson<{ refreshToken?: string }>(request);
  if (body.refreshToken) await revokeRefreshToken(deps.storage, body.refreshToken, deps.nowSeconds());
  return jsonResponse({ ok: true });
}
