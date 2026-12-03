import { AuthContext, Env, HttpError } from '../env.js';
import {
  consumeSingleUseToken,
  getDeviceSession,
  verifyDpopProof,
} from './dpop.js';
import { verifyAccessToken } from './jwt.js';

const REQUEST_TIMESTAMP_MAX_SKEW_MS = 60_000;
const REQUEST_NONCE_TTL_MS = 3 * 60 * 1000;

/**
 * L19 replay defense: when `x-daytool-timestamp` / `x-daytool-nonce` headers are sent
 * by the app, verify clock skew (±60s) and reject replayed nonces.
 */
export async function verifyRequestFreshnessHeaders(
  request: Request,
  env: Env,
  nowMs: number = Date.now(),
): Promise<void> {
  const rawTs = request.headers.get('x-daytool-timestamp')?.trim();
  const nonce = request.headers.get('x-daytool-nonce')?.trim();
  if (nonce && !rawTs) {
    throw new HttpError(
      400,
      'INVALID_TIMESTAMP',
      'x-daytool-timestamp is required when x-daytool-nonce is provided.',
    );
  }
  if (rawTs) {
    if (!/^\d+$/.test(rawTs)) {
      throw new HttpError(400, 'INVALID_TIMESTAMP', 'x-daytool-timestamp must be a positive integer.');
    }
    const parsed = Number(rawTs);
    if (!Number.isSafeInteger(parsed) || parsed <= 0) {
      throw new HttpError(400, 'INVALID_TIMESTAMP', 'x-daytool-timestamp must be a positive integer.');
    }
    const tsMs = parsed > 1_000_000_000_000 ? parsed : parsed * 1000;
    if (Math.abs(nowMs - tsMs) > REQUEST_TIMESTAMP_MAX_SKEW_MS) {
      throw new HttpError(
        401,
        'REQUEST_TIMESTAMP_EXPIRED',
        'Request timestamp is outside the allowed 60-second skew window.',
      );
    }
    if (nonce) {
      if (nonce.length > 128 || /[\x00-\x1f\x7f]/.test(nonce)) {
        throw new HttpError(400, 'INVALID_NONCE', 'x-daytool-nonce is invalid or exceeds max length.');
      }
      const fresh = await consumeSingleUseToken(env, 'hdr_nonce', nonce, REQUEST_NONCE_TTL_MS, nowMs);
      if (!fresh) {
        throw new HttpError(401, 'REQUEST_NONCE_REPLAY', 'Request nonce has already been used.');
      }
    }
  }
}

export async function authenticateRequest(
  request: Request,
  env: Env,
): Promise<AuthContext> {
  await verifyRequestFreshnessHeaders(request, env);

  const authHeader = request.headers.get('authorization');
  if (!authHeader) {
    throw new HttpError(401, 'MISSING_AUTHORIZATION', 'Authorization header is required.');
  }
  const trimmedAuth = authHeader.trim();
  if (trimmedAuth.length > 8300) {
    throw new HttpError(401, 'INVALID_AUTHORIZATION', 'Authorization header exceeds max length.');
  }
  const match = /^(Bearer|DPoP)\s+(\S+)$/i.exec(trimmedAuth);
  if (!match?.[1] || !match[2]) {
    throw new HttpError(401, 'INVALID_AUTHORIZATION', 'Expected Bearer or DPoP token.');
  }
  const scheme = match[1].toLowerCase();
  const rawToken = match[2];

  const payload = await verifyAccessToken(rawToken, env.JWT_SECRET);

  // L20 Instant Access Token Revocation via monotonic session_epoch
  const session = await getDeviceSession(env, payload.sub, payload.deviceId);
  if (session !== null) {
    const tokenEpoch = payload.epoch ?? 1;
    if (tokenEpoch !== session.sessionEpoch) {
      throw new HttpError(
        401,
        'ACCESS_TOKEN_REVOKED',
        'Access token has been invalidated by a newer sign-in, logout, or security revocation.',
      );
    }
  }

  // L17 RFC 9449 DPoP sender-constrained token enforcement
  const boundJkt = payload.cnf?.jkt;
  if (boundJkt !== undefined && session?.jkt != null && boundJkt !== session.jkt) {
    throw new HttpError(
      401,
      'DPOP_KEY_MISMATCH',
      'Access token DPoP thumbprint does not match active device session.',
    );
  }
  const requiredJkt = boundJkt ?? session?.jkt ?? undefined;
  const dpopHeader = request.headers.get('dpop');
  let dpopVerified = false;

  if (requiredJkt) {
    if (scheme !== 'dpop' || !dpopHeader) {
      throw new HttpError(
        401,
        'DPOP_REQUIRED',
        'This access token is sender-constrained and requires a valid DPoP scheme and proof header.',
      );
    }
    await verifyDpopProof(dpopHeader, {
      method: request.method,
      url: request.url,
      env,
      expectedAccessToken: rawToken,
      expectedJkt: requiredJkt,
    });
    dpopVerified = true;
  } else if (env.REQUIRE_DPOP === 'true') {
    throw new HttpError(
      401,
      'DPOP_REQUIRED',
      'Server policy requires DPoP sender-constrained tokens.',
    );
  } else if (scheme === 'dpop' || dpopHeader) {
    if (!dpopHeader) {
      throw new HttpError(401, 'DPOP_REQUIRED', 'DPoP authorization scheme requires a DPoP header.');
    }
    await verifyDpopProof(dpopHeader, {
      method: request.method,
      url: request.url,
      env,
      expectedAccessToken: rawToken,
      expectedJkt: undefined,
    });
    dpopVerified = true;
  }

  return {
    userId: payload.sub,
    deviceId: payload.deviceId,
    email: payload.email,
    jkt: requiredJkt,
    epoch: payload.epoch,
    dpopVerified,
  };
}
