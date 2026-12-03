import { type Env, HttpError } from '../env.js';
import type { Storage } from '../adapters/storage.js';
import { verifyDpopProof } from './dpop.js';
import { type AccessClaims, signingKeysFromEnv, verifyAccessToken } from './jwt.js';

export interface AuthContext {
  userId: string;
  deviceId: string;
  claims: AccessClaims;
}

/** Bearer access token + DPoP proof bound to the registered device key. */
export async function authenticate(request: Request, env: Env, storage: Storage, nowSeconds?: number): Promise<AuthContext> {
  const authz = request.headers.get('authorization') ?? '';
  const match = /^Bearer\s+([A-Za-z0-9._~-]+)$/i.exec(authz);
  if (!match?.[1] || match[1].length > 8192) throw new HttpError(401, 'UNAUTHENTICATED', 'Missing bearer token.');
  const token = match[1];

  const claims = await verifyAccessToken(token, signingKeysFromEnv(env), env.API_ISSUER || 'android-play-forge', nowSeconds);
  const device = await storage.getDevice(claims.sub, claims.did);
  if (!device) throw new HttpError(401, 'UNKNOWN_DEVICE', 'Device is not registered.');
  if (device.killed) throw new HttpError(403, 'DEVICE_BLOCKED', 'This device has been blocked.');

  await verifyDpopProof({
    proof: request.headers.get('dpop-proof'),
    method: request.method,
    url: request.url,
    accessToken: token,
    publicJwk: device.publicKeyJwk,
    expectedKid: claims.did,
    storage,
    ...(nowSeconds !== undefined ? { nowSeconds } : {}),
  });
  return { userId: claims.sub, deviceId: claims.did, claims };
}
