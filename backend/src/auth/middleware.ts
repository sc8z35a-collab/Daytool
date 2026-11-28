import { AuthContext, Env, HttpError } from '../env.js';
import { verifyAccessToken } from './jwt.js';

export async function authenticateRequest(
  request: Request,
  env: Env,
): Promise<AuthContext> {
  const authHeader = request.headers.get('authorization');
  if (!authHeader) {
    throw new HttpError(401, 'MISSING_AUTHORIZATION', 'Authorization header is required.');
  }
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  if (!match?.[1]) {
    throw new HttpError(401, 'INVALID_AUTHORIZATION', 'Expected Bearer token.');
  }

  const payload = await verifyAccessToken(match[1], env.JWT_SECRET);
  return {
    userId: payload.sub,
    deviceId: payload.deviceId,
    email: payload.email,
  };
}
