export interface Env {
  DB: D1Database;
  GOOGLE_CLIENT_IDS: string;
  JWT_SECRET: string;
  GOOGLE_JWKS_URL?: string;
  ACCESS_TOKEN_TTL_SECONDS?: string;
  REFRESH_TOKEN_TTL_SECONDS?: string;
  /** Per-IP limit on the sign-in endpoints (wrangler `ratelimits`). */
  AUTH_RATE_LIMITER?: RateLimit;
  /** Per-IP limit on the delta-sync endpoint (wrangler `ratelimits`). */
  SYNC_RATE_LIMITER?: RateLimit;
  /** Optional comma-separated list of allowed browser origins; omitted for native-only API. */
  ALLOWED_ORIGINS?: string;
  /** Optional phased migration flag ('true') allowing legacy unbound refresh binding. Default off. */
  ALLOW_LEGACY_REFRESH_BINDING?: string;
}

export interface AuthContext {
  userId: string;
  deviceId: string;
  email: string;
  jkt?: string;
  epoch?: number;
}

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly headers?: Record<string, string>;

  constructor(status: number, code: string, message: string, headers?: Record<string, string>) {
    super(message);
    this.status = status;
    this.code = code;
    this.headers = headers;
  }
}

export function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...extraHeaders,
    },
  });
}
