export interface Env {
  DB: D1Database;
  GOOGLE_CLIENT_IDS: string;
  JWT_SECRET: string;
  GOOGLE_JWKS_URL?: string;
  ACCESS_TOKEN_TTL_SECONDS?: string;
  REFRESH_TOKEN_TTL_SECONDS?: string;
  /** Per-IP limit on the sign-in endpoints (wrangler `ratelimits`). */
  AUTH_RATE_LIMITER?: RateLimit;
}

export interface AuthContext {
  userId: string;
  deviceId: string;
  email: string;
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
