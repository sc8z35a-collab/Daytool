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
  /** Enforce DPoP (RFC 9449) on all authenticated API calls ('true'). */
  REQUIRE_DPOP?: string;
  /** Require server-side Android Key Attestation at sign-in ('true'). */
  REQUIRE_ATTESTATION?: string;
  /** Expected Android applicationId for Key Attestation Tag 709 & Play Integrity. */
  EXPECTED_ANDROID_PACKAGE?: string;
  /** Comma-separated expected release signing certificate SHA-256 hex digests. */
  EXPECTED_SIGNING_SHA256?: string;
  /** Optional Google OAuth bearer token for Play Integrity decodeIntegrityToken API. */
  PLAY_INTEGRITY_ACCESS_TOKEN?: string;
  /** Optional override for Google Key Attestation revocation status URL. */
  ATTESTATION_REVOCATION_URL?: string;
}

export interface AuthContext {
  userId: string;
  deviceId: string;
  email: string;
  jkt?: string;
  epoch?: number;
  dpopVerified?: boolean;
}

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly headers?: Record<string, string>;

  constructor(status: number, code: string, message: string, headers?: Record<string, string>) {
    super(message);
    this.status = Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
    this.code = code;
    this.headers = headers;
  }
}

export function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  const safeStatus = Number.isInteger(status) && status >= 200 && status <= 599 ? status : 500;
  return new Response(JSON.stringify(data), {
    status: safeStatus,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'x-content-type-options': 'nosniff',
      'cache-control': 'no-store',
      ...extraHeaders,
    },
  });
}
