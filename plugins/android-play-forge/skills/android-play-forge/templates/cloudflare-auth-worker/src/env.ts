/** Minimal shape of the Workers Rate Limiting binding (kept local so the template typechecks everywhere). */
export interface RateLimitBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  DB: D1Database;
  RATE_LIMITER?: RateLimitBinding;

  // vars
  APP_PACKAGE_NAME: string;
  /** "production" (default, fail-closed) or "test" (allows disabled-dev Play Integrity only in tests). */
  APP_ENV?: string;
  API_ISSUER?: string;
  GOOGLE_JWKS_URL?: string;
  /** Legacy vars kept for backward compatibility when JWT_KEYS_JSON is not set. */
  JWT_KID_CURRENT?: string;
  JWT_KID_PREVIOUS?: string;
  ACCESS_TOKEN_TTL_SECONDS?: string;
  REFRESH_TOKEN_TTL_SECONDS?: string;
  /** "play" (production: only Play-recognized binaries), "sideload-test" (CI test APKs), or "disabled-dev" (APP_ENV=test only). */
  INTEGRITY_MODE?: string;
  TURNSTILE_SITE_KEY?: string;
  ACCOUNT_DELETION_CONTACT?: string;

  // secrets
  GOOGLE_CLIENT_IDS: string;
  /** Atomic multi-key JSON array: [{"kid":"k2","secret":"...32+ chars..."},{"kid":"k1","secret":"..."}]. Index 0 signs; all verify. */
  JWT_KEYS_JSON?: string;
  /** Legacy single secrets (used only when JWT_KEYS_JSON is unset). */
  JWT_SECRET_CURRENT?: string;
  JWT_SECRET_PREVIOUS?: string;
  PLAY_SERVICE_ACCOUNT_JSON?: string;
  TURNSTILE_SECRET_KEY?: string;
  ADMIN_TOKEN?: string;
  /** Comma separated SHA-256 certificate digests (hex from keytool, or base64url). Upload key + Play app signing key. */
  ALLOWED_CERT_SHA256?: string;
  /** Secret pepper (>= 32 chars) used to derive stable non-PII billingAccountId = HMAC-SHA256(pepper, google_sub). */
  ACCOUNT_ID_PEPPER?: string;
  /** Shared secret (>= 24 chars) for Google Cloud Pub/Sub Push RTDN webhook (X-Forge-Rtdn-Secret or ?token=). */
  RTDN_WEBHOOK_SECRET?: string;
}

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const SECURITY_HEADERS: Record<string, string> = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
};

export function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...SECURITY_HEADERS, ...extraHeaders },
  });
}

export function htmlResponse(html: string, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(html, {
    status,
    headers: { 'content-type': 'text/html; charset=utf-8', ...SECURITY_HEADERS, ...extraHeaders },
  });
}

export function intVar(value: string | undefined, fallback: number): number {
  const parsed = Number.parseInt(value ?? '', 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function listVar(value: string | undefined): string[] {
  return (value ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export async function readJson<T>(request: Request, maxBytes = 64 * 1024): Promise<T> {
  const length = Number.parseInt(request.headers.get('content-length') ?? '0', 10);
  if (Number.isFinite(length) && length > maxBytes) {
    throw new HttpError(413, 'PAYLOAD_TOO_LARGE', 'Request body is too large.');
  }
  let bytes: Uint8Array;
  if (request.body && typeof request.body.getReader === 'function') {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new HttpError(413, 'PAYLOAD_TOO_LARGE', 'Request body is too large.');
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  } else {
    const buf = new Uint8Array(await request.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new HttpError(413, 'PAYLOAD_TOO_LARGE', 'Request body is too large.');
    }
    bytes = buf;
  }
  const text = new TextDecoder('utf-8').decode(bytes);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new HttpError(400, 'INVALID_JSON', 'Request body must be valid JSON.');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new HttpError(400, 'INVALID_JSON', 'Request body must be a JSON object.');
  }
  return parsed as T;
}
