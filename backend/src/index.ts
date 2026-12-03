import { Env, HttpError, jsonResponse } from './env.js';
import { handleHealth } from './routes/health.js';
import {
  handleAuthChallenge,
  handleGoogleAuth,
  handleLogout,
  handleRefreshAuth,
} from './routes/auth.js';
import { handleSync } from './routes/sync.js';

const CORS_BASE_HEADERS: Record<string, string> = {
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-allow-headers':
    'authorization, content-type, dpop, x-daytool-timestamp, x-daytool-nonce, x-daytool-client-integrity',
  'access-control-max-age': '86400',
};

const SECURITY_HEADERS: Record<string, string> = {
  'strict-transport-security': 'max-age=63072000; includeSubDomains; preload',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
};

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

function sanitizeErrorForLog(err: unknown): { name: string; message: string } {
  if (err instanceof Error) {
    return {
      name: err.name.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 64),
      message: err.message.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 256),
    };
  }
  return { name: 'NonError', message: String(err).replace(/[\x00-\x1f\x7f]/g, '').slice(0, 256) };
}

function appendVaryHeader(headers: Headers, token: string): void {
  const existing = headers.get('vary');
  if (!existing) {
    headers.set('vary', token);
    return;
  }
  const tokens = existing
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (!tokens.some((t) => t.toLowerCase() === token.toLowerCase())) {
    tokens.push(token);
  }
  headers.set('vary', tokens.join(', '));
}

function parseAllowedOrigins(raw: string | undefined): Set<string> {
  if (!raw) return new Set();
  const allowed = new Set<string>();
  for (const entry of raw.split(',')) {
    const trimmed = entry.trim();
    if (!trimmed || trimmed === '*') continue;
    try {
      const parsed = new URL(trimmed);
      const schemeOk =
        parsed.protocol === 'https:' ||
        (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase()));
      if (schemeOk && parsed.origin === trimmed) {
        allowed.add(parsed.origin);
      }
    } catch {
      // Ignore malformed origin entries.
    }
  }
  return allowed;
}

function withSecurityAndCors(response: Response, request: Request, env: Env): Response {
  const headers = new Headers(response.headers);
  const origin = request.headers.get('origin');
  const allowedOrigins = parseAllowedOrigins(env.ALLOWED_ORIGINS);
  if (allowedOrigins.size > 0) {
    appendVaryHeader(headers, 'Origin');
  }
  if (origin && allowedOrigins.has(origin)) {
    headers.set('access-control-allow-origin', origin);
    for (const [k, v] of Object.entries(CORS_BASE_HEADERS)) {
      headers.set(k, v);
    }
  }
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/**
 * Secua Z2 / TEPPEKI L20: per-IP rate limiting on auth and sync endpoints.
 * Fails closed (503) when the limiter throws so an error cannot silently bypass
 * brute-force or abuse protection. Cloudflare sets CF-Connecting-IP in production.
 */
async function enforceRateLimit(
  request: Request,
  limiter: RateLimit | undefined,
  route: string,
  errorMessage: string,
): Promise<void> {
  const rawIp = request.headers.get('cf-connecting-ip');
  const ip = rawIp?.trim();
  if (!ip || !limiter) return;
  if (ip.length > 128 || /[\s\x00-\x1f\x7f]/.test(ip)) {
    throw new HttpError(400, 'INVALID_CLIENT_IP', 'Malformed client IP header.');
  }
  let allowed: boolean;
  try {
    allowed = (await limiter.limit({ key: `${route}:${ip}` })).success;
  } catch (err) {
    console.error('Rate limiter unavailable (fail-close):', sanitizeErrorForLog(err));
    throw new HttpError(
      503,
      'RATE_LIMITER_UNAVAILABLE',
      'Rate limiter is temporarily unavailable. Please retry shortly.',
      { 'retry-after': '30' },
    );
  }
  if (!allowed) {
    throw new HttpError(429, 'RATE_LIMITED', errorMessage, { 'retry-after': '60' });
  }
}

export async function routeRequest(
  request: Request,
  env: Env,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return withSecurityAndCors(new Response(null, { status: 204 }), request, env);
  }

  try {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      throw new HttpError(400, 'INVALID_URL', 'Malformed request URL.');
    }
    const path = url.pathname;

    if (request.method === 'GET' && path === '/v1/health') {
      return withSecurityAndCors(handleHealth(), request, env);
    }
    if (request.method === 'POST' && path === '/v1/auth/challenge') {
      await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        'challenge',
        'Too many challenge requests. Please wait a minute and try again.',
      );
      return withSecurityAndCors(await handleAuthChallenge(request, env), request, env);
    }
    if (request.method === 'POST' && path === '/v1/auth/google') {
      await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        'google',
        'Too many sign-in attempts. Please wait a minute and try again.',
      );
      return withSecurityAndCors(await handleGoogleAuth(request, env, fetcher), request, env);
    }
    if (request.method === 'POST' && path === '/v1/auth/refresh') {
      await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        'refresh',
        'Too many sign-in attempts. Please wait a minute and try again.',
      );
      return withSecurityAndCors(await handleRefreshAuth(request, env), request, env);
    }
    if (request.method === 'POST' && path === '/v1/auth/logout') {
      await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        'logout',
        'Too many sign-in attempts. Please wait a minute and try again.',
      );
      return withSecurityAndCors(await handleLogout(request, env), request, env);
    }
    if (request.method === 'POST' && path === '/v1/sync') {
      await enforceRateLimit(
        request,
        env.SYNC_RATE_LIMITER,
        'sync',
        'Too many sync requests. Please wait a minute and try again.',
      );
      return withSecurityAndCors(await handleSync(request, env), request, env);
    }

    const safePath = path.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 128);
    throw new HttpError(404, 'NOT_FOUND', `Route ${request.method} ${safePath} not found.`);
  } catch (err) {
    if (err instanceof HttpError) {
      return withSecurityAndCors(
        jsonResponse(
          {
            error: {
              code: err.code,
              message: err.message,
            },
          },
          err.status,
          err.headers,
        ),
        request,
        env,
      );
    }

    console.error('Unhandled error in DAYTOOL Workers:', sanitizeErrorForLog(err));
    return withSecurityAndCors(
      jsonResponse(
        {
          error: {
            code: 'INTERNAL_ERROR',
            message: 'An unexpected server error occurred.',
          },
        },
        500,
      ),
      request,
      env,
    );
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return routeRequest(request, env);
  },
};
