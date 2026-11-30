import { Env, HttpError, jsonResponse } from './env.js';
import { handleHealth } from './routes/health.js';
import { handleGoogleAuth, handleLogout, handleRefreshAuth } from './routes/auth.js';
import { handleSync } from './routes/sync.js';

const CORS_HEADERS: Record<string, string> = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-allow-headers':
    'authorization, content-type, x-daytool-timestamp, x-daytool-nonce, x-daytool-client-integrity',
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

function withSecurityAndCors(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) {
    headers.set(k, v);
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
 * Secua Z1 (server side): limits sign-in attempts per client IP, so a single source
 * cannot hammer token exchange / refresh. Cloudflare always sets CF-Connecting-IP in
 * production; without it (local tools, tests) there is nothing to key on.
 */
async function enforceAuthRateLimit(request: Request, env: Env, route: string): Promise<void> {
  const ip = request.headers.get('cf-connecting-ip');
  const limiter = env.AUTH_RATE_LIMITER;
  if (!ip || !limiter) return;
  let allowed: boolean;
  try {
    allowed = (await limiter.limit({ key: `${route}:${ip}` })).success;
  } catch (err) {
    // A limiter outage must not lock every user out of signing in.
    console.error('Rate limiter unavailable:', err);
    return;
  }
  if (!allowed) {
    throw new HttpError(
      429,
      'RATE_LIMITED',
      'Too many sign-in attempts. Please wait a minute and try again.',
      { 'retry-after': '60' },
    );
  }
}

export async function routeRequest(
  request: Request,
  env: Env,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return withSecurityAndCors(new Response(null, { status: 204 }));
  }

  const url = new URL(request.url);
  const path = url.pathname;

  try {
    if (request.method === 'GET' && path === '/v1/health') {
      return withSecurityAndCors(handleHealth());
    }
    if (request.method === 'POST' && path === '/v1/auth/google') {
      await enforceAuthRateLimit(request, env, 'google');
      return withSecurityAndCors(await handleGoogleAuth(request, env, fetcher));
    }
    if (request.method === 'POST' && path === '/v1/auth/refresh') {
      await enforceAuthRateLimit(request, env, 'refresh');
      return withSecurityAndCors(await handleRefreshAuth(request, env));
    }
    if (request.method === 'POST' && path === '/v1/auth/logout') {
      await enforceAuthRateLimit(request, env, 'logout');
      return withSecurityAndCors(await handleLogout(request, env));
    }
    if (request.method === 'POST' && path === '/v1/sync') {
      return withSecurityAndCors(await handleSync(request, env));
    }

    throw new HttpError(404, 'NOT_FOUND', `Route ${request.method} ${path} not found.`);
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
      );
    }

    console.error('Unhandled error in DAYTOOL Workers:', err);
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
    );
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return routeRequest(request, env);
  },
};
