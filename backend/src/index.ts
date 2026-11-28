import { Env, HttpError, jsonResponse } from './env.js';
import { handleHealth } from './routes/health.js';
import { handleGoogleAuth, handleLogout, handleRefreshAuth } from './routes/auth.js';
import { handleSync } from './routes/sync.js';

const CORS_HEADERS: Record<string, string> = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-allow-headers': 'authorization, content-type',
  'access-control-max-age': '86400',
};

function withCors(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export async function routeRequest(
  request: Request,
  env: Env,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  const path = url.pathname;

  try {
    if (request.method === 'GET' && path === '/v1/health') {
      return withCors(handleHealth());
    }
    if (request.method === 'POST' && path === '/v1/auth/google') {
      return withCors(await handleGoogleAuth(request, env, fetcher));
    }
    if (request.method === 'POST' && path === '/v1/auth/refresh') {
      return withCors(await handleRefreshAuth(request, env));
    }
    if (request.method === 'POST' && path === '/v1/auth/logout') {
      return withCors(await handleLogout(request, env));
    }
    if (request.method === 'POST' && path === '/v1/sync') {
      return withCors(await handleSync(request, env));
    }

    throw new HttpError(404, 'NOT_FOUND', `Route ${request.method} ${path} not found.`);
  } catch (err) {
    if (err instanceof HttpError) {
      return withCors(
        jsonResponse(
          {
            error: {
              code: err.code,
              message: err.message,
            },
          },
          err.status,
        ),
      );
    }

    console.error('Unhandled error in DAYTOOL Workers:', err);
    return withCors(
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
