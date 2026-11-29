import { type Env, HttpError, jsonResponse } from './env.js';
import { D1Storage, type Storage } from './adapters/storage.js';
import { ConsoleTelemetry, type Telemetry } from './adapters/telemetry.js';
import { authenticate } from './auth/middleware.js';
import { BindingRateLimiter, clientKey, type RateLimiter, StorageRateLimiter } from './security/rate_limit.js';
import { CircuitBreaker, isRouteDisabled } from './security/kill_switch.js';
import { type Deps, handleGoogleSignIn, handleLogout, handleRefresh } from './routes/auth.js';
import { handleAdminContain, handleAdminPutConfig, handleAppConfig, loadAppConfig } from './routes/config.js';
import { handleDeleteAccountInApp, handleDeleteAccountPage, handleDeleteAccountWeb } from './routes/account.js';
import { handleVerifyPurchase } from './routes/billing.js';

export interface RouterOptions {
  storage?: Storage;
  telemetry?: Telemetry;
  fetcher?: typeof fetch;
  nowSeconds?: () => number;
  rateLimiter?: RateLimiter;
}

// Per-isolate breaker for the Google-dependent routes (protects quotas during outages).
const googleBreaker = new CircuitBreaker();

const SENSITIVE_PREFIXES = ['/v1/auth/', '/v1/account/delete-web'];

export async function routeRequest(request: Request, env: Env, options: RouterOptions = {}): Promise<Response> {
  const storage = options.storage ?? new D1Storage(env.DB);
  const telemetry = options.telemetry ?? new ConsoleTelemetry();
  const deps: Deps = {
    env,
    storage,
    telemetry,
    fetcher: options.fetcher ?? fetch,
    nowSeconds: options.nowSeconds ?? (() => Math.floor(Date.now() / 1000)),
  };
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  try {
    if (method === 'GET' && path === '/v1/health') return jsonResponse({ ok: true });
    if (method === 'GET' && path === '/account/delete') return handleDeleteAccountPage(deps);

    const config = await loadAppConfig(deps);
    if (isRouteDisabled(config, path)) throw new HttpError(503, 'ROUTE_DISABLED', 'This feature is temporarily disabled.');

    if (SENSITIVE_PREFIXES.some((p) => path.startsWith(p))) {
      const limiter =
        options.rateLimiter ?? (env.RATE_LIMITER ? new BindingRateLimiter(env.RATE_LIMITER) : new StorageRateLimiter(storage, 20, 60, deps.nowSeconds));
      if (!(await limiter.allow(clientKey(request, path)))) throw new HttpError(429, 'RATE_LIMITED', 'Too many requests. Try again later.');
      if (!googleBreaker.canPass()) throw new HttpError(503, 'TEMPORARILY_UNAVAILABLE', 'Authentication is temporarily unavailable.');
    }

    if (method === 'POST' && path === '/v1/auth/google') return await trackGoogle(() => handleGoogleSignIn(request, deps));
    if (method === 'POST' && path === '/v1/auth/refresh') return await handleRefresh(request, deps);
    if (method === 'POST' && path === '/v1/auth/logout') return await handleLogout(request, deps);
    if (method === 'POST' && path === '/v1/account/delete-web') return await trackGoogle(() => handleDeleteAccountWeb(request, deps));

    if (method === 'GET' && path === '/v1/app-config') {
      // Works signed-out too (forced update must reach every client); auth only refines flag rollout.
      let userId: string | null = null;
      if (request.headers.has('authorization')) userId = (await authenticate(request, env, storage, deps.nowSeconds())).userId;
      return await handleAppConfig(request, deps, userId);
    }

    if (method === 'PUT' && path === '/v1/admin/app-config') return await handleAdminPutConfig(request, deps);
    if (method === 'POST' && path === '/v1/admin/contain') return await handleAdminContain(request, deps);

    // Everything below requires Bearer + DPoP.
    if (path.startsWith('/v1/')) {
      const auth = await authenticate(request, env, storage, deps.nowSeconds());
      if (method === 'DELETE' && path === '/v1/account') return await handleDeleteAccountInApp(deps, auth.userId);
      if (method === 'POST' && path === '/v1/billing/verify') return await handleVerifyPurchase(request, deps, auth.userId);
      if (method === 'GET' && path === '/v1/me') return jsonResponse({ userId: auth.userId, deviceId: auth.deviceId });
    }

    throw new HttpError(404, 'NOT_FOUND', 'Route not found.');
  } catch (err) {
    if (err instanceof HttpError) {
      if (err.status >= 500) telemetry.log('error', 'http_error', { code: err.code, path });
      return jsonResponse({ error: { code: err.code, message: err.message } }, err.status);
    }
    telemetry.log('error', 'unhandled_error', { path, message: err instanceof Error ? err.message : String(err) });
    return jsonResponse({ error: { code: 'INTERNAL_ERROR', message: 'Unexpected server error.' } }, 500);
  }
}

async function trackGoogle(run: () => Promise<Response>): Promise<Response> {
  try {
    const res = await run();
    googleBreaker.record(true);
    return res;
  } catch (err) {
    // Only upstream (5xx) failures count towards the breaker; client errors do not.
    googleBreaker.record(!(err instanceof HttpError && err.status >= 500));
    throw err;
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return routeRequest(request, env);
  },
} satisfies ExportedHandler<Env>;
