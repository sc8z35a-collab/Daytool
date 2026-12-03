import { type Env, HttpError, jsonResponse } from './env.js';
import { D1Storage, type PruneSummary, type Storage } from './adapters/storage.js';
import { ConsoleTelemetry, type Telemetry } from './adapters/telemetry.js';
import { authenticate } from './auth/middleware.js';
import { computeBillingAccountId } from './billing/play_billing.js';
import {
  authenticatedClientKey,
  BindingRateLimiter,
  type RateLimiter,
  StorageRateLimiter,
  unauthenticatedClientKey,
} from './security/rate_limit.js';
import { CircuitBreaker, isRouteDisabled } from './security/kill_switch.js';
import { type Deps, handleGoogleSignIn, handleLogout, handleRefresh } from './routes/auth.js';
import { handleAdminContain, handleAdminPutConfig, handleAppConfig, loadAppConfig } from './routes/config.js';
import { handleDeleteAccountInApp, handleDeleteAccountPage, handleDeleteAccountWeb } from './routes/account.js';
import { handleGetEntitlements, handleRtdnWebhook, handleVerifyPurchase } from './routes/billing.js';

export interface RouterOptions {
  storage?: Storage;
  telemetry?: Telemetry;
  fetcher?: typeof fetch;
  nowSeconds?: () => number;
  rateLimiter?: RateLimiter;
}

// Per-isolate breaker for Google-dependent routes ONLY (does not block /v1/auth/refresh or /logout).
const googleBreaker = new CircuitBreaker();

const SENSITIVE_PREFIXES = ['/v1/auth/', '/v1/account/delete-web', '/v1/billing/rtdn', '/v1/admin/'];
const GOOGLE_DEPENDENT_PATHS = new Set(['/v1/auth/google', '/v1/account/delete-web']);

export async function routeRequest(request: Request, env: Env, options: RouterOptions = {}): Promise<Response> {
  const storage = options.storage ?? new D1Storage(env.DB);
  const telemetry = options.telemetry ?? new ConsoleTelemetry();
  const nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const rateLimiter: RateLimiter =
    options.rateLimiter ?? (env.RATE_LIMITER ? new BindingRateLimiter(env.RATE_LIMITER) : new StorageRateLimiter(storage, 20, 60, nowSeconds));
  const deps: Deps = {
    env,
    storage,
    telemetry,
    fetcher: options.fetcher ?? fetch,
    nowSeconds,
    rateLimiter,
  };
  let path = '<invalid-url>';
  const method = request.method.toUpperCase();

  try {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      throw new HttpError(400, 'INVALID_URL', 'Malformed request URL.');
    }
    path = url.pathname;

    if (method === 'GET' && path === '/v1/health') return jsonResponse({ ok: true });
    if (method === 'GET' && path === '/account/delete') return handleDeleteAccountPage(deps);

    const config = await loadAppConfig(deps);
    if (isRouteDisabled(config, path)) throw new HttpError(503, 'ROUTE_DISABLED', 'This feature is temporarily disabled.');

    if (SENSITIVE_PREFIXES.some((p) => path.startsWith(p))) {
      if (!(await rateLimiter.allow(unauthenticatedClientKey(request, path)))) {
        throw new HttpError(429, 'RATE_LIMITED', 'Too many requests. Try again later.');
      }
      if (GOOGLE_DEPENDENT_PATHS.has(path) && !googleBreaker.canPass()) {
        throw new HttpError(503, 'TEMPORARILY_UNAVAILABLE', 'Authentication is temporarily unavailable.');
      }
    }

    if (method === 'POST' && path === '/v1/auth/google') return await trackGoogle(() => handleGoogleSignIn(request, deps));
    if (method === 'POST' && path === '/v1/auth/refresh') return await handleRefresh(request, deps);
    if (method === 'POST' && path === '/v1/auth/logout') return await handleLogout(request, deps);
    if (method === 'POST' && path === '/v1/account/delete-web') return await trackGoogle(() => handleDeleteAccountWeb(request, deps));
    if (method === 'POST' && path === '/v1/billing/rtdn') return await handleRtdnWebhook(request, deps);

    if (method === 'GET' && path === '/v1/app-config') {
      // Works signed-out too (forced update must reach every client); auth only refines flag rollout.
      let userId: string | null = null;
      if (request.headers.has('authorization')) userId = (await authenticate(request, env, storage, nowSeconds())).userId;
      return await handleAppConfig(request, deps, userId, config);
    }

    if (method === 'PUT' && path === '/v1/admin/app-config') return await handleAdminPutConfig(request, deps);
    if (method === 'POST' && path === '/v1/admin/contain') return await handleAdminContain(request, deps);

    // Everything below requires Bearer + DPoP.
    if (path.startsWith('/v1/')) {
      const auth = await authenticate(request, env, storage, nowSeconds());
      if (path === '/v1/billing/verify' || path === '/v1/account') {
        if (!(await rateLimiter.allow(authenticatedClientKey(auth.userId, auth.deviceId, path)))) {
          throw new HttpError(429, 'RATE_LIMITED', 'Too many requests. Try again later.');
        }
      }
      if (method === 'DELETE' && path === '/v1/account') return await handleDeleteAccountInApp(deps, auth.userId);
      if (method === 'POST' && path === '/v1/billing/verify') return await handleVerifyPurchase(request, deps, auth.userId);
      if (method === 'GET' && path === '/v1/billing/entitlements') return await handleGetEntitlements(deps, auth.userId);
      if (method === 'GET' && path === '/v1/me') {
        const user = await storage.getUser(auth.userId);
        const billingAccountId = user ? await computeBillingAccountId(user.googleSub, env) : null;
        return jsonResponse({ userId: auth.userId, deviceId: auth.deviceId, billingAccountId });
      }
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
    // Only client (4xx) errors are non-upstream; 5xx and raw network/timeout errors trip the breaker.
    const isClientError = err instanceof HttpError && err.status < 500;
    googleBreaker.record(isClientError);
    throw err;
  }
}

/** Daily Cron maintenance: prunes expired nonces, old refresh tokens, and stale rate counters in one D1 batch. */
export async function runScheduledMaintenance(
  env: Env,
  options: { storage?: Storage; telemetry?: Telemetry; nowSeconds?: () => number } = {},
): Promise<PruneSummary> {
  const storage = options.storage ?? new D1Storage(env.DB);
  const telemetry = options.telemetry ?? new ConsoleTelemetry();
  const now = (options.nowSeconds ?? (() => Math.floor(Date.now() / 1000)))();
  const summary = await storage.pruneExpired(now);
  telemetry.log('info', 'cron_prune_completed', { ...summary });
  return summary;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return routeRequest(request, env);
  },
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(runScheduledMaintenance(env));
  },
} satisfies ExportedHandler<Env>;
