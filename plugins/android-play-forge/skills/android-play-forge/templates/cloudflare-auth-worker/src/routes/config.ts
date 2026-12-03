import { HttpError, jsonResponse, readJson } from '../env.js';
import { appendAudit } from '../security/audit_log.js';
import { type AppConfig, DEFAULT_APP_CONFIG, evaluateForClient, parseAppConfig } from '../security/kill_switch.js';
import { timingSafeEqual } from '../util/encoding.js';
import type { Deps } from './auth.js';

const CONFIG_CACHE_TTL_MS = 30_000;
let configCache = new WeakMap<object, { config: AppConfig; expiresAtMs: number }>();

function cacheKeyFor(deps: Deps): object {
  return (deps.env.DB as unknown as object | undefined) ?? deps.storage;
}

export function clearAppConfigCache(): void {
  configCache = new WeakMap();
}

export async function loadAppConfig(deps: Deps): Promise<AppConfig> {
  const key = cacheKeyFor(deps);
  const nowMs = deps.nowSeconds() * 1000;
  const cached = configCache.get(key);
  if (cached && cached.expiresAtMs > nowMs) return cached.config;

  const raw = await deps.storage.getAppConfig();
  const config = raw ? parseAppConfig(raw) : DEFAULT_APP_CONFIG;
  configCache.set(key, { config, expiresAtMs: nowMs + CONFIG_CACHE_TTL_MS });
  return config;
}

/** Public: the app calls this on start-up (and caches the last value for offline use). */
export async function handleAppConfig(
  request: Request,
  deps: Deps,
  userId: string | null,
  preloadedConfig?: AppConfig,
): Promise<Response> {
  const rawVersion = request.headers.get('x-app-version-code');
  let versionCode = 0;
  if (rawVersion !== null) {
    if (!/^\d{1,10}$/.test(rawVersion.trim())) {
      throw new HttpError(400, 'INVALID_VERSION', 'x-app-version-code must be a non-negative integer.');
    }
    versionCode = Number.parseInt(rawVersion.trim(), 10);
  }
  if (!Number.isSafeInteger(versionCode) || versionCode < 0) {
    throw new HttpError(400, 'INVALID_VERSION', 'x-app-version-code header required.');
  }
  const config = preloadedConfig ?? (await loadAppConfig(deps));
  const decision = await evaluateForClient(config, versionCode, userId);
  return jsonResponse(
    {
      schema: 1,
      minVersionCode: config.minVersionCode,
      latestVersionCode: config.latestVersionCode,
      ...decision,
      issuedAt: deps.nowSeconds(),
    },
    200,
    { 'cache-control': 'private, max-age=60' },
  );
}

function requireAdmin(request: Request, deps: Deps): void {
  const expected = deps.env.ADMIN_TOKEN;
  const authz = request.headers.get('authorization') ?? '';
  const match = /^Bearer\s+(\S+)$/i.exec(authz);
  const presented = match?.[1] ?? '';
  if (!expected || expected.length < 32 || !presented || !timingSafeEqual(presented, expected)) {
    throw new HttpError(401, 'ADMIN_UNAUTHORIZED', 'Admin token required.');
  }
}

/** Operator endpoint: update minimum version, kill list, feature flags, disabled routes. */
export async function handleAdminPutConfig(request: Request, deps: Deps): Promise<Response> {
  requireAdmin(request, deps);
  const config = parseAppConfig(await readJson<unknown>(request));
  const nowSec = deps.nowSeconds();
  await deps.storage.putAppConfig(config, nowSec);
  configCache.set(cacheKeyFor(deps), { config, expiresAtMs: nowSec * 1000 + CONFIG_CACHE_TTL_MS });
  await appendAudit(deps.storage, { actor: 'admin', action: 'app_config_updated', detail: { minVersionCode: config.minVersionCode, killed: config.killedVersionCodes, disabledRoutes: config.disabledRoutes } });
  return jsonResponse({ ok: true, config });
}

/** Operator endpoint: block a device or revoke every session of a user (incident containment). */
export async function handleAdminContain(request: Request, deps: Deps): Promise<Response> {
  requireAdmin(request, deps);
  const body = await readJson<{ userId?: unknown; deviceId?: unknown; action?: unknown }>(request);
  const now = deps.nowSeconds();
  if (
    body.action === 'kill_device' &&
    typeof body.userId === 'string' && body.userId.length > 0 &&
    typeof body.deviceId === 'string' && body.deviceId.length > 0
  ) {
    await deps.storage.setDeviceKilled(body.userId, body.deviceId, true);
    await deps.storage.revokeAllForUser(body.userId, 'device_killed', now);
  } else if (body.action === 'revoke_user' && typeof body.userId === 'string' && body.userId.length > 0) {
    await deps.storage.revokeAllForUser(body.userId, 'admin_revoke', now);
  } else {
    throw new HttpError(400, 'INVALID_REQUEST', 'action + userId (+ deviceId) required.');
  }
  await appendAudit(deps.storage, {
    actor: 'admin',
    action: `contain_${body.action}`,
    detail: { userId: body.userId, deviceId: typeof body.deviceId === 'string' ? body.deviceId : null },
  });
  deps.telemetry.log('security', 'containment', { action: body.action });
  return jsonResponse({ ok: true });
}
