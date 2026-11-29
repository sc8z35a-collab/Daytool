import { sha256Bytes } from '../util/encoding.js';

/**
 * Remote control plane: minimum version (Soft / Forced update), version kill list,
 * deterministic feature-flag rollout and circuit breakers. Served from GET /v1/app-config.
 */
export interface FeatureFlag {
  enabled: boolean;
  /** 0.0 - 1.0 share of users (deterministic by user id). */
  rollout?: number;
  minVersionCode?: number;
}

export interface AppConfig {
  schema: 1;
  minVersionCode: number;
  latestVersionCode: number;
  /** Policy for versions between min and latest. */
  updatePolicy: 'none' | 'soft' | 'forced';
  killedVersionCodes: number[];
  killMessage?: string;
  features: Record<string, FeatureFlag>;
  /** Route prefixes switched off by an operator or an automatic breaker. */
  disabledRoutes: string[];
  maintenance?: { active: boolean; message?: string };
}

export const DEFAULT_APP_CONFIG: AppConfig = {
  schema: 1,
  minVersionCode: 1,
  latestVersionCode: 1,
  updatePolicy: 'soft',
  killedVersionCodes: [],
  features: {},
  disabledRoutes: [],
};

export function parseAppConfig(raw: unknown): AppConfig {
  const c = (raw ?? {}) as Partial<AppConfig>;
  const num = (v: unknown, d: number) => (typeof v === 'number' && Number.isFinite(v) ? v : d);
  const features: Record<string, FeatureFlag> = {};
  for (const [name, f] of Object.entries((c.features ?? {}) as Record<string, Partial<FeatureFlag>>)) {
    features[name] = {
      enabled: f.enabled === true,
      ...(typeof f.rollout === 'number' ? { rollout: Math.min(1, Math.max(0, f.rollout)) } : {}),
      ...(typeof f.minVersionCode === 'number' ? { minVersionCode: f.minVersionCode } : {}),
    };
  }
  return {
    schema: 1,
    minVersionCode: num(c.minVersionCode, DEFAULT_APP_CONFIG.minVersionCode),
    latestVersionCode: num(c.latestVersionCode, DEFAULT_APP_CONFIG.latestVersionCode),
    updatePolicy: c.updatePolicy === 'none' || c.updatePolicy === 'forced' ? c.updatePolicy : 'soft',
    killedVersionCodes: Array.isArray(c.killedVersionCodes) ? c.killedVersionCodes.filter((v): v is number => typeof v === 'number') : [],
    ...(typeof c.killMessage === 'string' ? { killMessage: c.killMessage } : {}),
    features,
    disabledRoutes: Array.isArray(c.disabledRoutes) ? c.disabledRoutes.filter((v): v is string => typeof v === 'string') : [],
    ...(c.maintenance && typeof c.maintenance === 'object' ? { maintenance: { active: c.maintenance.active === true, ...(c.maintenance.message ? { message: String(c.maintenance.message) } : {}) } } : {}),
  };
}

/** Deterministic bucket in [0, 1) for (user, flag): the same user always lands in the same bucket. */
export async function rolloutBucket(userId: string, flag: string): Promise<number> {
  const d = await sha256Bytes(`${flag}:${userId}`);
  const n = ((d[0]! << 24) | (d[1]! << 16) | (d[2]! << 8) | d[3]!) >>> 0;
  return n / 0x1_0000_0000;
}

export interface ClientDecision {
  update: 'none' | 'soft' | 'forced';
  killed: boolean;
  message?: string;
  features: Record<string, boolean>;
  maintenance: boolean;
}

export async function evaluateForClient(config: AppConfig, versionCode: number, userId: string | null): Promise<ClientDecision> {
  const killed = config.killedVersionCodes.includes(versionCode);
  let update: ClientDecision['update'] = 'none';
  if (killed || versionCode < config.minVersionCode) update = 'forced';
  else if (versionCode < config.latestVersionCode) update = config.updatePolicy === 'forced' ? 'forced' : config.updatePolicy === 'soft' ? 'soft' : 'none';

  const features: Record<string, boolean> = {};
  for (const [name, flag] of Object.entries(config.features)) {
    let on = flag.enabled && (flag.minVersionCode === undefined || versionCode >= flag.minVersionCode);
    if (on && flag.rollout !== undefined && flag.rollout < 1) {
      on = userId !== null && (await rolloutBucket(userId, name)) < flag.rollout;
    }
    features[name] = on;
  }
  return {
    update,
    killed,
    ...(killed && config.killMessage ? { message: config.killMessage } : {}),
    features,
    maintenance: config.maintenance?.active === true,
  };
}

export function isRouteDisabled(config: AppConfig, path: string): boolean {
  return config.disabledRoutes.some((prefix) => path.startsWith(prefix));
}

/**
 * Per-isolate circuit breaker: trips when the error ratio in the rolling window exceeds the
 * threshold, then half-opens after the cool-down. Combine with `disabledRoutes` for global stops.
 */
export class CircuitBreaker {
  private failures = 0;
  private total = 0;
  private windowStart = 0;
  private openedAt: number | null = null;

  constructor(
    private readonly threshold = 0.5,
    private readonly minRequests = 20,
    private readonly windowMs = 60_000,
    private readonly coolDownMs = 30_000,
  ) {}

  canPass(now = Date.now()): boolean {
    if (this.openedAt === null) return true;
    if (now - this.openedAt >= this.coolDownMs) {
      this.openedAt = null; // half-open: let traffic probe again
      this.reset(now);
      return true;
    }
    return false;
  }

  record(success: boolean, now = Date.now()): void {
    if (now - this.windowStart > this.windowMs) this.reset(now);
    this.total += 1;
    if (!success) this.failures += 1;
    if (this.total >= this.minRequests && this.failures / this.total >= this.threshold) this.openedAt = now;
  }

  get isOpen(): boolean {
    return this.openedAt !== null;
  }

  private reset(now: number): void {
    this.failures = 0;
    this.total = 0;
    this.windowStart = now;
  }
}
