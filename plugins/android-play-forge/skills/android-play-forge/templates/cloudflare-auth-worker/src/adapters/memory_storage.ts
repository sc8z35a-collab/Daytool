import {
  type AuditRow,
  ConflictError,
  type DeviceRecord,
  type PruneSummary,
  type PurchaseRecord,
  type RefreshTokenRecord,
  type Storage,
  type UserRecord,
} from './storage.js';

/** In-memory Storage used by unit tests and local experiments. Same semantics as D1Storage. */
export class MemoryStorage implements Storage {
  users = new Map<string, UserRecord>();
  devices = new Map<string, DeviceRecord>();
  refreshTokens = new Map<string, RefreshTokenRecord>();
  nonces = new Map<string, number>();
  audit: AuditRow[] = [];
  appConfig: unknown | null = null;
  purchases = new Map<string, PurchaseRecord>();
  counters = new Map<string, { windowStart: number; count: number }>();

  async upsertUserByGoogleSub(input: { googleSub: string; email: string; displayName: string | null; now: number; newId: string }): Promise<UserRecord> {
    const existing = await this.getUserByGoogleSub(input.googleSub);
    if (existing) {
      const updated = { ...existing, email: input.email, displayName: input.displayName, updatedAt: input.now };
      this.users.set(existing.id, updated);
      return updated;
    }
    const user: UserRecord = {
      id: input.newId,
      googleSub: input.googleSub,
      email: input.email,
      displayName: input.displayName,
      createdAt: input.now,
      updatedAt: input.now,
    };
    this.users.set(user.id, user);
    return user;
  }

  async getUser(userId: string): Promise<UserRecord | null> {
    return this.users.get(userId) ?? null;
  }

  async getUserByGoogleSub(googleSub: string): Promise<UserRecord | null> {
    for (const u of this.users.values()) if (u.googleSub === googleSub) return u;
    return null;
  }

  async deleteUser(userId: string): Promise<void> {
    this.users.delete(userId);
    for (const [k, d] of this.devices) if (d.userId === userId) this.devices.delete(k);
    for (const [k, t] of this.refreshTokens) if (t.userId === userId) this.refreshTokens.delete(k);
    for (const [k, p] of this.purchases) {
      if (p.userId === userId) this.purchases.set(k, { ...p, userId: null });
    }
  }

  async upsertDevice(device: DeviceRecord): Promise<void> {
    const key = `${device.userId}:${device.deviceId}`;
    const existing = this.devices.get(key);
    const clonedJwk: JsonWebKey = { ...device.publicKeyJwk };
    this.devices.set(
      key,
      existing
        ? { ...existing, ...device, publicKeyJwk: clonedJwk, killed: existing.killed, createdAt: existing.createdAt }
        : { ...device, publicKeyJwk: clonedJwk },
    );
  }

  async getDevice(userId: string, deviceId: string): Promise<DeviceRecord | null> {
    const d = this.devices.get(`${userId}:${deviceId}`);
    return d ? { ...d, publicKeyJwk: { ...d.publicKeyJwk } } : null;
  }

  async setDeviceKilled(userId: string, deviceId: string, killed: boolean): Promise<void> {
    const d = this.devices.get(`${userId}:${deviceId}`);
    if (d) d.killed = killed;
  }

  async insertRefreshToken(token: RefreshTokenRecord): Promise<void> {
    this.refreshTokens.set(token.tokenHash, { ...token });
  }

  async getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const t = this.refreshTokens.get(tokenHash);
    return t ? { ...t } : null;
  }

  async markRefreshTokenUsed(tokenHash: string, replacedBy: string, now: number): Promise<boolean> {
    const t = this.refreshTokens.get(tokenHash);
    if (!t || t.usedAt !== null || t.revokedAt !== null) return false;
    t.usedAt = now;
    t.replacedBy = replacedBy;
    return true;
  }

  async revokeFamily(familyId: string, reason: string, now: number): Promise<void> {
    for (const t of this.refreshTokens.values()) {
      if (t.familyId === familyId && t.revokedAt === null) {
        t.revokedAt = now;
        t.revokeReason = reason;
      }
    }
  }

  async revokeAllForUser(userId: string, reason: string, now: number): Promise<void> {
    for (const t of this.refreshTokens.values()) {
      if (t.userId === userId && t.revokedAt === null) {
        t.revokedAt = now;
        t.revokeReason = reason;
      }
    }
  }

  async consumeOnce(key: string, expiresAt: number, now: number): Promise<boolean> {
    const existing = this.nonces.get(key);
    if (existing !== undefined && existing >= now) return false;
    this.nonces.set(key, expiresAt);
    return true;
  }

  async getLastAuditHash(chainKey: string): Promise<string | null> {
    for (let i = this.audit.length - 1; i >= 0; i--) {
      if (this.audit[i]!.chainKey === chainKey) return this.audit[i]!.hash;
    }
    return null;
  }

  async insertAudit(row: AuditRow): Promise<void> {
    if (
      this.audit.some(
        (r) => (r.chainKey === row.chainKey && r.prevHash === row.prevHash) || r.hash === row.hash,
      )
    ) {
      throw new ConflictError('audit chain conflict');
    }
    this.audit.push({ ...row, seq: this.audit.length + 1 });
  }

  async listAudit(limit: number, chainKey?: string): Promise<AuditRow[]> {
    const safeLimit = Number.isFinite(limit) ? Math.max(0, Math.floor(limit)) : 0;
    if (safeLimit === 0) return [];
    const filtered = chainKey ? this.audit.filter((r) => r.chainKey === chainKey) : this.audit;
    return filtered.slice(0, safeLimit).map((r) => ({ ...r }));
  }

  async getAppConfig(): Promise<unknown | null> {
    return this.appConfig;
  }

  async putAppConfig(config: unknown): Promise<void> {
    this.appConfig = config;
  }

  async getPurchase(purchaseToken: string): Promise<PurchaseRecord | null> {
    const p = this.purchases.get(purchaseToken);
    return p ? { ...p } : null;
  }

  async upsertPurchase(purchase: PurchaseRecord): Promise<void> {
    const existing = this.purchases.get(purchase.purchaseToken);
    if (existing) {
      this.purchases.set(purchase.purchaseToken, {
        ...existing,
        userId: purchase.userId ?? existing.userId,
        accountHash: purchase.accountHash || existing.accountHash,
        productId: purchase.productId && purchase.productId !== 'unknown' ? purchase.productId : existing.productId,
        state: purchase.state,
        orderId: purchase.orderId ?? existing.orderId,
        acknowledged: purchase.acknowledged,
        consumed: purchase.consumed,
        revokedAt: purchase.revokedAt,
        revokeReason: purchase.revokeReason,
        updatedAt: purchase.updatedAt,
      });
    } else {
      this.purchases.set(purchase.purchaseToken, { ...purchase });
    }
  }

  async reattachPurchasesByAccountHash(accountHash: string, userId: string, nowMs: number): Promise<number> {
    if (!accountHash) return 0;
    let count = 0;
    for (const [k, p] of this.purchases) {
      if (p.accountHash === accountHash && p.userId === null) {
        this.purchases.set(k, { ...p, userId, updatedAt: nowMs });
        count += 1;
      }
    }
    return count;
  }

  async listPurchasesByUser(userId: string): Promise<PurchaseRecord[]> {
    return Array.from(this.purchases.values())
      .filter((p) => p.userId === userId)
      .sort((a, b) => b.updatedAt - a.updatedAt)
      .map((p) => ({ ...p }));
  }

  async incrementCounter(key: string, windowStart: number): Promise<number> {
    const c = this.counters.get(key);
    if (!c || c.windowStart !== windowStart) {
      this.counters.set(key, { windowStart, count: 1 });
      return 1;
    }
    c.count += 1;
    return c.count;
  }

  async pruneExpired(nowSeconds: number): Promise<PruneSummary> {
    let nonces = 0;
    for (const [k, exp] of this.nonces) {
      if (exp < nowSeconds) {
        this.nonces.delete(k);
        nonces += 1;
      }
    }
    let refreshTokens = 0;
    const staleRevoked = nowSeconds - 7 * 86400;
    for (const [k, t] of this.refreshTokens) {
      if (t.expiresAt < nowSeconds || (t.revokedAt !== null && t.revokedAt < staleRevoked)) {
        this.refreshTokens.delete(k);
        refreshTokens += 1;
      }
    }
    let rateCounters = 0;
    const staleRate = nowSeconds - 3600;
    for (const [k, c] of this.counters) {
      if (c.windowStart < staleRate) {
        this.counters.delete(k);
        rateCounters += 1;
      }
    }
    return { nonces, refreshTokens, rateCounters };
  }
}
