import {
  type AuditRow,
  ConflictError,
  type DeviceRecord,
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
    for (const [k, p] of this.purchases) if (p.userId === userId) this.purchases.delete(k);
  }

  async upsertDevice(device: DeviceRecord): Promise<void> {
    const key = `${device.userId}:${device.deviceId}`;
    const existing = this.devices.get(key);
    this.devices.set(key, existing ? { ...existing, ...device, killed: existing.killed, createdAt: existing.createdAt } : device);
  }

  async getDevice(userId: string, deviceId: string): Promise<DeviceRecord | null> {
    return this.devices.get(`${userId}:${deviceId}`) ?? null;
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

  async getLastAuditHash(): Promise<string | null> {
    return this.audit.length > 0 ? this.audit[this.audit.length - 1]!.hash : null;
  }

  async insertAudit(row: AuditRow): Promise<void> {
    if (this.audit.some((r) => r.prevHash === row.prevHash || r.hash === row.hash)) {
      throw new ConflictError('audit chain conflict');
    }
    this.audit.push({ ...row, seq: this.audit.length + 1 });
  }

  async listAudit(limit: number): Promise<AuditRow[]> {
    return this.audit.slice(0, limit).map((r) => ({ ...r }));
  }

  async getAppConfig(): Promise<unknown | null> {
    return this.appConfig;
  }

  async putAppConfig(config: unknown): Promise<void> {
    this.appConfig = config;
  }

  async getPurchase(purchaseToken: string): Promise<PurchaseRecord | null> {
    return this.purchases.get(purchaseToken) ?? null;
  }

  async upsertPurchase(purchase: PurchaseRecord): Promise<void> {
    const existing = this.purchases.get(purchase.purchaseToken);
    this.purchases.set(purchase.purchaseToken, existing ? { ...existing, state: purchase.state, acknowledged: purchase.acknowledged, updatedAt: purchase.updatedAt } : purchase);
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
}
