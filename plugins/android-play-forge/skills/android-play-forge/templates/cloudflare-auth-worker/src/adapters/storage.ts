/**
 * Zero-lock-in storage port. Route handlers depend only on this interface, so D1 can be
 * replaced by Postgres (Cloud SQL / Neon), Firestore, etc. without touching business logic.
 */
export interface UserRecord {
  id: string;
  googleSub: string;
  email: string;
  displayName: string | null;
  createdAt: number;
  updatedAt: number;
}

export interface DeviceRecord {
  userId: string;
  deviceId: string;
  publicKeyJwk: JsonWebKey;
  riskLevel: 'low' | 'medium' | 'high';
  killed: boolean;
  createdAt: number;
  lastSeenAt: number;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  userId: string;
  deviceId: string;
  familyId: string;
  expiresAt: number;
  usedAt: number | null;
  replacedBy: string | null;
  revokedAt: number | null;
  revokeReason: string | null;
  createdAt: number;
}

export interface AuditRow {
  seq?: number;
  chainKey: string;
  prevHash: string;
  hash: string;
  ts: number;
  actor: string;
  action: string;
  detail: string;
}

export interface PurchaseRecord {
  purchaseToken: string;
  /** Nullable: anonymized to null on user deletion while keeping non-PII accountHash for accounting & re-registration recovery. */
  userId: string | null;
  accountHash: string;
  productId: string;
  kind: 'product' | 'subscription';
  state: string;
  orderId: string | null;
  acknowledged: boolean;
  consumed: boolean;
  revokedAt: number | null;
  revokeReason: string | null;
  createdAt: number;
  updatedAt: number;
}

export interface PruneSummary {
  nonces: number;
  refreshTokens: number;
  rateCounters: number;
}

export class ConflictError extends Error {}

export interface Storage {
  upsertUserByGoogleSub(input: { googleSub: string; email: string; displayName: string | null; now: number; newId: string }): Promise<UserRecord>;
  getUser(userId: string): Promise<UserRecord | null>;
  getUserByGoogleSub(googleSub: string): Promise<UserRecord | null>;
  /** Deletes PII (user, devices, refresh tokens) and anonymizes purchase records (user_id = NULL) for legal retention & recovery. */
  deleteUser(userId: string): Promise<void>;

  upsertDevice(device: DeviceRecord): Promise<void>;
  getDevice(userId: string, deviceId: string): Promise<DeviceRecord | null>;
  setDeviceKilled(userId: string, deviceId: string, killed: boolean): Promise<void>;

  insertRefreshToken(token: RefreshTokenRecord): Promise<void>;
  getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null>;
  /** Atomically marks the token used; returns false when it was already used (reuse!). */
  markRefreshTokenUsed(tokenHash: string, replacedBy: string, now: number): Promise<boolean>;
  revokeFamily(familyId: string, reason: string, now: number): Promise<void>;
  revokeAllForUser(userId: string, reason: string, now: number): Promise<void>;

  /** Returns true the first time a key is seen inside its TTL (replay protection). */
  consumeOnce(key: string, expiresAt: number, now: number): Promise<boolean>;

  getLastAuditHash(chainKey: string): Promise<string | null>;
  /** Throws ConflictError when (chainKey, prevHash) is already taken (another writer appended first). */
  insertAudit(row: AuditRow): Promise<void>;
  listAudit(limit: number, chainKey?: string): Promise<AuditRow[]>;

  getAppConfig(): Promise<unknown | null>;
  putAppConfig(config: unknown, now: number): Promise<void>;

  getPurchase(purchaseToken: string): Promise<PurchaseRecord | null>;
  upsertPurchase(purchase: PurchaseRecord): Promise<void>;
  /** Re-associates previously anonymized purchases (user_id IS NULL) when the same Google account re-registers. */
  reattachPurchasesByAccountHash(accountHash: string, userId: string, nowMs: number): Promise<number>;
  listPurchasesByUser(userId: string): Promise<PurchaseRecord[]>;

  /** Fixed-window counter; returns the count after increment. */
  incrementCounter(key: string, windowStart: number): Promise<number>;

  /** Sweeps expired nonces, old refresh tokens, and stale rate-limit windows (called by the daily Cron trigger). */
  pruneExpired(nowSeconds: number): Promise<PruneSummary>;
}

type Row = Record<string, unknown>;

function str(row: Row, key: string): string {
  return String(row[key] ?? '');
}

function numOrNull(row: Row, key: string): number | null {
  const v = row[key];
  return v === null || v === undefined ? null : Number(v);
}

export class D1Storage implements Storage {
  constructor(private readonly db: D1Database) {}

  async upsertUserByGoogleSub(input: { googleSub: string; email: string; displayName: string | null; now: number; newId: string }): Promise<UserRecord> {
    await this.db
      .prepare(
        `INSERT INTO users (id, google_sub, email, display_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5)
         ON CONFLICT(google_sub) DO UPDATE SET email = excluded.email, display_name = excluded.display_name, updated_at = excluded.updated_at`,
      )
      .bind(input.newId, input.googleSub, input.email, input.displayName, input.now)
      .run();
    const user = await this.getUserByGoogleSub(input.googleSub);
    if (!user) throw new Error('User upsert failed');
    return user;
  }

  async getUser(userId: string): Promise<UserRecord | null> {
    const row = await this.db.prepare('SELECT * FROM users WHERE id = ?1').bind(userId).first<Row>();
    return row ? this.toUser(row) : null;
  }

  async getUserByGoogleSub(googleSub: string): Promise<UserRecord | null> {
    const row = await this.db.prepare('SELECT * FROM users WHERE google_sub = ?1').bind(googleSub).first<Row>();
    return row ? this.toUser(row) : null;
  }

  async deleteUser(userId: string): Promise<void> {
    // Anonymize purchases instead of physical deletion: preserves non-PII accounting records
    // and lets re-registering users restore paid entitlements via account_hash.
    await this.db.batch([
      this.db.prepare('UPDATE purchases SET user_id = NULL WHERE user_id = ?1').bind(userId),
      this.db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?1').bind(userId),
      this.db.prepare('DELETE FROM devices WHERE user_id = ?1').bind(userId),
      this.db.prepare('DELETE FROM users WHERE id = ?1').bind(userId),
    ]);
  }

  async upsertDevice(d: DeviceRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO devices (user_id, device_id, public_key_jwk, risk_level, killed, created_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(user_id, device_id) DO UPDATE SET public_key_jwk = excluded.public_key_jwk,
           risk_level = excluded.risk_level, last_seen_at = excluded.last_seen_at`,
      )
      .bind(d.userId, d.deviceId, JSON.stringify(d.publicKeyJwk), d.riskLevel, d.killed ? 1 : 0, d.createdAt, d.lastSeenAt)
      .run();
  }

  async getDevice(userId: string, deviceId: string): Promise<DeviceRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM devices WHERE user_id = ?1 AND device_id = ?2')
      .bind(userId, deviceId)
      .first<Row>();
    if (!row) return null;
    let publicKeyJwk: JsonWebKey;
    try {
      const parsed = JSON.parse(str(row, 'public_key_jwk')) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
      publicKeyJwk = parsed as JsonWebKey;
    } catch {
      return null;
    }
    return {
      userId: str(row, 'user_id'),
      deviceId: str(row, 'device_id'),
      publicKeyJwk,
      riskLevel: (str(row, 'risk_level') || 'low') as DeviceRecord['riskLevel'],
      killed: Number(row.killed ?? 0) === 1,
      createdAt: Number(row.created_at),
      lastSeenAt: Number(row.last_seen_at),
    };
  }

  async setDeviceKilled(userId: string, deviceId: string, killed: boolean): Promise<void> {
    await this.db.prepare('UPDATE devices SET killed = ?3 WHERE user_id = ?1 AND device_id = ?2').bind(userId, deviceId, killed ? 1 : 0).run();
  }

  async insertRefreshToken(t: RefreshTokenRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO refresh_tokens (token_hash, user_id, device_id, family_id, expires_at, used_at, replaced_by, revoked_at, revoke_reason, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, NULL, NULL, ?6)`,
      )
      .bind(t.tokenHash, t.userId, t.deviceId, t.familyId, t.expiresAt, t.createdAt)
      .run();
  }

  async getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const row = await this.db.prepare('SELECT * FROM refresh_tokens WHERE token_hash = ?1').bind(tokenHash).first<Row>();
    if (!row) return null;
    return {
      tokenHash: str(row, 'token_hash'),
      userId: str(row, 'user_id'),
      deviceId: str(row, 'device_id'),
      familyId: str(row, 'family_id'),
      expiresAt: Number(row.expires_at),
      usedAt: numOrNull(row, 'used_at'),
      replacedBy: (row.replaced_by as string | null) ?? null,
      revokedAt: numOrNull(row, 'revoked_at'),
      revokeReason: (row.revoke_reason as string | null) ?? null,
      createdAt: Number(row.created_at),
    };
  }

  async markRefreshTokenUsed(tokenHash: string, replacedBy: string, now: number): Promise<boolean> {
    const res = await this.db
      .prepare('UPDATE refresh_tokens SET used_at = ?2, replaced_by = ?3 WHERE token_hash = ?1 AND used_at IS NULL AND revoked_at IS NULL')
      .bind(tokenHash, now, replacedBy)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  async revokeFamily(familyId: string, reason: string, now: number): Promise<void> {
    await this.db
      .prepare('UPDATE refresh_tokens SET revoked_at = ?2, revoke_reason = ?3 WHERE family_id = ?1 AND revoked_at IS NULL')
      .bind(familyId, now, reason)
      .run();
  }

  async revokeAllForUser(userId: string, reason: string, now: number): Promise<void> {
    await this.db
      .prepare('UPDATE refresh_tokens SET revoked_at = ?2, revoke_reason = ?3 WHERE user_id = ?1 AND revoked_at IS NULL')
      .bind(userId, now, reason)
      .run();
  }

  async consumeOnce(key: string, expiresAt: number, now: number): Promise<boolean> {
    // Allow re-use only after expiry even before the daily Cron prune runs; active nonces conflict safely.
    const res = await this.db
      .prepare(
        `INSERT INTO used_nonces (nonce_key, expires_at) VALUES (?1, ?2)
         ON CONFLICT(nonce_key) DO UPDATE SET expires_at = excluded.expires_at WHERE used_nonces.expires_at < ?3`,
      )
      .bind(key, expiresAt, now)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  async getLastAuditHash(chainKey: string): Promise<string | null> {
    const row = await this.db
      .prepare('SELECT hash FROM audit_log WHERE chain_key = ?1 ORDER BY seq DESC LIMIT 1')
      .bind(chainKey)
      .first<Row>();
    return row ? str(row, 'hash') : null;
  }

  async insertAudit(row: AuditRow): Promise<void> {
    try {
      await this.db
        .prepare('INSERT INTO audit_log (chain_key, prev_hash, hash, ts, actor, action, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)')
        .bind(row.chainKey, row.prevHash, row.hash, row.ts, row.actor, row.action, row.detail)
        .run();
    } catch (err) {
      if (String(err).includes('UNIQUE')) throw new ConflictError('audit chain conflict');
      throw err;
    }
  }

  async listAudit(limit: number, chainKey?: string): Promise<AuditRow[]> {
    const safeLimit = Number.isFinite(limit) ? Math.max(0, Math.min(10_000, Math.floor(limit))) : 0;
    if (safeLimit === 0) return [];
    const res = chainKey
      ? await this.db.prepare('SELECT * FROM audit_log WHERE chain_key = ?1 ORDER BY seq ASC LIMIT ?2').bind(chainKey, safeLimit).all<Row>()
      : await this.db.prepare('SELECT * FROM audit_log ORDER BY seq ASC LIMIT ?1').bind(safeLimit).all<Row>();
    return (res.results ?? []).map((r) => ({
      seq: Number(r.seq),
      chainKey: str(r, 'chain_key') || 'global',
      prevHash: str(r, 'prev_hash'),
      hash: str(r, 'hash'),
      ts: Number(r.ts),
      actor: str(r, 'actor'),
      action: str(r, 'action'),
      detail: str(r, 'detail'),
    }));
  }

  async getAppConfig(): Promise<unknown | null> {
    const row = await this.db.prepare('SELECT config_json FROM app_config WHERE id = 1').first<Row>();
    if (!row) return null;
    try {
      return JSON.parse(str(row, 'config_json')) as unknown;
    } catch {
      return null;
    }
  }

  async putAppConfig(config: unknown, now: number): Promise<void> {
    await this.db
      .prepare('INSERT INTO app_config (id, config_json, updated_at) VALUES (1, ?1, ?2) ON CONFLICT(id) DO UPDATE SET config_json = excluded.config_json, updated_at = excluded.updated_at')
      .bind(JSON.stringify(config), now)
      .run();
  }

  async getPurchase(purchaseToken: string): Promise<PurchaseRecord | null> {
    const row = await this.db.prepare('SELECT * FROM purchases WHERE purchase_token = ?1').bind(purchaseToken).first<Row>();
    return row ? this.toPurchase(row) : null;
  }

  async upsertPurchase(p: PurchaseRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO purchases (purchase_token, user_id, account_hash, product_id, kind, state, order_id, acknowledged, consumed, revoked_at, revoke_reason, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(purchase_token) DO UPDATE SET
           user_id = COALESCE(excluded.user_id, purchases.user_id),
           account_hash = CASE WHEN excluded.account_hash != '' THEN excluded.account_hash ELSE purchases.account_hash END,
           product_id = CASE WHEN excluded.product_id != '' AND excluded.product_id != 'unknown' THEN excluded.product_id ELSE purchases.product_id END,
           state = excluded.state,
           order_id = COALESCE(excluded.order_id, purchases.order_id),
           acknowledged = excluded.acknowledged,
           consumed = excluded.consumed,
           revoked_at = excluded.revoked_at,
           revoke_reason = excluded.revoke_reason,
           updated_at = excluded.updated_at`,
      )
      .bind(
        p.purchaseToken,
        p.userId,
        p.accountHash,
        p.productId,
        p.kind,
        p.state,
        p.orderId,
        p.acknowledged ? 1 : 0,
        p.consumed ? 1 : 0,
        p.revokedAt,
        p.revokeReason,
        p.createdAt,
        p.updatedAt,
      )
      .run();
  }

  async reattachPurchasesByAccountHash(accountHash: string, userId: string, nowMs: number): Promise<number> {
    if (!accountHash) return 0;
    const res = await this.db
      .prepare('UPDATE purchases SET user_id = ?1, updated_at = ?2 WHERE account_hash = ?3 AND user_id IS NULL')
      .bind(userId, nowMs, accountHash)
      .run();
    return res.meta.changes ?? 0;
  }

  async listPurchasesByUser(userId: string): Promise<PurchaseRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM purchases WHERE user_id = ?1 ORDER BY updated_at DESC')
      .bind(userId)
      .all<Row>();
    return (res.results ?? []).map((r) => this.toPurchase(r));
  }

  async incrementCounter(key: string, windowStart: number): Promise<number> {
    const row = await this.db
      .prepare(
        `INSERT INTO rate_counters (counter_key, window_start, count) VALUES (?1, ?2, 1)
         ON CONFLICT(counter_key) DO UPDATE SET
           count = CASE WHEN rate_counters.window_start = excluded.window_start THEN rate_counters.count + 1 ELSE 1 END,
           window_start = excluded.window_start
         RETURNING count`,
      )
      .bind(key, windowStart)
      .first<Row>();
    return Number(row?.count ?? 1);
  }

  async pruneExpired(nowSeconds: number): Promise<PruneSummary> {
    const staleRateCutoff = nowSeconds - 3600;
    const staleRefreshCutoff = nowSeconds - 7 * 86400;
    const [noncesRes, refreshRes, rateRes] = await this.db.batch([
      this.db.prepare('DELETE FROM used_nonces WHERE expires_at < ?1').bind(nowSeconds),
      this.db.prepare('DELETE FROM refresh_tokens WHERE expires_at < ?1 OR (revoked_at IS NOT NULL AND revoked_at < ?2)').bind(nowSeconds, staleRefreshCutoff),
      this.db.prepare('DELETE FROM rate_counters WHERE window_start < ?1').bind(staleRateCutoff),
    ]);
    return {
      nonces: noncesRes?.meta.changes ?? 0,
      refreshTokens: refreshRes?.meta.changes ?? 0,
      rateCounters: rateRes?.meta.changes ?? 0,
    };
  }

  private toPurchase(row: Row): PurchaseRecord {
    return {
      purchaseToken: str(row, 'purchase_token'),
      userId: (row.user_id as string | null) ?? null,
      accountHash: str(row, 'account_hash'),
      productId: str(row, 'product_id'),
      kind: str(row, 'kind') as PurchaseRecord['kind'],
      state: str(row, 'state'),
      orderId: (row.order_id as string | null) ?? null,
      acknowledged: Number(row.acknowledged ?? 0) === 1,
      consumed: Number(row.consumed ?? 0) === 1,
      revokedAt: numOrNull(row, 'revoked_at'),
      revokeReason: (row.revoke_reason as string | null) ?? null,
      createdAt: Number(row.created_at),
      updatedAt: Number(row.updated_at),
    };
  }

  private toUser(row: Row): UserRecord {
    return {
      id: str(row, 'id'),
      googleSub: str(row, 'google_sub'),
      email: str(row, 'email'),
      displayName: (row.display_name as string | null) ?? null,
      createdAt: Number(row.created_at),
      updatedAt: Number(row.updated_at),
    };
  }
}
