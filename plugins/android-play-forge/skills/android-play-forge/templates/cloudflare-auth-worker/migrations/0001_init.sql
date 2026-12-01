-- android-play-forge auth gateway schema (D1 / SQLite). Forward-only migrations:
-- add new files (0002_*.sql ...) instead of editing this one after it has been applied.

CREATE TABLE IF NOT EXISTS users (
  id            TEXT PRIMARY KEY,
  google_sub    TEXT NOT NULL UNIQUE,
  email         TEXT NOT NULL,
  display_name  TEXT,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
  user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id       TEXT NOT NULL,
  public_key_jwk  TEXT NOT NULL,
  risk_level      TEXT NOT NULL DEFAULT 'low',
  killed          INTEGER NOT NULL DEFAULT 0,
  created_at      INTEGER NOT NULL,
  last_seen_at    INTEGER NOT NULL,
  PRIMARY KEY (user_id, device_id)
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash    TEXT PRIMARY KEY,
  user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id     TEXT NOT NULL,
  family_id     TEXT NOT NULL,
  expires_at    INTEGER NOT NULL,
  used_at       INTEGER,
  replaced_by   TEXT,
  revoked_at    INTEGER,
  revoke_reason TEXT,
  created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_refresh_family ON refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_refresh_user ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_exp ON refresh_tokens(expires_at);

-- One-time values (DPoP jti, nonces, RTDN messageIds). Swept by the daily Cron trigger.
CREATE TABLE IF NOT EXISTS used_nonces (
  nonce_key   TEXT PRIMARY KEY,
  expires_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_used_nonces_exp ON used_nonces(expires_at);

-- Tamper-evident sharded audit log: each chain_key maintains a linear hash chain.
-- Sharding by UTC day + actor bucket eliminates single-tip lock contention across isolates.
CREATE TABLE IF NOT EXISTS audit_log (
  seq        INTEGER PRIMARY KEY AUTOINCREMENT,
  chain_key  TEXT NOT NULL DEFAULT 'global',
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL UNIQUE,
  ts         INTEGER NOT NULL,
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  detail     TEXT NOT NULL,
  UNIQUE(chain_key, prev_hash)
);
CREATE INDEX IF NOT EXISTS idx_audit_chain_seq ON audit_log(chain_key, seq DESC);

CREATE TABLE IF NOT EXISTS app_config (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  config_json TEXT NOT NULL,
  updated_at  INTEGER NOT NULL
);

-- Purchases survive user deletion in anonymized form (user_id = NULL, keyed by non-PII account_hash)
-- so legal accounting records remain intact and returning users can restore entitlements cleanly.
CREATE TABLE IF NOT EXISTS purchases (
  purchase_token TEXT PRIMARY KEY,
  user_id        TEXT REFERENCES users(id) ON DELETE SET NULL,
  account_hash   TEXT NOT NULL DEFAULT '',
  product_id     TEXT NOT NULL,
  kind           TEXT NOT NULL,
  state          TEXT NOT NULL,
  order_id       TEXT,
  acknowledged   INTEGER NOT NULL DEFAULT 0,
  consumed       INTEGER NOT NULL DEFAULT 0,
  revoked_at     INTEGER,
  revoke_reason  TEXT,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_purchases_user ON purchases(user_id);
CREATE INDEX IF NOT EXISTS idx_purchases_account_hash ON purchases(account_hash);

CREATE TABLE IF NOT EXISTS rate_counters (
  counter_key  TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_window ON rate_counters(window_start);
