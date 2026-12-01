-- Secua Z2 / TEPPEKI L17, L18, L20:
-- 1. device_sessions: tracks per-(user, device) monotonic session_epoch for instant Access Token
--    revocation (logout / token theft / proof failure), DPoP JWK thumbprint (jkt), trust tier,
--    and last server-verified hardware attestation timestamp.
-- 2. dpop_jti_replay: single-use replay cache for RFC 9449 DPoP jti tokens and attestation challenges.
-- Tables are also ensured lazily in application code because Workers Builds deploys Worker code
-- independently from D1 migrations.

CREATE TABLE IF NOT EXISTS device_sessions (
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  session_epoch INTEGER NOT NULL DEFAULT 1,
  jkt TEXT,
  trust_tier TEXT NOT NULL DEFAULT 'tier_b',
  attestation_verified_at INTEGER,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, device_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dpop_jti_replay (
  jti_hash TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dpop_jti_expires
  ON dpop_jti_replay (expires_at);
