-- Secua Z1 / TEPPEKI L15: device-bound sessions.
-- One public key per (user, device): the P-256 key held in the phone's secure hardware.
-- A bound session's refresh token is only rotated with a signature from that key.
-- The Worker also creates this table on first use (src/auth/device_binding.ts),
-- because Workers Builds deploys the code but not the D1 migrations.
CREATE TABLE IF NOT EXISTS device_keys (
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  public_key_spki TEXT NOT NULL,           -- base64 X.509 SubjectPublicKeyInfo (EC P-256)
  created_at INTEGER NOT NULL,             -- Unix epoch milliseconds
  PRIMARY KEY (user_id, device_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
