-- DAYTOOL Cloudflare D1 Initial Schema
-- Designed for minimal row reads/writes within Cloudflare D1 Free Tier.
-- All sync queries leverage composite indexes (user_id, updated_at).

-- 1. User accounts keyed immutably by Google ID Token `sub`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,                     -- UUID v4 (app-internal user ID)
  google_sub TEXT NOT NULL UNIQUE,         -- Google ID Token `sub` claim
  email TEXT NOT NULL,
  display_name TEXT,
  avatar_url TEXT,
  created_at INTEGER NOT NULL,             -- Unix epoch milliseconds
  updated_at INTEGER NOT NULL,
  last_login_at INTEGER NOT NULL
);

-- 2. Refresh tokens (hashed, rotated per device)
CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash TEXT PRIMARY KEY,             -- SHA-256 hex
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_device
  ON refresh_tokens(user_id, device_id);

-- 3. Device hardware & MediaCodec capability profiles (upserted only when spec_hash changes)
CREATE TABLE IF NOT EXISTS user_devices (
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,                 -- Per-installation UUID
  manufacturer TEXT NOT NULL,
  model TEXT NOT NULL,
  soc_model TEXT NOT NULL,
  android_version TEXT NOT NULL,
  sdk_int INTEGER NOT NULL,
  total_ram_bytes INTEGER NOT NULL,
  codec_capabilities_json TEXT NOT NULL,   -- Probed MediaCodecList JSON
  spec_hash TEXT NOT NULL,                 -- SHA-256 of profile payload
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, device_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 4. User settings (Key-Value + LWW timestamp delta sync)
CREATE TABLE IF NOT EXISTS user_settings (
  user_id TEXT NOT NULL,
  setting_key TEXT NOT NULL,
  setting_value TEXT NOT NULL,             -- JSON-encoded value
  updated_at INTEGER NOT NULL,
  deleted_at INTEGER,                      -- Soft delete (NULL = active)
  PRIMARY KEY (user_id, setting_key),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_settings_sync
  ON user_settings(user_id, updated_at);

-- 5. Export logs (predicted vs actual size, encoder backend, status)
CREATE TABLE IF NOT EXISTS export_logs (
  id TEXT PRIMARY KEY,                     -- Client-generated UUID v4 (idempotent upsert)
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  tool_id TEXT NOT NULL DEFAULT 'media_concat',
  started_at INTEGER NOT NULL,
  finished_at INTEGER NOT NULL,
  elapsed_ms INTEGER NOT NULL,
  item_count INTEGER NOT NULL,
  total_duration_ms INTEGER NOT NULL,
  aspect_ratio_label TEXT NOT NULL,
  width INTEGER NOT NULL,
  height INTEGER NOT NULL,
  fps INTEGER NOT NULL,
  fit_mode TEXT NOT NULL,                  -- 'fit' | 'fill' | 'blur'
  container TEXT NOT NULL,                 -- 'mp4' | 'mov' | 'webm' | 'mkv'
  video_codec TEXT NOT NULL,               -- 'h264' | 'hevc' | 'vp9' | 'av1' | 'mpeg4' | 'prores'
  encoder_backend TEXT NOT NULL,           -- 'hw_mediacodec' | 'sw_ffmpeg'
  encoder_name TEXT NOT NULL,
  video_bitrate_bps INTEGER NOT NULL,
  audio_bitrate_bps INTEGER NOT NULL,
  predicted_size_bytes INTEGER NOT NULL,
  actual_size_bytes INTEGER,               -- NULL when cancelled or failed
  status TEXT NOT NULL,                    -- 'success' | 'cancelled' | 'failed'
  error_message TEXT,
  output_display_name TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted_at INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_export_logs_user_sync
  ON export_logs(user_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_export_logs_user_started
  ON export_logs(user_id, started_at DESC);
