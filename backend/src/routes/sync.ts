import { Env, HttpError, jsonResponse } from '../env.js';
import { authenticateRequest } from '../auth/middleware.js';
import { parseJsonBody, validateSyncRequest } from '../validation/schemas.js';

interface SettingRow {
  setting_key: string;
  setting_value: string;
  updated_at: number;
  deleted_at: number | null;
}

interface ExportLogRow {
  id: string;
  device_id: string;
  tool_id: string;
  started_at: number;
  finished_at: number;
  elapsed_ms: number;
  item_count: number;
  total_duration_ms: number;
  aspect_ratio_label: string;
  width: number;
  height: number;
  fps: number;
  fit_mode: string;
  container: string;
  video_codec: string;
  encoder_backend: string;
  encoder_name: string;
  video_bitrate_bps: number;
  audio_bitrate_bps: number;
  predicted_size_bytes: number;
  actual_size_bytes: number | null;
  status: string;
  error_message: string | null;
  output_display_name: string | null;
  created_at: number;
  updated_at: number;
  deleted_at: number | null;
}

/** Maximum rows returned per table in one delta page. */
export const DELTA_PAGE_LIMIT = 500;
const SAME_TS_DRAIN_LIMIT = 2000;

/** Bound client clock skew ahead of server time to prevent cursor/LWW poisoning. */
export const MAX_CLIENT_FUTURE_SKEW_MS = 60_000;

function clampSyncTimestamp(clientUpdatedAt: number, serverTimeMs: number): number {
  const upperBound = serverTimeMs + MAX_CLIENT_FUTURE_SKEW_MS;
  return Math.min(Math.max(clientUpdatedAt, serverTimeMs), upperBound);
}

function clampDeletedAt(clientDeletedAt: number | null, serverTimeMs: number): number | null {
  if (clientDeletedAt === null) return null;
  if (!Number.isFinite(clientDeletedAt)) return serverTimeMs;
  return Math.max(0, Math.min(clientDeletedAt, serverTimeMs + MAX_CLIENT_FUTURE_SKEW_MS));
}

function clampClientTimestampUpper(clientTs: number, serverTimeMs: number): number {
  if (!Number.isFinite(clientTs)) return serverTimeMs;
  return Math.max(0, Math.min(clientTs, serverTimeMs + MAX_CLIENT_FUTURE_SKEW_MS));
}

export async function handleSync(request: Request, env: Env): Promise<Response> {
  const auth = await authenticateRequest(request, env);
  const body = validateSyncRequest(await parseJsonBody(request));
  const serverTimeMs = Date.now();

  const statements: D1PreparedStatement[] = [];
  let deviceProfileUpdated = false;

  // 1. Upsert device profile only when spec_hash differs (saves D1 write quota)
  if (body.deviceProfile) {
    const dp = body.deviceProfile;
    if (dp.deviceId !== auth.deviceId) {
      throw new HttpError(
        403,
        'DEVICE_ID_MISMATCH',
        'deviceProfile.deviceId must match the authenticated deviceId.',
      );
    }
    const existingDevice = await env.DB.prepare(
      'SELECT spec_hash FROM user_devices WHERE user_id = ?1 AND device_id = ?2',
    )
      .bind(auth.userId, dp.deviceId)
      .first<{ spec_hash: string }>();

    if (!existingDevice || existingDevice.spec_hash !== dp.specHash) {
      deviceProfileUpdated = true;
      statements.push(
        env.DB.prepare(
          `INSERT INTO user_devices (
             user_id, device_id, manufacturer, model, soc_model,
             android_version, sdk_int, total_ram_bytes,
             codec_capabilities_json, spec_hash, updated_at
           )
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
           ON CONFLICT(user_id, device_id) DO UPDATE SET
             manufacturer = excluded.manufacturer,
             model = excluded.model,
             soc_model = excluded.soc_model,
             android_version = excluded.android_version,
             sdk_int = excluded.sdk_int,
             total_ram_bytes = excluded.total_ram_bytes,
             codec_capabilities_json = excluded.codec_capabilities_json,
             spec_hash = excluded.spec_hash,
             updated_at = excluded.updated_at`,
        ).bind(
          auth.userId,
          dp.deviceId,
          dp.manufacturer,
          dp.model,
          dp.socModel,
          dp.androidVersion,
          dp.sdkInt,
          dp.totalRamBytes,
          dp.codecCapabilitiesJson,
          dp.specHash,
          clampSyncTimestamp(dp.updatedAt, serverTimeMs),
        ),
      );
    }
  }

  // 2. LWW upsert for user settings: store effectiveUpdatedAt (>= serverTimeMs) for delta
  //    visibility, but evaluate LWW conflict resolution against the client's upper-clamped
  //    timestamp so stale offline edits cannot overwrite newer values or resurrect tombstones.
  for (const s of body.settings) {
    const clientUpdatedAt = clampClientTimestampUpper(s.updatedAt, serverTimeMs);
    const effectiveUpdatedAt = clampSyncTimestamp(s.updatedAt, serverTimeMs);
    const rawDeletedAt = clampDeletedAt(s.deletedAt, serverTimeMs);
    const effectiveDeletedAt =
      rawDeletedAt === null ? null : Math.min(rawDeletedAt, effectiveUpdatedAt);
    statements.push(
      env.DB.prepare(
        `INSERT INTO user_settings (user_id, setting_key, setting_value, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(user_id, setting_key) DO UPDATE SET
           setting_value = excluded.setting_value,
           updated_at = excluded.updated_at,
           deleted_at = excluded.deleted_at
         WHERE ?6 >= user_settings.updated_at`,
      ).bind(
        auth.userId,
        s.settingKey,
        s.settingValue,
        effectiveUpdatedAt,
        effectiveDeletedAt,
        clientUpdatedAt,
      ),
    );
  }

  // 3. Idempotent upsert for export logs (owned strictly by authenticated user)
  for (const log of body.exportLogs) {
    const effectiveStartedAt = clampClientTimestampUpper(log.startedAt, serverTimeMs);
    const effectiveFinishedAt = Math.max(
      effectiveStartedAt,
      clampClientTimestampUpper(log.finishedAt, serverTimeMs),
    );
    const effectiveCreatedAt = clampClientTimestampUpper(log.createdAt, serverTimeMs);
    const clientUpdatedAt = clampClientTimestampUpper(log.updatedAt, serverTimeMs);
    const effectiveUpdatedAt = clampSyncTimestamp(log.updatedAt, serverTimeMs);
    const rawDeletedAt = clampDeletedAt(log.deletedAt, serverTimeMs);
    const effectiveDeletedAt =
      rawDeletedAt === null ? null : Math.min(rawDeletedAt, effectiveUpdatedAt);
    statements.push(
      env.DB.prepare(
        `INSERT INTO export_logs (
           id, user_id, device_id, tool_id, started_at, finished_at, elapsed_ms,
           item_count, total_duration_ms, aspect_ratio_label, width, height, fps,
           fit_mode, container, video_codec, encoder_backend, encoder_name,
           video_bitrate_bps, audio_bitrate_bps, predicted_size_bytes, actual_size_bytes,
           status, error_message, output_display_name, created_at, updated_at, deleted_at
         )
         VALUES (
           ?1, ?2, ?3, ?4, ?5, ?6, ?7,
           ?8, ?9, ?10, ?11, ?12, ?13,
           ?14, ?15, ?16, ?17, ?18,
           ?19, ?20, ?21, ?22,
           ?23, ?24, ?25, ?26, ?27, ?28
         )
         ON CONFLICT(id) DO UPDATE SET
           finished_at = excluded.finished_at,
           elapsed_ms = excluded.elapsed_ms,
           actual_size_bytes = excluded.actual_size_bytes,
           status = excluded.status,
           error_message = excluded.error_message,
           output_display_name = excluded.output_display_name,
           updated_at = excluded.updated_at,
           deleted_at = excluded.deleted_at
         WHERE export_logs.user_id = excluded.user_id
           AND ?29 >= export_logs.updated_at`,
      ).bind(
        log.id,
        auth.userId,
        log.deviceId,
        log.toolId,
        effectiveStartedAt,
        effectiveFinishedAt,
        log.elapsedMs,
        log.itemCount,
        log.totalDurationMs,
        log.aspectRatioLabel,
        log.width,
        log.height,
        log.fps,
        log.fitMode,
        log.container,
        log.videoCodec,
        log.encoderBackend,
        log.encoderName,
        log.videoBitrateBps,
        log.audioBitrateBps,
        log.predictedSizeBytes,
        log.actualSizeBytes,
        log.status,
        log.errorMessage,
        log.outputDisplayName,
        effectiveCreatedAt,
        effectiveUpdatedAt,
        effectiveDeletedAt,
        clientUpdatedAt,
      ),
    );
  }

  // Execute all writes in a single D1 batch round-trip when needed
  if (statements.length > 0) {
    await env.DB.batch(statements);
  }

  // 4. Delta read using composite indexes (user_id, updated_at) in one batch.
  // Fetch DELTA_PAGE_LIMIT + 1 rows so an exact full page does not falsely report hasMore=true.
  const [settingsResult, logsResult] = await env.DB.batch([
    env.DB.prepare(
      `SELECT setting_key, setting_value, updated_at, deleted_at
       FROM user_settings
       WHERE user_id = ?1 AND updated_at > ?2
       ORDER BY updated_at ASC, setting_key ASC
       LIMIT ?3`,
    ).bind(auth.userId, body.lastSyncedAt, DELTA_PAGE_LIMIT + 1),
    env.DB.prepare(
      `SELECT id, device_id, tool_id, started_at, finished_at, elapsed_ms,
              item_count, total_duration_ms, aspect_ratio_label, width, height, fps,
              fit_mode, container, video_codec, encoder_backend, encoder_name,
              video_bitrate_bps, audio_bitrate_bps, predicted_size_bytes, actual_size_bytes,
              status, error_message, output_display_name, created_at, updated_at, deleted_at
       FROM export_logs
       WHERE user_id = ?1 AND updated_at > ?2
       ORDER BY updated_at ASC, id ASC
       LIMIT ?3`,
    ).bind(auth.userId, body.lastSyncedAt, DELTA_PAGE_LIMIT + 1),
  ]);

  const rawSettings = (settingsResult?.results ?? []) as unknown as SettingRow[];
  const hasMoreSettings = rawSettings.length > DELTA_PAGE_LIMIT;
  let remoteSettings = rawSettings.slice(0, DELTA_PAGE_LIMIT).map((r) => ({
    settingKey: r.setting_key,
    settingValue: r.setting_value,
    updatedAt: r.updated_at,
    deletedAt: r.deleted_at,
  }));

  const rawLogs = (logsResult?.results ?? []) as unknown as ExportLogRow[];
  const hasMoreLogs = rawLogs.length > DELTA_PAGE_LIMIT;
  let remoteLogs = rawLogs.slice(0, DELTA_PAGE_LIMIT).map((r) => ({
    id: r.id,
    deviceId: r.device_id,
    toolId: r.tool_id,
    startedAt: r.started_at,
    finishedAt: r.finished_at,
    elapsedMs: r.elapsed_ms,
    itemCount: r.item_count,
    totalDurationMs: r.total_duration_ms,
    aspectRatioLabel: r.aspect_ratio_label,
    width: r.width,
    height: r.height,
    fps: r.fps,
    fitMode: r.fit_mode,
    container: r.container,
    videoCodec: r.video_codec,
    encoderBackend: r.encoder_backend,
    encoderName: r.encoder_name,
    videoBitrateBps: r.video_bitrate_bps,
    audioBitrateBps: r.audio_bitrate_bps,
    predictedSizeBytes: r.predicted_size_bytes,
    actualSizeBytes: r.actual_size_bytes,
    status: r.status,
    errorMessage: r.error_message,
    outputDisplayName: r.output_display_name,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    deletedAt: r.deleted_at,
  }));

  let nextSyncedAt = Math.max(
    serverTimeMs,
    Math.min(body.lastSyncedAt, serverTimeMs + MAX_CLIENT_FUTURE_SKEW_MS),
  );
  for (const s of remoteSettings) {
    if (s.updatedAt > nextSyncedAt) nextSyncedAt = s.updatedAt;
  }
  for (const l of remoteLogs) {
    if (l.updatedAt > nextSyncedAt) nextSyncedAt = l.updatedAt;
  }

  // More rows exist beyond this page. Jumping the cursor to "now" would skip them
  // forever, so resume just before the earliest cut point instead (rows sharing that
  // timestamp are re-sent; the client upserts them idempotently) and tell the client
  // to pull again. If an entire page shares one timestamp (so cut - 1 <= lastSyncedAt),
  // fetch all remaining rows at that timestamp and advance past it to avoid an
  // infinite pagination loop.
  const cutPoints: number[] = [];
  if (hasMoreSettings && remoteSettings.length > 0) {
    cutPoints.push(remoteSettings[remoteSettings.length - 1]!.updatedAt);
  }
  if (hasMoreLogs && remoteLogs.length > 0) {
    cutPoints.push(remoteLogs[remoteLogs.length - 1]!.updatedAt);
  }
  let hasMore = cutPoints.length > 0;
  if (hasMore) {
    const minCut = Math.min(...cutPoints);
    // Keep cross-table results strictly within the page cut boundary so rows beyond minCut
    // are not emitted ahead of the returned pagination cursor.
    remoteSettings = remoteSettings.filter((s) => s.updatedAt <= minCut);
    remoteLogs = remoteLogs.filter((l) => l.updatedAt <= minCut);
    if (minCut - 1 <= body.lastSyncedAt) {
      // Entire page shares timestamp `minCut`: drain remaining rows at `minCut` and advance cursor to `minCut`.
      const [extraSettingsRes, extraLogsRes, moreSettingsRes, moreLogsRes] = await env.DB.batch([
        env.DB.prepare(
          `SELECT setting_key, setting_value, updated_at, deleted_at
           FROM user_settings
           WHERE user_id = ?1 AND updated_at = ?2
           ORDER BY setting_key ASC
           LIMIT ?3`,
        ).bind(auth.userId, minCut, SAME_TS_DRAIN_LIMIT + 1),
        env.DB.prepare(
          `SELECT id, device_id, tool_id, started_at, finished_at, elapsed_ms,
                  item_count, total_duration_ms, aspect_ratio_label, width, height, fps,
                  fit_mode, container, video_codec, encoder_backend, encoder_name,
                  video_bitrate_bps, audio_bitrate_bps, predicted_size_bytes, actual_size_bytes,
                  status, error_message, output_display_name, created_at, updated_at, deleted_at
           FROM export_logs
           WHERE user_id = ?1 AND updated_at = ?2
           ORDER BY id ASC
           LIMIT ?3`,
        ).bind(auth.userId, minCut, SAME_TS_DRAIN_LIMIT + 1),
        env.DB.prepare(
          `SELECT 1 AS has_row FROM user_settings WHERE user_id = ?1 AND updated_at > ?2 LIMIT 1`,
        ).bind(auth.userId, minCut),
        env.DB.prepare(
          `SELECT 1 AS has_row FROM export_logs WHERE user_id = ?1 AND updated_at > ?2 LIMIT 1`,
        ).bind(auth.userId, minCut),
      ]);
      const extraSettings = (extraSettingsRes?.results ?? []) as unknown as SettingRow[];
      const extraLogs = (extraLogsRes?.results ?? []) as unknown as ExportLogRow[];
      if (extraSettings.length > SAME_TS_DRAIN_LIMIT || extraLogs.length > SAME_TS_DRAIN_LIMIT) {
        throw new HttpError(
          500,
          'SYNC_SAME_TIMESTAMP_OVERFLOW',
          'Too many records share a single updatedAt millisecond; refusing to truncate sync page.',
        );
      }
      const seenKeys = new Set(remoteSettings.map((s) => s.settingKey));
      for (const r of extraSettings) {
        if (!seenKeys.has(r.setting_key)) {
          remoteSettings.push({
            settingKey: r.setting_key,
            settingValue: r.setting_value,
            updatedAt: r.updated_at,
            deletedAt: r.deleted_at,
          });
        }
      }
      const seenLogIds = new Set(remoteLogs.map((l) => l.id));
      for (const r of extraLogs) {
        if (!seenLogIds.has(r.id)) {
          remoteLogs.push({
            id: r.id,
            deviceId: r.device_id,
            toolId: r.tool_id,
            startedAt: r.started_at,
            finishedAt: r.finished_at,
            elapsedMs: r.elapsed_ms,
            itemCount: r.item_count,
            totalDurationMs: r.total_duration_ms,
            aspectRatioLabel: r.aspect_ratio_label,
            width: r.width,
            height: r.height,
            fps: r.fps,
            fitMode: r.fit_mode,
            container: r.container,
            videoCodec: r.video_codec,
            encoderBackend: r.encoder_backend,
            encoderName: r.encoder_name,
            videoBitrateBps: r.video_bitrate_bps,
            audioBitrateBps: r.audio_bitrate_bps,
            predictedSizeBytes: r.predicted_size_bytes,
            actualSizeBytes: r.actual_size_bytes,
            status: r.status,
            errorMessage: r.error_message,
            outputDisplayName: r.output_display_name,
            createdAt: r.created_at,
            updatedAt: r.updated_at,
            deletedAt: r.deleted_at,
          });
        }
      }
      nextSyncedAt = minCut;
      hasMore =
        (moreSettingsRes?.results?.length ?? 0) > 0 || (moreLogsRes?.results?.length ?? 0) > 0;
    } else {
      nextSyncedAt = minCut - 1;
    }
  }

  return jsonResponse({
    serverTimeMs: nextSyncedAt,
    hasMore,
    deviceProfileUpdated,
    appliedSettingsCount: body.settings.length,
    appliedLogsCount: body.exportLogs.length,
    settings: remoteSettings,
    exportLogs: remoteLogs,
  });
}
