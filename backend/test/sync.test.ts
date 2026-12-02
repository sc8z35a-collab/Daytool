import { applyD1Migrations, env } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';
import { routeRequest } from '../src/index.js';
import { signAccessToken } from '../src/auth/jwt.js';

async function seedUser(userId: string, sub: string, email: string): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT OR IGNORE INTO users (id, google_sub, email, display_name, avatar_url, created_at, updated_at, last_login_at)
     VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?5, ?5)`,
  )
    .bind(userId, sub, email, 'Sync Tester', now)
    .run();
}

async function makeBearer(userId: string, deviceId: string, email: string): Promise<string> {
  const { token } = await signAccessToken(
    { userId, deviceId, email, ttlSeconds: 3600 },
    env.JWT_SECRET,
  );
  return `Bearer ${token}`;
}

describe('DAYTOOL Delta Sync (POST /v1/sync on Miniflare D1)', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
    await seedUser('user-sync-1', 'sub-sync-1', 'sync1@example.com');
    await seedUser('user-sync-2', 'sub-sync-2', 'sync2@example.com');
  });

  it('performs initial sync, skips unchanged device spec_hash, and syncs deltas across devices', async () => {
    const authA = await makeBearer('user-sync-1', 'device-A', 'sync1@example.com');
    const authB = await makeBearer('user-sync-1', 'device-B', 'sync1@example.com');
    const now = Date.now();

    const deviceProfileA = {
      deviceId: 'device-A',
      manufacturer: 'Google',
      model: 'Pixel 9',
      socModel: 'Tensor G4',
      androidVersion: '15',
      sdkInt: 35,
      totalRamBytes: 12_000_000_000,
      codecCapabilitiesJson: JSON.stringify({ h264: { hw: true, maxWidth: 3840 } }),
      specHash: 'hash-v1',
      updatedAt: now,
    };

    const logId1 = 'log-uuid-0001';

    // 1. Device A initial sync
    const res1 = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: authA },
        body: JSON.stringify({
          lastSyncedAt: 0,
          deviceProfile: deviceProfileA,
          settings: [
            {
              settingKey: 'concat.default_image_ticks',
              settingValue: '60',
              updatedAt: now,
              deletedAt: null,
            },
          ],
          exportLogs: [
            {
              id: logId1,
              deviceId: 'device-A',
              toolId: 'media_concat',
              startedAt: now - 5000,
              finishedAt: now,
              elapsedMs: 5000,
              itemCount: 42,
              totalDurationMs: 120000,
              aspectRatioLabel: '16:9',
              width: 1920,
              height: 1080,
              fps: 60,
              fitMode: 'fit',
              container: 'mp4',
              videoCodec: 'h264',
              encoderBackend: 'hw_mediacodec',
              encoderName: 'h264_mediacodec',
              videoBitrateBps: 8_000_000,
              audioBitrateBps: 192_000,
              predictedSizeBytes: 124_000_000,
              actualSizeBytes: 123_400_000,
              status: 'success',
              errorMessage: null,
              outputDisplayName: 'DAYTOOL_20261128_120000.mp4',
              createdAt: now,
              updatedAt: now,
              deletedAt: null,
            },
          ],
        }),
      }),
      env,
    );
    expect(res1.status).toBe(200);
    const body1 = (await res1.json()) as {
      serverTimeMs: number;
      deviceProfileUpdated: boolean;
      settings: Array<{ settingKey: string; settingValue: string }>;
      exportLogs: Array<{ id: string; actualSizeBytes: number }>;
    };
    expect(body1.deviceProfileUpdated).toBe(true);
    expect(body1.settings).toHaveLength(1);
    expect(body1.exportLogs).toHaveLength(1);
    expect(body1.exportLogs[0]!.id).toBe(logId1);

    // 2. Device A re-syncs with same specHash and lastSyncedAt -> no writes, empty delta
    const res2 = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: authA },
        body: JSON.stringify({
          lastSyncedAt: body1.serverTimeMs,
          deviceProfile: deviceProfileA,
          settings: [],
          exportLogs: [],
        }),
      }),
      env,
    );
    expect(res2.status).toBe(200);
    const body2 = (await res2.json()) as {
      deviceProfileUpdated: boolean;
      settings: unknown[];
      exportLogs: unknown[];
    };
    expect(body2.deviceProfileUpdated).toBe(false);
    expect(body2.settings).toHaveLength(0);
    expect(body2.exportLogs).toHaveLength(0);

    // 3. Device B updates setting and adds a new log
    const later = body1.serverTimeMs + 5000;
    const resB = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: authB },
        body: JSON.stringify({
          lastSyncedAt: 0,
          settings: [
            {
              settingKey: 'concat.default_image_ticks',
              settingValue: '40',
              updatedAt: later,
              deletedAt: null,
            },
          ],
          exportLogs: [],
        }),
      }),
      env,
    );
    expect(resB.status).toBe(200);
    const bodyB = (await resB.json()) as {
      settings: Array<{ settingKey: string; settingValue: string }>;
      exportLogs: Array<{ id: string }>;
    };
    expect(bodyB.settings.find((s) => s.settingKey === 'concat.default_image_ticks')?.settingValue).toBe('40');
    expect(bodyB.exportLogs.some((l) => l.id === logId1)).toBe(true);

    // 4. Device A pulls delta since body1.serverTimeMs -> receives updated setting '40'
    const resA2 = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: authA },
        body: JSON.stringify({
          lastSyncedAt: body1.serverTimeMs,
          settings: [],
          exportLogs: [],
        }),
      }),
      env,
    );
    expect(resA2.status).toBe(200);
    const bodyA2 = (await resA2.json()) as {
      settings: Array<{ settingKey: string; settingValue: string }>;
      exportLogs: Array<{ id: string }>;
    };
    expect(bodyA2.settings).toHaveLength(1);
    expect(bodyA2.settings[0]!.settingValue).toBe('40');
    expect(bodyA2.exportLogs).toHaveLength(0);

    // 5. Cross-user isolation: user-sync-2 cannot overwrite user-sync-1's export log id
    const authUser2 = await makeBearer('user-sync-2', 'device-X', 'sync2@example.com');
    const resCross = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: authUser2 },
        body: JSON.stringify({
          lastSyncedAt: 0,
          settings: [],
          exportLogs: [
            {
              id: logId1, // collides with user-sync-1's log ID
              deviceId: 'device-X',
              toolId: 'media_concat',
              startedAt: later,
              finishedAt: later + 100,
              elapsedMs: 100,
              itemCount: 1,
              totalDurationMs: 1000,
              aspectRatioLabel: '1:1',
              width: 1080,
              height: 1080,
              fps: 30,
              fitMode: 'fill',
              container: 'mp4',
              videoCodec: 'h264',
              encoderBackend: 'sw_ffmpeg',
              encoderName: 'libx264',
              videoBitrateBps: 1_000_000,
              audioBitrateBps: 128_000,
              predictedSizeBytes: 1000,
              actualSizeBytes: 999,
              status: 'failed',
              errorMessage: 'hijack attempt',
              outputDisplayName: null,
              createdAt: later,
              updatedAt: later + 10000,
              deletedAt: null,
            },
          ],
        }),
      }),
      env,
    );
    expect(resCross.status).toBe(200);

    const row = await env.DB.prepare('SELECT user_id, status FROM export_logs WHERE id = ?1')
      .bind(logId1)
      .first<{ user_id: string; status: string }>();
    expect(row?.user_id).toBe('user-sync-1');
    expect(row?.status).toBe('success');
  });

  it('clamps far-future client updatedAt to prevent sync cursor and LWW poisoning', async () => {
    const auth = await makeBearer('user-sync-2', 'device-skew', 'sync2@example.com');
    const beforeMs = Date.now();
    const farFutureMs = beforeMs + 365 * 24 * 60 * 60 * 1000; // +1 year attack

    const res = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({
          lastSyncedAt: 0,
          settings: [
            {
              settingKey: 'skew.test',
              settingValue: 'poisoned',
              updatedAt: farFutureMs,
              deletedAt: null,
            },
          ],
          exportLogs: [],
        }),
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      serverTimeMs: number;
      settings: Array<{ settingKey: string; updatedAt: number }>;
    };
    const afterMs = Date.now();
    const stored = body.settings.find((s) => s.settingKey === 'skew.test');
    expect(stored).toBeDefined();
    expect(stored!.updatedAt).toBeLessThanOrEqual(afterMs + 60_000);
    expect(body.serverTimeMs).toBeLessThanOrEqual(afterMs + 60_000);
  });

  it('rejects cross-device deviceProfile spoofing and terminates pagination when >500 rows share updated_at', async () => {
    const auth = await makeBearer('user-sync-2', 'device-real', 'sync2@example.com');
    const spoofRes = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({
          lastSyncedAt: 0,
          deviceProfile: {
            deviceId: 'device-other',
            manufacturer: 'Evil',
            model: 'Spoof',
            socModel: 'X',
            androidVersion: '15',
            sdkInt: 35,
            totalRamBytes: 1024,
            codecCapabilitiesJson: '{}',
            specHash: 'spoof-hash',
            updatedAt: Date.now(),
          },
          settings: [],
          exportLogs: [],
        }),
      }),
      env,
    );
    expect(spoofRes.status).toBe(403);

    // Seed 505 settings sharing the exact same updated_at timestamp
    const sameTs = Date.now() + 10_000;
    const batchStmts: D1PreparedStatement[] = [];
    for (let i = 0; i < 505; i++) {
      batchStmts.push(
        env.DB.prepare(
          `INSERT INTO user_settings (user_id, setting_key, setting_value, updated_at, deleted_at)
           VALUES ('user-sync-2', ?1, 'v', ?2, NULL)`,
        ).bind(`same_ts_${String(i).padStart(4, '0')}`, sameTs),
      );
    }
    await env.DB.batch(batchStmts);

    const p1Res = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({ lastSyncedAt: sameTs - 1, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(p1Res.status).toBe(200);
    const p1 = (await p1Res.json()) as {
      serverTimeMs: number;
      hasMore: boolean;
      settings: Array<{ settingKey: string }>;
    };
    // Must advance cursor strictly past sameTs - 1 and drain all 505 rows at sameTs
    expect(p1.serverTimeMs).toBe(sameTs);
    expect(p1.settings.length).toBeGreaterThanOrEqual(505);

    // Next pull from sameTs must terminate with hasMore=false
    const p2Res = await routeRequest(
      new Request('https://api.daytool.test/v1/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: auth },
        body: JSON.stringify({ lastSyncedAt: p1.serverTimeMs, settings: [], exportLogs: [] }),
      }),
      env,
    );
    expect(p2Res.status).toBe(200);
    const p2 = (await p2Res.json()) as { hasMore: boolean };
    expect(p2.hasMore).toBe(false);
  });
});
