import 'dart:convert';

import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:drift/drift.dart' hide isNotNull, isNull;
import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

AuthSession _makeSession({
  required int accessExpiresAtMs,
  bool reauthRequired = false,
}) {
  return AuthSession(
    user: const AuthUser(
      id: 'user-1',
      email: 'tester@example.com',
      displayName: 'Tester',
    ),
    deviceId: 'device-1',
    accessToken: 'initial-access-jwt',
    accessExpiresAtMs: accessExpiresAtMs,
    refreshToken: 'initial-refresh-token',
    refreshExpiresAtMs: DateTime.now().millisecondsSinceEpoch + 86400000,
    reauthRequired: reauthRequired,
  );
}

ExportLogsTableCompanion _makeLog(String id, int nowMs) {
  return ExportLogsTableCompanion.insert(
    id: id,
    deviceId: 'device-1',
    startedAt: nowMs - 2000,
    finishedAt: nowMs,
    elapsedMs: 2000,
    itemCount: 15,
    totalDurationMs: 30000,
    aspectRatioLabel: '16:9',
    width: 1920,
    height: 1080,
    fps: 30,
    fitMode: 'fit',
    container: 'mp4',
    videoCodec: 'h264',
    encoderBackend: 'hw_mediacodec',
    encoderName: 'h264_mediacodec',
    videoBitrateBps: 5000000,
    audioBitrateBps: 192000,
    predictedSizeBytes: 19500000,
    actualSizeBytes: const Value(19300000),
    status: 'success',
    outputDisplayName: const Value('DAYTOOL_20261128_120000.mp4'),
    createdAt: nowMs,
    updatedAt: nowMs,
  );
}

void main() {
  test('Drift DB stores offline settings/logs/drafts and SyncService syncs deltas cleanly', () async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final store = MemorySessionStore();
    await store.writeSession(
      _makeSession(accessExpiresAtMs: DateTime.now().millisecondsSinceEpoch + 3600000),
    );

    final nowMs = DateTime.now().millisecondsSinceEpoch;
    await db.upsertLocalSetting('concat.default_image_ticks', '60', nowMs: nowMs);
    await db.insertExportLog(_makeLog('log-1', nowMs));
    await db.saveTimelineDraft(
      draftId: 'default',
      title: 'Draft 1',
      settingsJson: '{"fps":60}',
      orderedClipJsonEntries: [
        const MapEntry('clip-1', '{"id":"clip-1"}'),
        const MapEntry('clip-2', '{"id":"clip-2"}'),
      ],
    );

    expect(await db.countPendingSyncItems(), 2);
    final loadedDraft = await db.loadTimelineDraft('default');
    expect(loadedDraft.draft?.title, 'Draft 1');
    expect(loadedDraft.items.length, 2);

    var syncCalls = 0;
    Map<String, dynamic>? lastReceivedBody;
    final mockHttp = MockClient((request) async {
      syncCalls++;
      expect(request.url.path, '/v1/sync');
      lastReceivedBody = jsonDecode(request.body) as Map<String, dynamic>;
      return http.Response(
        jsonEncode({
          'serverTimeMs': nowMs + 1000,
          'deviceProfileUpdated': lastReceivedBody!['deviceProfile'] != null,
          'settings': [
            {
              'settingKey': 'concat.remote_key',
              'settingValue': '"from-other-device"',
              'updatedAt': nowMs + 500,
              'deletedAt': null,
            },
          ],
          'exportLogs': <Map<String, dynamic>>[],
        }),
        200,
        headers: {'content-type': 'application/json'},
      );
    });

    final api = ApiClient(baseUrl: 'https://api.daytool.test', httpClient: mockHttp);
    final syncService = SyncService(
      database: db,
      sessionStore: store,
      apiClient: api,
      minSyncCooldown: Duration.zero,
      deviceProfileProvider: () async => {
        'deviceId': 'device-1',
        'manufacturer': 'Google',
        'model': 'Pixel 9',
        'socModel': 'Tensor G4',
        'androidVersion': '15',
        'sdkInt': 35,
        'totalRamBytes': 12000000000,
        'codecCapabilitiesJson': '{}',
        'specHash': 'spec-hash-1',
        'updatedAt': nowMs,
      },
    );
    addTearDown(syncService.dispose);

    final ok1 = await syncService.syncIfPossible(force: true);
    expect(ok1, isTrue);
    expect(syncCalls, 1);
    expect(lastReceivedBody!['deviceProfile'], isNotNull);
    expect(await db.countPendingSyncItems(), 0);
    expect((await db.getSetting('concat.remote_key'))?.settingValue, '"from-other-device"');
    expect(syncService.state.phase, SyncPhase.synced);

    // Second sync with unchanged specHash skips deviceProfile upload
    final ok2 = await syncService.syncIfPossible(force: true);
    expect(ok2, isTrue);
    expect(syncCalls, 2);
    expect(lastReceivedBody!.containsKey('deviceProfile'), isFalse);
  });

  test('Long-offline expired Refresh Token keeps local session & logs unblocked and enters non-intrusive reauthRequired state', () async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final store = MemorySessionStore();
    // Expired access token triggers refresh flow upon online return
    await store.writeSession(
      _makeSession(accessExpiresAtMs: DateTime.now().millisecondsSinceEpoch - 10000),
    );

    final nowMs = DateTime.now().millisecondsSinceEpoch;
    await db.insertExportLog(_makeLog('log-offline-1', nowMs));

    final mockHttp = MockClient((request) async {
      expect(request.url.path, '/v1/auth/refresh');
      return http.Response(
        jsonEncode({
          'error': {
            'code': 'REFRESH_TOKEN_EXPIRED',
            'message': 'Refresh token has expired.',
          },
        }),
        401,
        headers: {'content-type': 'application/json'},
      );
    });

    final api = ApiClient(baseUrl: 'https://api.daytool.test', httpClient: mockHttp);
    final syncService = SyncService(
      database: db,
      sessionStore: store,
      apiClient: api,
      minSyncCooldown: Duration.zero,
    );
    addTearDown(syncService.dispose);

    final ok = await syncService.syncIfPossible(force: true);
    expect(ok, isFalse);
    expect(syncService.state.phase, SyncPhase.reauthRequired);
    expect(syncService.state.needsReauth, isTrue);

    // Session MUST remain intact (NOT wiped!) so user is never locked out of offline tools
    final preservedSession = await store.readSession();
    expect(preservedSession, isNotNull);
    expect(preservedSession!.reauthRequired, isTrue);
    expect(preservedSession.user.email, 'tester@example.com');

    // Local logs remain readable and writable offline
    final logs = await db.getExportLogs();
    expect(logs.length, 1);
    expect(logs.first.id, 'log-offline-1');
  });
}
