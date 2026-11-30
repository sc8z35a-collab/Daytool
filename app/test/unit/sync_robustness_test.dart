import 'dart:async';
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

AuthSession _session() => AuthSession(
      user: const AuthUser(id: 'u1', email: 'tester@example.com', displayName: 'T'),
      deviceId: 'device-1',
      accessToken: 'access',
      accessExpiresAtMs: DateTime.now().millisecondsSinceEpoch + 3600000,
      refreshToken: 'refresh',
      refreshExpiresAtMs: DateTime.now().millisecondsSinceEpoch + 86400000,
      reauthRequired: false,
    );

ExportLogsTableCompanion _log(String id, int nowMs, {String? audioCodec}) {
  return ExportLogsTableCompanion.insert(
    id: id,
    deviceId: 'device-1',
    startedAt: nowMs - 1000,
    finishedAt: nowMs,
    elapsedMs: 1000,
    itemCount: 1,
    totalDurationMs: 1000,
    aspectRatioLabel: 'auto',
    width: 1920,
    height: 1080,
    fps: 30,
    fitMode: 'fit',
    container: 'mp4',
    videoCodec: 'h264',
    encoderBackend: 'sw_ffmpeg',
    encoderName: 'libx264',
    videoBitrateBps: 8000000,
    audioBitrateBps: 192000,
    audioCodec: Value(audioCodec),
    predictedSizeBytes: 1000,
    status: 'success',
    createdAt: nowMs,
    updatedAt: nowMs,
  );
}

http.Response _ok(Map<String, dynamic> body) => http.Response(
      jsonEncode(body),
      200,
      headers: {'content-type': 'application/json; charset=utf-8'},
    );

Future<(AppDatabase, MemorySessionStore)> _setup() async {
  final db = AppDatabase(NativeDatabase.memory());
  final store = MemorySessionStore();
  await store.writeSession(_session());
  return (db, store);
}

void main() {
  test('an edit made while the request is in flight stays pending and is not clobbered by the echo', () async {
    final (db, store) = await _setup();
    addTearDown(db.close);
    final t0 = DateTime.now().millisecondsSinceEpoch;
    await db.upsertLocalSetting('k', '"v1"', nowMs: t0);

    var calls = 0;
    final api = ApiClient(
      baseUrl: 'https://api.daytool.test',
      httpClient: MockClient((request) async {
        calls++;
        final body = jsonDecode(request.body) as Map<String, dynamic>;
        if (calls == 1) {
          expect((body['settings'] as List).single['settingValue'], '"v1"');
          // User edits the same key while the upload is in flight
          await db.upsertLocalSetting('k', '"v2"', nowMs: t0 + 10);
          return _ok({
            'serverTimeMs': t0 + 100,
            'settings': [
              {'settingKey': 'k', 'settingValue': '"v1"', 'updatedAt': t0 + 100, 'deletedAt': null},
            ],
            'exportLogs': <Object>[],
          });
        }
        expect((body['settings'] as List).single['settingValue'], '"v2"');
        return _ok({'serverTimeMs': t0 + 200, 'settings': <Object>[], 'exportLogs': <Object>[]});
      }),
    );
    final sync = SyncService(database: db, sessionStore: store, apiClient: api, minSyncCooldown: Duration.zero);
    addTearDown(sync.dispose);

    expect(await sync.syncIfPossible(force: true), isTrue);
    expect((await db.getSetting('k'))!.settingValue, '"v2"'); // echo of v1 did not overwrite
    expect(await db.countPendingSyncItems(), 1); // v2 still pending

    expect(await sync.syncIfPossible(force: true), isTrue);
    expect(calls, 2);
    expect(await db.countPendingSyncItems(), 0);
  });

  test('more than 200 pending logs are uploaded across several bounded rounds', () async {
    final (db, store) = await _setup();
    addTearDown(db.close);
    final now = DateTime.now().millisecondsSinceEpoch;
    for (var i = 0; i < 450; i++) {
      await db.insertExportLog(_log('log-$i', now + i));
    }
    expect(await db.countPendingSyncItems(), 450);

    final batchSizes = <int>[];
    final api = ApiClient(
      baseUrl: 'https://api.daytool.test',
      httpClient: MockClient((request) async {
        final body = jsonDecode(request.body) as Map<String, dynamic>;
        final logs = body['exportLogs'] as List;
        batchSizes.add(logs.length);
        expect(logs.length, lessThanOrEqualTo(AppDatabase.syncBatchLimit));
        return _ok({'serverTimeMs': now + 10000 + batchSizes.length, 'settings': <Object>[], 'exportLogs': <Object>[]});
      }),
    );
    final sync = SyncService(database: db, sessionStore: store, apiClient: api, minSyncCooldown: Duration.zero);
    addTearDown(sync.dispose);

    expect(await sync.syncIfPossible(force: true), isTrue);
    expect(batchSizes, [200, 200, 50]);
    expect(await db.countPendingSyncItems(), 0);
  });

  test('hasMore pages are pulled until the server says the delta is complete', () async {
    final (db, store) = await _setup();
    addTearDown(db.close);
    final cursors = <int>[];
    final api = ApiClient(
      baseUrl: 'https://api.daytool.test',
      httpClient: MockClient((request) async {
        final body = jsonDecode(request.body) as Map<String, dynamic>;
        cursors.add(body['lastSyncedAt'] as int);
        final page = cursors.length;
        return _ok({
          'serverTimeMs': 1000 * page,
          'hasMore': page < 3,
          'settings': [
            {'settingKey': 'remote.$page', 'settingValue': '"$page"', 'updatedAt': 1000 * page, 'deletedAt': null},
          ],
          'exportLogs': <Object>[],
        });
      }),
    );
    final sync = SyncService(database: db, sessionStore: store, apiClient: api, minSyncCooldown: Duration.zero);
    addTearDown(sync.dispose);

    expect(await sync.syncIfPossible(force: true), isTrue);
    expect(cursors, [0, 1000, 2000]);
    expect(await db.getLastSyncedAt(), 3000);
    for (var page = 1; page <= 3; page++) {
      expect(await db.getSetting('remote.$page'), isNotNull);
    }
  });

  test('a server without audioCodec never erases the locally recorded codec', () async {
    final (db, _) = await _setup();
    addTearDown(db.close);
    final now = DateTime.now().millisecondsSinceEpoch;
    await db.insertExportLog(_log('log-a', now, audioCodec: 'flac'));
    await db.markExportLogsSynced({'log-a': now});

    final remote = jsonDecode(jsonEncode({
      'id': 'log-a',
      'deviceId': 'device-1',
      'toolId': 'media_concat',
      'startedAt': now - 1000,
      'finishedAt': now,
      'elapsedMs': 1000,
      'itemCount': 1,
      'totalDurationMs': 1000,
      'aspectRatioLabel': 'auto',
      'width': 1920,
      'height': 1080,
      'fps': 30,
      'fitMode': 'fit',
      'container': 'mkv',
      'videoCodec': 'av1',
      'encoderBackend': 'sw_ffmpeg',
      'encoderName': 'libaom-av1',
      'videoBitrateBps': 4000000,
      'audioBitrateBps': 950000,
      'predictedSizeBytes': 1000,
      'actualSizeBytes': 900,
      'status': 'success',
      'errorMessage': null,
      'outputDisplayName': 'x.mkv',
      'createdAt': now,
      'updatedAt': now + 5,
      'deletedAt': null,
    })) as Map<String, dynamic>;
    await db.applyRemoteExportLogs([remote]);

    final row = (await db.getExportLogs()).single;
    expect(row.audioCodec, 'flac');
    expect(row.actualSizeBytes, 900); // other columns were updated
  });

  test('timeouts are reported as offline instead of a generic error', () async {
    final (db, store) = await _setup();
    addTearDown(db.close);
    final api = ApiClient(
      baseUrl: 'https://api.daytool.test',
      httpClient: MockClient((_) async => throw TimeoutException('slow')),
    );
    final sync = SyncService(database: db, sessionStore: store, apiClient: api, minSyncCooldown: Duration.zero);
    addTearDown(sync.dispose);

    expect(await sync.syncIfPossible(force: true), isFalse);
    expect(sync.state.phase, SyncPhase.offline);
  });

  test('error bodies are decoded as UTF-8 even without a charset', () async {
    final api = ApiClient(
      baseUrl: 'https://api.daytool.test',
      httpClient: MockClient(
        (_) async => http.Response.bytes(
          utf8.encode(jsonEncode({
            'error': {'code': 'VALIDATION_ERROR', 'message': '入力が不正です'},
          })),
          400,
          headers: {'content-type': 'application/json'},
        ),
      ),
    );
    await expectLater(
      api.refreshSession(refreshToken: 'r', deviceId: 'd'),
      throwsA(
        isA<ApiException>()
            .having((e) => e.code, 'code', 'VALIDATION_ERROR')
            .having((e) => e.message, 'message', '入力が不正です'),
      ),
    );
  });

  test('a sync inside the cooldown is retried once the cooldown ends', () async {
    final (db, store) = await _setup();
    addTearDown(db.close);
    var calls = 0;
    final api = ApiClient(
      baseUrl: 'https://api.daytool.test',
      httpClient: MockClient((_) async {
        calls++;
        return _ok({'serverTimeMs': 10 + calls, 'settings': <Object>[], 'exportLogs': <Object>[]});
      }),
    );
    final sync = SyncService(
      database: db,
      sessionStore: store,
      apiClient: api,
      minSyncCooldown: const Duration(milliseconds: 300),
    );
    addTearDown(sync.dispose);

    expect(await sync.syncIfPossible(), isTrue);
    await db.upsertLocalSetting('late', '"x"');
    expect(await sync.syncIfPossible(), isFalse); // throttled
    await Future<void>.delayed(const Duration(milliseconds: 700));
    expect(calls, 2);
    expect(await db.countPendingSyncItems(), 0);
  });

  test('schema v1 databases migrate: audio_codec column + per-draft clip ids', () async {
    final executor = NativeDatabase.memory(
      setup: (raw) {
        raw.execute('''
CREATE TABLE user_settings (setting_key TEXT NOT NULL, setting_value TEXT NOT NULL,
  updated_at INTEGER NOT NULL, deleted_at INTEGER NULL,
  sync_status INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (setting_key));''');
        raw.execute('''
CREATE TABLE export_logs (id TEXT NOT NULL, device_id TEXT NOT NULL,
  tool_id TEXT NOT NULL DEFAULT 'media_concat', started_at INTEGER NOT NULL,
  finished_at INTEGER NOT NULL, elapsed_ms INTEGER NOT NULL, item_count INTEGER NOT NULL,
  total_duration_ms INTEGER NOT NULL, aspect_ratio_label TEXT NOT NULL, width INTEGER NOT NULL,
  height INTEGER NOT NULL, fps INTEGER NOT NULL, fit_mode TEXT NOT NULL, container TEXT NOT NULL,
  video_codec TEXT NOT NULL, encoder_backend TEXT NOT NULL, encoder_name TEXT NOT NULL,
  video_bitrate_bps INTEGER NOT NULL, audio_bitrate_bps INTEGER NOT NULL,
  predicted_size_bytes INTEGER NOT NULL, actual_size_bytes INTEGER NULL, status TEXT NOT NULL,
  error_message TEXT NULL, output_display_name TEXT NULL, created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL, deleted_at INTEGER NULL,
  sync_status INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (id));''');
        raw.execute('CREATE TABLE sync_meta (key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (key));');
        raw.execute('''
CREATE TABLE timeline_drafts (id TEXT NOT NULL, title TEXT NOT NULL, settings_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL, PRIMARY KEY (id));''');
        raw.execute('''
CREATE TABLE timeline_draft_items (id TEXT NOT NULL, draft_id TEXT NOT NULL,
  position INTEGER NOT NULL, clip_json TEXT NOT NULL, PRIMARY KEY (id));''');
        raw.execute(
          "INSERT INTO export_logs VALUES ('old', 'd', 'media_concat', 1, 2, 1, 1, 1, 'auto', 1920, 1080, 30, 'fit', 'mp4', 'h264', 'sw_ffmpeg', 'libx264', 1, 1, 1, NULL, 'success', NULL, NULL, 1, 1, NULL, 0);",
        );
        raw.execute("INSERT INTO timeline_drafts VALUES ('A', 'A', '{}', 1);");
        raw.execute("INSERT INTO timeline_draft_items VALUES ('clip-1', 'A', 0, '{}');");
        raw.execute('PRAGMA user_version = 1;');
      },
    );
    final db = AppDatabase(executor);
    addTearDown(db.close);

    final logs = await db.getExportLogs();
    expect(logs.single.id, 'old');
    expect(logs.single.audioCodec, isNull);

    // Same clip id in a second draft must not hit the old UNIQUE(id) constraint
    await db.saveTimelineDraft(
      draftId: 'B',
      title: 'B',
      settingsJson: '{}',
      orderedClipJsonEntries: const [MapEntry('clip-1', '{}')],
    );
    expect((await db.loadTimelineDraft('A')).items.single.id, 'clip-1');
    expect((await db.loadTimelineDraft('B')).items.single.id, 'clip-1');
  });

  test('overlapping sync calls refresh the session once (a second refresh would trip theft detection)', () async {
    final (db, store) = await _setup();
    addTearDown(db.close);
    // Access token expired: the next sync must rotate the refresh token first
    await store.writeSession(_session().copyWith(accessExpiresAtMs: 0));

    final usedRefreshTokens = <String>[];
    var syncRequests = 0;
    final refreshGate = Completer<void>();
    final future = DateTime.now().millisecondsSinceEpoch + 3600000;
    final api = ApiClient(
      baseUrl: 'https://api.daytool.test',
      tlsCertPins: const {},
      httpClient: MockClient((request) async {
        final body = jsonDecode(request.body) as Map<String, dynamic>;
        if (request.url.path == '/v1/auth/refresh') {
          usedRefreshTokens.add(body['refreshToken'] as String);
          await refreshGate.future;
          return _ok({
            'user': {'id': 'u1', 'email': 'tester@example.com'},
            'accessToken': 'access-2',
            'accessExpiresAt': future,
            'refreshToken': 'refresh-2',
            'refreshExpiresAt': future,
          });
        }
        syncRequests++;
        return _ok({'serverTimeMs': future, 'settings': <Object>[], 'exportLogs': <Object>[]});
      }),
    );
    final sync = SyncService(database: db, sessionStore: store, apiClient: api, minSyncCooldown: Duration.zero);
    addTearDown(sync.dispose);

    // e.g. app resume and a connectivity change firing together
    final first = sync.syncIfPossible(force: true);
    final second = sync.syncIfPossible(force: true);
    for (var i = 0; i < 10; i++) {
      await Future<void>.delayed(Duration.zero);
    }
    refreshGate.complete();
    final results = await Future.wait([first, second]);

    expect(usedRefreshTokens, ['refresh']); // rotated exactly once
    expect(results.where((ok) => ok), hasLength(1));
    expect((await store.readSession())!.refreshToken, 'refresh-2');

    // The request made during the first sync runs once that one has finished
    await pumpEventQueue();
    expect(syncRequests, 2);
  });

  test('a storage failure before the network round-trip does not leave sync stuck', () async {
    final (db, store) = await _setup();
    addTearDown(db.close);
    final failing = _FailingOnceStore(store);
    var syncCalls = 0;
    final api = ApiClient(
      baseUrl: 'https://api.daytool.test',
      tlsCertPins: const {},
      httpClient: MockClient((request) async {
        syncCalls++;
        return _ok({'serverTimeMs': 1, 'settings': <Object>[], 'exportLogs': <Object>[]});
      }),
    );
    final sync = SyncService(database: db, sessionStore: failing, apiClient: api, minSyncCooldown: Duration.zero);
    addTearDown(sync.dispose);

    // The first attempt hits a Keystore / storage error: reported as a failed sync,
    // not thrown to the caller (where it became a false crash report)
    expect(await sync.syncIfPossible(force: true), isFalse);
    // ...and the next attempt runs normally
    expect(await sync.syncIfPossible(force: true), isTrue);
    expect(syncCalls, 1);
  });
}

/// Session store whose first read fails like a Keystore hiccup.
class _FailingOnceStore implements SessionStore {
  _FailingOnceStore(this._inner);

  final SessionStore _inner;
  var _failed = false;

  @override
  Future<AuthSession?> readSession() async {
    if (!_failed) {
      _failed = true;
      throw StateError('keystore unavailable');
    }
    return _inner.readSession();
  }

  @override
  Future<void> writeSession(AuthSession session) => _inner.writeSession(session);

  @override
  Future<void> clearSession() => _inner.clearSession();

  @override
  Future<String> getOrCreateDeviceId() => _inner.getOrCreateDeviceId();
}
