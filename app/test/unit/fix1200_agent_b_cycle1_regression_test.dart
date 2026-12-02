import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' as crypto;
import 'package:daytool/app.dart';
import 'package:daytool/core/config/app_config.dart';
import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/db/encrypted_database.dart';
import 'package:daytool/core/motion/daytool_motion.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/core/platform/diagnostics_channel.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/core/platform/plugin_exporter_channel.dart';
import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/platform/video_player_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/security/secua_z1.dart';
import 'package:daytool/core/security/security_controller.dart';
import 'package:daytool/core/settings/local_prefs.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/ai_plugin/markdown_lite.dart';
import 'package:daytool/features/ai_plugin/plugin_catalog.dart';
import 'package:daytool/features/auth/auth_controller.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/device_info/device_info_screen.dart';
import 'package:daytool/features/export_logs/export_logs_screen.dart';
import 'package:daytool/features/hub/hub_screen.dart';
import 'package:daytool/features/security/security_audit_sheet.dart';
import 'package:drift/drift.dart' show Value;
import 'package:drift/native.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

class _TestHmacSecurityChannel extends SecurityChannel {
  const _TestHmacSecurityChannel();

  static const _secret = 'fix1200-c1-hmac-secret';

  @override
  Future<String?> computeIntegrityHmac(String payload) async {
    return crypto.Hmac(crypto.sha256, utf8.encode(_secret))
        .convert(utf8.encode(payload))
        .toString();
  }

  @override
  Future<bool> verifyIntegrityHmac(String payload, String expectedHex) async {
    final actual = await computeIntegrityHmac(payload);
    return actual != null && actual == expectedHex.toLowerCase();
  }
}

class _ThrowingPrefsStore implements LocalPrefsStore {
  @override
  Future<Map<String, Object?>> read() async => throw StateError('disk failure');

  @override
  Future<void> write(Map<String, Object?> values) async {}
}

class _FailingClearSessionStore extends MemorySessionStore {
  @override
  Future<void> clearSession() async {
    throw PlatformException(code: 'KEYSTORE_BUSY', message: 'wipe failed');
  }
}

class _ControllableSecureStorage extends FlutterSecureStorage {
  final Map<String, String> values = {};
  final Set<String> failWriteKeys = {};
  final Set<String> failDeleteKeys = {};

  @override
  Future<String?> read({
    required String key,
    AppleOptions? iOptions,
    AndroidOptions? aOptions,
    LinuxOptions? lOptions,
    WebOptions? webOptions,
    AppleOptions? mOptions,
    WindowsOptions? wOptions,
  }) async => values[key];

  @override
  Future<void> write({
    required String key,
    required String? value,
    AppleOptions? iOptions,
    AndroidOptions? aOptions,
    LinuxOptions? lOptions,
    WebOptions? webOptions,
    AppleOptions? mOptions,
    WindowsOptions? wOptions,
  }) async {
    if (failWriteKeys.contains(key)) {
      throw PlatformException(code: 'WRITE_FAIL', message: key);
    }
    if (value == null) {
      values.remove(key);
    } else {
      values[key] = value;
    }
  }

  @override
  Future<void> delete({
    required String key,
    AppleOptions? iOptions,
    AndroidOptions? aOptions,
    LinuxOptions? lOptions,
    WebOptions? webOptions,
    AppleOptions? mOptions,
    WindowsOptions? wOptions,
  }) async {
    if (failDeleteKeys.contains(key)) {
      throw PlatformException(code: 'DELETE_FAIL', message: key);
    }
    values.remove(key);
  }
}

class _CriticalZeroTotalSecurityChannel extends SecurityChannel {
  @override
  Stream<SecurityAuditProgressEvent> get progressEvents => const Stream.empty();

  @override
  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async => const SecurityAuditReport(
        overallStatus: SecurityThreatLevel.critical,
        trustTier: 'tier_d',
        isDebugBuild: false,
        totalChecks: 0,
        passedChecks: 0,
        elapsedMs: 1,
        checkedAtMs: 1700000000000,
        distributionChannel: 'owner_direct',
        installerPackage: '',
        signingFingerprintShort: 'AA',
        keystoreHardwareLevel: 'TEE',
        cleartextBlocked: true,
        playIntegrityConfigured: false,
        steps: [],
      );

  @override
  Future<void> setScreenProtection(bool enabled) async {}
}

class _SafeAuditChannel extends SecurityChannel {
  @override
  Stream<SecurityAuditProgressEvent> get progressEvents => const Stream.empty();

  @override
  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async => const SecurityAuditReport(
        overallStatus: SecurityThreatLevel.safe,
        trustTier: 'tier_a',
        isDebugBuild: false,
        totalChecks: 24,
        passedChecks: 24,
        elapsedMs: 1,
        checkedAtMs: 1700000000000,
        distributionChannel: 'owner_direct',
        installerPackage: '',
        signingFingerprintShort: 'AA',
        keystoreHardwareLevel: 'StrongBox',
        cleartextBlocked: true,
        playIntegrityConfigured: true,
        steps: [],
      );

  @override
  Future<SecurityAuditReport> runFullAudit({
    int stepDelayMs = 45,
    AuditSessionFacts session = AuditSessionFacts.none,
  }) => runQuickSilentAudit(session: session);

  @override
  Future<void> setScreenProtection(bool enabled) async {}
}

class _NoopGoogleTokenFetcher implements GoogleTokenFetcher {
  @override
  Future<String> fetchIdToken({required String serverClientId}) async => 'fake-id-token';

  @override
  Future<void> signOut() async {}
}

AuthSession _sampleSession({String userId = 'u1'}) => AuthSession(
      user: AuthUser(id: userId, email: '$userId@example.com'),
      deviceId: 'dev-1',
      accessToken: 'acc-token',
      accessExpiresAtMs: DateTime.now().millisecondsSinceEpoch + 3600000,
      refreshToken: 'ref-token',
      refreshExpiresAtMs: DateTime.now().millisecondsSinceEpoch + 86400000,
    );

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Cycle 1 [B-010..B-016]: AppConfig & LocalPrefs', () {
    test('[B-010][B-011] parseTlsPins normalizes spaces and hasValidPins excludes invalid sentinel', () {
      final validB64 = 'sha256/${'A' * 43}=';
      expect(AppConfig.parseTlsPins('SHA256/ ${'A' * 43}='), equals({validB64}));
      final bad = AppConfig.parseTlsPins('malformed-pin');
      expect(bad, equals({AppConfig.invalidTlsPinSentinel}));
      expect(AppConfig.hasValidPins(bad), isFalse);
      expect(AppConfig.hasValidPins({validB64}), isTrue);
      expect(AppConfig.normalizeApiBaseUrl('  https://api.example.com/// '), 'https://api.example.com');
    });

    test('[B-012][B-013] FileLocalPrefsStore canonicalizes nested maps and prevents seq overflow', () async {
      final dir = await Directory.systemTemp.createTemp('fix1200_prefs_');
      addTearDown(() async {
        if (await dir.exists()) await dir.delete(recursive: true);
      });
      final store = FileLocalPrefsStore(
        securityChannel: const _TestHmacSecurityChannel(),
        directoryProvider: () async => dir,
      );

      await store.write({
        'cloudSyncEnabled': true,
        'nested': {'b': 2, 'a': 1},
      });
      final file = File(p.join(dir.path, 'daytool_local_prefs.json'));
      final raw = jsonDecode(await file.readAsString()) as Map<String, dynamic>;
      // Reorder nested keys on disk; recursive canonicalization must still verify HMAC.
      raw['payload'] = {
        'nested': {'a': 1, 'b': 2},
        'cloudSyncEnabled': true,
      };
      await file.writeAsString(jsonEncode(raw));
      final verified = await store.read();
      expect(verified['cloudSyncEnabled'], isTrue);

      // Sequence near int64 max must saturate rather than wrap negative.
      raw['seq'] = 0x7fffffffffffffff;
      await file.writeAsString(jsonEncode(raw));
      await store.write({'cloudSyncEnabled': false});
      final afterMax = jsonDecode(await file.readAsString()) as Map<String, dynamic>;
      expect((afterMax['seq'] as int) >= 1, isTrue);
      final readBack = await store.read();
      expect(readBack['cloudSyncEnabled'], isFalse);
    });

    test('[B-014][B-015][B-016] CloudSyncPreference returns live state after toggle and fails closed on read error', () async {
      final memStore = MemoryLocalPrefsStore({'cloudSyncEnabled': true});
      final container = ProviderContainer(
        overrides: [localPrefsStoreProvider.overrideWithValue(memStore)],
      );
      addTearDown(container.dispose);

      final notifier = container.read(cloudSyncEnabledProvider.notifier);
      expect(await notifier.ensureLoaded(), isTrue);
      await notifier.setEnabled(false);
      // Critical regression check: ensureLoaded must return the updated false value, not cached true.
      expect(await notifier.ensureLoaded(), isFalse);
      await notifier.setEnabled(true);
      expect(await notifier.ensureLoaded(), isTrue);

      final brokenContainer = ProviderContainer(
        overrides: [localPrefsStoreProvider.overrideWithValue(_ThrowingPrefsStore())],
      );
      addTearDown(brokenContainer.dispose);
      final brokenNotifier = brokenContainer.read(cloudSyncEnabledProvider.notifier);
      expect(await brokenNotifier.ensureLoaded(), isFalse);
      expect(brokenContainer.read(cloudSyncEnabledProvider), isFalse);
    });
  });

  group('Cycle 1 [B-017..B-028]: AppDatabase & EncryptedDatabase', () {
    test('[B-017..B-023] AppDatabase guards non-positive limits, malformed remote rows, negative cursor, and clock-skew LWW', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);

      await db.setLastSyncedAt(-500);
      expect(await db.getLastSyncedAt(), 0);

      await db.upsertLocalSetting('k1', '"v1"', nowMs: 5000);
      expect(await db.getPendingSettings(limit: 0), isEmpty);
      expect(await db.getPendingSettings(limit: -1), isEmpty);
      expect(await db.getPendingExportLogs(limit: -5), isEmpty);
      expect(await db.listTimelineDrafts(limit: -1), isEmpty);

      // Remote settings with malformed rows must not abort valid rows.
      await db.applyRemoteSettings([
        {'settingKey': '', 'settingValue': 'bad', 'updatedAt': 100},
        {'settingKey': 'bad_nan', 'settingValue': 'x', 'updatedAt': double.nan},
        {'settingKey': 'good_key', 'settingValue': '"ok"', 'updatedAt': 9999999999999},
      ]);
      expect((await db.getSetting('good_key'))?.settingValue, '"ok"');

      // Local edit when local clock lags behind future remote timestamp stays monotonic.
      await db.upsertLocalSetting('good_key', '"local_override"');
      final updated = await db.getSetting('good_key');
      expect(updated!.updatedAt, greaterThan(9999999999999));

      // Malformed remote export logs skipped cleanly; soft-delete stays monotonic against future updatedAt.
      await db.applyRemoteExportLogs([
        {'id': 'bad-log', 'updatedAt': 'nope'},
        {
          'id': 'log-future',
          'deviceId': 'd1',
          'startedAt': 1000,
          'finishedAt': 2000,
          'elapsedMs': 1000,
          'itemCount': 1,
          'totalDurationMs': 1000,
          'aspectRatioLabel': '16:9',
          'width': 1920,
          'height': 1080,
          'fps': 30,
          'fitMode': 'fit',
          'container': 'mp4',
          'videoCodec': 'h264',
          'encoderBackend': 'sw_ffmpeg',
          'encoderName': 'libx264',
          'videoBitrateBps': 8000000,
          'audioBitrateBps': 192000,
          'predictedSizeBytes': 1000,
          'status': 'success',
          'createdAt': 1000,
          'updatedAt': 9999999999999,
        },
      ]);
      expect((await db.getExportLogs()).map((e) => e.id), ['log-future']);
      await db.softDeleteExportLog('log-future');
      final deletedRow = await (db.select(db.exportLogsTable)
            ..where((t) => t.id.equals('log-future')))
          .getSingle();
      expect(deletedRow.updatedAt, greaterThan(9999999999999));
    });

    test('[B-024..B-028] EncryptedDatabase normalizes uppercase seed, rejects same-path migration, and creates parent dir', () async {
      final upperSeed = 'AB' * 32;
      final lowerSeed = 'ab' * 32;
      final s1 = MemoryDatabaseSeedStore();
      await s1.write('daytool_db_master_seed_v1', upperSeed);
      final s2 = MemoryDatabaseSeedStore();
      await s2.write('daytool_db_master_seed_v1', lowerSeed);
      final k1 = await DatabaseKeyManager(seedStore: s1).getOrCreateKeyHex();
      final k2 = await DatabaseKeyManager(seedStore: s2).getOrCreateKeyHex();
      expect(k1, equals(k2));

      final dir = await Directory.systemTemp.createTemp('fix1200_encdb_');
      addTearDown(() async {
        if (await dir.exists()) await dir.delete(recursive: true);
      });
      final sameFile = File(p.join(dir.path, 'same.sqlite'));
      expect(
        () => migratePlaintextToEncryptedIfNeeded(
          plaintextFile: sameFile,
          encryptedFile: sameFile,
          keyHex: lowerSeed,
        ),
        throwsA(isA<EncryptedDatabaseException>()),
      );

      final nestedDir = Directory(p.join(dir.path, 'nested_not_yet_created'));
      final db = AppDatabase(
        openEncryptedAppDatabase(
          keyManager: DatabaseKeyManager(seedStore: MemoryDatabaseSeedStore()),
          directoryProvider: () async => nestedDir,
        ),
      );
      await db.upsertLocalSetting('fresh', '"1"', nowMs: 1);
      expect((await db.getSetting('fresh'))?.settingValue, '"1"');
      await db.close();
    });
  });

  group('Cycle 1 [B-029..B-043]: ApiClient, TlsPinVerifier & SyncService', () {
    test('[B-029..B-036] ApiClient validates responses, handles HTTP 204, rejects query baseUrl, and TlsPinVerifier preserves SHA256 base64 case', () async {
      expect(
        () => SyncResponseData.fromJson({'serverTimeMs': double.nan}),
        throwsA(isA<ApiException>()),
      );
      expect(
        () => SyncResponseData.fromJson({'serverTimeMs': -1}),
        throwsA(isA<ApiException>()),
      );
      final parsed = SyncResponseData.fromJson({
        'serverTimeMs': 1234.0,
        'deviceProfileUpdated': 'yes',
        'hasMore': 1,
      });
      expect(parsed.serverTimeMs, 1234);
      expect(parsed.deviceProfileUpdated, isFalse);
      expect(parsed.hasMore, isFalse);

      final queryApi = ApiClient(
        baseUrl: 'https://api.example.com?bad=1',
        httpClient: MockClient((_) async => http.Response('{}', 200)),
      );
      await expectLater(
        queryApi.logout(accessToken: 'a', deviceId: 'd'),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'INSECURE_TRANSPORT')),
      );

      final noContentApi = ApiClient(
        baseUrl: 'https://api.example.com',
        httpClient: MockClient((_) async => http.Response('', 204)),
      );
      await expectLater(
        noContentApi.logout(accessToken: 'a', deviceId: 'd'),
        completes,
      );

      Map<String, dynamic>? sentAuthBody;
      final emptyAttestApi = ApiClient(
        baseUrl: 'https://api.example.com',
        exportAttestationChain: (_) async => const [],
        requestPlayIntegrityToken: (_) async => '',
        httpClient: MockClient((req) async {
          if (req.url.path == '/v1/auth/challenge') {
            return http.Response(jsonEncode({'challenge': 'c1'}), 200);
          }
          sentAuthBody = jsonDecode(req.body) as Map<String, dynamic>;
          return http.Response(
            jsonEncode({
              'user': {'id': 'u1', 'email': 'a@example.com'},
              'accessToken': 'a',
              'accessExpiresAt': 1000,
              'refreshToken': 'r',
              'refreshExpiresAt': 2000,
            }),
            200,
          );
        }),
      );
      await emptyAttestApi.exchangeGoogleIdToken(idToken: 'tok', deviceId: 'dev');
      expect(sentAuthBody!.containsKey('attestationChallenge'), isFalse);

      expect(
        TlsPinVerifier.normalizePin('SHA256/ AbCdEf=='),
        equals('sha256/AbCdEf=='),
      );
      expect(
        TlsPinVerifier.normalizePin('AA BB:CC'),
        equals('aabbcc'),
      );
      // Trailing bytes after SEQUENCE and non-canonical DER lengths rejected.
      expect(
        TlsPinVerifier.extractSpki(Uint8List.fromList([0x30, 0x00, 0xFF])),
        isNull,
      );
      expect(
        TlsPinVerifier.extractSpki(Uint8List.fromList([0x30, 0x81, 0x02, 0x05, 0x00])),
        isNull,
      );
    });

    test('[B-037..B-043] SyncService never gets stuck in syncing on mid-flight disable/security block and ignores profile provider errors', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      await store.writeSession(_sampleSession());

      var disabled = false;
      final api = ApiClient(
        baseUrl: 'https://api.example.com',
        httpClient: MockClient((_) async {
          disabled = true; // User flips cloud sync OFF while request is in flight.
          return http.Response(
            jsonEncode({
              'serverTimeMs': 2000,
              'settings': <Object>[],
              'exportLogs': <Object>[],
            }),
            200,
          );
        }),
      );
      final sync = SyncService(
        database: db,
        sessionStore: store,
        apiClient: api,
        deviceProfileProvider: () async => throw StateError('probe boom'),
        isSyncDisabledByUser: () => disabled,
        minSyncCooldown: Duration.zero,
      );
      addTearDown(sync.dispose);

      expect(await sync.syncIfPossible(force: true), isFalse);
      expect(sync.state.phase, equals(SyncPhase.disabled));

      // onReauthenticated while disabled keeps disabled phase.
      await sync.onReauthenticated(_sampleSession(), persistSession: false);
      expect(sync.state.phase, equals(SyncPhase.disabled));

      // Re-enable and verify throwing deviceProfileProvider does not break sync.
      disabled = false;
      final okApi = ApiClient(
        baseUrl: 'https://api.example.com',
        httpClient: MockClient((_) async => http.Response(
              jsonEncode({'serverTimeMs': 3000, 'settings': <Object>[], 'exportLogs': <Object>[]}),
              200,
            )),
      );
      final sync2 = SyncService(
        database: db,
        sessionStore: store,
        apiClient: okApi,
        deviceProfileProvider: () async => throw StateError('probe boom'),
        minSyncCooldown: Duration.zero,
      );
      addTearDown(sync2.dispose);
      expect(await sync2.syncIfPossible(force: true), isTrue);
      expect(sync2.state.phase, equals(SyncPhase.synced));
    });
  });

  group('Cycle 1 [B-044..B-063]: Channels & SecurityController', () {
    test('[B-044..B-049] CodecCapability, DeviceSpec, and DiagnosticsReport sanitize invalid maps and bounds', () {
      final cap = CodecCapability.fromMap({
        'codecKey': 'h264',
        'available': true,
        'hardwareAccelerated': true,
        'maxWidth': 1920,
        'maxHeight': 1080,
        'widthAlignment': 0,
        'heightAlignment': -4,
        'maxFrameRate': double.nan,
        'supportedMatrix': 'not-a-map',
      });
      expect(cap.widthAlignment, 2);
      expect(cap.heightAlignment, 2);
      expect(cap.supportsConfig(width: 0, height: 1080, fps: 30, bitrateBps: 1000), isFalse);
      expect(cap.supportsConfig(width: 1920, height: 1080, fps: 0, bitrateBps: 1000), isFalse);
      expect(cap.supportsConfig(width: 1920, height: 1080, fps: 30, bitrateBps: -1), isFalse);

      final spec = DeviceSpec.fromMap({
        'manufacturer': 123,
        'totalRamBytes': -50,
        'supportedAbis': ['arm64-v8a', null, ''],
      });
      expect(spec.manufacturer, '取得不可');
      expect(spec.totalRamBytes, 0);
      expect(spec.supportedAbis, ['arm64-v8a']);

      final blankDiag = DiagnosticsReport.fromMap({
        'hasUnreadCrash': 'nope',
        'lastCrashText': '   \n  ',
        'exportStageLog': 42,
      });
      expect(blankDiag.hasUnreadCrash, isFalse);
      expect(blankDiag.hasAnyLog, isFalse);
    });

    test('[B-052..B-058] MediaPickerChannel, PluginExporterChannel, SecurityChannel, and VideoPlayerChannel validate arguments and malformed maps', () async {
      final recordedCalls = <MethodCall>[];
      const pickerCh = MethodChannel('io.github.sc8z35a.daytool/media_picker');
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(pickerCh, (call) async {
            recordedCalls.add(call);
            if (call.method == 'predecodeImage') {
              return <String, Object?>{'path': '', 'width': -10, 'height': double.nan};
            }
            return null;
          });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(pickerCh, null);
      });

      const picker = MediaPickerChannel();
      expect(
        await picker.drainImportSession(const MediaImportSession(sessionId: '', totalCount: 5)),
        isEmpty,
      );
      await picker.queryMediaStorePage(offset: -10, limit: 0);
      await picker.loadThumbnail(uri: 'content://1', isVideo: false, sizePx: -5);
      final pre = await picker.predecodeImage(uri: 'content://1', targetPath: '/tmp/out.png');
      expect(pre.path, '/tmp/out.png');
      expect(pre.width, 0);
      expect(pre.height, 0);
      final queryArgs = recordedCalls.firstWhere((c) => c.method == 'queryMediaStorePage').arguments as Map;
      expect(queryArgs['offset'], 0);
      expect(queryArgs['limit'], 1);
      final thumbArgs = recordedCalls.firstWhere((c) => c.method == 'loadThumbnail').arguments as Map;
      expect(thumbArgs['sizePx'], 16);

      const exporter = PluginExporterChannel();
      await expectLater(
        exporter.saveToDownloads(bytes: Uint8List(0), fileName: 'ok.zip'),
        throwsA(isA<PluginExportException>().having((e) => e.code, 'code', 'INVALID_ARGUMENT')),
      );
      await expectLater(
        exporter.share(bytes: Uint8List.fromList([1]), fileName: '../evil.zip', subject: 's'),
        throwsA(isA<PluginExportException>().having((e) => e.code, 'code', 'INVALID_ARGUMENT')),
      );

      final secEvent = SecurityAuditProgressEvent.fromMap({
        'index': double.infinity,
        'total': -1,
        'passed': 'not-bool',
      });
      expect(secEvent.total, SecuaZ1.layerCount);
      expect(secEvent.passed, isNull);

      int? seekSent;
      const vpCh = MethodChannel('io.github.sc8z35a.daytool/video_player');
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(vpCh, (call) async {
            if (call.method == 'seekTo') {
              seekSent = (call.arguments as Map)['positionMs'] as int;
            }
            if (call.method == 'getStatus') {
              return <String, Object?>{'positionMs': -10, 'durationMs': double.nan, 'isPlaying': 'yes'};
            }
            return null;
          });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(vpCh, null);
      });
      const vp = VideoPlayerChannel();
      await vp.seekTo(1, -999);
      expect(seekSent, 0);
      final status = await vp.getStatus(1);
      expect(status.positionMs, 0);
      expect(status.durationMs, 0);
      expect(status.isPlaying, isFalse);
    });

    test('[B-059..B-063] SecurityController quarantines in-memory tokens even when clearSession fails and guards totalChecks=0 & dispose', () async {
      final container = ProviderContainer(
        overrides: [
          securityChannelProvider.overrideWithValue(_CriticalZeroTotalSecurityChannel()),
          sessionStoreProvider.overrideWithValue(_FailingClearSessionStore()),
        ],
      );
      final ctrl = container.read(securityControllerProvider.notifier);
      await ctrl.runSilentCheck();
      final state = container.read(securityControllerProvider);
      expect(state.lockedDown, isTrue);
      expect(state.tokensQuarantined, isTrue);
      expect(state.totalSteps, SecuaZ1.layerCount);
      expect(state.auditProgress, 1.0);

      container.dispose();
      final afterDispose = await ctrl.runSilentCheck();
      expect(afterDispose.isCritical, isTrue);
    });
  });

  group('Cycle 1 [B-072..B-091]: AuthModels, SessionStore, MarkdownLite & PluginCatalog', () {
    test('[B-072..B-077] Auth models validate credentials and SecureSessionStore rolls back partial writes and trims deviceId', () async {
      expect(
        () => AuthUser.fromJson({'id': '', 'email': 'a@b.com'}),
        throwsFormatException,
      );
      final fromDouble = AuthSession.fromJson({
        'user': {'id': 'u1', 'email': 'a@b.com', 'displayName': 99},
        'deviceId': 'd1',
        'accessToken': 'a',
        'accessExpiresAtMs': 1700000000000.0,
        'refreshToken': 'r',
        'refreshExpiresAtMs': 1700000000500.0,
        'reauthRequired': 'true',
      });
      expect(fromDouble.user.displayName, isNull);
      expect(fromDouble.accessExpiresAtMs, 1700000000000);
      expect(fromDouble.reauthRequired, isFalse);

      final storage = _ControllableSecureStorage();
      final store = SecureSessionStore(
        storage: storage,
        securityChannel: const _TestHmacSecurityChannel(),
      );
      storage.values['daytool.device.id.v1'] = '   ';
      final devId = await store.getOrCreateDeviceId();
      expect(devId.trim(), isNotEmpty);

      // Partial write failure when writing MAC key must roll back session key.
      storage.failWriteKeys.add('daytool.auth.session.mac.v1');
      await expectLater(store.writeSession(_sampleSession()), throwsA(isA<PlatformException>()));
      expect(storage.values.containsKey('daytool.auth.session.v1'), isFalse);

      // Partial delete failure on session key must still wipe MAC key.
      storage.failWriteKeys.clear();
      await store.writeSession(_sampleSession());
      storage.failDeleteKeys.add('daytool.auth.session.v1');
      await expectLater(store.clearSession(), throwsA(isA<PlatformException>()));
      expect(storage.values.containsKey('daytool.auth.session.mac.v1'), isFalse);
    });

    test('[B-084..B-091] MarkdownLite and PluginCatalog handle BOM, nested fences, escaped backslash pipes, surrogate truncation, and malformed manifests', () {
      final bomBlocks = parseMarkdownLite('\uFEFF# Title\r\r````dart\r```\rinner\r```\r````\r>\r___\r| a | b\r| --- | ---\r| x | y');
      expect(bomBlocks.first.type, MdBlockType.heading);
      expect(bomBlocks.first.lines.first, 'Title');
      final code = bomBlocks.firstWhere((b) => b.type == MdBlockType.code);
      expect(code.lines, ['```', 'inner', '```']);
      expect(bomBlocks.any((b) => b.type == MdBlockType.quote), isFalse);
      expect(bomBlocks.any((b) => b.type == MdBlockType.rule), isTrue);
      final table = bomBlocks.firstWhere((b) => b.type == MdBlockType.table);
      expect(table.lines.length, 2);

      // Escaped backslash before real pipe must split columns properly.
      expect(splitTableRow(r'| foo\\ | bar |'), [r'foo\\', 'bar']);

      final tinySpan = inlineSpans('`x`', const TextStyle(fontSize: 0.5));
      expect(tinySpan.children, isNotEmpty);

      expect(
        () => PluginManifest.fromJson({'schema': 1, 'packages': 'bad'}),
        throwsFormatException,
      );
      expect(
        () => PluginPackageInfo.fromJson({'id': '', 'fileName': 'a', 'title': 't', 'sizeBytes': 1, 'sha256': 'aa'}),
        throwsFormatException,
      );

      final bidiAndEmoji = '${'a' * 299}\u{1F600}\u2028\u202Eevil';
      final sanitized = PluginPromptBuilder.sanitizeTarget(bidiAndEmoji);
      expect(sanitized.contains('\u2028'), isFalse);
      expect(sanitized.contains('\u202E'), isFalse);
      // Must not end with an unpaired UTF-16 high surrogate.
      final lastUnit = sanitized.codeUnitAt(sanitized.length - 1);
      expect(lastUnit >= 0xD800 && lastUnit <= 0xDBFF, isFalse);
    });
  });

  group('Cycle 1 [B-003, B-064..B-071, B-079..B-100]: Widget regressions', () {
    testWidgets('[B-003] DaytoolApp pops pushed routes when auth transitions to unauthenticated', (tester) async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      await store.writeSession(_sampleSession());
      final api = ApiClient(baseUrl: '');
      final sync = SyncService(database: db, sessionStore: store, apiClient: api);
      addTearDown(sync.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            appDatabaseProvider.overrideWithValue(db),
            sessionStoreProvider.overrideWithValue(store),
            apiClientProvider.overrideWithValue(api),
            syncServiceProvider.overrideWithValue(sync),
            localPrefsStoreProvider.overrideWithValue(MemoryLocalPrefsStore()),
            googleTokenFetcherProvider.overrideWithValue(_NoopGoogleTokenFetcher()),
            securityChannelProvider.overrideWithValue(_SafeAuditChannel()),
          ],
          child: DaytoolApp(
            mediaConcatBuilder: (_) => const Scaffold(body: Text('SUB_SCREEN_MARKER')),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.text('メディア連結'));
      await tester.pumpAndSettle();
      expect(find.text('SUB_SCREEN_MARKER'), findsOneWidget);

      final container = ProviderScope.containerOf(tester.element(find.byType(DaytoolApp)));
      await container.read(authControllerProvider.notifier).signOut();
      // LoginScreen renders repeating DaytoolBrandMark animation, so pump fixed frames instead of pumpAndSettle.
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));

      expect(find.text('SUB_SCREEN_MARKER'), findsNothing);
      expect(find.text('Google でサインイン'), findsOneWidget);

      await tester.pumpWidget(const SizedBox());
      await tester.pump();
    });

    testWidgets('[B-064..B-071] Motion widgets handle zero sizes, NaN values, and null onTap cleanly', (tester) async {
      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(
            body: Column(
              children: [
                DaytoolPressable(pressedScale: double.nan, child: Text('tap')),
                StaggeredEntrance(index: -3, baseDelayMs: -10, offsetY: double.nan, child: Text('stagger')),
                AnimatedAccordion(expanded: true, child: Text('acc')),
                SizedBox(width: 0, height: 0, child: DaytoolBrandMark(size: 0)),
                SizedBox(width: 0, height: 0, child: SecurityRadarGraphic(scanning: true, progress: double.nan, status: 'safe', size: 0)),
                SizedBox(width: 0, height: 0, child: ExportKineticArt(progress: double.infinity, size: 0)),
                ExportKineticBar(progress: double.nan, indeterminate: true, height: -5),
              ],
            ),
          ),
        ),
      );
      await tester.pump(const Duration(milliseconds: 50));
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
      await tester.pump();
    });

    testWidgets('[B-095..B-096] ExportLogsScreen handles extreme epochs, negative metrics, blank displayName, and 2.0x text scale', (tester) async {
      expect(formatLoggedAudio('aac', 0), 'AAC');
      expect(formatLoggedAudio('aac', -128000), 'AAC');
      expect(formatLoggedAudio('aac', 192000), 'AAC 192k');

      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      await db.insertExportLog(
        ExportLogsTableCompanion.insert(
          id: 'edge-log',
          deviceId: 'd1',
          startedAt: 99999999999999999,
          finishedAt: 99999999999999999,
          elapsedMs: -500,
          itemCount: 1,
          totalDurationMs: 1000,
          aspectRatioLabel: '16:9',
          width: 1920,
          height: 1080,
          fps: 30,
          fitMode: 'fit',
          container: 'mp4',
          videoCodec: 'h264',
          encoderBackend: 'sw_ffmpeg',
          encoderName: 'libx264',
          videoBitrateBps: 8000000,
          audioBitrateBps: 0,
          audioCodec: const Value('aac'),
          predictedSizeBytes: 1000000,
          actualSizeBytes: const Value(999900),
          status: 'success',
          outputDisplayName: const Value('   '),
          createdAt: 1000,
          updatedAt: 1000,
        ),
      );

      tester.view.physicalSize = const Size(320, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.runAsync(() async {
        await tester.pumpWidget(
          ProviderScope(
            overrides: [appDatabaseProvider.overrideWithValue(db)],
            child: MaterialApp(
              theme: DaytoolTheme.build(),
              builder: (context, child) => MediaQuery(
                data: MediaQuery.of(context).copyWith(textScaler: const TextScaler.linear(2.0)),
                child: child!,
              ),
              home: const ExportLogsScreen(),
            ),
          ),
        );
        await Future<void>.delayed(const Duration(milliseconds: 50));
      });
      await tester.pump();
      expect(find.text('H264 (MP4)'), findsOneWidget);
      expect(find.text('0.0s処理'), findsOneWidget);
      expect(find.text('(+0.0%)'), findsOneWidget);
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(const SizedBox());
      await tester.pump(const Duration(seconds: 1));
    });

    testWidgets('[B-079..B-080, B-093..B-094, B-097..B-100] DeviceInfoScreen, HubScreen, and SecurityAuditSheet handle edge cases without overflow', (tester) async {
      tester.view.physicalSize = const Size(320, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      const edgeSpec = DeviceSpec(
        manufacturer: 'Test',
        model: 'M1',
        device: 'dev',
        socModel: 'SoC',
        androidVersion: '15',
        sdkInt: 35,
        totalRamBytes: 4000000000,
        availableRamBytes: 2000000000,
        cpuCores: 8,
        supportedAbis: ['arm64-v8a'],
        codecs: {
          'mpeg4': CodecCapability(
            codecKey: 'mpeg4',
            mimeType: 'video/mp4v-es',
            available: false,
            hardwareAccelerated: false,
            maxWidth: 0,
            maxHeight: 0,
            widthAlignment: 2,
            heightAlignment: 2,
            maxFrameRate: 0,
            minBitrateBps: 0,
            maxBitrateBps: 0,
            supportsCbr: true,
            supportsVbr: true,
            supportedMatrix: {},
          ),
        },
        specHash: 'h',
        probedAtMs: 0,
      );
      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('device-info-scope'),
          overrides: [
            deviceSpecProvider.overrideWith((_) async => edgeSpec),
            diagnosticsReportProvider.overrideWith((_) async => DiagnosticsReport.empty),
          ],
          child: MaterialApp(
            theme: DaytoolTheme.build(),
            builder: (context, child) => MediaQuery(
              data: MediaQuery.of(context).copyWith(textScaler: const TextScaler.linear(2.0)),
              child: child!,
            ),
            home: const DeviceInfoScreen(),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.text('MPEG4'),
        200,
        scrollable: find.byType(Scrollable).first,
      );
      expect(find.text('MPEG4'), findsOneWidget);
      expect(tester.takeException(), isNull);

      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      final api = ApiClient(baseUrl: '');
      final sync = SyncService(database: db, sessionStore: store, apiClient: api);
      addTearDown(sync.dispose);
      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('hub-scope'),
          overrides: [
            appDatabaseProvider.overrideWithValue(db),
            sessionStoreProvider.overrideWithValue(store),
            apiClientProvider.overrideWithValue(api),
            syncServiceProvider.overrideWithValue(sync),
            localPrefsStoreProvider.overrideWithValue(MemoryLocalPrefsStore()),
            securityChannelProvider.overrideWithValue(_SafeAuditChannel()),
          ],
          child: MaterialApp(
            theme: DaytoolTheme.build(),
            home: HubScreen(onOpenMediaConcat: () {}, onOpenDeviceInfo: () {}),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('audit-scope'),
          overrides: [
            sessionStoreProvider.overrideWithValue(store),
            securityChannelProvider.overrideWithValue(_SafeAuditChannel()),
          ],
          child: MaterialApp(
            theme: DaytoolTheme.build(),
            home: const Scaffold(body: SecurityAuditSheet(stepDelayMs: 0)),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('安全'), findsOneWidget);
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(const SizedBox());
      await tester.pump(const Duration(seconds: 1));
    });
  });
}
