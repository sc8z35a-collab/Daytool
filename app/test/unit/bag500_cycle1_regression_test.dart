import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' as crypto;
import 'package:daytool/core/config/app_config.dart';
import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/db/encrypted_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/platform/video_player_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/security/secua_z1.dart';
import 'package:daytool/core/security/security_controller.dart';
import 'package:daytool/core/settings/local_prefs.dart';
import 'package:daytool/features/ai_plugin/markdown_lite.dart';
import 'package:daytool/features/ai_plugin/plugin_catalog.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/export_logs/export_logs_screen.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/state/export_job_controller.dart';
import 'package:drift/native.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:path/path.dart' as p;

class _FakeHmacSecurityChannel extends SecurityChannel {
  const _FakeHmacSecurityChannel({this.kdfResult});

  final String? kdfResult;

  static const _secret = 'cycle1-test-hmac-secret';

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

  @override
  Future<String?> derivePersistentSubkey({
    required String ikmHex,
    required String domain,
  }) async => kdfResult;
}

class _InMemorySecureStorage extends FlutterSecureStorage {
  _InMemorySecureStorage();

  final Map<String, String> _data = {};

  @override
  Future<String?> read({
    required String key,
    AppleOptions? iOptions,
    AndroidOptions? aOptions,
    LinuxOptions? lOptions,
    WebOptions? webOptions,
    AppleOptions? mOptions,
    WindowsOptions? wOptions,
  }) async {
    await Future<void>.delayed(Duration.zero);
    return _data[key];
  }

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
    await Future<void>.delayed(Duration.zero);
    if (value == null) {
      _data.remove(key);
    } else {
      _data[key] = value;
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
    await Future<void>.delayed(Duration.zero);
    _data.remove(key);
  }
}

class _RacyAuditSecurityChannel extends SecurityChannel {
  _RacyAuditSecurityChannel({
    required this.silentCompleter,
    required this.fullReport,
    this.throwOnScreenProtection = false,
  });

  final Completer<SecurityAuditReport> silentCompleter;
  final SecurityAuditReport fullReport;
  final bool throwOnScreenProtection;
  int fullAuditCalls = 0;

  @override
  Stream<SecurityAuditProgressEvent> get progressEvents =>
      const Stream<SecurityAuditProgressEvent>.empty();

  @override
  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) => silentCompleter.future;

  @override
  Future<SecurityAuditReport> runFullAudit({
    int stepDelayMs = 45,
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    fullAuditCalls++;
    await Future<void>.delayed(const Duration(milliseconds: 5));
    return fullReport;
  }

  @override
  Future<void> setScreenProtection(bool enabled) async {
    if (throwOnScreenProtection) {
      throw PlatformException(code: 'FLAG_ERR', message: 'failed');
    }
  }
}

class _SlowPrefsStore implements LocalPrefsStore {
  _SlowPrefsStore(this._readCompleter);

  final Completer<Map<String, dynamic>> _readCompleter;
  Map<String, dynamic> written = {};

  @override
  Future<Map<String, dynamic>> read() => _readCompleter.future;

  @override
  Future<void> write(Map<String, dynamic> data) async {
    written = Map<String, dynamic>.from(data);
  }
}

const _safeAuditReport = SecurityAuditReport(
  overallStatus: SecurityThreatLevel.safe,
  trustTier: 'tier_a',
  isDebugBuild: false,
  totalChecks: SecuaZ1.layerCount,
  passedChecks: SecuaZ1.layerCount,
  elapsedMs: 5,
  checkedAtMs: 1700000000000,
  distributionChannel: 'owner_direct',
  installerPackage: '',
  signingFingerprintShort: 'AA',
  keystoreHardwareLevel: 'StrongBox',
  cleartextBlocked: true,
  playIntegrityConfigured: true,
  steps: [],
);

const _criticalAuditReport = SecurityAuditReport(
  overallStatus: SecurityThreatLevel.critical,
  trustTier: 'tier_d',
  isDebugBuild: false,
  totalChecks: SecuaZ1.layerCount,
  passedChecks: 0,
  elapsedMs: 5,
  checkedAtMs: 1700000000000,
  distributionChannel: 'owner_direct',
  installerPackage: '',
  signingFingerprintShort: 'AA',
  keystoreHardwareLevel: 'StrongBox',
  cleartextBlocked: true,
  playIntegrityConfigured: false,
  steps: [],
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Cycle 1: AppConfig & ApiClient hardening', () {
    test('[B-004] parseTlsPins fails closed on malformed non-empty pins', () {
      expect(AppConfig.parseTlsPins(''), isEmpty);
      expect(AppConfig.parseTlsPins('   '), isEmpty);
      expect(
        AppConfig.parseTlsPins('not-a-valid-pin,short'),
        equals(['invalid_tls_pin_config']),
      );
      final validHex = 'a' * 64;
      expect(AppConfig.parseTlsPins(' $validHex '), equals([validHex]));
      final validB64 = 'sha256/${'A' * 43}=';
      expect(AppConfig.parseTlsPins(validB64), equals([validB64]));
    });

    test('[B-016][B-017][B-018][B-019] ApiClient handles revoked token, non-Map error, malformed JSON, and userInfo URL', () async {
      expect(
        const ApiException(
          statusCode: 401,
          code: 'ACCESS_TOKEN_REVOKED',
          message: 'revoked',
        ).isAccessTokenExpired,
        isTrue,
      );

      final nonMapErrorClient = ApiClient(
        baseUrl: 'https://api.example.com///',
        httpClient: MockClient((req) async {
          expect(req.url.toString(), 'https://api.example.com/v1/sync');
          return http.Response(jsonEncode({'error': 'string_error'}), 500);
        }),
      );
      const emptyPayload = SyncPayload(
        lastSyncedAt: 0,
        settings: [],
        exportLogs: [],
      );
      await expectLater(
        nonMapErrorClient.sync(accessToken: 'tok', payload: emptyPayload),
        throwsA(isA<ApiException>().having((e) => e.statusCode, 'statusCode', 500)),
      );

      final badRespClient = ApiClient(
        baseUrl: 'https://api.example.com',
        httpClient: MockClient((_) async {
          return http.Response(jsonEncode({'serverTime': 'not-an-int'}), 200);
        }),
      );
      await expectLater(
        badRespClient.sync(accessToken: 'tok', payload: emptyPayload),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'INVALID_RESPONSE')),
      );

      final userInfoClient = ApiClient(
        baseUrl: 'https://user:pass@api.example.com',
        httpClient: MockClient((_) async => http.Response('{}', 200)),
      );
      await expectLater(
        userInfoClient.sync(accessToken: 'tok', payload: emptyPayload),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'INSECURE_TRANSPORT')),
      );
    });

    test('[B-020] TlsPinVerifier.extractSpki rejects non-SEQUENCE or truncated DER', () {
      expect(TlsPinVerifier.extractSpki(Uint8List(0)), isNull);
      expect(TlsPinVerifier.extractSpki(Uint8List.fromList([0x31, 0x02, 0x05, 0x00])), isNull);
      expect(TlsPinVerifier.extractSpki(Uint8List.fromList([0x30, 0x82, 0x01])), isNull);
    });
  });

  group('Cycle 1: LocalPrefs & EncryptedDatabase hardening', () {
    test('[B-007][B-008] FileLocalPrefsStore blocks unsealed legacy v1 enable oracle and v2 downgrade', () async {
      final dir = await Directory.systemTemp.createTemp('daytool_c1_prefs_');
      addTearDown(() async {
        if (await dir.exists()) await dir.delete(recursive: true);
      });

      final store = FileLocalPrefsStore(
        securityChannel: const _FakeHmacSecurityChannel(),
        directoryProvider: () async => dir,
      );
      final prefsFile = File(p.join(dir.path, 'daytool_local_prefs.json'));

      // Unsealed legacy v1 attempting to turn cloudSyncEnabled ON must fail closed.
      await prefsFile.writeAsString(jsonEncode({'cloudSyncEnabled': true}));
      final legacyOn = await store.read();
      expect(legacyOn['cloudSyncEnabled'], isFalse);

      // Stripped v2 envelope carrying v2 metadata keys must fail closed.
      await prefsFile.writeAsString(jsonEncode({'v': 2, 'payload': {'cloudSyncEnabled': true}}));
      final downgraded = await store.read();
      expect(downgraded['cloudSyncEnabled'], isFalse);
    });

    test('[B-006][B-009] CloudSyncPreference.ensureLoaded awaits load and preserves local override', () async {
      final completer = Completer<Map<String, dynamic>>();
      final store = _SlowPrefsStore(completer);
      final container = ProviderContainer(
        overrides: [localPrefsStoreProvider.overrideWithValue(store)],
      );
      addTearDown(container.dispose);

      final notifier = container.read(cloudSyncEnabledProvider.notifier);
      final loadedFuture = notifier.ensureLoaded();
      // User explicitly sets true before initial slow load finishes with false.
      final writeFuture = notifier.setEnabled(true);
      completer.complete({'cloudSyncEnabled': false});
      expect(await loadedFuture, isTrue);
      await writeFuture;
      expect(container.read(cloudSyncEnabledProvider), isTrue);
    });

    test('[B-010][B-011][B-012] DatabaseKeyManager fails closed on KDF failure and deduplicates concurrent calls', () async {
      final failing = DatabaseKeyManager(
        seedStore: MemoryDatabaseSeedStore(),
        securityChannel: const _FakeHmacSecurityChannel(kdfResult: null),
      );
      await expectLater(
        failing.getOrCreateKeyHex(),
        throwsA(isA<EncryptedDatabaseException>()),
      );

      final dedup = DatabaseKeyManager(seedStore: MemoryDatabaseSeedStore());
      final keys = await Future.wait([
        dedup.getOrCreateKeyHex(),
        dedup.getOrCreateKeyHex(),
      ]);
      expect(keys[0], equals(keys[1]));
      expect(DatabaseKeyManager.isValidHex64(keys[0]), isTrue);

      final dir = await Directory.systemTemp.createTemp('daytool_c1_db_');
      addTearDown(() async {
        if (await dir.exists()) await dir.delete(recursive: true);
      });
      expect(
        () => migratePlaintextToEncryptedIfNeeded(
          plaintextFile: File(p.join(dir.path, 'plain.sqlite')),
          encryptedFile: File(p.join(dir.path, 'enc.sqlite')),
          keyHex: 'not-64-hex',
        ),
        throwsA(isA<EncryptedDatabaseException>()),
      );
    });

    test('[B-014][B-015] AppDatabase enforces LWW on remote settings and deduplicates draft clip IDs', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);

      await db.upsertLocalSetting('theme', 'local_new');
      final existing = await db.getSetting('theme');
      expect(existing, isNotNull);
      await db.markSettingsSynced({'theme': existing!.updatedAt});

      await db.applyRemoteSettings([
        {
          'settingKey': 'theme',
          'settingValue': 'stale_remote',
          'updatedAt': existing.updatedAt - 1000,
        },
      ]);
      final afterStale = await db.getSetting('theme');
      expect(afterStale!.settingValue, equals('local_new'));

      await db.saveTimelineDraft(
        draftId: 'draft_dup',
        title: 'dup',
        settingsJson: '{}',
        orderedClipJsonEntries: const [
          MapEntry('clip-1', '{"id":"clip-1"}'),
          MapEntry('clip-1', '{"id":"clip-1","v":2}'),
        ],
      );
      final loaded = await db.loadTimelineDraft('draft_dup');
      expect(loaded.items.length, equals(1));
    });
  });

  group('Cycle 1: SecurityController, SessionStore & Channels', () {
    test('[B-029][B-030][B-032] SecurityController blocks stale silent overwrite, deduplicates forced audits, and locks down on setScreenProtection error', () async {
      final silentCompleter = Completer<SecurityAuditReport>();
      final channel = _RacyAuditSecurityChannel(
        silentCompleter: silentCompleter,
        fullReport: _criticalAuditReport,
        throwOnScreenProtection: true,
      );
      final store = MemorySessionStore();
      final container = ProviderContainer(
        overrides: [
          securityChannelProvider.overrideWithValue(channel),
          sessionStoreProvider.overrideWithValue(store),
        ],
      );
      addTearDown(container.dispose);

      // Trigger initial silent check microtask, then start two overlapping forced audits.
      final ctrl = container.read(securityControllerProvider.notifier);
      await Future<void>.delayed(Duration.zero);

      final f1 = ctrl.runForcedAudit(stepDelayMs: 0);
      final f2 = ctrl.runForcedAudit(stepDelayMs: 0);
      await Future.wait([f1, f2]);
      expect(channel.fullAuditCalls, equals(1));
      expect(container.read(securityControllerProvider).lockedDown, isTrue);

      // Now complete the stale silent check with SAFE: lockdown must stay engaged.
      silentCompleter.complete(_safeAuditReport);
      await Future<void>.delayed(const Duration(milliseconds: 10));
      expect(container.read(securityControllerProvider).lockedDown, isTrue);
      expect(
        container.read(securityControllerProvider).level,
        equals(SecurityThreatLevel.critical),
      );
    });

    test('[B-034][B-035] CodecCapability handles high minFrameRate and malformed maps safely', () {
      final cap = CodecCapability.fromMap({
        'codecKey': 'h264',
        'available': true,
        'minFrameRate': 600,
        'maxFrameRate': 960,
        'supportedMatrix': {'1080p': 'not-a-list', '720p': [30, 'bad', 60]},
        'fpsRangeByResolution': {'bad': 123, '1080p': ['x']},
      });
      expect(cap.supportedMatrix['720p'], equals([30, 60]));
      final range = cap.fpsRangeForResolutionId('1080p');
      expect(range, isNotNull);
      expect(range!.minFps, lessThanOrEqualTo(range.maxFps));
      expect(range.maxFps, equals(480));
    });

    test('[B-040] VideoPlayerChannel rejects negative textureId and sanitizes NaN volume', () async {
      final recordedVolumes = <double>[];
      const channel = MethodChannel('io.github.sc8z35a.daytool/video_player');
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
            if (call.method == 'open') {
              return <String, Object?>{'textureId': -1, 'width': 0, 'height': 0};
            }
            if (call.method == 'setVolume') {
              final args = call.arguments as Map<Object?, Object?>;
              recordedVolumes.add((args['volume'] as num).toDouble());
              return null;
            }
            return null;
          });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });

      const vpc = VideoPlayerChannel();
      await expectLater(
        vpc.open('file:///tmp/x.mp4'),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'VIDEO_OPEN_INVALID_TEXTURE',
          ),
        ),
      );
      await vpc.setVolume(1, double.nan);
      expect(recordedVolumes, equals([0.0]));
    });

    test('[B-041][B-042] SecureSessionStore serializes concurrent access and returns consistent deviceId', () async {
      final store = SecureSessionStore(
        storage: _InMemorySecureStorage(),
        securityChannel: const _FakeHmacSecurityChannel(),
      );
      final ids = await Future.wait([
        store.getOrCreateDeviceId(),
        store.getOrCreateDeviceId(),
        store.getOrCreateDeviceId(),
      ]);
      expect(ids.toSet().length, equals(1));

      const session = AuthSession(
        user: AuthUser(id: 'u1', email: 'a@example.com'),
        deviceId: 'dev-1',
        accessToken: 'acc',
        accessExpiresAtMs: 9999999999999,
        refreshToken: 'ref',
        refreshExpiresAtMs: 9999999999999,
      );
      await store.writeSession(session);
      final results = await Future.wait([
        store.writeSession(session).then((_) => session),
        store.readSession(),
      ]);
      expect(results[1], isNotNull);
      expect(results[1]!.user.id, equals('u1'));
    });

    test('[B-021][B-023] SyncService honors async disabled check and dispose guard', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final sync = SyncService(
        database: db,
        apiClient: ApiClient(baseUrl: 'https://api.example.com'),
        sessionStore: MemorySessionStore(),
        isSyncDisabledByUser: () async => true,
      );
      await sync.startMonitoring();
      expect(sync.state.phase, equals(SyncPhase.disabled));
      await sync.dispose();
      await sync.syncIfPossible(force: true);
    });
  });

  group('Cycle 1: PluginCatalog, MarkdownLite, Formatters, MediaClip & ExportJobState', () {
    test('[B-050][B-051][B-053] Path traversal, GitHub dot segments, empty tables, escaped pipes, and negative formatters', () async {
      final catalog = PluginCatalog();
      const badPkg = PluginPackageInfo(
        id: 'bad',
        fileName: '../secret.zip',
        title: 'bad',
        target: '',
        description: '',
        installHint: '',
        recommended: false,
        sizeBytes: 1,
        sha256: '00',
        fileCount: 1,
      );
      await expectLater(
        catalog.loadVerifiedPackage(badPkg),
        throwsA(isA<PluginIntegrityException>()),
      );

      expect(PluginPromptBuilder.isGitHubUrl('https://github.com/../repo'), isFalse);
      expect(PluginPromptBuilder.isGitHubUrl('https://github.com/owner/..'), isFalse);
      expect(PluginPromptBuilder.isGitHubUrl('https://github.com/owner/repo'), isTrue);
      expect(formatPluginBytes(-42), equals('0 B'));

      expect(parseMarkdownLite('| --- | --- |'), isEmpty);
      expect(splitTableRow(r'| a \|'), equals(['a |']));

      expect(formatDurationMs(-500), equals('00:00.0'));
      expect(formatBytesCompact(-100), equals('0 B'));
    });

    test('[B-054][B-059] MediaClip.applyProbedMetadata preserves user trims and ExportJobState guards NaN', () {
      const trimmedVideo = MediaClip(
        id: 'v1',
        uri: 'content://v1',
        displayName: 'v1.mp4',
        mimeType: 'video/mp4',
        isVideo: true,
        width: 1920,
        height: 1080,
        sourceDurationMs: 10000,
        durationTicks: 200,
        trimStartTicks: 40,
        trimEndTicks: 120,
        hasAudio: true,
        rotationDegrees: 0,
        exifOrientation: 1,
        isHdr: false,
        requiresImagePredecode: false,
        metadataProbed: false,
      );
      final probed = trimmedVideo.applyProbedMetadata(
        const NativeMediaItem(
          uri: 'content://v1',
          displayName: 'v1.mp4',
          mimeType: 'video/mp4',
          isVideo: true,
          sizeBytes: 1024,
          width: 1920,
          height: 1080,
          durationMs: 10200,
          hasAudio: true,
          rotationDegrees: 0,
          exifOrientation: 1,
          isHdr: false,
          requiresImagePredecode: false,
          metadataProbed: true,
        ),
      );
      expect(probed.trimStartTicks, equals(40));
      expect(probed.trimEndTicks, equals(120));

      const nanState = ExportJobState(
        progress: double.nan,
        totalEstimatedBytes: 0,
      );
      expect(nanState.bytePercent, equals(0));
    });
  });
}
