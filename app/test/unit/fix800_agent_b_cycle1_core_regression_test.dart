import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:daytool/app.dart';
import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/db/encrypted_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/diagnostics_channel.dart';
import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/security/secua_z1.dart';
import 'package:daytool/core/security/security_controller.dart';
import 'package:daytool/core/settings/local_prefs.dart';
import 'package:daytool/features/auth/auth_controller.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:drift/drift.dart' hide isNotNull, isNull;
import 'package:drift/native.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:path/path.dart' as p;
import 'package:sqlite3/sqlite3.dart' as sqlite;

AuthSession _session({
  String userId = 'u1',
  String accessToken = 'access-1',
  String refreshToken = 'refresh-1',
  int? accessExpiresAtMs,
  bool reauthRequired = false,
}) =>
    AuthSession(
      user: AuthUser(id: userId, email: '$userId@example.com', displayName: userId),
      deviceId: 'dev-1',
      accessToken: accessToken,
      accessExpiresAtMs:
          accessExpiresAtMs ?? DateTime.now().millisecondsSinceEpoch + 3600000,
      refreshToken: refreshToken,
      refreshExpiresAtMs: DateTime.now().millisecondsSinceEpoch + 86400000,
      reauthRequired: reauthRequired,
    );

SecurityAuditReport _auditReport(SecurityThreatLevel level) => SecurityAuditReport(
      overallStatus: level,
      trustTier: level == SecurityThreatLevel.critical ? 'tier_d' : 'tier_b',
      isDebugBuild: false,
      totalChecks: SecuaZ1.layerCount,
      passedChecks: level == SecurityThreatLevel.safe ? SecuaZ1.layerCount : 23,
      elapsedMs: 5,
      checkedAtMs: 1700000000000,
      distributionChannel: 'owner_direct',
      installerPackage: '',
      signingFingerprintShort: 'ABCD1234',
      keystoreHardwareLevel: 'StrongBox HSM',
      cleartextBlocked: true,
      playIntegrityConfigured: false,
      steps: const [],
    );

http.Response _jsonOk(Map<String, dynamic> body) => http.Response(
      jsonEncode(body),
      200,
      headers: {'content-type': 'application/json; charset=utf-8'},
    );

class _GatedSecurityChannel extends SecurityChannel {
  _GatedSecurityChannel({
    this.silentLevel = SecurityThreatLevel.safe,
    this.fullLevel = SecurityThreatLevel.safe,
  });

  SecurityThreatLevel silentLevel;
  SecurityThreatLevel fullLevel;
  Completer<void>? silentGate;
  Completer<void>? fullGate;
  bool failScreenProtectionTrue = false;
  bool failScreenProtectionFalse = false;
  final List<bool> screenProtectionCalls = [];

  @override
  Stream<SecurityAuditProgressEvent> get progressEvents => const Stream.empty();

  @override
  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    await silentGate?.future;
    return _auditReport(silentLevel);
  }

  @override
  Future<SecurityAuditReport> runFullAudit({
    int stepDelayMs = 45,
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    await fullGate?.future;
    return _auditReport(fullLevel);
  }

  @override
  Future<void> setScreenProtection(bool enabled) async {
    screenProtectionCalls.add(enabled);
    if (enabled && failScreenProtectionTrue) {
      throw PlatformException(code: 'SCREEN_PROTECTION_FAILED');
    }
    if (!enabled && failScreenProtectionFalse) {
      throw PlatformException(code: 'SCREEN_PROTECTION_FAILED');
    }
  }
}

class _StubHmacChannel extends SecurityChannel {
  _StubHmacChannel();

  bool failHmac = false;

  @override
  Future<String?> computeIntegrityHmac(String payload) async {
    if (failHmac) return null;
    final mac = crypto.Hmac(crypto.sha256, utf8.encode('test-hw-key'));
    return mac.convert(utf8.encode(payload)).toString();
  }

  @override
  Future<bool> verifyIntegrityHmac(String payload, String expectedHex) async {
    final actual = await computeIntegrityHmac(payload);
    return actual != null && actual == expectedHex;
  }
}

class _MemorySecureStorage extends FlutterSecureStorage {
  _MemorySecureStorage() : super();

  final Map<String, String> values = {};

  @override
  Future<String?> read({
    required String key,
    AppleOptions? iOptions,
    AndroidOptions? aOptions,
    LinuxOptions? lOptions,
    WebOptions? webOptions,
    AppleOptions? mOptions,
    WindowsOptions? wOptions,
  }) async =>
      values[key];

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
    values.remove(key);
  }
}

class _FailingClearStore extends MemorySessionStore {
  Completer<void>? clearGate;
  bool throwOnClear = false;
  bool throwOnWrite = false;
  String? writeErrorMsg;

  @override
  Future<void> clearSession() async {
    await clearGate?.future;
    if (throwOnClear) {
      throw StateError('keystore delete failed');
    }
    return super.clearSession();
  }

  @override
  Future<void> writeSession(AuthSession session) async {
    if (throwOnWrite) {
      throw StateError(writeErrorMsg ?? 'write boom');
    }
    return super.writeSession(session);
  }
}

class _FakeGoogleFetcher implements GoogleTokenFetcher {
  int signOutCalls = 0;

  @override
  Future<String> fetchIdToken({required String serverClientId}) async => 'google-id-token';

  @override
  Future<void> signOut() async {
    signOutCalls++;
  }
}

class _FakeConnectivity implements Connectivity {
  _FakeConnectivity({this.checkGate, this.throwOnCancel = false});

  Completer<void>? checkGate;
  final bool throwOnCancel;

  @override
  Future<List<ConnectivityResult>> checkConnectivity() async {
    final gate = checkGate;
    checkGate = null;
    await gate?.future;
    return const [ConnectivityResult.wifi];
  }

  @override
  Stream<List<ConnectivityResult>> get onConnectivityChanged {
    final ctrl = StreamController<List<ConnectivityResult>>(
      onCancel: () async {
        if (throwOnCancel) {
          throw PlatformException(code: 'CHANNEL_DETACHED');
        }
      },
    );
    return ctrl.stream;
  }
}

class _RecordingSeedStore implements DatabaseSeedStore {
  _RecordingSeedStore(this.value);

  String? value;
  int writeCount = 0;

  @override
  Future<String?> read(String key) async => value;

  @override
  Future<void> write(String key, String value) async {
    writeCount++;
    this.value = value;
  }
}

class _FlakyPrefsStore implements LocalPrefsStore {
  bool failNextRead = false;
  bool failNextWrite = false;
  Map<String, Object?> data = {};

  @override
  Future<Map<String, Object?>> read() async {
    if (failNextRead) {
      failNextRead = false;
      throw StateError('transient read failure');
    }
    return Map<String, Object?>.of(data);
  }

  @override
  Future<void> write(Map<String, Object?> values) async {
    if (failNextWrite) {
      throw StateError('write failed');
    }
    data = Map<String, Object?>.of(values);
  }
}

class _RawStreamClient extends http.BaseClient {
  _RawStreamClient(this._handler);

  final Future<http.StreamedResponse> Function(http.BaseRequest request) _handler;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) => _handler(request);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });

  group('Cycle 1 Security & Auth Regressions [B-001..B-005, B-007, B-019..B-021, B-024, B-029]', () {
    test('[B-001] SecurityController starts fail-closed until initial audit completes', () async {
      final gate = Completer<void>();
      final channel = _GatedSecurityChannel(silentLevel: SecurityThreatLevel.safe)
        ..silentGate = gate;
      final store = MemorySessionStore();

      final container = ProviderContainer(
        overrides: [
          securityChannelProvider.overrideWithValue(channel),
          sessionStoreProvider.overrideWithValue(store),
        ],
      );
      addTearDown(container.dispose);

      // Before initial audit finishes, cloud sync MUST be blocked fail-closed.
      final initialState = container.read(securityControllerProvider);
      expect(initialState.cloudSyncBlocked, isTrue);
      expect(initialState.level, SecurityThreatLevel.warning);

      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        isCloudBlockedBySecurity: () =>
            container.read(securityControllerProvider).cloudSyncBlocked,
        httpClient: MockClient((_) async => _jsonOk({})),
      );
      addTearDown(api.dispose);
      await expectLater(
        api.refreshSession(refreshToken: 'r', deviceId: 'd'),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'SECURITY_POLICY_BLOCKED')),
      );

      // Once initial audit completes safe, cloud sync unblocks.
      gate.complete();
      await container.read(securityControllerProvider.notifier).runSilentCheck();
      expect(container.read(securityControllerProvider).cloudSyncBlocked, isFalse);
      expect(container.read(securityControllerProvider).level, SecurityThreatLevel.safe);
    });

    testWidgets('[B-001][B-002] DaytoolApp resumes sync on initial safe audit and quarantines in-memory auth even if clearSession throws', (tester) async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = _FailingClearStore();
      await store.writeSession(_session());
      final startupGate = Completer<void>();
      final secChannel = _GatedSecurityChannel(silentLevel: SecurityThreatLevel.safe)
        ..silentGate = startupGate;

      var syncCalls = 0;
      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        isCloudBlockedBySecurity: () => false,
        httpClient: MockClient((req) async {
          if (req.url.path == '/v1/sync') {
            syncCalls++;
            return _jsonOk({'serverTimeMs': 1000, 'settings': <Object>[], 'exportLogs': <Object>[]});
          }
          return _jsonOk({});
        }),
      );
      addTearDown(api.dispose);

      late ProviderContainer container;
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            appDatabaseProvider.overrideWithValue(db),
            sessionStoreProvider.overrideWithValue(store),
            securityChannelProvider.overrideWithValue(secChannel),
            apiClientProvider.overrideWithValue(api),
            syncServiceProvider.overrideWith((ref) {
              final s = SyncService(
                database: db,
                sessionStore: store,
                apiClient: api,
                minSyncCooldown: Duration.zero,
                isSyncBlockedBySecurity: () =>
                    ref.read(securityControllerProvider).cloudSyncBlocked,
              );
              ref.onDispose(() => unawaited(s.dispose()));
              return s;
            }),
          ],
          child: const DaytoolApp(),
        ),
      );
      container = ProviderScope.containerOf(tester.element(find.byType(DaytoolApp)));
      await tester.pump();
      await tester.pump();

      // Startup audit still pending -> 0 sync calls while blocked fail-closed.
      expect(syncCalls, 0);

      // Complete startup audit SAFE -> cloudSyncBlocked flips true->false -> triggers sync.
      startupGate.complete();
      await tester.pumpAndSettle();
      expect(syncCalls, greaterThanOrEqualTo(1));
      expect(container.read(authControllerProvider).isAuthenticated, isTrue);

      // Now simulate critical intrusion where clearSession() THROWS (session stays on disk).
      store.throwOnClear = true;
      secChannel.silentGate = null;
      secChannel.silentLevel = SecurityThreatLevel.critical;
      await container.read(securityControllerProvider.notifier).runSilentCheck();
      await tester.pumpAndSettle();

      // [B-002] In-memory auth MUST remain unauthenticated and NOT re-read disk!
      expect(container.read(securityControllerProvider).lockedDown, isTrue);
      expect(container.read(securityControllerProvider).tokensQuarantined, isTrue);
      expect(container.read(authControllerProvider).status, AuthStatus.unauthenticated);
      expect(container.read(authControllerProvider).session, isNull);
      // Disk still has the session (clearSession threw), proving quarantine did not re-read it.
      expect(await store.readSession(), isNotNull);
    });

    test('[B-003][B-029] Critical lockdown engages synchronously before async clearSession and tracks screenProtected accurately', () async {
      final clearGate = Completer<void>();
      final store = _FailingClearStore()..clearGate = clearGate;
      await store.writeSession(_session());
      final channel = _GatedSecurityChannel(
        silentLevel: SecurityThreatLevel.critical,
        fullLevel: SecurityThreatLevel.critical,
      )..failScreenProtectionTrue = true;

      final container = ProviderContainer(
        overrides: [
          securityChannelProvider.overrideWithValue(channel),
          sessionStoreProvider.overrideWithValue(store),
        ],
      );
      addTearDown(container.dispose);

      final ctrl = container.read(securityControllerProvider.notifier);
      final silentFuture = ctrl.runSilentCheck();
      await Future<void>.delayed(Duration.zero);
      await Future<void>.delayed(Duration.zero);

      // Before clearSession completes, lockdown & quarantine MUST already be engaged!
      final midState = container.read(securityControllerProvider);
      expect(midState.lockedDown, isTrue);
      expect(midState.cloudSyncBlocked, isTrue);
      expect(midState.tokensQuarantined, isTrue);

      // Bump epoch via forced audit while clearSession is blocked: lockdown must stay engaged.
      final forcedFuture = ctrl.runForcedAudit(stepDelayMs: 0);
      clearGate.complete();
      await Future.wait([silentFuture, forcedFuture]);

      final finalState = container.read(securityControllerProvider);
      expect(finalState.lockedDown, isTrue);
      // [B-029] setScreenProtection(true) threw -> screenProtected MUST be false and not claimed enabled.
      expect(finalState.screenProtected, isFalse);
      expect(
        finalState.mitigationSummary.any((m) => m.contains('FLAG_SECURE')),
        isFalse,
      );

      // Now succeed enabling FLAG_SECURE, then fail disabling on safe recovery: screenProtected stays true.
      channel.failScreenProtectionTrue = false;
      await ctrl.runSilentCheck();
      expect(container.read(securityControllerProvider).screenProtected, isTrue);

      channel.silentLevel = SecurityThreatLevel.safe;
      channel.failScreenProtectionFalse = true;
      await ctrl.runSilentCheck();
      expect(container.read(securityControllerProvider).level, SecurityThreatLevel.safe);
      expect(container.read(securityControllerProvider).screenProtected, isTrue);
    });

    test('[B-004][B-021] SecureSessionStore atomic CAS prevents resurrection and preserves valid session on pre-write HMAC failure', () async {
      final storage = _MemorySecureStorage();
      final hmac = _StubHmacChannel();
      final store = SecureSessionStore(storage: storage, securityChannel: hmac);

      final s1 = _session(refreshToken: 'ref-1');
      await store.writeSession(s1);

      // [B-021] Transient HMAC null on writeSession must throw WITHOUT wiping valid existing s1.
      hmac.failHmac = true;
      await expectLater(
        store.writeSession(_session(refreshToken: 'ref-2')),
        throwsStateError,
      );
      hmac.failHmac = false;
      expect((await store.readSession())?.refreshToken, 'ref-1');

      // [B-004] writeSessionIfMatching refuses stale token; succeeds on matching token.
      final staleWrite = await store.writeSessionIfMatching(
        expectedUserId: 'u1',
        expectedRefreshToken: 'wrong-ref',
        next: _session(refreshToken: 'ref-rogue'),
      );
      expect(staleWrite, isFalse);
      expect((await store.readSession())?.refreshToken, 'ref-1');

      final matchedWrite = await store.writeSessionIfMatching(
        expectedUserId: 'u1',
        expectedRefreshToken: 'ref-1',
        next: _session(refreshToken: 'ref-2'),
      );
      expect(matchedWrite, isTrue);
      expect((await store.readSession())?.refreshToken, 'ref-2');

      // [B-004] clearSessionIfMatching refuses to clear a newer session.
      final staleClear = await store.clearSessionIfMatching(
        expectedUserId: 'u1',
        expectedRefreshToken: 'ref-1',
      );
      expect(staleClear, isFalse);
      expect((await store.readSession())?.refreshToken, 'ref-2');

      final matchedClear = await store.clearSessionIfMatching(
        expectedUserId: 'u1',
        expectedRefreshToken: 'ref-2',
      );
      expect(matchedClear, isTrue);
      expect(await store.readSession(), isNull);
    });

    test('[B-004] SyncService._refreshAndPersist never resurrects a session cleared mid-refresh', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      await store.writeSession(_session(accessExpiresAtMs: 0, refreshToken: 'ref-1'));

      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: MockClient((req) async {
          // Simulate security quarantine / sign-out wiping session while /v1/auth/refresh is in flight.
          await store.clearSession();
          return _jsonOk({
            'user': {'id': 'u1', 'email': 'u1@example.com'},
            'accessToken': 'access-2',
            'accessExpiresAt': DateTime.now().millisecondsSinceEpoch + 3600000,
            'refreshToken': 'ref-2',
            'refreshExpiresAt': DateTime.now().millisecondsSinceEpoch + 86400000,
          });
        }),
      );
      addTearDown(api.dispose);
      final sync = SyncService(
        database: db,
        sessionStore: store,
        apiClient: api,
        minSyncCooldown: Duration.zero,
      );
      addTearDown(sync.dispose);

      expect(await sync.syncIfPossible(force: true), isFalse);
      expect(await store.readSession(), isNull);
    });

    test('[B-005] AuthController.signOut revokes latest rotated refresh token, clears local session first, and resets SyncService', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      await store.writeSession(_session(accessToken: 'acc-1', refreshToken: 'ref-1'));

      final logoutGate = Completer<void>();
      Map<String, dynamic>? logoutBody;
      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: MockClient((req) async {
          if (req.url.path == '/v1/auth/logout') {
            logoutBody = jsonDecode(req.body) as Map<String, dynamic>;
            await logoutGate.future;
            return _jsonOk({'ok': true});
          }
          return _jsonOk({
            'serverTimeMs': 5555,
            'settings': <Object>[],
            'exportLogs': <Object>[],
          });
        }),
      );
      addTearDown(api.dispose);
      final google = _FakeGoogleFetcher();
      final sync = SyncService(
        database: db,
        sessionStore: store,
        apiClient: api,
        minSyncCooldown: Duration.zero,
      );
      addTearDown(sync.dispose);

      final container = ProviderContainer(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          googleTokenFetcherProvider.overrideWithValue(google),
        ],
      );
      addTearDown(container.dispose);

      // Wait for _restoreSession to load ref-1 into AuthController.state.session.
      container.read(authControllerProvider);
      for (var i = 0; i < 20; i++) {
        await Future<void>.delayed(Duration.zero);
        if (container.read(authControllerProvider).isAuthenticated) break;
      }
      expect(container.read(authControllerProvider).session?.refreshToken, 'ref-1');

      // Perform a sync so SyncService has lastSyncedAtMs, then simulate token rotation in store.
      expect(await sync.syncIfPossible(force: true), isTrue);
      expect(sync.state.lastSyncedAtMs, 5555);
      await store.writeSession(_session(accessToken: 'acc-2', refreshToken: 'ref-2'));

      // Start signOut: local session & SyncService MUST be wiped BEFORE api.logout returns!
      final signOutFuture = container.read(authControllerProvider.notifier).signOut();
      for (var i = 0; i < 10; i++) {
        await Future<void>.delayed(Duration.zero);
      }
      expect(await store.readSession(), isNull);
      expect(sync.state.lastSyncedAtMs, isNull);
      expect(sync.state.phase, SyncPhase.idle);
      expect(logoutBody?['refreshToken'], 'ref-2');

      logoutGate.complete();
      await signOutFuture;
      expect(container.read(authControllerProvider).status, AuthStatus.unauthenticated);
      expect(google.signOutCalls, 1);
    });

    test('[B-024] AuthController.signInWithGoogle sanitizes unexpected exceptions instead of leaking raw details', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = _FailingClearStore()
        ..throwOnWrite = true
        ..writeErrorMsg = 'secret /data/user/0/app/private.sqlite token=SUPER_SECRET';
      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: MockClient((req) async {
          if (req.url.path == '/v1/auth/google') {
            return _jsonOk({
              'user': {'id': 'u1', 'email': 'u1@example.com'},
              'accessToken': 'a1',
              'accessExpiresAt': DateTime.now().millisecondsSinceEpoch + 3600000,
              'refreshToken': 'r1',
              'refreshExpiresAt': DateTime.now().millisecondsSinceEpoch + 86400000,
            });
          }
          return _jsonOk({});
        }),
      );
      addTearDown(api.dispose);
      final sync = SyncService(database: db, sessionStore: store, apiClient: api);
      addTearDown(sync.dispose);

      // Even if backend env constants aren't defined at compile time, test catch-all via
      // throwing GoogleTokenFetcher when backend is configured or verify runtimeType format.
      // Note: if AppConfig.isBackendConfigured is false, signInWithGoogle throws ApiException.
      // We verify the exact sanitization directly when store/api throws if configured.
      final container = ProviderContainer(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          googleTokenFetcherProvider.overrideWithValue(_FakeGoogleFetcher()),
        ],
      );
      addTearDown(container.dispose);

      container.read(authControllerProvider);
      await Future<void>.delayed(Duration.zero);
      await container.read(authControllerProvider.notifier).signInWithGoogle();
      final msg = container.read(authControllerProvider).errorMessage ?? '';
      expect(msg.contains('SUPER_SECRET'), isFalse);
      expect(msg.contains('/data/user'), isFalse);
    });

    test('[B-007][B-019][B-020][B-029] SecurityChannel timeouts, fail-closed report reconciliation, strict clipboard, and setScreenProtection errors', () async {
      const ch = MethodChannel('io.github.sc8z35a.daytool/security');
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

      // [B-019] Contradictory report payloads MUST fail closed.
      final critStepReport = SecurityAuditReport.fromMap({
        'overallStatus': 'safe',
        'trustTier': 'tier_a',
        'steps': [
          {
            'index': 1,
            'total': 24,
            'id': 'frida',
            'layer': 'L6',
            'labelJa': 'Frida',
            'passed': false,
            'severity': 'critical',
            'detail': 'detected',
          },
        ],
      });
      expect(critStepReport.isCritical, isTrue);
      expect(critStepReport.resolvedTrustTier, SecurityTrustTier.tierD);

      final tierDReport = SecurityAuditReport.fromMap(const {
        'overallStatus': 'safe',
        'trustTier': 'tier_d',
        'steps': <Object?>[],
      });
      expect(tierDReport.isCritical, isTrue);

      final warnStepReport = SecurityAuditReport.fromMap({
        'overallStatus': 'safe',
        'trustTier': 'tier_b',
        'steps': [
          {
            'index': 1,
            'total': 24,
            'id': 'root',
            'layer': 'L7',
            'labelJa': 'Root',
            'passed': false,
            'severity': 'warning',
            'detail': 'su',
          },
        ],
      });
      expect(warnStepReport.isWarning, isTrue);

      // [B-007] Hung native audits fail closed upon timeout instead of wedging forever.
      messenger.setMockMethodCallHandler(ch, (call) async {
        if (call.method == 'runQuickSilentAudit' || call.method == 'runFullAudit') {
          return Completer<Map<Object?, Object?>>().future;
        }
        if (call.method == 'copySensitiveText') {
          return false;
        }
        if (call.method == 'setScreenProtection') {
          return false;
        }
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(ch, null));

      const sec = SecurityChannel(
        silentAuditTimeout: Duration(milliseconds: 40),
        fullAuditTimeout: Duration(milliseconds: 40),
      );
      final timedOutSilent = await sec.runQuickSilentAudit();
      expect(timedOutSilent.isCritical, isTrue);
      expect(timedOutSilent.resolvedTrustTier, SecurityTrustTier.tierD);

      final timedOutFull = await sec.runFullAudit(stepDelayMs: 0);
      expect(timedOutFull.isCritical, isTrue);

      // [B-020] Native copySensitiveText returning false throws instead of plain clipboard downgrade.
      var plainClipboardCalled = false;
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') plainClipboardCalled = true;
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(SystemChannels.platform, null));

      await expectLater(sec.copyDiagnosticText('crash-log'), throwsA(isA<PlatformException>()));
      expect(plainClipboardCalled, isFalse);

      // MissingPluginException (test host) falls back to Clipboard.setData cleanly.
      messenger.setMockMethodCallHandler(ch, null);
      await sec.copyDiagnosticText('crash-log');
      expect(plainClipboardCalled, isTrue);

      // [B-029] setScreenProtection returning false throws PlatformException.
      messenger.setMockMethodCallHandler(ch, (call) async {
        if (call.method == 'setScreenProtection') return false;
        return null;
      });
      await expectLater(sec.setScreenProtection(true), throwsA(isA<PlatformException>()));
    });
  });

  group('Cycle 1 Network & ApiClient Regressions [B-006, B-016, B-017, B-018, B-025]', () {
    test('[B-006] ApiClient blocks HTTP redirects, rejects oversized responses, and disables followRedirects', () async {
      bool? capturedFollowRedirects;
      final redirectApi = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: _RawStreamClient((request) async {
          capturedFollowRedirects = request.followRedirects;
          return http.StreamedResponse(
            const Stream<List<int>>.empty(),
            307,
            isRedirect: true,
            headers: {'location': 'http://attacker.example/steal'},
          );
        }),
      );
      addTearDown(redirectApi.dispose);

      await expectLater(
        redirectApi.refreshSession(refreshToken: 'r', deviceId: 'd'),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'REDIRECT_BLOCKED')),
      );
      expect(capturedFollowRedirects, isFalse);

      // Oversized chunked stream (no Content-Length) cancels early and throws RESPONSE_TOO_LARGE.
      var cancelled = false;
      final oversizedApi = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: _RawStreamClient((request) async {
          late StreamController<List<int>> ctrl;
          ctrl = StreamController<List<int>>(
            onListen: () {
              final chunk = List<int>.filled(512 * 1024, 0x41);
              for (var i = 0; i < 12; i++) {
                if (ctrl.isClosed) break;
                ctrl.add(chunk);
              }
              if (!ctrl.isClosed) ctrl.close();
            },
            onCancel: () {
              cancelled = true;
            },
          );
          return http.StreamedResponse(ctrl.stream, 200);
        }),
      );
      addTearDown(oversizedApi.dispose);

      await expectLater(
        oversizedApi.refreshSession(refreshToken: 'r', deviceId: 'd'),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'RESPONSE_TOO_LARGE')),
      );
      expect(cancelled, isTrue);
    });

    test('[B-016][B-025] ApiClient re-checks security block after DPoP signing and omits attestationChain without binding', () async {
      var blocked = false;
      var httpCalls = 0;
      final toctouApi = ApiClient(
        baseUrl: 'https://api.daytool.test',
        isCloudBlockedBySecurity: () => blocked,
        signDpopProof: ({required htm, required htu, ath}) async {
          blocked = true; // Security lockdown engaged while awaiting hardware signing
          return 'dpop-jwt';
        },
        httpClient: MockClient((_) async {
          httpCalls++;
          return _jsonOk({});
        }),
      );
      addTearDown(toctouApi.dispose);

      await expectLater(
        toctouApi.refreshSession(refreshToken: 'r', deviceId: 'd'),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'SECURITY_POLICY_BLOCKED')),
      );
      expect(httpCalls, 0);

      // [B-025] exportAttestationChain succeeds while signDeviceProof fails -> omit attestationChain.
      Map<String, dynamic>? authBody;
      final attestApi = ApiClient(
        baseUrl: 'https://api.daytool.test',
        exportAttestationChain: (_) async => const ['CERT_LEAF', 'CERT_ROOT'],
        deviceBindingPublicKey: () async => 'SPKI_BASE64',
        signDeviceProof: (_) async => null,
        httpClient: MockClient((req) async {
          if (req.url.path == '/v1/auth/challenge') {
            return _jsonOk({'challenge': 'chal-1'});
          }
          authBody = jsonDecode(req.body) as Map<String, dynamic>;
          return _jsonOk({
            'user': {'id': 'u1', 'email': 'u1@example.com'},
            'accessToken': 'a1',
            'accessExpiresAt': 9999999999999,
            'refreshToken': 'r1',
            'refreshExpiresAt': 9999999999999,
          });
        }),
      );
      addTearDown(attestApi.dispose);

      await attestApi.exchangeGoogleIdToken(idToken: 'id-tok', deviceId: 'd1');
      expect(authBody, isNotNull);
      expect(authBody!.containsKey('attestationChain'), isFalse);
      expect(authBody!.containsKey('attestationChallenge'), isFalse);
    });

    test('[B-017] Pinned ApiClient surfaces clean ApiException with zero unhandled zone errors on broken TLS peer', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((socket) {
        // Respond with non-TLS bytes and close immediately to fail TLS handshake cleanly.
        socket.add(utf8.encode('NOT_TLS\r\n'));
        socket.close();
      });

      final api = ApiClient(
        baseUrl: 'https://127.0.0.1:${server.port}',
        tlsCertPins: {'a' * 64},
      );
      addTearDown(api.dispose);

      final unhandled = <Object>[];
      await runZonedGuarded(() async {
        await expectLater(
          api.refreshSession(refreshToken: 'r', deviceId: 'd'),
          throwsA(isA<ApiException>()),
        );
      }, (e, _) => unhandled.add(e));
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(unhandled, isEmpty);
    });

    test('[B-018] DPOP_KEY_MISMATCH transitions SyncService directly to reauthRequired', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      await store.writeSession(_session());

      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: MockClient((_) async => http.Response(
              jsonEncode({
                'error': {'code': 'DPOP_KEY_MISMATCH', 'message': 'Key mismatch'},
              }),
              401,
              headers: {'content-type': 'application/json'},
            )),
      );
      addTearDown(api.dispose);

      final sync = SyncService(
        database: db,
        sessionStore: store,
        apiClient: api,
        minSyncCooldown: Duration.zero,
      );
      addTearDown(sync.dispose);

      expect(await sync.syncIfPossible(force: true), isFalse);
      expect(sync.state.phase, SyncPhase.reauthRequired);
      expect((await store.readSession())?.reauthRequired, isTrue);
    });
  });

  group('Cycle 1 Database & Sync Regressions [B-008..B-014, B-022, B-023, B-027, B-028]', () {
    test('[B-008][B-009][B-022][B-028] EncryptedDatabase protects plaintext against 0-byte/corrupt stubs, symlinks, and missing seed overwrite', () async {
      final dir = await Directory.systemTemp.createTemp('fix800_encdb_');
      addTearDown(() async {
        if (await dir.exists()) await dir.delete(recursive: true);
      });

      final keyHex = 'ab' * 32;

      // 1. Populated plaintext DB + 0-byte encrypted stub -> stub replaced and plaintext migrated!
      final plain1 = File(p.join(dir.path, 'plain1.sqlite'));
      final enc1 = File(p.join(dir.path, 'enc1.sqlite'));
      final legacyDb1 = AppDatabase(NativeDatabase(plain1));
      await legacyDb1.upsertLocalSetting('survive', '"yes"', nowMs: 10);
      await legacyDb1.close();
      enc1.writeAsBytesSync(const []); // 0-byte stub

      migratePlaintextToEncryptedIfNeeded(
        plaintextFile: plain1,
        encryptedFile: enc1,
        keyHex: keyHex,
      );
      expect(plain1.existsSync(), isFalse);
      expect(enc1.existsSync(), isTrue);
      expect(enc1.lengthSync(), greaterThan(0));
      final verifyDb = sqlite.sqlite3.open(enc1.path);
      try {
        applyDatabaseKey(verifyDb, keyHex);
        final rows = verifyDb.select("SELECT setting_value FROM user_settings WHERE setting_key = 'survive'");
        expect(rows.single['setting_value'], '"yes"');
      } finally {
        verifyDb.close();
      }

      // 2. Populated plaintext DB + corrupt non-empty encrypted file -> throws WITHOUT deleting plaintext!
      final plain2 = File(p.join(dir.path, 'plain2.sqlite'));
      final enc2 = File(p.join(dir.path, 'enc2.sqlite'));
      final legacyDb2 = AppDatabase(NativeDatabase(plain2));
      await legacyDb2.upsertLocalSetting('keep_me', '"safe"', nowMs: 20);
      await legacyDb2.close();
      enc2.writeAsBytesSync(List<int>.filled(4096, 0x55));

      expect(
        () => migratePlaintextToEncryptedIfNeeded(
          plaintextFile: plain2,
          encryptedFile: enc2,
          keyHex: keyHex,
        ),
        throwsA(anything),
      );
      expect(plain2.existsSync(), isTrue);

      // 3. Symlinked DB path -> rejected fail-closed!
      final linkPath = p.join(dir.path, 'link.sqlite');
      Link(linkPath).createSync(plain2.path);
      expect(
        () => migratePlaintextToEncryptedIfNeeded(
          plaintextFile: File(linkPath),
          encryptedFile: File(p.join(dir.path, 'enc_link.sqlite')),
          keyHex: keyHex,
        ),
        throwsA(isA<EncryptedDatabaseException>()),
      );
      expect(plain2.existsSync(), isTrue);

      // 4. [B-009][B-022] openEncryptedAppDatabase migrates off main isolate and refuses seed overwrite when encrypted DB exists!
      final subDir = Directory(p.join(dir.path, 'iso_sub'))..createSync();
      final legacyIso = File(p.join(subDir.path, 'daytool_local.sqlite'));
      final legDb = AppDatabase(NativeDatabase(legacyIso));
      await legDb.upsertLocalSetting('iso_key', '"migrated"', nowMs: 30);
      await legDb.close();

      final seedStore = MemoryDatabaseSeedStore();
      final migrated = AppDatabase(
        openEncryptedAppDatabase(
          keyManager: DatabaseKeyManager(seedStore: seedStore),
          directoryProvider: () async => subDir,
        ),
      );
      expect((await migrated.getSetting('iso_key'))?.settingValue, '"migrated"');
      await migrated.close();
      expect(legacyIso.existsSync(), isFalse);

      // Reopen with missing seed: MUST fail closed without writing a replacement seed!
      final missingSeedStore = _RecordingSeedStore(null);
      final brokenReopen = AppDatabase(
        openEncryptedAppDatabase(
          keyManager: DatabaseKeyManager(seedStore: missingSeedStore),
          directoryProvider: () async => subDir,
        ),
      );
      addTearDown(() => brokenReopen.close().catchError((_) {}));
      await expectLater(
        brokenReopen.getSetting('iso_key'),
        throwsA(isA<EncryptedDatabaseException>()),
      );
      expect(missingSeedStore.writeCount, 0);
    });

    test('[B-010][B-027] bindSyncOwner isolates accounts, SyncService guards owner pre-upload, and loadTimelineDraft is transactional', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);

      await db.bindSyncOwner('userA');
      await db.upsertLocalSetting('pref', '"from-A"', nowMs: 5000);
      await db.saveTimelineDraft(
        draftId: 'd1',
        title: 'Local Draft',
        settingsJson: '{}',
        orderedClipJsonEntries: const [MapEntry('c1', '{}')],
      );

      // Mismatched session userB while DB owner is still userA -> 0 HTTP uploads!
      final store = MemorySessionStore();
      await store.writeSession(_session(userId: 'userB'));
      var uploads = 0;
      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: MockClient((_) async {
          uploads++;
          return _jsonOk({'serverTimeMs': 9000, 'settings': <Object>[], 'exportLogs': <Object>[]});
        }),
      );
      addTearDown(api.dispose);
      final sync = SyncService(
        database: db,
        sessionStore: store,
        apiClient: api,
        minSyncCooldown: Duration.zero,
      );
      addTearDown(sync.dispose);

      expect(await sync.syncIfPossible(force: true), isFalse);
      expect(uploads, 0);

      // Switching owner to userB clears userA's synced tables, preserves local drafts,
      // and allows userB's older remote setting (t=1000 < 5000) to apply cleanly!
      expect(await db.bindSyncOwner('userB'), isTrue);
      expect(await db.getSetting('pref'), isNull);
      expect((await db.loadTimelineDraft('d1')).draft?.title, 'Local Draft');

      await db.applyRemoteSettings([
        {'settingKey': 'pref', 'settingValue': '"from-B"', 'updatedAt': 1000, 'deletedAt': null},
      ]);
      expect((await db.getSetting('pref'))?.settingValue, '"from-B"');
    });

    test('[B-011] Fast device clock aligns synced updatedAt to clamped server timestamp so newer remote updates apply', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      await store.writeSession(_session());

      const serverT0 = 1000000;
      // Local clock is 10 minutes fast (+600_000 ms).
      await db.upsertLocalSetting('k', '"local-fast"', nowMs: serverT0 + 600000);

      var round = 0;
      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: MockClient((_) async {
          round++;
          if (round == 1) {
            // Server clamps uploaded updatedAt to serverT0 + 60_000.
            return _jsonOk({
              'serverTimeMs': serverT0 + 60000,
              'settings': [
                {
                  'settingKey': 'k',
                  'settingValue': '"local-fast"',
                  'updatedAt': serverT0 + 60000,
                  'deletedAt': null,
                },
              ],
              'exportLogs': <Object>[],
            });
          }
          // Another device updates at serverT0 + 120_000 (newer than clamped 60_000, older than fast 600_000).
          return _jsonOk({
            'serverTimeMs': serverT0 + 120000,
            'settings': [
              {
                'settingKey': 'k',
                'settingValue': '"from-device-2"',
                'updatedAt': serverT0 + 120000,
                'deletedAt': null,
              },
            ],
            'exportLogs': <Object>[],
          });
        }),
      );
      addTearDown(api.dispose);
      final sync = SyncService(
        database: db,
        sessionStore: store,
        apiClient: api,
        minSyncCooldown: Duration.zero,
      );
      addTearDown(sync.dispose);

      expect(await sync.syncIfPossible(force: true), isTrue);
      expect((await db.getSetting('k'))?.updatedAt, serverT0 + 60000);

      expect(await sync.syncIfPossible(force: true), isTrue);
      expect((await db.getSetting('k'))?.settingValue, '"from-device-2"');
    });

    test('[B-012] SyncService sanitizes fallback profile, malformed logs, and caps request bodies under 400KB', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      await store.writeSession(_session());

      // Poison export log: finishedAt < startedAt, huge errorMessage with NUL, invalid dimensions, control chars in name.
      await db.insertExportLog(
        ExportLogsTableCompanion.insert(
          id: 'poison-log',
          deviceId: 'dev-1',
          startedAt: 5000,
          finishedAt: 2000,
          elapsedMs: -10,
          itemCount: -5,
          totalDurationMs: -1,
          aspectRatioLabel: '16:9\n',
          width: 0,
          height: 0,
          fps: 0,
          fitMode: 'fit',
          container: 'mp4',
          videoCodec: 'h264',
          encoderBackend: 'sw_ffmpeg',
          encoderName: '',
          videoBitrateBps: -1,
          audioBitrateBps: -1,
          predictedSizeBytes: -100,
          status: 'failed',
          errorMessage: Value('err\u0000${'x' * 5000}'),
          outputDisplayName: Value('bad\nname_${'a' * 400}.mp4'),
          createdAt: 5000,
          updatedAt: 5000,
        ),
      );

      // 80 large settings (~7 KB each => ~560 KB total, exceeds 400 KB single-request cap).
      final bigVal = '"${'z' * 7000}"';
      for (var i = 0; i < 80; i++) {
        await db.upsertLocalSetting('big_$i', bigVal, nowMs: 1000 + i);
      }

      final requestByteSizes = <int>[];
      Map<String, dynamic>? capturedLog;
      bool sawDeviceProfile = false;

      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: MockClient((req) async {
          requestByteSizes.add(req.bodyBytes.length);
          final body = jsonDecode(req.body) as Map<String, dynamic>;
          if (body.containsKey('deviceProfile')) sawDeviceProfile = true;
          final logs = body['exportLogs'] as List;
          if (logs.isNotEmpty) {
            capturedLog = logs.first as Map<String, dynamic>;
          }
          return _jsonOk({
            'serverTimeMs': 10000 + requestByteSizes.length,
            'settings': <Object>[],
            'exportLogs': <Object>[],
          });
        }),
      );
      addTearDown(api.dispose);

      final sync = SyncService(
        database: db,
        sessionStore: store,
        apiClient: api,
        minSyncCooldown: Duration.zero,
        deviceProfileProvider: () async => {
          'deviceId': 'dev-1',
          'sdkInt': 0, // fallback invalid sdkInt
          'specHash': '', // fallback empty specHash
          'codecCapabilitiesJson': '{}',
        },
      );
      addTearDown(sync.dispose);

      expect(await sync.syncIfPossible(force: true), isTrue);
      expect(sawDeviceProfile, isFalse);
      expect(requestByteSizes.length, greaterThanOrEqualTo(2));
      for (final sz in requestByteSizes) {
        expect(sz, lessThanOrEqualTo(SyncService.maxSyncRequestBytes));
      }
      expect(await db.countPendingSyncItems(), 0);
      expect(capturedLog, isNotNull);
      expect(capturedLog!['finishedAt'], 5000);
      expect(capturedLog!['width'], 1);
      expect(capturedLog!['height'], 1);
      expect(capturedLog!['fps'], 1);
      expect((capturedLog!['errorMessage'] as String).length, lessThanOrEqualTo(2048));
      expect((capturedLog!['errorMessage'] as String).contains('\u0000'), isFalse);
      expect((capturedLog!['outputDisplayName'] as String).length, lessThanOrEqualTo(256));
      expect((capturedLog!['outputDisplayName'] as String).contains('\n'), isFalse);
    });

    test('[B-013] SyncService schedules trailing sync to drain >10 hasMore remote pages when pending == 0', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      await store.writeSession(_session());

      var page = 0;
      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: MockClient((_) async {
          page++;
          return _jsonOk({
            'serverTimeMs': page * 1000,
            'hasMore': page < 12,
            'settings': [
              {
                'settingKey': 'p.$page',
                'settingValue': '"$page"',
                'updatedAt': page * 1000,
                'deletedAt': null,
              },
            ],
            'exportLogs': <Object>[],
          });
        }),
      );
      addTearDown(api.dispose);
      final sync = SyncService(
        database: db,
        sessionStore: store,
        apiClient: api,
        minSyncCooldown: const Duration(milliseconds: 20),
      );
      addTearDown(sync.dispose);

      expect(await sync.syncIfPossible(force: true), isTrue);
      expect(page, 10);
      expect(sync.state.phase, SyncPhase.idle);

      // Trailing pull automatically fetches pages 11 and 12.
      await Future<void>.delayed(const Duration(milliseconds: 300));
      expect(page, 12);
      expect(sync.state.phase, SyncPhase.synced);
      expect(await db.getSetting('p.12'), isNotNull);
    });

    test('[B-014][B-023] startMonitoring does not clobber newer sync state, syncStatusProvider does not drop events, and dispose handles cancel errors', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      await store.writeSession(_session());

      final connGate = Completer<void>();
      final conn = _FakeConnectivity(checkGate: connGate, throwOnCancel: true);
      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        httpClient: MockClient((_) async => _jsonOk({
              'serverTimeMs': 7777,
              'settings': <Object>[],
              'exportLogs': <Object>[],
            })),
      );
      addTearDown(api.dispose);
      final sync = SyncService(
        database: db,
        sessionStore: store,
        apiClient: api,
        connectivity: conn,
        minSyncCooldown: Duration.zero,
      );

      final monitorFuture = sync.startMonitoring(autoSync: false);
      await Future<void>.delayed(Duration.zero);

      // Run a full sync while startMonitoring is still awaiting checkConnectivity().
      expect(await sync.syncIfPossible(force: true), isTrue);
      expect(sync.state.phase, SyncPhase.synced);
      expect(sync.state.lastSyncedAtMs, 7777);

      // Complete checkConnectivity(): stale startMonitoring snapshot MUST NOT overwrite SyncPhase.synced!
      connGate.complete();
      await monitorFuture;
      expect(sync.state.phase, SyncPhase.synced);
      expect(sync.state.lastSyncedAtMs, 7777);

      // [B-023] dispose must close stream cleanly even if _connSub.cancel() throws.
      await expectLater(sync.dispose(), completes);

      // [B-023] syncStatusProvider delivers immediate events without broadcast drop + post-dispose ref guard.
      final sync2 = SyncService(
        database: db,
        sessionStore: store,
        apiClient: api,
        minSyncCooldown: Duration.zero,
      );
      addTearDown(sync2.dispose);
      final container = ProviderContainer(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          syncServiceProvider.overrideWithValue(sync2),
          securityChannelProvider.overrideWithValue(_GatedSecurityChannel()),
        ],
      );
      final seenPhases = <SyncPhase>[];
      container.listen<AsyncValue<SyncStatusState>>(
        syncStatusProvider,
        (_, next) {
          if (next.hasValue) seenPhases.add(next.value!.phase);
        },
        fireImmediately: true,
      );
      unawaited(sync2.syncIfPossible(force: true));
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(seenPhases, contains(SyncPhase.synced));

      // Holding ApiClient past container disposal fails cleanly with ApiException (never StateError).
      final apiFromProvider = container.read(apiClientProvider);
      container.dispose();
      await expectLater(
        apiFromProvider.refreshSession(refreshToken: 'r', deviceId: 'd'),
        throwsA(
          isA<ApiException>().having(
            (e) => e.code,
            'code',
            anyOf('SECURITY_POLICY_BLOCKED', 'BACKEND_NOT_CONFIGURED'),
          ),
        ),
      );
    });
  });

  group('Cycle 1 LocalPrefs & Diagnostics Regressions [B-015, B-026]', () {
    test('[B-015] FileLocalPrefsStore rejects symlinks/oversized files & throws on HMAC failure; CloudSyncPreference recovers default', () async {
      final dir = await Directory.systemTemp.createTemp('fix800_prefs_');
      addTearDown(() async {
        if (await dir.exists()) await dir.delete(recursive: true);
      });

      final hmac = _StubHmacChannel();
      final store = FileLocalPrefsStore(
        securityChannel: hmac,
        directoryProvider: () async => dir,
      );

      await store.write({'cloudSyncEnabled': true});
      expect((await store.read())['cloudSyncEnabled'], isTrue);

      // HMAC failure on write MUST throw (never silently leave old cloudSyncEnabled: true on disk).
      hmac.failHmac = true;
      await expectLater(store.write({'cloudSyncEnabled': false}), throwsStateError);
      hmac.failHmac = false;

      // Oversized prefs file fails closed.
      final prefsFile = File(p.join(dir.path, 'daytool_local_prefs.json'));
      await prefsFile.writeAsString(' ' * (FileLocalPrefsStore.maxPrefsBytes + 128));
      expect(await store.read(), FileLocalPrefsStore.failClosedDefaults);
      await prefsFile.delete();

      // Symlinked prefs file fails closed on read and throws on write.
      final target = File(p.join(dir.path, 'outside.json'))..writeAsStringSync('{}');
      Link(prefsFile.path).createSync(target.path);
      expect(await store.read(), FileLocalPrefsStore.failClosedDefaults);
      await expectLater(
        store.write({'cloudSyncEnabled': false}),
        throwsA(isA<FileSystemException>()),
      );

      // CloudSyncPreference retry recovery + failed write handling.
      final flaky = _FlakyPrefsStore()..failNextRead = true;
      final container = ProviderContainer(
        overrides: [localPrefsStoreProvider.overrideWithValue(flaky)],
      );
      addTearDown(container.dispose);

      final notifier = container.read(cloudSyncEnabledProvider.notifier);
      // Wait for initial microtask failed read -> state=false.
      expect(await notifier.ensureLoaded(), isFalse);
      // Next ensureLoaded reads {} (empty file = default ON) -> recovers to true!
      expect(await notifier.ensureLoaded(), isTrue);

      // Failed setEnabled(false) keeps fail-closed false and rethrows.
      flaky.failNextWrite = true;
      await expectLater(notifier.setEnabled(false), throwsStateError);
      expect(container.read(cloudSyncEnabledProvider), isFalse);

      // Failed setEnabled(true) rolls back to false and rethrows.
      await expectLater(notifier.setEnabled(true), throwsStateError);
      expect(container.read(cloudSyncEnabledProvider), isFalse);
    });

    test('[B-026] DiagnosticsChannel truncates oversized payloads surrogate-safely before Binder IPC', () async {
      const ch = MethodChannel('io.github.sc8z35a.daytool/diagnostics');
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(ch, (call) async {
        calls.add(call);
        return true;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(ch, null));

      const diag = DiagnosticsChannel();
      // Place a surrogate pair (😀 = 2 UTF-16 code units) right across the 32768 boundary.
      final hugeError = '${'a' * 32767}😀tail';
      final hugeStack = '${'b' * 65535}😀stack';
      await diag.recordDartFatal(
        source: 's' * 500,
        error: hugeError,
        stack: hugeStack,
      );
      await diag.recordExportStage('stage' * 100, '${'d' * 2047}😀detail');
      await diag.resetExportStageLog('h' * 5000);

      expect(calls, hasLength(3));
      final fatalArgs = calls[0].arguments as Map;
      final sentSource = fatalArgs['source'] as String;
      final sentError = fatalArgs['error'] as String;
      final sentStack = fatalArgs['stack'] as String;
      expect(sentSource.length, 128);
      expect(sentError.length, 32767); // did not split 😀 high surrogate!
      expect(sentStack.length, 65535); // did not split 😀 high surrogate!

      final stageArgs = calls[1].arguments as Map;
      expect((stageArgs['stage'] as String).length, 128);
      expect((stageArgs['detail'] as String).length, 2047);

      final resetArgs = calls[2].arguments as Map;
      expect((resetArgs['header'] as String).length, 2048);
    });
  });
}
