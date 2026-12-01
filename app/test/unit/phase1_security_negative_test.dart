import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

class _InMemorySecureStorage extends FlutterSecureStorage {
  _InMemorySecureStorage() : super();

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

class _StubHmacSecurityChannel extends SecurityChannel {
  _StubHmacSecurityChannel({this.failHmac = false});

  bool failHmac;

  String _tag(String payload) => 'mac:${payload.hashCode.toRadixString(16)}';

  @override
  Future<String?> computeIntegrityHmac(String payload) async {
    if (failHmac) return null;
    return _tag(payload);
  }

  @override
  Future<bool> verifyIntegrityHmac(String payload, String expectedHex) async {
    if (failHmac) return false;
    return _tag(payload) == expectedHex;
  }
}

const _session = AuthSession(
  user: AuthUser(id: 'u-sec', email: 'sec@example.com'),
  deviceId: 'dev-sec-1',
  accessToken: 'tok-access',
  accessExpiresAtMs: 9999999999999,
  refreshToken: 'tok-refresh',
  refreshExpiresAtMs: 9999999999999,
  deviceBound: true,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Phase 1 Fail-Close: SecurityChannel', () {
    const methodChannel = MethodChannel('io.github.sc8z35a.daytool/security');

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(methodChannel, null);
    });

    test('fails closed with critical when native channel is missing or returns null', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(methodChannel, null);

      const ch = SecurityChannel();
      final quick = await ch.runQuickSilentAudit();
      final full = await ch.runFullAudit(stepDelayMs: 0);

      expect(quick.isCritical, isTrue);
      expect(quick.passedChecks, 0);
      expect(full.isCritical, isTrue);
      expect(full.passedChecks, 0);

      // Null response from channel also fails closed
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(methodChannel, (_) async => null);
      final nullRes = await ch.runQuickSilentAudit();
      expect(nullRes.isCritical, isTrue);
    });

    test('verifyIntegrityHmac fails closed (false) on missing plugin, null, empty, or error', () async {
      const ch = SecurityChannel();

      // Missing plugin
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(methodChannel, null);
      expect(await ch.verifyIntegrityHmac('payload', 'deadbeef'), isFalse);

      // Empty expected MAC
      expect(await ch.verifyIntegrityHmac('payload', ''), isFalse);

      // Null return from native
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(methodChannel, (_) async => null);
      expect(await ch.verifyIntegrityHmac('payload', 'deadbeef'), isFalse);

      // PlatformException
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        methodChannel,
        (_) async => throw PlatformException(code: 'ERR', message: 'boom'),
      );
      expect(await ch.verifyIntegrityHmac('payload', 'deadbeef'), isFalse);
    });

    test('unknown severity or missing passed flag never silently defaults to safe', () {
      expect(SecurityThreatLevel.fromId('unknown_value'), SecurityThreatLevel.warning);
      expect(SecurityThreatLevel.fromId(null), SecurityThreatLevel.warning);

      final step = SecurityCheckStep.fromMap(const {'id': 'x'});
      expect(step.passed, isFalse);
      expect(step.severity, SecurityThreatLevel.warning);
    });
  });

  group('Phase 1 L10: SecureSessionStore MAC stripping & Fail-Close', () {
    test('round-trips sealed session and quarantines on MAC stripping or tampering', () async {
      final storage = _InMemorySecureStorage();
      final sec = _StubHmacSecurityChannel();
      final store = SecureSessionStore(storage: storage, securityChannel: sec);

      await store.writeSession(_session);
      expect(await store.readSession(), isNotNull);

      // Attack 1: MAC stripping (attacker deletes the MAC key) -> quarantined & null
      await storage.delete(key: 'daytool.auth.session.mac.v1');
      expect(await store.readSession(), isNull);
      expect(storage.values.containsKey('daytool.auth.session.v1'), isFalse);

      // Attack 2: Tampered payload with stale MAC -> quarantined & null
      await store.writeSession(_session);
      storage.values['daytool.auth.session.v1'] =
          _session.copyWith(accessToken: 'forged-token').encode();
      expect(await store.readSession(), isNull);
      expect(storage.values.containsKey('daytool.auth.session.v1'), isFalse);
    });

    test('refuses to write unsealed session when hardware HMAC fails (Fail-Close)', () async {
      final storage = _InMemorySecureStorage();
      final sec = _StubHmacSecurityChannel(failHmac: true);
      final store = SecureSessionStore(storage: storage, securityChannel: sec);

      await expectLater(store.writeSession(_session), throwsStateError);
      expect(storage.values.isEmpty, isTrue);
    });

    test('losslessly migrates legacy v1 session MAC to v2 MAC on read', () async {
      final storage = _InMemorySecureStorage();
      final sec = _StubHmacSecurityChannel();
      final store = SecureSessionStore(storage: storage, securityChannel: sec);

      final encoded = _session.encode();
      final legacyMac = await sec.computeIntegrityHmac(encoded);
      storage.values['daytool.auth.session.v1'] = encoded;
      storage.values['daytool.auth.session.mac.v1'] = legacyMac!;

      final migrated = await store.readSession();
      expect(migrated, isNotNull);
      expect(migrated!.accessToken, _session.accessToken);
      // Upgraded MAC should no longer equal legacy v1 MAC
      expect(storage.values['daytool.auth.session.mac.v1'], isNot(legacyMac));
    });
  });

  group('Phase 1 L19: ApiClient release cleartext block', () {
    test('blocks http://localhost and http://127.0.0.1 when allowInsecureLocalhost is false', () async {
      for (final url in ['http://localhost:8787', 'http://127.0.0.1:8787', 'http://api.daytool.test']) {
        final api = ApiClient(
          baseUrl: url,
          tlsCertPins: const {},
          allowInsecureLocalhost: false,
          httpClient: MockClient((_) async => http.Response('{}', 200)),
        );
        addTearDown(api.dispose);

        await expectLater(
          api.refreshSession(refreshToken: 'r', deviceId: 'd'),
          throwsA(isA<ApiException>().having((e) => e.code, 'code', 'INSECURE_TRANSPORT')),
        );
      }
    });
  });
}
