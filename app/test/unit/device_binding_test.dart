import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/security/device_binding.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

/// TEPPEKI L15 on the client: what the app sends at sign-in and refresh.
void main() {
  String sha256Hex(String s) => crypto.sha256.convert(utf8.encode(s)).toString();

  Map<String, Object?> authResponse({required bool deviceBound}) => {
        'accessToken': 'access',
        'accessExpiresAt': 1000,
        'refreshToken': 'refresh-next',
        'refreshExpiresAt': 2000,
        'deviceBound': deviceBound,
        'user': {'id': 'u1', 'email': 'a@example.com', 'displayName': 'A', 'avatarUrl': null},
      };

  test('proof messages match the server and the native signer', () {
    // backend/src/auth/device_binding.ts and TeppekiCrypto.isProofMessage expect exactly this
    expect(
      DeviceBindingMessages.signIn(deviceId: 'dev-1', idToken: 'id.token.sig'),
      'daytool-bind-v1\ndev-1\n${sha256Hex('id.token.sig')}',
    );
    expect(
      DeviceBindingMessages.refresh(deviceId: 'dev-1', refreshToken: 'r-123'),
      'daytool-refresh-v1\ndev-1\n${sha256Hex('r-123')}',
    );
    expect(sha256Hex('r-123'), matches(RegExp(r'^[0-9a-f]{64}$')));
  });

  group('ApiClient', () {
    late List<Map<String, dynamic>> sent;
    late List<String> signed;

    ApiClient client({String? publicKey = 'PUBKEY', String? Function(String)? signer}) {
      return ApiClient(
        baseUrl: 'https://api.daytool.test',
        tlsCertPins: const {},
        httpClient: MockClient((request) async {
          sent.add(jsonDecode(request.body) as Map<String, dynamic>);
          final bound = sent.last.containsKey('deviceProof');
          return http.Response(jsonEncode(authResponse(deviceBound: bound)), 200);
        }),
        deviceBindingPublicKey: () async => publicKey,
        signDeviceProof: (message) async {
          signed.add(message);
          return (signer ?? (m) => 'sig(${m.split('\n').first})')(message);
        },
      );
    }

    setUp(() {
      sent = [];
      signed = [];
    });

    test('sign-in registers the device key with a proof over the ID token', () async {
      final api = client();
      addTearDown(api.dispose);
      final session = await api.exchangeGoogleIdToken(idToken: 'id-token', deviceId: 'dev-1');

      expect(signed, [DeviceBindingMessages.signIn(deviceId: 'dev-1', idToken: 'id-token')]);
      expect(sent.single['devicePublicKey'], 'PUBKEY');
      expect(sent.single['deviceProof'], 'sig(daytool-bind-v1)');
      expect(session.deviceBound, isTrue);
    });

    test('refresh signs the presented refresh token', () async {
      final api = client();
      addTearDown(api.dispose);
      final session = await api.refreshSession(refreshToken: 'r-1', deviceId: 'dev-1');

      expect(signed, [DeviceBindingMessages.refresh(deviceId: 'dev-1', refreshToken: 'r-1')]);
      expect(sent.single['deviceProof'], 'sig(daytool-refresh-v1)');
      expect(session.deviceBound, isTrue);
      expect(session.refreshToken, 'refresh-next');
    });

    test('a key store that cannot sign sends no binding (after one retry)', () async {
      final api = client(signer: (_) => null);
      addTearDown(api.dispose);
      final session = await api.refreshSession(refreshToken: 'r-1', deviceId: 'dev-1');

      expect(signed, hasLength(2));
      expect(sent.single.containsKey('devicePublicKey'), isFalse);
      expect(sent.single.containsKey('deviceProof'), isFalse);
      expect(session.deviceBound, isFalse);
    });

    test('a device without a key sends no binding and never signs', () async {
      final api = client(publicKey: null);
      addTearDown(api.dispose);
      await api.exchangeGoogleIdToken(idToken: 'id-token', deviceId: 'dev-1');

      expect(signed, isEmpty);
      expect(sent.single.keys, unorderedEquals(['idToken', 'deviceId']));
    });

    test('a signer that throws or hangs does not break sign-in', () async {
      final api = ApiClient(
        baseUrl: 'https://api.daytool.test',
        tlsCertPins: const {},
        httpClient: MockClient((request) async {
          sent.add(jsonDecode(request.body) as Map<String, dynamic>);
          return http.Response(jsonEncode(authResponse(deviceBound: false)), 200);
        }),
        deviceBindingPublicKey: () async => 'PUBKEY',
        signDeviceProof: (_) async => throw StateError('key store gone'),
      );
      addTearDown(api.dispose);
      final session = await api.exchangeGoogleIdToken(idToken: 'id-token', deviceId: 'dev-1');
      expect(sent.single.containsKey('deviceProof'), isFalse);
      expect(session.deviceBound, isFalse);
    });
  });

  test('a refused device proof asks for a new sign-in', () {
    const e = ApiException(statusCode: 401, code: 'DEVICE_PROOF_INVALID', message: '');
    expect(e.isRefreshTokenDead, isTrue);
  });

  test('the binding survives the session store round trip; old sessions read as unbound', () {
    final session = AuthSession.fromJson({
      'user': {'id': 'u1', 'email': 'a@example.com', 'displayName': 'A', 'avatarUrl': null},
      'deviceId': 'dev-1',
      'accessToken': 'a',
      'accessExpiresAtMs': 1,
      'refreshToken': 'r',
      'refreshExpiresAtMs': 2,
      'reauthRequired': false,
    });
    expect(session.deviceBound, isFalse);
    final bound = AuthSession.fromJson(session.copyWith(deviceBound: true).toJson());
    expect(bound.deviceBound, isTrue);
  });
}
