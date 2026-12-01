import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' as crypto;
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/settings/local_prefs.dart';
import 'package:daytool/features/ai_plugin/plugin_catalog.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:path/path.dart' as p;

class _FakeHmacChannel extends SecurityChannel {
  const _FakeHmacChannel();

  static const _secret = 'test-hardware-key';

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

class _TamperedManifestBundle extends CachingAssetBundle {
  @override
  Future<ByteData> load(String key) async {
    final bytes = File(key).readAsBytesSync();
    if (key.endsWith('manifest.json')) {
      final mutated = Uint8List.fromList(bytes);
      mutated[mutated.length - 2] = mutated[mutated.length - 2] ^ 0x01;
      return ByteData.sublistView(mutated);
    }
    return ByteData.sublistView(bytes);
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('L10 Sealed FileLocalPrefsStore', () {
    test('seals values with HMAC, migrates legacy v1, and fails closed on tamper', () async {
      final dir = await Directory.systemTemp.createTemp('daytool_prefs_test_');
      addTearDown(() async {
        if (await dir.exists()) await dir.delete(recursive: true);
      });

      final store = FileLocalPrefsStore(
        securityChannel: const _FakeHmacChannel(),
        directoryProvider: () async => dir,
      );

      // 1. Legacy v1 plaintext prefs migrate cleanly to v2 sealed envelope.
      final prefsFile = File(p.join(dir.path, 'daytool_local_prefs.json'));
      await prefsFile.writeAsString(jsonEncode({'cloudSyncEnabled': false}));
      final migrated = await store.read();
      expect(migrated['cloudSyncEnabled'], isFalse);

      final rawAfterMigration =
          jsonDecode(await prefsFile.readAsString()) as Map<String, dynamic>;
      expect(rawAfterMigration['v'], 2);
      expect(rawAfterMigration['mac'], isA<String>());

      // 2. Normal write & read succeeds.
      await store.write({'cloudSyncEnabled': true});
      final clean = await store.read();
      expect(clean['cloudSyncEnabled'], isTrue);

      // 3. Tampering payload without valid MAC fails closed (cloudSyncEnabled -> false).
      final tampered = jsonDecode(await prefsFile.readAsString()) as Map<String, dynamic>;
      (tampered['payload'] as Map<String, dynamic>)['cloudSyncEnabled'] = true;
      tampered['mac'] = '00' * 32;
      await prefsFile.writeAsString(jsonEncode(tampered));

      final afterTamper = await store.read();
      expect(afterTamper['cloudSyncEnabled'], isFalse);

      // 4. Stripping MAC from v2 envelope also fails closed.
      tampered.remove('mac');
      await prefsFile.writeAsString(jsonEncode(tampered));
      final afterStrip = await store.read();
      expect(afterStrip['cloudSyncEnabled'], isFalse);
    });
  });

  group('L15 PluginCatalog manifest.json build-time root pin (Q24:A)', () {
    test('rejects tampered manifest.json before JSON parsing', () async {
      final catalog = PluginCatalog(bundle: _TamperedManifestBundle());
      await expectLater(
        catalog.loadManifest(),
        throwsA(
          isA<PluginIntegrityException>().having((e) => e.fileName, 'fileName', 'manifest.json'),
        ),
      );
    });
  });

  group('L17 & L18 ApiClient DPoP + Attestation Challenge flow', () {
    test('fetches challenge, exports attestation & Play Integrity, and sends DPoP header', () async {
      final seenRequests = <http.Request>[];
      final mockHttp = MockClient((req) async {
        seenRequests.add(req);
        if (req.url.path == '/v1/auth/challenge') {
          return http.Response(
            jsonEncode({'challenge': 'srv-challenge-v1-abc', 'expiresAt': 9999999999000}),
            200,
          );
        }
        if (req.url.path == '/v1/auth/google') {
          return http.Response(
            jsonEncode({
              'accessToken': 'jwt-access-token-123',
              'accessExpiresAt': 9999999999000,
              'refreshToken': 'refresh-tok-123',
              'refreshExpiresAt': 9999999999000,
              'deviceBound': true,
              'user': {
                'id': 'u1',
                'email': 'u@example.com',
                'displayName': 'User',
              },
            }),
            200,
          );
        }
        if (req.url.path == '/v1/sync') {
          return http.Response(
            jsonEncode({
              'serverTimeMs': 1764500000000,
              'deviceProfileUpdated': false,
              'settings': <Object>[],
              'exportLogs': <Object>[],
            }),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final dpopCalls = <Map<String, String?>>[];
      final client = ApiClient(
        baseUrl: 'https://api.daytool.example',
        httpClient: mockHttp,
        deviceBindingPublicKey: () async => 'SPKI_BASE64',
        signDeviceProof: (msg) async => 'SIG_PROOF',
        signDpopProof: ({required htm, required htu, ath}) async {
          dpopCalls.add({'htm': htm, 'htu': htu, 'ath': ath});
          return 'dpop-jwt-proof';
        },
        exportAttestationChain: (challenge) async => ['CERT_LEAF_$challenge', 'CERT_ROOT'],
        requestPlayIntegrityToken: (hash) async => 'PLAY_TOKEN_$hash',
      );

      final session = await client.exchangeGoogleIdToken(
        idToken: 'google-id-token',
        deviceId: 'dev-1',
      );
      expect(session.deviceBound, isTrue);

      // Verify challenge was fetched first, then /v1/auth/google carried attestation + DPoP.
      expect(seenRequests.length, 2);
      expect(seenRequests[0].url.path, '/v1/auth/challenge');
      expect(seenRequests[1].url.path, '/v1/auth/google');
      expect(seenRequests[1].headers['dpop'], 'dpop-jwt-proof');
      final authBody = jsonDecode(seenRequests[1].body) as Map<String, dynamic>;
      expect(authBody['attestationChallenge'], 'srv-challenge-v1-abc');
      expect(authBody['attestationChain'], ['CERT_LEAF_srv-challenge-v1-abc', 'CERT_ROOT']);
      expect(authBody['playIntegrityToken'], 'PLAY_TOKEN_srv-challenge-v1-abc');

      // Verify /v1/sync sends Authorization: DPoP <token> + dpop header with matching ath.
      await client.sync(
        accessToken: session.accessToken,
        payload: const SyncPayload(lastSyncedAt: 0, settings: [], exportLogs: []),
      );
      expect(seenRequests[2].headers['authorization'], 'DPoP jwt-access-token-123');
      expect(seenRequests[2].headers['dpop'], 'dpop-jwt-proof');
      final expectedAth = base64Url
          .encode(crypto.sha256.convert(utf8.encode('jwt-access-token-123')).bytes)
          .replaceAll('=', '');
      expect(dpopCalls.last['ath'], expectedAth);
      expect(dpopCalls.last['htm'], 'POST');
      expect(dpopCalls.last['htu'], 'https://api.daytool.example/v1/sync');
    });
  });
}
