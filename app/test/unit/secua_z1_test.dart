import 'dart:convert';

import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/security/secua_z1.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('server sign-in rate limit (HTTP 429)', () {
    for (final body in ['', jsonEncode({'error': {'code': 'RATE_LIMITED', 'message': 'Too many'}})]) {
      test('is reported as a temporary, explained refusal (body: ${body.isEmpty ? 'none' : 'json'})', () async {
        final api = ApiClient(
          baseUrl: 'https://api.daytool.test',
          tlsCertPins: const {},
          httpClient: MockClient((_) async => http.Response(body, 429)),
        );
        addTearDown(api.dispose);

        await expectLater(
          api.refreshSession(refreshToken: 'r', deviceId: 'd'),
          throwsA(
            isA<ApiException>()
                .having((e) => e.code, 'code', 'RATE_LIMITED')
                .having((e) => e.statusCode, 'statusCode', 429)
                .having((e) => e.isRefreshTokenDead, 'isRefreshTokenDead', isFalse)
                .having((e) => e.message, 'message', contains('1 分ほど待って')),
          ),
        );
      });
    }
  });

  group('Secua Z2 audit wiring', () {
    const channel = MethodChannel('io.github.sc8z35a.daytool/security');
    final calls = <MethodCall>[];

    setUp(() {
      calls.clear();
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        (call) async {
          calls.add(call);
          return <String, Object?>{
            'overallStatus': 'safe',
            'trustTier': 'tier_b',
            'totalChecks': SecuaZ2.layerCount,
            'passedChecks': SecuaZ2.layerCount,
            'steps': [
              for (var i = 1; i <= SecuaZ2.layerCount; i++)
                {
                  'index': i,
                  'total': SecuaZ2.layerCount,
                  'id': 'teppeki_l$i',
                  'layer': 'テッペキ L$i',
                  'labelJa': 'L$i ${SecuaZ2.layerNames[i - 1]}',
                  'passed': true,
                  'severity': 'safe',
                  'detail': 'ok',
                },
            ],
          };
        },
      );
    });

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
    });

    test('both audits tell the native engine about obfuscation, TLS pinning, encrypted DB, manifest pin, and sign-in', () async {
      const security = SecurityChannel();
      final quick = await security.runQuickSilentAudit();
      final full = await security.runFullAudit(
        stepDelayMs: 0,
        session: const AuditSessionFacts(signedIn: true, deviceBound: true),
      );

      expect(calls.map((c) => c.method), ['runQuickSilentAudit', 'runFullAudit']);
      for (final call in calls) {
        final args = (call.arguments as Map).cast<String, Object?>();
        // Tests run unobfuscated and without pins
        expect(args['dartObfuscated'], isFalse);
        expect(args['tlsPinning'], isFalse);
        expect(args['encryptedDbActive'], isTrue);
        expect(args['pluginManifestPinned'], isTrue);
      }
      final quickArgs = (calls.first.arguments as Map).cast<String, Object?>();
      expect(quickArgs['signedIn'], isFalse);
      expect(quickArgs['sessionDeviceBound'], isFalse);
      final fullArgs = (calls.last.arguments as Map).cast<String, Object?>();
      expect(fullArgs['stepDelayMs'], 0);
      expect(fullArgs['signedIn'], isTrue);
      expect(fullArgs['sessionDeviceBound'], isTrue);
      expect(quick.totalChecks, SecuaZ2.layerCount);
      expect(quick.resolvedTrustTier, SecurityTrustTier.tierB);
      expect(full.steps, hasLength(SecuaZ2.layerCount));
    });

    test('posture summary carries Secua Z2, 24 layers, 64 checkpoints, and trustTier', () {
      final posture = SecurityPostureSummary.fromMap(const {
        'systemName': 'Secua Z2',
        'defenseName': 'テッペキ',
        'totalLayers': 24,
        'totalCheckpoints': 64,
        'trustTier': 'tier_a',
      });
      expect(posture.systemName, 'Secua Z2');
      expect(posture.defenseName, 'テッペキ');
      expect(posture.totalLayers, 24);
      expect(posture.totalCheckpoints, 64);
      expect(posture.resolvedTrustTier, SecurityTrustTier.tierA);
      expect(SecuaZ2.layerCount, 24);
      expect(SecuaZ2.checkpointCount, 64);
      expect(SecuaZ2.domainNames, hasLength(SecuaZ2.domainCount));
      expect(SecurityPostureSummary.fallback.totalLayers, SecuaZ2.layerCount);
      expect(SecuaZ2.layerNames, hasLength(SecuaZ2.layerCount));
    });
  });
}
