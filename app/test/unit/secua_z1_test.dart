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

  group('Secua Z1 audit wiring', () {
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
            'totalChecks': 13,
            'passedChecks': 13,
            'steps': [
              for (var i = 1; i <= 13; i++)
                {
                  'index': i,
                  'total': 13,
                  'id': 'teppeki_l$i',
                  'layer': 'テッペキ L$i',
                  'labelJa': 'L$i ${SecuaZ1.layerNames[i - 1]}',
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

    test('both audits tell the native engine about obfuscation and TLS pinning', () async {
      const security = SecurityChannel();
      final quick = await security.runQuickSilentAudit();
      final full = await security.runFullAudit(stepDelayMs: 0);

      expect(calls.map((c) => c.method), ['runQuickSilentAudit', 'runFullAudit']);
      for (final call in calls) {
        final args = (call.arguments as Map).cast<String, Object?>();
        // Tests run unobfuscated and without pins
        expect(args['dartObfuscated'], isFalse);
        expect(args['tlsPinning'], isFalse);
      }
      expect((calls.last.arguments as Map)['stepDelayMs'], 0);
      expect(quick.totalChecks, SecuaZ1.layerCount);
      expect(full.steps, hasLength(SecuaZ1.layerCount));
    });

    test('posture summary carries the system name and the 13 layers', () {
      final posture = SecurityPostureSummary.fromMap(const {
        'systemName': 'Secua Z1',
        'defenseName': 'テッペキ',
        'totalLayers': 13,
        'totalCheckpoints': 29,
      });
      expect(posture.systemName, 'Secua Z1');
      expect(posture.defenseName, 'テッペキ');
      expect(posture.totalLayers, 13);
      expect(posture.totalCheckpoints, 29);
      expect(SecurityPostureSummary.fallback.totalLayers, SecuaZ1.layerCount);
      expect(SecuaZ1.layerNames, hasLength(SecuaZ1.layerCount));
    });
  });
}
