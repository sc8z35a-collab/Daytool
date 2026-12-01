import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/security/secua_z1.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Secua Z2 / TEPPEKI-24 L24 invariant and negative tests', () {
    test('defines exactly 24 unique layers across 6 domains (4 layers each) and 64 checkpoints', () {
      expect(SecuaZ2.systemName, 'Secua Z2');
      expect(SecuaZ2.defenseName, 'テッペキ');
      expect(SecuaZ2.layerCount, 24);
      expect(SecuaZ2.domainCount, 6);
      expect(SecuaZ2.layersPerDomain, 4);
      expect(SecuaZ2.domainCount * SecuaZ2.layersPerDomain, SecuaZ2.layerCount);
      expect(SecuaZ2.checkpointCount, 64);

      expect(SecuaZ2.domainNames, hasLength(6));
      expect(SecuaZ2.layerNames, hasLength(24));
      expect(SecuaZ2.layerNames.toSet(), hasLength(24));
      for (final name in SecuaZ2.layerNames) {
        expect(name.trim(), isNotEmpty);
      }
      for (final domain in SecuaZ2.domainNames) {
        expect(domain.trim(), isNotEmpty);
      }
    });

    test('SecurityTrustTier resolves Tier-A..D and fails closed to Tier-D on unknown/null input', () {
      expect(SecurityTrustTier.fromId('tier_a'), SecurityTrustTier.tierA);
      expect(SecurityTrustTier.fromId('tier_b'), SecurityTrustTier.tierB);
      expect(SecurityTrustTier.fromId('tier_c'), SecurityTrustTier.tierC);
      expect(SecurityTrustTier.fromId('tier_d'), SecurityTrustTier.tierD);
      expect(SecurityTrustTier.fromId(null), SecurityTrustTier.tierD);
      expect(SecurityTrustTier.fromId(''), SecurityTrustTier.tierD);
      expect(SecurityTrustTier.fromId('tier_super_trusted'), SecurityTrustTier.tierD);
    });

    test('SecurityChannel fails closed with critical severity and Tier-D when native plugin is missing or returns null', () async {
      const channel = MethodChannel('io.github.sc8z35a.daytool/security');
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);

      const security = SecurityChannel();
      final missingQuick = await security.runQuickSilentAudit();
      expect(missingQuick.overallStatus, SecurityThreatLevel.critical);
      expect(missingQuick.resolvedTrustTier, SecurityTrustTier.tierD);
      expect(missingQuick.totalChecks, 24);
      expect(missingQuick.passedChecks, 0);
      expect(missingQuick.steps, isNotEmpty);
      expect(missingQuick.steps.first.severity, SecurityThreatLevel.critical);

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (_) async => null);
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });

      final nullFull = await security.runFullAudit(stepDelayMs: 0);
      expect(nullFull.overallStatus, SecurityThreatLevel.critical);
      expect(nullFull.resolvedTrustTier, SecurityTrustTier.tierD);
      expect(nullFull.totalChecks, 24);
      expect(nullFull.passedChecks, 0);
    });

    test('SecurityAuditReport defaults unknown trustTier on critical report to Tier-D', () {
      final report = SecurityAuditReport.fromMap(const {
        'overallStatus': 'critical',
        'totalChecks': 24,
        'passedChecks': 23,
        'steps': <Object?>[],
      });
      expect(report.isCritical, isTrue);
      expect(report.resolvedTrustTier, SecurityTrustTier.tierD);
    });

    test('SecurityChannel.verifyIntegrityHmac fails closed on empty expectedHex or platform error', () async {
      const channel = MethodChannel('io.github.sc8z35a.daytool/security');
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (_) async => throw PlatformException(code: 'ERR'));
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });

      const security = SecurityChannel();
      expect(await security.verifyIntegrityHmac('payload', ''), isFalse);
      expect(await security.verifyIntegrityHmac('payload', 'deadbeef'), isFalse);
    });
  });
}
