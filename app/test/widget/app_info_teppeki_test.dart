import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/security/secua_z1.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/app_info/app_info_screen.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _RootedDeviceChannel extends SecurityChannel {
  @override
  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async =>
      SecurityAuditReport(
        overallStatus: SecurityThreatLevel.warning,
        isDebugBuild: false,
        totalChecks: 16,
        passedChecks: 15,
        elapsedMs: 9,
        checkedAtMs: 0,
        distributionChannel: 'owner_direct',
        installerPackage: '',
        signingFingerprintShort: 'F58F716B…34271BC5',
        keystoreHardwareLevel: 'TEE ハードウェア保護',
        cleartextBlocked: true,
        playIntegrityConfigured: false,
        steps: [
          for (var i = 1; i <= 16; i++)
            SecurityCheckStep(
              index: i,
              total: 16,
              id: 'teppeki_l$i',
              layer: 'テッペキ L$i',
              labelJa: 'L$i ${SecuaZ1.layerNames[i - 1]}',
              passed: i != 6,
              severity: i == 6 ? SecurityThreatLevel.warning : SecurityThreatLevel.safe,
              detail: i == 6 ? 'Root 管理アプリを検出 (com.topjohnwu.magisk)' : '正常 $i',
            ),
        ],
      );

  @override
  Future<SecurityPostureSummary> getSecurityPosture() async => SecurityPostureSummary.fallback;

  @override
  Future<void> setScreenProtection(bool enabled) async {}
}

void main() {
  testWidgets('app info lists the 16 TEPPEKI layers with the latest result of each', (tester) async {
    tester.view.physicalSize = const Size(412, 4000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          securityChannelProvider.overrideWithValue(_RootedDeviceChannel()),
          sessionStoreProvider.overrideWithValue(MemorySessionStore()),
        ],
        child: MaterialApp(theme: DaytoolTheme.build(), home: const AppInfoScreen()),
      ),
    );
    await tester.pump(const Duration(milliseconds: 500));
    await tester.pump(const Duration(seconds: 1));

    expect(find.text('SECUA Z1 SECURITY'), findsOneWidget);
    for (var i = 1; i <= SecuaZ1.layerCount; i++) {
      expect(find.text('L$i'), findsOneWidget);
    }
    // The warning layer shows what was found; the others show their result
    expect(find.textContaining('Root 管理アプリを検出'), findsOneWidget);
    expect(find.byIcon(Icons.warning_amber_rounded), findsOneWidget);
    expect(find.byIcon(Icons.check_circle_rounded), findsNWidgets(15));
    expect(find.text('テッペキ 16層を今すぐ検査'), findsOneWidget);
  });
}
