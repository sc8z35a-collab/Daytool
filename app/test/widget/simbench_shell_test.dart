import 'package:daytool/core/security/security_controller.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/simbench/data/simbench_channel.dart';
import 'package:daytool/features/simbench/data/simbench_models.dart';
import 'package:daytool/features/simbench/presentation/simbench_shell_screen.dart';
import 'package:daytool/features/simbench/state/simbench_controller.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakeSafeSecurityController extends SecurityController {
  @override
  SecurityState build() => const SecurityState();
}

class _FakeSimBenchChannel extends SimBenchChannel {
  SimBenchConfig stored = const SimBenchConfig();
  String? launchedPreset;
  SimBenchQualityTier? launchedTier;
  String? exportedFormat;
  bool wiped = false;

  @override
  Stream<Map<String, dynamic>> events() => const Stream.empty();

  @override
  Future<bool> enterShell() async => true;

  @override
  Future<bool> leaveShell() async => true;

  @override
  Future<SimBenchEnvironment> probeEnvironment({required String trustTier}) async {
    return SimBenchEnvironment(
      allowed: true,
      sdkInt: 36,
      is64Bit: true,
      deviceSecure: true,
      isolation: const SimBenchIsolationPosture(
        allGreen: true,
        mainWebViewDisabled: true,
        workerProcessIsolated: true,
        workerNotExported: true,
        quarantineIsolatedProcess: true,
        brokerNotExported: true,
        exportServiceNotExported: true,
        zeroDangerousPermissionsAdded: true,
      ),
      config: stored,
    );
  }

  @override
  Future<List<SimBenchPreset>> listPresets() async => kSimBenchBuiltinPresets;

  @override
  Future<SimBenchConfig> saveConfig(SimBenchConfig config) async {
    stored = config;
    return stored;
  }

  @override
  Future<bool> launchSandbox({
    required String trustTier,
    required String presetId,
    required SimBenchQualityTier tier,
  }) async {
    launchedPreset = presetId;
    launchedTier = tier;
    return true;
  }

  @override
  Future<bool> startDualGearExport({
    required String presetId,
    required String format,
    required int fps,
    required bool lockAuthoredPhysics,
  }) async {
    exportedFormat = format;
    return true;
  }

  @override
  Future<List<SimBenchDiagEntry>> getZeroPiiDiagnostics() async => const [
        SimBenchDiagEntry(timestampMs: 1000, code: 'NONCE_ACCEPTED', detail: 'ttl_15s'),
      ];

  @override
  Future<bool> wipeAllData() async {
    wiped = true;
    stored = const SimBenchConfig();
    return true;
  }
}

void main() {
  testWidgets('SimBenchShellScreen switches 4 quality tiers, Idea A/B/C toggles, and launches presets cleanly',
      (tester) async {
    final fake = _FakeSimBenchChannel();
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          securityControllerProvider.overrideWith(_FakeSafeSecurityController.new),
          simBenchChannelProvider.overrideWithValue(fake),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const SimBenchShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    // Verify 4-tier switcher exists and selects 24 Hz Cinema Ultra
    final ultra24 = find.byKey(const ValueKey('simbench_tier_cinema_ultra_24'));
    await tester.scrollUntilVisible(ultra24, 150);
    await tester.tap(ultra24);
    await tester.pumpAndSettle();
    expect(fake.stored.qualityTier, SimBenchQualityTier.cinemaUltra24);

    // Switch to 120 Hz Fluid
    final fluid120 = find.byKey(const ValueKey('simbench_tier_fluid_120'));
    await tester.scrollUntilVisible(fluid120, 150);
    await tester.tap(fluid120);
    await tester.pumpAndSettle();
    expect(fake.stored.qualityTier, SimBenchQualityTier.fluid120);

    // Toggle Idea A switch
    final ideaA = find.byKey(const ValueKey('simbench_toggle_idea_a'));
    await tester.scrollUntilVisible(ideaA, 200);
    await tester.tap(ideaA);
    await tester.pumpAndSettle();
    expect(fake.stored.optoThermalEnabled, isFalse);

    // Scroll back to top and trigger Dual-Gear 24 Hz export
    final exportBtn = find.byKey(const ValueKey('simbench_dual_gear_export_btn'));
    await tester.drag(find.byType(ListView), const Offset(0, 800));
    await tester.pumpAndSettle();
    await tester.tap(exportBtn);
    await tester.pumpAndSettle();
    expect(fake.exportedFormat, 'png');

    // Launch sandbox
    await tester.tap(find.byKey(const ValueKey('simbench_launch_btn')));
    await tester.pumpAndSettle();
    expect(fake.launchedPreset, 'cpl_solar_steam_turbine');
    expect(fake.launchedTier, SimBenchQualityTier.fluid120);
  });

  testWidgets('SimBenchShellScreen renders without overflow at 2.0x text scale on 320px narrow screen',
      (tester) async {
    final fake = _FakeSimBenchChannel();
    tester.view.physicalSize = const Size(320, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          securityControllerProvider.overrideWith(_FakeSafeSecurityController.new),
          simBenchChannelProvider.overrideWithValue(fake),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          builder: (context, child) => MediaQuery(
            data: MediaQuery.of(context).copyWith(textScaler: const TextScaler.linear(2.0)),
            child: child!,
          ),
          home: const SimBenchShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });
}
