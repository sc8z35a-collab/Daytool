import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/radio/data/radio_channel.dart';
import 'package:daytool/features/radio/data/radio_models.dart';
import 'package:daytool/features/radio/presentation/radio_shell_screen.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _WidgetFakeRadioChannel extends RadioChannel {
  _WidgetFakeRadioChannel({required this.env});

  final RadioEnvironment env;
  bool batterySettingsOpened = false;

  @override
  Stream<RadioEngineEvent> events() => const Stream.empty();

  @override
  Future<RadioEnvironment> checkEnvironment() async => env;

  @override
  Future<int> startRadio({
    required int stationId,
    required RadioQualityTier qualityTier,
  }) async =>
      0;

  @override
  Future<int> stopRadio() async => 0;

  @override
  Future<int> selectStation(int stationId) async => 0;

  @override
  Future<int> setQualityTier(RadioQualityTier tier) async => 0;

  @override
  Future<int> startAircheck(String stationLabel) async => 0;

  @override
  Future<int> stopAircheck() async => 0;

  @override
  Future<List<SavedAircheck>> listAirchecks() async => const [];

  @override
  Future<List<InstalledRadioPack>> listPacks() async => const [
        InstalledRadioPack(
          name: 'daytool_radio_starter_40inst_16bit.rdpk',
          sizeBytes: 3 * 1024 * 1024,
        ),
      ];

  @override
  Future<RadioPackManifest> loadPackManifest() async => const RadioPackManifest(
        releaseTag: 'radio-packs-v1',
        packs: [
          RadioPackCatalogEntry(
            tier: 'starter',
            file: 'daytool_radio_starter_40inst_16bit.rdpk',
            format: 'pcm16',
            instruments: 40,
            regions: 48,
            totalBytes: 3 * 1024 * 1024,
            sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            url: 'https://github.com/sc8z35a-collab/Daytool/releases/download/radio-packs-v1/daytool_radio_starter_40inst_16bit.rdpk',
            bundled: true,
          ),
          RadioPackCatalogEntry(
            tier: 'ultra',
            file: 'daytool_radio_ultra_40inst_24bit.rdpk',
            format: 'pcm24',
            instruments: 40,
            regions: 500,
            totalBytes: 250 * 1024 * 1024,
            sha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
            url: 'https://github.com/sc8z35a-collab/Daytool/releases/download/radio-packs-v1/daytool_radio_ultra_40inst_24bit.rdpk',
            bundled: false,
          ),
        ],
        credits: [
          RadioSampleCredit(
            title: 'Salamander Grand Piano V3',
            author: 'Alexander Holm',
            license: 'CC-BY-3.0',
            url: 'https://github.com/sfzinstruments/SalamanderGrandPiano',
          ),
          RadioSampleCredit(
            title: 'VSCO 2 CE',
            author: 'Versilian Studios LLC',
            license: 'CC0-1.0',
            url: 'https://github.com/sgossner/VSCO-2-CE',
          ),
        ],
      );

  @override
  Future<bool> schedulePackDownload({
    required String url,
    required String fileName,
    required String sha256,
    required int estimatedBytes,
  }) async =>
      true;

  @override
  Future<bool> openBatterySettings() async {
    batterySettingsOpened = true;
    return true;
  }
}

void main() {
  testWidgets('RadioShellScreen renders non-rewindable UI (zero Sliders) and supports Play + Aircheck',
      (tester) async {
    final fake = _WidgetFakeRadioChannel(
      env: const RadioEnvironment(
        apiLevel: 36,
        is64Bit: true,
        nativeAvailable: true,
        platformSupported: true,
        allowed: true,
        reasons: [],
        recommendedUltraAllowed: true,
        deviceTotalRamMb: 12288,
        deviceModel: 'POCO F7',
        ignoringBatteryOptimizations: false,
        isHyperOsDevice: true,
        installedPackCount: 0,
      ),
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [radioChannelProvider.overrideWithValue(fake)],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const RadioShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    // Non-rewindable contract: zero seek sliders anywhere on screen
    expect(find.byType(Slider), findsNothing);
    expect(find.textContaining('巻き戻し不可'), findsOneWidget);

    // HyperOS battery guide banner appears on POCO F7 when unrestricted mode is off
    expect(find.byKey(const ValueKey('radio_hyperos_battery_banner')), findsOneWidget);

    // Play button starts broadcast
    await tester.tap(find.byKey(const ValueKey('radio_play_stop_btn')));
    await tester.pumpAndSettle();
    expect(find.text('ON AIR · LIVE'), findsOneWidget);

    // Aircheck 24-bit FLAC record toggle becomes enabled while playing
    await tester.tap(find.byKey(const ValueKey('radio_aircheck_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('録音停止'), findsOneWidget);

    // Switch quality tier to Ultra
    await tester.tap(find.text('Ultra (10-16%/h)'));
    await tester.pumpAndSettle();
    expect(find.textContaining('10〜16%/時目安'), findsOneWidget);
  });

  testWidgets('RadioShellScreen displays gate block card on API < 36', (tester) async {
    final fake = _WidgetFakeRadioChannel(
      env: const RadioEnvironment(
        apiLevel: 34,
        is64Bit: true,
        nativeAvailable: false,
        platformSupported: false,
        allowed: false,
        reasons: ['Radio は Android 16 (API 36+) かつ 64-bit 端末専用です（現在: API 34）'],
        recommendedUltraAllowed: false,
        deviceTotalRamMb: 8192,
        deviceModel: 'Old Device',
        ignoringBatteryOptimizations: true,
        isHyperOsDevice: false,
        installedPackCount: 0,
      ),
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [radioChannelProvider.overrideWithValue(fake)],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const RadioShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byKey(const ValueKey('radio_gate_blocked_card')), findsOneWidget);
    final playBtn = tester.widget<ButtonStyleButton>(
      find.byKey(const ValueKey('radio_play_stop_btn')),
    );
    expect(playBtn.onPressed, isNull);
  });

  testWidgets('RadioShellScreen fits without overflow at 360x640 with 2.0x text scale',
      (tester) async {
    tester.view.physicalSize = const Size(360, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final fake = _WidgetFakeRadioChannel(
      env: const RadioEnvironment(
        apiLevel: 36,
        is64Bit: true,
        nativeAvailable: true,
        platformSupported: true,
        allowed: true,
        reasons: [],
        recommendedUltraAllowed: true,
        deviceTotalRamMb: 12288,
        deviceModel: 'POCO F7',
        ignoringBatteryOptimizations: false,
        isHyperOsDevice: true,
        installedPackCount: 1,
      ),
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [radioChannelProvider.overrideWithValue(fake)],
        child: MediaQuery(
          data: const MediaQueryData(
            size: Size(360, 640),
            textScaler: TextScaler.linear(2.0),
          ),
          child: MaterialApp(
            theme: DaytoolTheme.build(),
            home: const RadioShellScreen(),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(tester.takeException(), isNull);
    expect(find.byKey(const ValueKey('radio_live_deck')), findsOneWidget);
  });
}
