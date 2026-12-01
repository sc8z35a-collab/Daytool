import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:daytool/core/platform/plugin_exporter_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/security/security_controller.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/cash_drive/cash_drive_manifest_pin.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_channel.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_manifest_loader.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_models.dart';
import 'package:daytool/features/cash_drive/muse_browser_plugin/muse_browser_plugin_screen.dart';
import 'package:daytool/features/cash_drive/muse_browser_plugin/muse_plugin_bundler.dart';
import 'package:daytool/features/cash_drive/presentation/cash_drive_shell_screen.dart';
import 'package:daytool/features/cash_drive/state/cash_drive_controller.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakeSafeSecurityController extends SecurityController {
  @override
  SecurityState build() => const SecurityState();
}

class _RecordingExporterChannel extends PluginExporterChannel {
  final List<(String fileName, int sizeBytes, String preview)> saved = [];
  final List<(String fileName, String subject)> shared = [];

  @override
  Future<PluginSaveResult> saveToDownloads({
    required Uint8List bytes,
    required String fileName,
  }) async {
    saved.add((
      fileName,
      bytes.length,
      fileName.endsWith('.md') ? utf8.decode(bytes, allowMalformed: true) : '<zip>',
    ));
    return PluginSaveResult(
      uri: 'content://downloads/test/$fileName',
      displayName: fileName,
      relativePath: 'Download/DAYTOOL/$fileName',
      sizeBytes: bytes.length,
    );
  }

  @override
  Future<void> share({
    required Uint8List bytes,
    required String fileName,
    required String subject,
    String? text,
  }) async {
    shared.add((fileName, subject));
  }
}

class _FakeBundler extends MusePluginBundler {
  const _FakeBundler(this.bytes, {this.failTamper = false});
  final Uint8List bytes;
  final bool failTamper;

  @override
  Future<Uint8List> loadVerifiedPackageBytes(CashDriveEntry entry) async {
    if (failTamper) {
      throw const MusePluginIntegrityException('SHA-256 不一致を検出しました');
    }
    return MusePluginBundler.verifyPackageBytes(bytes, expectedSha256: entry.packageInfo.sha256);
  }
}

class _FakeCashDriveChannel extends CashDriveChannel {
  _FakeCashDriveChannel(this.env);
  final CashDriveEnvironment env;

  @override
  Stream<Map<String, dynamic>> runtimeEvents() => const Stream.empty();

  @override
  Future<void> enterCashDrive() async {}

  @override
  Future<void> leaveCashDrive() async {}

  @override
  Future<CashDriveEnvironment> probeEnvironment({
    required String expectedManifestSha256,
    required String trustTier,
  }) async =>
      env;

  @override
  Future<Map<String, CashDriveEntryRuntimeState>> getRuntimeStates() async => const {};
}

class _FakeManifestLoader extends CashDriveManifestLoader {
  const _FakeManifestLoader(this.result);
  final CashDriveManifestResult result;

  @override
  Future<CashDriveManifestResult> loadAndVerify({
    String expectedSha256 = kExpectedCashDriveManifestSha256,
    int expectedEntryCount = kExpectedCashDriveEntryCount,
  }) async =>
      result;
}

CashDriveEntry _makeMuseEntry(Uint8List payload) {
  final digest = sha256.convert(payload).toString();
  return CashDriveEntry(
    id: 'muse_browser_plugin',
    title: 'MUSE Browser plugin',
    version: '1.0.0',
    category: CashDriveCategory.prototype,
    runtime: CashDriveRuntime.flutterModule,
    status: CashDriveEntryStatus.experimental,
    license: 'GPL-3.0-or-later',
    thirdPartyNotices: 'SearXNG AGPL-3.0-or-later & Playwright 1.65.2 Apache-2.0',
    entrypoint: 'muse_browser_plugin',
    postMortem: const CashDrivePostMortem(
      summary: 'Meta Muse Secure VM 向け検索＋フルブラウザプラグイン',
      knownIssues: [],
      shelvedYear: 2026,
    ),
    capabilities: const CashDriveCapabilities(
      wasm: false,
      failureCapsule: false,
      targetFps: 60,
      orientation: 'adaptive',
      maxMemoryMb: 256,
      maxSaveMb: 16,
    ),
    packageInfo: CashDrivePackageInfo(
      assetPath: 'assets/cash_drive/entries/muse_browser_plugin.cdpak',
      sizeBytes: payload.length,
      uncompressedBytes: payload.length * 2,
      fileCount: 17,
      sha256: digest,
    ),
  );
}

void main() {
  testWidgets('MuseBrowserPluginScreen verifies SHA-256 and exports dual .md and .zip artifacts', (tester) async {
    final payload = Uint8List.fromList(utf8.encode('PK\x03\x04mock_cdpak_payload_bytes'));
    final entry = _makeMuseEntry(payload);
    final exporter = _RecordingExporterChannel();

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          musePluginBundlerProvider.overrideWithValue(_FakeBundler(payload)),
          pluginExporterChannelProvider.overrideWithValue(exporter),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: MuseBrowserPluginScreen(entry: entry),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.textContaining('SHA-256 検証済'), findsOneWidget);

    // Switch token budget to deep
    final deepChip = find.byKey(const ValueKey('muse_budget_deep'));
    await tester.scrollUntilVisible(deepChip, 150, scrollable: find.byType(Scrollable).first);
    await tester.ensureVisible(deepChip);
    await tester.pumpAndSettle();
    await tester.tap(deepChip);
    await tester.pumpAndSettle();

    // Save single-file .md bootstrap
    final saveMdBtn = find.byKey(const ValueKey('muse_save_md_btn'));
    await tester.scrollUntilVisible(saveMdBtn, 150, scrollable: find.byType(Scrollable).first);
    await tester.ensureVisible(saveMdBtn);
    await tester.pumpAndSettle();
    await tester.tap(saveMdBtn);
    await tester.pumpAndSettle();

    expect(exporter.saved.length, equals(1));
    expect(exporter.saved.first.$1, equals('muse-browser-plugin.md'));
    expect(exporter.saved.first.$3, contains('"default_budget": "deep"'));
    expect(exporter.saved.first.$3, contains(entry.packageInfo.sha256));

    // Save .zip archive
    final saveZipBtn = find.byKey(const ValueKey('muse_save_zip_btn'));
    await tester.scrollUntilVisible(saveZipBtn, 150, scrollable: find.byType(Scrollable).first);
    await tester.ensureVisible(saveZipBtn);
    await tester.pumpAndSettle();
    await tester.tap(saveZipBtn);
    await tester.pumpAndSettle();

    expect(exporter.saved.length, equals(2));
    expect(exporter.saved.last.$1, equals('muse-browser-plugin.zip'));
    expect(exporter.saved.last.$2, equals(payload.length));
  });

  testWidgets('MuseBrowserPluginScreen fails closed and disables export buttons on SHA-256 tamper', (tester) async {
    final payload = Uint8List.fromList(utf8.encode('PK\x03\x04tampered'));
    final entry = _makeMuseEntry(payload);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          musePluginBundlerProvider.overrideWithValue(_FakeBundler(payload, failTamper: true)),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: MuseBrowserPluginScreen(entry: entry),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.textContaining('Fail-Close 検証エラー'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.byKey(const ValueKey('muse_save_md_btn')),
      250,
      scrollable: find.byType(Scrollable).first,
    );
    final btn = tester.widget<FilledButton>(find.byKey(const ValueKey('muse_save_md_btn')));
    expect(btn.onPressed, isNull);
  });

  testWidgets('CashDriveShellScreen allows opening MUSE Browser plugin on API 35 (< API 36) (Q17:A)', (tester) async {
    final payload = Uint8List.fromList(utf8.encode('PK\x03\x04valid_payload'));
    final entry = _makeMuseEntry(payload);
    const api35Env = CashDriveEnvironment(
      apiLevel: 35,
      minRequiredApi: 36,
      is64Bit: true,
      trustTier: 'tier_b',
      platformSupported: false,
      catalogReadable: true,
      executionAllowed: false,
      reasons: ['作品実行には Android 16 (API 36+) かつ 64-bit 端末が必要です'],
      manifestPinVerified: true,
      manifestSha256: kExpectedCashDriveManifestSha256,
      mainProcessWebViewDisabled: true,
      runnerProcessVerified: true,
      brokerServiceVerified: true,
      quarantineIsolatedProcessVerified: true,
      isolationDetailJa: 'Cash Drive 隔離構成正常',
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          securityControllerProvider.overrideWith(_FakeSafeSecurityController.new),
          cashDriveChannelProvider.overrideWithValue(_FakeCashDriveChannel(api35Env)),
          cashDriveManifestLoaderProvider.overrideWithValue(
            _FakeManifestLoader(
              CashDriveManifestResult(
                verified: true,
                actualSha256: kExpectedCashDriveManifestSha256,
                entries: [entry],
              ),
            ),
          ),
          musePluginBundlerProvider.overrideWithValue(_FakeBundler(payload)),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const CashDriveShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byKey(const ValueKey('cash_drive_quick_open_muse_browser_plugin')), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('cash_drive_quick_open_muse_browser_plugin')));
    await tester.pumpAndSettle();

    expect(find.byKey(const ValueKey('muse_plugin_integrity_card')), findsOneWidget);
    expect(find.textContaining('SHA-256 検証済'), findsOneWidget);
  });

  testWidgets('MuseBrowserPluginScreen handles landscape and 200% font scale without overflow', (tester) async {
    tester.view.physicalSize = const Size(844, 390);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final payload = Uint8List.fromList(utf8.encode('PK\x03\x04valid_payload'));
    final entry = _makeMuseEntry(payload);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          musePluginBundlerProvider.overrideWithValue(_FakeBundler(payload)),
        ],
        child: MediaQuery(
          data: const MediaQueryData(textScaler: TextScaler.linear(2.0)),
          child: MaterialApp(
            theme: DaytoolTheme.build(),
            home: MuseBrowserPluginScreen(entry: entry),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });
}
