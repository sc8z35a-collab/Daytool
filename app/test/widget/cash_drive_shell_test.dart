import 'dart:typed_data';

import 'package:daytool/core/security/security_controller.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/cash_drive/cash_drive_manifest_pin.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_channel.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_manifest_loader.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_models.dart';
import 'package:daytool/features/cash_drive/presentation/cash_drive_shell_screen.dart';
import 'package:daytool/features/cash_drive/state/cash_drive_controller.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakeSafeSecurityController extends SecurityController {
  @override
  SecurityState build() => const SecurityState();
}

class _FakeCashDriveChannel extends CashDriveChannel {
  _FakeCashDriveChannel({
    required this.env,
    this.runtimeStates = const {},
  });

  final CashDriveEnvironment env;
  Map<String, CashDriveEntryRuntimeState> runtimeStates;

  bool enterCalled = false;
  bool leaveCalled = false;
  String? lastPacingEntry;
  CashDriveFramePacingMode? lastPacingMode;
  String? lastClearedQuarantine;

  @override
  Stream<Map<String, dynamic>> runtimeEvents() => const Stream.empty();

  @override
  Future<void> enterCashDrive() async {
    enterCalled = true;
  }

  @override
  Future<void> leaveCashDrive() async {
    leaveCalled = true;
  }

  @override
  Future<CashDriveEnvironment> probeEnvironment({
    required String expectedManifestSha256,
    required String trustTier,
  }) async =>
      env;

  @override
  Future<Map<String, CashDriveEntryRuntimeState>> getRuntimeStates() async =>
      runtimeStates;

  @override
  Future<void> setPacingMode(String entryId, CashDriveFramePacingMode mode) async {
    lastPacingEntry = entryId;
    lastPacingMode = mode;
  }

  @override
  Future<void> clearQuarantine(String entryId) async {
    lastClearedQuarantine = entryId;
  }

  @override
  Future<List<CashDriveFailureCapsule>> listFailureCapsules(String entryId) async => const [];

  @override
  Future<Map<String, dynamic>> exportSnapshotSaf({
    required String entryId,
    required Uint8List passphraseBytes,
  }) async =>
      const {'cancelled': true};

  @override
  Future<Map<String, dynamic>> importSnapshotSaf({
    String entryId = '',
    required Uint8List passphraseBytes,
  }) async =>
      const {'cancelled': true};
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

const _cleanApi36Env = CashDriveEnvironment(
  apiLevel: 36,
  minRequiredApi: 36,
  is64Bit: true,
  trustTier: 'tier_b',
  platformSupported: true,
  catalogReadable: true,
  executionAllowed: true,
  reasons: [],
  manifestPinVerified: true,
  manifestSha256: kExpectedCashDriveManifestSha256,
  mainProcessWebViewDisabled: true,
  runnerProcessVerified: true,
  brokerServiceVerified: true,
  quarantineIsolatedProcessVerified: true,
  isolationDetailJa: 'Cash Drive 隔離構成正常',
);

const _legacyApi35Env = CashDriveEnvironment(
  apiLevel: 35,
  minRequiredApi: 36,
  is64Bit: true,
  trustTier: 'tier_b',
  platformSupported: false,
  catalogReadable: true,
  executionAllowed: false,
  reasons: ['作品実行には Android 16 (API 36+) かつ 64-bit 端末が必要です（現在: API 35／閲覧専用モード）'],
  manifestPinVerified: true,
  manifestSha256: kExpectedCashDriveManifestSha256,
  mainProcessWebViewDisabled: true,
  runnerProcessVerified: true,
  brokerServiceVerified: true,
  quarantineIsolatedProcessVerified: true,
  isolationDetailJa: 'Cash Drive 隔離構成正常',
);

void main() {
  testWidgets('0-entry empty archive shell renders cleanly on API 36+ and calls enterCashDrive',
      (tester) async {
    final fakeChannel = _FakeCashDriveChannel(env: _cleanApi36Env);
    const fakeLoader = _FakeManifestLoader(
      CashDriveManifestResult(
        verified: true,
        actualSha256: kExpectedCashDriveManifestSha256,
        entries: [],
      ),
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          securityControllerProvider.overrideWith(_FakeSafeSecurityController.new),
          cashDriveChannelProvider.overrideWithValue(fakeChannel),
          cashDriveManifestLoaderProvider.overrideWithValue(fakeLoader),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const CashDriveShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(fakeChannel.enterCalled, isTrue);
    expect(find.byKey(const ValueKey('cash_drive_empty_state')), findsOneWidget);
    expect(find.textContaining('収容作品 0 件'), findsOneWidget);
    expect(find.textContaining('API 36 / 64-bit'), findsOneWidget);
  });

  testWidgets('API 35 device shows read-only archive mode banner', (tester) async {
    final fakeChannel = _FakeCashDriveChannel(env: _legacyApi35Env);
    const fakeLoader = _FakeManifestLoader(
      CashDriveManifestResult(
        verified: true,
        actualSha256: kExpectedCashDriveManifestSha256,
        entries: [],
      ),
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          securityControllerProvider.overrideWith(_FakeSafeSecurityController.new),
          cashDriveChannelProvider.overrideWithValue(fakeChannel),
          cashDriveManifestLoaderProvider.overrideWithValue(fakeLoader),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const CashDriveShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.textContaining('閲覧専用モード（API 35 < API 36）'), findsOneWidget);
  });

  testWidgets('Empty shell handles landscape and 200% font scale without overflow', (tester) async {
    tester.view.physicalSize = const Size(844, 390);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final fakeChannel = _FakeCashDriveChannel(env: _cleanApi36Env);
    const fakeLoader = _FakeManifestLoader(
      CashDriveManifestResult(
        verified: true,
        actualSha256: kExpectedCashDriveManifestSha256,
        entries: [],
      ),
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          securityControllerProvider.overrideWith(_FakeSafeSecurityController.new),
          cashDriveChannelProvider.overrideWithValue(fakeChannel),
          cashDriveManifestLoaderProvider.overrideWithValue(fakeLoader),
        ],
        child: MediaQuery(
          data: const MediaQueryData(textScaler: TextScaler.linear(2.0)),
          child: MaterialApp(
            theme: DaytoolTheme.build(),
            home: const CashDriveShellScreen(),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(tester.takeException(), isNull);
    expect(find.byKey(const ValueKey('cash_drive_empty_state')), findsOneWidget);
  });

  testWidgets('Sample entry detail sheet displays Auto-Epitaph, Retro Pacing Switch, and Safe-Mode Clear',
      (tester) async {
    const sampleEntry = CashDriveEntry(
      id: 'retro_jump_01',
      title: '試作ジャンプゲーム #1',
      version: '0.1.0',
      category: CashDriveCategory.homemadeGame,
      runtime: CashDriveRuntime.webSandbox,
      status: CashDriveEntryStatus.knownBroken,
      license: 'GPL-3.0-or-later',
      thirdPartyNotices: '',
      entrypoint: 'index.html',
      postMortem: CashDrivePostMortem(
        summary: '120Hz 端末だと重力が2倍速になるためお蔵入り。',
        knownIssues: ['ステージ2でメモリリーク'],
        shelvedYear: 2025,
      ),
      capabilities: CashDriveCapabilities(
        wasm: false,
        failureCapsule: true,
        targetFps: 60,
        orientation: 'adaptive',
        maxMemoryMb: 256,
        maxSaveMb: 16,
      ),
      packageInfo: CashDrivePackageInfo(
        assetPath: 'assets/cash_drive/entries/retro_jump_01.cdpak',
        sizeBytes: 4096,
        uncompressedBytes: 8192,
        fileCount: 3,
        sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      ),
    );

    final fakeChannel = _FakeCashDriveChannel(
      env: _cleanApi36Env,
      runtimeStates: const {
        'retro_jump_01': CashDriveEntryRuntimeState(
          entryId: 'retro_jump_01',
          launchCount: 3,
          totalSurvivalMs: 90000,
          abnormalExitCount: 3,
          memoryLimiterKills: 1,
          quarantineCount: 1,
          quarantined: true,
          peakRssKb: 196608,
          lastExitReason: 'REASON_MEMORY_LIMITER',
          pacingMode: CashDriveFramePacingMode.fps60,
          epitaphJa: '起動 3回 / 平均稼働 30秒 / 最期: REASON_MEMORY_LIMITER / ピークRSS 192MB / 隔離歴 1回',
          capsuleCount: 2,
        ),
      },
    );

    const fakeLoader = _FakeManifestLoader(
      CashDriveManifestResult(
        verified: true,
        actualSha256: kExpectedCashDriveManifestSha256,
        entries: [sampleEntry],
      ),
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          securityControllerProvider.overrideWith(_FakeSafeSecurityController.new),
          cashDriveChannelProvider.overrideWithValue(fakeChannel),
          cashDriveManifestLoaderProvider.overrideWithValue(fakeLoader),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const CashDriveShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('試作ジャンプゲーム #1'), findsOneWidget);
    expect(find.text('自動隔離中'), findsOneWidget);

    await tester.tap(find.text('試作ジャンプゲーム #1'));
    await tester.pumpAndSettle();

    expect(find.textContaining('自動墓碑銘'), findsOneWidget);
    expect(find.textContaining('REASON_MEMORY_LIMITER'), findsWidgets);
    expect(find.textContaining('年代別ペース補正スイッチ'), findsOneWidget);

    await tester.tap(find.text('30Hz'));
    await tester.pumpAndSettle();
    expect(fakeChannel.lastPacingEntry, equals('retro_jump_01'));
    expect(fakeChannel.lastPacingMode, equals(CashDriveFramePacingMode.fps30));

    await tester.scrollUntilVisible(
      find.text('セーフモードで自動隔離を解除'),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    expect(find.text('セーフモードで自動隔離を解除'), findsOneWidget);
  });
}
