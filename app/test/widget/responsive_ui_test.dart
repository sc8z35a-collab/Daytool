import 'dart:async';
import 'dart:typed_data';

import 'package:daytool/app.dart';
import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/core/platform/diagnostics_channel.dart';
import 'package:daytool/core/platform/export_service_channel.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/device_info/device_info_screen.dart';
import 'package:daytool/features/export_logs/export_logs_screen.dart';
import 'package:daytool/features/hub/hub_screen.dart';
import 'package:daytool/features/media_concat/presentation/media_concat_screen.dart';
import 'package:daytool/features/media_concat/presentation/widgets/export_progress_overlay.dart';
import 'package:daytool/features/media_concat/presentation/widgets/export_settings_panel.dart';
import 'package:daytool/features/media_concat/state/export_job_controller.dart';
import 'package:daytool/features/media_concat/state/timeline_controller.dart';
import 'package:daytool/features/security/security_audit_sheet.dart';
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

const _safeAuditReport = SecurityAuditReport(
  overallStatus: SecurityThreatLevel.safe,
  isDebugBuild: false,
  totalChecks: 16,
  passedChecks: 16,
  elapsedMs: 10,
  checkedAtMs: 1700000000000,
  distributionChannel: 'owner_direct',
  installerPackage: '',
  signingFingerprintShort: 'ABCD1234…EF567890',
  keystoreHardwareLevel: 'StrongBox HSM',
  cleartextBlocked: true,
  playIntegrityConfigured: false,
  steps: [],
);

class _FakeDiagnosticsChannel extends DiagnosticsChannel {
  _FakeDiagnosticsChannel(this.report);

  DiagnosticsReport report;
  bool markedRead = false;

  @override
  Future<DiagnosticsReport> getDiagnostics() async => report;

  @override
  Future<void> markCrashRead() async {
    markedRead = true;
    report = DiagnosticsReport(
      hasUnreadCrash: false,
      lastCrashText: report.lastCrashText,
      exportStageLog: report.exportStageLog,
      nonFatalLog: report.nonFatalLog,
    );
  }
}

class _FakeExportServiceChannel extends ExportServiceChannel {
  int finishActivityCalls = 0;
  int moveTaskToBackCalls = 0;

  @override
  Future<void> finishActivity() async {
    finishActivityCalls++;
  }

  @override
  Future<bool> moveTaskToBack() async {
    moveTaskToBackCalls++;
    return true;
  }
}

class _ControlledSecurityChannel extends SecurityChannel {
  final StreamController<SecurityAuditProgressEvent> progressController =
      StreamController<SecurityAuditProgressEvent>.broadcast();
  Completer<SecurityAuditReport>? pendingAudit;

  @override
  Stream<SecurityAuditProgressEvent> get progressEvents => progressController.stream;

  @override
  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async =>
      _safeAuditReport;

  @override
  Future<SecurityAuditReport> runFullAudit({
    int stepDelayMs = 45,
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    pendingAudit = Completer<SecurityAuditReport>();
    return pendingAudit!.future;
  }

  @override
  Future<void> setScreenProtection(bool enabled) async {}

  void dispose() => progressController.close();
}

class _SilentMediaPickerChannel extends MediaPickerChannel {
  @override
  Future<Uint8List?> loadThumbnail({
    required String uri,
    required bool isVideo,
    int sizePx = 160,
  }) async =>
      null;

  @override
  Future<NativeMediaItem> probeClipMetadata(
    String uri, {
    String? mediaTypeHint,
  }) async {
    final isVideo = mediaTypeHint == 'video';
    return NativeMediaItem(
      uri: uri,
      displayName: isVideo ? 'vid.mp4' : 'img.jpg',
      mimeType: isVideo ? 'video/mp4' : 'image/jpeg',
      isVideo: isVideo,
      sizeBytes: 1048576,
      width: 1920,
      height: 1080,
      durationMs: isVideo ? 5000 : 0,
      hasAudio: isVideo,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: false,
      requiresImagePredecode: false,
      metadataProbed: true,
    );
  }
}

class _RunningExportJobController extends ExportJobController {
  @override
  ExportJobState build() => const ExportJobState(
        running: true,
        progress: 0.42,
        processedBytes: 4200,
        totalEstimatedBytes: 10000,
        estimatedRemainingSec: 120,
      );
}

DeviceSpec _fakeSpec() => const DeviceSpec(
      manufacturer: 'Google',
      model: 'Pixel 9',
      device: 'tokay',
      socModel: 'Tensor G4',
      androidVersion: '15',
      sdkInt: 35,
      totalRamBytes: 12000000000,
      availableRamBytes: 6000000000,
      cpuCores: 8,
      supportedAbis: ['arm64-v8a'],
      specHash: 'test-hash',
      probedAtMs: 0,
      codecs: {},
    );

DeviceSpec _hwCapableSpec() => const DeviceSpec(
      manufacturer: 'Google',
      model: 'Pixel 9',
      device: 'tokay',
      socModel: 'Tensor G4',
      androidVersion: '15',
      sdkInt: 35,
      totalRamBytes: 12000000000,
      availableRamBytes: 6000000000,
      cpuCores: 8,
      supportedAbis: ['arm64-v8a'],
      specHash: 'hw-hash',
      probedAtMs: 0,
      codecs: {
        'h264': CodecCapability(
          codecKey: 'h264',
          mimeType: 'video/avc',
          available: true,
          hardwareAccelerated: true,
          encoderName: 'c2.hw.h264',
          maxWidth: 3840,
          maxHeight: 2160,
          widthAlignment: 2,
          heightAlignment: 2,
          minFrameRate: 1,
          maxFrameRate: 120,
          fpsRangeByResolution: {
            '1080p': [1, 120],
          },
          minBitrateBps: 100000,
          maxBitrateBps: 50000000,
          supportsCbr: true,
          supportsVbr: true,
          supportedMatrix: {},
        ),
      },
    );

void main() {
  testWidgets('MediaConcatScreen adapts between Portrait bottom-bar and Landscape split panel', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final store = MemorySessionStore();
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    Widget buildApp() {
      return ProviderScope(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          deviceSpecProvider.overrideWith((_) async => _fakeSpec()),
          exportLogsStreamProvider.overrideWith((_) => Stream.value(const [])),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const MediaConcatScreen(),
        ),
      );
    }

    // Portrait viewport (390 x 844) -> bottom summary bar shows '設定' button, no split tabs
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(buildApp());
    await tester.pumpAndSettle();

    expect(find.text('メディア連結'), findsOneWidget);
    expect(find.text('設定'), findsOneWidget);
    expect(find.text('履歴'), findsNothing);

    // Landscape viewport (844 x 390) -> right panel immediately renders tabs [設定 | 履歴 | 端末]
    tester.view.physicalSize = const Size(844, 390);
    await tester.pumpWidget(buildApp());
    await tester.pumpAndSettle();

    expect(find.text('設定'), findsOneWidget);
    expect(find.text('履歴'), findsOneWidget);
    expect(find.text('端末'), findsOneWidget);
    expect(find.text('予測ファイル容量'), findsOneWidget);
  });

  testWidgets('HubScreen shows non-intrusive reauth banner, keeps offline tools unblocked, and exposes ... overflow menu links', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final store = MemorySessionStore();
    await store.writeSession(
      const AuthSession(
        user: AuthUser(id: 'u1', email: 'offline@example.com'),
        deviceId: 'd1',
        accessToken: 'expired',
        accessExpiresAtMs: 0,
        refreshToken: 'expired-refresh',
        refreshExpiresAtMs: 0,
        reauthRequired: true,
      ),
    );
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    var openedMediaConcat = false;
    var openedLogs = false;
    var openedDevice = false;
    var openedInfo = false;

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          syncStatusProvider.overrideWith(
            (_) => Stream.value(
              const SyncStatusState(
                phase: SyncPhase.reauthRequired,
                isOnline: true,
                pendingCount: 2,
              ),
            ),
          ),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: HubScreen(
            onOpenMediaConcat: () => openedMediaConcat = true,
            onOpenDeviceInfo: () => openedDevice = true,
            onOpenExportLogs: () => openedLogs = true,
            onOpenAppInfo: () => openedInfo = true,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    // Non-intrusive re-auth banner is displayed
    expect(find.textContaining('クラウド同期に再認証が必要です'), findsOneWidget);
    expect(find.text('再認証'), findsOneWidget);

    // Local tools remain 100% unblocked and tappable
    await tester.tap(find.text('メディア連結'));
    await tester.pump();
    expect(openedMediaConcat, isTrue);

    // Open Hub `...` overflow menu and verify Export Logs, Device Specs, Version & Info, and Forced Security Check
    await tester.tap(find.byKey(const ValueKey('hub_overflow_menu')));
    await tester.pumpAndSettle();
    expect(find.text('書き出しログ'), findsOneWidget);
    expect(find.text('端末スペック'), findsOneWidget);
    expect(find.text('DAYTOOL バージョンと情報'), findsOneWidget);
    expect(find.text('Secua Z1 チェック'), findsOneWidget);

    await tester.tap(find.text('書き出しログ'));
    await tester.pumpAndSettle();
    expect(openedLogs, isTrue);

    await tester.tap(find.byKey(const ValueKey('hub_overflow_menu')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('端末スペック'));
    await tester.pumpAndSettle();
    expect(openedDevice, isTrue);

    await tester.tap(find.byKey(const ValueKey('hub_overflow_menu')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('DAYTOOL バージョンと情報'));
    await tester.pumpAndSettle();
    expect(openedInfo, isTrue);
  });

  testWidgets('DaytoolApp shows unread crash dialog on launch and navigates via Hub ... menu to DeviceInfoScreen', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final store = MemorySessionStore();
    await store.writeSession(
      const AuthSession(
        user: AuthUser(id: 'u1', email: 'diag@example.com'),
        deviceId: 'd1',
        accessToken: 'token',
        accessExpiresAtMs: 9999999999999,
        refreshToken: 'ref',
        refreshExpiresAtMs: 9999999999999,
      ),
    );
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    final fakeDiag = _FakeDiagnosticsChannel(
      const DiagnosticsReport(
        hasUnreadCrash: true,
        lastCrashText:
            'Reason: REASON_CRASH_NATIVE (5)\nStatus/Signal: SIGSEGV (11)',
        exportStageLog:
            '[12:00:00] fgs_start: requesting\n[12:00:01] ffmpeg_exec: clip 1/1 mode=staged encoder=h264_mediacodec',
        nonFatalLog: '',
      ),
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          securityChannelProvider.overrideWithValue(_ControlledSecurityChannel()),
          diagnosticsChannelProvider.overrideWithValue(fakeDiag),
          deviceSpecProvider.overrideWith((_) async => _fakeSpec()),
        ],
        child: const DaytoolApp(),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('前回の強制終了ログを検出しました'), findsOneWidget);
    expect(find.textContaining('ハードウェアエンコード（MediaCodec）中に異常終了した可能性があります'), findsOneWidget);
    expect(find.textContaining('SIGSEGV (11)'), findsOneWidget);
    expect(find.text('コピー'), findsOneWidget);

    await tester.tap(find.text('閉じる'));
    await tester.pumpAndSettle();
    expect(fakeDiag.markedRead, isTrue);

    // Navigate to Device Info through Hub `...` menu and verify Build SHA & diagnostics section
    await tester.tap(find.byKey(const ValueKey('hub_overflow_menu')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('端末スペック'));
    await tester.pumpAndSettle();
    expect(find.text('ビルド SHA'), findsOneWidget);
    expect(find.text('診断ログ（クラッシュ・書き出しステージ）'), findsOneWidget);
    expect(find.textContaining('fgs_start: requesting'), findsOneWidget);
  });

  testWidgets('ExportSettingsPanel enforces forced defaults, reveals customized options via accordions, and toggles HW encoder inside その他', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final store = MemorySessionStore();
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    tester.view.physicalSize = const Size(844, 720);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          deviceSpecProvider.overrideWith((_) async => _hwCapableSpec()),
          exportLogsStreamProvider.overrideWith((_) => Stream.value(const [])),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const MediaConcatScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    // Forced default checks: HW MediaCodec badge, H.264 only visible initially, HEVC hidden until customize expanded
    expect(find.text('HW MediaCodec'), findsOneWidget);
    expect(find.text('H.264 (MP4)'), findsOneWidget);
    expect(find.text('H.265 / HEVC (MP4)'), findsNothing);

    final settingsScroll = find
        .descendant(
          of: find.byType(ExportSettingsPanel),
          matching: find.byType(Scrollable),
        )
        .first;

    // Expand Format Customize -> reveals HEVC / VP9 / ProRes
    await tester.scrollUntilVisible(
      find.byKey(const ValueKey('customize_format_btn')),
      200,
      scrollable: settingsScroll,
    );
    await tester.tap(find.byKey(const ValueKey('customize_format_btn')));
    await tester.pumpAndSettle();
    expect(find.text('H.265 / HEVC (MP4)'), findsOneWidget);

    // Collapse Format Customize cleanly before checking Aspect / Resolution / FPS / Other
    await tester.tap(find.byKey(const ValueKey('customize_format_btn')));
    await tester.pumpAndSettle();

    // Aspect Ratio shows Auto by default; fixed ratios hidden until customize expanded
    await tester.scrollUntilVisible(
      find.byKey(const ValueKey('customize_aspect_btn')),
      200,
      scrollable: settingsScroll,
    );
    expect(find.text('自動（元比率保持）'), findsOneWidget);
    expect(find.text('9:16'), findsNothing);
    await tester.tap(find.byKey(const ValueKey('customize_aspect_btn')));
    await tester.pumpAndSettle();
    expect(find.text('9:16'), findsOneWidget);

    // Resolution shows FHD & QHD by default; 4K hidden until customize expanded
    await tester.scrollUntilVisible(
      find.byKey(const ValueKey('customize_resolution_btn')),
      200,
      scrollable: settingsScroll,
    );
    expect(find.text('FHD (1080p)'), findsOneWidget);
    expect(find.text('QHD (1440p)'), findsOneWidget);
    expect(find.text('4K (2160p)'), findsNothing);
    await tester.tap(find.byKey(const ValueKey('customize_resolution_btn')));
    await tester.pumpAndSettle();
    expect(find.text('4K (2160p)'), findsOneWidget);

    // Dynamic codec FPS slider spans probed HW bounds (1..120 fps for 1080p H.264)
    await tester.scrollUntilVisible(
      find.byKey(const ValueKey('fps_slider')),
      200,
      scrollable: settingsScroll,
    );
    final fpsSlider = tester.widget<Slider>(find.byKey(const ValueKey('fps_slider')));
    expect(fpsSlider.min, 1.0);
    expect(fpsSlider.max, 120.0);

    // Bottom "その他" hides Fit Mode & HW switch until expanded
    await tester.scrollUntilVisible(
      find.byKey(const ValueKey('other_settings_btn')),
      200,
      scrollable: settingsScroll,
    );
    await tester.ensureVisible(find.byKey(const ValueKey('other_settings_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('hw_encoder_switch')), findsNothing);
    await tester.tap(find.byKey(const ValueKey('other_settings_btn')));
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.byKey(const ValueKey('hw_encoder_switch')),
      200,
      scrollable: settingsScroll,
    );
    await tester.ensureVisible(find.byKey(const ValueKey('hw_encoder_switch')));
    await tester.pumpAndSettle();
    expect(find.text('収め方'), findsOneWidget);
    expect(find.text('動的アスペクト比切替（実験的）'), findsOneWidget);
    expect(find.text('ハードウェアエンコード優先'), findsOneWidget);

    // Toggle HW encoder OFF -> badge updates to SW Full GPL
    await tester.tap(find.byKey(const ValueKey('hw_encoder_switch')));
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.text('予測ファイル容量'),
      -300,
      scrollable: settingsScroll,
    );
    expect(find.text('SW Full GPL'), findsOneWidget);
  });

  testWidgets('SecurityAuditSheet shows subtle muted progress during check and ONLY 安全 when secure', (tester) async {
    final secChannel = _ControlledSecurityChannel();
    addTearDown(() {
      if (secChannel.pendingAudit != null && !secChannel.pendingAudit!.isCompleted) {
        secChannel.pendingAudit!.complete(_safeAuditReport);
      }
      secChannel.dispose();
    });

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          securityChannelProvider.overrideWithValue(secChannel),
          sessionStoreProvider.overrideWithValue(MemorySessionStore()),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const MediaQuery(
            data: MediaQueryData(disableAnimations: true),
            child: Scaffold(body: SecurityAuditSheet(stepDelayMs: 0)),
          ),
        ),
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 10));
    expect(secChannel.pendingAudit, isNotNull);

    // Emit intermediate step 5 / 16 while audit is in flight
    secChannel.progressController.add(
      const SecurityAuditProgressEvent(
        type: 'step_started',
        index: 5,
        total: 16,
        id: 'memory_maps_injection',
        labelJa: 'プロセスメモリ空間のフック注入を検査中...',
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 10));

    // Verify inconspicuous small muted text and exact k / 16 fraction
    final labelFinder = find.text('プロセスメモリ空間のフック注入を検査中...');
    expect(labelFinder, findsOneWidget);
    final labelWidget = tester.widget<Text>(labelFinder);
    expect(labelWidget.style?.fontSize, lessThanOrEqualTo(11.0));
    expect(find.text('5 / 16'), findsOneWidget);

    // Complete audit as SAFE -> must display ONLY "安全" (no verbose pass details)
    secChannel.pendingAudit!.complete(_safeAuditReport);
    await tester.pump();
    await tester.pumpAndSettle();

    expect(find.text('安全'), findsOneWidget);
    expect(find.text('5 / 16'), findsNothing);
    expect(find.text('プロセスメモリ空間のフック注入を検査中...'), findsNothing);
  });

  testWidgets('ExportProgressOverlay displays ONLY 処理中, byte-ratio %, and estimated remaining minutes', (tester) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: DaytoolTheme.build(),
        home: MediaQuery(
          data: const MediaQueryData(disableAnimations: true),
          child: Scaffold(
            body: ExportProgressOverlay(
              progress: 0.25,
              processedBytes: 5000000,
              totalEstimatedBytes: 10000000, // 50% by byte ratio
              estimatedRemainingSec: 130, // ceil(130/60) = 3 mins
              cancelling: false,
              onCancel: () {},
              onMinimizeToBackground: () {},
            ),
          ),
        ),
      ),
    );
    await tester.pump();

    expect(find.text('処理中'), findsOneWidget);
    expect(find.text('50%'), findsOneWidget);
    expect(find.text('あと約3分'), findsOneWidget);
    expect(find.text('バックグラウンド'), findsOneWidget);
    expect(find.text('キャンセル'), findsOneWidget);

    // Re-pump with < 60s remaining -> shows "あと1分未満"
    await tester.pumpWidget(
      MaterialApp(
        theme: DaytoolTheme.build(),
        home: MediaQuery(
          data: const MediaQueryData(disableAnimations: true),
          child: Scaffold(
            body: ExportProgressOverlay(
              progress: 0.9,
              processedBytes: 9000000,
              totalEstimatedBytes: 10000000,
              estimatedRemainingSec: 25,
              cancelling: false,
              onCancel: () {},
            ),
          ),
        ),
      ),
    );
    await tester.pump();
    expect(find.text('90%'), findsOneWidget);
    expect(find.text('あと1分未満'), findsOneWidget);
  });

  testWidgets('MediaConcatScreen supports left-frame multi-select, tap blank space & back press deselect, clip ... menu, and Undo/Redo', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final store = MemorySessionStore();
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    late ProviderContainer container;
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          mediaPickerChannelProvider.overrideWithValue(_SilentMediaPickerChannel()),
          deviceSpecProvider.overrideWith((_) async => _fakeSpec()),
          exportLogsStreamProvider.overrideWith((_) => Stream.value(const [])),
        ],
        child: Consumer(
          builder: (context, ref, _) {
            container = ProviderScope.containerOf(context, listen: false);
            return MaterialApp(
              theme: DaytoolTheme.build(),
              home: const MediaConcatScreen(startFreshOnOpen: false),
            );
          },
        ),
      ),
    );
    await tester.pumpAndSettle();

    // Seed 2 clips via controller
    container.read(timelineControllerProvider.notifier).appendNativeItems(const [
      NativeMediaItem(
        uri: 'content://vid/1',
        displayName: 'clip_one.mp4',
        mimeType: 'video/mp4',
        isVideo: true,
        sizeBytes: 2048000,
        width: 1920,
        height: 1080,
        durationMs: 3000,
        hasAudio: true,
        rotationDegrees: 0,
        exifOrientation: 1,
        isHdr: false,
        requiresImagePredecode: false,
        metadataProbed: true,
      ),
      NativeMediaItem(
        uri: 'content://vid/2',
        displayName: 'clip_two.mp4',
        mimeType: 'video/mp4',
        isVideo: true,
        sizeBytes: 3072000,
        width: 1080,
        height: 1920,
        durationMs: 4000,
        hasAudio: true,
        rotationDegrees: 0,
        exifOrientation: 1,
        isHdr: false,
        requiresImagePredecode: false,
        metadataProbed: true,
      ),
    ]);
    await tester.pumpAndSettle();

    final clips = container.read(timelineControllerProvider).clips;
    expect(clips.length, 2);
    final firstId = clips[0].id;

    // 1. Tap left frame -> enters selection mode ("1件を選択中")
    await tester.tap(find.byKey(ValueKey('select_frame_$firstId')));
    await tester.pumpAndSettle();
    expect(find.text('1件を選択中'), findsOneWidget);

    // 2. Tap blank space at bottom of list -> clears selection
    await tester.tapAt(const Offset(195, 620));
    await tester.pumpAndSettle();
    expect(find.text('メディア連結'), findsOneWidget);

    // 3. Re-select, then press Android Back button -> clears selection cleanly without popping screen
    await tester.tap(find.byKey(ValueKey('select_frame_$firstId')));
    await tester.pumpAndSettle();
    expect(find.text('1件を選択中'), findsOneWidget);

    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(find.text('メディア連結'), findsOneWidget);
    expect(container.read(timelineControllerProvider).selectedIds, isEmpty);

    // 4. Open clip `...` overflow menu -> verify all 4 required actions and delete clip 1
    await tester.tap(find.byKey(ValueKey('clip_menu_$firstId')));
    await tester.pumpAndSettle();
    expect(find.text('ファイル情報'), findsOneWidget);
    expect(find.text('動画の長さ'), findsOneWidget);
    expect(find.text('選択した動画のみ書き出し'), findsOneWidget);
    expect(find.text('削除'), findsOneWidget);

    await tester.tap(find.text('削除'));
    await tester.pumpAndSettle();
    expect(container.read(timelineControllerProvider).clips.length, 1);

    // 5. Undo arrow restores deleted clip; Redo arrow removes it again
    await tester.tap(find.byKey(const ValueKey('undo_btn')));
    await tester.pumpAndSettle();
    expect(container.read(timelineControllerProvider).clips.length, 2);

    await tester.tap(find.byKey(const ValueKey('redo_btn')));
    await tester.pumpAndSettle();
    expect(container.read(timelineControllerProvider).clips.length, 1);
  });

  testWidgets('DaytoolApp requires double-back press to exit and moves task to background when export is running', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final store = MemorySessionStore();
    await store.writeSession(
      const AuthSession(
        user: AuthUser(id: 'u1', email: 'back@example.com'),
        deviceId: 'd1',
        accessToken: 'token',
        accessExpiresAtMs: 9999999999999,
        refreshToken: 'ref',
        refreshExpiresAtMs: 9999999999999,
      ),
    );
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    final fakeExportService = _FakeExportServiceChannel();

    // Case A: Idle (not exporting) -> 1st back warns, 2nd back finishes activity
    await tester.pumpWidget(
      ProviderScope(
        key: const ValueKey('scope_idle'),
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          securityChannelProvider.overrideWithValue(_ControlledSecurityChannel()),
          exportServiceChannelProvider.overrideWithValue(fakeExportService),
        ],
        child: const DaytoolApp(),
      ),
    );
    await tester.pumpAndSettle();

    await tester.binding.handlePopRoute();
    await tester.pump();
    expect(find.text('もう一度戻るを押すとアプリを終了します'), findsOneWidget);
    expect(fakeExportService.finishActivityCalls, 0);

    await tester.binding.handlePopRoute();
    await tester.pump();
    expect(fakeExportService.finishActivityCalls, 1);
    expect(fakeExportService.moveTaskToBackCalls, 0);

    // Case B: Active export running -> 2nd back calls moveTaskToBack (NEVER kills export!)
    await tester.pumpWidget(
      ProviderScope(
        key: const ValueKey('scope_exporting'),
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          securityChannelProvider.overrideWithValue(_ControlledSecurityChannel()),
          exportServiceChannelProvider.overrideWithValue(fakeExportService),
          exportJobControllerProvider.overrideWith(_RunningExportJobController.new),
        ],
        child: const MediaQuery(
          data: MediaQueryData(disableAnimations: true),
          child: DaytoolApp(),
        ),
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 50));

    await tester.binding.handlePopRoute();
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 50));
    expect(
      find.text('もう一度戻るを押すとバックグラウンドへ移行します（書き出しは続行されます）'),
      findsOneWidget,
    );
    expect(fakeExportService.moveTaskToBackCalls, 0);

    await tester.binding.handlePopRoute();
    await tester.pump();
    expect(fakeExportService.moveTaskToBackCalls, 1);
    expect(fakeExportService.finishActivityCalls, 1); // unchanged!
  });
}
