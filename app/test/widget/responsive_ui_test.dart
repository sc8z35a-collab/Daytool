import 'package:daytool/app.dart';
import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/core/platform/diagnostics_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/device_info/device_info_screen.dart';
import 'package:daytool/features/hub/hub_screen.dart';
import 'package:daytool/features/media_concat/presentation/media_concat_screen.dart';
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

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

  testWidgets('HubScreen shows non-intrusive reauth banner without blocking offline tool access', (tester) async {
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
            onOpenDeviceInfo: () {},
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
  });

  testWidgets('DaytoolApp shows unread crash dialog on launch and DeviceInfoScreen displays diagnostics', (tester) async {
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

    // Navigate to Device Info and verify Build SHA & diagnostics section are rendered
    await tester.tap(find.text('端末スペック'));
    await tester.pumpAndSettle();
    expect(find.text('ビルド SHA'), findsOneWidget);
    expect(find.text('診断ログ（クラッシュ・書き出しステージ）'), findsOneWidget);
    expect(find.textContaining('fgs_start: requesting'), findsOneWidget);
  });

  testWidgets('ExportSettingsPanel toggles HW encoder preference and updates encoder badge', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final store = MemorySessionStore();
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    const hwSpec = DeviceSpec(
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
          maxFrameRate: 60,
          minBitrateBps: 100000,
          maxBitrateBps: 50000000,
          supportsCbr: true,
          supportsVbr: true,
          supportedMatrix: {},
        ),
      },
    );

    tester.view.physicalSize = const Size(844, 600);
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
          deviceSpecProvider.overrideWith((_) async => hwSpec),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const MediaConcatScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    // Default ON -> HW MediaCodec badge shown
    expect(find.text('HW MediaCodec'), findsOneWidget);

    // Scroll to the hardware encoder switch and toggle it OFF
    final switchFinder = find.byType(Switch);
    await tester.scrollUntilVisible(
      switchFinder,
      300,
      scrollable: find.byType(Scrollable).last,
    );
    expect(find.text('ハードウェアエンコード優先'), findsOneWidget);

    await tester.tap(switchFinder);
    await tester.pumpAndSettle();

    // Scroll back to top of settings list to verify badge switched to SW Full GPL
    await tester.scrollUntilVisible(
      find.text('予測ファイル容量'),
      -300,
      scrollable: find.byType(Scrollable).last,
    );
    expect(find.text('SW Full GPL'), findsOneWidget);
  });
}
