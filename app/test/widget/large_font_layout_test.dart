import 'package:daytool/app.dart';
import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/core/platform/diagnostics_channel.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/app_info/app_info_screen.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/login_screen.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/device_info/device_info_screen.dart';
import 'package:daytool/features/hub/hub_screen.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/presentation/media_concat_screen.dart';
import 'package:daytool/features/media_concat/presentation/widgets/media_preview_modal.dart';
import 'package:daytool/features/media_concat/presentation/widgets/mediastore_picker_sheet.dart';
import 'package:daytool/features/media_concat/state/export_job_controller.dart';
import 'package:daytool/features/media_concat/state/timeline_controller.dart';
import 'package:drift/native.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/pass_fakes.dart';

// Every screen, sheet and dialog below used to overflow (content cut off, buttons pushed
// off screen) on 360dp phones, in landscape, or with Android's large font sizes, several
// of them already at the default font size. Any overflow fails these tests.

class _Picker extends MediaPickerChannel {
  @override
  Future<Uint8List?> loadThumbnail({required String uri, required bool isVideo, int sizePx = 160}) async =>
      null;

  @override
  Future<bool> requestMediaPermissions() async => true;

  @override
  Future<List<MediaBucket>> listMediaBuckets() async => const [
        MediaBucket(bucketId: '__ALL__', name: 'すべて', count: 1297),
        MediaBucket(bucketId: 'a', name: 'カメラ', count: 1234),
        MediaBucket(bucketId: 'b', name: 'スクリーンショット（とても長いアルバム名）', count: 56),
      ];

  @override
  Future<MediaPageResult> queryMediaStorePage({
    String? bucketId,
    String mediaFilter = 'all',
    required int offset,
    int limit = 120,
  }) async =>
      MediaPageResult(items: [for (var i = 0; i < 12; i++) _item(i)], totalCount: 12, hasMore: false);
}

class _CrashDiagnostics extends DiagnosticsChannel {
  @override
  Future<DiagnosticsReport> getDiagnostics() async => DiagnosticsReport(
        hasUnreadCrash: true,
        lastCrashText: List.filled(30, 'Reason: REASON_CRASH_NATIVE (5) SIGSEGV h264_mediacodec').join('\n'),
        exportStageLog: '[12:00:01] ffmpeg_exec: encoder=h264_mediacodec',
        nonFatalLog: '',
      );
}

class _RunningExport extends ExportJobController {
  @override
  ExportJobState build() => const ExportJobState(
        running: true,
        progress: 0.42,
        processedBytes: 4200000,
        totalEstimatedBytes: 10000000,
        estimatedRemainingSec: 3725,
      );
}

NativeMediaItem _item(int i) => NativeMediaItem(
      uri: 'content://media/$i',
      displayName: 'VID_20261130_18304$i.mp4',
      mimeType: i.isEven ? 'video/mp4' : 'image/jpeg',
      isVideo: i.isEven,
      sizeBytes: 2048000,
      width: 3840,
      height: 2160,
      durationMs: i.isEven ? 3000 : 0,
      hasAudio: i.isEven,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: i.isEven,
      requiresImagePredecode: false,
      metadataProbed: true,
    );

const _imageClip = MediaClip(
  id: 'img',
  uri: 'content://img',
  displayName: '写真_2026年11月30日.jpg',
  mimeType: 'image/jpeg',
  isVideo: false,
  width: 4000,
  height: 3000,
  sourceDurationMs: 0,
  durationTicks: 60,
  trimStartTicks: 0,
  trimEndTicks: 0,
  hasAudio: false,
  rotationDegrees: 0,
  exifOrientation: 1,
  isHdr: false,
  requiresImagePredecode: false,
  metadataProbed: true,
);

DeviceSpec _spec() => const DeviceSpec(
      manufacturer: 'samsung',
      model: 'SM-A546E',
      device: 'a54x',
      socModel: 'Exynos 1380',
      androidVersion: '15',
      sdkInt: 35,
      totalRamBytes: 8000000000,
      availableRamBytes: 3000000000,
      cpuCores: 8,
      supportedAbis: ['arm64-v8a'],
      specHash: 'h',
      probedAtMs: 0,
      codecs: {},
    );

Finder _keyStartingWith(String prefix) => find.byWidgetPredicate(
      (w) => w.key is ValueKey && '${(w.key! as ValueKey).value}'.startsWith(prefix),
    );

Future<void> _settle(WidgetTester tester) async {
  await tester.pump(const Duration(milliseconds: 400));
  await tester.pump(const Duration(milliseconds: 400));
}

Future<void> _tap(WidgetTester tester, Finder finder) async {
  await tester.tap(finder.hitTestable().first);
  await _settle(tester);
}

Future<void> _addClips(WidgetTester tester) async {
  final container = ProviderScope.containerOf(tester.element(find.byType(MediaConcatScreen)));
  container.read(timelineControllerProvider.notifier).appendNativeItems([_item(0), _item(1)]);
  await _settle(tester);
}

Future<void> _openClipMenu(WidgetTester tester) async {
  await _addClips(tester);
  await _tap(tester, _keyStartingWith('clip_menu_'));
}

/// What to show, and what must then be visible.
typedef _Case = ({Widget Function() home, Future<void> Function(WidgetTester)? open, String expect});

final Map<String, _Case> _cases = {
  'hub and its menu': (
    home: () => HubScreen(onOpenMediaConcat: () {}, onOpenDeviceInfo: () {}),
    open: (t) => _tap(t, find.byKey(const ValueKey('hub_overflow_menu'))),
    expect: 'DAYTOOL バージョンと情報',
  ),
  'login': (home: () => const LoginScreen(), open: null, expect: 'Google でサインイン'),
  'app info': (home: () => const AppInfoScreen(), open: null, expect: 'SECUA Z2 SECURITY'),
  'device info': (home: () => const DeviceInfoScreen(), open: null, expect: '診断ログ（クラッシュ・書き出しステージ）'),
  'timeline': (home: () => const MediaConcatScreen(startFreshOnOpen: false), open: _addClips, expect: '書き出し'),
  'clip menu': (home: () => const MediaConcatScreen(startFreshOnOpen: false), open: _openClipMenu, expect: '動画の長さ'),
  'file info sheet': (
    home: () => const MediaConcatScreen(startFreshOnOpen: false),
    open: (t) async {
      await _openClipMenu(t);
      await _tap(t, find.text('ファイル情報'));
    },
    expect: '回転・向き',
  ),
  'trim sheet': (
    home: () => const MediaConcatScreen(startFreshOnOpen: false),
    open: (t) async {
      await _openClipMenu(t);
      await _tap(t, find.text('動画の長さ'));
    },
    expect: '開始 (IN)',
  ),
  'import menu': (
    home: () => const MediaConcatScreen(startFreshOnOpen: false),
    open: (t) => _tap(t, find.text('追加')),
    expect: 'フォルダを一括取り込み',
  ),
  'batch duration dialog': (
    home: () => const MediaConcatScreen(startFreshOnOpen: false),
    open: (t) async {
      await _addClips(t);
      await _tap(t, find.byType(PopupMenuButton<String>));
      await _tap(t, find.text('全画像の尺を一括調整'));
    },
    expect: '+0.05s',
  ),
  'image preview': (
    home: () => Builder(
          builder: (context) => TextButton(
            onPressed: () => showMediaPreviewModal(
              context,
              clip: _imageClip,
              onOpenDurationEdit: () {},
              onOpenFileInfo: () {},
            ),
            child: const Text('open'),
          ),
        ),
    open: (t) => _tap(t, find.text('open')),
    expect: '動画の長さ',
  ),
  'media picker': (
    home: () => Builder(
          builder: (context) => TextButton(
            onPressed: () => showModalBottomSheet<void>(
              context: context,
              isScrollControlled: true,
              builder: (_) => const MediaStorePickerSheet(),
            ),
            child: const Text('open'),
          ),
        ),
    open: (t) => _tap(t, find.text('open')),
    expect: '表示分を全選択',
  ),
};

void main() {
  const configs = [
    (scale: 1.0, size: Size(360, 640)),
    (scale: 2.0, size: Size(360, 640)),
    (scale: 2.0, size: Size(640, 360)),
  ];

  Future<void> pumpApp(WidgetTester tester, Widget child, List<Override> extra) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);
    final store = MemorySessionStore();
    await store.writeSession(
      const AuthSession(
        user: AuthUser(id: 'u1', email: 'someone@example.com'),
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
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          securityChannelProvider.overrideWithValue(SafeSecurityChannel()),
          mediaPickerChannelProvider.overrideWithValue(_Picker()),
          deviceSpecProvider.overrideWith((_) async => _spec()),
          syncStatusProvider.overrideWith(
            (_) => Stream.value(const SyncStatusState(phase: SyncPhase.offline, pendingCount: 128)),
          ),
          ...extra,
        ],
        child: child,
      ),
    );
    await _settle(tester);
  }

  for (final config in configs) {
    final label = '${config.scale}x ${config.size.width.toInt()}x${config.size.height.toInt()}';

    for (final MapEntry(key: name, value: c) in _cases.entries) {
      testWidgets('$name fits at $label', (tester) async {
        tester.view.physicalSize = config.size;
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        await pumpApp(
          tester,
          MaterialApp(
            theme: DaytoolTheme.build(),
            builder: (context, child) => MediaQuery(
              data: MediaQuery.of(context).copyWith(textScaler: TextScaler.linear(config.scale)),
              child: child!,
            ),
            home: Scaffold(body: Center(child: c.home())),
          ),
          const [],
        );
        if (c.open != null) await c.open!(tester);
        // Long screens build lazily: scroll the checked part into view first
        if (find.text(c.expect).evaluate().isEmpty) {
          await tester.scrollUntilVisible(
            find.text(c.expect),
            150,
            scrollable: find.byType(Scrollable).first,
          );
          await _settle(tester);
        }
        expect(find.text(c.expect), findsWidgets);
        await tester.pumpWidget(const SizedBox());
        await tester.pump(const Duration(seconds: 1));
      });
    }

    testWidgets('export progress overlay fits at $label', (tester) async {
      tester.view.physicalSize = config.size;
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      await pumpApp(
        tester,
        MaterialApp(
          theme: DaytoolTheme.build(),
          builder: (context, child) => MediaQuery(
            data: MediaQuery.of(context).copyWith(textScaler: TextScaler.linear(config.scale)),
            child: child!,
          ),
          home: const MediaConcatScreen(startFreshOnOpen: false),
        ),
        [exportJobControllerProvider.overrideWith(_RunningExport.new)],
      );
      expect(find.text('キャンセル'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
      await tester.pump(const Duration(seconds: 1));
    });

    testWidgets('crash report dialog fits at $label', (tester) async {
      tester.view.physicalSize = config.size;
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      await pumpApp(
        tester,
        MediaQuery(
          data: MediaQueryData(size: config.size, textScaler: TextScaler.linear(config.scale)),
          child: const DaytoolApp(),
        ),
        [diagnosticsChannelProvider.overrideWithValue(_CrashDiagnostics())],
      );
      await _settle(tester);
      expect(find.text('前回の強制終了ログを検出しました'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
      await tester.pump(const Duration(seconds: 1));
    });
  }
}
