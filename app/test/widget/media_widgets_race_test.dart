import 'dart:async';
import 'dart:typed_data';

import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/core/platform/video_player_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/presentation/widgets/media_preview_modal.dart';
import 'package:daytool/features/media_concat/presentation/widgets/virtual_timeline_list.dart';
import 'package:daytool/features/media_concat/state/timeline_controller.dart';
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

/// Thumbnails complete only when the test says so.
class _SlowThumbPicker extends MediaPickerChannel {
  final Map<String, Completer<Uint8List?>> pending = {};
  final List<String> requested = [];

  @override
  Future<Uint8List?> loadThumbnail({
    required String uri,
    required bool isVideo,
    int sizePx = 160,
  }) {
    requested.add(uri);
    return (pending[uri] = Completer<Uint8List?>()).future;
  }
}

class _FakePlayer extends VideoPlayerChannel {
  final Completer<void> playGate = Completer<void>();
  final List<int> disposed = [];
  final List<int> seeks = [];
  int positionMs = 0;

  @override
  Future<NativeVideoSession> open(String uri) async =>
      const NativeVideoSession(textureId: 7, width: 1920, height: 1080, durationMs: 10000);

  @override
  Future<void> setLooping(int textureId, bool looping) async {}

  @override
  Future<void> seekTo(int textureId, int positionMs) async {
    seeks.add(positionMs);
    this.positionMs = positionMs;
  }

  @override
  Future<void> play(int textureId) => playGate.future;

  @override
  Future<NativeVideoStatus> getStatus(int textureId) async =>
      NativeVideoStatus(positionMs: positionMs, durationMs: 10000, isPlaying: true);

  @override
  Future<void> dispose(int textureId) async => disposed.add(textureId);
}

MediaClip _video({int trimStartTicks = 0, int trimEndTicks = 200}) => MediaClip(
      id: 'v',
      uri: 'content://video/1',
      displayName: 'v.mp4',
      mimeType: 'video/mp4',
      isVideo: true,
      width: 1920,
      height: 1080,
      sourceDurationMs: 10000,
      durationTicks: 200,
      trimStartTicks: trimStartTicks,
      trimEndTicks: trimEndTicks,
      hasAudio: true,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: false,
      requiresImagePredecode: false,
      metadataProbed: true,
    );

void main() {
  testWidgets('a reused thumbnail cell never shows (or caches) the previous item\'s picture', (tester) async {
    final picker = _SlowThumbPicker();
    Widget cell(String uri) => ProviderScope(
          overrides: [mediaPickerChannelProvider.overrideWithValue(picker)],
          child: MaterialApp(
            home: SizedBox(
              width: 80,
              height: 80,
              child: AsyncClipThumbnail(uri: uri, isVideo: false, sizePx: 99),
            ),
          ),
        );

    await tester.pumpWidget(cell('content://a'));
    // The cell is reused for another item while A is still loading
    await tester.pumpWidget(cell('content://b'));
    expect(picker.requested, ['content://a', 'content://b']);

    // A's (stale) bytes arrive first: they must not be shown on cell B
    picker.pending['content://a']!.complete(Uint8List.fromList(kTransparentPng));
    await tester.pump();
    await tester.pump();
    expect(find.byType(Image), findsNothing);

    // B arrives: shown
    final bBytes = Uint8List.fromList([...kTransparentPng]);
    picker.pending['content://b']!.complete(bBytes);
    await tester.pump();
    await tester.pump();
    expect(find.byType(Image), findsOneWidget);
    final image = tester.widget<Image>(find.byType(Image));
    expect(identical((image.image as MemoryImage).bytes, bBytes), isTrue);

    // A was cached under A's own key: showing A again needs no new request
    await tester.pumpWidget(cell('content://a'));
    await tester.pump();
    expect(picker.requested, ['content://a', 'content://b']);
  });

  testWidgets('closing the preview while the player is starting still releases the native player', (tester) async {
    final player = _FakePlayer();
    await tester.pumpWidget(
      ProviderScope(
        overrides: [videoPlayerChannelProvider.overrideWithValue(player)],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: Material(
            child: MediaPreviewModal(
              clip: _video(),
              onOpenDurationEdit: () {},
              onOpenFileInfo: () {},
            ),
          ),
        ),
      ),
    );
    await tester.pump();
    // Close before play() returns
    await tester.pumpWidget(const MaterialApp(home: SizedBox()));
    expect(player.disposed, [7]);
    player.playGate.complete();
    await tester.pump(); // no setState-after-dispose error
  });

  testWidgets('preview opened through its dialog route renders without errors and loops inside IN/OUT', (tester) async {
    final player = _FakePlayer();
    await tester.pumpWidget(
      ProviderScope(
        overrides: [videoPlayerChannelProvider.overrideWithValue(player)],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: Scaffold(
            body: Builder(
              builder: (context) => TextButton(
                onPressed: () => showMediaPreviewModal(
                  context,
                  clip: _video(trimStartTicks: 20, trimEndTicks: 60), // 1.0 s .. 3.0 s
                  onOpenDurationEdit: () {},
                  onOpenFileInfo: () {},
                ),
                child: const Text('open'),
              ),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('open'));
    player.playGate.complete();
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(tester.takeException(), isNull); // Slider / IconButtons found their Material
    expect(find.byType(Slider), findsOneWidget);
    expect(player.seeks, [1000]); // starts at IN

    player.positionMs = 3050; // past OUT
    await tester.pump(const Duration(milliseconds: 130));
    await tester.pump();
    expect(player.seeks.last, 1000); // jumped back to IN
    await tester.pumpWidget(const MaterialApp(home: SizedBox()));
  });

  test('one slider drag is one undo step and no-op edits add no history', () async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);
    final store = MemorySessionStore();
    final api = ApiClient(baseUrl: '');
    final container = ProviderContainer(
      overrides: [
        appDatabaseProvider.overrideWithValue(db),
        sessionStoreProvider.overrideWithValue(store),
        apiClientProvider.overrideWithValue(api),
        syncServiceProvider.overrideWithValue(
          SyncService(database: db, sessionStore: store, apiClient: api),
        ),
      ],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(timelineControllerProvider.notifier);
    final image = _video().copyWith(id: 'img', isVideo: false, durationTicks: 60);
    ctrl.setClips([image], recordHistory: false);

    ctrl.beginEditGesture();
    for (var t = 61; t <= 120; t++) {
      ctrl.updateImageDurationTicks('img', t);
    }
    ctrl.endEditGesture();
    expect(container.read(timelineControllerProvider).clips.single.durationTicks, 120);

    expect(ctrl.undo(), isTrue);
    expect(container.read(timelineControllerProvider).clips.single.durationTicks, 60);
    expect(container.read(timelineControllerProvider).canUndo, isFalse);

    // Editing to the current value records nothing
    ctrl.updateImageDurationTicks('img', 60);
    expect(container.read(timelineControllerProvider).canUndo, isFalse);
  });
}

/// 1x1 transparent PNG.
const List<int> kTransparentPng = [
  0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
  0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
  0x42, 0x60, 0x82,
];
