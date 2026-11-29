import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/state/export_settings_controller.dart';
import 'package:daytool/features/media_concat/state/timeline_controller.dart';
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _SilentMediaPickerChannel extends MediaPickerChannel {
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
      sizeBytes: 2048000,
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

NativeMediaItem _nativeItem(int idx, {bool isVideo = false}) {
  return NativeMediaItem(
    uri: 'content://media/item/$idx',
    displayName: isVideo ? 'vid_$idx.mp4' : 'img_$idx.jpg',
    mimeType: isVideo ? 'video/mp4' : 'image/jpeg',
    isVideo: isVideo,
    sizeBytes: 1000000 + idx * 1000,
    width: isVideo ? 1920 : 1080,
    height: isVideo ? 1080 : 1920,
    durationMs: isVideo ? 4000 : 0,
    hasAudio: isVideo,
    rotationDegrees: 0,
    exifOrientation: 1,
    isHdr: false,
    requiresImagePredecode: false,
    metadataProbed: true,
  );
}

void main() {
  test('TimelineController Undo/Redo, multi-select, fresh-start reset, and auto-save restore work end-to-end', () async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final store = MemorySessionStore();
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    final container = ProviderContainer(
      overrides: [
        appDatabaseProvider.overrideWithValue(db),
        sessionStoreProvider.overrideWithValue(store),
        apiClientProvider.overrideWithValue(api),
        syncServiceProvider.overrideWithValue(sync),
        mediaPickerChannelProvider.overrideWithValue(_SilentMediaPickerChannel()),
      ],
    );
    addTearDown(container.dispose);

    final ctrl = container.read(timelineControllerProvider.notifier);
    final settingsCtrl = container.read(exportSettingsControllerProvider.notifier);

    // 1. Append 3 clips and verify Undo/Redo stack
    ctrl.appendNativeItems([
      _nativeItem(1, isVideo: true),
      _nativeItem(2, isVideo: false),
      _nativeItem(3, isVideo: true),
    ]);
    var state = container.read(timelineControllerProvider);
    expect(state.clips.length, 3);
    expect(state.canUndo, isTrue);
    expect(state.canRedo, isFalse);

    // 2. Reorder clip 0 -> 2 and verify Undo/Redo restores exact order
    ctrl.reorderItem(0, 2);
    expect(
      container.read(timelineControllerProvider).clips.map((c) => c.displayName).toList(),
      ['img_2.jpg', 'vid_3.mp4', 'vid_1.mp4'],
    );
    ctrl.undo();
    expect(
      container.read(timelineControllerProvider).clips.map((c) => c.displayName).toList(),
      ['vid_1.mp4', 'img_2.jpg', 'vid_3.mp4'],
    );
    expect(container.read(timelineControllerProvider).canRedo, isTrue);

    ctrl.redo();
    expect(
      container.read(timelineControllerProvider).clips.map((c) => c.displayName).toList(),
      ['img_2.jpg', 'vid_3.mp4', 'vid_1.mp4'],
    );

    // 3. Multi-select via left-frame toggle, batch duration update, clearSelection
    final c0 = container.read(timelineControllerProvider).clips[0];
    final c1 = container.read(timelineControllerProvider).clips[1];
    ctrl.toggleSelect(c0.id);
    ctrl.toggleSelect(c1.id);
    expect(container.read(timelineControllerProvider).selectedIds, {c0.id, c1.id});

    ctrl.applyDurationTicksToSelected(40); // 2.00s
    expect(container.read(timelineControllerProvider).clips[0].effectiveTicks, 40);
    expect(container.read(timelineControllerProvider).clips[1].effectiveTicks, 40);

    ctrl.clearSelection();
    expect(container.read(timelineControllerProvider).selectedIds, isEmpty);

    // 4. Customize export settings, then trigger fresh session (simulating reopening Media Concat)
    settingsCtrl.setFormat(ExportFormat.hevcMp4);
    settingsCtrl.setFps(60);
    settingsCtrl.setOutputFilenamePattern('EditedProject_{date}');

    await ctrl.startFreshSession();

    // Fresh session MUST start empty with forced defaults (H.264 / Auto / FHD)
    state = container.read(timelineControllerProvider);
    final freshSettings = container.read(exportSettingsControllerProvider);
    expect(state.clips, isEmpty);
    expect(state.canUndo, isFalse);
    expect(freshSettings.format, ExportFormat.h264Mp4);
    expect(freshSettings.aspectRatioPreset, AspectRatioPreset.auto);
    expect(freshSettings.resolutionPreset, ResolutionPreset.p1080);

    // Previous session MUST be persisted in auto-save summaries
    expect(state.availableAutoSaves, hasLength(1));
    expect(state.availableAutoSaves.first.clipCount, 3);

    // 5. Restore auto-save -> recovers BOTH clips and custom ExportSettings
    final restored = await ctrl.restoreAutoSave(state.availableAutoSaves.first.draftId);
    expect(restored, isTrue);
    expect(container.read(timelineControllerProvider).clips.length, 3);
    expect(container.read(exportSettingsControllerProvider).format, ExportFormat.hevcMp4);
    expect(container.read(exportSettingsControllerProvider).fps, 60);
    expect(
      container.read(exportSettingsControllerProvider).outputFilenamePattern,
      'EditedProject_{date}',
    );
  });
}
