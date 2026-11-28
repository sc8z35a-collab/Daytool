import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/platform/media_picker_channel.dart';
import '../../../core/providers.dart';
import '../domain/media_clip.dart';

class TimelineState {
  const TimelineState({
    this.clips = const [],
    this.selectedIds = const {},
    this.defaultImageTicks = kDefaultImageTicks,
    this.importing = false,
    this.importMessage,
    this.draftLoaded = false,
  });

  final List<MediaClip> clips;
  final Set<String> selectedIds;
  final int defaultImageTicks;
  final bool importing;
  final String? importMessage;
  final bool draftLoaded;

  int get totalNominalMs =>
      clips.fold<int>(0, (acc, clip) => acc + clip.effectiveDurationMs);

  MediaClip? get firstClip => clips.isEmpty ? null : clips.first;

  TimelineState copyWith({
    List<MediaClip>? clips,
    Set<String>? selectedIds,
    int? defaultImageTicks,
    bool? importing,
    String? importMessage,
    bool clearImportMessage = false,
    bool? draftLoaded,
  }) {
    return TimelineState(
      clips: clips ?? this.clips,
      selectedIds: selectedIds ?? this.selectedIds,
      defaultImageTicks: defaultImageTicks ?? this.defaultImageTicks,
      importing: importing ?? this.importing,
      importMessage:
          clearImportMessage ? null : (importMessage ?? this.importMessage),
      draftLoaded: draftLoaded ?? this.draftLoaded,
    );
  }
}

class TimelineController extends Notifier<TimelineState> {
  static const _draftId = 'media_concat_default';
  static const _defaultImageTicksSettingKey = 'concat.default_image_ticks';

  Timer? _draftSaveTimer;
  final Set<String> _probingIds = <String>{};

  @override
  TimelineState build() {
    ref.onDispose(() {
      _draftSaveTimer?.cancel();
    });
    Future.microtask(_loadInitialState);
    return const TimelineState();
  }

  Future<void> _loadInitialState() async {
    try {
      final db = ref.read(appDatabaseProvider);
      final ticksSetting = await db.getSetting(_defaultImageTicksSettingKey);
      var loadedTicks = kDefaultImageTicks;
      if (ticksSetting != null) {
        loadedTicks =
            (int.tryParse(ticksSetting.settingValue) ?? kDefaultImageTicks)
                .clamp(kMinClipTicks, kMaxImageTicks);
      }

      final draftResult = await db.loadTimelineDraft(_draftId);
      final restoredClips = <MediaClip>[];
      for (final row in draftResult.items) {
        try {
          restoredClips.add(
            MediaClip.fromJson(jsonDecode(row.clipJson) as Map<String, dynamic>),
          );
        } catch (_) {}
      }

      state = state.copyWith(
        clips: restoredClips,
        defaultImageTicks: loadedTicks,
        draftLoaded: true,
      );

      if (restoredClips.isNotEmpty && !restoredClips.first.metadataProbed) {
        unawaited(ensureMetadataProbed(restoredClips.first.id));
      }
    } catch (_) {
      state = state.copyWith(draftLoaded: true);
    }
  }

  /// Pathway 1: SAF Multi-Select (`ACTION_OPEN_DOCUMENT` + `EXTRA_ALLOW_MULTIPLE`)
  Future<int> importFromSafFiles() async {
    if (state.importing) return 0;
    state = state.copyWith(importing: true, importMessage: 'ファイルを選択中...');
    try {
      final picker = ref.read(mediaPickerChannelProvider);
      final session = await picker.pickDocuments();
      if (session == null || session.totalCount == 0) {
        state = state.copyWith(importing: false, clearImportMessage: true);
        return 0;
      }
      state = state.copyWith(
        importMessage: '${session.totalCount}件を取り込み中...',
      );
      final nativeItems = await picker.drainImportSession(session);
      appendNativeItems(nativeItems);
      return nativeItems.length;
    } finally {
      state = state.copyWith(importing: false, clearImportMessage: true);
    }
  }

  /// Pathway 2: SAF Folder Tree Bulk Import (`ACTION_OPEN_DOCUMENT_TREE`)
  Future<int> importFromSafFolder() async {
    if (state.importing) return 0;
    state = state.copyWith(importing: true, importMessage: 'フォルダを走査中...');
    try {
      final picker = ref.read(mediaPickerChannelProvider);
      final session = await picker.pickFolderTree();
      if (session == null || session.totalCount == 0) {
        state = state.copyWith(importing: false, clearImportMessage: true);
        return 0;
      }
      state = state.copyWith(
        importMessage: '${session.totalCount}件を読み込み中...',
      );
      final nativeItems = await picker.drainImportSession(session);
      appendNativeItems(nativeItems);
      return nativeItems.length;
    } finally {
      state = state.copyWith(importing: false, clearImportMessage: true);
    }
  }

  /// Pathway 3 (or programmatic): Append MediaStore / native media items.
  void appendNativeItems(List<NativeMediaItem> items) {
    if (items.isEmpty) return;
    final defaultTicks = state.defaultImageTicks;
    final added = items
        .map((e) => MediaClip.fromNative(e, defaultImageTicks: defaultTicks))
        .toList();
    final wasEmpty = state.clips.isEmpty;
    final nextClips = [...state.clips, ...added];
    state = state.copyWith(clips: nextClips);
    _scheduleDraftSave();

    // Immediately probe the first clip so Auto aspect ratio resolves accurately,
    // plus probe initial visible batch asynchronously.
    final probeLimit = added.length < 16 ? added.length : 16;
    if (wasEmpty && nextClips.isNotEmpty) {
      unawaited(ensureMetadataProbed(nextClips.first.id));
    }
    for (var i = 0; i < probeLimit; i++) {
      if (!added[i].metadataProbed) {
        unawaited(ensureMetadataProbed(added[i].id));
      }
    }
  }

  /// Appends pre-built clips (useful for tests or restore).
  void setClips(List<MediaClip> clips) {
    state = state.copyWith(clips: List<MediaClip>.unmodifiable(clips), selectedIds: {});
    _scheduleDraftSave();
  }

  /// Lazily probes exact video duration / rotation / HDR / EXIF orientation on demand.
  Future<MediaClip?> ensureMetadataProbed(String clipId) async {
    final idx = state.clips.indexWhere((c) => c.id == clipId);
    if (idx < 0) return null;
    final clip = state.clips[idx];
    if (clip.metadataProbed) return clip;
    if (!_probingIds.add(clipId)) return clip;

    try {
      final picker = ref.read(mediaPickerChannelProvider);
      final probed = await picker.probeClipMetadata(
        clip.uri,
        mediaTypeHint: clip.isVideo ? 'video' : 'image',
      );
      final currentIdx = state.clips.indexWhere((c) => c.id == clipId);
      if (currentIdx < 0) return null;
      final updatedClip = state.clips[currentIdx].applyProbedMetadata(probed);
      final copy = [...state.clips];
      copy[currentIdx] = updatedClip;
      state = state.copyWith(clips: copy);
      _scheduleDraftSave();
      return updatedClip;
    } catch (_) {
      return clip;
    } finally {
      _probingIds.remove(clipId);
    }
  }

  /// Ensures all unprobed clips are probed right before export (batched cleanly).
  Future<List<MediaClip>> probeAllUnprobedBeforeExport({
    void Function(int done, int total)? onProgress,
  }) async {
    final unprobed = state.clips.where((c) => !c.metadataProbed).toList();
    if (unprobed.isEmpty) return state.clips;

    final picker = ref.read(mediaPickerChannelProvider);
    final updatedById = <String, MediaClip>{};
    var done = 0;

    for (final clip in unprobed) {
      try {
        final probed = await picker.probeClipMetadata(
          clip.uri,
          mediaTypeHint: clip.isVideo ? 'video' : 'image',
        );
        updatedById[clip.id] = clip.applyProbedMetadata(probed);
      } catch (_) {
        updatedById[clip.id] = clip.copyWith(metadataProbed: true);
      }
      done++;
      onProgress?.call(done, unprobed.length);
    }

    final merged = state.clips.map((c) => updatedById[c.id] ?? c).toList();
    state = state.copyWith(clips: merged);
    _scheduleDraftSave();
    return merged;
  }

  /// Reorders using Flutter 3.41+ `onReorderItem` semantics (newIndex is already adjusted).
  void reorderItem(int oldIndex, int newIndex) {
    final list = [...state.clips];
    if (oldIndex < 0 || oldIndex >= list.length) return;
    final target = newIndex.clamp(0, list.length - 1);
    final moved = list.removeAt(oldIndex);
    list.insert(target, moved);
    state = state.copyWith(clips: list);
    _scheduleDraftSave();
  }

  void reorder(int oldIndex, int newIndex) {
    var target = newIndex;
    if (oldIndex < target) {
      target -= 1;
    }
    reorderItem(oldIndex, target);
  }

  void updateImageDurationTicks(String clipId, int ticks) {
    final clamped = ticks.clamp(kMinClipTicks, kMaxImageTicks);
    final next = state.clips.map((c) {
      if (c.id != clipId || c.isVideo) return c;
      return c.copyWith(durationTicks: clamped);
    }).toList();
    state = state.copyWith(clips: next);
    _scheduleDraftSave();
  }

  void updateVideoTrimTicks(String clipId, int startTicks, int endTicks) {
    final next = state.clips.map((c) {
      if (c.id != clipId || !c.isVideo) return c;
      final maxT = c.sourceTotalTicks;
      final s = startTicks.clamp(0, maxT - kMinClipTicks);
      final e = endTicks.clamp(s + kMinClipTicks, maxT);
      return c.copyWith(trimStartTicks: s, trimEndTicks: e);
    }).toList();
    state = state.copyWith(clips: next);
    _scheduleDraftSave();
  }

  /// Applies 0.05s-precision duration ticks to ALL image clips & saves as default preference.
  Future<void> applyDurationTicksToAllImages(int ticks) async {
    final clamped = ticks.clamp(kMinClipTicks, kMaxImageTicks);
    final next = state.clips.map((c) {
      if (c.isVideo) return c;
      return c.copyWith(durationTicks: clamped);
    }).toList();
    state = state.copyWith(clips: next, defaultImageTicks: clamped);
    _scheduleDraftSave();

    try {
      final db = ref.read(appDatabaseProvider);
      await db.upsertLocalSetting(
        _defaultImageTicksSettingKey,
        clamped.toString(),
      );
      await ref.read(syncServiceProvider).refreshPendingCount();
      unawaited(ref.read(syncServiceProvider).syncIfPossible(force: false));
    } catch (_) {}
  }

  /// Applies 0.05s-precision duration ticks to all currently selected clips
  /// (sets image duration or trims selected videos from trimStart to start + ticks).
  void applyDurationTicksToSelected(int ticks) {
    if (state.selectedIds.isEmpty) return;
    final clamped = ticks.clamp(kMinClipTicks, kMaxImageTicks);
    final next = state.clips.map((c) {
      if (!state.selectedIds.contains(c.id)) return c;
      if (!c.isVideo) {
        return c.copyWith(durationTicks: clamped);
      }
      final maxT = c.sourceTotalTicks;
      final targetEnd = (c.trimStartTicks + clamped).clamp(
        c.trimStartTicks + kMinClipTicks,
        maxT,
      );
      return c.copyWith(trimEndTicks: targetEnd);
    }).toList();
    state = state.copyWith(clips: next);
    _scheduleDraftSave();
  }

  void toggleSelect(String clipId) {
    final next = {...state.selectedIds};
    if (!next.remove(clipId)) {
      next.add(clipId);
    }
    state = state.copyWith(selectedIds: next);
  }

  void selectAll() {
    state = state.copyWith(selectedIds: state.clips.map((c) => c.id).toSet());
  }

  void clearSelection() {
    state = state.copyWith(selectedIds: const {});
  }

  void removeClip(String clipId) {
    final nextClips = state.clips.where((c) => c.id != clipId).toList();
    final nextSel = {...state.selectedIds}..remove(clipId);
    state = state.copyWith(clips: nextClips, selectedIds: nextSel);
    _scheduleDraftSave();
  }

  void removeSelected() {
    if (state.selectedIds.isEmpty) return;
    final nextClips =
        state.clips.where((c) => !state.selectedIds.contains(c.id)).toList();
    state = state.copyWith(clips: nextClips, selectedIds: const {});
    _scheduleDraftSave();
  }

  void clearAll() {
    state = state.copyWith(clips: const [], selectedIds: const {});
    _scheduleDraftSave();
  }

  void _scheduleDraftSave() {
    _draftSaveTimer?.cancel();
    _draftSaveTimer = Timer(const Duration(milliseconds: 600), () async {
      try {
        final db = ref.read(appDatabaseProvider);
        final entries =
            state.clips.map((c) => MapEntry(c.id, c.encode())).toList();
        await db.saveTimelineDraft(
          draftId: _draftId,
          title: 'default',
          settingsJson: '{}',
          orderedClipJsonEntries: entries,
        );
      } catch (_) {}
    });
  }
}

final timelineControllerProvider =
    NotifierProvider<TimelineController, TimelineState>(
  TimelineController.new,
);
