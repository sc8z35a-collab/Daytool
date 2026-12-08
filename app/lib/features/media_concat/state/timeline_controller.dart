import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/platform/media_picker_channel.dart';
import '../../../core/providers.dart';
import '../domain/export_preset.dart';
import '../domain/media_clip.dart';
import 'export_settings_controller.dart';

class AutoSaveSummary {
  const AutoSaveSummary({
    required this.draftId,
    required this.updatedAtMs,
    required this.clipCount,
    required this.totalDurationMs,
    required this.firstClipName,
  });

  final String draftId;
  final int updatedAtMs;
  final int clipCount;
  final int totalDurationMs;
  final String firstClipName;
}

class TimelineState {
  const TimelineState({
    this.clips = const [],
    this.selectedIds = const {},
    this.defaultImageTicks = kDefaultImageTicks,
    this.importing = false,
    this.importMessage,
    this.draftLoaded = false,
    this.canUndo = false,
    this.canRedo = false,
    this.availableAutoSaves = const [],
  });

  final List<MediaClip> clips;
  final Set<String> selectedIds;
  final int defaultImageTicks;
  final bool importing;
  final String? importMessage;
  final bool draftLoaded;
  final bool canUndo;
  final bool canRedo;
  final List<AutoSaveSummary> availableAutoSaves;

  AutoSaveSummary? get latestAutoSave =>
      availableAutoSaves.isEmpty ? null : availableAutoSaves.first;

  int get totalNominalMs =>
      clips.fold<int>(0, (acc, clip) => acc + clip.effectiveDurationMs);

  MediaClip? get firstClip => clips.isEmpty ? null : clips.first;

  List<MediaClip> get selectedClips =>
      clips.where((c) => selectedIds.contains(c.id)).toList(growable: false);

  TimelineState copyWith({
    List<MediaClip>? clips,
    Set<String>? selectedIds,
    int? defaultImageTicks,
    bool? importing,
    String? importMessage,
    bool clearImportMessage = false,
    bool? draftLoaded,
    bool? canUndo,
    bool? canRedo,
    List<AutoSaveSummary>? availableAutoSaves,
  }) {
    return TimelineState(
      clips: clips ?? this.clips,
      selectedIds: selectedIds ?? this.selectedIds,
      defaultImageTicks: defaultImageTicks ?? this.defaultImageTicks,
      importing: importing ?? this.importing,
      importMessage:
          clearImportMessage ? null : (importMessage ?? this.importMessage),
      draftLoaded: draftLoaded ?? this.draftLoaded,
      canUndo: canUndo ?? this.canUndo,
      canRedo: canRedo ?? this.canRedo,
      availableAutoSaves: availableAutoSaves ?? this.availableAutoSaves,
    );
  }
}

class TimelineController extends Notifier<TimelineState> {
  static const _autosavePrefix = 'autosave_';
  static const _defaultImageTicksSettingKey = 'concat.default_image_ticks';
  static const _maxHistorySteps = 80;
  static const _maxAutoSaveSlots = 5;

  Timer? _draftSaveTimer;
  bool _disposed = false;
  bool _defaultImageTicksTouched = false;
  bool _restoringDraft = false;
  final Map<String, Future<MediaClip?>> _probingFutures = <String, Future<MediaClip?>>{};
  final List<({List<MediaClip> clips, String draftId})> _undoStack = [];
  final List<({List<MediaClip> clips, String draftId})> _redoStack = [];
  int _editEpoch = 0;

  // A continuous edit (slider drag) is recorded as ONE undo step instead of one
  // step per change event, which used to flush the 80-step history in one drag.
  bool _gestureOpen = false;
  bool _gestureSnapshotTaken = false;
  late String _activeSessionDraftId;

  @override
  TimelineState build() {
    _disposed = false;
    _defaultImageTicksTouched = false;
    _restoringDraft = false;
    _editEpoch = 0;
    _undoStack.clear();
    _redoStack.clear();
    _probingFutures.clear();
    _gestureOpen = false;
    _gestureSnapshotTaken = false;
    _activeSessionDraftId = '$_autosavePrefix${DateTime.now().millisecondsSinceEpoch}';
    ref.onDispose(() {
      _disposed = true;
      _draftSaveTimer?.cancel();
      _draftSaveTimer = null;
      _probingFutures.clear();
    });
    Future.microtask(_loadInitialMetadata);
    return const TimelineState();
  }

  /// Loads default image duration preference & available auto-save snapshots,
  /// ALWAYS keeping the active timeline fresh (empty) when opening Media Concat.
  Future<void> _loadInitialMetadata() async {
    if (_disposed) return;
    try {
      final db = ref.read(appDatabaseProvider);
      final ticksSetting = await db.getSetting(_defaultImageTicksSettingKey);
      if (_disposed) return;
      var loadedTicks = kDefaultImageTicks;
      if (ticksSetting != null) {
        loadedTicks =
            (int.tryParse(ticksSetting.settingValue) ?? kDefaultImageTicks)
                .clamp(kMinClipTicks, kMaxImageTicks);
      }

      final summaries = await _queryAutoSaveSummaries();
      if (_disposed) return;
      state = state.copyWith(
        defaultImageTicks: _defaultImageTicksTouched
            ? state.defaultImageTicks
            : loadedTicks,
        availableAutoSaves: summaries,
        draftLoaded: true,
      );
    } catch (_) {
      if (!_disposed) {
        state = state.copyWith(draftLoaded: true);
      }
    }
  }

  /// Starts a completely fresh empty editing session whenever Media Concat is opened,
  /// after flushing any active previous work into auto-save storage first.
  Future<void> startFreshSession({bool resetSettings = true}) async {
    if (_disposed) return;
    _draftSaveTimer?.cancel();
    final prevClips = state.clips;
    final prevDraftId = _activeSessionDraftId;
    final prevSettings = ref.read(exportSettingsControllerProvider);

    endEditGesture();
    _undoStack.clear();
    _redoStack.clear();
    var nextMs = DateTime.now().millisecondsSinceEpoch;
    if ('$_autosavePrefix$nextMs' == prevDraftId) {
      nextMs++;
    }
    _activeSessionDraftId = '$_autosavePrefix$nextMs';

    if (resetSettings) {
      ref.read(exportSettingsControllerProvider.notifier).resetToForcedDefaults();
    }

    // Clear active state before awaiting persistence so clips added immediately
    // after entering Media Concat are not overwritten when persistence completes.
    state = state.copyWith(
      clips: const [],
      selectedIds: const {},
      canUndo: false,
      canRedo: false,
      draftLoaded: true,
    );

    if (prevClips.isNotEmpty) {
      await _persistAutoSaveSnapshot(
        prevClips,
        draftId: prevDraftId,
        settingsOverride: prevSettings,
      );
      if (_disposed) return;
    }

    final summaries = await _queryAutoSaveSummaries();
    if (_disposed) return;
    state = state.copyWith(
      availableAutoSaves: summaries,
      draftLoaded: true,
    );
  }

  /// Immediately writes current work to auto-save (called on route exit / app pause).
  Future<void> flushAutoSaveNow() async {
    _draftSaveTimer?.cancel();
    if (_disposed) return;
    try {
      if (state.clips.isEmpty) return;
      await _persistAutoSaveSnapshot(state.clips);
      if (_disposed) return;
      final summaries = await _queryAutoSaveSummaries();
      if (_disposed) return;
      state = state.copyWith(availableAutoSaves: summaries);
    } catch (_) {}
  }

  /// Restores a previously auto-saved session (clips + export settings) so work resumes seamlessly.
  Future<bool> restoreAutoSave(String draftId) async {
    if (_disposed || _restoringDraft) return false;
    _restoringDraft = true;
    final startEpoch = _editEpoch;
    try {
      final db = ref.read(appDatabaseProvider);
      final settingsNotifier = ref.read(exportSettingsControllerProvider.notifier);
      final loaded = await db.loadTimelineDraft(draftId);
      if (_disposed || _editEpoch != startEpoch || loaded.draft == null || loaded.items.isEmpty) {
        return false;
      }

      final restoredClips = <MediaClip>[];
      for (final row in loaded.items) {
        try {
          final decoded = jsonDecode(row.clipJson);
          if (decoded is Map<String, dynamic>) {
            restoredClips.add(MediaClip.fromJson(decoded));
          }
        } catch (_) {}
      }
      if (restoredClips.isEmpty) return false;

      // Cancel any pending auto-save from the previous timeline before switching draftId.
      _draftSaveTimer?.cancel();
      _draftSaveTimer = null;

      // Restore associated ExportSettings when present in settingsJson
      try {
        final meta = jsonDecode(loaded.draft!.settingsJson);
        if (meta is Map<String, dynamic>) {
          final rawSettings = meta['exportSettings'];
          if (rawSettings is Map<String, dynamic>) {
            settingsNotifier.applyRestoredSettings(ExportSettings.fromJson(rawSettings));
          }
        }
      } catch (_) {}

      endEditGesture();
      _pushUndoSnapshot();
      _editEpoch++;
      _activeSessionDraftId = draftId;
      state = state.copyWith(
        clips: List<MediaClip>.unmodifiable(restoredClips),
        selectedIds: const {},
        canUndo: _undoStack.isNotEmpty,
        canRedo: _redoStack.isNotEmpty,
      );

      if (!restoredClips.first.metadataProbed) {
        unawaited(ensureMetadataProbed(restoredClips.first.id));
      }
      return true;
    } catch (_) {
      return false;
    } finally {
      _restoringDraft = false;
    }
  }

  Future<void> deleteAutoSave(String draftId) async {
    if (_disposed) return;
    try {
      await ref.read(appDatabaseProvider).deleteTimelineDraft(draftId);
      if (_disposed) return;
      final summaries = await _queryAutoSaveSummaries();
      if (_disposed) return;
      state = state.copyWith(availableAutoSaves: summaries);
    } catch (_) {}
  }

  // --- Undo / Redo ---

  /// Starts a continuous edit; call [endEditGesture] when it ends.
  void beginEditGesture() {
    _gestureOpen = true;
    _gestureSnapshotTaken = false;
  }

  void endEditGesture() {
    _gestureOpen = false;
    _gestureSnapshotTaken = false;
  }

  /// Whether this edit should push an undo snapshot (once per gesture).
  bool _historyForEdit() {
    if (!_gestureOpen) return true;
    if (_gestureSnapshotTaken) return false;
    _gestureSnapshotTaken = true;
    return true;
  }

  void _pushUndoSnapshot() {
    _undoStack.add((
      clips: List<MediaClip>.unmodifiable(state.clips),
      draftId: _activeSessionDraftId,
    ));
    if (_undoStack.length > _maxHistorySteps) {
      _undoStack.removeAt(0);
    }
    _redoStack.clear();
  }

  bool undo() {
    endEditGesture();
    if (_undoStack.isEmpty) return false;
    _redoStack.add((
      clips: List<MediaClip>.unmodifiable(state.clips),
      draftId: _activeSessionDraftId,
    ));
    if (_redoStack.length > _maxHistorySteps) {
      _redoStack.removeAt(0);
    }
    final previous = _undoStack.removeLast();
    _editEpoch++;
    _activeSessionDraftId = previous.draftId;
    final validIds = previous.clips.map((c) => c.id).toSet();
    final nextSel = state.selectedIds.where(validIds.contains).toSet();
    state = state.copyWith(
      clips: previous.clips,
      selectedIds: nextSel,
      canUndo: _undoStack.isNotEmpty,
      canRedo: _redoStack.isNotEmpty,
    );
    _scheduleDraftSave();
    return true;
  }

  bool redo() {
    endEditGesture();
    if (_redoStack.isEmpty) return false;
    _undoStack.add((
      clips: List<MediaClip>.unmodifiable(state.clips),
      draftId: _activeSessionDraftId,
    ));
    if (_undoStack.length > _maxHistorySteps) {
      _undoStack.removeAt(0);
    }
    final next = _redoStack.removeLast();
    _editEpoch++;
    _activeSessionDraftId = next.draftId;
    final validIds = next.clips.map((c) => c.id).toSet();
    final nextSel = state.selectedIds.where(validIds.contains).toSet();
    state = state.copyWith(
      clips: next.clips,
      selectedIds: nextSel,
      canUndo: _undoStack.isNotEmpty,
      canRedo: _redoStack.isNotEmpty,
    );
    _scheduleDraftSave();
    return true;
  }

  void _commitClips(
    List<MediaClip> nextClips, {
    Set<String>? nextSelectedIds,
    bool recordHistory = true,
    int? nextDefaultImageTicks,
  }) {
    if (_disposed) return;
    _editEpoch++;
    if (recordHistory) {
      _pushUndoSnapshot();
    }
    state = state.copyWith(
      clips: List<MediaClip>.unmodifiable(nextClips),
      selectedIds: nextSelectedIds ?? state.selectedIds,
      defaultImageTicks: nextDefaultImageTicks ?? state.defaultImageTicks,
      canUndo: _undoStack.isNotEmpty,
      canRedo: _redoStack.isNotEmpty,
    );
    _scheduleDraftSave();
  }

  /// Pathway 1: SAF Multi-Select (`ACTION_OPEN_DOCUMENT` + `EXTRA_ALLOW_MULTIPLE`)
  Future<int> importFromSafFiles() async {
    if (_disposed || state.importing) return 0;
    final picker = ref.read(mediaPickerChannelProvider);
    state = state.copyWith(importing: true, importMessage: 'ファイルを選択中...');
    try {
      final session = await picker.pickDocuments();
      if (session == null || session.totalCount == 0 || _disposed) {
        if (session != null) {
          try {
            await picker.closeImportSession(session.sessionId);
          } catch (_) {}
        }
        return 0;
      }
      state = state.copyWith(
        importMessage: '${session.totalCount}件を取り込み中...',
      );
      final nativeItems = await picker.drainImportSession(session);
      if (_disposed) return 0;
      appendNativeItems(nativeItems);
      return nativeItems.length;
    } finally {
      if (!_disposed) {
        state = state.copyWith(importing: false, clearImportMessage: true);
      }
    }
  }

  /// Pathway 2: SAF Folder Tree Bulk Import (`ACTION_OPEN_DOCUMENT_TREE`)
  Future<int> importFromSafFolder() async {
    if (_disposed || state.importing) return 0;
    final picker = ref.read(mediaPickerChannelProvider);
    state = state.copyWith(importing: true, importMessage: 'フォルダを走査中...');
    try {
      final session = await picker.pickFolderTree();
      if (session == null || session.totalCount == 0 || _disposed) {
        if (session != null) {
          try {
            await picker.closeImportSession(session.sessionId);
          } catch (_) {}
        }
        return 0;
      }
      state = state.copyWith(
        importMessage: '${session.totalCount}件を読み込み中...',
      );
      final nativeItems = await picker.drainImportSession(session);
      if (_disposed) return 0;
      appendNativeItems(nativeItems);
      return nativeItems.length;
    } finally {
      if (!_disposed) {
        state = state.copyWith(importing: false, clearImportMessage: true);
      }
    }
  }

  /// Pathway 3 (or programmatic): Append MediaStore / native media items.
  void appendNativeItems(List<NativeMediaItem> items) {
    if (_disposed || items.isEmpty) return;
    final defaultTicks = state.defaultImageTicks;
    final added = items
        .map((e) => MediaClip.fromNative(e, defaultImageTicks: defaultTicks))
        .toList();
    final wasEmpty = state.clips.isEmpty;
    final nextClips = [...state.clips, ...added];
    _commitClips(nextClips);

    // Immediately probe initial batch so Auto aspect ratio resolves accurately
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

  /// Appends/replaces pre-built clips (useful for tests or programmatic updates).
  void setClips(List<MediaClip> clips, {bool recordHistory = true}) {
    _commitClips(
      clips,
      nextSelectedIds: const {},
      recordHistory: recordHistory,
    );
  }

  /// Lazily probes exact video duration / rotation / HDR / EXIF orientation on demand.
  Future<MediaClip?> ensureMetadataProbed(String clipId) {
    if (_disposed) return Future.value(null);
    final idx = state.clips.indexWhere((c) => c.id == clipId);
    if (idx < 0) return Future.value(null);
    final clip = state.clips[idx];
    if (clip.metadataProbed) return Future.value(clip);
    final inFlight = _probingFutures[clipId];
    if (inFlight != null) return inFlight;

    final picker = ref.read(mediaPickerChannelProvider);
    final future = () async {
      try {
        final probed = await picker.probeClipMetadata(
          clip.uri,
          mediaTypeHint: clip.isVideo ? 'video' : 'image',
        );
        if (_disposed) return null;
        final currentIdx = state.clips.indexWhere((c) => c.id == clipId);
        if (currentIdx < 0) return null;
        final updatedClip = state.clips[currentIdx].applyProbedMetadata(probed);
        final copy = [...state.clips];
        copy[currentIdx] = updatedClip;
        // Metadata probe enriches existing clip without cluttering user Undo history
        _commitClips(copy, recordHistory: false);
        return updatedClip;
      } catch (_) {
        return clip;
      } finally {
        _probingFutures.remove(clipId);
      }
    }();
    _probingFutures[clipId] = future;
    return future;
  }

  /// Ensures all unprobed clips (or a selected subset) are probed right before export.
  Future<List<MediaClip>> probeAllUnprobedBeforeExport({
    List<MediaClip>? targetClips,
    void Function(int done, int total)? onProgress,
    bool Function()? isCancelled,
  }) async {
    final source = targetClips ?? state.clips;
    final unprobed = source.where((c) => !c.metadataProbed).toList();
    if (unprobed.isEmpty) return source;

    final picker = ref.read(mediaPickerChannelProvider);
    final probedMetaById = <String, NativeMediaItem?>{};
    var done = 0;

    for (final clip in unprobed) {
      if (_disposed || (isCancelled?.call() ?? false)) break;
      try {
        final probed = await picker.probeClipMetadata(
          clip.uri,
          mediaTypeHint: clip.isVideo ? 'video' : 'image',
        );
        probedMetaById[clip.id] = probed;
      } catch (_) {
        probedMetaById[clip.id] = null;
      }
      done++;
      onProgress?.call(done, unprobed.length);
    }

    if (!_disposed && probedMetaById.isNotEmpty) {
      // Merge freshly probed metadata onto LIVE state clips so concurrent trims are preserved.
      // Leave failed probes (meta == null) unprobed so future retries/trims can re-probe them.
      var anyUpdated = false;
      final mergedAll = state.clips.map((c) {
        final meta = probedMetaById[c.id];
        if (meta == null) return c;
        anyUpdated = true;
        return c.applyProbedMetadata(meta);
      }).toList();
      if (anyUpdated) {
        _commitClips(mergedAll, recordHistory: false);
      }
    }

    final liveById = _disposed
        ? const <String, MediaClip>{}
        : {for (final c in state.clips) c.id: c};
    return source.map((c) {
      final live = liveById[c.id];
      if (live != null) return live;
      final meta = probedMetaById[c.id];
      return meta != null ? c.applyProbedMetadata(meta) : c;
    }).toList();
  }

  /// Reorders using Flutter 3.41+ `onReorderItem` semantics (newIndex is already adjusted).
  void reorderItem(int oldIndex, int newIndex) {
    final list = [...state.clips];
    if (oldIndex < 0 || oldIndex >= list.length) return;
    final target = newIndex.clamp(0, list.length - 1);
    if (oldIndex == target) return;
    final moved = list.removeAt(oldIndex);
    list.insert(target, moved);
    _commitClips(list);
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
    final idx = state.clips.indexWhere((c) => c.id == clipId);
    if (idx < 0) return;
    final clip = state.clips[idx];
    // No-op edits (already at the clamp limit) must not create empty undo steps.
    if (clip.isVideo || clip.durationTicks == clamped) return;
    final next = [...state.clips];
    next[idx] = clip.copyWith(durationTicks: clamped);
    _commitClips(next, recordHistory: _historyForEdit());
  }

  void updateVideoTrimTicks(String clipId, int startTicks, int endTicks) {
    final idx = state.clips.indexWhere((c) => c.id == clipId);
    if (idx < 0) return;
    final clip = state.clips[idx];
    if (!clip.isVideo) return;
    final maxT = clip.sourceTotalTicks < kMinClipTicks
        ? kMinClipTicks
        : clip.sourceTotalTicks;
    final s = startTicks.clamp(0, maxT - kMinClipTicks);
    final e = endTicks.clamp(s + kMinClipTicks, maxT);
    if (clip.trimStartTicks == s && clip.trimEndTicks == e) return;
    final next = [...state.clips];
    next[idx] = clip.copyWith(trimStartTicks: s, trimEndTicks: e);
    _commitClips(next, recordHistory: _historyForEdit());
  }

  /// Applies 0.05s-precision duration ticks to ALL image clips & saves as default preference.
  Future<void> applyDurationTicksToAllImages(int ticks) async {
    if (_disposed) return;
    _defaultImageTicksTouched = true;
    final clamped = ticks.clamp(kMinClipTicks, kMaxImageTicks);
    var anyClipChanged = false;
    final next = state.clips.map((c) {
      if (c.isVideo || c.durationTicks == clamped) return c;
      anyClipChanged = true;
      return c.copyWith(durationTicks: clamped);
    }).toList();
    if (anyClipChanged || state.defaultImageTicks != clamped) {
      _commitClips(
        next,
        recordHistory: anyClipChanged,
        nextDefaultImageTicks: clamped,
      );
    }

    try {
      final db = ref.read(appDatabaseProvider);
      final sync = ref.read(syncServiceProvider);
      await db.upsertLocalSetting(
        _defaultImageTicksSettingKey,
        clamped.toString(),
      );
      await sync.refreshPendingCount();
      unawaited(sync.syncIfPossible(force: false).catchError((_) => false));
    } catch (_) {}
  }

  /// Applies 0.05s-precision duration ticks to all currently selected clips.
  void applyDurationTicksToSelected(int ticks) {
    if (state.selectedIds.isEmpty) return;
    final clamped = ticks.clamp(kMinClipTicks, kMaxImageTicks);
    var changed = false;
    final next = state.clips.map((c) {
      if (!state.selectedIds.contains(c.id)) return c;
      if (!c.isVideo) {
        if (c.durationTicks == clamped) return c;
        changed = true;
        return c.copyWith(durationTicks: clamped);
      }
      final maxT = c.sourceTotalTicks < kMinClipTicks
          ? kMinClipTicks
          : c.sourceTotalTicks;
      final safeStart = c.trimStartTicks.clamp(0, maxT - kMinClipTicks);
      final targetEnd = (safeStart + clamped).clamp(
        safeStart + kMinClipTicks,
        maxT,
      );
      if (c.trimStartTicks == safeStart && c.trimEndTicks == targetEnd) {
        return c;
      }
      changed = true;
      return c.copyWith(trimStartTicks: safeStart, trimEndTicks: targetEnd);
    }).toList();
    if (!changed) return;
    _commitClips(next);
  }

  void toggleSelect(String clipId) {
    final next = {...state.selectedIds};
    if (!next.remove(clipId)) {
      if (!state.clips.any((c) => c.id == clipId)) return;
      next.add(clipId);
    }
    state = state.copyWith(selectedIds: next);
  }

  void selectAll() {
    state = state.copyWith(selectedIds: state.clips.map((c) => c.id).toSet());
  }

  void clearSelection() {
    if (state.selectedIds.isEmpty) return;
    state = state.copyWith(selectedIds: const {});
  }

  void removeClip(String clipId) {
    final nextClips = state.clips.where((c) => c.id != clipId).toList();
    if (nextClips.length == state.clips.length) return;
    final nextSel = {...state.selectedIds}..remove(clipId);
    _commitClips(nextClips, nextSelectedIds: nextSel);
  }

  void removeSelected() {
    if (state.selectedIds.isEmpty) return;
    final nextClips =
        state.clips.where((c) => !state.selectedIds.contains(c.id)).toList();
    if (nextClips.length == state.clips.length) {
      state = state.copyWith(selectedIds: const {});
      return;
    }
    _commitClips(nextClips, nextSelectedIds: const {});
  }

  void clearAll() {
    if (state.clips.isEmpty) return;
    _commitClips(const [], nextSelectedIds: const {});
  }

  void _scheduleDraftSave() {
    _draftSaveTimer?.cancel();
    if (_disposed || state.clips.isEmpty) return;
    _draftSaveTimer = Timer(const Duration(milliseconds: 500), () async {
      if (_disposed || !ref.mounted) return;
      try {
        await _persistAutoSaveSnapshot(state.clips);
        if (_disposed || !ref.mounted) return;
        final summaries = await _queryAutoSaveSummaries();
        if (_disposed || !ref.mounted) return;
        state = state.copyWith(availableAutoSaves: summaries);
      } catch (_) {}
    });
  }

  Future<void> _persistAutoSaveSnapshot(
    List<MediaClip> clips, {
    String? draftId,
    ExportSettings? settingsOverride,
  }) async {
    if (clips.isEmpty) return;
    try {
      final db = ref.read(appDatabaseProvider);
      final ExportSettings settings =
          settingsOverride ?? ref.read(exportSettingsControllerProvider);
      final totalMs = clips.fold<int>(0, (acc, c) => acc + c.effectiveDurationMs);
      final metaJson = jsonEncode({
        'clipCount': clips.length,
        'totalDurationMs': totalMs,
        'firstClipName': clips.first.displayName,
        'exportSettings': settings.toJson(),
      });
      final entries = clips.map((c) => MapEntry(c.id, c.encode())).toList();
      await db.saveTimelineDraft(
        draftId: draftId ?? _activeSessionDraftId,
        title: clips.first.displayName,
        settingsJson: metaJson,
        orderedClipJsonEntries: entries,
      );

      // Prune older auto-save slots beyond _maxAutoSaveSlots
      final all = await db.listTimelineDrafts(limit: 20);
      if (all.length > _maxAutoSaveSlots) {
        for (final stale in all.skip(_maxAutoSaveSlots)) {
          await db.deleteTimelineDraft(stale.id);
        }
      }
    } catch (_) {}
  }

  Future<List<AutoSaveSummary>> _queryAutoSaveSummaries() async {
    try {
      final db = ref.read(appDatabaseProvider);
      final drafts = await db.listTimelineDrafts(limit: _maxAutoSaveSlots);
      final out = <AutoSaveSummary>[];
      for (final d in drafts) {
        int clipCount = 0;
        int totalMs = 0;
        String firstName = d.title;
        try {
          final decoded = jsonDecode(d.settingsJson);
          if (decoded is Map<String, dynamic>) {
            final rawCount = decoded['clipCount'];
            final rawMs = decoded['totalDurationMs'];
            final rawName = decoded['firstClipName'];
            if (rawCount is int) {
              clipCount = rawCount;
            } else if (rawCount is double && rawCount.isFinite) {
              clipCount = rawCount.toInt();
            }
            if (rawMs is int) {
              totalMs = rawMs > 0 ? rawMs : 0;
            } else if (rawMs is double && rawMs.isFinite) {
              totalMs = rawMs > 0 ? rawMs.toInt() : 0;
            }
            if (rawName is String && rawName.isNotEmpty) {
              firstName = rawName;
            }
          }
        } catch (_) {}

        if (clipCount <= 0) {
          // Legacy draft compatibility: count items directly
          final loaded = await db.loadTimelineDraft(d.id);
          clipCount = loaded.items.length;
          if (clipCount <= 0) continue;
          var legacyTotalMs = 0;
          var setFirst = false;
          for (final item in loaded.items) {
            try {
              final decodedClip = jsonDecode(item.clipJson);
              if (decodedClip is Map<String, dynamic>) {
                final parsedClip = MediaClip.fromJson(decodedClip);
                legacyTotalMs += parsedClip.effectiveDurationMs;
                if (!setFirst) {
                  firstName = parsedClip.displayName;
                  setFirst = true;
                }
              }
            } catch (_) {}
          }
          if (totalMs <= 0) totalMs = legacyTotalMs;
        }

        out.add(
          AutoSaveSummary(
            draftId: d.id,
            updatedAtMs: d.updatedAt,
            clipCount: clipCount,
            totalDurationMs: totalMs,
            firstClipName: firstName,
          ),
        );
      }
      return out;
    } catch (_) {
      return const [];
    }
  }
}

final timelineControllerProvider =
    NotifierProvider<TimelineController, TimelineState>(
  TimelineController.new,
);
