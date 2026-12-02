import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/motion/daytool_motion.dart';
import '../../../core/platform/media_picker_channel.dart';
import '../../../core/theme/daytool_theme.dart';
import '../../device_info/device_info_screen.dart';
import '../../export_logs/export_logs_screen.dart';
import '../domain/export_preset.dart';
import '../domain/media_clip.dart';
import '../domain/timeline_math.dart';
import '../state/export_job_controller.dart';
import '../state/export_settings_controller.dart';
import '../state/timeline_controller.dart';
import 'widgets/clip_trim_sheet.dart';
import 'widgets/export_progress_overlay.dart';
import 'widgets/export_settings_panel.dart';
import 'widgets/media_preview_modal.dart';
import 'widgets/mediastore_picker_sheet.dart';
import 'widgets/virtual_timeline_list.dart';

class MediaConcatScreen extends ConsumerStatefulWidget {
  const MediaConcatScreen({
    super.key,
    this.startFreshOnOpen = true,
  });

  /// Starts with a clean empty timeline + forced defaults on open while preserving
  /// previous work in auto-save storage for one-tap resume.
  final bool startFreshOnOpen;

  @override
  ConsumerState<MediaConcatScreen> createState() => _MediaConcatScreenState();
}

class _MediaConcatScreenState extends ConsumerState<MediaConcatScreen>
    with WidgetsBindingObserver {
  int _landscapeRightTab = 0; // 0: Settings, 1: Logs, 2: Device
  TimelineController? _timelineCtrl;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _timelineCtrl = ref.read(timelineControllerProvider.notifier);
    if (widget.startFreshOnOpen) {
      Future.microtask(() async {
        if (!mounted) return;
        final jobRunning = ref.read(exportJobControllerProvider).running;
        if (!jobRunning) {
          await ref.read(timelineControllerProvider.notifier).startFreshSession();
        }
      });
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused || state == AppLifecycleState.inactive) {
      unawaited(_timelineCtrl?.flushAutoSaveNow().catchError((_) {}));
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    unawaited(_timelineCtrl?.flushAutoSaveNow().catchError((_) {}));
    super.dispose();
  }

  Future<void> _openMediaStorePicker() async {
    final picked = await showModalBottomSheet<List<NativeMediaItem>>(
      context: context,
      isScrollControlled: true,
      builder: (_) => const MediaStorePickerSheet(),
    );
    if (picked != null && picked.isNotEmpty && mounted) {
      ref.read(timelineControllerProvider.notifier).appendNativeItems(picked);
    }
  }

  void _openImportMenu() {
    showModalBottomSheet<void>(
      context: context,
      // Taller than the default 9/16-height sheet in landscape: the third option was cut off
      isScrollControlled: true,
      useSafeArea: true,
      builder: (sheetCtx) => SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.symmetric(vertical: 12),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              ListTile(
                leading: const Icon(Icons.photo_library_outlined, size: 20),
                title: const Text('端末メディア一覧から選択', style: TextStyle(fontSize: 14)),
                subtitle: const Text(
                  '長押し＆なぞり一括選択・アルバム別・数千件対応',
                  style: TextStyle(fontSize: 11),
                ),
                onTap: () {
                  Navigator.of(sheetCtx).pop();
                  _openMediaStorePicker();
                },
              ),
              ListTile(
                leading: const Icon(Icons.file_open_outlined, size: 20),
                title: const Text('ファイルを選択 (SAF 複数選択)', style: TextStyle(fontSize: 14)),
                subtitle: const Text(
                  'あらゆる拡張子・クラウド/外部ストレージ対応',
                  style: TextStyle(fontSize: 11),
                ),
                onTap: () {
                  Navigator.of(sheetCtx).pop();
                  _runImport(ref.read(timelineControllerProvider.notifier).importFromSafFiles);
                },
              ),
              ListTile(
                leading: const Icon(Icons.folder_open_outlined, size: 20),
                title: const Text('フォルダを一括取り込み', style: TextStyle(fontSize: 14)),
                subtitle: const Text(
                  '数千ファイルを含むフォルダも安全に一括読込',
                  style: TextStyle(fontSize: 11),
                ),
                onTap: () {
                  Navigator.of(sheetCtx).pop();
                  _runImport(ref.read(timelineControllerProvider.notifier).importFromSafFolder);
                },
              ),
            ],
          ),
        ),
      ),
    );
  }

  /// Runs a picker import and reports failures (the picker or the import session
  /// can throw; unawaited, that error was silently recorded as an app crash).
  Future<void> _runImport(Future<int> Function() run) async {
    try {
      await run();
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.maybeOf(context)?.showSnackBar(
        const SnackBar(content: Text('ファイルを読み込めませんでした。もう一度お試しください')),
      );
    }
  }

  void _openClipPreview(MediaClip clip) {
    showMediaPreviewModal(
      context,
      clip: clip,
      onOpenDurationEdit: () => _openClipTrim(clip),
      onOpenFileInfo: () => _openFileInfoSheet(clip),
    );
  }

  void _openClipTrim(MediaClip clip) {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (_) => ClipTrimSheet(clipId: clip.id),
    );
  }

  Future<void> _openFileInfoSheet(MediaClip clip) async {
    final probed = await ref
            .read(timelineControllerProvider.notifier)
            .ensureMetadataProbed(clip.id) ??
        clip;
    if (!mounted) return;

    final ratioText = (probed.width > 0 && probed.height > 0)
        ? '${probed.width}×${probed.height} (${(probed.width / probed.height).toStringAsFixed(2)}:1)'
        : '取得不可';

    await showModalBottomSheet<void>(
      context: context,
      // Nine rows do not fit the default 9/16-height sheet (the last ones were cut off
      // even on a 360x640 phone): let it grow, and scroll when it still does not fit.
      isScrollControlled: true,
      useSafeArea: true,
      builder: (sheetCtx) => SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(18, 14, 18, 20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  const Icon(Icons.info_outline_rounded, size: 18),
                  const SizedBox(width: 8),
                  const Expanded(
                    child: Text(
                      'ファイル情報',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.close_rounded, size: 19),
                    onPressed: () {
                      if (ModalRoute.of(sheetCtx)?.isCurrent ?? false) {
                        Navigator.of(sheetCtx).pop();
                      }
                    },
                  ),
                ],
              ),
              const Divider(),
              const SizedBox(height: 6),
              _FileInfoRow('ファイル名', probed.displayName),
              _FileInfoRow('種別', probed.isVideo ? '動画' : '静止画像'),
              _FileInfoRow('MIME', probed.mimeType),
              _FileInfoRow('解像度・比率', ratioText),
              _FileInfoRow(
                'ファイル容量',
                probed.sizeBytes > 0 ? formatBytesCompact(probed.sizeBytes) : '—',
              ),
              _FileInfoRow(
                '出力長さ',
                TimelineMath.formatTicks(probed.effectiveTicks),
              ),
              if (probed.isVideo)
                _FileInfoRow(
                  '元の長さ',
                  probed.sourceDurationMs > 0
                      ? formatDurationMs(probed.sourceDurationMs)
                      : '—',
                ),
              _FileInfoRow(
                '音声 / HDR',
                '${probed.hasAudio ? '音声あり' : '無音'} / ${probed.isHdr ? 'HDR (10-bit)' : 'SDR'}',
              ),
              _FileInfoRow(
                '回転・向き',
                '${probed.rotationDegrees}° (EXIF ${probed.exifOrientation})',
                isLast: true,
              ),
            ],
          ),
        ),
      ),
    );
  }

  void _handleClipOverflowAction(MediaClip clip, ClipOverflowAction action) {
    final timeline = ref.read(timelineControllerProvider);
    final ctrl = ref.read(timelineControllerProvider.notifier);

    switch (action) {
      case ClipOverflowAction.fileInfo:
        _openFileInfoSheet(clip);
      case ClipOverflowAction.duration:
        _openClipTrim(clip);
      case ClipOverflowAction.exportOnly:
        final isPartOfMultiSelect =
            timeline.selectedIds.contains(clip.id) && timeline.selectedIds.length > 1;
        final subset = isPartOfMultiSelect ? timeline.selectedClips : [clip];
        _confirmAndExportSubset(subset);
      case ClipOverflowAction.delete:
        ctrl.removeClip(clip.id);
    }
  }

  Future<void> _confirmAndExportSubset(List<MediaClip> subsetClips) async {
    if (subsetClips.isEmpty) return;
    final settings = ref.read(exportSettingsControllerProvider);
    final defaultPattern = subsetClips.length == 1
        ? '{first}_{date}_{time}'
        : settings.outputFilenamePattern;
    // The dialog owns its controller: disposing it right after `await showDialog` broke
    // the TextField that is still on screen during the dialog's exit animation.
    final confirmedPattern = await showDialog<String>(
      context: context,
      builder: (_) => _ExportNameDialog(
        title: subsetClips.length == 1
            ? 'この動画のみ書き出し'
            : '選択した ${subsetClips.length} 件のみ書き出し',
        initialPattern: defaultPattern,
        container: settings.format.container,
      ),
    );

    if (confirmedPattern == null || !mounted) return;
    await _triggerExport(
      subsetClips: subsetClips,
      overrideFilenamePattern: confirmedPattern.isEmpty ? null : confirmedPattern,
    );
  }

  void _openAutoSaveHistorySheet() {
    final saves = ref.read(timelineControllerProvider).availableAutoSaves;
    if (saves.isEmpty) {
      ScaffoldMessenger.maybeOf(context)?.showSnackBar(
        const SnackBar(content: Text('読み込める自動保存データはありません')),
      );
      return;
    }

    final timelineCtrl = ref.read(timelineControllerProvider.notifier);
    var sheetClosing = false;
    showModalBottomSheet<void>(
      context: context,
      builder: (sheetCtx) => SafeArea(
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 16),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Row(
                children: [
                  Icon(Icons.restore_rounded, size: 18),
                  SizedBox(width: 8),
                  Flexible(
                    child: Text(
                      '自動保存から途中再開',
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              const Divider(),
              Flexible(
                child: ListView.separated(
                  shrinkWrap: true,
                  itemCount: saves.length,
                  separatorBuilder: (_, _) => const Divider(height: 1),
                  itemBuilder: (_, idx) {
                    final s = saves[idx];
                    final safeEpoch = s.updatedAtMs.clamp(0, 8640000000000000);
                    final ts = DateFormat('yyyy/MM/dd HH:mm').format(
                      DateTime.fromMillisecondsSinceEpoch(safeEpoch),
                    );
                    return ListTile(
                      contentPadding: const EdgeInsets.symmetric(horizontal: 4),
                      title: Text(
                        '${s.clipCount}件 • ${formatDurationMs(s.totalDurationMs)}',
                        style: const TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      subtitle: Text(
                        '$ts • ${s.firstClipName}',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 11,
                          color: DaytoolColors.inkMuted,
                        ),
                      ),
                      trailing: IconButton(
                        tooltip: '自動保存を削除',
                        icon: const Icon(
                          Icons.delete_outline,
                          size: 18,
                          color: DaytoolColors.inkMuted,
                        ),
                        onPressed: () async {
                          if (sheetClosing) return;
                          sheetClosing = true;
                          try {
                            await timelineCtrl.deleteAutoSave(s.draftId);
                            if (sheetCtx.mounted &&
                                (ModalRoute.of(sheetCtx)?.isCurrent ?? false)) {
                              Navigator.of(sheetCtx).pop();
                            }
                          } finally {
                            sheetClosing = false;
                          }
                        },
                      ),
                      onTap: () async {
                        if (sheetClosing) return;
                        sheetClosing = true;
                        try {
                          if (sheetCtx.mounted &&
                              (ModalRoute.of(sheetCtx)?.isCurrent ?? false)) {
                            Navigator.of(sheetCtx).pop();
                          }
                          await _restoreAutoSave(s.draftId);
                        } finally {
                          sheetClosing = false;
                        }
                      },
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Future<void> _restoreAutoSave(String draftId) async {
    final ok = await ref
        .read(timelineControllerProvider.notifier)
        .restoreAutoSave(draftId);
    if (!mounted) return;
    if (ok) {
      HapticFeedback.lightImpact();
      ScaffoldMessenger.maybeOf(context)?.showSnackBar(
        const SnackBar(content: Text('自動保存から作業を復元しました')),
      );
    }
  }

  void _openPortraitSettingsSheet() {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetCtx) => SizedBox(
        height: MediaQuery.of(sheetCtx).size.height * 0.84,
        child: Column(
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 12, 8, 6),
              child: Row(
                children: [
                  const Expanded(
                    child: Text(
                      '書き出し設定',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.close_rounded, size: 20),
                    onPressed: () {
                      if (ModalRoute.of(sheetCtx)?.isCurrent ?? false) {
                        Navigator.of(sheetCtx).pop();
                      }
                    },
                  ),
                ],
              ),
            ),
            const Divider(),
            const Expanded(child: ExportSettingsPanel()),
          ],
        ),
      ),
    );
  }

  Future<void> _openBatchDurationDialog() async {
    final timeline = ref.read(timelineControllerProvider);
    final timelineCtrl = ref.read(timelineControllerProvider.notifier);
    final hasSelection = timeline.selectedIds.isNotEmpty;
    var ticks = timeline.defaultImageTicks;
    var applying = false;

    await showDialog<void>(
      context: context,
      builder: (dlgCtx) => StatefulBuilder(
        builder: (context, setDlgState) => AlertDialog(
          // Landscape / large fonts: scroll instead of overflowing
          scrollable: true,
          title: Text(
            hasSelection
                ? '選択中 (${timeline.selectedIds.length}件) の尺を一括設定'
                : '全画像の表示時間を一括設定',
            style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
          ),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                TimelineMath.formatTicks(ticks),
                style: DaytoolTheme.monoNumeric.copyWith(fontSize: 22),
              ),
              const SizedBox(height: 10),
              // Wraps onto two lines where four buttons do not fit (they overflowed the
              // dialog on 360dp phones even at the default font size)
              Wrap(
                alignment: WrapAlignment.center,
                spacing: 6,
                runSpacing: 6,
                children: [
                  OutlinedButton(
                    onPressed: () => setDlgState(
                      () => ticks = (ticks - 20).clamp(kMinClipTicks, kMaxImageTicks),
                    ),
                    child: const Text('-1.0s'),
                  ),
                  OutlinedButton(
                    onPressed: () => setDlgState(
                      () => ticks = (ticks - 1).clamp(kMinClipTicks, kMaxImageTicks),
                    ),
                    child: const Text('-0.05s'),
                  ),
                  OutlinedButton(
                    onPressed: () => setDlgState(
                      () => ticks = (ticks + 1).clamp(kMinClipTicks, kMaxImageTicks),
                    ),
                    child: const Text('+0.05s'),
                  ),
                  OutlinedButton(
                    onPressed: () => setDlgState(
                      () => ticks = (ticks + 20).clamp(kMinClipTicks, kMaxImageTicks),
                    ),
                    child: const Text('+1.0s'),
                  ),
                ],
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () {
                if (ModalRoute.of(dlgCtx)?.isCurrent ?? false) {
                  Navigator.of(dlgCtx).pop();
                }
              },
              child: const Text('キャンセル'),
            ),
            FilledButton(
              onPressed: () async {
                if (applying) return;
                applying = true;
                try {
                  if (hasSelection) {
                    timelineCtrl.applyDurationTicksToSelected(ticks);
                  } else {
                    await timelineCtrl.applyDurationTicksToAllImages(ticks);
                  }
                  if (dlgCtx.mounted &&
                      (ModalRoute.of(dlgCtx)?.isCurrent ?? false)) {
                    Navigator.of(dlgCtx).pop();
                  }
                } finally {
                  applying = false;
                }
              },
              child: const Text('適用'),
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _triggerExport({
    List<MediaClip>? subsetClips,
    String? overrideFilenamePattern,
  }) async {
    final result = await ref.read(exportJobControllerProvider.notifier).startExport(
          subsetClips: subsetClips,
          overrideFilenamePattern: overrideFilenamePattern,
        );
    if (!mounted || result == null) return;

    if (result.status == 'success') {
      final actualStr = result.actualSizeBytes != null
          ? formatBytesCompact(result.actualSizeBytes!)
          : '—';
      final predStr = formatBytesCompact(result.predictedSizeBytes);
      ScaffoldMessenger.maybeOf(context)?.showSnackBar(
        SnackBar(
          duration: const Duration(seconds: 5),
          content: Text(
            '保存完了: ${result.savedVideo?.relativePath ?? ''}\n予測 $predStr / 実測 $actualStr',
          ),
        ),
      );
    } else if (result.status == 'cancelled') {
      ScaffoldMessenger.maybeOf(context)?.showSnackBar(
        const SnackBar(content: Text('書き出しをキャンセルし、一時ファイルを削除しました')),
      );
    } else {
      ScaffoldMessenger.maybeOf(context)?.showSnackBar(
        SnackBar(
          content: Text('書き出し失敗: ${result.errorMessage ?? '不明なエラー'}'),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final timeline = ref.watch(timelineControllerProvider);
    final job = ref.watch(exportJobControllerProvider);
    final isLandscape = MediaQuery.of(context).orientation == Orientation.landscape;
    final hasSelection = timeline.selectedIds.isNotEmpty;
    final showBlockingOverlay = job.running && !job.minimizedToBackground;
    final hasOverflowItems =
        timeline.clips.isNotEmpty || timeline.availableAutoSaves.isNotEmpty;
    final reducedMotion = DaytoolMotion.reduceMotion(context);

    return PopScope(
      canPop: !hasSelection && !showBlockingOverlay,
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) return;
        if (showBlockingOverlay) {
          // Minimize export overlay to background instead of blocking user
          ref.read(exportJobControllerProvider.notifier).minimizeToBackground();
          return;
        }
        if (hasSelection) {
          // Android back button clears active clip selection first
          HapticFeedback.selectionClick();
          ref.read(timelineControllerProvider.notifier).clearSelection();
        }
      },
      child: Stack(
        children: [
          GestureDetector(
            behavior: HitTestBehavior.translucent,
            onTap: hasSelection
                ? () => ref.read(timelineControllerProvider.notifier).clearSelection()
                : null,
            child: Scaffold(
              backgroundColor: DaytoolColors.background,
              appBar: AppBar(
                title: AnimatedSwitcher(
                  duration: reducedMotion ? Duration.zero : DaytoolMotion.fast,
                  child: Text(
                    hasSelection
                        ? '${timeline.selectedIds.length}件を選択中'
                        : 'メディア連結',
                    key: ValueKey<String>(
                      hasSelection ? 'sel_${timeline.selectedIds.length}' : 'title',
                    ),
                  ),
                ),
                actions: [
                  // Undo / Redo arrow buttons always directly accessible
                  IconButton(
                    key: const ValueKey('undo_btn'),
                    tooltip: '一個前に戻す',
                    icon: const Icon(Icons.undo_rounded, size: 19),
                    onPressed: timeline.canUndo
                        ? () {
                            HapticFeedback.selectionClick();
                            ref.read(timelineControllerProvider.notifier).undo();
                          }
                        : null,
                  ),
                  IconButton(
                    key: const ValueKey('redo_btn'),
                    tooltip: '一個後に戻す',
                    icon: const Icon(Icons.redo_rounded, size: 19),
                    onPressed: timeline.canRedo
                        ? () {
                            HapticFeedback.selectionClick();
                            ref.read(timelineControllerProvider.notifier).redo();
                          }
                        : null,
                  ),
                  if (hasSelection) ...[
                    IconButton(
                      tooltip: '選択中の長さを一括変更',
                      icon: const Icon(Icons.timer_outlined, size: 19),
                      onPressed: _openBatchDurationDialog,
                    ),
                    IconButton(
                      tooltip: '選択した動画のみ書き出し',
                      icon: const Icon(Icons.movie_filter_outlined, size: 19),
                      onPressed: job.running
                          ? null
                          : () => _confirmAndExportSubset(timeline.selectedClips),
                    ),
                    IconButton(
                      tooltip: '選択中を削除',
                      icon: const Icon(
                        Icons.delete_outline,
                        size: 19,
                        color: DaytoolColors.danger,
                      ),
                      onPressed: () =>
                          ref.read(timelineControllerProvider.notifier).removeSelected(),
                    ),
                    IconButton(
                      tooltip: '選択解除',
                      icon: const Icon(Icons.close_rounded, size: 19),
                      onPressed: () =>
                          ref.read(timelineControllerProvider.notifier).clearSelection(),
                    ),
                  ] else ...[
                    IconButton(
                      tooltip: '素材を追加',
                      icon: const Icon(Icons.add_rounded, size: 22),
                      onPressed: timeline.importing ? null : _openImportMenu,
                    ),
                    PopupMenuButton<String>(
                      enabled: hasOverflowItems,
                      icon: const Icon(Icons.more_horiz_rounded, size: 20),
                      onSelected: (v) {
                        final ctrl = ref.read(timelineControllerProvider.notifier);
                        if (v == 'restore_autosave') _openAutoSaveHistorySheet();
                        if (v == 'batch_image_duration') _openBatchDurationDialog();
                        if (v == 'select_all') ctrl.selectAll();
                        if (v == 'clear_all') ctrl.clearAll();
                      },
                      itemBuilder: (_) => [
                        if (timeline.availableAutoSaves.isNotEmpty)
                          PopupMenuItem<String>(
                            value: 'restore_autosave',
                            child: Text(
                              '自動保存を読み込む (${timeline.availableAutoSaves.length})',
                            ),
                          ),
                        if (timeline.clips.isNotEmpty) ...[
                          const PopupMenuItem<String>(
                            value: 'batch_image_duration',
                            child: Text('全画像の尺を一括調整'),
                          ),
                          const PopupMenuItem<String>(
                            value: 'select_all',
                            child: Text('すべて選択'),
                          ),
                          const PopupMenuItem<String>(
                            value: 'clear_all',
                            child: Text('リストを空にする'),
                          ),
                        ],
                      ],
                    ),
                  ],
                ],
              ),
              body: SafeArea(
                child: Column(
                  children: [
                    // Minimized background export live banner
                    AnimatedSize(
                      duration:
                          reducedMotion ? Duration.zero : DaytoolMotion.standard,
                      curve: DaytoolMotion.snappy,
                      child: (job.running && job.minimizedToBackground)
                          ? InkWell(
                              onTap: () => ref
                                  .read(exportJobControllerProvider.notifier)
                                  .restoreOverlay(),
                              child: Container(
                                width: double.infinity,
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 14,
                                  vertical: 8,
                                ),
                                decoration: const BoxDecoration(
                                  color: DaytoolColors.surface,
                                  border: Border(
                                    bottom: BorderSide(
                                      color: DaytoolColors.border,
                                      width: 0.75,
                                    ),
                                  ),
                                ),
                                child: Row(
                                  children: [
                                    const SizedBox(
                                      width: 13,
                                      height: 13,
                                      child: CircularProgressIndicator(
                                        strokeWidth: 1.6,
                                        color: DaytoolColors.ink,
                                      ),
                                    ),
                                    const SizedBox(width: 8),
                                    const Text(
                                      '処理中',
                                      style: TextStyle(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                    const SizedBox(width: 10),
                                    Expanded(
                                      child: ExportKineticBar(
                                        progress: job.progress,
                                        height: 4,
                                      ),
                                    ),
                                    const SizedBox(width: 10),
                                    Text(
                                      '${job.bytePercent}%',
                                      style: DaytoolTheme.monoNumeric.copyWith(
                                        fontSize: 11.5,
                                        fontWeight: FontWeight.w700,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            )
                          : const SizedBox.shrink(),
                    ),
                    if (timeline.importing && timeline.importMessage != null)
                      Container(
                        width: double.infinity,
                        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
                        color: DaytoolColors.surface,
                        child: Row(
                          children: [
                            const SizedBox(
                              width: 14,
                              height: 14,
                              child: CircularProgressIndicator(strokeWidth: 1.5),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                timeline.importMessage!,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(fontSize: 12),
                              ),
                            ),
                          ],
                        ),
                      ),
                    Expanded(
                      child: isLandscape
                          ? _buildLandscapeBody()
                          : _buildPortraitBody(),
                    ),
                  ],
                ),
              ),
            ),
          ),
          if (showBlockingOverlay)
            Positioned.fill(
              child: ExportProgressOverlay(
                progress: job.progress,
                processedBytes: job.processedBytes,
                totalEstimatedBytes: job.totalEstimatedBytes,
                estimatedRemainingSec: job.estimatedRemainingSec,
                cancelling: job.cancelling,
                onMinimizeToBackground: () => ref
                    .read(exportJobControllerProvider.notifier)
                    .minimizeToBackground(),
                onCancel: () =>
                    ref.read(exportJobControllerProvider.notifier).cancelExport(),
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildPortraitBody() {
    return Column(
      children: [
        Expanded(
          child: VirtualTimelineList(
            onTapClipPreview: _openClipPreview,
            onClipAction: _handleClipOverflowAction,
            onRestoreAutoSave: _restoreAutoSave,
            onOpenAutoSaveHistory: _openAutoSaveHistorySheet,
          ),
        ),
        _HeightBoundedBar(
          child: _CompactSummaryBar(
            isLandscape: false,
            onOpenSettings: _openPortraitSettingsSheet,
            onOpenImport: _openImportMenu,
            onExport: () => _triggerExport(),
          ),
        ),
      ],
    );
  }

  Widget _buildLandscapeBody() {
    return Row(
      children: [
        Expanded(
          flex: 6,
          child: Column(
            children: [
              Expanded(
                child: VirtualTimelineList(
                  onTapClipPreview: _openClipPreview,
                  onClipAction: _handleClipOverflowAction,
                  onRestoreAutoSave: _restoreAutoSave,
                  onOpenAutoSaveHistory: _openAutoSaveHistorySheet,
                ),
              ),
              _HeightBoundedBar(
                child: _CompactSummaryBar(
                  isLandscape: true,
                  onOpenSettings: () => setState(() => _landscapeRightTab = 0),
                  onOpenImport: _openImportMenu,
                  onExport: () => _triggerExport(),
                ),
              ),
            ],
          ),
        ),
        const VerticalDivider(width: 1),
        Expanded(
          flex: 4,
          child: Column(
            children: [
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                child: SegmentedButton<int>(
                  showSelectedIcon: false,
                  style: ButtonStyle(
                    visualDensity: VisualDensity.compact,
                    textStyle: WidgetStateProperty.all(const TextStyle(fontSize: 11)),
                  ),
                  segments: const [
                    ButtonSegment(
                      value: 0,
                      icon: Icon(Icons.tune_rounded, size: 15),
                      label: Text('設定'),
                    ),
                    ButtonSegment(
                      value: 1,
                      icon: Icon(Icons.history_rounded, size: 15),
                      label: Text('履歴'),
                    ),
                    ButtonSegment(
                      value: 2,
                      icon: Icon(Icons.memory_rounded, size: 15),
                      label: Text('端末'),
                    ),
                  ],
                  selected: {_landscapeRightTab},
                  onSelectionChanged: (sel) {
                    if (sel.isEmpty) return;
                    setState(() => _landscapeRightTab = sel.first);
                  },
                ),
              ),
              const Divider(),
              Expanded(
                child: switch (_landscapeRightTab) {
                  0 => const ExportSettingsPanel(),
                  1 => const ExportLogsScreen(embedded: true),
                  _ => const DeviceInfoScreen(embedded: true),
                },
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _FileInfoRow extends StatelessWidget {
  const _FileInfoRow(this.label, this.value, {this.isLast = false});

  final String label;
  final String value;
  final bool isLast;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(vertical: 7),
      decoration: isLast
          ? null
          : const BoxDecoration(
              border: Border(
                bottom: BorderSide(color: DaytoolColors.border, width: 0.6),
              ),
            ),
      child: Row(
        children: [
          SizedBox(
            width: 96,
            child: Text(
              label,
              style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkMuted),
            ),
          ),
          Expanded(
            child: Text(
              value,
              textAlign: TextAlign.right,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5),
            ),
          ),
        ],
      ),
    );
  }
}

/// Keeps the summary bar, and with it the export button, on screen with very large
/// system fonts (a landscape phone at 200% pushed it below the screen edge): it takes
/// at most 60% of the screen height and scrolls inside that.
class _HeightBoundedBar extends StatelessWidget {
  const _HeightBoundedBar({required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) {
    final h = MediaQuery.sizeOf(context).height;
    final safeH = h.isFinite && h > 0 ? h : 640.0;
    return ConstrainedBox(
      constraints: BoxConstraints(maxHeight: math.max(80.0, safeH * 0.6)),
      child: SingleChildScrollView(child: child),
    );
  }
}

class _CompactSummaryBar extends ConsumerWidget {
  const _CompactSummaryBar({
    required this.isLandscape,
    required this.onOpenSettings,
    required this.onOpenImport,
    required this.onExport,
  });

  final bool isLandscape;
  final VoidCallback onOpenSettings;
  final VoidCallback onOpenImport;
  final VoidCallback onExport;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final clipCount = ref.watch(timelineControllerProvider.select((s) => s.clips.length));
    final plan = ref.watch(timelinePlanProvider);
    final dims = ref.watch(resolvedOutputDimensionsProvider);
    final settings = ref.watch(exportSettingsControllerProvider);
    final predicted = ref.watch(predictedFileSizeProvider);
    final isRunning = ref.watch(exportJobControllerProvider.select((s) => s.running));

    // A dense control bar: past 1.5x its text squeezed the export button off screen
    return MediaQuery.withClampedTextScaling(
      maxScaleFactor: 1.5,
      child: Container(
      padding: const EdgeInsets.fromLTRB(12, 8, 12, 10),
      decoration: const BoxDecoration(
        color: DaytoolColors.background,
        border: Border(top: BorderSide(color: DaytoolColors.border, width: 0.75)),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          // The summary moves to its own line instead of being squeezed into a sliver
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            spacing: 8,
            runSpacing: 2,
            children: [
              Text(
                '$clipCount件 • ${formatDurationMs(plan.totalNominalDurationMs)}',
                style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11),
              ),
              AnimatedMetricText(
                '${dims.width}×${dims.height} ${settings.fps}fps • 約${formatBytesCompact(predicted.totalBytes)}',
                textAlign: TextAlign.right,
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 11,
                  color: DaytoolColors.inkSecondary,
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              OutlinedButton.icon(
                onPressed: isRunning ? null : onOpenImport,
                icon: const Icon(Icons.add_rounded, size: 17),
                label: const Text('追加', maxLines: 1, overflow: TextOverflow.ellipsis),
              ),
              const SizedBox(width: 8),
              if (!isLandscape) ...[
                OutlinedButton.icon(
                  onPressed: isRunning ? null : onOpenSettings,
                  icon: const Icon(Icons.tune_rounded, size: 16),
                  label: const Text('設定', maxLines: 1, overflow: TextOverflow.ellipsis),
                ),
                const SizedBox(width: 8),
              ],
              Expanded(
                child: FilledButton(
                  onPressed: (clipCount == 0 || isRunning) ? null : onExport,
                  child: const Text('書き出し', maxLines: 1, overflow: TextOverflow.ellipsis),
                ),
              ),
            ],
          ),
        ],
      ),
      ),
    );
  }
}

class _ExportNameDialog extends StatefulWidget {
  const _ExportNameDialog({
    required this.title,
    required this.initialPattern,
    required this.container,
  });

  final String title;
  final String initialPattern;
  final String container;

  @override
  State<_ExportNameDialog> createState() => _ExportNameDialogState();
}

class _ExportNameDialogState extends State<_ExportNameDialog> {
  late final TextEditingController _nameCtrl =
      TextEditingController(text: widget.initialPattern);

  @override
  void dispose() {
    _nameCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      // The keyboard leaves little height in landscape: scroll instead of overflowing
      scrollable: true,
      title: Text(
        widget.title,
        style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
      ),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const Text(
            '書き出しファイル名を指定できます（空欄で自動命名）',
            style: TextStyle(fontSize: 12, color: DaytoolColors.inkSecondary),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _nameCtrl,
            style: DaytoolTheme.monoNumeric.copyWith(fontSize: 12),
            inputFormatters: [
              LengthLimitingTextInputFormatter(ExportSettings.maxFilenamePatternLength),
            ],
            decoration: InputDecoration(
              labelText: 'ファイル名',
              suffixText: '.${widget.container}',
            ),
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('キャンセル'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(_nameCtrl.text.trim()),
          child: const Text('書き出し開始'),
        ),
      ],
    );
  }
}
