import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/platform/media_picker_channel.dart';
import '../../../core/theme/daytool_theme.dart';
import '../../device_info/device_info_screen.dart';
import '../../export_logs/export_logs_screen.dart';
import '../domain/media_clip.dart';
import '../domain/timeline_math.dart';
import '../state/export_job_controller.dart';
import '../state/export_settings_controller.dart';
import '../state/timeline_controller.dart';
import 'widgets/clip_trim_sheet.dart';
import 'widgets/export_progress_overlay.dart';
import 'widgets/export_settings_panel.dart';
import 'widgets/mediastore_picker_sheet.dart';
import 'widgets/virtual_timeline_list.dart';

class MediaConcatScreen extends ConsumerStatefulWidget {
  const MediaConcatScreen({super.key});

  @override
  ConsumerState<MediaConcatScreen> createState() => _MediaConcatScreenState();
}

class _MediaConcatScreenState extends ConsumerState<MediaConcatScreen> {
  int _landscapeRightTab = 0; // 0: Settings, 1: Logs, 2: Device

  Future<void> _openMediaStorePicker() async {
    final picked = await showModalBottomSheet<List<NativeMediaItem>>(
      context: context,
      isScrollControlled: true,
      builder: (_) => const MediaStorePickerSheet(),
    );
    if (picked != null && picked.isNotEmpty) {
      ref.read(timelineControllerProvider.notifier).appendNativeItems(picked);
    }
  }

  void _openImportMenu() {
    showModalBottomSheet<void>(
      context: context,
      builder: (sheetCtx) => SafeArea(
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 12),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              ListTile(
                leading: const Icon(Icons.photo_library_outlined, size: 20),
                title: const Text('端末メディア一覧から選択', style: TextStyle(fontSize: 14)),
                subtitle: const Text(
                  'アルバム別・範囲選択・数千件ページング対応',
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
                  ref.read(timelineControllerProvider.notifier).importFromSafFiles();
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
                  ref.read(timelineControllerProvider.notifier).importFromSafFolder();
                },
              ),
            ],
          ),
        ),
      ),
    );
  }

  void _openClipTrim(MediaClip clip) {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (_) => ClipTrimSheet(clipId: clip.id),
    );
  }

  void _openPortraitSettingsSheet() {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (_) => SizedBox(
        height: MediaQuery.of(context).size.height * 0.82,
        child: Column(
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 12, 8, 6),
              child: Row(
                children: [
                  const Text(
                    '書き出し設定',
                    style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
                  ),
                  const Spacer(),
                  IconButton(
                    icon: const Icon(Icons.close_rounded, size: 20),
                    onPressed: () => Navigator.of(context).pop(),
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
    final hasSelection = timeline.selectedIds.isNotEmpty;
    var ticks = timeline.defaultImageTicks;

    await showDialog<void>(
      context: context,
      builder: (dlgCtx) => StatefulBuilder(
        builder: (context, setDlgState) => AlertDialog(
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
              Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  OutlinedButton(
                    onPressed: () => setDlgState(
                      () => ticks = (ticks - 20).clamp(kMinClipTicks, kMaxImageTicks),
                    ),
                    child: const Text('-1.0s'),
                  ),
                  const SizedBox(width: 6),
                  OutlinedButton(
                    onPressed: () => setDlgState(
                      () => ticks = (ticks - 1).clamp(kMinClipTicks, kMaxImageTicks),
                    ),
                    child: const Text('-0.05s'),
                  ),
                  const SizedBox(width: 6),
                  OutlinedButton(
                    onPressed: () => setDlgState(
                      () => ticks = (ticks + 1).clamp(kMinClipTicks, kMaxImageTicks),
                    ),
                    child: const Text('+0.05s'),
                  ),
                  const SizedBox(width: 6),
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
              onPressed: () => Navigator.of(dlgCtx).pop(),
              child: const Text('キャンセル'),
            ),
            FilledButton(
              onPressed: () async {
                final ctrl = ref.read(timelineControllerProvider.notifier);
                if (hasSelection) {
                  ctrl.applyDurationTicksToSelected(ticks);
                } else {
                  await ctrl.applyDurationTicksToAllImages(ticks);
                }
                if (dlgCtx.mounted) Navigator.of(dlgCtx).pop();
              },
              child: const Text('適用'),
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _triggerExport() async {
    final result = await ref.read(exportJobControllerProvider.notifier).startExport();
    if (!mounted || result == null) return;

    if (result.status == 'success') {
      final actualStr = result.actualSizeBytes != null
          ? formatBytesCompact(result.actualSizeBytes!)
          : '—';
      final predStr = formatBytesCompact(result.predictedSizeBytes);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          duration: const Duration(seconds: 5),
          content: Text(
            '保存完了: ${result.savedVideo?.relativePath ?? ''}\n予測 $predStr / 実測 $actualStr',
          ),
        ),
      );
    } else if (result.status == 'cancelled') {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('書き出しをキャンセルし、一時ファイルを削除しました')),
      );
    } else {
      ScaffoldMessenger.of(context).showSnackBar(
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

    return Stack(
      children: [
        Scaffold(
          backgroundColor: DaytoolColors.background,
          appBar: AppBar(
            title: Text(
              hasSelection
                  ? '${timeline.selectedIds.length}件を選択中'
                  : 'メディア連結',
            ),
            actions: [
              if (hasSelection) ...[
                IconButton(
                  tooltip: '選択中の尺を一括変更',
                  icon: const Icon(Icons.timer_outlined, size: 20),
                  onPressed: _openBatchDurationDialog,
                ),
                IconButton(
                  tooltip: '選択中を削除',
                  icon: const Icon(Icons.delete_outline, size: 20, color: DaytoolColors.danger),
                  onPressed: () =>
                      ref.read(timelineControllerProvider.notifier).removeSelected(),
                ),
                IconButton(
                  tooltip: '選択解除',
                  icon: const Icon(Icons.close_rounded, size: 20),
                  onPressed: () =>
                      ref.read(timelineControllerProvider.notifier).clearSelection(),
                ),
              ] else ...[
                if (timeline.clips.isNotEmpty)
                  IconButton(
                    tooltip: '全画像の尺を一括調整',
                    icon: const Icon(Icons.timer_outlined, size: 20),
                    onPressed: _openBatchDurationDialog,
                  ),
                IconButton(
                  tooltip: '素材を追加',
                  icon: const Icon(Icons.add_rounded, size: 22),
                  onPressed: timeline.importing ? null : _openImportMenu,
                ),
                if (timeline.clips.isNotEmpty)
                  PopupMenuButton<String>(
                    icon: const Icon(Icons.more_horiz_rounded, size: 20),
                    onSelected: (v) {
                      final ctrl = ref.read(timelineControllerProvider.notifier);
                      if (v == 'select_all') ctrl.selectAll();
                      if (v == 'clear_all') ctrl.clearAll();
                    },
                    itemBuilder: (_) => const [
                      PopupMenuItem(value: 'select_all', child: Text('すべて選択')),
                      PopupMenuItem(value: 'clear_all', child: Text('リストを空にする')),
                    ],
                  ),
              ],
            ],
          ),
          body: SafeArea(
            child: Column(
              children: [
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
                        Text(
                          timeline.importMessage!,
                          style: const TextStyle(fontSize: 12),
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
        if (job.running)
          Positioned.fill(
            child: ExportProgressOverlay(
              progress: job.progress,
              phaseLabel: job.phaseLabel,
              detailLabel: job.detailLabel,
              elapsedSeconds: job.elapsedSeconds,
              encoderLabel: job.encoderLabel,
              cancelling: job.cancelling,
              onCancel: () =>
                  ref.read(exportJobControllerProvider.notifier).cancelExport(),
            ),
          ),
      ],
    );
  }

  Widget _buildPortraitBody() {
    return Column(
      children: [
        Expanded(
          child: VirtualTimelineList(onTapClipEdit: _openClipTrim),
        ),
        _CompactSummaryBar(
          isLandscape: false,
          onOpenSettings: _openPortraitSettingsSheet,
          onOpenImport: _openImportMenu,
          onExport: _triggerExport,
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
                child: VirtualTimelineList(onTapClipEdit: _openClipTrim),
              ),
              _CompactSummaryBar(
                isLandscape: true,
                onOpenSettings: () => setState(() => _landscapeRightTab = 0),
                onOpenImport: _openImportMenu,
                onExport: _triggerExport,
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
                  onSelectionChanged: (sel) =>
                      setState(() => _landscapeRightTab = sel.first),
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

    return Container(
      padding: const EdgeInsets.fromLTRB(12, 8, 12, 10),
      decoration: const BoxDecoration(
        color: DaytoolColors.background,
        border: Border(top: BorderSide(color: DaytoolColors.border, width: 0.75)),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Row(
            children: [
              Text(
                '$clipCount件 • ${formatDurationMs(plan.totalNominalDurationMs)}',
                style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  '${dims.width}×${dims.height} ${settings.fps}fps • 約${formatBytesCompact(predicted.totalBytes)}',
                  textAlign: TextAlign.right,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: DaytoolTheme.monoNumeric.copyWith(
                    fontSize: 11,
                    color: DaytoolColors.inkSecondary,
                  ),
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
                label: const Text('追加'),
              ),
              const SizedBox(width: 8),
              if (!isLandscape) ...[
                OutlinedButton.icon(
                  onPressed: isRunning ? null : onOpenSettings,
                  icon: const Icon(Icons.tune_rounded, size: 16),
                  label: const Text('設定'),
                ),
                const SizedBox(width: 8),
              ],
              Expanded(
                child: FilledButton(
                  onPressed: (clipCount == 0 || isRunning) ? null : onExport,
                  child: const Text('書き出し'),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
