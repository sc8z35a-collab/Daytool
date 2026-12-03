import 'dart:collection';

import 'package:flutter/gestures.dart';
import 'package:flutter/rendering.dart' show OverflowBoxFit;
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/motion/daytool_motion.dart';
import '../../../../core/providers.dart';
import '../../../../core/theme/daytool_theme.dart';
import '../../../export_logs/export_logs_screen.dart';
import '../../domain/media_clip.dart';
import '../../domain/timeline_math.dart';
import '../../state/timeline_controller.dart';

enum ClipOverflowAction {
  fileInfo,
  duration,
  exportOnly,
  delete,
}

/// Fast-response (150ms) reorder drag listener enabling immediate press-to-reorder on the clip card
/// while keeping normal vertical scroll and quick tap-to-watch completely conflict-free.
class _FastReorderDragStartListener extends ReorderableDragStartListener {
  const _FastReorderDragStartListener({
    required super.child,
    required super.index,
  });

  @override
  MultiDragGestureRecognizer createRecognizer() {
    return DelayedMultiDragGestureRecognizer(
      delay: const Duration(milliseconds: 150),
      debugOwner: this,
    );
  }
}

/// Bounded in-memory thumbnail cache on Dart side to complement native LRU cache.
class _DartThumbCache {
  static const int _maxEntries = 180;
  static const int _maxTotalBytes = 24 * 1024 * 1024;
  final LinkedHashMap<String, Uint8List> _map = LinkedHashMap();
  int _totalBytes = 0;

  Uint8List? get(String key) {
    final val = _map.remove(key);
    if (val != null) {
      _map[key] = val;
    }
    return val;
  }

  void put(String key, Uint8List bytes) {
    if (bytes.isEmpty || bytes.length > _maxTotalBytes) return;
    final prev = _map.remove(key);
    if (prev != null) {
      _totalBytes -= prev.length;
    }
    _map[key] = bytes;
    _totalBytes += bytes.length;
    while (_map.length > _maxEntries || _totalBytes > _maxTotalBytes) {
      final oldestKey = _map.keys.first;
      final evicted = _map.remove(oldestKey);
      if (evicted != null) {
        _totalBytes -= evicted.length;
      }
    }
  }
}

final _thumbCache = _DartThumbCache();

class VirtualTimelineList extends ConsumerWidget {
  const VirtualTimelineList({
    super.key,
    required this.onTapClipPreview,
    required this.onClipAction,
    this.onRestoreAutoSave,
    this.onOpenAutoSaveHistory,
  });

  final void Function(MediaClip clip) onTapClipPreview;
  final void Function(MediaClip clip, ClipOverflowAction action) onClipAction;
  final void Function(String draftId)? onRestoreAutoSave;
  final VoidCallback? onOpenAutoSaveHistory;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final clips = ref.watch(timelineControllerProvider.select((s) => s.clips));
    final latestAutoSave =
        ref.watch(timelineControllerProvider.select((s) => s.latestAutoSave));
    final autoSaveCount = ref.watch(
      timelineControllerProvider.select((s) => s.availableAutoSaves.length),
    );
    final hasSelection =
        ref.watch(timelineControllerProvider.select((s) => s.selectedIds.isNotEmpty));

    if (clips.isEmpty) {
      return GestureDetector(
        behavior: HitTestBehavior.translucent,
        onTap: () => ref.read(timelineControllerProvider.notifier).clearSelection(),
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const StaggeredEntrance(
                  index: 0,
                  child: Icon(
                    Icons.add_photo_alternate_outlined,
                    size: 38,
                    color: DaytoolColors.inkMuted,
                  ),
                ),
                const SizedBox(height: 12),
                const StaggeredEntrance(
                  index: 1,
                  child: Text(
                    '素材を追加してください',
                    style: TextStyle(
                      fontSize: 14,
                      fontWeight: FontWeight.w600,
                      color: DaytoolColors.ink,
                    ),
                  ),
                ),
                const SizedBox(height: 5),
                const StaggeredEntrance(
                  index: 2,
                  child: Text(
                    'タップで視聴・少し長押しですぐ順番変更・左枠タップで複数選択',
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      fontSize: 11.5,
                      color: DaytoolColors.inkMuted,
                    ),
                  ),
                ),
                if (latestAutoSave != null && onRestoreAutoSave != null) ...[
                  const SizedBox(height: 22),
                  StaggeredEntrance(
                    index: 3,
                    child: _AutoSaveResumeCard(
                      summary: latestAutoSave,
                      totalHistoryCount: autoSaveCount,
                      onResume: () => onRestoreAutoSave!(latestAutoSave.draftId),
                      onOpenHistory: onOpenAutoSaveHistory,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      );
    }

    return GestureDetector(
      behavior: HitTestBehavior.translucent,
      onTap: hasSelection
          ? () => ref.read(timelineControllerProvider.notifier).clearSelection()
          : null,
      // Rows have a fixed height (itemExtent keeps thousands of clips smooth), so their
      // text cannot grow without limit: past 1.4x the row content no longer fits.
      child: MediaQuery.withClampedTextScaling(
        maxScaleFactor: 1.4,
        child: _buildList(ref, clips),
      ),
    );
  }

  Widget _buildList(WidgetRef ref, List<MediaClip> clips) {
    return ReorderableListView.builder(
      padding: const EdgeInsets.fromLTRB(12, 8, 12, 72),
      itemExtent: 78,
      buildDefaultDragHandles: false,
      itemCount: clips.length,
      onReorderStart: (_) => HapticFeedback.mediumImpact(),
      onReorderItem: (oldIndex, newIndex) {
        ref.read(timelineControllerProvider.notifier).reorderItem(oldIndex, newIndex);
      },
      proxyDecorator: (child, index, animation) {
        return AnimatedBuilder(
          animation: animation,
          builder: (context, innerChild) {
            final t = Curves.easeOutCubic.transform(animation.value);
            final scale = 1.0 + 0.025 * t;
            return Transform.scale(
              scale: scale,
              child: Material(
                color: DaytoolColors.background,
                elevation: 1.5 + 5.5 * t,
                shadowColor: DaytoolColors.ink.withValues(alpha: 0.22),
                borderRadius: BorderRadius.circular(10),
                child: innerChild,
              ),
            );
          },
          child: child,
        );
      },
      itemBuilder: (context, index) {
        final clip = clips[index];
        return RepaintBoundary(
          key: ValueKey(clip.id),
          child: Padding(
            padding: const EdgeInsets.only(bottom: 6),
            child: _TimelineClipRow(
              index: index,
              clip: clip,
              onTapPreview: () => onTapClipPreview(clip),
              onAction: (action) => onClipAction(clip, action),
            ),
          ),
        );
      },
    );
  }
}

class _AutoSaveResumeCard extends StatelessWidget {
  const _AutoSaveResumeCard({
    required this.summary,
    required this.totalHistoryCount,
    required this.onResume,
    this.onOpenHistory,
  });

  final AutoSaveSummary summary;
  final int totalHistoryCount;
  final VoidCallback onResume;
  final VoidCallback? onOpenHistory;

  @override
  Widget build(BuildContext context) {
    final safeEpoch = summary.updatedAtMs.clamp(0, 8640000000000000);
    final ts = DateFormat('MM/dd HH:mm').format(
      DateTime.fromMillisecondsSinceEpoch(safeEpoch),
    );
    return ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 360),
      child: Container(
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: DaytoolColors.surface,
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: DaytoolColors.borderStrong, width: 0.8),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                const Icon(Icons.restore_rounded, size: 16, color: DaytoolColors.ink),
                const SizedBox(width: 6),
                const Expanded(
                  child: Text(
                    '前回の自動保存があります',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w600,
                      color: DaytoolColors.ink,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Text(
                  ts,
                  style: DaytoolTheme.monoNumeric.copyWith(
                    fontSize: 10.5,
                    color: DaytoolColors.inkMuted,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              '${summary.clipCount}件 • ${formatDurationMs(summary.totalDurationMs)} • ${summary.firstClipName}',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: DaytoolTheme.monoNumeric.copyWith(
                fontSize: 11,
                color: DaytoolColors.inkSecondary,
              ),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: FilledButton.icon(
                    onPressed: onResume,
                    style: FilledButton.styleFrom(
                      minimumSize: const Size(0, 38),
                    ),
                    icon: const Icon(Icons.play_arrow_rounded, size: 16),
                    label: const Text(
                      '途中から再開',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(fontSize: 12),
                    ),
                  ),
                ),
                if (totalHistoryCount > 1 && onOpenHistory != null) ...[
                  const SizedBox(width: 8),
                  OutlinedButton(
                    onPressed: onOpenHistory,
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(0, 38),
                      padding: const EdgeInsets.symmetric(horizontal: 10),
                    ),
                    child: Text(
                      '履歴 ($totalHistoryCount)',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 11.5),
                    ),
                  ),
                ],
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _TimelineClipRow extends ConsumerWidget {
  const _TimelineClipRow({
    required this.index,
    required this.clip,
    required this.onTapPreview,
    required this.onAction,
  });

  final int index;
  final MediaClip clip;
  final VoidCallback onTapPreview;
  final void Function(ClipOverflowAction action) onAction;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final isSelected = ref.watch(
      timelineControllerProvider.select((s) => s.selectedIds.contains(clip.id)),
    );
    final selectedCount = ref.watch(
      timelineControllerProvider.select((s) => s.selectedIds.length),
    );

    return AnimatedContainer(
      duration: DaytoolMotion.fast,
      curve: DaytoolMotion.snappy,
      height: 72,
      decoration: BoxDecoration(
        color: isSelected ? DaytoolColors.surfaceElevated : DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(
          color: isSelected ? DaytoolColors.ink : DaytoolColors.border,
          width: isSelected ? 1.3 : 0.75,
        ),
      ),
      child: Row(
        children: [
          // Left frame: dedicated tap target to toggle multi-selection mode
          GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTap: () {
              HapticFeedback.selectionClick();
              ref.read(timelineControllerProvider.notifier).toggleSelect(clip.id);
            },
            child: Container(
              key: ValueKey('select_frame_${clip.id}'),
              width: 34,
              height: double.infinity,
              decoration: BoxDecoration(
                color: isSelected
                    ? DaytoolColors.ink.withValues(alpha: 0.08)
                    : Colors.transparent,
                border: const Border(
                  right: BorderSide(color: DaytoolColors.border, width: 0.6),
                ),
                borderRadius: const BorderRadius.horizontal(
                  left: Radius.circular(9),
                ),
              ),
              alignment: Alignment.center,
              child: AnimatedContainer(
                duration: DaytoolMotion.fast,
                curve: DaytoolMotion.snappy,
                width: 18,
                height: 18,
                decoration: BoxDecoration(
                  color: isSelected ? DaytoolColors.ink : DaytoolColors.background,
                  borderRadius: BorderRadius.circular(5),
                  border: Border.all(
                    color: isSelected ? DaytoolColors.ink : DaytoolColors.borderStrong,
                    width: 1.1,
                  ),
                ),
                alignment: Alignment.center,
                child: isSelected
                    ? const Icon(
                        Icons.check_rounded,
                        size: 13,
                        color: DaytoolColors.background,
                      )
                    : null,
              ),
            ),
          ),

          // Main card body: tap -> watch video/preview; 150ms short press -> immediate drag reorder!
          Expanded(
            child: _FastReorderDragStartListener(
              index: index,
              child: InkWell(
                onTap: () {
                  HapticFeedback.selectionClick();
                  onTapPreview();
                },
                child: Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
                  child: Row(
                    children: [
                      // Thumbnail with subtle play badge for video
                      ClipRRect(
                        borderRadius: BorderRadius.circular(6),
                        child: SizedBox(
                          width: 52,
                          height: 52,
                          child: Stack(
                            fit: StackFit.expand,
                            children: [
                              AsyncClipThumbnail(
                                uri: clip.uri,
                                isVideo: clip.isVideo,
                                sizePx: 140,
                              ),
                              if (clip.isVideo)
                                Center(
                                  child: Container(
                                    width: 22,
                                    height: 22,
                                    decoration: BoxDecoration(
                                      color: DaytoolColors.ink.withValues(alpha: 0.58),
                                      shape: BoxShape.circle,
                                    ),
                                    child: const Icon(
                                      Icons.play_arrow_rounded,
                                      size: 14,
                                      color: DaytoolColors.background,
                                    ),
                                  ),
                                ),
                            ],
                          ),
                        ),
                      ),
                      const SizedBox(width: 9),
                      // Metadata column
                      Expanded(
                        child: Column(
                          mainAxisAlignment: MainAxisAlignment.center,
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            // One paragraph: it ellipsizes on narrow rows where the number
                            // and the name in separate boxes used to overflow.
                            Text.rich(
                              TextSpan(
                                children: [
                                  TextSpan(
                                    text: '${index + 1}. ',
                                    style: DaytoolTheme.monoNumeric.copyWith(
                                      fontSize: 11,
                                      color: DaytoolColors.inkMuted,
                                    ),
                                  ),
                                  TextSpan(text: clip.displayName),
                                ],
                              ),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 12.5,
                                fontWeight: FontWeight.w500,
                                color: DaytoolColors.ink,
                              ),
                            ),
                            const SizedBox(height: 4),
                            // On narrow rows (small phones, large fonts) the trailing details
                            // are cut off at the edge instead of overflowing the row.
                            ClipRect(
                              child: OverflowBox(
                                alignment: AlignmentDirectional.centerStart,
                                minWidth: 0,
                                maxWidth: double.infinity,
                                fit: OverflowBoxFit.deferToChild,
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    _TinyTag(clip.isVideo ? '動画' : '画像'),
                                    if (clip.isHdr) ...[
                                      const SizedBox(width: 4),
                                      const _TinyTag('HDR'),
                                    ],
                                    if (clip.isVideo && clip.hasAudio) ...[
                                      const SizedBox(width: 4),
                                      const Icon(
                                        Icons.volume_up_outlined,
                                        size: 12,
                                        color: DaytoolColors.inkSecondary,
                                      ),
                                    ],
                                    if (clip.width > 0 && clip.height > 0) ...[
                                      const SizedBox(width: 6),
                                      Text(
                                        '${clip.width}×${clip.height}',
                                        maxLines: 1,
                                        softWrap: false,
                                        style: DaytoolTheme.monoNumeric.copyWith(
                                          fontSize: 10,
                                          color: DaytoolColors.inkMuted,
                                        ),
                                      ),
                                    ],
                                  ],
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(width: 6),
                      // 0.05s duration badge
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 4),
                        decoration: BoxDecoration(
                          color: DaytoolColors.background,
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: DaytoolColors.border, width: 0.75),
                        ),
                        child: Text(
                          TimelineMath.formatTicks(clip.effectiveTicks),
                          style: DaytoolTheme.monoNumeric.copyWith(fontSize: 10.5),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),

          // Clip overflow `...` menu (File Info, Duration, Export Selected Only, Delete)
          PopupMenuButton<ClipOverflowAction>(
            key: ValueKey('clip_menu_${clip.id}'),
            tooltip: '動画アクション',
            padding: EdgeInsets.zero,
            icon: const Icon(
              Icons.more_horiz_rounded,
              size: 19,
              color: DaytoolColors.inkSecondary,
            ),
            onSelected: onAction,
            itemBuilder: (_) => [
              const PopupMenuItem<ClipOverflowAction>(
                value: ClipOverflowAction.fileInfo,
                child: Row(
                  children: [
                    Icon(Icons.info_outline_rounded, size: 17),
                    SizedBox(width: 10),
                    Flexible(child: Text('ファイル情報', style: TextStyle(fontSize: 13))),
                  ],
                ),
              ),
              const PopupMenuItem<ClipOverflowAction>(
                value: ClipOverflowAction.duration,
                child: Row(
                  children: [
                    Icon(Icons.timer_outlined, size: 17),
                    SizedBox(width: 10),
                    Flexible(child: Text('動画の長さ', style: TextStyle(fontSize: 13))),
                  ],
                ),
              ),
              PopupMenuItem<ClipOverflowAction>(
                value: ClipOverflowAction.exportOnly,
                child: Row(
                  children: [
                    const Icon(Icons.movie_filter_outlined, size: 17),
                    const SizedBox(width: 10),
                    Flexible(
                      child: Text(
                        (isSelected && selectedCount > 1)
                            ? '選択した動画のみ書き出し ($selectedCount件)'
                            : '選択した動画のみ書き出し',
                        style: const TextStyle(fontSize: 13),
                      ),
                    ),
                  ],
                ),
              ),
              const PopupMenuDivider(),
              const PopupMenuItem<ClipOverflowAction>(
                value: ClipOverflowAction.delete,
                child: Row(
                  children: [
                    Icon(Icons.delete_outline, size: 17, color: DaytoolColors.danger),
                    SizedBox(width: 10),
                    Flexible(
                      child: Text(
                        '削除',
                        style: TextStyle(fontSize: 13, color: DaytoolColors.danger),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),

          // Right 0ms instant drag handle
          ReorderableDragStartListener(
            index: index,
            child: const Padding(
              padding: EdgeInsets.fromLTRB(2, 10, 8, 10),
              child: Icon(
                Icons.drag_handle_rounded,
                size: 18,
                color: DaytoolColors.inkMuted,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _TinyTag extends StatelessWidget {
  const _TinyTag(this.label);

  final String label;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
      decoration: BoxDecoration(
        color: DaytoolColors.background,
        borderRadius: BorderRadius.circular(4),
        border: Border.all(color: DaytoolColors.border, width: 0.6),
      ),
      child: Text(
        label,
        style: const TextStyle(
          fontSize: 9,
          fontWeight: FontWeight.w600,
          color: DaytoolColors.inkSecondary,
        ),
      ),
    );
  }
}

class AsyncClipThumbnail extends ConsumerStatefulWidget {
  const AsyncClipThumbnail({
    super.key,
    required this.uri,
    required this.isVideo,
    this.sizePx = 140,
  });

  final String uri;
  final bool isVideo;
  final int sizePx;

  @override
  ConsumerState<AsyncClipThumbnail> createState() => _AsyncClipThumbnailState();
}

class _AsyncClipThumbnailState extends ConsumerState<AsyncClipThumbnail> {
  Uint8List? _bytes;

  /// Bumped for every request; a response is applied only if it is still the latest.
  /// Grid cells are reused for other items while a thumbnail is loading (album
  /// switch, fast scroll): before, the old item's bytes landed on the new item and
  /// were even cached under the new item's key.
  int _generation = 0;

  static String _keyOf(AsyncClipThumbnail w) => '${w.uri}|${w.isVideo}|${w.sizePx}';

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(covariant AsyncClipThumbnail oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (_keyOf(oldWidget) != _keyOf(widget)) {
      _bytes = null; // never show the previous item's picture
      _load();
    }
  }

  Future<void> _load() async {
    final request = widget;
    final key = _keyOf(request);
    final generation = ++_generation;

    final cached = _thumbCache.get(key);
    if (cached != null) {
      if (mounted) setState(() => _bytes = cached);
      return;
    }

    try {
      final bytes = await ref.read(mediaPickerChannelProvider).loadThumbnail(
            uri: request.uri,
            isVideo: request.isVideo,
            sizePx: request.sizePx,
          );
      if (bytes != null && bytes.isNotEmpty) {
        _thumbCache.put(key, bytes); // cached under the key it was requested for
      }
      if (!mounted || generation != _generation) return;
      setState(() => _bytes = (bytes != null && bytes.isNotEmpty) ? bytes : null);
    } catch (_) {
      // Placeholder stays; a later rebuild with a new key retries.
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_bytes != null) {
      return Image.memory(
        _bytes!,
        fit: BoxFit.cover,
        gaplessPlayback: true,
        errorBuilder: (_, _, _) => _placeholder(),
      );
    }
    return _placeholder();
  }

  Widget _placeholder() {
    return Container(
      color: DaytoolColors.surfaceElevated,
      alignment: Alignment.center,
      child: Icon(
        widget.isVideo ? Icons.videocam_outlined : Icons.image_outlined,
        size: 20,
        color: DaytoolColors.inkMuted,
      ),
    );
  }
}
