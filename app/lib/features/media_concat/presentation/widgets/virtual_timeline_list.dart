import 'dart:collection';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/providers.dart';
import '../../../../core/theme/daytool_theme.dart';
import '../../domain/media_clip.dart';
import '../../domain/timeline_math.dart';
import '../../state/timeline_controller.dart';

/// Bounded in-memory thumbnail cache on Dart side to complement native LRU cache.
class _DartThumbCache {
  static const int _maxEntries = 180;
  final LinkedHashMap<String, Uint8List> _map = LinkedHashMap();

  Uint8List? get(String key) {
    final val = _map.remove(key);
    if (val != null) {
      _map[key] = val;
    }
    return val;
  }

  void put(String key, Uint8List bytes) {
    _map.remove(key);
    _map[key] = bytes;
    while (_map.length > _maxEntries) {
      _map.remove(_map.keys.first);
    }
  }
}

final _thumbCache = _DartThumbCache();

class VirtualTimelineList extends ConsumerWidget {
  const VirtualTimelineList({
    super.key,
    required this.onTapClipEdit,
  });

  final void Function(MediaClip clip) onTapClipEdit;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final clips = ref.watch(timelineControllerProvider.select((s) => s.clips));

    if (clips.isEmpty) {
      return const Center(
        child: Padding(
          padding: EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.add_photo_alternate_outlined,
                size: 36,
                color: DaytoolColors.inkMuted,
              ),
              SizedBox(height: 10),
              Text(
                '素材を追加してください',
                style: TextStyle(
                  fontSize: 14,
                  fontWeight: FontWeight.w600,
                  color: DaytoolColors.ink,
                ),
              ),
              SizedBox(height: 4),
              Text(
                '画像・動画を無制限に追加し、ドラッグで並び替えできます',
                textAlign: TextAlign.center,
                style: TextStyle(
                  fontSize: 12,
                  color: DaytoolColors.inkMuted,
                ),
              ),
            ],
          ),
        ),
      );
    }

    return ReorderableListView.builder(
      padding: const EdgeInsets.fromLTRB(12, 8, 12, 16),
      itemExtent: 76,
      buildDefaultDragHandles: false,
      itemCount: clips.length,
      onReorderItem: (oldIndex, newIndex) {
        ref.read(timelineControllerProvider.notifier).reorderItem(oldIndex, newIndex);
      },
      proxyDecorator: (child, index, animation) {
        return Material(
          color: DaytoolColors.background,
          elevation: 2,
          borderRadius: BorderRadius.circular(10),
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
              onTapEdit: () => onTapClipEdit(clip),
            ),
          ),
        );
      },
    );
  }
}

class _TimelineClipRow extends ConsumerWidget {
  const _TimelineClipRow({
    required this.index,
    required this.clip,
    required this.onTapEdit,
  });

  final int index;
  final MediaClip clip;
  final VoidCallback onTapEdit;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final isSelected = ref.watch(
      timelineControllerProvider.select((s) => s.selectedIds.contains(clip.id)),
    );

    return InkWell(
      onTap: onTapEdit,
      onLongPress: () =>
          ref.read(timelineControllerProvider.notifier).toggleSelect(clip.id),
      borderRadius: BorderRadius.circular(10),
      child: Container(
        height: 70,
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
        decoration: BoxDecoration(
          color: isSelected ? DaytoolColors.surfaceElevated : DaytoolColors.surface,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(
            color: isSelected ? DaytoolColors.ink : DaytoolColors.border,
            width: isSelected ? 1.2 : 0.75,
          ),
        ),
        child: Row(
          children: [
            // Selection toggle
            InkWell(
              onTap: () =>
                  ref.read(timelineControllerProvider.notifier).toggleSelect(clip.id),
              borderRadius: BorderRadius.circular(6),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 8),
                child: Icon(
                  isSelected
                      ? Icons.check_box_rounded
                      : Icons.check_box_outline_blank_rounded,
                  size: 18,
                  color: isSelected ? DaytoolColors.ink : DaytoolColors.inkMuted,
                ),
              ),
            ),
            // Thumbnail with bounded async cache
            ClipRRect(
              borderRadius: BorderRadius.circular(6),
              child: SizedBox(
                width: 52,
                height: 52,
                child: AsyncClipThumbnail(
                  uri: clip.uri,
                  isVideo: clip.isVideo,
                  sizePx: 140,
                ),
              ),
            ),
            const SizedBox(width: 10),
            // Metadata column
            Expanded(
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Text(
                        '${index + 1}.',
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 11,
                          color: DaytoolColors.inkMuted,
                        ),
                      ),
                      const SizedBox(width: 4),
                      Expanded(
                        child: Text(
                          clip.displayName,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w500,
                            color: DaytoolColors.ink,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Row(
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
                          size: 13,
                          color: DaytoolColors.inkSecondary,
                        ),
                      ],
                      if (clip.width > 0 && clip.height > 0) ...[
                        const SizedBox(width: 6),
                        Text(
                          '${clip.width}×${clip.height}',
                          style: DaytoolTheme.monoNumeric.copyWith(
                            fontSize: 10,
                            color: DaytoolColors.inkMuted,
                          ),
                        ),
                      ],
                    ],
                  ),
                ],
              ),
            ),
            // 0.05s duration badge
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
              decoration: BoxDecoration(
                color: DaytoolColors.background,
                borderRadius: BorderRadius.circular(6),
                border: Border.all(color: DaytoolColors.border, width: 0.75),
              ),
              child: Text(
                TimelineMath.formatTicks(clip.effectiveTicks),
                style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11),
              ),
            ),
            const SizedBox(width: 4),
            // Drag handle
            ReorderableDragStartListener(
              index: index,
              child: const Padding(
                padding: EdgeInsets.symmetric(horizontal: 6, vertical: 10),
                child: Icon(
                  Icons.drag_handle_rounded,
                  size: 20,
                  color: DaytoolColors.inkMuted,
                ),
              ),
            ),
          ],
        ),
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
  bool _loading = false;

  String get _cacheKey => '${widget.uri}|${widget.isVideo}|${widget.sizePx}';

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(covariant AsyncClipThumbnail oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.uri != widget.uri || oldWidget.isVideo != widget.isVideo) {
      _load();
    }
  }

  Future<void> _load() async {
    final cached = _thumbCache.get(_cacheKey);
    if (cached != null) {
      if (mounted) {
        setState(() {
          _bytes = cached;
          _loading = false;
        });
      }
      return;
    }

    if (_loading) return;
    _loading = true;
    try {
      final bytes = await ref.read(mediaPickerChannelProvider).loadThumbnail(
            uri: widget.uri,
            isVideo: widget.isVideo,
            sizePx: widget.sizePx,
          );
      if (bytes != null && bytes.isNotEmpty) {
        _thumbCache.put(_cacheKey, bytes);
      }
      if (mounted) {
        setState(() {
          _bytes = bytes;
          _loading = false;
        });
      }
    } catch (_) {
      if (mounted) {
        setState(() => _loading = false);
      }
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
