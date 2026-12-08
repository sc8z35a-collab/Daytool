import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/motion/daytool_motion.dart';
import '../../../../core/platform/media_picker_channel.dart';
import '../../../../core/providers.dart';
import '../../../../core/theme/daytool_theme.dart';
import 'virtual_timeline_list.dart';

/// Pathway 3: In-app paginated MediaStore browser supporting thousands of device photos/videos,
/// album filtering, and Google-Photos-style long-press + drag sweep batch selection with edge auto-scroll.
class MediaStorePickerSheet extends ConsumerStatefulWidget {
  const MediaStorePickerSheet({super.key});

  @override
  ConsumerState<MediaStorePickerSheet> createState() => _MediaStorePickerSheetState();
}

class _MediaStorePickerSheetState extends ConsumerState<MediaStorePickerSheet> {
  static const int _pageSize = 120;
  static const double _gridPadding = 8.0;
  static const double _gridSpacing = 6.0;
  static const double _maxCrossAxisExtent = 112.0;

  final ScrollController _scrollController = ScrollController();
  List<MediaBucket> _buckets = const [];
  String _selectedBucketId = '__ALL__';
  String _mediaFilter = 'all'; // 'all' | 'image' | 'video'

  final List<NativeMediaItem> _items = [];
  final Map<String, NativeMediaItem> _selectedByUri = {};
  int? _lastTappedIndex;

  // Long-press drag-sweep batch selection state
  bool _dragSelecting = false;
  bool _dragSelectModeAdd = true;
  int? _dragAnchorIndex;
  int? _dragCurrentIndex;
  Map<String, NativeMediaItem> _dragBaselineSelection = const {};
  Timer? _autoScrollTimer;
  double _autoScrollVelocity = 0.0;
  Offset? _lastDragLocalPos;
  double _lastGridWidth = 0;
  double _lastGridHeight = 0;

  bool _loading = true;
  bool _initInFlight = false;
  bool _loadingMore = false;
  bool _hasMore = false;
  bool _permissionDenied = false;
  int _totalCount = 0;

  /// Bumped on every album / filter change. A page that arrives for an older query
  /// is dropped: before, a slow "next page" of the previous album was appended to
  /// the newly selected album.
  int _queryGeneration = 0;

  @override
  void initState() {
    super.initState();
    _scrollController.addListener(_onScroll);
    _initLoad();
  }

  @override
  void dispose() {
    _autoScrollTimer?.cancel();
    _scrollController.dispose();
    super.dispose();
  }

  Future<void> _initLoad() async {
    if (_initInFlight) return;
    _initInFlight = true;
    setState(() {
      _loading = true;
      _permissionDenied = false;
    });
    try {
      final channel = ref.read(mediaPickerChannelProvider);
      bool granted;
      try {
        granted = await channel.requestMediaPermissions();
      } catch (_) {
        granted = false;
      }
      if (!granted) {
        if (mounted) {
          setState(() {
            _loading = false;
            _permissionDenied = true;
          });
        }
        return;
      }

      List<MediaBucket> buckets;
      try {
        buckets = await channel.listMediaBuckets();
      } catch (_) {
        buckets = const []; // album filter unavailable; "all media" still works
      }
      if (!mounted) return;
      final nextBuckets = _withAllBucket(buckets);
      setState(() {
        _buckets = nextBuckets;
        if (nextBuckets.isNotEmpty &&
            !nextBuckets.any((b) => b.bucketId == _selectedBucketId)) {
          _selectedBucketId = '__ALL__';
        }
      });
      await _reloadItems();
    } finally {
      _initInFlight = false;
      if (mounted) setState(() {});
    }
  }

  /// The album dropdown needs exactly one item per value, including the selected
  /// "all" entry (the native side sends it first; this keeps a list without it, or
  /// with a repeated id, from breaking the dropdown).
  static List<MediaBucket> _withAllBucket(List<MediaBucket> buckets) {
    if (buckets.isEmpty) return buckets;
    final seen = <String>{};
    final unique = [for (final b in buckets) if (seen.add(b.bucketId)) b];
    if (seen.contains('__ALL__')) return unique;
    final total = unique.fold<int>(0, (sum, b) => sum + b.count);
    return [MediaBucket(bucketId: '__ALL__', name: 'すべて', count: total), ...unique];
  }

  Future<void> _reloadItems() async {
    final generation = ++_queryGeneration;
    _stopAutoScroll();
    setState(() {
      _loading = true;
      _loadingMore = false;
      _items.clear();
      _hasMore = false;
      _lastTappedIndex = null;
      _dragSelecting = false;
      _dragAnchorIndex = null;
      _dragCurrentIndex = null;
      _dragBaselineSelection = const {};
    });
    try {
      final page = await ref.read(mediaPickerChannelProvider).queryMediaStorePage(
            bucketId: _selectedBucketId == '__ALL__' ? null : _selectedBucketId,
            mediaFilter: _mediaFilter,
            offset: 0,
            limit: _pageSize,
          );
      if (!mounted || generation != _queryGeneration) return;
      setState(() {
        _items.addAll(page.items);
        _totalCount = page.totalCount;
        _hasMore = page.hasMore;
        _loading = false;
      });
    } catch (_) {
      // A failed query used to leave the spinner running forever.
      if (!mounted || generation != _queryGeneration) return;
      setState(() {
        _loading = false;
        _totalCount = 0;
      });
    }
  }

  Future<void> _loadNextPage() async {
    if (_loadingMore || !_hasMore || _loading) return;
    final generation = _queryGeneration;
    setState(() => _loadingMore = true);
    try {
      final page = await ref.read(mediaPickerChannelProvider).queryMediaStorePage(
            bucketId: _selectedBucketId == '__ALL__' ? null : _selectedBucketId,
            mediaFilter: _mediaFilter,
            offset: _items.length,
            limit: _pageSize,
          );
      if (!mounted || generation != _queryGeneration) return;
      setState(() {
        _items.addAll(page.items);
        _totalCount = page.totalCount;
        _hasMore = page.hasMore && page.items.isNotEmpty;
        _loadingMore = false;
      });
    } catch (_) {
      // Allow the next scroll to retry instead of blocking paging for good.
      if (mounted && generation == _queryGeneration) {
        setState(() => _loadingMore = false);
      }
    }
  }

  void _onScroll() {
    if (!_scrollController.hasClients) return;
    if (_scrollController.position.pixels >=
        _scrollController.position.maxScrollExtent - 320) {
      _loadNextPage();
    }
  }

  void _toggleItem(int index) {
    if (index < 0 || index >= _items.length) return;
    final item = _items[index];
    HapticFeedback.selectionClick();
    setState(() {
      if (_selectedByUri.containsKey(item.uri)) {
        _selectedByUri.remove(item.uri);
      } else {
        _selectedByUri[item.uri] = item;
      }
      _lastTappedIndex = index;
    });
  }

  int? _hitTestGridIndex(Offset localPosition) {
    if (_items.isEmpty || _lastGridWidth <= 0) return null;
    final usableWidth = _lastGridWidth - _gridPadding * 2;
    if (usableWidth <= 0) return null;

    // Same formula as SliverGridDelegateWithMaxCrossAxisExtent, so the hit test
    // maps the finger to the tile that is actually drawn there (the old formula
    // disagreed on some screen widths and drag-selected the wrong tiles).
    final crossAxisCount =
        (usableWidth / (_maxCrossAxisExtent + _gridSpacing)).ceil().clamp(1, 1 << 20);
    final tileExtent =
        (usableWidth - _gridSpacing * (crossAxisCount - 1)) / crossAxisCount;
    if (tileExtent <= 0) return null;

    final dx = (localPosition.dx - _gridPadding).clamp(0.0, math.max(0.0, usableWidth - 1));
    final scrollOffset = _scrollController.hasClients ? _scrollController.offset : 0.0;
    final dy = (localPosition.dy + scrollOffset - _gridPadding).clamp(0.0, double.infinity);

    final col = (dx / (tileExtent + _gridSpacing)).floor().clamp(0, crossAxisCount - 1);
    final row = (dy / (tileExtent + _gridSpacing)).floor();
    final idx = row * crossAxisCount + col;
    if (idx < 0 || idx >= _items.length) return null;
    return idx;
  }

  void _startLongPressBatchSelect(Offset localPosition) {
    final hitIdx = _hitTestGridIndex(localPosition);
    if (hitIdx == null) return;
    HapticFeedback.mediumImpact();

    final item = _items[hitIdx];
    final alreadySelected = _selectedByUri.containsKey(item.uri);
    final addMode = !alreadySelected;

    // If user previously tapped another item and now long-presses a new item,
    // immediately sweep-select the contiguous range [lastTapped .. hitIdx] as well!
    final validLastTap = _lastTappedIndex != null &&
        _lastTappedIndex! >= 0 &&
        _lastTappedIndex! < _items.length;
    final rangeStart = (validLastTap && addMode && _lastTappedIndex != hitIdx)
        ? _lastTappedIndex!
        : hitIdx;

    _dragBaselineSelection = Map<String, NativeMediaItem>.from(_selectedByUri);
    _dragSelecting = true;
    _dragSelectModeAdd = addMode;
    _dragAnchorIndex = rangeStart;
    _dragCurrentIndex = hitIdx;
    _lastDragLocalPos = localPosition;
    _applyDragRange(rangeStart, hitIdx);
  }

  void _updateLongPressBatchSelect(Offset localPosition) {
    if (!_dragSelecting || _dragAnchorIndex == null) return;
    _lastDragLocalPos = localPosition;

    // Edge auto-scrolling when finger enters top/bottom 64px zone
    const edgeZone = 64.0;
    if (localPosition.dy < edgeZone) {
      _autoScrollVelocity = -((edgeZone - localPosition.dy) / edgeZone) * 14.0;
      _ensureAutoScrollRunning();
    } else if (_lastGridHeight > 0 && localPosition.dy > _lastGridHeight - edgeZone) {
      _autoScrollVelocity =
          ((localPosition.dy - (_lastGridHeight - edgeZone)) / edgeZone) * 14.0;
      _ensureAutoScrollRunning();
    } else {
      _stopAutoScroll();
    }

    final hitIdx = _hitTestGridIndex(localPosition);
    if (hitIdx != null && hitIdx != _dragCurrentIndex) {
      HapticFeedback.selectionClick();
      _dragCurrentIndex = hitIdx;
      _applyDragRange(_dragAnchorIndex!, hitIdx);
    }
  }

  void _endLongPressBatchSelect() {
    _stopAutoScroll();
    if (!_dragSelecting) return;
    setState(() {
      _lastTappedIndex = _dragCurrentIndex;
      _dragSelecting = false;
      _dragAnchorIndex = null;
      _dragCurrentIndex = null;
      _dragBaselineSelection = const {};
    });
  }

  void _applyDragRange(int anchor, int current) {
    final rawStart = anchor < current ? anchor : current;
    final start = rawStart < 0 ? 0 : rawStart;
    final end = anchor > current ? anchor : current;
    final next = Map<String, NativeMediaItem>.from(_dragBaselineSelection);
    for (var i = start; i <= end && i < _items.length; i++) {
      final item = _items[i];
      if (_dragSelectModeAdd) {
        next[item.uri] = item;
      } else {
        next.remove(item.uri);
      }
    }
    setState(() {
      _selectedByUri
        ..clear()
        ..addAll(next);
    });
  }

  void _ensureAutoScrollRunning() {
    if (_autoScrollTimer != null) return;
    _autoScrollTimer = Timer.periodic(const Duration(milliseconds: 16), (_) {
      if (!mounted || !_dragSelecting || !_scrollController.hasClients) {
        _stopAutoScroll();
        return;
      }
      final maxExt = _scrollController.position.maxScrollExtent;
      final nextOffset =
          (_scrollController.offset + _autoScrollVelocity).clamp(0.0, maxExt);
      if (nextOffset != _scrollController.offset) {
        _scrollController.jumpTo(nextOffset);
        if (_lastDragLocalPos != null) {
          final hitIdx = _hitTestGridIndex(_lastDragLocalPos!);
          if (hitIdx != null && hitIdx != _dragCurrentIndex && _dragAnchorIndex != null) {
            _dragCurrentIndex = hitIdx;
            _applyDragRange(_dragAnchorIndex!, hitIdx);
          }
        }
      }
    });
  }

  void _stopAutoScroll() {
    _autoScrollTimer?.cancel();
    _autoScrollTimer = null;
    _autoScrollVelocity = 0.0;
  }

  void _selectAllLoaded() {
    HapticFeedback.lightImpact();
    setState(() {
      for (final item in _items) {
        _selectedByUri[item.uri] = item;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final screenH = MediaQuery.of(context).size.height;
    final effectiveBucketId =
        _buckets.any((b) => b.bucketId == _selectedBucketId)
            ? _selectedBucketId
            : null;

    return SafeArea(
      top: false,
      child: SizedBox(
        height: screenH * 0.85,
        child: Column(
          children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 12, 8),
            // The buttons move below the title where they do not fit beside it (the row
            // overflowed on 360dp phones even at the default font size)
            child: Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              runSpacing: 4,
              children: [
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Text(
                      '端末メディア',
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(width: 8),
                    Text(
                      '$_totalCount件',
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 12,
                        color: DaytoolColors.inkMuted,
                      ),
                    ),
                  ],
                ),
                Wrap(
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 4,
                  runSpacing: 4,
                  children: [
                    TextButton(
                      onPressed: _items.isEmpty ? null : _selectAllLoaded,
                      child: const Text('表示分を全選択'),
                    ),
                    FilledButton(
                      onPressed: _selectedByUri.isEmpty
                          ? null
                          : () {
                              if (ModalRoute.of(context)?.isCurrent ?? false) {
                                Navigator.of(context).pop(
                                  _selectedByUri.values.toList(),
                                );
                              }
                            },
                      child: Text('追加 (${_selectedByUri.length})'),
                    ),
                  ],
                ),
              ],
            ),
          ),
          // Album & type filters
          Padding(
            padding: const EdgeInsets.fromLTRB(14, 0, 14, 8),
            child: Row(
              children: [
                Expanded(
                  child: DropdownButtonFormField<String>(
                    key: ValueKey('bucket_dd_$effectiveBucketId'),
                    initialValue: effectiveBucketId,
                    isDense: true,
                    // Fill the width and ellipsize: a long album name otherwise pushed the
                    // dropdown past the screen edge
                    isExpanded: true,
                    decoration: const InputDecoration(
                      contentPadding: EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                    ),
                    items: _buckets
                        .map(
                          (b) => DropdownMenuItem<String>(
                            value: b.bucketId,
                            child: Text(
                              '${b.name} (${b.count})',
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(fontSize: 12),
                            ),
                          ),
                        )
                        .toList(),
                    onChanged: _buckets.isEmpty || _initInFlight || _permissionDenied
                        ? null
                        : (v) {
                            if (v == null) return;
                            setState(() => _selectedBucketId = v);
                            _reloadItems();
                          },
                  ),
                ),
                const SizedBox(width: 8),
                SegmentedButton<String>(
                  showSelectedIcon: false,
                  style: ButtonStyle(
                    visualDensity: VisualDensity.compact,
                    textStyle: WidgetStateProperty.all(const TextStyle(fontSize: 11)),
                  ),
                  segments: const [
                    ButtonSegment(value: 'all', label: Text('全て')),
                    ButtonSegment(value: 'image', label: Text('画像')),
                    ButtonSegment(value: 'video', label: Text('動画')),
                  ],
                  selected: {_mediaFilter},
                  onSelectionChanged: _initInFlight || _permissionDenied
                      ? null
                      : (sel) {
                          if (sel.isEmpty) return;
                          setState(() => _mediaFilter = sel.first);
                          _reloadItems();
                        },
                ),
              ],
            ),
          ),
          const Divider(),
          Expanded(
            child: _permissionDenied
                ? Center(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const Text(
                          '端末メディアへのアクセス権限が必要です',
                          style: TextStyle(fontSize: 13, color: DaytoolColors.inkSecondary),
                        ),
                        const SizedBox(height: 10),
                        OutlinedButton(
                          onPressed: _initLoad,
                          child: const Text('権限を再確認'),
                        ),
                      ],
                    ),
                  )
                : _loading
                    ? const Center(child: CircularProgressIndicator(strokeWidth: 1.6))
                    : _items.isEmpty
                        ? const Center(
                            child: Text(
                              '対象メディアがありません',
                              style: TextStyle(fontSize: 13, color: DaytoolColors.inkMuted),
                            ),
                          )
                        : LayoutBuilder(
                            builder: (context, constraints) {
                              _lastGridWidth = constraints.maxWidth;
                              _lastGridHeight = constraints.maxHeight;

                              return GestureDetector(
                                onLongPressStart: (details) =>
                                    _startLongPressBatchSelect(details.localPosition),
                                onLongPressMoveUpdate: (details) =>
                                    _updateLongPressBatchSelect(details.localPosition),
                                onLongPressEnd: (_) => _endLongPressBatchSelect(),
                                onLongPressCancel: _endLongPressBatchSelect,
                                child: GridView.builder(
                                  controller: _scrollController,
                                  physics: _dragSelecting
                                      ? const NeverScrollableScrollPhysics()
                                      : const AlwaysScrollableScrollPhysics(),
                                  padding: const EdgeInsets.all(_gridPadding),
                                  gridDelegate:
                                      const SliverGridDelegateWithMaxCrossAxisExtent(
                                    maxCrossAxisExtent: _maxCrossAxisExtent,
                                    mainAxisSpacing: _gridSpacing,
                                    crossAxisSpacing: _gridSpacing,
                                  ),
                                  itemCount: _items.length + (_loadingMore ? 1 : 0),
                                  itemBuilder: (context, index) {
                                    if (index >= _items.length) {
                                      return const Center(
                                        child: SizedBox(
                                          width: 18,
                                          height: 18,
                                          child: CircularProgressIndicator(strokeWidth: 1.5),
                                        ),
                                      );
                                    }
                                    final item = _items[index];
                                    final selected = _selectedByUri.containsKey(item.uri);
                                    final safeDurationMs =
                                        item.durationMs > 0 ? item.durationMs : 0;
                                    return GestureDetector(
                                      onTap: () => _toggleItem(index),
                                      child: AnimatedScale(
                                        scale: selected ? 0.94 : 1.0,
                                        duration: DaytoolMotion.fast,
                                        curve: DaytoolMotion.snappy,
                                        child: Stack(
                                          fit: StackFit.expand,
                                          children: [
                                            ClipRRect(
                                              borderRadius: BorderRadius.circular(6),
                                              child: AsyncClipThumbnail(
                                                uri: item.uri,
                                                isVideo: item.isVideo,
                                                sizePx: 180,
                                              ),
                                            ),
                                            if (item.isVideo)
                                              Positioned(
                                                left: 4,
                                                bottom: 4,
                                                child: Container(
                                                  padding: const EdgeInsets.symmetric(
                                                    horizontal: 4,
                                                    vertical: 1,
                                                  ),
                                                  decoration: BoxDecoration(
                                                    color: DaytoolColors.ink
                                                        .withValues(alpha: 0.72),
                                                    borderRadius: BorderRadius.circular(3),
                                                  ),
                                                  child: Text(
                                                    '${(safeDurationMs / 1000).toStringAsFixed(1)}s',
                                                    style: const TextStyle(
                                                      fontSize: 9,
                                                      color: DaytoolColors.background,
                                                      fontFamily: 'monospace',
                                                    ),
                                                  ),
                                                ),
                                              ),
                                            AnimatedOpacity(
                                              opacity: selected ? 1.0 : 0.0,
                                              duration: DaytoolMotion.fast,
                                              child: Container(
                                                decoration: BoxDecoration(
                                                  borderRadius: BorderRadius.circular(6),
                                                  border: Border.all(
                                                    color: DaytoolColors.ink,
                                                    width: 2.2,
                                                  ),
                                                  color: DaytoolColors.ink
                                                      .withValues(alpha: 0.18),
                                                ),
                                                alignment: Alignment.topRight,
                                                padding: const EdgeInsets.all(4),
                                                child: const Icon(
                                                  Icons.check_circle_rounded,
                                                  size: 18,
                                                  color: DaytoolColors.background,
                                                ),
                                              ),
                                            ),
                                          ],
                                        ),
                                      ),
                                    );
                                  },
                                ),
                              );
                            },
                          ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 6),
            child: Text(
              _dragSelecting
                  ? 'なぞって一括選択中 (${_selectedByUri.length}件)'
                  : '長押し＆なぞりで一括選択できます',
              style: TextStyle(
                fontSize: 10.5,
                fontWeight: _dragSelecting ? FontWeight.w600 : FontWeight.w400,
                color: _dragSelecting ? DaytoolColors.ink : DaytoolColors.inkMuted,
              ),
            ),
          ),
        ],
      ),
      ),
    );
  }
}
