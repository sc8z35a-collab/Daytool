import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/platform/media_picker_channel.dart';
import '../../../../core/providers.dart';
import '../../../../core/theme/daytool_theme.dart';
import 'virtual_timeline_list.dart';

/// Pathway 3: In-app paginated MediaStore browser supporting thousands of device photos/videos,
/// album filtering, range selection, and bulk selection without Binder limits.
class MediaStorePickerSheet extends ConsumerStatefulWidget {
  const MediaStorePickerSheet({super.key});

  @override
  ConsumerState<MediaStorePickerSheet> createState() => _MediaStorePickerSheetState();
}

class _MediaStorePickerSheetState extends ConsumerState<MediaStorePickerSheet> {
  static const int _pageSize = 120;

  final ScrollController _scrollController = ScrollController();
  List<MediaBucket> _buckets = const [];
  String _selectedBucketId = '__ALL__';
  String _mediaFilter = 'all'; // 'all' | 'image' | 'video'

  final List<NativeMediaItem> _items = [];
  final Map<String, NativeMediaItem> _selectedByUri = {};
  int? _lastTappedIndex;

  bool _loading = true;
  bool _loadingMore = false;
  bool _hasMore = false;
  bool _permissionDenied = false;
  int _totalCount = 0;

  @override
  void initState() {
    super.initState();
    _scrollController.addListener(_onScroll);
    _initLoad();
  }

  @override
  void dispose() {
    _scrollController.dispose();
    super.dispose();
  }

  Future<void> _initLoad() async {
    setState(() {
      _loading = true;
      _permissionDenied = false;
    });
    final channel = ref.read(mediaPickerChannelProvider);
    final granted = await channel.requestMediaPermissions();
    if (!granted) {
      if (mounted) {
        setState(() {
          _loading = false;
          _permissionDenied = true;
        });
      }
      return;
    }

    final buckets = await channel.listMediaBuckets();
    if (!mounted) return;
    setState(() => _buckets = buckets);
    await _reloadItems();
  }

  Future<void> _reloadItems() async {
    setState(() {
      _loading = true;
      _items.clear();
      _hasMore = false;
      _lastTappedIndex = null;
    });
    final page = await ref.read(mediaPickerChannelProvider).queryMediaStorePage(
          bucketId: _selectedBucketId == '__ALL__' ? null : _selectedBucketId,
          mediaFilter: _mediaFilter,
          offset: 0,
          limit: _pageSize,
        );
    if (!mounted) return;
    setState(() {
      _items.addAll(page.items);
      _totalCount = page.totalCount;
      _hasMore = page.hasMore;
      _loading = false;
    });
  }

  Future<void> _loadNextPage() async {
    if (_loadingMore || !_hasMore) return;
    setState(() => _loadingMore = true);
    final page = await ref.read(mediaPickerChannelProvider).queryMediaStorePage(
          bucketId: _selectedBucketId == '__ALL__' ? null : _selectedBucketId,
          mediaFilter: _mediaFilter,
          offset: _items.length,
          limit: _pageSize,
        );
    if (!mounted) return;
    setState(() {
      _items.addAll(page.items);
      _totalCount = page.totalCount;
      _hasMore = page.hasMore;
      _loadingMore = false;
    });
  }

  void _onScroll() {
    if (_scrollController.position.pixels >=
        _scrollController.position.maxScrollExtent - 320) {
      _loadNextPage();
    }
  }

  void _toggleItem(int index) {
    final item = _items[index];
    setState(() {
      if (_selectedByUri.containsKey(item.uri)) {
        _selectedByUri.remove(item.uri);
      } else {
        _selectedByUri[item.uri] = item;
      }
      _lastTappedIndex = index;
    });
  }

  /// Long-press selects contiguous range from the previously tapped index.
  void _selectRangeTo(int index) {
    final anchor = _lastTappedIndex ?? index;
    final start = anchor < index ? anchor : index;
    final end = anchor > index ? anchor : index;
    setState(() {
      for (var i = start; i <= end && i < _items.length; i++) {
        _selectedByUri[_items[i].uri] = _items[i];
      }
      _lastTappedIndex = index;
    });
  }

  void _selectAllLoaded() {
    setState(() {
      for (final item in _items) {
        _selectedByUri[item.uri] = item;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final screenH = MediaQuery.of(context).size.height;

    return SizedBox(
      height: screenH * 0.85,
      child: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 12, 8),
            child: Row(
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
                const Spacer(),
                TextButton(
                  onPressed: _items.isEmpty ? null : _selectAllLoaded,
                  child: const Text('表示分を全選択'),
                ),
                FilledButton(
                  onPressed: _selectedByUri.isEmpty
                      ? null
                      : () => Navigator.of(context).pop(
                            _selectedByUri.values.toList(),
                          ),
                  child: Text('追加 (${_selectedByUri.length})'),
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
                    initialValue: _selectedBucketId,
                    isDense: true,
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
                    onChanged: (v) {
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
                  onSelectionChanged: (sel) {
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
                        : GridView.builder(
                            controller: _scrollController,
                            padding: const EdgeInsets.all(8),
                            gridDelegate:
                                const SliverGridDelegateWithMaxCrossAxisExtent(
                              maxCrossAxisExtent: 112,
                              mainAxisSpacing: 6,
                              crossAxisSpacing: 6,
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
                              return GestureDetector(
                                onTap: () => _toggleItem(index),
                                onLongPress: () => _selectRangeTo(index),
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
                                            color: DaytoolColors.ink.withValues(alpha: 0.72),
                                            borderRadius: BorderRadius.circular(3),
                                          ),
                                          child: Text(
                                            '${(item.durationMs / 1000).toStringAsFixed(1)}s',
                                            style: const TextStyle(
                                              fontSize: 9,
                                              color: DaytoolColors.background,
                                              fontFamily: 'monospace',
                                            ),
                                          ),
                                        ),
                                      ),
                                    if (selected)
                                      Container(
                                        decoration: BoxDecoration(
                                          borderRadius: BorderRadius.circular(6),
                                          border: Border.all(
                                            color: DaytoolColors.ink,
                                            width: 2.2,
                                          ),
                                          color: DaytoolColors.ink.withValues(alpha: 0.16),
                                        ),
                                        alignment: Alignment.topRight,
                                        padding: const EdgeInsets.all(4),
                                        child: const Icon(
                                          Icons.check_circle_rounded,
                                          size: 18,
                                          color: DaytoolColors.background,
                                        ),
                                      ),
                                  ],
                                ),
                              );
                            },
                          ),
          ),
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 6),
            child: Text(
              '長押しで範囲選択できます',
              style: TextStyle(fontSize: 10, color: DaytoolColors.inkMuted),
            ),
          ),
        ],
      ),
    );
  }
}
