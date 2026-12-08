import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/theme/daytool_theme.dart';
import '../../ai_plugin/markdown_lite.dart';
import '../data/pass_channel.dart';
import '../data/pass_models.dart';
import '../state/pass_controller.dart';
import 'widgets/pass_secure_image_provider.dart';
import 'widgets/pass_secure_text_field.dart';
import 'widgets/pass_ui.dart';

/// In-memory viewer of one vault item: image (no ImageCache, explicit dispose), text /
/// Markdown preview and direct editing (re-encrypted on save, nothing written in clear),
/// or encrypted video streaming with audio protection.
class PassMediaViewerScreen extends ConsumerWidget {
  const PassMediaViewerScreen({super.key, required this.item, this.siblings = const []});

  final PassMediaItem item;
  final List<PassMediaItem> siblings;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    if (item.isVideo) return PassVideoView(item: item, notes: siblings.where((s) => s.isText).toList());
    if (item.isText) return PassTextView(item: item);
    final dpr = MediaQuery.devicePixelRatioOf(context);
    final width = (MediaQuery.sizeOf(context).width * dpr).round();
    return PassScaffold(
      title: item.name,
      body: Column(
        children: [
          Expanded(
            child: InteractiveViewer(
              maxScale: 6,
              child: Center(
                child: PassSecureImage(
                  key: ValueKey('pass_viewer_image_${item.id}'),
                  load: () => ref.read(passChannelProvider).mediaRead(item.id),
                  targetWidth: width > 0 ? width : null,
                  fit: BoxFit.contain,
                  placeholder: const Center(child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink)),
                ),
              ),
            ),
          ),
          if (item.stripped)
            Padding(
              padding: const EdgeInsets.all(10),
              child: PassBanner(icon: Icons.location_off_outlined, text: '取り込み時に除去: ${item.removed.join(' / ')}'),
            ),
        ],
      ),
    );
  }
}

class PassTextView extends ConsumerStatefulWidget {
  const PassTextView({super.key, required this.item, this.embedded = false});

  final PassMediaItem item;

  /// Shown next to a playing video (read-only).
  final bool embedded;

  @override
  ConsumerState<PassTextView> createState() => _PassTextViewState();
}

class _PassTextViewState extends ConsumerState<PassTextView> {
  final _controller = TextEditingController();
  bool _editing = false;
  bool _loading = true;
  bool _saving = false;
  bool _dirty = false;
  bool _disposing = false;
  int _loadSeq = 0;
  int _editGen = 0;
  String _selectedMd = '';
  String? _error;
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
    unawaited(_load());
  }

  void _wipe() {
    _loadSeq++;
    _editGen++;
    _controller.clear();
    _selectedMd = '';
    _editing = false;
    _dirty = false;
    if (!_disposing && mounted) setState(() {});
  }

  @override
  void dispose() {
    _disposing = true;
    _ctrl.unregisterWiper(_wipe);
    _controller.clear();
    _controller.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    final seq = ++_loadSeq;
    Uint8List? bytes;
    try {
      bytes = await ref.read(passChannelProvider).mediaRead(widget.item.id);
      final text = utf8.decode(bytes, allowMalformed: true);
      bytes.fillRange(0, bytes.length, 0);
      bytes = null;
      if (mounted && seq == _loadSeq) {
        setState(() {
          _controller.text = text;
          _loading = false;
          _error = null;
        });
      }
    } catch (e) {
      if (mounted && seq == _loadSeq) {
        setState(() {
          _error = passErrorMessage(e);
          _loading = false;
        });
      }
    } finally {
      bytes?.fillRange(0, bytes.length, 0);
    }
  }

  Future<void> _save() async {
    if (_saving || !_dirty) return;
    final saveGen = _editGen;
    setState(() => _saving = true);
    Uint8List? bytes;
    try {
      bytes = utf8.encode(_controller.text);
      await ref.read(passChannelProvider).mediaSaveText(widget.item.id, bytes);
      if (!mounted) return;
      final stillClean = _editGen == saveGen;
      setState(() {
        if (stillClean) {
          _dirty = false;
          _editing = false;
        }
      });
      showPassSnack(context, '暗号化して保存しました');
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    } finally {
      bytes?.fillRange(0, bytes.length, 0);
      if (mounted) setState(() => _saving = false);
    }
  }

  Widget _passMarkdownContextMenu(
    BuildContext context,
    SelectableRegionState state,
    Future<void> Function(String text) copySensitive,
  ) {
    final items = <ContextMenuButtonItem>[
      ContextMenuButtonItem(
        label: '全選択',
        onPressed: () {
          if (!state.mounted) return;
          state.selectAll(SelectionChangedCause.toolbar);
        },
      ),
      if (_selectedMd.isNotEmpty)
        ContextMenuButtonItem(
          label: 'コピー（30秒で消去）',
          onPressed: () {
            if (!state.mounted) return;
            final selected = _selectedMd;
            if (selected.isNotEmpty) {
              unawaited(copySensitive(selected).catchError((_) {}));
            }
            state.hideToolbar();
          },
        ),
    ];
    return AdaptiveTextSelectionToolbar.buttonItems(
      anchors: state.contextMenuAnchors,
      buttonItems: items,
    );
  }

  Widget _body() {
    if (_loading) return const Center(child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink));
    if (_error != null) return Padding(padding: const EdgeInsets.all(12), child: PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger));
    if (_editing) {
      return SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(12, 12, 12, 12 + MediaQuery.viewInsetsOf(context).bottom),
        child: PassSecureTextField(
          controller: _controller,
          minLines: 12,
          maxLines: null,
          fieldKey: const ValueKey('pass_text_editor'),
          onChanged: (_) {
            _editGen++;
            if (!_dirty) setState(() => _dirty = true);
          },
        ),
      );
    }
    final channel = ref.read(passChannelProvider);
    return SingleChildScrollView(
      padding: const EdgeInsets.all(14),
      child: widget.item.isMarkdown
          ? SelectionArea(
              onSelectionChanged: (content) => _selectedMd = content?.plainText ?? '',
              contextMenuBuilder: (ctx, state) => _passMarkdownContextMenu(ctx, state, channel.copySensitiveText),
              child: MarkdownLite(_controller.text, selectable: false),
            )
          : SelectableText(
              _controller.text,
              style: const TextStyle(fontSize: 13.5, height: 1.6),
              contextMenuBuilder: (context, state) => passContextMenu(context, state, copySensitive: channel.copySensitiveText),
            ),
    );
  }

  @override
  Widget build(BuildContext context) {
    if (widget.embedded) return _body();
    return PopScope(
      canPop: !_dirty,
      onPopInvokedWithResult: (didPop, _) async {
        if (didPop) return;
        final nav = Navigator.of(context);
        final discard = await showPassConfirm(
          context,
          title: '保存していない変更があります',
          body: '変更を破棄して戻りますか？（保存すると暗号化して上書きします）',
          confirm: '破棄して戻る',
          danger: true,
        );
        if (discard && mounted) {
          setState(() => _dirty = false);
          nav.pop();
        }
      },
      child: PassScaffold(
        title: widget.item.name,
        actions: [
          if (_editing)
            TextButton(key: const ValueKey('pass_text_save'), onPressed: _dirty && !_saving ? _save : null, child: const Text('保存'))
          else
            IconButton(
              key: const ValueKey('pass_text_edit'),
              tooltip: '編集',
              icon: const Icon(Icons.edit_outlined, size: 20),
              onPressed: _loading || _error != null ? null : () => setState(() => _editing = true),
            ),
        ],
        body: _body(),
      ),
    );
  }
}

/// Encrypted video: decrypted chunk by chunk in the Rust core straight into the player
/// (no temporary file), drawn on a FLAG_SECURE texture. Audio cannot be recorded
/// (ALLOW_CAPTURE_BY_NONE), nothing appears on the lock screen, playback starts muted and
/// pauses / mutes itself when headphones are unplugged (idea 切り口2).
class PassVideoView extends ConsumerStatefulWidget {
  const PassVideoView({super.key, required this.item, this.notes = const []});

  final PassMediaItem item;
  final List<PassMediaItem> notes;

  @override
  ConsumerState<PassVideoView> createState() => _PassVideoViewState();
}

class _PassVideoViewState extends ConsumerState<PassVideoView> {
  int? _textureId;
  bool _playing = false;
  bool _muted = true;
  bool _privateOutput = false;
  bool _softwareDecode = false;
  bool _polling = false;
  bool _togglingPlay = false;
  bool _togglingMute = false;
  bool _disposing = false;
  int _openGen = 0;
  double _aspect = 16 / 9;
  int _durationMs = 0;
  int _positionMs = 0;
  double? _scrubValue;
  String? _error;
  Timer? _ticker;
  StreamSubscription<Map<Object?, Object?>>? _events;
  PassMediaItem? _sideNote;
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);
  late final PassChannel _channel = ref.read(passChannelProvider);

  static int? _safeIntOrNull(Object? v) => v is num && v.isFinite ? v.toInt() : null;

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
    _events = _channel.events.listen(_onEvent, onError: (_) {});
    unawaited(_open());
  }

  void _wipe() {
    _openGen++;
    _ticker?.cancel();
    _ticker = null;
    final id = _textureId;
    _textureId = null;
    _playing = false;
    _sideNote = null;
    if (id != null) unawaited(_channel.videoDispose(id).catchError((_) {}));
    if (!_disposing && mounted) setState(() {});
  }

  Future<void> _open() async {
    final gen = ++_openGen;
    try {
      final r = await _channel.videoOpen(widget.item.id);
      final id = _safeIntOrNull(r['textureId']);
      if (!mounted || gen != _openGen) {
        if (id != null && id >= 0) unawaited(_channel.videoDispose(id).catchError((_) {}));
        return;
      }
      if (id == null || id < 0) {
        setState(() => _error = '動画を再生できません（無効なテクスチャID）');
        return;
      }
      setState(() {
        _textureId = id;
        _muted = (r['muted'] as bool?) ?? true;
        _privateOutput = (r['privateOutput'] as bool?) ?? false;
        _softwareDecode = (r['softwareDecode'] as bool?) ?? false;
      });
      _ticker?.cancel();
      _ticker = Timer.periodic(const Duration(milliseconds: 500), (_) => unawaited(_poll()));
    } catch (e) {
      if (mounted && gen == _openGen) setState(() => _error = passErrorMessage(e));
    }
  }

  Future<void> _poll() async {
    final id = _textureId;
    if (_polling || id == null) return;
    _polling = true;
    try {
      final s = await _channel.videoStatus(id);
      if (!mounted || _textureId != id) return;
      final pos = _safeIntOrNull(s['positionMs']);
      final dur = _safeIntOrNull(s['durationMs']);
      setState(() {
        if (_scrubValue == null && pos != null && pos >= 0) _positionMs = pos;
        if (dur != null && dur >= 0) _durationMs = dur;
        _playing = (s['playing'] as bool?) ?? _playing;
        _muted = (s['muted'] as bool?) ?? _muted;
      });
    } catch (_) {
    } finally {
      _polling = false;
    }
  }

  void _onEvent(Map<Object?, Object?> e) {
    if (!mounted) return;
    switch (e['type']) {
      case 'videoSize':
        final eventTid = _safeIntOrNull(e['textureId']);
        if (eventTid != null && eventTid != _textureId) return;
        final rawW = e['width'];
        final rawH = e['height'];
        final w = rawW is num && rawW.isFinite ? rawW.toDouble() : 0.0;
        final h = rawH is num && rawH.isFinite ? rawH.toDouble() : 0.0;
        final rot = _safeIntOrNull(e['rotation']) ?? 0;
        if (w > 0 && h > 0) {
          final ratio = (rot.abs() % 180 == 90) ? (h / w) : (w / h);
          if (ratio.isFinite && ratio > 0) {
            setState(() => _aspect = ratio.clamp(0.25, 4.0));
          }
        }
      case 'videoError':
        final eventTid = _safeIntOrNull(e['textureId']);
        if (eventTid != null && eventTid != _textureId) return;
        final failedId = _textureId;
        _ticker?.cancel();
        _ticker = null;
        if (failedId != null) {
          unawaited(_channel.videoDispose(failedId).catchError((_) {}));
        }
        final msg = '${e['message'] ?? ''}'.trim();
        setState(() {
          _textureId = null;
          _playing = false;
          _scrubValue = null;
          _error = msg.isEmpty ? '再生できません' : '再生できません（$msg）';
        });
      case 'audioOutputs':
        setState(() => _privateOutput = e['privateConnected'] == true);
      case 'audioLeakRisk':
        setState(() {
          _muted = true;
          _playing = false;
        });
        showPassSnack(context, 'イヤホンが外れたため、一時停止してミュートしました');
    }
  }

  @override
  void dispose() {
    _disposing = true;
    _openGen++;
    _ctrl.unregisterWiper(_wipe);
    _ticker?.cancel();
    _events?.cancel();
    final id = _textureId;
    _textureId = null;
    if (id != null) unawaited(_channel.videoDispose(id).catchError((_) {}));
    super.dispose();
  }

  Future<void> _togglePlay() async {
    final id = _textureId;
    if (id == null || _togglingPlay) return;
    _togglingPlay = true;
    final targetPlaying = !_playing;
    try {
      if (targetPlaying) {
        await _channel.videoPlay(id);
      } else {
        await _channel.videoPause(id);
      }
      if (mounted && _textureId == id) setState(() => _playing = targetPlaying);
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    } finally {
      _togglingPlay = false;
    }
  }

  Future<void> _toggleMute() async {
    final id = _textureId;
    if (id == null || _togglingMute) return;
    _togglingMute = true;
    try {
      final wantUnmute = _muted;
      if (wantUnmute && !_privateOutput) {
        final ok = await showPassConfirm(
          context,
          title: 'スピーカーから音が出ます',
          body: 'イヤホンがつながっていません。ミュートを解除すると、周りの人に音声が聞こえる可能性があります。',
          confirm: 'ミュート解除',
        );
        if (!ok || !mounted || _textureId != id) return;
      }
      final nextMuted = !wantUnmute;
      await _channel.videoSetMuted(id, nextMuted);
      if (mounted && _textureId == id) setState(() => _muted = nextMuted);
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    } finally {
      _togglingMute = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final id = _textureId;
    final sliderValue = _scrubValue ?? (_durationMs > 0 ? (_positionMs / _durationMs).clamp(0.0, 1.0) : 0.0);
    return PassScaffold(
      title: widget.item.name,
      actions: [
        if (widget.notes.isNotEmpty)
          IconButton(
            tooltip: '金庫内メモを並べて表示',
            icon: const Icon(Icons.vertical_split_outlined, size: 20),
            onPressed: () async {
              final picked = await showModalBottomSheet<PassMediaItem>(
                context: context,
                builder: (sheet) => SafeArea(
                  child: ListView(
                    shrinkWrap: true,
                    children: [
                      for (final n in widget.notes)
                        ListTile(leading: const Icon(Icons.description_outlined), title: Text(n.name), onTap: () => Navigator.of(sheet).pop(n)),
                    ],
                  ),
                ),
              );
              if (picked != null && mounted) setState(() => _sideNote = picked);
            },
          ),
      ],
      body: LayoutBuilder(
        builder: (context, constraints) {
          final maxVideoHeight = (constraints.maxHeight * (_sideNote == null ? 0.56 : 0.36)).clamp(120.0, 480.0);
          return Column(
            children: [
              Container(
                color: Colors.black,
                width: double.infinity,
                constraints: BoxConstraints(maxHeight: maxVideoHeight),
                child: Center(
                  child: AspectRatio(
                    aspectRatio: _aspect,
                    child: id == null
                        ? Center(
                            child: _error != null
                                ? Padding(
                                    padding: const EdgeInsets.all(12),
                                    child: Text(_error!, textAlign: TextAlign.center, style: const TextStyle(color: Colors.white, fontSize: 12)),
                                  )
                                : const CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                          )
                        : Texture(textureId: id),
                  ),
                ),
              ),
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 8),
                child: Row(
                  children: [
                    IconButton(
                      key: const ValueKey('pass_video_play'),
                      icon: Icon(_playing ? Icons.pause_rounded : Icons.play_arrow_rounded),
                      onPressed: id == null ? null : _togglePlay,
                    ),
                    Expanded(
                      child: Slider(
                        value: sliderValue,
                        onChangeStart: id == null || _durationMs == 0 ? null : (v) => setState(() => _scrubValue = v),
                        onChanged: id == null || _durationMs == 0 ? null : (v) => setState(() => _scrubValue = v),
                        onChangeEnd: id == null || _durationMs == 0
                            ? null
                            : (v) {
                                final targetMs = (v * _durationMs).round().clamp(0, _durationMs);
                                setState(() {
                                  _positionMs = targetMs;
                                  _scrubValue = null;
                                });
                                unawaited(_channel.videoSeek(id, targetMs).catchError((_) {}));
                              },
                      ),
                    ),
                    IconButton(
                      key: const ValueKey('pass_video_mute'),
                      tooltip: _muted ? 'ミュート解除' : 'ミュート',
                      icon: Icon(_muted ? Icons.volume_off_rounded : Icons.volume_up_rounded),
                      onPressed: id == null ? null : _toggleMute,
                    ),
                  ],
                ),
              ),
              if (_sideNote == null)
                Expanded(
                  child: SingleChildScrollView(
                    padding: const EdgeInsets.fromLTRB(12, 0, 12, 12),
                    child: PassBanner(
                      icon: Icons.hearing_disabled_outlined,
                      text: '音声保護: 録音の遮断（他アプリ・システムとも不可）・ロック画面に表示しない・'
                          '${_privateOutput ? 'イヤホン接続中' : 'イヤホン未接続（スピーカー）'}'
                          '${_softwareDecode ? '・AOSP ソフトウェアデコード' : ''}\n'
                          'システムの自動字幕（Live Caption）は使えないため、メモを並べて表示できます。',
                    ),
                  ),
                )
              else ...[
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 12),
                  child: PassBanner(
                    icon: Icons.hearing_disabled_outlined,
                    text: '音声保護: ${_privateOutput ? 'イヤホン接続中' : 'イヤホン未接続（スピーカー）'}${_softwareDecode ? '・AOSP ソフトウェアデコード' : ''}',
                  ),
                ),
                Expanded(
                  child: Container(
                    margin: const EdgeInsets.all(12),
                    decoration: BoxDecoration(border: Border.all(color: DaytoolColors.border), borderRadius: BorderRadius.circular(8)),
                    child: PassTextView(key: ValueKey(_sideNote!.id), item: _sideNote!, embedded: true),
                  ),
                ),
              ],
            ],
          );
        },
      ),
    );
  }
}
