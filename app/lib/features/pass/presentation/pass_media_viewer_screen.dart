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
                  targetWidth: width,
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
  bool _dirty = false;
  String? _error;
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
    unawaited(_load());
  }

  void _wipe() {
    _controller.clear();
    _editing = false;
  }

  @override
  void dispose() {
    _ctrl.unregisterWiper(_wipe);
    _controller.clear();
    _controller.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    try {
      final bytes = await ref.read(passChannelProvider).mediaRead(widget.item.id);
      final text = utf8.decode(bytes, allowMalformed: true);
      bytes.fillRange(0, bytes.length, 0);
      if (mounted) {
        setState(() {
          _controller.text = text;
          _loading = false;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = passErrorMessage(e);
          _loading = false;
        });
      }
    }
  }

  Future<void> _save() async {
    try {
      await ref.read(passChannelProvider).mediaSaveText(widget.item.id, Uint8List.fromList(utf8.encode(_controller.text)));
      if (!mounted) return;
      setState(() {
        _dirty = false;
        _editing = false;
      });
      showPassSnack(context, '暗号化して保存しました');
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    }
  }

  Widget _body() {
    if (_loading) return const Center(child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink));
    if (_error != null) return Padding(padding: const EdgeInsets.all(12), child: PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger));
    if (_editing) {
      return Padding(
        padding: const EdgeInsets.all(12),
        child: PassSecureTextField(
          controller: _controller,
          minLines: 12,
          maxLines: null,
          fieldKey: const ValueKey('pass_text_editor'),
          onChanged: (_) => setState(() => _dirty = true),
        ),
      );
    }
    final channel = ref.read(passChannelProvider);
    return SingleChildScrollView(
      padding: const EdgeInsets.all(14),
      child: widget.item.isMarkdown
          ? MarkdownLite(_controller.text)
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
            TextButton(key: const ValueKey('pass_text_save'), onPressed: _dirty ? _save : null, child: const Text('保存'))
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
  double _aspect = 16 / 9;
  int _durationMs = 0;
  int _positionMs = 0;
  String? _error;
  Timer? _ticker;
  StreamSubscription<Map<Object?, Object?>>? _events;
  PassMediaItem? _sideNote;
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);
  late final PassChannel _channel = ref.read(passChannelProvider);

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
    _events = _channel.events.listen(_onEvent, onError: (_) {});
    unawaited(_open());
  }

  void _wipe() {
    _ticker?.cancel();
    final id = _textureId;
    _textureId = null;
    if (id != null) unawaited(_channel.videoDispose(id).catchError((_) {}));
  }

  Future<void> _open() async {
    try {
      final r = await _channel.videoOpen(widget.item.id);
      final id = (r['textureId'] as num?)?.toInt();
      if (!mounted) {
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
      _ticker = Timer.periodic(const Duration(milliseconds: 500), (_) => _poll());
    } catch (e) {
      if (mounted) setState(() => _error = passErrorMessage(e));
    }
  }

  Future<void> _poll() async {
    final id = _textureId;
    if (id == null) return;
    try {
      final s = await _channel.videoStatus(id);
      if (!mounted || _textureId != id) return;
      setState(() {
        _positionMs = (s['positionMs'] as num?)?.toInt() ?? _positionMs;
        _durationMs = (s['durationMs'] as num?)?.toInt() ?? _durationMs;
        _playing = (s['playing'] as bool?) ?? _playing;
        _muted = (s['muted'] as bool?) ?? _muted;
      });
    } catch (_) {}
  }

  void _onEvent(Map<Object?, Object?> e) {
    if (!mounted) return;
    switch (e['type']) {
      case 'videoSize':
        final w = (e['width'] as num?)?.toDouble() ?? 16;
        final h = (e['height'] as num?)?.toDouble() ?? 9;
        final rot = (e['rotation'] as num?)?.toInt() ?? 0;
        if (w.isFinite && h.isFinite && w > 0 && h > 0) {
          setState(() => _aspect = rot == 90 || rot == 270 ? h / w : w / h);
        }
      case 'videoError':
        setState(() => _error = '再生できません（${e['message']}）');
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
    _ctrl.unregisterWiper(_wipe);
    _ticker?.cancel();
    _events?.cancel();
    final id = _textureId;
    _textureId = null;
    if (id != null) unawaited(_channel.videoDispose(id).catchError((_) {}));
    super.dispose();
  }

  Future<void> _toggleMute() async {
    final id = _textureId;
    if (id == null) return;
    if (_muted && !_privateOutput) {
      final ok = await showPassConfirm(
        context,
        title: 'スピーカーから音が出ます',
        body: 'イヤホンがつながっていません。ミュートを解除すると、周りの人に音声が聞こえる可能性があります。',
        confirm: 'ミュート解除',
      );
      if (!ok || !mounted || _textureId != id) return;
    }
    try {
      await _channel.videoSetMuted(id, !_muted);
      if (mounted && _textureId == id) setState(() => _muted = !_muted);
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    }
  }

  @override
  Widget build(BuildContext context) {
    final id = _textureId;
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
      body: Column(
        children: [
          AspectRatio(
            aspectRatio: _aspect,
            child: Container(
              color: Colors.black,
              child: id == null
                  ? Center(
                      child: _error != null
                          ? Text(_error!, style: const TextStyle(color: Colors.white, fontSize: 12))
                          : const CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                    )
                  : Texture(textureId: id),
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8),
            child: Row(
              children: [
                IconButton(
                  key: const ValueKey('pass_video_play'),
                  icon: Icon(_playing ? Icons.pause_rounded : Icons.play_arrow_rounded),
                  onPressed: id == null
                      ? null
                      : () async {
                          try {
                            if (_playing) {
                              await _channel.videoPause(id);
                            } else {
                              await _channel.videoPlay(id);
                            }
                            if (mounted && _textureId == id) setState(() => _playing = !_playing);
                          } catch (e) {
                            if (context.mounted) showPassSnack(context, passErrorMessage(e));
                          }
                        },
                ),
                Expanded(
                  child: Slider(
                    value: _durationMs > 0 ? (_positionMs / _durationMs).clamp(0.0, 1.0) : 0,
                    onChanged: id == null || _durationMs == 0
                        ? null
                        : (v) => unawaited(_channel.videoSeek(id, (v * _durationMs).round()).catchError((_) {})),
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
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12),
            child: PassBanner(
              icon: Icons.hearing_disabled_outlined,
              text: '音声保護: 録音の遮断（他アプリ・システムとも不可）・ロック画面に表示しない・'
                  '${_privateOutput ? 'イヤホン接続中' : 'イヤホン未接続（スピーカー）'}'
                  '${_softwareDecode ? '・AOSP ソフトウェアデコード' : ''}\n'
                  'システムの自動字幕（Live Caption）は使えないため、メモを並べて表示できます。',
            ),
          ),
          if (_sideNote != null)
            Expanded(
              child: Container(
                margin: const EdgeInsets.all(12),
                decoration: BoxDecoration(border: Border.all(color: DaytoolColors.border), borderRadius: BorderRadius.circular(8)),
                child: PassTextView(key: ValueKey(_sideNote!.id), item: _sideNote!, embedded: true),
              ),
            ),
        ],
      ),
    );
  }
}
