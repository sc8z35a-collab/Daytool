import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/motion/daytool_motion.dart';
import '../../../../core/platform/video_player_channel.dart';
import '../../../../core/providers.dart';
import '../../../../core/theme/daytool_theme.dart';
import '../../domain/media_clip.dart';
import '../../domain/timeline_math.dart';

/// In-app media preview player launched on tapping a clip in the timeline.
/// Videos play smoothly via native GPU Texture + Android MediaPlayer;
/// images open with crisp pinch-to-zoom inspection.
Future<void> showMediaPreviewModal(
  BuildContext context, {
  required MediaClip clip,
  required VoidCallback onOpenDurationEdit,
  required VoidCallback onOpenFileInfo,
}) {
  return showGeneralDialog<void>(
    context: context,
    barrierDismissible: true,
    barrierLabel: 'メディアプレビューを閉じる',
    barrierColor: DaytoolColors.ink.withValues(alpha: 0.72),
    transitionDuration: DaytoolMotion.standard,
    pageBuilder: (dialogCtx, _, _) => MediaPreviewModal(
      clip: clip,
      onOpenDurationEdit: () {
        if (dialogCtx.mounted && (ModalRoute.of(dialogCtx)?.isCurrent ?? false)) {
          Navigator.of(dialogCtx).pop();
        }
        onOpenDurationEdit();
      },
      onOpenFileInfo: () {
        if (dialogCtx.mounted && (ModalRoute.of(dialogCtx)?.isCurrent ?? false)) {
          Navigator.of(dialogCtx).pop();
        }
        onOpenFileInfo();
      },
    ),
    transitionBuilder: (ctx, anim, _, child) {
      if (DaytoolMotion.reduceMotion(ctx)) return child;
      final curved = CurvedAnimation(parent: anim, curve: DaytoolMotion.snappy);
      return FadeTransition(
        opacity: curved,
        child: ScaleTransition(
          scale: Tween<double>(begin: 0.94, end: 1.0).animate(curved),
          child: child,
        ),
      );
    },
  );
}

class MediaPreviewModal extends ConsumerStatefulWidget {
  const MediaPreviewModal({
    super.key,
    required this.clip,
    required this.onOpenDurationEdit,
    required this.onOpenFileInfo,
  });

  final MediaClip clip;
  final VoidCallback onOpenDurationEdit;
  final VoidCallback onOpenFileInfo;

  @override
  ConsumerState<MediaPreviewModal> createState() => _MediaPreviewModalState();
}

class _MediaPreviewModalState extends ConsumerState<MediaPreviewModal> {
  NativeVideoSession? _videoSession;
  Uint8List? _imageBytes;
  bool _loading = true;
  String? _error;

  bool _isPlaying = false;
  bool _muted = false;
  int _positionMs = 0;
  int _durationMs = 0;
  Timer? _pollTimer;

  @override
  void initState() {
    super.initState();
    _initPreview();
  }

  bool _polling = false;
  bool _seeking = false;
  int _seekSeq = 0;
  int? _scrubPositionMs;

  /// Native session opened for this modal; released in [dispose] even when the
  /// modal closes while playback is still being set up.
  NativeVideoSession? _openedSession;
  late final VideoPlayerChannel _player = ref.read(videoPlayerChannelProvider);

  int get _trimStartMs =>
      (widget.clip.trimStartTicks < 0 ? 0 : widget.clip.trimStartTicks) *
      kTickDurationMs;
  int get _trimEndMs =>
      (widget.clip.trimEndTicks < 0 ? 0 : widget.clip.trimEndTicks) *
      kTickDurationMs;

  @override
  void dispose() {
    _pollTimer?.cancel();
    _pollTimer = null;
    final session = _openedSession;
    _openedSession = null;
    if (session != null) {
      unawaited(_player.dispose(session.textureId).catchError((_) {}));
    }
    super.dispose();
  }

  Future<void> _initPreview() async {
    if (widget.clip.isVideo) {
      await _initVideo();
    } else {
      await _initImage();
    }
  }

  Future<void> _initVideo() async {
    try {
      final player = _player;
      final session = await player.open(widget.clip.uri);
      if (!mounted) {
        try {
          await player.dispose(session.textureId);
        } catch (_) {}
        return;
      }
      _openedSession = session;
      await player.setLooping(session.textureId, true);
      final effectiveDur = session.durationMs > 0
          ? session.durationMs
          : widget.clip.sourceDurationMs;
      final trimStartMs = _trimStartMs;
      if (trimStartMs > 0 && effectiveDur > 0 && trimStartMs < effectiveDur) {
        await player.seekTo(session.textureId, trimStartMs);
      }
      if (!mounted) return;
      await player.play(session.textureId);
      if (!mounted) return;

      final clampedStart =
          effectiveDur > 0 ? trimStartMs.clamp(0, effectiveDur) : trimStartMs;
      setState(() {
        _videoSession = session;
        _durationMs = effectiveDur;
        _positionMs = clampedStart;
        _isPlaying = true;
        _loading = false;
      });

      _pollTimer = Timer.periodic(const Duration(milliseconds: 120), (_) => _poll());
    } catch (e) {
      final leaked = _openedSession;
      _openedSession = null;
      if (leaked != null) {
        try {
          await _player.dispose(leaked.textureId);
        } catch (_) {}
      }
      if (mounted) {
        setState(() {
          _loading = false;
          _error = '動画を再生できませんでした';
        });
      }
    }
  }

  /// Mirrors the native position, and loops inside the trimmed IN/OUT range so the
  /// preview shows exactly what will be exported.
  Future<void> _poll() async {
    final s = _videoSession;
    if (s == null || !mounted || _polling || _seeking || _scrubPositionMs != null) return;
    _polling = true;
    try {
      final st = await _player.getStatus(s.textureId);
      if (!mounted || _seeking || _scrubPositionMs != null) return;
      final trimStart = _trimStartMs;
      final trimEnd = _trimEndMs;
      final trimmedEnd = trimEnd > 0 && (_durationMs <= 0 || trimEnd < _durationMs - 60);
      final hitEnd = st.isPlaying && trimmedEnd && st.positionMs >= trimEnd;
      final wrappedBeforeStart = st.isPlaying &&
          trimStart > 0 &&
          (_durationMs <= 0 || trimStart < _durationMs) &&
          st.positionMs < trimStart - 150;
      if (hitEnd || wrappedBeforeStart) {
        await _player.seekTo(s.textureId, trimStart);
        if (!mounted) return;
        setState(() {
          _positionMs = trimStart;
          _isPlaying = true;
        });
        return;
      }
      setState(() {
        _positionMs = st.positionMs;
        _isPlaying = st.isPlaying;
      });
    } catch (_) {
      // Player already released or busy: try again on the next tick.
    } finally {
      _polling = false;
    }
  }

  Future<void> _initImage() async {
    try {
      final bytes = await ref.read(mediaPickerChannelProvider).loadThumbnail(
            uri: widget.clip.uri,
            isVideo: false,
            sizePx: 1280,
          );
      if (!mounted) return;
      setState(() {
        _imageBytes = bytes;
        _loading = false;
        if (bytes == null || bytes.isEmpty) {
          _error = '画像を読み込めませんでした';
        }
      });
    } catch (_) {
      if (mounted) {
        setState(() {
          _loading = false;
          _error = '画像を読み込めませんでした';
        });
      }
    }
  }

  Future<void> _togglePlay() async {
    final s = _videoSession;
    if (s == null) return;
    final wasPlaying = _isPlaying;
    try {
      if (wasPlaying) {
        await _player.pause(s.textureId);
      } else {
        await _player.play(s.textureId);
      }
    } catch (_) {
      return;
    }
    if (mounted) setState(() => _isPlaying = !wasPlaying);
  }

  Future<void> _toggleMute() async {
    final s = _videoSession;
    if (s == null) return;
    final next = !_muted;
    try {
      await _player.setVolume(s.textureId, next ? 0.0 : 1.0);
    } catch (_) {
      return;
    }
    if (mounted) setState(() => _muted = next);
  }

  Future<void> _seekTo(int ms) async {
    final s = _videoSession;
    if (s == null) return;
    final clampedMs = _durationMs > 0 ? ms.clamp(0, _durationMs) : (ms < 0 ? 0 : ms);
    final seq = ++_seekSeq;
    _seeking = true;
    try {
      await _player.seekTo(s.textureId, clampedMs);
    } catch (_) {
      return;
    } finally {
      if (seq == _seekSeq) _seeking = false;
    }
    if (mounted && seq == _seekSeq) setState(() => _positionMs = clampedMs);
  }

  String _fmtMs(int ms) {
    final sec = (ms / 1000.0).clamp(0.0, 99999.0);
    final mins = sec ~/ 60;
    final rem = sec - mins * 60;
    return '${mins.toString().padLeft(2, '0')}:${rem.toStringAsFixed(1).padLeft(4, '0')}';
  }

  @override
  Widget build(BuildContext context) {
    final clip = widget.clip;

    // showGeneralDialog adds no Material: without this, the Slider, IconButtons and
    // InkWells in the preview threw "No Material widget found" (grey error boxes).
    return Material(
      type: MaterialType.transparency,
      child: _buildContent(context, clip),
    );
  }

  Widget _buildContent(BuildContext context, MediaClip clip) {
    return SafeArea(
      child: Center(
        child: Container(
          margin: const EdgeInsets.all(16),
          constraints: const BoxConstraints(maxWidth: 540, maxHeight: 680),
          decoration: BoxDecoration(
            color: DaytoolColors.background,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: DaytoolColors.borderStrong, width: 0.8),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              // Header
              Padding(
                padding: const EdgeInsets.fromLTRB(14, 10, 8, 8),
                child: Row(
                  children: [
                    Icon(
                      clip.isVideo ? Icons.play_circle_outline : Icons.image_outlined,
                      size: 18,
                      color: DaytoolColors.ink,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        clip.displayName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w600,
                          color: DaytoolColors.ink,
                        ),
                      ),
                    ),
                    IconButton(
                      tooltip: '閉じる',
                      icon: const Icon(Icons.close_rounded, size: 20),
                      onPressed: () {
                        if (ModalRoute.of(context)?.isCurrent ?? false) {
                          Navigator.of(context).pop();
                        }
                      },
                    ),
                  ],
                ),
              ),
              const Divider(),

              // Media Viewport
              Flexible(
                child: Container(
                  color: DaytoolColors.ink,
                  constraints: const BoxConstraints(minHeight: 220, maxHeight: 420),
                  alignment: Alignment.center,
                  child: _loading
                      ? const SizedBox(
                          width: 24,
                          height: 24,
                          child: CircularProgressIndicator(
                            strokeWidth: 1.8,
                            color: DaytoolColors.background,
                          ),
                        )
                      : _error != null
                          ? Text(
                              _error!,
                              style: const TextStyle(
                                color: DaytoolColors.background,
                                fontSize: 12,
                              ),
                            )
                          : clip.isVideo && _videoSession != null
                              ? GestureDetector(
                                  onTap: _togglePlay,
                                  child: Stack(
                                    alignment: Alignment.center,
                                    children: [
                                      AspectRatio(
                                        aspectRatio: _videoSession!.aspectRatio.isFinite
                                            ? _videoSession!.aspectRatio.clamp(0.25, 4.0)
                                            : 16.0 / 9.0,
                                        child: Texture(
                                          textureId: _videoSession!.textureId,
                                        ),
                                      ),
                                      AnimatedOpacity(
                                        opacity: _isPlaying ? 0.0 : 1.0,
                                        duration: DaytoolMotion.fast,
                                        child: Container(
                                          width: 52,
                                          height: 52,
                                          decoration: BoxDecoration(
                                            color: DaytoolColors.ink
                                                .withValues(alpha: 0.65),
                                            shape: BoxShape.circle,
                                          ),
                                          child: const Icon(
                                            Icons.play_arrow_rounded,
                                            color: DaytoolColors.background,
                                            size: 30,
                                          ),
                                        ),
                                      ),
                                    ],
                                  ),
                                )
                              : _imageBytes != null
                                  ? InteractiveViewer(
                                      minScale: 1.0,
                                      maxScale: 4.0,
                                      child: Image.memory(
                                        _imageBytes!,
                                        fit: BoxFit.contain,
                                        errorBuilder: (_, _, _) => const Text(
                                          '画像を読み込めませんでした',
                                          style: TextStyle(
                                            color: DaytoolColors.background,
                                            fontSize: 12,
                                          ),
                                        ),
                                      ),
                                    )
                                  : const SizedBox.shrink(),
                ),
              ),

              // Video Playback Controls
              if (clip.isVideo && _videoSession != null) ...[
                Padding(
                  padding: const EdgeInsets.fromLTRB(12, 8, 12, 0),
                  child: Column(
                    children: [
                      Slider(
                        min: 0,
                        max: (_durationMs > 0 ? _durationMs : 1).toDouble(),
                        value: (_scrubPositionMs ?? _positionMs)
                            .clamp(0, _durationMs > 0 ? _durationMs : 1)
                            .toDouble(),
                        onChangeStart: (v) => setState(() => _scrubPositionMs = v.round()),
                        onChanged: (v) => setState(() => _scrubPositionMs = v.round()),
                        onChangeEnd: (v) {
                          final target = v.round();
                          setState(() {
                            _positionMs = target;
                            _scrubPositionMs = null;
                          });
                          unawaited(_seekTo(target));
                        },
                      ),
                      Row(
                        children: [
                          IconButton(
                            onPressed: _togglePlay,
                            icon: Icon(
                              _isPlaying
                                  ? Icons.pause_rounded
                                  : Icons.play_arrow_rounded,
                              size: 22,
                            ),
                          ),
                          IconButton(
                            onPressed: _toggleMute,
                            icon: Icon(
                              _muted
                                  ? Icons.volume_off_outlined
                                  : Icons.volume_up_outlined,
                              size: 19,
                            ),
                          ),
                          Expanded(
                            child: Text(
                              '${_fmtMs(_scrubPositionMs ?? _positionMs)} / ${_fmtMs(_durationMs)}',
                              textAlign: TextAlign.right,
                              style: DaytoolTheme.monoNumeric.copyWith(
                                fontSize: 11,
                                color: DaytoolColors.inkSecondary,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ],

              const Divider(),
              // Bottom Quick Actions
              Padding(
                padding: const EdgeInsets.fromLTRB(12, 8, 12, 10),
                // The buttons wrap onto a second line where they do not fit next to the
                // length (they overflowed on 360dp phones even at the default font size)
                child: Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Expanded(
                      flex: 2,
                      child: Text(
                        '出力尺 ${TimelineMath.formatTicks(clip.effectiveTicks)}',
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 11,
                          color: DaytoolColors.inkSecondary,
                        ),
                      ),
                    ),
                    Flexible(
                      flex: 5,
                      child: Wrap(
                        alignment: WrapAlignment.end,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        spacing: 4,
                        runSpacing: 4,
                        children: [
                          TextButton.icon(
                            onPressed: widget.onOpenFileInfo,
                            icon: const Icon(Icons.info_outline_rounded, size: 15),
                            label: const Text('ファイル情報', style: TextStyle(fontSize: 12)),
                          ),
                          OutlinedButton.icon(
                            onPressed: widget.onOpenDurationEdit,
                            icon: const Icon(Icons.timer_outlined, size: 15),
                            label: const Text('動画の長さ', style: TextStyle(fontSize: 12)),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
