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
        Navigator.of(dialogCtx).pop();
        onOpenDurationEdit();
      },
      onOpenFileInfo: () {
        Navigator.of(dialogCtx).pop();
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

  @override
  void dispose() {
    _pollTimer?.cancel();
    final session = _videoSession;
    if (session != null) {
      unawaited(ref.read(videoPlayerChannelProvider).dispose(session.textureId));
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
      final player = ref.read(videoPlayerChannelProvider);
      final session = await player.open(widget.clip.uri);
      if (!mounted) {
        await player.dispose(session.textureId);
        return;
      }
      await player.setLooping(session.textureId, true);
      final trimStartMs = widget.clip.trimStartTicks * kTickDurationMs;
      if (trimStartMs > 0 && trimStartMs < session.durationMs) {
        await player.seekTo(session.textureId, trimStartMs);
      }
      await player.play(session.textureId);

      setState(() {
        _videoSession = session;
        _durationMs = session.durationMs > 0
            ? session.durationMs
            : widget.clip.sourceDurationMs;
        _positionMs = trimStartMs;
        _isPlaying = true;
        _loading = false;
      });

      _pollTimer = Timer.periodic(const Duration(milliseconds: 120), (_) async {
        final s = _videoSession;
        if (s == null || !mounted) return;
        final st = await player.getStatus(s.textureId);
        if (!mounted) return;
        setState(() {
          _positionMs = st.positionMs;
          _isPlaying = st.isPlaying;
        });
      });
    } catch (e) {
      if (mounted) {
        setState(() {
          _loading = false;
          _error = '動画を再生できませんでした';
        });
      }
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
    final player = ref.read(videoPlayerChannelProvider);
    if (_isPlaying) {
      await player.pause(s.textureId);
      setState(() => _isPlaying = false);
    } else {
      await player.play(s.textureId);
      setState(() => _isPlaying = true);
    }
  }

  Future<void> _toggleMute() async {
    final s = _videoSession;
    if (s == null) return;
    final next = !_muted;
    await ref.read(videoPlayerChannelProvider).setVolume(s.textureId, next ? 0.0 : 1.0);
    setState(() => _muted = next);
  }

  Future<void> _seekTo(int ms) async {
    final s = _videoSession;
    if (s == null) return;
    await ref.read(videoPlayerChannelProvider).seekTo(s.textureId, ms);
    setState(() => _positionMs = ms);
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
                      onPressed: () => Navigator.of(context).pop(),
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
                                        aspectRatio: _videoSession!.aspectRatio
                                            .clamp(0.25, 4.0),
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
                        value: _positionMs
                            .clamp(0, _durationMs > 0 ? _durationMs : 1)
                            .toDouble(),
                        onChanged: (v) => _seekTo(v.round()),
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
                          const Spacer(),
                          Text(
                            '${_fmtMs(_positionMs)} / ${_fmtMs(_durationMs)}',
                            style: DaytoolTheme.monoNumeric.copyWith(
                              fontSize: 11,
                              color: DaytoolColors.inkSecondary,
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
                child: Row(
                  children: [
                    Text(
                      '出力尺 ${TimelineMath.formatTicks(clip.effectiveTicks)}',
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 11,
                        color: DaytoolColors.inkSecondary,
                      ),
                    ),
                    const Spacer(),
                    TextButton.icon(
                      onPressed: widget.onOpenFileInfo,
                      icon: const Icon(Icons.info_outline_rounded, size: 15),
                      label: const Text('ファイル情報', style: TextStyle(fontSize: 12)),
                    ),
                    const SizedBox(width: 4),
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
      ),
    );
  }
}
