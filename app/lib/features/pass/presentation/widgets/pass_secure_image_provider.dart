import 'dart:async';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/scheduler.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/theme/daytool_theme.dart';

/// Every decoded PASS image alive right now. [disposeAll] runs on lock / leaving PASS:
/// each widget drops its image (so nothing paints it again) and the GPU / native bitmap
/// is released at once with `ui.Image.dispose()`.
class PassSecureImageRegistry {
  PassSecureImageRegistry._();

  static final Set<_PassSecureImageState> _live = {};

  static int get liveCount => _live.length;

  static void _add(_PassSecureImageState s) => _live.add(s);

  static void _remove(_PassSecureImageState s) => _live.remove(s);

  /// Releases every decoded image and clears Flutter's image caches as well.
  static void disposeAll() {
    for (final s in _live.toList()) {
      s._revoke();
    }
    PaintingBinding.instance.imageCache.clear();
    PaintingBinding.instance.imageCache.clearLiveImages();
  }
}

/// Decrypted image shown without Flutter's [ImageCache]: the bytes are decoded straight
/// into a [ui.Image] at display size (never full resolution unless needed), the
/// decrypted bytes are zero-filled right after decoding, and the image is disposed
/// explicitly when the widget goes away or PASS locks.
class PassSecureImage extends StatefulWidget {
  const PassSecureImage({
    super.key,
    required this.load,
    this.targetWidth,
    this.fit = BoxFit.cover,
    this.placeholder,
  });

  /// Returns freshly decrypted bytes (this widget zero-fills them after decoding).
  final Future<Uint8List> Function() load;

  /// Decode width in physical pixels (null = intrinsic size).
  final int? targetWidth;
  final BoxFit fit;
  final Widget? placeholder;

  @override
  State<PassSecureImage> createState() => _PassSecureImageState();
}

class _PassSecureImageState extends State<PassSecureImage> {
  ui.Image? _image;
  final Set<ui.Image> _pendingDispose = {};
  bool _failed = false;
  int _generation = 0;

  @override
  void initState() {
    super.initState();
    PassSecureImageRegistry._add(this);
    unawaited(_decode());
  }

  void _disposeImage(ui.Image? img) {
    if (img == null) return;
    if (!mounted) {
      img.dispose();
      return;
    }
    _pendingDispose.add(img);
    SchedulerBinding.instance.addPostFrameCallback((_) {
      if (_pendingDispose.remove(img)) {
        img.dispose();
      }
    });
  }

  @override
  void didUpdateWidget(covariant PassSecureImage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.targetWidth != widget.targetWidth) {
      final oldImg = _image;
      _image = null;
      _failed = false;
      _disposeImage(oldImg);
      unawaited(_decode());
    }
  }

  Future<void> _decode() async {
    final gen = ++_generation;
    Uint8List? bytes;
    ui.Image? decoded;
    try {
      bytes = await widget.load();
      if (!mounted || gen != _generation) return;
      if (bytes.isEmpty) {
        setState(() => _failed = true);
        return;
      }
      final tw = (widget.targetWidth != null && widget.targetWidth! > 0) ? widget.targetWidth : null;
      final codec = await ui.instantiateImageCodec(bytes, targetWidth: tw);
      bytes.fillRange(0, bytes.length, 0);
      bytes = null;
      final ui.FrameInfo frame;
      try {
        frame = await codec.getNextFrame();
      } finally {
        codec.dispose();
      }
      decoded = frame.image;
      if (!mounted || gen != _generation) {
        return;
      }
      final prev = _image;
      final next = decoded;
      decoded = null;
      setState(() {
        _failed = false;
        _image = next;
      });
      _disposeImage(prev);
    } catch (_) {
      if (mounted && gen == _generation) setState(() => _failed = true);
    } finally {
      decoded?.dispose();
      bytes?.fillRange(0, bytes.length, 0);
    }
  }

  /// Lock: drop the reference first (marks the element dirty, so the next frame paints
  /// nothing), then release the image safely after the frame.
  void _revoke() {
    _generation++;
    final img = _image;
    _image = null;
    if (mounted) {
      final phase = SchedulerBinding.instance.schedulerPhase;
      if (phase == SchedulerPhase.idle || phase == SchedulerPhase.postFrameCallbacks) {
        setState(() {});
      } else {
        SchedulerBinding.instance.addPostFrameCallback((_) {
          if (mounted) setState(() {});
        });
      }
    }
    _disposeImage(img);
  }

  @override
  void dispose() {
    PassSecureImageRegistry._remove(this);
    _generation++;
    _image?.dispose();
    _image = null;
    for (final img in _pendingDispose) {
      img.dispose();
    }
    _pendingDispose.clear();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final img = _image;
    if (img != null) {
      return RawImage(image: img, fit: widget.fit, filterQuality: FilterQuality.medium);
    }
    if (_failed) {
      return const Center(child: Icon(Icons.broken_image_outlined, size: 20, color: DaytoolColors.inkMuted));
    }
    return widget.placeholder ?? const ColoredBox(color: DaytoolColors.surfaceElevated);
  }
}
