import '../../../core/platform/device_spec_channel.dart';
import '../domain/export_preset.dart';

enum EncoderBackend {
  hwMediaCodec('hw_mediacodec', 'HW MediaCodec'),
  swFfmpeg('sw_ffmpeg', 'SW Full GPL');

  const EncoderBackend(this.id, this.label);
  final String id;
  final String label;
}

class SelectedEncoder {
  const SelectedEncoder({
    required this.backend,
    required this.ffmpegEncoderName,
    required this.supportsCbr,
    this.fallbackReason,
  });

  final EncoderBackend backend;
  final String ffmpegEncoderName;
  final bool supportsCbr;
  final String? fallbackReason;

  bool get isHardware => backend == EncoderBackend.hwMediaCodec;
}

class CodecSelector {
  const CodecSelector._();

  static const Map<String, String> _hwEncoderByCodec = {
    'h264': 'h264_mediacodec',
    'hevc': 'hevc_mediacodec',
    'vp9': 'vp9_mediacodec',
    'av1': 'av1_mediacodec',
    'mpeg4': 'mpeg4_mediacodec',
  };

  static const Map<String, String> _swEncoderByCodec = {
    'h264': 'libx264',
    'hevc': 'libx265',
    'vp9': 'libvpx-vp9',
    'av1': 'libaom-av1',
    'mpeg4': 'mpeg4',
    'prores': 'prores_ks',
  };

  static String _inferResolutionId(OutputDimensions dims) {
    final shortSide = dims.width <= dims.height ? dims.width : dims.height;
    if (shortSide >= 4000) return ResolutionPreset.p4320.id;
    if (shortSide >= 2000) return ResolutionPreset.p2160.id;
    if (shortSide >= 1300) return ResolutionPreset.p1440.id;
    if (shortSide >= 900) return ResolutionPreset.p1080.id;
    if (shortSide >= 600) return ResolutionPreset.p720.id;
    if (shortSide >= 320) return ResolutionPreset.p360.id;
    return ResolutionPreset.p240.id;
  }

  /// Selects Android hardware MediaCodec encoder when BOTH:
  ///   1) Probed DeviceSpec reports a true HW encoder supporting requested WxH/FPS/bitrate
  ///   2) The bundled FFmpeg binary exposes the corresponding `*_mediacodec` encoder
  /// Otherwise cleanly selects the Full GPL software encoder.
  static SelectedEncoder select({
    required ExportFormat format,
    required OutputDimensions dimensions,
    required int fps,
    required int videoBitrateBps,
    required DeviceSpec? deviceSpec,
    Set<String>? availableFfmpegEncoders,
    bool forceSoftware = false,
    String? resolutionId,
  }) {
    final swName = _swEncoderByCodec[format.videoCodec] ?? 'libx264';

    if (forceSoftware) {
      return SelectedEncoder(
        backend: EncoderBackend.swFfmpeg,
        ffmpegEncoderName: swName,
        supportsCbr: !format.isProRes,
        fallbackReason: 'ソフトウェアエンコード設定を使用',
      );
    }

    final hwName = _hwEncoderByCodec[format.videoCodec];
    if (hwName == null) {
      // ProRes has no Android MediaCodec HW encoder -> SW prores_ks
      return SelectedEncoder(
        backend: EncoderBackend.swFfmpeg,
        ffmpegEncoderName: swName,
        supportsCbr: false,
        fallbackReason: 'ProRes はソフトウェアエンコード専用',
      );
    }

    if (availableFfmpegEncoders != null &&
        !availableFfmpegEncoders.contains(hwName)) {
      return SelectedEncoder(
        backend: EncoderBackend.swFfmpeg,
        ffmpegEncoderName: swName,
        supportsCbr: true,
        fallbackReason: 'FFmpeg に $hwName が未収録のため SW を使用',
      );
    }

    final cap = deviceSpec?.capabilityFor(format.videoCodec);
    if (cap == null || !cap.available || !cap.hardwareAccelerated) {
      return SelectedEncoder(
        backend: EncoderBackend.swFfmpeg,
        ffmpegEncoderName: swName,
        supportsCbr: true,
        fallbackReason: '端末が ${format.videoCodec.toUpperCase()} HW エンコーダ非対応',
      );
    }

    if (!cap.supportsConfig(
      width: dimensions.width,
      height: dimensions.height,
      fps: fps,
      bitrateBps: videoBitrateBps,
    )) {
      return SelectedEncoder(
        backend: EncoderBackend.swFfmpeg,
        ffmpegEncoderName: swName,
        supportsCbr: true,
        fallbackReason: '要求品質が端末 HW 上限を超過したため SW へフォールバック',
      );
    }

    final effectiveResId = resolutionId ?? _inferResolutionId(dimensions);
    final perResFps = cap.fpsRangeForResolutionId(effectiveResId);
    if (perResFps != null &&
        (fps > perResFps.maxFps || fps < perResFps.minFps)) {
      return SelectedEncoder(
        backend: EncoderBackend.swFfmpeg,
        ffmpegEncoderName: swName,
        supportsCbr: true,
        fallbackReason:
            '要求 FPS (${fps}fps) が解像度 $effectiveResId の端末 HW 上限 (${perResFps.minFps}〜${perResFps.maxFps}fps) を超過したため SW へフォールバック',
      );
    }

    return SelectedEncoder(
      backend: EncoderBackend.hwMediaCodec,
      ffmpegEncoderName: hwName,
      supportsCbr: cap.supportsCbr,
    );
  }

  /// Returns software fallback encoder for the given format when HW encoding fails at runtime.
  static SelectedEncoder softwareFallbackFor(ExportFormat format, {String? reason}) {
    return SelectedEncoder(
      backend: EncoderBackend.swFfmpeg,
      ffmpegEncoderName: _swEncoderByCodec[format.videoCodec] ?? 'libx264',
      supportsCbr: !format.isProRes,
      fallbackReason: reason ?? 'HW MediaCodec 実行エラーのため SW へ自動切替',
    );
  }
}
