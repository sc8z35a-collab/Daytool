import 'dart:math' as math;

enum FitMode {
  fit('fit', 'Fit（黒帯）'),
  fill('fill', 'Fill（中央切り抜き）'),
  blur('blur', 'Blur（背景ぼかし）');

  const FitMode(this.id, this.labelJa);
  final String id;
  final String labelJa;

  static FitMode fromId(String id) =>
      FitMode.values.firstWhere((e) => e.id == id, orElse: () => FitMode.fit);
}

enum AspectRatioPreset {
  auto('auto', '自動', 0, 0),
  r16x9('16:9', '16:9', 16, 9),
  r9x16('9:16', '9:16', 9, 16),
  r1x1('1:1', '1:1', 1, 1),
  r4x5('4:5', '4:5', 4, 5),
  r4x3('4:3', '4:3', 4, 3),
  r3x4('3:4', '3:4', 3, 4),
  r3x2('3:2', '3:2', 3, 2),
  r2x3('2:3', '2:3', 2, 3),
  r21x9('21:9', '21:9', 21, 9),
  r9x21('9:21', '9:21', 9, 21),
  custom('custom', 'カスタム', 16, 9);

  const AspectRatioPreset(this.id, this.label, this.ratioW, this.ratioH);
  final String id;
  final String label;
  final int ratioW;
  final int ratioH;

  static AspectRatioPreset fromId(String id) => AspectRatioPreset.values
      .firstWhere((e) => e.id == id, orElse: () => AspectRatioPreset.auto);
}

enum ResolutionPreset {
  p240('240p', '240p', 240),
  p360('360p', '360p', 360),
  p720('720p', 'HD (720p)', 720),
  p1080('1080p', 'FHD (1080p)', 1080),
  p1440('1440p', 'QHD (1440p)', 1440),
  p2160('2160p', '4K (2160p)', 2160),
  p4320('4320p', '8K (4320p)', 4320);

  const ResolutionPreset(this.id, this.label, this.shortSide);
  final String id;
  final String label;
  final int shortSide;

  static ResolutionPreset fromId(String id) => ResolutionPreset.values
      .firstWhere((e) => e.id == id, orElse: () => ResolutionPreset.p1080);
}

const List<int> kSupportedFpsOptions = [24, 30, 60, 120, 240];

/// Strict container-to-audio-codec mapping per specification:
/// - MP4 / MOV (H.264/HEVC/AV1/MPEG-4) -> AAC
/// - WebM (VP9) -> Opus
/// - MKV (AV1) -> Opus
/// - MOV (ProRes) -> pcm_s16le
enum TargetAudioCodec {
  aac('aac', 'AAC'),
  opus('libopus', 'Opus'),
  pcmS16le('pcm_s16le', 'PCM 16-bit');

  const TargetAudioCodec(this.ffmpegEncoder, this.label);
  final String ffmpegEncoder;
  final String label;
}

enum ProResProfile {
  proxy(0, 'Proxy', 45000000),
  lt(1, 'LT', 102000000),
  standard(2, 'Standard', 147000000),
  hq(3, 'HQ', 220000000);

  const ProResProfile(this.profileId, this.label, this.reference1080p30Bps);
  final int profileId;
  final String label;
  final int reference1080p30Bps;

  /// Scales target bitrate proportionally to output pixel rate vs 1080p30.
  int estimateBitrateBps({
    required int width,
    required int height,
    required int fps,
  }) {
    const refPixelsPerSec = 1920.0 * 1080.0 * 30.0;
    final actualPixelsPerSec = width * height * fps.toDouble();
    final scaled = (reference1080p30Bps * (actualPixelsPerSec / refPixelsPerSec)).round();
    return scaled.clamp(5000000, 1800000000);
  }
}

enum ExportFormat {
  h264Mp4(
    id: 'h264_mp4',
    label: 'H.264 (MP4)',
    descriptionJa: '汎用性最高・ほぼ全端末で再生可',
    container: 'mp4',
    mimeType: 'video/mp4',
    videoCodec: 'h264',
    audioCodec: TargetAudioCodec.aac,
    intermediateExt: 'mkv',
    defaultBitrateBps: 8000000,
    maxSwBitrateBps: 120000000,
  ),
  hevcMp4(
    id: 'hevc_mp4',
    label: 'H.265 / HEVC (MP4)',
    descriptionJa: '高圧縮で高画質・SNSや最新端末向け',
    container: 'mp4',
    mimeType: 'video/mp4',
    videoCodec: 'hevc',
    audioCodec: TargetAudioCodec.aac,
    intermediateExt: 'mkv',
    defaultBitrateBps: 6000000,
    maxSwBitrateBps: 120000000,
  ),
  hevcMov(
    id: 'hevc_mov',
    label: 'H.265 / HEVC (MOV)',
    descriptionJa: '高画質圧縮・編集ソフトやApple親和性高',
    container: 'mov',
    mimeType: 'video/quicktime',
    videoCodec: 'hevc',
    audioCodec: TargetAudioCodec.aac,
    intermediateExt: 'mkv',
    defaultBitrateBps: 8000000,
    maxSwBitrateBps: 160000000,
  ),
  vp9Webm(
    id: 'vp9_webm',
    label: 'VP9 (WebM)',
    descriptionJa: 'Web配信向け・オープン規格で高効率',
    container: 'webm',
    mimeType: 'video/webm',
    videoCodec: 'vp9',
    audioCodec: TargetAudioCodec.opus,
    intermediateExt: 'mkv',
    defaultBitrateBps: 5000000,
    maxSwBitrateBps: 80000000,
  ),
  av1Mp4(
    id: 'av1_mp4',
    label: 'AV1 (MP4)',
    descriptionJa: '次世代超高圧縮・処理は重いが最小容量',
    container: 'mp4',
    mimeType: 'video/mp4',
    videoCodec: 'av1',
    audioCodec: TargetAudioCodec.aac,
    intermediateExt: 'mkv',
    defaultBitrateBps: 4000000,
    maxSwBitrateBps: 80000000,
  ),
  av1Mkv(
    id: 'av1_mkv',
    label: 'AV1 (MKV)',
    descriptionJa: '次世代高圧縮・多機能コンテナで高互換',
    container: 'mkv',
    mimeType: 'video/x-matroska',
    videoCodec: 'av1',
    audioCodec: TargetAudioCodec.opus,
    intermediateExt: 'mkv',
    defaultBitrateBps: 4000000,
    maxSwBitrateBps: 80000000,
  ),
  mpeg4Mp4(
    id: 'mpeg4_mp4',
    label: 'MPEG-4 (MP4)',
    descriptionJa: '軽量エンコード・旧式端末との互換重視',
    container: 'mp4',
    mimeType: 'video/mp4',
    videoCodec: 'mpeg4',
    audioCodec: TargetAudioCodec.aac,
    intermediateExt: 'mkv',
    defaultBitrateBps: 6000000,
    maxSwBitrateBps: 60000000,
  ),
  proresMov(
    id: 'prores_mov',
    label: 'ProRes (MOV)',
    descriptionJa: '編集用中間コーデック・超高画質だが大容量',
    container: 'mov',
    mimeType: 'video/quicktime',
    videoCodec: 'prores',
    audioCodec: TargetAudioCodec.pcmS16le,
    intermediateExt: 'mov',
    defaultBitrateBps: 147000000,
    maxSwBitrateBps: 1800000000,
  );

  const ExportFormat({
    required this.id,
    required this.label,
    required this.descriptionJa,
    required this.container,
    required this.mimeType,
    required this.videoCodec,
    required this.audioCodec,
    required this.intermediateExt,
    required this.defaultBitrateBps,
    required this.maxSwBitrateBps,
  });

  final String id;
  final String label;
  final String descriptionJa;
  final String container;
  final String mimeType;
  final String videoCodec;
  final TargetAudioCodec audioCodec;

  /// Intermediate container supporting both the target video bitstream AND uncompressed pcm_s16le.
  final String intermediateExt;
  final int defaultBitrateBps;
  final int maxSwBitrateBps;

  bool get isProRes => this == ExportFormat.proresMov;

  static ExportFormat fromId(String id) => ExportFormat.values
      .firstWhere((e) => e.id == id, orElse: () => ExportFormat.h264Mp4);
}

class OutputDimensions {
  const OutputDimensions(this.width, this.height);
  final int width;
  final int height;

  @override
  String toString() => '$width×$height';

  @override
  bool operator ==(Object other) =>
      other is OutputDimensions && other.width == width && other.height == height;

  @override
  int get hashCode => Object.hash(width, height);
}

class ExportSettings {
  const ExportSettings({
    this.aspectRatioPreset = AspectRatioPreset.auto,
    this.customAspectW = 16,
    this.customAspectH = 9,
    this.resolutionPreset = ResolutionPreset.p1080,
    this.fps = 30,
    this.fitMode = FitMode.fit,
    this.format = ExportFormat.h264Mp4,
    this.videoBitrateBps = 8000000,
    this.proResProfile = ProResProfile.standard,
    this.preferHardwareEncoder = true,
  });

  final AspectRatioPreset aspectRatioPreset;
  final int customAspectW;
  final int customAspectH;
  final ResolutionPreset resolutionPreset;
  final int fps;
  final FitMode fitMode;
  final ExportFormat format;
  final int videoBitrateBps;
  final ProResProfile proResProfile;
  final bool preferHardwareEncoder;

  static const int minBitrateBps = 100000; // 100 kbps

  String get aspectRatioLabel {
    if (aspectRatioPreset == AspectRatioPreset.custom) {
      return 'custom:$customAspectW:$customAspectH';
    }
    return aspectRatioPreset.id;
  }

  /// Resolves concrete even-aligned W×H from aspect ratio preset, optional first clip dims, and resolution.
  OutputDimensions resolveDimensions({
    int? firstClipWidth,
    int? firstClipHeight,
    int alignment = 2,
  }) {
    final safeAlign = math.max(2, alignment);
    double arW;
    double arH;

    if (aspectRatioPreset == AspectRatioPreset.auto) {
      if (firstClipWidth != null &&
          firstClipHeight != null &&
          firstClipWidth > 0 &&
          firstClipHeight > 0) {
        arW = firstClipWidth.toDouble();
        arH = firstClipHeight.toDouble();
      } else {
        arW = 16;
        arH = 9;
      }
    } else if (aspectRatioPreset == AspectRatioPreset.custom) {
      arW = math.max(1, customAspectW).toDouble();
      arH = math.max(1, customAspectH).toDouble();
    } else {
      arW = aspectRatioPreset.ratioW.toDouble();
      arH = aspectRatioPreset.ratioH.toDouble();
    }

    final shortSide = resolutionPreset.shortSide.toDouble();
    int w;
    int h;
    if (arW >= arH) {
      h = _align(shortSide.round(), safeAlign);
      w = _align((shortSide * (arW / arH)).round(), safeAlign);
    } else {
      w = _align(shortSide.round(), safeAlign);
      h = _align((shortSide * (arH / arW)).round(), safeAlign);
    }
    return OutputDimensions(math.max(16, w), math.max(16, h));
  }

  int effectiveVideoBitrateBps(OutputDimensions dims) {
    if (format.isProRes) {
      return proResProfile.estimateBitrateBps(
        width: dims.width,
        height: dims.height,
        fps: fps,
      );
    }
    return videoBitrateBps.clamp(minBitrateBps, format.maxSwBitrateBps);
  }

  /// Audio bitrate strictly aligned with container target audio codec.
  int effectiveAudioBitrateBps(OutputDimensions dims) {
    switch (format.audioCodec) {
      case TargetAudioCodec.pcmS16le:
        // 48,000 Hz * 2 channels * 16 bit = 1,536,000 bps uncompressed PCM
        return 1536000;
      case TargetAudioCodec.opus:
        return effectiveVideoBitrateBps(dims) < 500000 ? 96000 : 160000;
      case TargetAudioCodec.aac:
        return effectiveVideoBitrateBps(dims) < 500000 ? 128000 : 192000;
    }
  }

  static int _align(int value, int alignment) {
    final rem = value % alignment;
    if (rem == 0) return value;
    final up = value + (alignment - rem);
    final down = value - rem;
    return (up - value) <= (value - down) ? up : math.max(alignment, down);
  }

  ExportSettings copyWith({
    AspectRatioPreset? aspectRatioPreset,
    int? customAspectW,
    int? customAspectH,
    ResolutionPreset? resolutionPreset,
    int? fps,
    FitMode? fitMode,
    ExportFormat? format,
    int? videoBitrateBps,
    ProResProfile? proResProfile,
    bool? preferHardwareEncoder,
  }) {
    return ExportSettings(
      aspectRatioPreset: aspectRatioPreset ?? this.aspectRatioPreset,
      customAspectW: customAspectW ?? this.customAspectW,
      customAspectH: customAspectH ?? this.customAspectH,
      resolutionPreset: resolutionPreset ?? this.resolutionPreset,
      fps: fps ?? this.fps,
      fitMode: fitMode ?? this.fitMode,
      format: format ?? this.format,
      videoBitrateBps: videoBitrateBps ?? this.videoBitrateBps,
      proResProfile: proResProfile ?? this.proResProfile,
      preferHardwareEncoder:
          preferHardwareEncoder ?? this.preferHardwareEncoder,
    );
  }

  Map<String, dynamic> toJson() => {
        'aspectRatioPreset': aspectRatioPreset.id,
        'customAspectW': customAspectW,
        'customAspectH': customAspectH,
        'resolutionPreset': resolutionPreset.id,
        'fps': fps,
        'fitMode': fitMode.id,
        'format': format.id,
        'videoBitrateBps': videoBitrateBps,
        'proResProfile': proResProfile.profileId,
        'preferHardwareEncoder': preferHardwareEncoder,
      };

  factory ExportSettings.fromJson(Map<String, dynamic> json) {
    final profileId = (json['proResProfile'] as num?)?.toInt() ?? 2;
    return ExportSettings(
      aspectRatioPreset: AspectRatioPreset.fromId(
        (json['aspectRatioPreset'] as String?) ?? 'auto',
      ),
      customAspectW: (json['customAspectW'] as num?)?.toInt() ?? 16,
      customAspectH: (json['customAspectH'] as num?)?.toInt() ?? 9,
      resolutionPreset: ResolutionPreset.fromId(
        (json['resolutionPreset'] as String?) ?? '1080p',
      ),
      fps: (json['fps'] as num?)?.toInt() ?? 30,
      fitMode: FitMode.fromId((json['fitMode'] as String?) ?? 'fit'),
      format: ExportFormat.fromId((json['format'] as String?) ?? 'h264_mp4'),
      videoBitrateBps: (json['videoBitrateBps'] as num?)?.toInt() ?? 8000000,
      proResProfile: ProResProfile.values.firstWhere(
        (p) => p.profileId == profileId,
        orElse: () => ProResProfile.standard,
      ),
      preferHardwareEncoder: (json['preferHardwareEncoder'] as bool?) ?? true,
    );
  }
}
