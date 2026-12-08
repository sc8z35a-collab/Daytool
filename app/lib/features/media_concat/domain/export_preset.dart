import 'dart:math' as math;

import 'package:intl/intl.dart';

import '../../../core/platform/device_spec_channel.dart';
import 'media_clip.dart';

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
const List<int> kStandardFpsMarks = [15, 24, 30, 48, 60, 90, 120, 240];

/// Dynamic FPS bounds supported by the active codec + resolution + HW/SW backend.
class CodecFpsRange {
  const CodecFpsRange({
    required this.minFps,
    required this.maxFps,
    required this.sourceLabel,
  });

  final int minFps;
  final int maxFps;
  final String sourceLabel;

  List<int> get availableMarks {
    final lo = math.min(minFps, maxFps);
    final hi = math.max(minFps, maxFps);
    return kStandardFpsMarks.where((f) => f >= lo && f <= hi).toList();
  }

  int clampFps(int fps) {
    final lo = math.min(minFps, maxFps);
    final hi = math.max(minFps, maxFps);
    return fps.clamp(lo, hi);
  }
}

/// Stage 2 target audio codec.
///
/// Stage 1a always normalises every clip to 48 kHz / 16-bit stereo PCM, so only
/// encoders that make sense from that source are offered (24-bit PCM would only
/// pad zeros and is intentionally not listed).
enum TargetAudioCodec {
  aac(
    id: 'aac',
    ffmpegEncoder: 'aac',
    label: 'AAC',
    descriptionJa: '標準。ほぼすべての端末・SNS で再生できます',
    bitrateOptionsKbps: [64, 96, 128, 160, 192, 256, 320],
    autoLowKbps: 128,
    autoHighKbps: 192,
    packetsPerSec: 46.875, // 48000 / 1024
    silenceCapBps: 32000,
  ),
  mp3(
    id: 'mp3',
    ffmpegEncoder: 'libmp3lame',
    label: 'MP3',
    descriptionJa: '古い機器とも互換。同じビットレートなら AAC より音質は控えめ',
    bitrateOptionsKbps: [96, 128, 160, 192, 256, 320],
    autoLowKbps: 128,
    autoHighKbps: 192,
    packetsPerSec: 41.667, // 48000 / 1152
    silenceCapBps: null, // CBR: silence costs the full bitrate
  ),
  opus(
    id: 'opus',
    ffmpegEncoder: 'libopus',
    label: 'Opus',
    descriptionJa: '高効率。低いビットレートでも高音質（古い端末・一部アプリは MP4 内の Opus を再生不可）',
    bitrateOptionsKbps: [32, 48, 64, 96, 128, 160, 192, 256],
    autoLowKbps: 96,
    autoHighKbps: 160,
    packetsPerSec: 50.0,
    silenceCapBps: 10000,
  ),
  vorbis(
    id: 'vorbis',
    ffmpegEncoder: 'libvorbis',
    label: 'Vorbis',
    descriptionJa: 'WebM / MKV 向けのオープンな形式',
    bitrateOptionsKbps: [64, 96, 128, 160, 192, 256, 320],
    autoLowKbps: 128,
    autoHighKbps: 160,
    packetsPerSec: 46.875,
    silenceCapBps: 16000,
  ),
  flac(
    id: 'flac',
    ffmpegEncoder: 'flac',
    label: 'FLAC',
    descriptionJa: '可逆圧縮（音質の劣化なし）。容量は大きめ',
    nominalBps: 950000,
    packetsPerSec: 10.42, // 48000 / 4608
    silenceCapBps: 8000,
  ),
  pcmS16le(
    id: 'pcm_s16le',
    ffmpegEncoder: 'pcm_s16le',
    label: 'PCM 16-bit',
    descriptionJa: '非圧縮（編集向け）。容量が最も大きい',
    // 48,000 Hz * 2 channels * 16 bit = 1,536,000 bps
    nominalBps: 1536000,
    packetsPerSec: 50.0,
    silenceCapBps: null,
  ),
  none(
    id: 'none',
    ffmpegEncoder: '',
    label: 'なし',
    descriptionJa: '音声トラックを含めずに書き出します（無音の動画）',
    nominalBps: 0,
    packetsPerSec: 0,
    silenceCapBps: 0,
  );

  const TargetAudioCodec({
    required this.id,
    required this.ffmpegEncoder,
    required this.label,
    required this.descriptionJa,
    required this.packetsPerSec,
    required this.silenceCapBps,
    this.bitrateOptionsKbps = const [],
    this.autoLowKbps = 0,
    this.autoHighKbps = 0,
    this.nominalBps = 0,
  });

  /// Stable identifier persisted in settings JSON and export logs.
  final String id;
  final String ffmpegEncoder;
  final String label;
  final String descriptionJa;

  /// Selectable constant bitrates (kbps). Empty for lossless/none codecs.
  final List<int> bitrateOptionsKbps;
  final int autoLowKbps;
  final int autoHighKbps;

  /// Fixed or typical bitrate for codecs without a selectable bitrate.
  final int nominalBps;

  /// Audio packets per second (container index overhead model).
  final double packetsPerSec;

  /// Upper bound of the bitrate spent on digital silence (null = full bitrate).
  final int? silenceCapBps;

  bool get hasSelectableBitrate => bitrateOptionsKbps.isNotEmpty;
  bool get isLossless => this == flac || this == pcmS16le;
  bool get hasAudioTrack => this != none;

  /// Snaps an arbitrary kbps value to the closest offered option.
  int nearestBitrateKbps(int kbps) {
    if (bitrateOptionsKbps.isEmpty) return (nominalBps / 1000).round();
    var best = bitrateOptionsKbps.first;
    for (final option in bitrateOptionsKbps) {
      if ((option - kbps).abs() < (best - kbps).abs()) best = option;
    }
    return best;
  }

  static TargetAudioCodec? fromId(String? id) {
    if (id == null) return null;
    for (final c in TargetAudioCodec.values) {
      if (c.id == id) return c;
    }
    return null;
  }
}

/// Container-compatible audio codecs (first entry = recommended default).
/// - MP4 (H.264/HEVC/AV1/MPEG-4): AAC / MP3 / Opus
/// - MOV (HEVC): AAC / PCM, MOV (ProRes): PCM / AAC
/// - WebM (VP9): Opus / Vorbis (WebM allows nothing else)
/// - MKV (AV1): Opus / AAC / FLAC / Vorbis / MP3 / PCM
const List<TargetAudioCodec> _mp4AudioCodecs = [
  TargetAudioCodec.aac,
  TargetAudioCodec.mp3,
  TargetAudioCodec.opus,
  TargetAudioCodec.none,
];
const List<TargetAudioCodec> _hevcMovAudioCodecs = [
  TargetAudioCodec.aac,
  TargetAudioCodec.pcmS16le,
  TargetAudioCodec.none,
];
const List<TargetAudioCodec> _webmAudioCodecs = [
  TargetAudioCodec.opus,
  TargetAudioCodec.vorbis,
  TargetAudioCodec.none,
];
const List<TargetAudioCodec> _mkvAudioCodecs = [
  TargetAudioCodec.opus,
  TargetAudioCodec.aac,
  TargetAudioCodec.flac,
  TargetAudioCodec.vorbis,
  TargetAudioCodec.mp3,
  TargetAudioCodec.pcmS16le,
  TargetAudioCodec.none,
];
const List<TargetAudioCodec> _proResAudioCodecs = [
  TargetAudioCodec.pcmS16le,
  TargetAudioCodec.aac,
  TargetAudioCodec.none,
];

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
    final safeW = math.max(1, width).toDouble();
    final safeH = math.max(1, height).toDouble();
    final safeFps = math.max(1, fps).toDouble();
    final actualPixelsPerSec = safeW * safeH * safeFps;
    final scaled =
        (reference1080p30Bps * (actualPixelsPerSec / refPixelsPerSec)).round();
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
    defaultAudioCodec: TargetAudioCodec.aac,
    supportedAudioCodecs: _mp4AudioCodecs,
    intermediateExt: 'mkv',
    defaultBitrateBps: 8000000,
    maxSwBitrateBps: 120000000,
    minSwFps: 1,
    maxSwFps: 240,
  ),
  hevcMp4(
    id: 'hevc_mp4',
    label: 'H.265 / HEVC (MP4)',
    descriptionJa: '高圧縮で高画質・SNSや最新端末向け',
    container: 'mp4',
    mimeType: 'video/mp4',
    videoCodec: 'hevc',
    defaultAudioCodec: TargetAudioCodec.aac,
    supportedAudioCodecs: _mp4AudioCodecs,
    intermediateExt: 'mkv',
    defaultBitrateBps: 6000000,
    maxSwBitrateBps: 120000000,
    minSwFps: 1,
    maxSwFps: 240,
  ),
  hevcMov(
    id: 'hevc_mov',
    label: 'H.265 / HEVC (MOV)',
    descriptionJa: '高画質圧縮・編集ソフトやApple親和性高',
    container: 'mov',
    mimeType: 'video/quicktime',
    videoCodec: 'hevc',
    defaultAudioCodec: TargetAudioCodec.aac,
    supportedAudioCodecs: _hevcMovAudioCodecs,
    intermediateExt: 'mkv',
    defaultBitrateBps: 8000000,
    maxSwBitrateBps: 160000000,
    minSwFps: 1,
    maxSwFps: 240,
  ),
  vp9Webm(
    id: 'vp9_webm',
    label: 'VP9 (WebM)',
    descriptionJa: 'Web配信向け・オープン規格で高効率',
    container: 'webm',
    mimeType: 'video/webm',
    videoCodec: 'vp9',
    defaultAudioCodec: TargetAudioCodec.opus,
    supportedAudioCodecs: _webmAudioCodecs,
    intermediateExt: 'mkv',
    defaultBitrateBps: 5000000,
    maxSwBitrateBps: 80000000,
    minSwFps: 1,
    maxSwFps: 120,
  ),
  av1Mp4(
    id: 'av1_mp4',
    label: 'AV1 (MP4)',
    descriptionJa: '次世代超高圧縮・処理は重いが最小容量',
    container: 'mp4',
    mimeType: 'video/mp4',
    videoCodec: 'av1',
    defaultAudioCodec: TargetAudioCodec.aac,
    supportedAudioCodecs: _mp4AudioCodecs,
    intermediateExt: 'mkv',
    defaultBitrateBps: 4000000,
    maxSwBitrateBps: 80000000,
    minSwFps: 1,
    maxSwFps: 120,
  ),
  av1Mkv(
    id: 'av1_mkv',
    label: 'AV1 (MKV)',
    descriptionJa: '次世代高圧縮・多機能コンテナで高互換',
    container: 'mkv',
    mimeType: 'video/x-matroska',
    videoCodec: 'av1',
    defaultAudioCodec: TargetAudioCodec.opus,
    supportedAudioCodecs: _mkvAudioCodecs,
    intermediateExt: 'mkv',
    defaultBitrateBps: 4000000,
    maxSwBitrateBps: 80000000,
    minSwFps: 1,
    maxSwFps: 120,
  ),
  mpeg4Mp4(
    id: 'mpeg4_mp4',
    label: 'MPEG-4 (MP4)',
    descriptionJa: '軽量エンコード・旧式端末との互換重視',
    container: 'mp4',
    mimeType: 'video/mp4',
    videoCodec: 'mpeg4',
    defaultAudioCodec: TargetAudioCodec.aac,
    supportedAudioCodecs: _mp4AudioCodecs,
    intermediateExt: 'mkv',
    defaultBitrateBps: 6000000,
    maxSwBitrateBps: 60000000,
    minSwFps: 1,
    maxSwFps: 120,
  ),
  proresMov(
    id: 'prores_mov',
    label: 'ProRes (MOV)',
    descriptionJa: '編集用中間コーデック・超高画質だが大容量',
    container: 'mov',
    mimeType: 'video/quicktime',
    videoCodec: 'prores',
    defaultAudioCodec: TargetAudioCodec.pcmS16le,
    supportedAudioCodecs: _proResAudioCodecs,
    intermediateExt: 'mov',
    defaultBitrateBps: 147000000,
    maxSwBitrateBps: 1800000000,
    minSwFps: 1,
    maxSwFps: 120,
  );

  const ExportFormat({
    required this.id,
    required this.label,
    required this.descriptionJa,
    required this.container,
    required this.mimeType,
    required this.videoCodec,
    required this.defaultAudioCodec,
    required this.supportedAudioCodecs,
    required this.intermediateExt,
    required this.defaultBitrateBps,
    required this.maxSwBitrateBps,
    required this.minSwFps,
    required this.maxSwFps,
  });

  final String id;
  final String label;
  final String descriptionJa;
  final String container;
  final String mimeType;
  final String videoCodec;

  /// Recommended audio codec for this container (used unless the user picks another).
  final TargetAudioCodec defaultAudioCodec;

  /// Audio codecs this container can carry (first = [defaultAudioCodec]).
  final List<TargetAudioCodec> supportedAudioCodecs;

  /// Intermediate container supporting both the target video bitstream AND uncompressed pcm_s16le.
  final String intermediateExt;
  final int defaultBitrateBps;
  final int maxSwBitrateBps;
  final int minSwFps;
  final int maxSwFps;

  bool get isProRes => this == ExportFormat.proresMov;

  /// True for codecs that support in-band parameter sets (`avc3` / `hev1` / MKV) for dynamic resolution switch.
  bool get supportsDynamicAspectSwitch =>
      videoCodec == 'h264' || videoCodec == 'hevc';

  static ExportFormat fromId(String id) => ExportFormat.values.firstWhere(
    (e) => e.id == id,
    orElse: () => ExportFormat.h264Mp4,
  );
}

class OutputDimensions {
  const OutputDimensions(this.width, this.height);
  final int width;
  final int height;

  double get aspectRatio => (width > 0 && height > 0) ? width / height : 16.0 / 9.0;

  @override
  String toString() => '$width×$height';

  @override
  bool operator ==(Object other) =>
      other is OutputDimensions &&
      other.width == width &&
      other.height == height;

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
    this.outputFilenamePattern = defaultFilenamePattern,
    this.autoDynamicAspectSwitch = false,
    this.audioCodecPreference,
    this.audioBitrateKbps,
  });

  /// Guaranteed forced defaults when starting a fresh Media Concat session:
  /// H.264 (MP4), Aspect Ratio = Auto, Resolution = FHD (1080p), Fit = Fit.
  factory ExportSettings.forcedDefaults() => const ExportSettings(
    aspectRatioPreset: AspectRatioPreset.auto,
    resolutionPreset: ResolutionPreset.p1080,
    fps: 30,
    fitMode: FitMode.fit,
    format: ExportFormat.h264Mp4,
    videoBitrateBps: 8000000,
    proResProfile: ProResProfile.standard,
    preferHardwareEncoder: true,
    outputFilenamePattern: defaultFilenamePattern,
    autoDynamicAspectSwitch: false,
  );

  static const String defaultFilenamePattern = 'DAYTOOL_{date}_{time}';
  static const int minBitrateBps = 100000; // 100 kbps

  /// Upper bound for the raw filename pattern (keeps the synced settings JSON small).
  static const int maxFilenamePatternLength = 120;

  /// Accepted range for a persisted audio bitrate preference (kbps).
  static const int minAudioBitrateKbps = 8;
  static const int maxAudioBitrateKbps = 512;

  static const int _maxOutputDimension = 16384;
  static const double _maxAspectRatio = 8.0;
  static final RegExp _reservedDosNames = RegExp(
    r'^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$',
    caseSensitive: false,
  );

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
  final String outputFilenamePattern;
  final bool autoDynamicAspectSwitch;

  /// User-chosen audio codec, or null for the container's recommended default.
  /// Ignored when the current [format] cannot carry it (see [effectiveAudioCodec]).
  final TargetAudioCodec? audioCodecPreference;

  /// User-chosen audio bitrate in kbps, or null for automatic selection.
  final int? audioBitrateKbps;

  /// Audio codec actually used for the export (always container-compatible).
  TargetAudioCodec get effectiveAudioCodec {
    final pref = audioCodecPreference;
    if (pref != null && format.supportedAudioCodecs.contains(pref)) return pref;
    return format.defaultAudioCodec;
  }

  bool get isAudioBitrateAuto => audioBitrateKbps == null;

  String get aspectRatioLabel {
    if (aspectRatioPreset == AspectRatioPreset.custom) {
      return 'custom:$customAspectW:$customAspectH';
    }
    if (aspectRatioPreset == AspectRatioPreset.auto &&
        autoDynamicAspectSwitch &&
        format.supportsDynamicAspectSwitch) {
      return 'auto:dynamic';
    }
    return aspectRatioPreset.id;
  }

  /// Resolves the active codec's real supported `[minFps, maxFps]` range.
  CodecFpsRange resolveFpsRange({DeviceSpec? deviceSpec}) {
    final cap = deviceSpec?.capabilityFor(format.videoCodec);
    if (preferHardwareEncoder &&
        !format.isProRes &&
        cap != null &&
        cap.available &&
        cap.hardwareAccelerated) {
      final probed = cap.fpsRangeForResolutionId(resolutionPreset.id);
      if (probed != null && probed.minFps > 0 && probed.maxFps >= probed.minFps) {
        return CodecFpsRange(
          minFps: probed.minFps,
          maxFps: probed.maxFps,
          sourceLabel: '${format.videoCodec.toUpperCase()} HW 実測対応範囲',
        );
      }
    }
    return CodecFpsRange(
      minFps: format.minSwFps,
      maxFps: format.maxSwFps,
      sourceLabel: '${format.videoCodec.toUpperCase()} コーデック対応範囲',
    );
  }

  /// Returns true when clips contain multiple materially distinct aspect ratios (> 3% diff).
  static bool hasMixedAspectRatios(List<MediaClip> clips) {
    double? baseline;
    for (final c in clips) {
      final ar = c.aspectRatio;
      if (ar == null || ar <= 0) continue;
      if (baseline == null) {
        baseline = ar;
      } else {
        final diff = (ar - baseline).abs() / baseline;
        if (diff > 0.03) return true;
      }
    }
    return false;
  }

  /// Resolves exact dimensions for a single clip preserving its submitted aspect ratio.
  OutputDimensions resolveClipDimensions(MediaClip clip, {int alignment = 2}) {
    final baseAlign = math.max(2, alignment);
    final safeAlign = baseAlign.isOdd ? baseAlign * 2 : baseAlign;
    final hasValidDims = clip.width > 0 && clip.height > 0;
    final arW = (hasValidDims ? clip.width : 16).toDouble();
    final arH = (hasValidDims ? clip.height : 9).toDouble();
    final shortSide = resolutionPreset.shortSide.toDouble();
    int w;
    int h;
    if (arW >= arH) {
      final ratio = (arW / arH).clamp(1.0, _maxAspectRatio);
      h = _align(shortSide.round(), safeAlign);
      w = _align((shortSide * ratio).round().clamp(16, _maxOutputDimension), safeAlign);
    } else {
      final ratio = (arH / arW).clamp(1.0, _maxAspectRatio);
      w = _align(shortSide.round(), safeAlign);
      h = _align((shortSide * ratio).round().clamp(16, _maxOutputDimension), safeAlign);
    }
    return OutputDimensions(math.max(16, w & ~1), math.max(16, h & ~1));
  }

  /// Resolves concrete even-aligned W×H from aspect ratio preset, optional first clip dims, and resolution.
  OutputDimensions resolveDimensions({
    int? firstClipWidth,
    int? firstClipHeight,
    int alignment = 2,
  }) {
    final baseAlign = math.max(2, alignment);
    final safeAlign = baseAlign.isOdd ? baseAlign * 2 : baseAlign;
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
      final ratio = (arW / arH).clamp(1.0, _maxAspectRatio);
      h = _align(shortSide.round(), safeAlign);
      w = _align((shortSide * ratio).round().clamp(16, _maxOutputDimension), safeAlign);
    } else {
      final ratio = (arH / arW).clamp(1.0, _maxAspectRatio);
      w = _align(shortSide.round(), safeAlign);
      h = _align((shortSide * ratio).round().clamp(16, _maxOutputDimension), safeAlign);
    }
    return OutputDimensions(math.max(16, w & ~1), math.max(16, h & ~1));
  }

  /// Resolves optimal canvas dimensions for a full clip list:
  /// - Single or uniform aspect ratio in Auto -> exact submitted clip aspect ratio.
  /// - Mixed aspect ratios in Auto (compatible mode) -> optimal encompassing canvas so each clip
  ///   preserves its submitted aspect ratio completely uncropped.
  OutputDimensions resolveDimensionsForClips(
    List<MediaClip> clips, {
    int alignment = 2,
  }) {
    if (clips.isEmpty || aspectRatioPreset != AspectRatioPreset.auto) {
      return resolveDimensions(
        firstClipWidth: clips.isEmpty ? null : clips.first.width,
        firstClipHeight: clips.isEmpty ? null : clips.first.height,
        alignment: alignment,
      );
    }

    if (!hasMixedAspectRatios(clips)) {
      final firstValid = clips.firstWhere(
        (c) => c.width > 0 && c.height > 0,
        orElse: () => clips.first,
      );
      return resolveDimensions(
        firstClipWidth: firstValid.width,
        firstClipHeight: firstValid.height,
        alignment: alignment,
      );
    }

    // Mixed aspect ratios under Auto: build an encompassing envelope canvas anchored
    // at the target resolution's shortSide, keeping total dimensions bounded and even-aligned.
    final baseAlign = math.max(2, alignment);
    final safeAlign = baseAlign.isOdd ? baseAlign * 2 : baseAlign;
    var maxW = 0;
    var maxH = 0;
    for (final clip in clips) {
      if (clip.width <= 0 || clip.height <= 0) continue;
      final d = resolveClipDimensions(clip, alignment: safeAlign);
      if (d.width > maxW) maxW = d.width;
      if (d.height > maxH) maxH = d.height;
    }
    if (maxW <= 0 || maxH <= 0) {
      return resolveDimensions(alignment: safeAlign);
    }
    // Cap extreme panoramic/tall mixtures safely at 2.4x shortSide so hardware codecs stay happy
    final maxAllowed = _align(
      (resolutionPreset.shortSide * 2.4).round(),
      safeAlign,
    );
    return OutputDimensions(
      _align(maxW.clamp(16, maxAllowed), safeAlign) & ~1,
      _align(maxH.clamp(16, maxAllowed), safeAlign) & ~1,
    );
  }

  /// Resolves a safe, sanitized final output display filename including container extension.
  String resolveOutputFilename({
    required int clipCount,
    String? firstClipName,
    DateTime? now,
    OutputDimensions? resolvedDims,
    String? overridePattern,
  }) {
    final ts = now ?? DateTime.now();
    final safeCount = math.max(0, clipCount);
    final dateStr = DateFormat('yyyyMMdd').format(ts);
    final timeStr = DateFormat('HHmmss').format(ts);
    final resStr = resolvedDims != null
        ? '${resolvedDims.width}x${resolvedDims.height}'
        : resolutionPreset.id;
    final firstBase = _stripExtension(firstClipName ?? 'clip');

    var raw = (overridePattern ?? outputFilenamePattern).trim();
    if (raw.isEmpty) {
      raw = defaultFilenamePattern;
    }

    raw = raw
        .replaceAll('{date}', dateStr)
        .replaceAll('{time}', timeStr)
        .replaceAll('{res}', resStr)
        .replaceAll('{fps}', '${fps}fps')
        .replaceAll('{codec}', format.videoCodec.toUpperCase())
        .replaceAll('{count}', '${safeCount}clips')
        .replaceAll('{first}', firstBase);

    // Strip any duplicate trailing container extension before re-appending canonical extension
    final extSuffix = '.${format.container}';
    if (raw.toLowerCase().endsWith(extSuffix)) {
      raw = raw.substring(0, raw.length - extSuffix.length);
    }

    final sanitized = sanitizeFilenameBase(raw, fallbackNow: ts);
    return '$sanitized.${format.container}';
  }

  static String _safeTruncateUtf16(String input, int maxCodeUnits) {
    if (input.length <= maxCodeUnits) return input;
    var end = maxCodeUnits;
    if (end > 0) {
      final last = input.codeUnitAt(end - 1);
      if (last >= 0xD800 && last <= 0xDBFF) {
        end -= 1;
      }
    }
    return input.substring(0, end);
  }

  /// Trims an over-long raw pattern to [maxFilenamePatternLength] characters.
  static String clampFilenamePattern(String pattern) =>
      _safeTruncateUtf16(pattern, maxFilenamePatternLength);

  /// Security-hardened filename sanitizer removing path traversal (`..`, `/`, `\`)
  /// and OS-forbidden filesystem characters.
  static String sanitizeFilenameBase(String input, {DateTime? fallbackNow}) {
    var s = input
        .replaceAll(RegExp(r'[\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]'), '')
        .replaceAll('..', '_')
        .replaceAll(RegExp(r'[/\\:*?"<>|\x00-\x1F\x7F]'), '_')
        .replaceAll(RegExp(r'\s+'), '_')
        .replaceAll(RegExp(r'_+'), '_')
        .trim();
    while (s.startsWith('.') || s.startsWith('_')) {
      s = s.substring(1);
    }
    while (s.endsWith('.') || s.endsWith('_')) {
      s = s.substring(0, s.length - 1);
    }
    if (s.length > 96) {
      s = _safeTruncateUtf16(s, 96);
      while (s.endsWith('.') || s.endsWith('_')) {
        s = s.substring(0, s.length - 1);
      }
    }
    if (s.isEmpty || _reservedDosNames.hasMatch(s)) {
      return 'DAYTOOL_${DateFormat('yyyyMMdd_HHmmss').format(fallbackNow ?? DateTime.now())}';
    }
    return s;
  }

  static String _stripExtension(String name) {
    final dot = name.lastIndexOf('.');
    final base = dot > 0 ? name.substring(0, dot) : name;
    final clean = base
        .replaceAll(RegExp(r'[\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]'), '')
        .replaceAll(RegExp(r'[/\\:*?"<>|\x00-\x1F\x7F\s]+'), '_');
    return clean.isEmpty ? 'clip' : _safeTruncateUtf16(clean, 32);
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

  /// Target audio bitrate for the effective audio codec.
  /// - Lossy codecs: the user's choice (snapped to an offered value) or automatic
  ///   (lower tier when the video bitrate is below 500 kbps).
  /// - PCM: fixed 1,536 kbps; FLAC: typical ~950 kbps (content dependent); none: 0.
  int effectiveAudioBitrateBps(OutputDimensions dims) {
    final codec = effectiveAudioCodec;
    if (!codec.hasSelectableBitrate) return codec.nominalBps;
    final pref = audioBitrateKbps;
    if (pref != null) return codec.nearestBitrateKbps(pref) * 1000;
    final lowTier = effectiveVideoBitrateBps(dims) < 500000;
    return (lowTier ? codec.autoLowKbps : codec.autoHighKbps) * 1000;
  }

  static int _align(int value, int alignment) {
    if (alignment <= 1) return value;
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
    String? outputFilenamePattern,
    bool? autoDynamicAspectSwitch,
    TargetAudioCodec? audioCodecPreference,
    bool clearAudioCodecPreference = false,
    int? audioBitrateKbps,
    bool clearAudioBitrate = false,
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
      outputFilenamePattern:
          outputFilenamePattern ?? this.outputFilenamePattern,
      autoDynamicAspectSwitch:
          autoDynamicAspectSwitch ?? this.autoDynamicAspectSwitch,
      audioCodecPreference: clearAudioCodecPreference
          ? null
          : (audioCodecPreference ?? this.audioCodecPreference),
      audioBitrateKbps: clearAudioBitrate
          ? null
          : (audioBitrateKbps ?? this.audioBitrateKbps),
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
    'outputFilenamePattern': outputFilenamePattern,
    'autoDynamicAspectSwitch': autoDynamicAspectSwitch,
    'audioCodec': audioCodecPreference?.id,
    'audioBitrateKbps': audioBitrateKbps,
  };

  static int? _tryInt(Object? raw) {
    if (raw is int) return raw;
    if (raw is double && raw.isFinite) return raw.toInt();
    return null;
  }

  static String _safeString(Object? raw, String fallback) =>
      raw is String ? raw : fallback;

  factory ExportSettings.fromJson(Map<String, dynamic> json) {
    final format = ExportFormat.fromId(_safeString(json['format'], 'h264_mp4'));
    final profileId = _tryInt(json['proResProfile']) ?? 2;
    final rawAudioBps = _tryInt(json['audioBitrateKbps']);
    final rawPreferHw = json['preferHardwareEncoder'];
    final rawDynamic = json['autoDynamicAspectSwitch'];
    final rawAudioCodec = json['audioCodec'];
    return ExportSettings(
      aspectRatioPreset: AspectRatioPreset.fromId(
        _safeString(json['aspectRatioPreset'], 'auto'),
      ),
      customAspectW: (_tryInt(json['customAspectW']) ?? 16).clamp(1, 99),
      customAspectH: (_tryInt(json['customAspectH']) ?? 9).clamp(1, 99),
      resolutionPreset: ResolutionPreset.fromId(
        _safeString(json['resolutionPreset'], '1080p'),
      ),
      fps: (_tryInt(json['fps']) ?? 30).clamp(1, 480),
      fitMode: FitMode.fromId(_safeString(json['fitMode'], 'fit')),
      format: format,
      videoBitrateBps: (_tryInt(json['videoBitrateBps']) ?? 8000000).clamp(
        minBitrateBps,
        format.maxSwBitrateBps,
      ),
      proResProfile: ProResProfile.values.firstWhere(
        (p) => p.profileId == profileId,
        orElse: () => ProResProfile.standard,
      ),
      preferHardwareEncoder: rawPreferHw is bool ? rawPreferHw : true,
      outputFilenamePattern: clampFilenamePattern(
        _safeString(json['outputFilenamePattern'], defaultFilenamePattern),
      ),
      autoDynamicAspectSwitch:
          rawDynamic == true && format.supportsDynamicAspectSwitch,
      audioCodecPreference: TargetAudioCodec.fromId(
        rawAudioCodec is String ? rawAudioCodec : null,
      ),
      audioBitrateKbps: rawAudioBps?.clamp(
        minAudioBitrateKbps,
        maxAudioBitrateKbps,
      ),
    );
  }
}
