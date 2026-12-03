import 'dart:math' as math;

import '../../../core/db/app_database.dart';
import '../engine/codec_selector.dart';
import 'export_preset.dart';
import 'media_clip.dart';

class ContainerOverhead {
  const ContainerOverhead({
    required this.muxFactor,
    required this.fixedHeaderBytes,
    required this.bytesPerFrameIndex,
    required this.bytesPerAudioPacketIndex,
  });

  final double muxFactor;
  final int fixedHeaderBytes;
  final int bytesPerFrameIndex;
  final int bytesPerAudioPacketIndex;
}

/// Empirical on-device EWMA calibration factor learned from past successful exports
/// matching the same `(encoderBackend, videoCodec, container)`.
class SizeCalibrationProfile {
  const SizeCalibrationProfile({this.factor = 1.0, this.sampleCount = 0});

  final double factor;
  final int sampleCount;

  static const uncalibrated = SizeCalibrationProfile();

  /// Computes a bounded Bayesian-shrunk EWMA ratio from historical export logs.
  ///
  /// When [audioCodecId] is given, only logs made with the same audio codec are used
  /// (PCM vs AAC changes the size a lot). Logs written before the audio codec was
  /// recorded count as the container default ([defaultAudioCodecId]).
  factory SizeCalibrationProfile.fromLogs({
    required List<ExportLogsTableData> logs,
    required String encoderBackend,
    required String videoCodec,
    required String container,
    String? audioCodecId,
    String? defaultAudioCodecId,
  }) {
    final matching = logs
        .where(
          (l) =>
              l.status == 'success' &&
              l.deletedAt == null &&
              l.actualSizeBytes != null &&
              l.actualSizeBytes! > 0 &&
              l.predictedSizeBytes > 0 &&
              l.encoderBackend == encoderBackend &&
              l.videoCodec == videoCodec &&
              l.container == container &&
              (audioCodecId == null ||
                  (l.audioCodec ?? defaultAudioCodecId) == audioCodecId),
        )
        .take(15)
        .toList();

    if (matching.isEmpty) return uncalibrated;

    // Logs arrive newest-first; apply EWMA from oldest -> newest so recent exports weigh slightly more.
    var ewma = 1.0;
    const alpha = 0.35;
    for (var i = matching.length - 1; i >= 0; i--) {
      final log = matching[i];
      final ratio = (log.actualSizeBytes! / log.predictedSizeBytes).clamp(
        0.45,
        1.55,
      );
      ewma = i == matching.length - 1
          ? ratio
          : (alpha * ratio + (1 - alpha) * ewma);
    }

    // Bayesian shrinkage toward 1.0 when sample count is small (prevents overfitting to 1 atypical clip)
    final weight = matching.length / (matching.length + 2.5);
    final shrunk = (1.0 + (ewma - 1.0) * weight).clamp(0.55, 1.35);

    return SizeCalibrationProfile(factor: shrunk, sampleCount: matching.length);
  }
}

class PredictedFileSize {
  const PredictedFileSize({
    required this.totalBytes,
    required this.videoPayloadBytes,
    required this.audioPayloadBytes,
    required this.containerOverheadBytes,
    required this.effectiveVideoBitrateBps,
    required this.effectiveAudioBitrateBps,
    int? minRangeBytes,
    int? maxRangeBytes,
    this.calibrationFactor = 1.0,
    this.calibrationSamples = 0,
    this.confidenceLabel = '高精度CBR',
  }) : minRangeBytes = minRangeBytes ?? totalBytes,
       maxRangeBytes = maxRangeBytes ?? totalBytes;

  final int totalBytes;
  final int videoPayloadBytes;
  final int audioPayloadBytes;
  final int containerOverheadBytes;
  final int effectiveVideoBitrateBps;
  final int effectiveAudioBitrateBps;
  final int minRangeBytes;
  final int maxRangeBytes;
  final double calibrationFactor;
  final int calibrationSamples;
  final String confidenceLabel;
}

class FileSizePredictor {
  const FileSizePredictor._();

  static const Map<String, ContainerOverhead> _overheads = {
    'mp4': ContainerOverhead(
      muxFactor: 1.012,
      fixedHeaderBytes: 4096,
      bytesPerFrameIndex: 12,
      bytesPerAudioPacketIndex: 8,
    ),
    'mov': ContainerOverhead(
      muxFactor: 1.015,
      fixedHeaderBytes: 8192,
      bytesPerFrameIndex: 12,
      bytesPerAudioPacketIndex: 8,
    ),
    'mkv': ContainerOverhead(
      muxFactor: 1.008,
      fixedHeaderBytes: 4096,
      bytesPerFrameIndex: 8,
      bytesPerAudioPacketIndex: 6,
    ),
    'webm': ContainerOverhead(
      muxFactor: 1.009,
      fixedHeaderBytes: 4096,
      bytesPerFrameIndex: 8,
      bytesPerAudioPacketIndex: 6,
    ),
  };

  /// Deterministic baseline predictor preserving exact formula for strict CBR calculations.
  static PredictedFileSize predict({
    required ExportSettings settings,
    required OutputDimensions dimensions,
    required double totalDurationSec,
    required int totalFrames,
  }) {
    if (!totalDurationSec.isFinite || totalDurationSec <= 0 || totalFrames <= 0) {
      return PredictedFileSize(
        totalBytes: 0,
        videoPayloadBytes: 0,
        audioPayloadBytes: 0,
        containerOverheadBytes: 0,
        effectiveVideoBitrateBps: settings.effectiveVideoBitrateBps(dimensions),
        effectiveAudioBitrateBps: settings.effectiveAudioBitrateBps(dimensions),
      );
    }

    final videoBps = settings.effectiveVideoBitrateBps(dimensions);
    final audioBps = settings.effectiveAudioBitrateBps(dimensions);
    final overhead =
        _overheads[settings.format.container] ?? _overheads['mp4']!;

    final videoBytes = ((videoBps * totalDurationSec) / 8.0).floor();
    final audioBytes = ((audioBps * totalDurationSec) / 8.0).floor();
    final rawPayloadBytes = ((videoBps + audioBps) * totalDurationSec) / 8.0;
    final scaledPayload = (rawPayloadBytes * overhead.muxFactor).floor();
    final indexBytes =
        overhead.fixedHeaderBytes + totalFrames * overhead.bytesPerFrameIndex;
    final totalBytes = scaledPayload + indexBytes;
    final overheadBytes = totalBytes - videoBytes - audioBytes;

    return PredictedFileSize(
      totalBytes: totalBytes,
      videoPayloadBytes: videoBytes,
      audioPayloadBytes: audioBytes,
      containerOverheadBytes: overheadBytes > 0 ? overheadBytes : 0,
      effectiveVideoBitrateBps: videoBps,
      effectiveAudioBitrateBps: audioBps,
    );
  }

  /// Tier-2 precision predictor accounting for:
  /// 1. Active encoder mode (SW strict CBR vs HW MediaCodec CBR/VBR vs ProRes)
  /// 2. Clip composition (still image duration vs motion video duration, BPP saturation)
  /// 3. Audio activity vs synthetic silence (VBR silence compression vs CBR / PCM, or no audio track)
  /// 4. Per-clip IDR keyframe + SPS/PPS overhead + audio packet container index (`moov`)
  /// 5. On-device EWMA calibration factor learned from historical `ExportLogsTable` results
  static PredictedFileSize predictDetailed({
    required ExportSettings settings,
    required OutputDimensions dimensions,
    required List<MediaClip> clips,
    required double totalDurationSec,
    required int totalFrames,
    SelectedEncoder? encoder,
    SizeCalibrationProfile calibration = SizeCalibrationProfile.uncalibrated,
  }) {
    final safeCalFactor =
        calibration.factor.isFinite && calibration.factor > 0
            ? calibration.factor.clamp(0.1, 10.0)
            : 1.0;
    final safeCalSamples = math.max(0, calibration.sampleCount);

    if (!totalDurationSec.isFinite ||
        totalDurationSec <= 0 ||
        totalFrames <= 0 ||
        clips.isEmpty) {
      return PredictedFileSize(
        totalBytes: 0,
        videoPayloadBytes: 0,
        audioPayloadBytes: 0,
        containerOverheadBytes: 0,
        effectiveVideoBitrateBps: settings.effectiveVideoBitrateBps(dimensions),
        effectiveAudioBitrateBps: settings.effectiveAudioBitrateBps(dimensions),
        calibrationFactor: safeCalFactor,
        calibrationSamples: safeCalSamples,
      );
    }

    final targetVideoBps = math.max(1, settings.effectiveVideoBitrateBps(dimensions));
    final targetAudioBps = math.max(0, settings.effectiveAudioBitrateBps(dimensions));
    final overhead =
        _overheads[settings.format.container] ?? _overheads['mp4']!;

    // 1. Analyze clip composition (still vs video, active audio vs silence)
    var stillSec = 0.0;
    var videoSec = 0.0;
    var audibleSec = 0.0;

    for (final clip in clips) {
      final sec = clip.effectiveDurationSec;
      if (clip.isVideo) {
        videoSec += sec;
      } else {
        stillSec += sec;
      }
      if (clip.isVideo && clip.hasAudio) {
        audibleSec += sec;
      }
    }

    final sumClipSec = math.max(0.001, stillSec + videoSec);
    final stillRatio = (stillSec / sumClipSec).clamp(0.0, 1.0);
    final videoRatio = 1.0 - stillRatio;
    final audibleRatio = (audibleSec / sumClipSec).clamp(0.0, 1.0);
    final silentRatio = 1.0 - audibleRatio;

    // 2. Encoder-aware video efficiency factor
    final isStrictSwCbr =
        encoder != null &&
        !encoder.isHardware &&
        !settings.format.isProRes &&
        (encoder.ffmpegEncoderName == 'libx264' ||
            encoder.ffmpegEncoderName == 'libx265');
    final isHw = encoder?.isHardware ?? settings.preferHardwareEncoder;
    final hwSupportsCbr = encoder?.supportsCbr ?? true;

    double videoRateFactor;
    double uncertaintyPct;

    if (settings.format.isProRes) {
      // ProRes is intra-frame; still frames compress moderately better than noisy motion
      videoRateFactor = videoRatio * 1.0 + stillRatio * 0.78;
      uncertaintyPct = 0.08;
    } else if (isStrictSwCbr) {
      // libx264 nal-hrd=cbr / libx265 strict-cbr pads closely to target bitrate (~99-102%)
      videoRateFactor = 1.005;
      uncertaintyPct = 0.03;
    } else if (isHw) {
      // Android MediaCodec allocates fewer bits on static slides even when CBR is requested,
      // and saturates on high BPP targets.
      final pixelsPerSec = math.max(
        1.0,
        math.max(1, dimensions.width).toDouble() *
            math.max(1, dimensions.height).toDouble() *
            math.max(1, settings.fps).toDouble(),
      );
      final bpp = targetVideoBps / pixelsPerSec;
      // High-BPP saturation damper (> 0.25 bpp on H.264/HEVC rarely uses 100% of requested ceiling)
      final bppSaturation = bpp > 0.28
          ? (0.28 + (bpp - 0.28) * 0.65) / bpp
          : 1.0;
      final stillFactor = hwSupportsCbr ? 0.68 : 0.42;
      final motionFactor = hwSupportsCbr ? 0.97 : 0.88;
      videoRateFactor =
          (videoRatio * motionFactor + stillRatio * stillFactor) *
          bppSaturation;
      uncertaintyPct = hwSupportsCbr ? 0.06 : 0.14;
    } else {
      // SW VP9/AV1/MPEG4 ABR
      videoRateFactor = videoRatio * 0.96 + stillRatio * 0.55;
      uncertaintyPct = 0.09;
    }

    // 3. Audio effective bitrate (VBR codecs compress digital silence heavily; CBR/PCM do not)
    final audioCodec = settings.effectiveAudioCodec;
    final silenceCap = audioCodec.silenceCapBps;
    final double silentAudioBps = silenceCap == null
        ? targetAudioBps.toDouble()
        : math.min(targetAudioBps.toDouble(), silenceCap.toDouble());
    final effectiveAudioBps =
        (audibleRatio * targetAudioBps + silentRatio * silentAudioBps).round();

    // 4. Payload + Clip-boundary IDR overhead + Video/Audio frame container index
    final rawVideoBytes =
        (targetVideoBps * videoRateFactor * totalDurationSec) / 8.0;
    final rawAudioBytes = (effectiveAudioBps * totalDurationSec) / 8.0;

    // Each Stage-1a micro-chunk begins with an IDR keyframe + SPS/PPS parameter sets
    final idrHeaderPerClip = settings.format.isProRes ? 0 : 1850;
    final clipBoundaryBytes = clips.length * idrHeaderPerClip;

    // Audio packet count per second (AAC 48000/1024, MP3 48000/1152, Opus 50, FLAC 48000/4608, none 0)
    final audioPacketsPerSec = audioCodec.packetsPerSec;
    final totalAudioPackets = (totalDurationSec * audioPacketsPerSec).ceil();

    final scaledPayload = ((rawVideoBytes + rawAudioBytes) * overhead.muxFactor)
        .floor();
    final indexBytes =
        overhead.fixedHeaderBytes +
        totalFrames * overhead.bytesPerFrameIndex +
        totalAudioPackets * overhead.bytesPerAudioPacketIndex +
        clipBoundaryBytes;

    final uncalibratedTotal = math.max(1, scaledPayload + indexBytes);
    final calibratedTotal = math.max(
      1,
      (uncalibratedTotal * safeCalFactor).round(),
    );

    final videoBytes = math.max(
      0,
      (rawVideoBytes * safeCalFactor).floor(),
    );
    final audioBytes = math.max(0, rawAudioBytes.floor());
    final overheadBytes = math.max(
      0,
      calibratedTotal - videoBytes - audioBytes,
    );

    // Narrow uncertainty band as device-specific calibration samples grow
    final tunedUncertainty = safeCalSamples > 0
        ? (uncertaintyPct *
              (1.0 - (safeCalSamples / (safeCalSamples + 6.0)) * 0.45))
        : uncertaintyPct;
    final minRange = (calibratedTotal * (1.0 - tunedUncertainty)).round().clamp(
      1,
      calibratedTotal,
    );
    final maxRange = math.max(
      calibratedTotal,
      (calibratedTotal * (1.0 + tunedUncertainty)).round(),
    );

    final confidenceLabel = safeCalSamples > 0
        ? '端末学習補正済 ($safeCalSamples件)'
        : (isStrictSwCbr ? '高精度 CBR モデル' : 'エンコーダ特性モデル');

    return PredictedFileSize(
      totalBytes: calibratedTotal,
      videoPayloadBytes: videoBytes,
      audioPayloadBytes: audioBytes,
      containerOverheadBytes: overheadBytes,
      effectiveVideoBitrateBps: (targetVideoBps * videoRateFactor)
          .round()
          .clamp(1, targetVideoBps),
      effectiveAudioBitrateBps: effectiveAudioBps,
      minRangeBytes: minRange,
      maxRangeBytes: maxRange,
      calibrationFactor: safeCalFactor,
      calibrationSamples: safeCalSamples,
      confidenceLabel: confidenceLabel,
    );
  }
}
