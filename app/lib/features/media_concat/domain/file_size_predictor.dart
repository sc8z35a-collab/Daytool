import 'export_preset.dart';

class ContainerOverhead {
  const ContainerOverhead({
    required this.muxFactor,
    required this.fixedHeaderBytes,
    required this.bytesPerFrameIndex,
  });

  final double muxFactor;
  final int fixedHeaderBytes;
  final int bytesPerFrameIndex;
}

class PredictedFileSize {
  const PredictedFileSize({
    required this.totalBytes,
    required this.videoPayloadBytes,
    required this.audioPayloadBytes,
    required this.containerOverheadBytes,
    required this.effectiveVideoBitrateBps,
    required this.effectiveAudioBitrateBps,
  });

  final int totalBytes;
  final int videoPayloadBytes;
  final int audioPayloadBytes;
  final int containerOverheadBytes;
  final int effectiveVideoBitrateBps;
  final int effectiveAudioBitrateBps;
}

class FileSizePredictor {
  const FileSizePredictor._();

  static const Map<String, ContainerOverhead> _overheads = {
    'mp4': ContainerOverhead(
      muxFactor: 1.012,
      fixedHeaderBytes: 4096,
      bytesPerFrameIndex: 12,
    ),
    'mov': ContainerOverhead(
      muxFactor: 1.015,
      fixedHeaderBytes: 8192,
      bytesPerFrameIndex: 12,
    ),
    'mkv': ContainerOverhead(
      muxFactor: 1.008,
      fixedHeaderBytes: 4096,
      bytesPerFrameIndex: 8,
    ),
    'webm': ContainerOverhead(
      muxFactor: 1.009,
      fixedHeaderBytes: 4096,
      bytesPerFrameIndex: 8,
    ),
  };

  /// Predicts exact final file size using strict CBR/ABR target bitrates and container mux overhead:
  /// predictedBytes = floor(((B_video + B_audio) * T_sec / 8) * K_container) + H_fixed + N_frames * O_frame
  static PredictedFileSize predict({
    required ExportSettings settings,
    required OutputDimensions dimensions,
    required double totalDurationSec,
    required int totalFrames,
  }) {
    if (totalDurationSec <= 0 || totalFrames <= 0) {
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
    final overhead = _overheads[settings.format.container] ?? _overheads['mp4']!;

    final videoBytes = ((videoBps * totalDurationSec) / 8.0).floor();
    final audioBytes = ((audioBps * totalDurationSec) / 8.0).floor();
    final rawPayloadBytes = ((videoBps + audioBps) * totalDurationSec) / 8.0;
    final scaledPayload = (rawPayloadBytes * overhead.muxFactor).floor();
    final indexBytes = overhead.fixedHeaderBytes + totalFrames * overhead.bytesPerFrameIndex;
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
}
