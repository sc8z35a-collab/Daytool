import 'dart:math' as math;

import 'media_clip.dart';

/// Standard 48 kHz stereo PCM audio sample rate.
/// Uses cumulative exact sample boundary allocation so ANY integer FPS (1..480+)
/// maintains mathematically zero cumulative A/V drift across thousands of clips.
const int kAudioSampleRate = 48000;

class PlannedClipSegment {
  const PlannedClipSegment({
    required this.index,
    required this.clip,
    required this.nominalDurationMs,
    required this.startFrame,
    required this.endFrame,
    required this.allocatedFrames,
    required this.exactDurationSec,
    required this.exactAudioSamples,
  });

  final int index;
  final MediaClip clip;
  final int nominalDurationMs;
  final int startFrame;
  final int endFrame;
  final int allocatedFrames;
  final double exactDurationSec;
  final int exactAudioSamples;
}

class TimelinePlan {
  const TimelinePlan({
    required this.fps,
    required this.segments,
    required this.totalNominalDurationMs,
    required this.totalFrames,
    required this.totalExactDurationSec,
    required this.totalAudioSamples,
  });

  final int fps;
  final List<PlannedClipSegment> segments;
  final int totalNominalDurationMs;
  final int totalFrames;
  final double totalExactDurationSec;
  final int totalAudioSamples;

  int get samplesPerFrame => fps <= 0 ? 0 : (kAudioSampleRate / fps).round();
}

class TimelineMath {
  const TimelineMath._();

  /// Computes exact cumulative-timestamp frame AND 48kHz audio-sample boundaries so
  /// any integer FPS (1..480+) and 0.05s clips never accumulate A/V drift across thousands of clips.
  static TimelinePlan buildPlan({
    required List<MediaClip> clips,
    required int fps,
  }) {
    if (fps <= 0 || fps > kAudioSampleRate) {
      throw ArgumentError.value(
        fps,
        'fps',
        'FPS must be between 1 and $kAudioSampleRate.',
      );
    }

    final segments = <PlannedClipSegment>[];
    var cumulativeMs = 0;
    var previousBoundaryFrame = 0;
    var previousBoundarySamples = 0;
    final bigFps = BigInt.from(fps);
    final bigHalfFps = BigInt.from(fps ~/ 2);
    final bigSampleRate = BigInt.from(kAudioSampleRate);
    final bigThousand = BigInt.from(1000);
    final bigFiveHundred = BigInt.from(500);

    for (var i = 0; i < clips.length; i++) {
      final clip = clips[i];
      final durMs = clip.effectiveDurationMs;
      cumulativeMs += durMs;

      // Nearest frame boundary to cumulative timestamp T_k:
      // N_k = floor((T_k * F + 500) / 1000)
      var targetBoundaryFrame = (cumulativeMs <= 1000000000 && fps <= 10000)
          ? (cumulativeMs * fps + 500) ~/ 1000
          : ((BigInt.from(cumulativeMs) * bigFps + bigFiveHundred) ~/ bigThousand)
              .toInt();
      if (targetBoundaryFrame <= previousBoundaryFrame) {
        targetBoundaryFrame = previousBoundaryFrame + 1;
      }

      final allocatedFrames = targetBoundaryFrame - previousBoundaryFrame;
      final exactDurationSec = allocatedFrames / fps;

      // Nearest cumulative 48kHz audio sample boundary synchronized to cumulative frames:
      // S_k = floor((N_k * 48000 + floor(F / 2)) / F)
      // Identical to N_k * (48000 ~/ F) whenever F divides 48000, and zero-drift for all other F!
      var targetBoundarySamples = targetBoundaryFrame <= 100000000000
          ? (targetBoundaryFrame * kAudioSampleRate + (fps ~/ 2)) ~/ fps
          : ((BigInt.from(targetBoundaryFrame) * bigSampleRate + bigHalfFps) ~/
                  bigFps)
              .toInt();
      if (targetBoundarySamples <= previousBoundarySamples) {
        targetBoundarySamples = previousBoundarySamples + 1;
      }
      final exactAudioSamples = math.max(1, targetBoundarySamples - previousBoundarySamples);

      segments.add(
        PlannedClipSegment(
          index: i,
          clip: clip,
          nominalDurationMs: durMs,
          startFrame: previousBoundaryFrame,
          endFrame: targetBoundaryFrame,
          allocatedFrames: allocatedFrames,
          exactDurationSec: exactDurationSec,
          exactAudioSamples: exactAudioSamples,
        ),
      );

      previousBoundaryFrame = targetBoundaryFrame;
      previousBoundarySamples = targetBoundarySamples;
    }

    return TimelinePlan(
      fps: fps,
      segments: segments,
      totalNominalDurationMs: cumulativeMs,
      totalFrames: previousBoundaryFrame,
      totalExactDurationSec: previousBoundaryFrame / fps,
      totalAudioSamples: previousBoundarySamples,
    );
  }

  /// Formats a duration in seconds with 0.05s precision (e.g. `1.25s`).
  static String formatTicks(int ticks) {
    final safeTicks = ticks < 0 ? 0 : ticks;
    final sec = (safeTicks * kTickDurationMs) / 1000.0;
    return '${sec.toStringAsFixed(2)}s';
  }
}
