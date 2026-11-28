import 'media_clip.dart';

/// Standard 48 kHz stereo PCM audio sample rate.
/// Every supported FPS (24, 30, 60, 120, 240) divides 48,000 cleanly:
/// 2000, 1600, 800, 400, 200 samples/frame -> mathematically zero A/V drift.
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

  int get samplesPerFrame => kAudioSampleRate ~/ fps;
}

class TimelineMath {
  const TimelineMath._();

  /// Computes exact cumulative-timestamp frame boundaries so fractional frame durations
  /// (e.g., 0.05s = 1.2 frames at 24fps) never accumulate drift across thousands of clips.
  static TimelinePlan buildPlan({
    required List<MediaClip> clips,
    required int fps,
  }) {
    if (fps <= 0) {
      throw ArgumentError.value(fps, 'fps', 'FPS must be positive.');
    }
    if (kAudioSampleRate % fps != 0) {
      throw ArgumentError.value(
        fps,
        'fps',
        'FPS must evenly divide $kAudioSampleRate Hz for sample-exact stitching.',
      );
    }

    final samplesPerFrame = kAudioSampleRate ~/ fps;
    final segments = <PlannedClipSegment>[];
    var cumulativeMs = 0;
    var previousBoundaryFrame = 0;

    for (var i = 0; i < clips.length; i++) {
      final clip = clips[i];
      final durMs = clip.effectiveDurationMs;
      cumulativeMs += durMs;

      // Nearest frame boundary to cumulative timestamp T_k:
      // N_k = floor((T_k * F + 500) / 1000)
      var targetBoundaryFrame = (cumulativeMs * fps + 500) ~/ 1000;
      if (targetBoundaryFrame <= previousBoundaryFrame) {
        targetBoundaryFrame = previousBoundaryFrame + 1;
      }

      final allocatedFrames = targetBoundaryFrame - previousBoundaryFrame;
      final exactDurationSec = allocatedFrames / fps;
      final exactAudioSamples = allocatedFrames * samplesPerFrame;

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
    }

    return TimelinePlan(
      fps: fps,
      segments: segments,
      totalNominalDurationMs: cumulativeMs,
      totalFrames: previousBoundaryFrame,
      totalExactDurationSec: previousBoundaryFrame / fps,
      totalAudioSamples: previousBoundaryFrame * samplesPerFrame,
    );
  }

  /// Formats a duration in seconds with 0.05s precision (e.g. `1.25s`).
  static String formatTicks(int ticks) {
    final sec = (ticks * kTickDurationMs) / 1000.0;
    return '${sec.toStringAsFixed(2)}s';
  }
}
