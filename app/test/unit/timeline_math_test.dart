import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/domain/timeline_math.dart';
import 'package:flutter_test/flutter_test.dart';

MediaClip _imageClip(int index, int ticks) {
  return MediaClip(
    id: 'clip-$index',
    uri: 'content://media/$index',
    displayName: 'img_$index.jpg',
    mimeType: 'image/jpeg',
    isVideo: false,
    width: 1920,
    height: 1080,
    sourceDurationMs: 0,
    durationTicks: ticks,
    trimStartTicks: 0,
    trimEndTicks: ticks,
    hasAudio: false,
    rotationDegrees: 0,
    exifOrientation: 1,
    isHdr: false,
    requiresImagePredecode: false,
    metadataProbed: true,
  );
}

void main() {
  test('10,000 clips at 0.05s (1 tick) across all supported FPS accumulate zero timeline drift', () {
    final clips = List.generate(10000, (i) => _imageClip(i, 1)); // 500.000s nominal

    for (final fps in kSupportedFpsOptions) {
      final plan = TimelineMath.buildPlan(clips: clips, fps: fps);

      expect(plan.segments.length, 10000);
      expect(plan.totalNominalDurationMs, 500000);
      expect(plan.totalFrames, 500 * fps);
      expect(plan.totalExactDurationSec, closeTo(500.0, 1e-9));

      // Verify contiguous frame boundaries and exact integer 48kHz audio samples per segment
      var runningFrames = 0;
      var runningSamples = 0;
      for (final seg in plan.segments) {
        expect(seg.startFrame, runningFrames);
        expect(seg.allocatedFrames, greaterThanOrEqualTo(1));
        expect(seg.endFrame, runningFrames + seg.allocatedFrames);
        expect(seg.exactAudioSamples, seg.allocatedFrames * (kAudioSampleRate ~/ fps));
        runningFrames = seg.endFrame;
        runningSamples += seg.exactAudioSamples;
      }

      expect(runningFrames, plan.totalFrames);
      expect(runningSamples, plan.totalAudioSamples);
      expect(plan.totalAudioSamples, 500 * kAudioSampleRate);
    }
  });

  test('24fps fractional 0.05s clips distribute 1 and 2 frames cleanly to match 250ms = 6 frames', () {
    final clips = List.generate(5, (i) => _imageClip(i, 1)); // 5 * 50ms = 250ms
    final plan = TimelineMath.buildPlan(clips: clips, fps: 24);

    // 250ms * 24fps = 6 frames exactly (sum of allocated frames = 6, not 5 or 10)
    expect(plan.totalFrames, 6);
    expect(plan.totalExactDurationSec, closeTo(0.25, 1e-9));
    expect(plan.totalAudioSamples, 12000);
    expect(
      plan.segments.map((s) => s.allocatedFrames).toList(),
      [1, 1, 2, 1, 1],
    );
  });

  test('Video trim ticks control effective duration accurately in 0.05s steps', () {
    const video = MediaClip(
      id: 'v1',
      uri: 'content://video/1',
      displayName: 'sample.mp4',
      mimeType: 'video/mp4',
      isVideo: true,
      width: 1080,
      height: 1920,
      sourceDurationMs: 10000,
      durationTicks: 200,
      trimStartTicks: 15, // 0.75s
      trimEndTicks: 42, // 2.10s -> effective 27 ticks = 1.35s
      hasAudio: true,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: false,
      requiresImagePredecode: false,
      metadataProbed: true,
    );

    final plan = TimelineMath.buildPlan(clips: [video], fps: 60);
    expect(video.effectiveDurationMs, 1350);
    expect(plan.totalFrames, 81); // 1.35 * 60 = 81 frames
    expect(plan.totalAudioSamples, 81 * 800); // 64,800 samples = 1.35s @ 48kHz
  });

  test('Arbitrary dynamic codec FPS (1..240 including non-divisors of 48000) maintain zero cumulative A/V drift', () {
    // 100 clips * 1.00s (20 ticks) = 100.000s total nominal duration (valid down to 1 fps!)
    final clips = List.generate(100, (i) => _imageClip(i, 20));
    const dynamicFpsValues = [1, 7, 12, 15, 24, 25, 29, 30, 48, 50, 60, 90, 120, 144, 240];

    for (final fps in dynamicFpsValues) {
      final plan = TimelineMath.buildPlan(clips: clips, fps: fps);
      expect(plan.totalFrames, 100 * fps, reason: 'fps=$fps totalFrames');
      expect(plan.totalExactDurationSec, closeTo(100.0, 1e-9), reason: 'fps=$fps duration');
      expect(plan.totalAudioSamples, 100 * kAudioSampleRate, reason: 'fps=$fps audio samples');

      var sumSamples = 0;
      var sumFrames = 0;
      for (final seg in plan.segments) {
        expect(seg.allocatedFrames, greaterThanOrEqualTo(1));
        expect(seg.exactAudioSamples, greaterThanOrEqualTo(1));
        sumFrames += seg.allocatedFrames;
        sumSamples += seg.exactAudioSamples;
      }
      expect(sumFrames, plan.totalFrames);
      expect(sumSamples, plan.totalAudioSamples);
    }

    // Sub-frame clip at 1fps (0.5s clip) still receives minimum 1 frame and exact synchronized audio
    final halfSecClips = List.generate(10, (i) => _imageClip(i, 10));
    final oneFpsPlan = TimelineMath.buildPlan(clips: halfSecClips, fps: 1);
    expect(oneFpsPlan.totalFrames, 10);
    expect(oneFpsPlan.totalAudioSamples, 10 * kAudioSampleRate);
  });
}
