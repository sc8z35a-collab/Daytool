import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/domain/timeline_math.dart';
import 'package:daytool/features/media_concat/engine/codec_selector.dart';
import 'package:daytool/features/media_concat/engine/ffmpeg_command_builder.dart';
import 'package:flutter_test/flutter_test.dart';

MediaClip _sampleClip({
  required bool isVideo,
  bool hasAudio = false,
  bool isHdr = false,
  int trimStartTicks = 0,
  int trimEndTicks = 20,
}) {
  return MediaClip(
    id: 'c1',
    uri: 'content://sample',
    displayName: isVideo ? 'clip.mp4' : 'photo.jpg',
    mimeType: isVideo ? 'video/mp4' : 'image/jpeg',
    isVideo: isVideo,
    width: 1920,
    height: 1080,
    sourceDurationMs: isVideo ? 5000 : 0,
    durationTicks: 20,
    trimStartTicks: trimStartTicks,
    trimEndTicks: trimEndTicks,
    hasAudio: hasAudio,
    rotationDegrees: 0,
    exifOrientation: 1,
    isHdr: isHdr,
    requiresImagePredecode: false,
    metadataProbed: true,
  );
}

void main() {
  test('Micro-chunk HW MediaCodec command uses -bitrate_mode, pcm_s16le 48kHz, and exact audio samples', () {
    final clip = _sampleClip(isVideo: false);
    final plan = TimelineMath.buildPlan(clips: [clip], fps: 30);
    const settings = ExportSettings(
      format: ExportFormat.h264Mp4,
      fitMode: FitMode.fit,
      fps: 30,
      videoBitrateBps: 6000000,
    );
    const hwEncoder = SelectedEncoder(
      backend: EncoderBackend.hwMediaCodec,
      ffmpegEncoderName: 'h264_mediacodec',
      supportsCbr: true,
    );

    final args = FfmpegCommandBuilder.buildMicroChunkCommand(
      segment: plan.segments.first,
      resolvedInputPath: '/tmp/photo.jpg',
      outputPath: '/tmp/chunk_00000.mkv',
      settings: settings,
      dimensions: const OutputDimensions(1920, 1080),
      encoder: hwEncoder,
    );

    final joined = args.join(' ');
    expect(joined, contains('-loop 1 -framerate 30 -pattern_type none -i /tmp/photo.jpg'));
    expect(joined, contains('-c:v h264_mediacodec'));
    expect(joined, contains('-bitrate_mode cbr'));
    expect(joined, contains('-b:v 6000000'));
    expect(joined, isNot(contains('-x264-params')));
    // Uncompressed 48kHz stereo PCM intermediate audio
    expect(joined, contains('-c:a pcm_s16le -ar 48000 -ac 2'));
    expect(joined, contains('anullsrc=channel_layout=stereo:sample_rate=48000'));
    expect(joined, contains('atrim=end_sample=48000'));
    expect(joined, contains('pad=1920:1080'));
    expect(joined, contains('format=yuv420p'));
  });

  test('10-bit HDR video clip omits bare -autorotate, preserves -ss/-i argument pairs, and applies HDR->SDR + BT.709 tags', () {
    final hdrVideo = _sampleClip(
      isVideo: true,
      hasAudio: true,
      isHdr: true,
      trimStartTicks: 10,
      trimEndTicks: 30,
    );
    final plan = TimelineMath.buildPlan(clips: [hdrVideo], fps: 60);
    const settings = ExportSettings(
      format: ExportFormat.hevcMp4,
      fitMode: FitMode.blur,
      fps: 60,
      videoBitrateBps: 10000000,
    );
    const swEncoder = SelectedEncoder(
      backend: EncoderBackend.swFfmpeg,
      ffmpegEncoderName: 'libx265',
      supportsCbr: true,
    );

    final argsListNoZscale = FfmpegCommandBuilder.buildMicroChunkCommand(
      segment: plan.segments.first,
      resolvedInputPath: '/tmp/clip.mp4',
      outputPath: '/tmp/chunk_00000.mkv',
      settings: settings,
      dimensions: const OutputDimensions(1080, 1920),
      encoder: swEncoder,
      useZscaleTonemap: false,
    );
    final argsNoZscale = argsListNoZscale.join(' ');

    // Bare -autorotate must NEVER be emitted (FFmpegKit treats it as HAS_ARG and consumes -ss / -i).
    expect(argsListNoZscale, isNot(contains('-autorotate')));
    final ssIdx = argsListNoZscale.indexOf('-ss');
    expect(ssIdx, greaterThanOrEqualTo(0));
    expect(argsListNoZscale[ssIdx + 1], '0.500');
    final inputIdx = argsListNoZscale.indexOf('-i');
    expect(inputIdx, equals(ssIdx + 2));
    expect(argsListNoZscale[inputIdx + 1], '/tmp/clip.mp4');

    expect(argsNoZscale, contains('colorspace=all=bt709:iall=bt2020'));
    expect(argsNoZscale, contains('boxblur='));
    expect(argsNoZscale, contains('-colorspace bt709'));
    expect(argsNoZscale, contains('-metadata:s:v:0 rotate=0'));
    expect(argsNoZscale, contains('aresample=48000:async=1'));
    expect(argsNoZscale, contains('-c:a pcm_s16le'));

    final argsWithZscale = FfmpegCommandBuilder.buildMicroChunkCommand(
      segment: plan.segments.first,
      resolvedInputPath: '/tmp/clip.mp4',
      outputPath: '/tmp/chunk_00000.mkv',
      settings: settings,
      dimensions: const OutputDimensions(1080, 1920),
      encoder: swEncoder,
      useZscaleTonemap: true,
    ).join(' ');
    expect(argsWithZscale, contains('tonemap=tonemap=hable'));

    // Untrimmed video clip must also keep -i immediately paired with input path without bare -autorotate
    final untrimmedVideo = _sampleClip(
      isVideo: true,
      hasAudio: false,
      trimStartTicks: 0,
      trimEndTicks: 20,
    );
    final untrimmedPlan = TimelineMath.buildPlan(clips: [untrimmedVideo], fps: 30);
    final untrimmedArgs = FfmpegCommandBuilder.buildMicroChunkCommand(
      segment: untrimmedPlan.segments.first,
      resolvedInputPath: '/tmp/untrimmed.mp4',
      outputPath: '/tmp/chunk_00001.mkv',
      settings: settings,
      dimensions: const OutputDimensions(1920, 1080),
      encoder: swEncoder,
    );
    expect(untrimmedArgs, isNot(contains('-autorotate')));
    expect(untrimmedArgs, isNot(contains('-ss')));
    final untrimmedInputIdx = untrimmedArgs.indexOf('-i');
    expect(untrimmedInputIdx, greaterThanOrEqualTo(0));
    expect(untrimmedArgs[untrimmedInputIdx + 1], '/tmp/untrimmed.mp4');
  });

  test('Final concat command strictly enforces -c:v copy and container-specific audio codecs for all 8 formats', () {
    const dims = OutputDimensions(1920, 1080);

    for (final format in ExportFormat.values) {
      final settings = ExportSettings(format: format);
      final args = FfmpegCommandBuilder.buildFinalConcatCommand(
        concatListPath: '/tmp/list.txt',
        finalOutputPath: '/tmp/out.${format.container}',
        settings: settings,
        dimensions: dims,
      );
      final joined = args.join(' ');

      expect(joined, contains('-f concat -safe 0 -i /tmp/list.txt'));
      expect(joined, contains('-c:v copy'));

      switch (format) {
        case ExportFormat.h264Mp4:
        case ExportFormat.av1Mp4:
        case ExportFormat.mpeg4Mp4:
          expect(joined, contains('-c:a aac'));
          expect(joined, contains('-movflags +faststart'));
        case ExportFormat.hevcMp4:
        case ExportFormat.hevcMov:
          expect(joined, contains('-c:a aac'));
          expect(joined, contains('-tag:v hvc1'));
          expect(joined, contains('-movflags +faststart'));
        case ExportFormat.vp9Webm:
          expect(joined, contains('-c:a libopus'));
          expect(joined, isNot(contains('-movflags')));
        case ExportFormat.av1Mkv:
          expect(joined, contains('-c:a libopus'));
          expect(joined, isNot(contains('-movflags')));
        case ExportFormat.proresMov:
          expect(joined, contains('-c:a pcm_s16le'));
          expect(joined, contains('-movflags +faststart'));
      }
    }
  });

  test('Experimental dynamicAspectSwitch emits dump_extra + avc3/hev1 and overrideFitMode protects Auto ratio from cropping', () {
    final clip = _sampleClip(isVideo: true, hasAudio: true);
    final plan = TimelineMath.buildPlan(clips: [clip], fps: 30);
    const swH264 = SelectedEncoder(
      backend: EncoderBackend.swFfmpeg,
      ffmpegEncoderName: 'libx264',
      supportsCbr: true,
    );

    // Even when user configured FitMode.fill, overrideFitMode: FitMode.fit enforces zero-crop padding
    final microArgs = FfmpegCommandBuilder.buildMicroChunkCommand(
      segment: plan.segments.first,
      resolvedInputPath: '/tmp/clip.mp4',
      outputPath: '/tmp/chunk.mkv',
      settings: const ExportSettings(format: ExportFormat.h264Mp4, fitMode: FitMode.fill),
      dimensions: const OutputDimensions(1080, 1920),
      encoder: swH264,
      overrideFitMode: FitMode.fit,
    ).join(' ');
    expect(microArgs, contains('force_original_aspect_ratio=decrease'));
    expect(microArgs, contains('pad=1080:1920'));
    expect(microArgs, isNot(contains('crop=')));

    // H.264 dynamic aspect switch emits -bsf:v dump_extra + -tag:v avc3
    final h264Dyn = FfmpegCommandBuilder.buildFinalConcatCommand(
      concatListPath: '/tmp/list.txt',
      finalOutputPath: '/tmp/out.mp4',
      settings: const ExportSettings(
        format: ExportFormat.h264Mp4,
        autoDynamicAspectSwitch: true,
      ),
      dimensions: const OutputDimensions(1920, 1080),
      dynamicAspectSwitch: true,
    ).join(' ');
    expect(h264Dyn, contains('-bsf:v dump_extra'));
    expect(h264Dyn, contains('-tag:v avc3'));

    // HEVC dynamic aspect switch emits -bsf:v dump_extra + -tag:v hev1
    final hevcDyn = FfmpegCommandBuilder.buildFinalConcatCommand(
      concatListPath: '/tmp/list.txt',
      finalOutputPath: '/tmp/out.mp4',
      settings: const ExportSettings(
        format: ExportFormat.hevcMp4,
        autoDynamicAspectSwitch: true,
      ),
      dimensions: const OutputDimensions(1920, 1080),
      dynamicAspectSwitch: true,
    ).join(' ');
    expect(hevcDyn, contains('-bsf:v dump_extra'));
    expect(hevcDyn, contains('-tag:v hev1'));
  });

  test('video chunks clone the last frame so a short stream still fills its planned frames', () {
    final video = _sampleClip(isVideo: true, hasAudio: true);
    final image = _sampleClip(isVideo: false, hasAudio: false);
    const encoder = SelectedEncoder(
      backend: EncoderBackend.swFfmpeg,
      ffmpegEncoderName: 'libx264',
      supportsCbr: true,
    );
    String graph(MediaClip clip) {
      final plan = TimelineMath.buildPlan(clips: [clip], fps: 30);
      final args = FfmpegCommandBuilder.buildMicroChunkCommand(
        segment: plan.segments.first,
        resolvedInputPath: '/tmp/in',
        outputPath: '/tmp/chunk.mkv',
        settings: const ExportSettings(),
        dimensions: const OutputDimensions(1920, 1080),
        encoder: encoder,
      );
      return args[args.indexOf('-filter_complex') + 1];
    }

    final videoGraph = graph(video);
    expect(videoGraph, contains('fps=30,tpad=stop=-1:stop_mode=clone,trim=duration='));
    // Stills loop forever already, so they need no padding
    expect(graph(image), isNot(contains('tpad')));
  });
}
