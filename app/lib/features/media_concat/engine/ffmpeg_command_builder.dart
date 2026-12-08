import 'dart:math' as math;

import '../domain/export_preset.dart';
import '../domain/timeline_math.dart';
import 'codec_selector.dart';

class FfmpegCommandBuilder {
  const FfmpegCommandBuilder._();

  /// Builds Stage 1a micro-chunk normalization command for a single clip segment.
  ///
  /// Design invariants:
  /// - Processes 1 clip per invocation to guarantee O(1) RAM and eliminate Android OOM.
  /// - Encodes audio to uncompressed `pcm_s16le` (48kHz stereo) trimmed to exact
  ///   sample count (`exactAudioSamples`) so 0.05s stitching has zero AAC priming clicks/drift.
  /// - Handles EXIF / video rotation auto-correction, 10-bit HDR-to-SDR color-safe
  ///   conversion, and Fit / Fill / Blur scaling.
  /// - Uses MediaCodec-specific `-bitrate_mode` when encoding on HW `*_mediacodec`.
  static List<String> buildMicroChunkCommand({
    required PlannedClipSegment segment,
    required String resolvedInputPath,
    required String outputPath,
    required ExportSettings settings,
    required OutputDimensions dimensions,
    required SelectedEncoder encoder,
    bool useZscaleTonemap = false,
    FitMode? overrideFitMode,
  }) {
    final clip = segment.clip;
    final w = math.max(2, dimensions.width & ~1);
    final h = math.max(2, dimensions.height & ~1);
    final fps = math.max(1, settings.fps);
    final safeFrames = math.max(1, segment.allocatedFrames);
    final safeAudioSamples = math.max(1, segment.exactAudioSamples);
    final safeDurationSec =
        segment.exactDurationSec.isFinite && segment.exactDurationSec > 0
            ? segment.exactDurationSec
            : (safeFrames / fps);
    final exactDurStr = safeDurationSec.toStringAsFixed(6);
    final videoBps = settings.effectiveVideoBitrateBps(OutputDimensions(w, h));
    final targetPixFmt = settings.format.isProRes ? 'yuv422p10le' : 'yuv420p';

    final args = <String>['-y', '-hide_banner', '-loglevel', 'error'];

    // Input 0: image or video
    if (!clip.isVideo) {
      args.addAll([
        '-loop',
        '1',
        '-framerate',
        '$fps',
        '-pattern_type',
        'none',
        '-i',
        resolvedInputPath,
      ]);
    } else {
      // FFmpeg enables autorotate=1 by default; passing bare `-autorotate` breaks
      // FFmpegKit's HAS_ARG option splitter by consuming the next flag (-ss / -i).
      if (clip.trimStartTicks > 0) {
        args.addAll(['-ss', clip.trimStartSec.toStringAsFixed(3)]);
      }
      args.addAll(['-i', resolvedInputPath]);
    }

    // Input 1: 48kHz stereo silence generator when image or silent video
    final needsSyntheticSilence = !clip.isVideo || !clip.hasAudio;
    if (needsSyntheticSilence) {
      args.addAll([
        '-f',
        'lavfi',
        '-i',
        'anullsrc=channel_layout=stereo:sample_rate=$kAudioSampleRate',
      ]);
    }

    // Video filtergraph: optional HDR->SDR normalization -> Fit/Fill/Blur -> fps/trim -> pix_fmt
    final videoGraph = _buildVideoFilterGraph(
      isVideo: clip.isVideo,
      isHdr: clip.isHdr,
      fitMode: overrideFitMode ?? settings.fitMode,
      width: w,
      height: h,
      fps: fps,
      exactDurStr: exactDurStr,
      targetPixFmt: targetPixFmt,
      useZscaleTonemap: useZscaleTonemap,
    );

    // Audio filtergraph: sample-exact 48kHz stereo PCM synchronized to allocated video frames
    final audioGraph = needsSyntheticSilence
        ? '[1:a]atrim=end_sample=$safeAudioSamples,asetpts=PTS-STARTPTS[aout]'
        : '[0:a]aresample=$kAudioSampleRate:async=1,'
              'aformat=sample_rates=$kAudioSampleRate:channel_layouts=stereo,'
              'apad,atrim=end_sample=$safeAudioSamples,asetpts=PTS-STARTPTS[aout]';

    args.addAll([
      '-filter_complex',
      '$videoGraph;$audioGraph',
      '-map',
      '[vout]',
      '-map',
      '[aout]',
      '-frames:v',
      '$safeFrames',
      '-r',
      '$fps',
      '-metadata:s:v:0',
      'rotate=0',
    ]);

    // Standardize BT.709 color tags for consistent playback across SDR + converted HDR clips
    if (!settings.format.isProRes) {
      args.addAll([
        '-colorspace',
        'bt709',
        '-color_primaries',
        'bt709',
        '-color_trc',
        'bt709',
        '-color_range',
        'tv',
      ]);
    }

    // Video encoder arguments (HW MediaCodec vs Full GPL SW)
    args.addAll(
      _buildVideoEncoderArgs(
        settings: settings,
        encoder: encoder,
        videoBitrateBps: videoBps,
        fps: fps,
        targetPixFmt: targetPixFmt,
      ),
    );

    // Uncompressed 48kHz stereo PCM intermediate audio (eliminates AAC priming glitches!)
    args.addAll(['-c:a', 'pcm_s16le', '-ar', '$kAudioSampleRate', '-ac', '2']);

    args.add(outputPath);
    return args;
  }

  /// Stage 1b: Losslessly compacts 50-100 micro-chunk intermediate files into one batch file.
  static List<String> buildBatchCompactionCommand({
    required String concatListPath,
    required String batchOutputPath,
  }) {
    return [
      '-y',
      '-hide_banner',
      '-loglevel',
      'error',
      '-f',
      'concat',
      '-safe',
      '0',
      '-i',
      concatListPath,
      '-c',
      'copy',
      batchOutputPath,
    ];
  }

  /// Stage 2: Lossless video stitch (`-c:v copy`) + single-pass target container audio encoding.
  ///
  /// The audio codec is `settings.effectiveAudioCodec`, which is always one the
  /// container can carry (see `ExportFormat.supportedAudioCodecs`).
  static List<String> buildFinalConcatCommand({
    required String concatListPath,
    required String finalOutputPath,
    required ExportSettings settings,
    required OutputDimensions dimensions,
    bool dynamicAspectSwitch = false,
  }) {
    final format = settings.format;
    final audioBps = settings.effectiveAudioBitrateBps(dimensions);

    final args = <String>[
      '-y',
      '-hide_banner',
      '-loglevel',
      'error',
      '-f',
      'concat',
      '-safe',
      '0',
      '-i',
      concatListPath,
      '-c:v',
      'copy',
    ];

    // Dynamic mid-stream aspect ratio switch (experimental): emit in-band SPS/PPS tags
    if (dynamicAspectSwitch && format.supportsDynamicAspectSwitch) {
      args.addAll(['-bsf:v', 'dump_extra']);
      if (format.videoCodec == 'h264' &&
          (format.container == 'mp4' || format.container == 'mov')) {
        args.addAll(['-tag:v', 'avc3']);
      } else if (format.videoCodec == 'hevc' &&
          (format.container == 'mp4' || format.container == 'mov')) {
        args.addAll(['-tag:v', 'hev1']);
      }
    } else if (format.videoCodec == 'hevc' &&
        (format.container == 'mp4' || format.container == 'mov')) {
      // Standard compatible HEVC stream tagged as hvc1 inside MP4/MOV
      args.addAll(['-tag:v', 'hvc1']);
    }

    // Container-compatible target audio codec, encoded in a single continuous pass
    args.addAll(buildAudioEncoderArgs(settings.effectiveAudioCodec, audioBps));

    if (format.container == 'mp4' || format.container == 'mov') {
      args.addAll(['-movflags', '+faststart']);
    }

    args.add(finalOutputPath);
    return args;
  }

  /// Stage 2 audio arguments for [codec] at [audioBps] (48 kHz stereo).
  static List<String> buildAudioEncoderArgs(
    TargetAudioCodec codec,
    int audioBps,
  ) {
    const common = ['-ar', '$kAudioSampleRate', '-ac', '2'];
    switch (codec) {
      case TargetAudioCodec.none:
        return const ['-an'];
      case TargetAudioCodec.pcmS16le:
      case TargetAudioCodec.flac:
        return ['-c:a', codec.ffmpegEncoder, ...common];
      case TargetAudioCodec.aac:
      case TargetAudioCodec.mp3:
      case TargetAudioCodec.opus:
      case TargetAudioCodec.vorbis:
        final safeBps = audioBps > 0 ? audioBps : (codec.autoHighKbps * 1000);
        return ['-c:a', codec.ffmpegEncoder, '-b:a', '$safeBps', ...common];
    }
  }

  static String _buildVideoFilterGraph({
    required bool isVideo,
    required bool isHdr,
    required FitMode fitMode,
    required int width,
    required int height,
    required int fps,
    required String exactDurStr,
    required String targetPixFmt,
    required bool useZscaleTonemap,
  }) {
    final preSteps = <String>[];
    if (isVideo) {
      preSteps.add('fps=$fps');
      // Container durations (and the 50 ms tick rounding of trims) can exceed the
      // real video stream by a few frames. Clone the last frame so every chunk has
      // exactly its planned frame count; otherwise each short chunk leaves a video
      // gap at the clip boundary while its audio is padded to the exact length.
      preSteps.add('tpad=stop=-1:stop_mode=clone');
      preSteps.add('trim=duration=$exactDurStr');
      preSteps.add('setpts=PTS-STARTPTS');
    } else {
      preSteps.add('trim=duration=$exactDurStr');
      preSteps.add('setpts=PTS-STARTPTS');
    }

    // 10-bit HDR (PQ / HLG / BT.2020) safe color conversion to SDR BT.709
    if (isHdr) {
      if (useZscaleTonemap) {
        preSteps.add(
          'zscale=t=linear:npl=100,format=gbrpf32le,'
          'zscale=p=bt709,tonemap=tonemap=hable:desat=0,'
          'zscale=t=bt709:m=bt709:r=tv',
        );
      } else {
        preSteps.add(
          'scale=in_color_matrix=bt2020nc:out_color_matrix=bt709,'
          'colorspace=all=bt709:iall=bt2020:fast=1',
        );
      }
    }

    final preChain = '[0:v]${preSteps.join(',')}[vpre]';

    switch (fitMode) {
      case FitMode.fit:
        return '$preChain;'
            '[vpre]scale=$width:$height:force_original_aspect_ratio=decrease:flags=lanczos,'
            'pad=$width:$height:(ow-iw)/2:(oh-ih)/2:color=black,'
            'setsar=1,format=$targetPixFmt[vout]';
      case FitMode.fill:
        return '$preChain;'
            '[vpre]scale=$width:$height:force_original_aspect_ratio=increase:flags=lanczos,'
            'crop=$width:$height,'
            'setsar=1,format=$targetPixFmt[vout]';
      case FitMode.blur:
        final minSide = math.min(width, height);
        final lumaRadius = math.min(20, math.min(minSide ~/ 2, math.max(0, minSide ~/ 4)));
        final chromaRadius = math.min(10, math.min(minSide ~/ 4, math.max(0, minSide ~/ 8)));
        return '$preChain;'
            '[vpre]split=2[bg][fg];'
            '[bg]scale=$width:$height:force_original_aspect_ratio=increase:flags=bilinear,'
            'crop=$width:$height,'
            'boxblur=luma_radius=$lumaRadius:luma_power=2:chroma_radius=$chromaRadius:chroma_power=2[bgb];'
            '[fg]scale=$width:$height:force_original_aspect_ratio=decrease:flags=lanczos[fgs];'
            '[bgb][fgs]overlay=(W-w)/2:(H-h)/2,setsar=1,format=$targetPixFmt[vout]';
    }
  }

  static List<String> _buildVideoEncoderArgs({
    required ExportSettings settings,
    required SelectedEncoder encoder,
    required int videoBitrateBps,
    required int fps,
    required String targetPixFmt,
  }) {
    final safeFps = math.max(1, fps);
    final safeBps = math.max(ExportSettings.minBitrateBps, videoBitrateBps);

    if (encoder.isHardware) {
      // Android MediaCodec FFmpeg encoders interpret `-bitrate_mode` (cbr/vbr) & `-b:v`
      return [
        '-c:v',
        encoder.ffmpegEncoderName,
        '-bitrate_mode',
        encoder.supportsCbr ? 'cbr' : 'vbr',
        '-b:v',
        '$safeBps',
        '-g',
        '$safeFps',
        '-pix_fmt',
        targetPixFmt,
      ];
    }

    final kbps = (safeBps / 1000).round().clamp(100, 500000);
    final bufSize = safeBps * 2;

    switch (encoder.ffmpegEncoderName) {
      case 'libx264':
        return [
          '-c:v',
          'libx264',
          '-preset',
          'veryfast',
          '-b:v',
          '$safeBps',
          '-minrate',
          '$safeBps',
          '-maxrate',
          '$safeBps',
          '-bufsize',
          '$bufSize',
          '-x264-params',
          'nal-hrd=cbr:force-cfr=1:keyint=$safeFps:min-keyint=$safeFps:scenecut=0',
          '-g',
          '$safeFps',
          '-pix_fmt',
          targetPixFmt,
        ];
      case 'libx265':
        return [
          '-c:v',
          'libx265',
          '-preset',
          'veryfast',
          '-b:v',
          '$safeBps',
          '-minrate',
          '$safeBps',
          '-maxrate',
          '$safeBps',
          '-bufsize',
          '$bufSize',
          '-x265-params',
          'vbv-maxrate=$kbps:vbv-bufsize=${kbps * 2}:strict-cbr=1:keyint=$safeFps:min-keyint=$safeFps:scenecut=0',
          '-g',
          '$safeFps',
          '-pix_fmt',
          targetPixFmt,
        ];
      case 'libvpx-vp9':
        return [
          '-c:v',
          'libvpx-vp9',
          '-deadline',
          'realtime',
          '-cpu-used',
          '5',
          '-b:v',
          '$safeBps',
          '-minrate',
          '$safeBps',
          '-maxrate',
          '$safeBps',
          '-bufsize',
          '$bufSize',
          '-g',
          '$safeFps',
          '-pix_fmt',
          targetPixFmt,
        ];
      case 'libaom-av1':
        return [
          '-c:v',
          'libaom-av1',
          '-cpu-used',
          '6',
          '-usage',
          'realtime',
          '-b:v',
          '$safeBps',
          '-minrate',
          '$safeBps',
          '-maxrate',
          '$safeBps',
          '-bufsize',
          '$bufSize',
          '-g',
          '$safeFps',
          '-pix_fmt',
          targetPixFmt,
        ];
      case 'mpeg4':
        return [
          '-c:v',
          'mpeg4',
          '-b:v',
          '$safeBps',
          '-minrate',
          '$safeBps',
          '-maxrate',
          '$safeBps',
          '-bufsize',
          '$bufSize',
          '-g',
          '$safeFps',
          '-pix_fmt',
          targetPixFmt,
        ];
      case 'prores_ks':
        return [
          '-c:v',
          'prores_ks',
          '-profile:v',
          '${settings.proResProfile.profileId}',
          '-vendor',
          'apl0',
          '-pix_fmt',
          'yuv422p10le',
          '-g',
          '1',
        ];
      default:
        return [
          '-c:v',
          encoder.ffmpegEncoderName,
          '-b:v',
          '$safeBps',
          '-g',
          '$safeFps',
          '-pix_fmt',
          targetPixFmt,
        ];
    }
  }
}
