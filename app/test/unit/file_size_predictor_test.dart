import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/file_size_predictor.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/engine/codec_selector.dart';
import 'package:flutter_test/flutter_test.dart';

MediaClip _testClip({
  required String id,
  required int width,
  required int height,
  required bool isVideo,
  bool hasAudio = false,
  int ticks = 200,
  String? name,
}) {
  return MediaClip(
    id: id,
    uri: 'content://test/$id',
    displayName: name ?? (isVideo ? '$id.mp4' : '$id.jpg'),
    mimeType: isVideo ? 'video/mp4' : 'image/jpeg',
    isVideo: isVideo,
    width: width,
    height: height,
    sourceDurationMs: isVideo ? ticks * 50 : 0,
    durationTicks: ticks,
    trimStartTicks: 0,
    trimEndTicks: ticks,
    hasAudio: hasAudio,
    rotationDegrees: 0,
    exifOrientation: 1,
    isHdr: false,
    requiresImagePredecode: false,
    metadataProbed: true,
  );
}

ExportLogsTableData _fakeLog({
  required String id,
  required int predictedBytes,
  required int actualBytes,
  String encoderBackend = 'hw_mediacodec',
  String videoCodec = 'h264',
  String container = 'mp4',
  String status = 'success',
}) {
  return ExportLogsTableData(
    id: id,
    deviceId: 'dev-test',
    toolId: 'media_concat',
    startedAt: 1700000000000,
    finishedAt: 1700000005000,
    elapsedMs: 5000,
    itemCount: 2,
    totalDurationMs: 10000,
    aspectRatioLabel: 'auto',
    width: 1920,
    height: 1080,
    fps: 30,
    fitMode: 'fit',
    container: container,
    videoCodec: videoCodec,
    encoderBackend: encoderBackend,
    encoderName: 'h264_mediacodec',
    videoBitrateBps: 8000000,
    audioBitrateBps: 192000,
    predictedSizeBytes: predictedBytes,
    actualSizeBytes: actualBytes,
    status: status,
    errorMessage: null,
    outputDisplayName: '$id.mp4',
    createdAt: 1700000005000,
    updatedAt: 1700000005000,
    deletedAt: null,
    syncStatus: SyncFlag.synced,
  );
}

void main() {
  test('FileSizePredictor computes exact MP4 container overhead and AAC bitrate', () {
    const settings = ExportSettings(
      aspectRatioPreset: AspectRatioPreset.r16x9,
      resolutionPreset: ResolutionPreset.p1080,
      fps: 30,
      format: ExportFormat.h264Mp4,
      videoBitrateBps: 8000000,
    );
    final dims = settings.resolveDimensions();
    expect(dims, const OutputDimensions(1920, 1080));

    final pred = FileSizePredictor.predict(
      settings: settings,
      dimensions: dims,
      totalDurationSec: 60.0,
      totalFrames: 1800,
    );

    // (8,000,000 + 192,000) * 60 / 8 = 61,440,000 raw bytes
    // * 1.012 = 62,177,280 + 4096 + 1800 * 12 (21,600) = 62,202,976
    expect(pred.effectiveVideoBitrateBps, 8000000);
    expect(pred.effectiveAudioBitrateBps, 192000);
    expect(pred.totalBytes, 62202976);
  });

  test('Recommended (default) container audio codec holds for all 8 export formats', () {
    expect(ExportFormat.h264Mp4.defaultAudioCodec, TargetAudioCodec.aac);
    expect(ExportFormat.hevcMp4.defaultAudioCodec, TargetAudioCodec.aac);
    expect(ExportFormat.hevcMov.defaultAudioCodec, TargetAudioCodec.aac);
    expect(ExportFormat.av1Mp4.defaultAudioCodec, TargetAudioCodec.aac);
    expect(ExportFormat.mpeg4Mp4.defaultAudioCodec, TargetAudioCodec.aac);
    expect(ExportFormat.vp9Webm.defaultAudioCodec, TargetAudioCodec.opus);
    expect(ExportFormat.av1Mkv.defaultAudioCodec, TargetAudioCodec.opus);
    expect(ExportFormat.proresMov.defaultAudioCodec, TargetAudioCodec.pcmS16le);
  });

  test('ProRes MOV uses 1536 kbps uncompressed PCM audio and scales across 4 profiles', () {
    const dims = OutputDimensions(1920, 1080);

    final sizes = ProResProfile.values.map((profile) {
      final settings = ExportSettings(
        resolutionPreset: ResolutionPreset.p1080,
        fps: 30,
        format: ExportFormat.proresMov,
        proResProfile: profile,
      );
      final pred = FileSizePredictor.predict(
        settings: settings,
        dimensions: dims,
        totalDurationSec: 10.0,
        totalFrames: 300,
      );
      expect(pred.effectiveAudioBitrateBps, 1536000);
      return pred.totalBytes;
    }).toList();

    // Proxy < LT < Standard < HQ strictly monotonic
    expect(sizes[0], lessThan(sizes[1]));
    expect(sizes[1], lessThan(sizes[2]));
    expect(sizes[2], lessThan(sizes[3]));
  });

  test('Aspect ratio Auto uses first clip dimensions and aligns to even pixels', () {
    const settings = ExportSettings(
      aspectRatioPreset: AspectRatioPreset.auto,
      resolutionPreset: ResolutionPreset.p1080,
    );
    // Portrait smartphone photo 3024x4032 (3:4)
    final portrait = settings.resolveDimensions(
      firstClipWidth: 3024,
      firstClipHeight: 4032,
    );
    expect(portrait.width, 1080);
    expect(portrait.height, 1440);
    expect(portrait.width % 2, 0);
    expect(portrait.height % 2, 0);

    // Custom 16:10 at 720p
    const custom = ExportSettings(
      aspectRatioPreset: AspectRatioPreset.custom,
      customAspectW: 16,
      customAspectH: 10,
      resolutionPreset: ResolutionPreset.p720,
    );
    final customDims = custom.resolveDimensions();
    expect(customDims.width, 1152);
    expect(customDims.height, 720);
  });

  test('2-tier FileSizePredictor.predictDetailed differentiates still vs motion clips and applies EWMA calibration', () {
    final settings = ExportSettings.forcedDefaults();
    const dims = OutputDimensions(1920, 1080);
    const hwVbrEncoder = SelectedEncoder(
      backend: EncoderBackend.hwMediaCodec,
      ffmpegEncoderName: 'h264_mediacodec',
      supportsCbr: false,
    );

    final stillClip = _testClip(id: 's1', width: 1920, height: 1080, isVideo: false, ticks: 600);
    final videoClip = _testClip(
      id: 'v1',
      width: 1920,
      height: 1080,
      isVideo: true,
      hasAudio: true,
      ticks: 600,
    );

    final stillPred = FileSizePredictor.predictDetailed(
      settings: settings,
      dimensions: dims,
      clips: [stillClip],
      totalDurationSec: 30.0,
      totalFrames: 900,
      encoder: hwVbrEncoder,
    );
    final videoPred = FileSizePredictor.predictDetailed(
      settings: settings,
      dimensions: dims,
      clips: [videoClip],
      totalDurationSec: 30.0,
      totalFrames: 900,
      encoder: hwVbrEncoder,
    );

    // Still image + silence compresses significantly smaller than active motion video + audio under HW VBR
    expect(stillPred.totalBytes, lessThan(videoPred.totalBytes));
    expect(stillPred.minRangeBytes, lessThanOrEqualTo(stillPred.totalBytes));
    expect(stillPred.maxRangeBytes, greaterThanOrEqualTo(stillPred.totalBytes));

    // EWMA empirical calibration learned from historical logs where actual is 80% of predicted
    final logs = List.generate(
      4,
      (i) => _fakeLog(
        id: 'log-$i',
        predictedBytes: 10000000,
        actualBytes: 8000000,
      ),
    );
    final profile = SizeCalibrationProfile.fromLogs(
      logs: logs,
      encoderBackend: 'hw_mediacodec',
      videoCodec: 'h264',
      container: 'mp4',
    );
    expect(profile.sampleCount, 4);
    expect(profile.factor, lessThan(0.92));
    expect(profile.factor, greaterThan(0.78));

    final calibratedPred = FileSizePredictor.predictDetailed(
      settings: settings,
      dimensions: dims,
      clips: [videoClip],
      totalDurationSec: 30.0,
      totalFrames: 900,
      encoder: hwVbrEncoder,
      calibration: profile,
    );
    expect(calibratedPred.totalBytes, lessThan(videoPred.totalBytes));
    expect(calibratedPred.confidenceLabel, contains('端末学習補正済'));

    // Extreme outlier logs are safely clamped to [0.55, 1.35]
    final extremeProfile = SizeCalibrationProfile.fromLogs(
      logs: [_fakeLog(id: 'ext', predictedBytes: 10000000, actualBytes: 1000000)],
      encoderBackend: 'hw_mediacodec',
      videoCodec: 'h264',
      container: 'mp4',
    );
    expect(extremeProfile.factor, greaterThanOrEqualTo(0.55));
    expect(extremeProfile.factor, lessThanOrEqualTo(1.35));
  });

  test('Output filename pattern expands tokens and sanitizes path traversal & OS illegal chars', () {
    final settings = ExportSettings.forcedDefaults().copyWith(
      outputFilenamePattern: '../../Trip:{res}_{fps}_{codec}_{count}_{first}',
      fps: 60,
    );
    final fixedNow = DateTime(2026, 11, 29, 14, 5, 9);
    final name = settings.resolveOutputFilename(
      clipCount: 3,
      firstClipName: 'IMG/001*test?.mp4',
      resolvedDims: const OutputDimensions(1920, 1080),
      now: fixedNow,
    );
    expect(name, endsWith('.mp4'));
    expect(name, isNot(contains('..')));
    expect(name, isNot(contains('/')));
    expect(name, isNot(contains('\\')));
    expect(name, isNot(contains(':')));
    expect(name, isNot(contains('*')));
    expect(name, isNot(contains('?')));
    expect(name, contains('1920x1080'));
    expect(name, contains('60fps'));
    expect(name, contains('H264'));
    expect(name, contains('3clips'));

    // Blank / all-illegal pattern falls back cleanly to DAYTOOL_YYYYMMDD_HHMMSS
    final fallback = settings.copyWith(outputFilenamePattern: '///...///').resolveOutputFilename(
      clipCount: 1,
      now: fixedNow,
    );
    expect(fallback, 'DAYTOOL_20261129_140509.mp4');
  });

  test('Dynamic Codec FPS range uses probed HW per-resolution bounds and SW codec limits', () {
    const spec = DeviceSpec(
      manufacturer: 'Google',
      model: 'Pixel 9',
      device: 'tokay',
      socModel: 'Tensor G4',
      androidVersion: '15',
      sdkInt: 35,
      totalRamBytes: 12000000000,
      availableRamBytes: 6000000000,
      cpuCores: 8,
      supportedAbis: ['arm64-v8a'],
      specHash: 'h',
      probedAtMs: 0,
      codecs: {
        'h264': CodecCapability(
          codecKey: 'h264',
          mimeType: 'video/avc',
          available: true,
          hardwareAccelerated: true,
          encoderName: 'c2.hw.h264',
          maxWidth: 3840,
          maxHeight: 2160,
          widthAlignment: 2,
          heightAlignment: 2,
          minFrameRate: 1,
          maxFrameRate: 240,
          fpsRangeByResolution: {
            '1080p': [1, 120],
            '2160p': [1, 60],
          },
          minBitrateBps: 100000,
          maxBitrateBps: 60000000,
          supportsCbr: true,
          supportsVbr: true,
          supportedMatrix: {},
        ),
      },
    );

    final fhdHw = ExportSettings.forcedDefaults().resolveFpsRange(deviceSpec: spec);
    expect(fhdHw.minFps, 1);
    expect(fhdHw.maxFps, 120);

    final uhdHw = ExportSettings.forcedDefaults()
        .copyWith(resolutionPreset: ResolutionPreset.p2160)
        .resolveFpsRange(deviceSpec: spec);
    expect(uhdHw.minFps, 1);
    expect(uhdHw.maxFps, 60);

    final swH264 = ExportSettings.forcedDefaults()
        .copyWith(preferHardwareEncoder: false)
        .resolveFpsRange(deviceSpec: spec);
    expect(swH264.minFps, 1);
    expect(swH264.maxFps, 240);

    final swVp9 = ExportSettings.forcedDefaults()
        .copyWith(format: ExportFormat.vp9Webm)
        .resolveFpsRange(deviceSpec: spec);
    expect(swVp9.minFps, 1);
    expect(swVp9.maxFps, 120);
  });

  test('Hybrid Auto aspect ratio preserves uniform ratio and computes encompassing envelope for mixed ratios', () {
    final defaults = ExportSettings.forcedDefaults();
    expect(defaults.format, ExportFormat.h264Mp4);
    expect(defaults.aspectRatioPreset, AspectRatioPreset.auto);
    expect(defaults.resolutionPreset, ResolutionPreset.p1080);

    final landscape = _testClip(id: 'l', width: 1920, height: 1080, isVideo: true);
    final portrait = _testClip(id: 'p', width: 1080, height: 1920, isVideo: true);
    final square = _testClip(id: 's', width: 1080, height: 1080, isVideo: false);

    // Uniform landscape -> exact 1920x1080
    expect(ExportSettings.hasMixedAspectRatios([landscape, landscape]), isFalse);
    expect(defaults.resolveDimensionsForClips([landscape]), const OutputDimensions(1920, 1080));

    // Uniform portrait -> exact 1080x1920
    expect(defaults.resolveDimensionsForClips([portrait]), const OutputDimensions(1080, 1920));

    // Mixed landscape + portrait -> detected & encompassing canvas >= both without cropping
    expect(ExportSettings.hasMixedAspectRatios([landscape, portrait]), isTrue);
    final mixedDims = defaults.resolveDimensionsForClips([landscape, portrait, square]);
    expect(mixedDims.width, greaterThanOrEqualTo(1080));
    expect(mixedDims.height, greaterThanOrEqualTo(1080));
    expect(mixedDims.width % 2, 0);
    expect(mixedDims.height % 2, 0);

    // Individual clip resolution preserves each clip's submitted aspect ratio
    expect(defaults.resolveClipDimensions(landscape), const OutputDimensions(1920, 1080));
    expect(defaults.resolveClipDimensions(portrait), const OutputDimensions(1080, 1920));
    expect(defaults.resolveClipDimensions(square), const OutputDimensions(1080, 1080));
  });
}
