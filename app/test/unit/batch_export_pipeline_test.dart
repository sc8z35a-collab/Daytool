import 'dart:io';

import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/core/platform/export_service_channel.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/engine/batch_export_pipeline.dart';
import 'package:daytool/features/media_concat/engine/codec_selector.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

class _FakeFfmpegExecutor implements FfmpegExecutor {
  _FakeFfmpegExecutor({
    this.failOnceOnHw = false,
    this.failStagedHeicBeforePredecode = false,
    this.cancelOnCallIndex,
    this.onBeforeRun,
    this.failHwWhenArgContains,
    this.encoders = const {'h264_mediacodec', 'libx264', 'aac', 'libopus'},
  });

  final bool failOnceOnHw;

  /// Fails every HW (`*_mediacodec`) run whose arguments contain this text.
  final String? failHwWhenArgContains;
  final Set<String> encoders;
  final bool failStagedHeicBeforePredecode;
  final int? cancelOnCallIndex;
  final void Function(List<String> arguments)? onBeforeRun;

  final List<List<String>> recordedCalls = [];
  bool _hwFailedOnce = false;
  bool cancelledFlag = false;
  int resolveInputPathCalls = 0;

  @override
  Future<FfmpegCapabilities> probeCapabilities() async => FfmpegCapabilities(
        encoders: encoders,
        hasZscaleTonemap: false,
      );

  @override
  Future<String> resolveInputPath(String uri) async {
    resolveInputPathCalls++;
    return uri;
  }

  @override
  Future<FfmpegRunResult> run({
    required List<String> arguments,
    void Function(int timeMs)? onTimeMs,
  }) async {
    onBeforeRun?.call(arguments);
    recordedCalls.add(List<String>.from(arguments));
    final callIdx = recordedCalls.length - 1;
    if (cancelOnCallIndex != null && callIdx >= cancelOnCallIndex!) {
      cancelledFlag = true;
      return const FfmpegRunResult(success: false, cancelled: true, outputLog: '');
    }

    final joined = arguments.join(' ');
    if (failStagedHeicBeforePredecode && joined.contains('.heic')) {
      return const FfmpegRunResult(
        success: false,
        cancelled: false,
        outputLog: 'Unsupported HEIC format',
      );
    }

    if (failHwWhenArgContains != null &&
        joined.contains('h264_mediacodec') &&
        joined.contains(failHwWhenArgContains!)) {
      return const FfmpegRunResult(
        success: false,
        cancelled: false,
        outputLog: 'MediaCodec HAL error on this clip',
      );
    }

    if (failOnceOnHw && !_hwFailedOnce && joined.contains('h264_mediacodec')) {
      _hwFailedOnce = true;
      return const FfmpegRunResult(
        success: false,
        cancelled: false,
        outputLog: 'MediaCodec HAL configure failed',
      );
    }

    // Create dummy output file so batch concat and MediaStoreExporter see real bytes
    final outPath = arguments.last;
    final outFile = File(outPath);
    await outFile.parent.create(recursive: true);
    await outFile.writeAsBytes(List<int>.filled(4096, 7));
    onTimeMs?.call(500);
    return const FfmpegRunResult(success: true, cancelled: false, outputLog: '');
  }

  @override
  Future<void> cancelAll() async {
    cancelledFlag = true;
  }
}

class _FakeMediaPickerChannel extends MediaPickerChannel {
  _FakeMediaPickerChannel({this.directPathByUri = const {}});

  final Map<String, String> directPathByUri;

  int predecodeCalls = 0;
  int prepareInputCalls = 0;
  final List<String> createdStagedPaths = [];

  @override
  Future<PredecodedImageInfo> predecodeImage({
    required String uri,
    required String targetPath,
    int? maxDimension,
  }) async {
    predecodeCalls++;
    final file = File(targetPath);
    await file.parent.create(recursive: true);
    await file.writeAsBytes(const [137, 80, 78, 71]); // PNG header stub
    return PredecodedImageInfo(path: targetPath, width: 1920, height: 1080);
  }

  @override
  Future<PreparedExportInput> prepareInputForExport({
    required String uri,
    required String targetDirPath,
    required String baseName,
    required bool isVideo,
    String? displayName,
    String? mimeType,
  }) async {
    prepareInputCalls++;
    final direct = directPathByUri[uri];
    if (direct != null) {
      final f = File(direct);
      return PreparedExportInput(
        path: direct,
        isTempCopy: false,
        sizeBytes: await f.exists() ? await f.length() : 1024,
      );
    }

    final ext = (displayName != null && displayName.contains('.'))
        ? displayName.split('.').last.toLowerCase()
        : (isVideo ? 'mp4' : 'jpg');
    final stagedPath = p.join(targetDirPath, '$baseName.$ext');
    final stagedFile = File(stagedPath);
    await stagedFile.parent.create(recursive: true);
    await stagedFile.writeAsBytes(const [1, 2, 3, 4, 5, 6, 7, 8]);
    createdStagedPaths.add(stagedPath);
    return PreparedExportInput(
      path: stagedPath,
      isTempCopy: true,
      sizeBytes: 8,
    );
  }
}

class _FakeExportServiceChannel extends ExportServiceChannel {
  SavedVideoResult? lastSaved;

  @override
  Future<SavedVideoResult> saveVideoToMediaStore({
    required String sourcePath,
    required String displayName,
    required String mimeType,
  }) async {
    final len = await File(sourcePath).length();
    lastSaved = SavedVideoResult(
      uri: 'content://media/external/video/99',
      displayName: displayName,
      relativePath: 'Movies/DAYTOOL/$displayName',
      sizeBytes: len,
    );
    return lastSaved!;
  }
}

DeviceSpec _hwCapableSpec() => const DeviceSpec(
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
          maxFrameRate: 60,
          minBitrateBps: 100000,
          maxBitrateBps: 50000000,
          supportsCbr: true,
          supportsVbr: true,
          supportedMatrix: {},
        ),
      },
    );

MediaClip _clip(
  String id, {
  String uri = 'content://img',
  String? displayName,
  bool isVideo = false,
  bool requiresPredecode = false,
}) {
  return MediaClip(
    id: id,
    uri: uri,
    displayName: displayName ?? (isVideo ? '$id.mp4' : '$id.jpg'),
    mimeType: isVideo ? 'video/mp4' : 'image/jpeg',
    isVideo: isVideo,
    width: 1920,
    height: 1080,
    sourceDurationMs: isVideo ? 2000 : 0,
    durationTicks: 10,
    trimStartTicks: 0,
    trimEndTicks: 10,
    hasAudio: isVideo,
    rotationDegrees: 0,
    exifOrientation: 1,
    isHdr: false,
    requiresImagePredecode: requiresPredecode,
    metadataProbed: true,
  );
}

void main() {
  test('2-stage micro-chunk + batch compaction runs end-to-end, falls back HW->SW and ImageDecoder, never uses saf:, and cleans all temp dirs', () async {
    final tempRoot = await Directory.systemTemp.createTemp('daytool_pipe_test_');
    addTearDown(() async {
      if (await tempRoot.exists()) await tempRoot.delete(recursive: true);
    });

    final ffmpeg = _FakeFfmpegExecutor(
      failOnceOnHw: true,
      failStagedHeicBeforePredecode: true,
    );
    final picker = _FakeMediaPickerChannel();
    final exporter = _FakeExportServiceChannel();

    final pipeline = BatchExportPipeline(
      ffmpegExecutor: ffmpeg,
      mediaPickerChannel: picker,
      exportServiceChannel: exporter,
      tempRootProvider: () async => tempRoot,
      overrideBatchSize: 2,
    );

    final clips = [
      _clip('c1', uri: 'content://heic_photo', displayName: 'c1.heic'), // triggers ImageDecoder fallback + HW->SW fallback
      _clip('c2', uri: 'content://img2', requiresPredecode: true), // proactive ImageDecoder predecode
      _clip('c3', uri: 'content://img3'),
      _clip('c4', uri: 'content://img4'),
      _clip('c5', uri: 'content://img5'),
    ];

    final stages = <String>[];
    final stageDetails = <String>[];
    final result = await pipeline.execute(
      clips: clips,
      settings: const ExportSettings(format: ExportFormat.h264Mp4),
      dimensions: const OutputDimensions(1920, 1080),
      deviceSpec: _hwCapableSpec(),
      onProgress: (_) {},
      onStage: (stage, detail) async {
        stages.add(stage);
        stageDetails.add('$stage: $detail');
      },
    );

    expect(result.status, 'success');
    expect(stages, containsAllInOrder([
      'ffmpeg_probe',
      'encoder_selected',
      'uri_resolve',
      'ffmpeg_exec',
      'image_decoder_fallback',
      'hw_fallback_sw',
      'batch_compact',
      'final_concat',
      'mediastore_save',
      'completed',
    ]));
    expect(stageDetails.any((s) => s.contains('mode=staged')), isTrue);
    expect(stageDetails.any((s) => s.contains('mode=predecoded')), isTrue);
    expect(result.encoder.backend, EncoderBackend.swFfmpeg);
    expect(result.encoder.ffmpegEncoderName, 'libx264');
    expect(result.actualSizeBytes, 4096);
    expect(picker.predecodeCalls, 2); // c1 fallback + c2 proactive
    expect(picker.prepareInputCalls, 4); // c1, c3, c4, c5 (c2 was proactively predecoded)
    expect(ffmpeg.resolveInputPathCalls, 0); // never uses FFmpegExecutor.resolveInputPath / saf:
    for (final call in ffmpeg.recordedCalls) {
      expect(call.join(' '), isNot(contains('saf:')));
      expect(call.join(' '), isNot(contains('content://')));
    }
    expect(exporter.lastSaved?.relativePath, startsWith('Movies/DAYTOOL/DAYTOOL_'));

    // Final call must be lossless video copy + AAC encode
    final lastCmd = ffmpeg.recordedCalls.last.join(' ');
    expect(lastCmd, contains('-f concat'));
    expect(lastCmd, contains('-c:v copy'));
    expect(lastCmd, contains('-c:a aac'));

    // Temp work directory MUST be 100% deleted
    final leftovers = await tempRoot.list().toList();
    expect(leftovers, isEmpty);
  });

  test('Per-clip staged temp copy is deleted immediately after each clip while direct original file is never deleted', () async {
    final tempRoot = await Directory.systemTemp.createTemp('daytool_stage_cleanup_');
    final originalDir = await Directory.systemTemp.createTemp('daytool_orig_media_');
    addTearDown(() async {
      if (await tempRoot.exists()) await tempRoot.delete(recursive: true);
      if (await originalDir.exists()) await originalDir.delete(recursive: true);
    });

    final originalVideoFile = File(p.join(originalDir.path, 'keep_me.mp4'));
    await originalVideoFile.writeAsBytes(const [0, 0, 0, 24, 102, 116, 121, 112]);

    late _FakeMediaPickerChannel picker;
    final previousStagedExistedOnNextClip = <bool>[];

    final ffmpeg = _FakeFfmpegExecutor(
      onBeforeRun: (args) {
        // When clip 2 (direct video) starts running, clip 1's staged copy must already be deleted!
        if (args.contains(originalVideoFile.path) && picker.createdStagedPaths.isNotEmpty) {
          previousStagedExistedOnNextClip.add(
            File(picker.createdStagedPaths.first).existsSync(),
          );
        }
      },
    );

    picker = _FakeMediaPickerChannel(
      directPathByUri: {
        'content://media/external/video/42': originalVideoFile.path,
      },
    );

    final pipeline = BatchExportPipeline(
      ffmpegExecutor: ffmpeg,
      mediaPickerChannel: picker,
      exportServiceChannel: _FakeExportServiceChannel(),
      tempRootProvider: () async => tempRoot,
      overrideBatchSize: 10,
    );

    final stageDetails = <String>[];
    final result = await pipeline.execute(
      clips: [
        _clip('img1', uri: 'content://media/external/images/1'), // staged temp copy (isTempCopy: true)
        _clip('vid1', uri: 'content://media/external/video/42', isVideo: true), // direct file (isTempCopy: false)
      ],
      settings: const ExportSettings(format: ExportFormat.h264Mp4),
      dimensions: const OutputDimensions(1280, 720),
      deviceSpec: _hwCapableSpec(),
      onProgress: (_) {},
      onStage: (stage, detail) async => stageDetails.add('$stage: $detail'),
    );

    expect(result.status, 'success');
    expect(picker.createdStagedPaths, hasLength(1));
    // Clip 1's staged copy MUST already be deleted before clip 2 starts encoding
    expect(previousStagedExistedOnNextClip, equals([false]));
    expect(File(picker.createdStagedPaths.first).existsSync(), isFalse);
    // Direct-read original file MUST remain intact
    expect(await originalVideoFile.exists(), isTrue);
    expect(stageDetails.any((s) => s.contains('mode=staged')), isTrue);
    expect(stageDetails.any((s) => s.contains('mode=direct')), isTrue);
  });

  test('preferHardwareEncoder: false forces SW encoder even on HW-capable devices and RealFfmpegKitExecutor rejects content://', () async {
    final tempRoot = await Directory.systemTemp.createTemp('daytool_sw_pref_');
    addTearDown(() async {
      if (await tempRoot.exists()) await tempRoot.delete(recursive: true);
    });

    final ffmpeg = _FakeFfmpegExecutor();
    final pipeline = BatchExportPipeline(
      ffmpegExecutor: ffmpeg,
      mediaPickerChannel: _FakeMediaPickerChannel(),
      exportServiceChannel: _FakeExportServiceChannel(),
      tempRootProvider: () async => tempRoot,
    );

    final result = await pipeline.execute(
      clips: [_clip('img1', uri: 'content://img1')],
      settings: const ExportSettings(
        format: ExportFormat.h264Mp4,
        preferHardwareEncoder: false,
      ),
      dimensions: const OutputDimensions(1920, 1080),
      deviceSpec: _hwCapableSpec(),
      onProgress: (_) {},
    );

    expect(result.status, 'success');
    expect(result.encoder.backend, EncoderBackend.swFfmpeg);
    expect(result.encoder.ffmpegEncoderName, 'libx264');
    for (final call in ffmpeg.recordedCalls) {
      expect(call.join(' '), isNot(contains('h264_mediacodec')));
    }

    // RealFfmpegKitExecutor must never invoke SAF for content:// URIs
    final realExecutor = RealFfmpegKitExecutor();
    expect(
      () => realExecutor.resolveInputPath('content://media/external/images/media/1'),
      throwsStateError,
    );
    expect(
      await realExecutor.resolveInputPath('file:///tmp/sample.jpg'),
      '/tmp/sample.jpg',
    );
  });

  test('Cancellation mid-pipeline returns cancelled status and deletes 100% of temp files', () async {
    final tempRoot = await Directory.systemTemp.createTemp('daytool_cancel_test_');
    addTearDown(() async {
      if (await tempRoot.exists()) await tempRoot.delete(recursive: true);
    });

    final ffmpeg = _FakeFfmpegExecutor(cancelOnCallIndex: 2);
    final pipeline = BatchExportPipeline(
      ffmpegExecutor: ffmpeg,
      mediaPickerChannel: _FakeMediaPickerChannel(),
      exportServiceChannel: _FakeExportServiceChannel(),
      tempRootProvider: () async => tempRoot,
      overrideBatchSize: 2,
    );

    final result = await pipeline.execute(
      clips: [_clip('a'), _clip('b'), _clip('c'), _clip('d')],
      settings: const ExportSettings(format: ExportFormat.vp9Webm),
      dimensions: const OutputDimensions(1280, 720),
      deviceSpec: null,
      onProgress: (_) {},
    );

    expect(result.status, 'cancelled');
    expect(result.actualSizeBytes, isNull);
    final leftovers = await tempRoot.list().toList();
    expect(leftovers, isEmpty);
  });

  test('Pipeline emits byte-ratio progress, applies custom filename pattern, and encodes per-clip aspect ratios in experimental dynamic switch mode', () async {
    final tempRoot = await Directory.systemTemp.createTemp('daytool_dyn_aspect_');
    addTearDown(() async {
      if (await tempRoot.exists()) await tempRoot.delete(recursive: true);
    });

    final ffmpeg = _FakeFfmpegExecutor();
    final exporter = _FakeExportServiceChannel();
    final pipeline = BatchExportPipeline(
      ffmpegExecutor: ffmpeg,
      mediaPickerChannel: _FakeMediaPickerChannel(),
      exportServiceChannel: exporter,
      tempRootProvider: () async => tempRoot,
      overrideBatchSize: 10,
    );

    const landscapeClip = MediaClip(
      id: 'land1',
      uri: 'content://land1',
      displayName: 'sunset_wide.mp4',
      mimeType: 'video/mp4',
      isVideo: true,
      width: 1920,
      height: 1080,
      sourceDurationMs: 2000,
      durationTicks: 40,
      trimStartTicks: 0,
      trimEndTicks: 40,
      hasAudio: true,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: false,
      requiresImagePredecode: false,
      metadataProbed: true,
    );
    const portraitClip = MediaClip(
      id: 'port1',
      uri: 'content://port1',
      displayName: 'vertical_reel.mp4',
      mimeType: 'video/mp4',
      isVideo: true,
      width: 1080,
      height: 1920,
      sourceDurationMs: 2000,
      durationTicks: 40,
      trimStartTicks: 0,
      trimEndTicks: 40,
      hasAudio: true,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: false,
      requiresImagePredecode: false,
      metadataProbed: true,
    );

    final snapshots = <ExportProgressSnapshot>[];
    final result = await pipeline.execute(
      clips: [landscapeClip, portraitClip],
      settings: const ExportSettings(
        aspectRatioPreset: AspectRatioPreset.auto,
        resolutionPreset: ResolutionPreset.p1080,
        format: ExportFormat.h264Mp4,
        fps: 30,
        outputFilenamePattern: 'MyCustom_{first}_{count}',
        autoDynamicAspectSwitch: true,
      ),
      dimensions: const OutputDimensions(1920, 1080),
      deviceSpec: _hwCapableSpec(),
      onProgress: snapshots.add,
    );

    expect(result.status, 'success');
    expect(exporter.lastSaved?.displayName, 'MyCustom_sunset_wide_2clips.mp4');
    expect(snapshots, isNotEmpty);
    expect(snapshots.first.totalEstimatedBytes, greaterThan(0));
    expect(snapshots.last.progress, 1.0);
    expect(snapshots.last.processedBytes, snapshots.last.totalEstimatedBytes);

    // Clip 1 encoded at 1920x1080, Clip 2 encoded at 1080x1920, Final concat uses avc3 + dump_extra
    expect(ffmpeg.recordedCalls[0].join(' '), contains('1920:1080'));
    expect(ffmpeg.recordedCalls[1].join(' '), contains('1080:1920'));
    expect(ffmpeg.recordedCalls.last.join(' '), contains('-bsf:v dump_extra'));
    expect(ffmpeg.recordedCalls.last.join(' '), contains('-tag:v avc3'));
  });

  test('a HW failure on a later clip re-encodes every clip with SW so Stage 2 never mixes encoders', () async {
    final tempRoot = await Directory.systemTemp.createTemp('daytool_hw_restart_');
    addTearDown(() async {
      if (await tempRoot.exists()) await tempRoot.delete(recursive: true);
    });

    final ffmpeg = _FakeFfmpegExecutor(failHwWhenArgContains: 'in_00002');
    final pipeline = BatchExportPipeline(
      ffmpegExecutor: ffmpeg,
      mediaPickerChannel: _FakeMediaPickerChannel(),
      exportServiceChannel: _FakeExportServiceChannel(),
      tempRootProvider: () async => tempRoot,
      overrideBatchSize: 2,
    );

    final stages = <String>[];
    final result = await pipeline.execute(
      // Videos: the image-decoder fallback must not mask the HW failure
      clips: [
        _clip('c1', uri: 'content://v1', isVideo: true),
        _clip('c2', uri: 'content://v2', isVideo: true),
        _clip('c3', uri: 'content://v3', isVideo: true),
        _clip('c4', uri: 'content://v4', isVideo: true),
      ],
      settings: const ExportSettings(format: ExportFormat.h264Mp4),
      dimensions: const OutputDimensions(1920, 1080),
      deviceSpec: _hwCapableSpec(),
      onProgress: (_) {},
      onStage: (stage, _) async => stages.add(stage),
    );

    expect(result.status, 'success');
    expect(result.encoder.ffmpegEncoderName, 'libx264');
    expect(stages, containsAllInOrder(['hw_fallback_sw', 'hw_fallback_restart', 'final_concat']));

    final chunkCalls = ffmpeg.recordedCalls
        .where((c) => c.last.contains('chunk_'))
        .map((c) => c.join(' '))
        .toList();
    final restartAt = chunkCalls.indexWhere((c) => c.contains('in_00002') && c.contains('h264_mediacodec'));
    expect(restartAt, 2); // clips 0 and 1 were HW-encoded before the failure
    final afterRestart = chunkCalls.sublist(restartAt + 1);
    expect(afterRestart, hasLength(4)); // all four clips encoded again
    for (final call in afterRestart) {
      expect(call, contains('libx264'));
      expect(call, isNot(contains('h264_mediacodec')));
    }
    expect(await tempRoot.list().toList(), isEmpty);
  });

  test('a missing audio encoder falls back to the container default instead of failing at Stage 2', () async {
    final tempRoot = await Directory.systemTemp.createTemp('daytool_audio_fb_');
    addTearDown(() async {
      if (await tempRoot.exists()) await tempRoot.delete(recursive: true);
    });

    final ffmpeg = _FakeFfmpegExecutor(encoders: const {'libx264', 'aac'});
    final pipeline = BatchExportPipeline(
      ffmpegExecutor: ffmpeg,
      mediaPickerChannel: _FakeMediaPickerChannel(),
      exportServiceChannel: _FakeExportServiceChannel(),
      tempRootProvider: () async => tempRoot,
    );
    final stages = <String>[];
    final result = await pipeline.execute(
      clips: [_clip('c1', uri: 'content://img1')],
      settings: const ExportSettings(
        format: ExportFormat.h264Mp4,
        preferHardwareEncoder: false,
        audioCodecPreference: TargetAudioCodec.mp3,
        audioBitrateKbps: 320,
      ),
      dimensions: const OutputDimensions(1920, 1080),
      deviceSpec: null,
      onProgress: (_) {},
      onStage: (stage, _) async => stages.add(stage),
    );

    expect(result.status, 'success');
    expect(stages, contains('audio_fallback'));
    expect(result.audioCodec, TargetAudioCodec.aac);
    expect(result.audioBitrateBps, 320000);
    final lastCmd = ffmpeg.recordedCalls.last.join(' ');
    expect(lastCmd, contains('-c:a aac -b:a 320000'));
    expect(lastCmd, isNot(contains('libmp3lame')));
  });

  test('a cancel requested before execute() starts stops the run before any FFmpeg work', () async {
    final tempRoot = await Directory.systemTemp.createTemp('daytool_precancel_');
    addTearDown(() async {
      if (await tempRoot.exists()) await tempRoot.delete(recursive: true);
    });
    final ffmpeg = _FakeFfmpegExecutor();
    final pipeline = BatchExportPipeline(
      ffmpegExecutor: ffmpeg,
      mediaPickerChannel: _FakeMediaPickerChannel(),
      exportServiceChannel: _FakeExportServiceChannel(),
      tempRootProvider: () async => tempRoot,
    );

    await pipeline.cancel(); // user pressed cancel while the job was still preparing
    final result = await pipeline.execute(
      clips: [_clip('c1', uri: 'content://img1')],
      settings: const ExportSettings(preferHardwareEncoder: false),
      dimensions: const OutputDimensions(1920, 1080),
      deviceSpec: null,
      onProgress: (_) {},
    );
    expect(result.status, 'cancelled');
    expect(ffmpeg.recordedCalls, isEmpty);

    // The flag is cleared afterwards, so the same instance can run again
    final second = await pipeline.execute(
      clips: [_clip('c1', uri: 'content://img1')],
      settings: const ExportSettings(preferHardwareEncoder: false),
      dimensions: const OutputDimensions(1920, 1080),
      deviceSpec: null,
      onProgress: (_) {},
    );
    expect(second.status, 'success');
  });
}
