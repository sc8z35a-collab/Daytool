import 'dart:io';

import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/core/platform/export_service_channel.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/engine/batch_export_pipeline.dart';
import 'package:daytool/features/media_concat/engine/codec_selector.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeFfmpegExecutor implements FfmpegExecutor {
  _FakeFfmpegExecutor({
    this.failOnceOnHw = false,
    this.failRawImageBeforePredecode = false,
    this.cancelOnCallIndex,
  });

  final bool failOnceOnHw;
  final bool failRawImageBeforePredecode;
  final int? cancelOnCallIndex;

  final List<List<String>> recordedCalls = [];
  bool _hwFailedOnce = false;
  bool cancelledFlag = false;

  @override
  Future<FfmpegCapabilities> probeCapabilities() async => const FfmpegCapabilities(
        encoders: {'h264_mediacodec', 'libx264', 'aac', 'libopus'},
        hasZscaleTonemap: false,
      );

  @override
  Future<String> resolveInputPath(String uri) async => uri;

  @override
  Future<FfmpegRunResult> run({
    required List<String> arguments,
    void Function(int timeMs)? onTimeMs,
  }) async {
    recordedCalls.add(List<String>.from(arguments));
    final callIdx = recordedCalls.length - 1;
    if (cancelOnCallIndex != null && callIdx >= cancelOnCallIndex!) {
      cancelledFlag = true;
      return const FfmpegRunResult(success: false, cancelled: true, outputLog: '');
    }

    final joined = arguments.join(' ');
    if (failRawImageBeforePredecode && joined.contains('content://heic_photo')) {
      return const FfmpegRunResult(
        success: false,
        cancelled: false,
        outputLog: 'Unsupported HEIC format',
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
  int predecodeCalls = 0;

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

MediaClip _clip(String id, {String uri = 'content://img', bool requiresPredecode = false}) {
  return MediaClip(
    id: id,
    uri: uri,
    displayName: '$id.jpg',
    mimeType: 'image/jpeg',
    isVideo: false,
    width: 1920,
    height: 1080,
    sourceDurationMs: 0,
    durationTicks: 10,
    trimStartTicks: 0,
    trimEndTicks: 10,
    hasAudio: false,
    rotationDegrees: 0,
    exifOrientation: 1,
    isHdr: false,
    requiresImagePredecode: requiresPredecode,
    metadataProbed: true,
  );
}

void main() {
  test('2-stage micro-chunk + batch compaction runs end-to-end, falls back HW->SW and ImageDecoder, and cleans all temp dirs', () async {
    final tempRoot = await Directory.systemTemp.createTemp('daytool_pipe_test_');
    addTearDown(() async {
      if (await tempRoot.exists()) await tempRoot.delete(recursive: true);
    });

    final ffmpeg = _FakeFfmpegExecutor(
      failOnceOnHw: true,
      failRawImageBeforePredecode: true,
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
      _clip('c1', uri: 'content://heic_photo'), // triggers ImageDecoder fallback + HW->SW fallback
      _clip('c2', uri: 'content://img2', requiresPredecode: true), // proactive ImageDecoder predecode
      _clip('c3', uri: 'content://img3'),
      _clip('c4', uri: 'content://img4'),
      _clip('c5', uri: 'content://img5'),
    ];

    final stages = <String>[];
    final result = await pipeline.execute(
      clips: clips,
      settings: const ExportSettings(format: ExportFormat.h264Mp4),
      dimensions: const OutputDimensions(1920, 1080),
      deviceSpec: _hwCapableSpec(),
      onProgress: (_) {},
      onStage: (stage, _) async => stages.add(stage),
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
    expect(result.encoder.backend, EncoderBackend.swFfmpeg);
    expect(result.encoder.ffmpegEncoderName, 'libx264');
    expect(result.actualSizeBytes, 4096);
    expect(picker.predecodeCalls, 2); // c1 fallback + c2 proactive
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
}
