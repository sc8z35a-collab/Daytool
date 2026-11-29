import 'dart:async';
import 'dart:io';

import 'package:ffmpeg_kit_flutter_new/ffmpeg_kit.dart';
import 'package:ffmpeg_kit_flutter_new/return_code.dart';
import 'package:intl/intl.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../../../core/platform/device_spec_channel.dart';
import '../../../core/platform/export_service_channel.dart';
import '../../../core/platform/media_picker_channel.dart';
import '../domain/export_preset.dart';
import '../domain/file_size_predictor.dart';
import '../domain/media_clip.dart';
import '../domain/timeline_math.dart';
import 'codec_selector.dart';
import 'ffmpeg_command_builder.dart';

class FfmpegRunResult {
  const FfmpegRunResult({
    required this.success,
    required this.cancelled,
    required this.outputLog,
  });

  final bool success;
  final bool cancelled;
  final String outputLog;
}

class FfmpegCapabilities {
  const FfmpegCapabilities({
    required this.encoders,
    required this.hasZscaleTonemap,
  });

  final Set<String> encoders;
  final bool hasZscaleTonemap;
}

/// Abstract FFmpeg execution seam so pipeline logic, batch compaction,
/// HW->SW fallback, ImageDecoder fallback, and cleanup can be exhaustively unit tested.
abstract class FfmpegExecutor {
  Future<FfmpegCapabilities> probeCapabilities();
  Future<String> resolveInputPath(String uri);
  Future<FfmpegRunResult> run({
    required List<String> arguments,
    void Function(int timeMs)? onTimeMs,
  });
  Future<void> cancelAll();
}

class RealFfmpegKitExecutor implements FfmpegExecutor {
  /// Binary-verified capabilities bundled in `com.antonkarpenko:ffmpeg-kit-full-gpl:2.3.0` (FFmpeg 8.1.3).
  /// Returning the known compiled-in set avoids spawning two extra in-process `ffmpeg -encoders`/`-filters`
  /// early-exit sessions before export, while DeviceSpecProber + runtime HW->SW fallback handle per-device limits.
  static const FfmpegCapabilities _bundledFullGplCapabilities = FfmpegCapabilities(
    encoders: {
      'h264_mediacodec',
      'hevc_mediacodec',
      'vp9_mediacodec',
      'av1_mediacodec',
      'mpeg4_mediacodec',
      'libx264',
      'libx265',
      'libvpx-vp9',
      'libaom-av1',
      'mpeg4',
      'prores_ks',
      'aac',
      'libopus',
      'pcm_s16le',
    },
    // Prefer `scale+colorspace` over `zscale` by default because smartphone HDR clips
    // with unspecified color_primaries often fail zscale with error 3074.
    hasZscaleTonemap: false,
  );

  @override
  Future<FfmpegCapabilities> probeCapabilities() async =>
      _bundledFullGplCapabilities;

  @override
  Future<String> resolveInputPath(String uri) async {
    // Never use FFmpegKitConfig.getSafParameterForRead (`saf:`): upstream FFmpegKit's
    // saf_open()/saf_close() crashes with SIGSEGV on detached input_thread pthreads.
    if (uri.startsWith('content://')) {
      throw StateError(
        'content:// URI は MediaPickerChannel.prepareInputForExport でローカル実パスへ解決する必要があります ($uri)',
      );
    }
    if (uri.startsWith('file://')) {
      return Uri.parse(uri).toFilePath();
    }
    return uri;
  }

  @override
  Future<FfmpegRunResult> run({
    required List<String> arguments,
    void Function(int timeMs)? onTimeMs,
  }) async {
    final completer = Completer<FfmpegRunResult>();
    final logs = StringBuffer();

    await FFmpegKit.executeWithArgumentsAsync(
      arguments,
      (session) async {
        final rc = await session.getReturnCode();
        final success = ReturnCode.isSuccess(rc);
        final cancelled = ReturnCode.isCancel(rc);
        final allLogs = await session.getAllLogsAsString() ?? logs.toString();
        if (!completer.isCompleted) {
          completer.complete(
            FfmpegRunResult(
              success: success,
              cancelled: cancelled,
              outputLog: allLogs,
            ),
          );
        }
      },
      (log) {
        if (logs.length < 16384) {
          logs.write(log.getMessage());
        }
      },
      (statistics) {
        if (onTimeMs != null) {
          final ms = statistics.getTime().round();
          if (ms >= 0) onTimeMs(ms);
        }
      },
    );

    return completer.future;
  }

  @override
  Future<void> cancelAll() async {
    await FFmpegKit.cancel();
  }
}

class ExportProgressSnapshot {
  const ExportProgressSnapshot({
    required this.progress,
    required this.phaseLabel,
    required this.detailLabel,
    required this.encoder,
  });

  final double progress;
  final String phaseLabel;
  final String detailLabel;
  final SelectedEncoder encoder;
}

class ExportExecutionResult {
  const ExportExecutionResult({
    required this.status,
    required this.encoder,
    required this.predictedSizeBytes,
    required this.actualSizeBytes,
    required this.dimensions,
    required this.totalDurationMs,
    required this.itemCount,
    required this.elapsedMs,
    this.savedVideo,
    this.errorMessage,
  });

  final String status; // 'success' | 'cancelled' | 'failed'
  final SelectedEncoder encoder;
  final int predictedSizeBytes;
  final int? actualSizeBytes;
  final OutputDimensions dimensions;
  final int totalDurationMs;
  final int itemCount;
  final int elapsedMs;
  final SavedVideoResult? savedVideo;
  final String? errorMessage;
}

class BatchExportPipeline {
  BatchExportPipeline({
    required FfmpegExecutor ffmpegExecutor,
    required MediaPickerChannel mediaPickerChannel,
    required ExportServiceChannel exportServiceChannel,
    Future<Directory> Function()? tempRootProvider,
    int? overrideBatchSize,
  })  : _ffmpeg = ffmpegExecutor,
        _mediaPicker = mediaPickerChannel,
        _exportService = exportServiceChannel,
        _tempRootProvider = tempRootProvider,
        _overrideBatchSize = overrideBatchSize;

  final FfmpegExecutor _ffmpeg;
  final MediaPickerChannel _mediaPicker;
  final ExportServiceChannel _exportService;
  final Future<Directory> Function()? _tempRootProvider;
  final int? _overrideBatchSize;

  bool _cancelled = false;

  static const String _tempDirPrefix = 'daytool_export_';

  /// Deletes any orphaned temp directories left over from process termination.
  static Future<void> cleanupOrphanedTempDirs({
    Future<Directory> Function()? tempRootProvider,
  }) async {
    try {
      final root = await (tempRootProvider ?? getTemporaryDirectory)();
      if (!await root.exists()) return;
      await for (final entity in root.list()) {
        if (entity is Directory && p.basename(entity.path).startsWith(_tempDirPrefix)) {
          try {
            await entity.delete(recursive: true);
          } catch (_) {}
        }
      }
    } catch (_) {}
  }

  /// Determines adaptive batch compaction size (50-100 micro-chunks per batch) based on RAM.
  static int computeBatchSize(DeviceSpec? spec) {
    final ramBytes = spec?.totalRamBytes ?? 0;
    if (ramBytes <= 0) return 60;
    final ramGb = ramBytes / (1024 * 1024 * 1024);
    if (ramGb <= 4.5) return 50;
    if (ramGb <= 8.5) return 80;
    return 100;
  }

  Future<void> cancel() async {
    _cancelled = true;
    await _ffmpeg.cancelAll();
  }

  Future<ExportExecutionResult> execute({
    required List<MediaClip> clips,
    required ExportSettings settings,
    required OutputDimensions dimensions,
    required DeviceSpec? deviceSpec,
    required void Function(ExportProgressSnapshot snapshot) onProgress,
    Future<void> Function(String stage, String detail)? onStage,
  }) async {
    Future<void> logStage(String stage, [String detail = '']) async {
      if (onStage != null) {
        await onStage(stage, detail);
      }
    }

    _cancelled = false;
    final stopwatch = Stopwatch()..start();

    final plan = TimelineMath.buildPlan(clips: clips, fps: settings.fps);
    final predicted = FileSizePredictor.predict(
      settings: settings,
      dimensions: dimensions,
      totalDurationSec: plan.totalExactDurationSec,
      totalFrames: plan.totalFrames,
    );

    await logStage(
      'ffmpeg_probe',
      'format=${settings.format.id}, dims=${dimensions.width}x${dimensions.height}, '
      'fps=${settings.fps}, preferHw=${settings.preferHardwareEncoder}',
    );
    final caps = await _ffmpeg.probeCapabilities();
    var activeEncoder = CodecSelector.select(
      format: settings.format,
      dimensions: dimensions,
      fps: settings.fps,
      videoBitrateBps: predicted.effectiveVideoBitrateBps,
      deviceSpec: deviceSpec,
      availableFfmpegEncoders: caps.encoders.isEmpty ? null : caps.encoders,
      forceSoftware: !settings.preferHardwareEncoder,
    );
    await logStage(
      'encoder_selected',
      '${activeEncoder.backend.id}:${activeEncoder.ffmpegEncoderName} '
      '(cbr=${activeEncoder.supportsCbr}, preferHw=${settings.preferHardwareEncoder})',
    );

    final tempRoot = await (_tempRootProvider ?? getTemporaryDirectory)();
    final workDir = Directory(
      p.join(tempRoot.path, '$_tempDirPrefix${DateTime.now().millisecondsSinceEpoch}'),
    );
    await workDir.create(recursive: true);

    final batchSize = _overrideBatchSize ?? computeBatchSize(deviceSpec);
    final interExt = settings.format.intermediateExt;
    final totalClips = plan.segments.length;
    final totalDurationMs = (plan.totalExactDurationSec * 1000).round().clamp(1, 1 << 30);

    try {
      final completedBatchFiles = <String>[];
      final currentBatchChunks = <String>[];
      var completedDurationMs = 0.0;
      var batchIndex = 0;

      // Stage 1a: Normalize clips in 1-clip micro-chunks (O(1) RAM, uncompressed pcm_s16le audio)
      for (var i = 0; i < totalClips; i++) {
        if (_cancelled) {
          await logStage('cancelled', 'before clip ${i + 1}/$totalClips');
          return _cancelledResult(
            activeEncoder,
            predicted.totalBytes,
            dimensions,
            plan.totalNominalDurationMs,
            totalClips,
            stopwatch.elapsedMilliseconds,
          );
        }

        final segment = plan.segments[i];
        final clip = segment.clip;
        final chunkPath = p.join(
          workDir.path,
          'chunk_${i.toString().padLeft(5, '0')}.$interExt',
        );

        final segDurationMs = (segment.exactDurationSec * 1000.0).clamp(1.0, 1e9);

        String? predecodedTempPath;
        String? stagedInputTempPath;
        late FfmpegRunResult result;

        try {
          String inputPath;
          var usedImagePredecode = false;
          String resolveMode;

          await logStage(
            'uri_resolve',
            'clip ${i + 1}/$totalClips (${clip.isVideo ? 'video' : 'image'}, predecode=${clip.requiresImagePredecode})',
          );

          if (!clip.isVideo && clip.requiresImagePredecode) {
            predecodedTempPath = p.join(
              workDir.path,
              'pre_${i.toString().padLeft(5, '0')}.png',
            );
            await _mediaPicker.predecodeImage(
              uri: clip.uri,
              targetPath: predecodedTempPath,
              maxDimension: _maxPredecodeDimension(dimensions),
            );
            inputPath = predecodedTempPath;
            usedImagePredecode = true;
            resolveMode = 'predecoded';
          } else {
            final prepared = await _mediaPicker.prepareInputForExport(
              uri: clip.uri,
              targetDirPath: workDir.path,
              baseName: 'in_${i.toString().padLeft(5, '0')}',
              isVideo: clip.isVideo,
              displayName: clip.displayName,
              mimeType: clip.mimeType,
            );
            inputPath = prepared.path;
            if (prepared.isTempCopy) {
              stagedInputTempPath = prepared.path;
            }
            resolveMode = prepared.isTempCopy ? 'staged' : 'direct';
          }

          void emitChunkProgress(int innerTimeMs) {
            final clampedInner = innerTimeMs.toDouble().clamp(0.0, segDurationMs);
            // Stage 1 occupies 0%..90%; Stage 2 final stitch occupies 90%..98%; save occupies 98%..100%
            final rawRatio = (completedDurationMs + clampedInner) / totalDurationMs;
            final overall = (rawRatio.clamp(0.0, 1.0)) * 0.90;
            onProgress(
              ExportProgressSnapshot(
                progress: overall,
                phaseLabel: 'エンコード中 (${i + 1}/$totalClips)',
                detailLabel: clip.displayName,
                encoder: activeEncoder,
              ),
            );
          }

          emitChunkProgress(0);

          Future<FfmpegRunResult> runChunk({
            required String pathToUse,
            required SelectedEncoder encoderToUse,
          }) {
            final args = FfmpegCommandBuilder.buildMicroChunkCommand(
              segment: segment,
              resolvedInputPath: pathToUse,
              outputPath: chunkPath,
              settings: settings,
              dimensions: dimensions,
              encoder: encoderToUse,
              useZscaleTonemap: caps.hasZscaleTonemap,
            );
            return _ffmpeg.run(arguments: args, onTimeMs: emitChunkProgress);
          }

          await logStage(
            'ffmpeg_exec',
            'clip ${i + 1}/$totalClips mode=$resolveMode encoder=${activeEncoder.ffmpegEncoderName}',
          );
          result = await runChunk(
            pathToUse: inputPath,
            encoderToUse: activeEncoder,
          );

          // Fallback 1: Image format unsupported by FFmpeg (e.g. exotic HEIC/RAW) -> Android ImageDecoder
          if (!result.success &&
              !result.cancelled &&
              !_cancelled &&
              !clip.isVideo &&
              !usedImagePredecode) {
            try {
              await logStage(
                'image_decoder_fallback',
                'clip ${i + 1}/$totalClips mode=predecoded encoder=${activeEncoder.ffmpegEncoderName}',
              );
              predecodedTempPath = p.join(
                workDir.path,
                'pre_fb_${i.toString().padLeft(5, '0')}.png',
              );
              await _mediaPicker.predecodeImage(
                uri: clip.uri,
                targetPath: predecodedTempPath,
                maxDimension: _maxPredecodeDimension(dimensions),
              );
              inputPath = predecodedTempPath;
              usedImagePredecode = true;
              resolveMode = 'predecoded';
              result = await runChunk(
                pathToUse: inputPath,
                encoderToUse: activeEncoder,
              );
            } catch (_) {
              // Keep original error if ImageDecoder also fails
            }
          }

          // Fallback 2: HW MediaCodec HAL runtime error -> automatic Full GPL SW fallback
          if (!result.success && !result.cancelled && !_cancelled && activeEncoder.isHardware) {
            activeEncoder = CodecSelector.softwareFallbackFor(
              settings.format,
              reason:
                  'HW MediaCodec 失敗のため SW (${CodecSelector.softwareFallbackFor(settings.format).ffmpegEncoderName}) へ自動切替',
            );
            await logStage(
              'hw_fallback_sw',
              'clip ${i + 1}/$totalClips mode=$resolveMode -> ${activeEncoder.ffmpegEncoderName}',
            );
            emitChunkProgress(0);
            result = await runChunk(
              pathToUse: inputPath,
              encoderToUse: activeEncoder,
            );
          }
        } finally {
          // Immediately delete per-clip temp files (never touch direct-read original files)
          if (predecodedTempPath != null) {
            await _safeDeleteFile(predecodedTempPath);
          }
          if (stagedInputTempPath != null) {
            await _safeDeleteFile(stagedInputTempPath);
          }
        }

        if (_cancelled || result.cancelled) {
          await logStage('cancelled', 'during clip ${i + 1}/$totalClips');
          return _cancelledResult(
            activeEncoder,
            predicted.totalBytes,
            dimensions,
            plan.totalNominalDurationMs,
            totalClips,
            stopwatch.elapsedMilliseconds,
          );
        }

        if (!result.success) {
          final errMsg = _compactError(result.outputLog, clip.displayName);
          await logStage('failed', errMsg);
          return ExportExecutionResult(
            status: 'failed',
            encoder: activeEncoder,
            predictedSizeBytes: predicted.totalBytes,
            actualSizeBytes: null,
            dimensions: dimensions,
            totalDurationMs: plan.totalNominalDurationMs,
            itemCount: totalClips,
            elapsedMs: stopwatch.elapsedMilliseconds,
            errorMessage: errMsg,
          );
        }

        completedDurationMs += segDurationMs;
        currentBatchChunks.add(chunkPath);

        // Stage 1b: Compact 50-100 micro-chunks into a lossless batch file & delete consumed chunks
        final shouldCompact = currentBatchChunks.length >= batchSize ||
            (i == totalClips - 1 && completedBatchFiles.isNotEmpty);
        if (shouldCompact) {
          await logStage(
            'batch_compact',
            'batch ${batchIndex + 1} (${currentBatchChunks.length} chunks)',
          );
          onProgress(
            ExportProgressSnapshot(
              progress: (completedDurationMs / totalDurationMs).clamp(0.0, 1.0) * 0.90,
              phaseLabel: '中間バッチ結合 (${batchIndex + 1})',
              detailLabel: '${currentBatchChunks.length}件を無劣化集約中...',
              encoder: activeEncoder,
            ),
          );

          final listPath = p.join(
            workDir.path,
            'batch_${batchIndex.toString().padLeft(4, '0')}_list.txt',
          );
          final batchPath = p.join(
            workDir.path,
            'batch_${batchIndex.toString().padLeft(4, '0')}.$interExt',
          );
          await _writeConcatList(listPath, currentBatchChunks);

          final compactRes = await _ffmpeg.run(
            arguments: FfmpegCommandBuilder.buildBatchCompactionCommand(
              concatListPath: listPath,
              batchOutputPath: batchPath,
            ),
          );

          await _safeDeleteFile(listPath);
          if (_cancelled || compactRes.cancelled) {
            await logStage('cancelled', 'during batch_compact');
            return _cancelledResult(
              activeEncoder,
              predicted.totalBytes,
              dimensions,
              plan.totalNominalDurationMs,
              totalClips,
              stopwatch.elapsedMilliseconds,
            );
          }
          if (!compactRes.success) {
            final errMsg = _compactError(compactRes.outputLog, 'バッチ結合');
            await logStage('failed', errMsg);
            return ExportExecutionResult(
              status: 'failed',
              encoder: activeEncoder,
              predictedSizeBytes: predicted.totalBytes,
              actualSizeBytes: null,
              dimensions: dimensions,
              totalDurationMs: plan.totalNominalDurationMs,
              itemCount: totalClips,
              elapsedMs: stopwatch.elapsedMilliseconds,
              errorMessage: errMsg,
            );
          }

          // Immediately delete consumed micro-chunks to reclaim disk space
          for (final consumed in currentBatchChunks) {
            await _safeDeleteFile(consumed);
          }
          currentBatchChunks.clear();
          completedBatchFiles.add(batchPath);
          batchIndex++;
        }
      }

      // Stage 2: Final lossless video stitch (-c:v copy) + single-pass target audio encode
      final finalInputs =
          completedBatchFiles.isNotEmpty ? completedBatchFiles : currentBatchChunks;
      final finalListPath = p.join(workDir.path, 'final_concat_list.txt');
      await _writeConcatList(finalListPath, finalInputs);

      final timestamp = DateFormat('yyyyMMdd_HHmmss').format(DateTime.now());
      final displayName = 'DAYTOOL_$timestamp.${settings.format.container}';
      final finalTempPath = p.join(workDir.path, displayName);

      await logStage(
        'final_concat',
        'inputs=${finalInputs.length}, out=$displayName, audio=${settings.format.audioCodec.ffmpegEncoder}',
      );
      onProgress(
        ExportProgressSnapshot(
          progress: 0.91,
          phaseLabel: '最終結合・音声エンコード中',
          detailLabel: '映像無劣化コピー + ${settings.format.audioCodec.label}',
          encoder: activeEncoder,
        ),
      );

      final finalRes = await _ffmpeg.run(
        arguments: FfmpegCommandBuilder.buildFinalConcatCommand(
          concatListPath: finalListPath,
          finalOutputPath: finalTempPath,
          settings: settings,
          dimensions: dimensions,
        ),
        onTimeMs: (ms) {
          final ratio = (ms / totalDurationMs).clamp(0.0, 1.0);
          onProgress(
            ExportProgressSnapshot(
              progress: 0.91 + ratio * 0.07,
              phaseLabel: '最終結合・音声エンコード中',
              detailLabel: '映像無劣化コピー + ${settings.format.audioCodec.label}',
              encoder: activeEncoder,
            ),
          );
        },
      );

      if (_cancelled || finalRes.cancelled) {
        await logStage('cancelled', 'during final_concat');
        return _cancelledResult(
          activeEncoder,
          predicted.totalBytes,
          dimensions,
          plan.totalNominalDurationMs,
          totalClips,
          stopwatch.elapsedMilliseconds,
        );
      }

      if (!finalRes.success) {
        final errMsg = _compactError(finalRes.outputLog, '最終結合');
        await logStage('failed', errMsg);
        return ExportExecutionResult(
          status: 'failed',
          encoder: activeEncoder,
          predictedSizeBytes: predicted.totalBytes,
          actualSizeBytes: null,
          dimensions: dimensions,
          totalDurationMs: plan.totalNominalDurationMs,
          itemCount: totalClips,
          elapsedMs: stopwatch.elapsedMilliseconds,
          errorMessage: errMsg,
        );
      }

      // Stage 3: Publish to Android Movies/DAYTOOL/ via MediaStore
      await logStage('mediastore_save', 'Movies/DAYTOOL/$displayName');
      onProgress(
        ExportProgressSnapshot(
          progress: 0.99,
          phaseLabel: 'ギャラリーへ保存中',
          detailLabel: 'Movies/DAYTOOL/$displayName',
          encoder: activeEncoder,
        ),
      );

      final saved = await _exportService.saveVideoToMediaStore(
        sourcePath: finalTempPath,
        displayName: displayName,
        mimeType: settings.format.mimeType,
      );

      await logStage('completed', '${saved.relativePath} (${saved.sizeBytes} bytes)');
      onProgress(
        ExportProgressSnapshot(
          progress: 1.0,
          phaseLabel: '完了',
          detailLabel: saved.relativePath,
          encoder: activeEncoder,
        ),
      );

      return ExportExecutionResult(
        status: 'success',
        encoder: activeEncoder,
        predictedSizeBytes: predicted.totalBytes,
        actualSizeBytes: saved.sizeBytes,
        dimensions: dimensions,
        totalDurationMs: plan.totalNominalDurationMs,
        itemCount: totalClips,
        elapsedMs: stopwatch.elapsedMilliseconds,
        savedVideo: saved,
      );
    } catch (e) {
      await logStage(_cancelled ? 'cancelled' : 'failed', e.toString());
      return ExportExecutionResult(
        status: _cancelled ? 'cancelled' : 'failed',
        encoder: activeEncoder,
        predictedSizeBytes: predicted.totalBytes,
        actualSizeBytes: null,
        dimensions: dimensions,
        totalDurationMs: plan.totalNominalDurationMs,
        itemCount: totalClips,
        elapsedMs: stopwatch.elapsedMilliseconds,
        errorMessage: _cancelled ? null : e.toString(),
      );
    } finally {
      // 100% guaranteed cleanup of all micro-chunks, batches, concat lists, predecoded PNGs, and temp output
      try {
        if (await workDir.exists()) {
          await workDir.delete(recursive: true);
        }
      } catch (_) {}
    }
  }

  static int _maxPredecodeDimension(OutputDimensions dims) {
    final longest = dims.width >= dims.height ? dims.width : dims.height;
    // Keep up to 2x target longest side (capped at 7680 for 8K) for crisp Lanczos downsampling
    return (longest * 2).clamp(1920, 7680);
  }

  static Future<void> _writeConcatList(String listPath, List<String> paths) async {
    final buf = StringBuffer();
    for (final filePath in paths) {
      final escaped = filePath.replaceAll("'", r"'\''");
      buf.writeln("file '$escaped'");
    }
    await File(listPath).writeAsString(buf.toString());
  }

  static Future<void> _safeDeleteFile(String path) async {
    try {
      final f = File(path);
      if (await f.exists()) {
        await f.delete();
      }
    } catch (_) {}
  }

  static ExportExecutionResult _cancelledResult(
    SelectedEncoder encoder,
    int predictedBytes,
    OutputDimensions dimensions,
    int totalDurationMs,
    int itemCount,
    int elapsedMs,
  ) {
    return ExportExecutionResult(
      status: 'cancelled',
      encoder: encoder,
      predictedSizeBytes: predictedBytes,
      actualSizeBytes: null,
      dimensions: dimensions,
      totalDurationMs: totalDurationMs,
      itemCount: itemCount,
      elapsedMs: elapsedMs,
    );
  }

  static String _compactError(String log, String contextLabel) {
    final lines = log
        .split('\n')
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    if (lines.isEmpty) return '$contextLabel でエンコードエラーが発生しました';
    final tail = lines.length > 3 ? lines.sublist(lines.length - 3) : lines;
    return '$contextLabel: ${tail.join(' | ')}';
  }
}
