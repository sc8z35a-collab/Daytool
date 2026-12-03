import 'dart:async';
import 'dart:io';

import 'package:ffmpeg_kit_flutter_new/ffmpeg_kit.dart';
import 'package:ffmpeg_kit_flutter_new/return_code.dart';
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
  static const FfmpegCapabilities
  _bundledFullGplCapabilities = FfmpegCapabilities(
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
      'libmp3lame',
      'libopus',
      'libvorbis',
      'flac',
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

  /// Bounded rolling-tail log buffer (max 16 KiB) so repeating decoder errors cannot OOM
  /// while preserving the trailing lines needed by `_compactError`.
  static const int maxCapturedLogChars = 16384;

  static String appendRollingLog(
    List<String> chunks,
    int currentChars,
    String nextChunk, {
    int maxChars = maxCapturedLogChars,
  }) {
    if (nextChunk.isEmpty || maxChars <= 0) return chunks.join();
    final clipped = nextChunk.length > maxChars
        ? nextChunk.substring(nextChunk.length - maxChars)
        : nextChunk;
    chunks.add(clipped);
    var total = currentChars + clipped.length;
    while (total > maxChars && chunks.length > 1) {
      total -= chunks.removeAt(0).length;
    }
    if (total > maxChars && chunks.isNotEmpty) {
      final only = chunks.first;
      chunks[0] = only.substring(only.length - maxChars);
    }
    return chunks.join();
  }

  int _cancelGeneration = 0;

  @override
  Future<FfmpegRunResult> run({
    required List<String> arguments,
    void Function(int timeMs)? onTimeMs,
  }) async {
    final startCancelGen = _cancelGeneration;
    final completer = Completer<FfmpegRunResult>();
    final logChunks = <String>[];
    var logChars = 0;

    final session = await FFmpegKit.executeWithArgumentsAsync(
      arguments,
      (completedSession) async {
        try {
          final rc = await completedSession.getReturnCode();
          final success = ReturnCode.isSuccess(rc);
          final cancelled = ReturnCode.isCancel(rc);
          var outputLog = logChunks.join();
          if (outputLog.isEmpty) {
            final fallback =
                await completedSession.getAllLogsAsString(5000) ?? '';
            outputLog = fallback.length > maxCapturedLogChars
                ? fallback.substring(fallback.length - maxCapturedLogChars)
                : fallback;
          }
          if (!completer.isCompleted) {
            completer.complete(
              FfmpegRunResult(
                success: success,
                cancelled: cancelled,
                outputLog: outputLog,
              ),
            );
          }
        } catch (e, st) {
          if (!completer.isCompleted) {
            completer.completeError(e, st);
          }
        }
      },
      (log) {
        final msg = log.getMessage();
        if (msg.isEmpty) return;
        final clipped = msg.length > maxCapturedLogChars
            ? msg.substring(msg.length - maxCapturedLogChars)
            : msg;
        logChunks.add(clipped);
        logChars += clipped.length;
        while (logChars > maxCapturedLogChars && logChunks.length > 1) {
          logChars -= logChunks.removeAt(0).length;
        }
        if (logChars > maxCapturedLogChars && logChunks.isNotEmpty) {
          final only = logChunks.first;
          logChunks[0] = only.substring(only.length - maxCapturedLogChars);
          logChars = logChunks[0].length;
        }
      },
      (statistics) {
        if (onTimeMs != null) {
          try {
            final rawTime = statistics.getTime();
            if (rawTime.isFinite && rawTime >= 0) {
              onTimeMs(rawTime.round());
            }
          } catch (_) {}
        }
      },
    );

    // If cancelAll() raced right before executeWithArgumentsAsync registered the session,
    // immediately cancel this newly created session so it never runs to completion.
    if (_cancelGeneration != startCancelGen) {
      try {
        final sid = session.getSessionId();
        if (sid != null) {
          await FFmpegKit.cancel(sid);
        } else {
          await FFmpegKit.cancel();
        }
      } catch (_) {}
    }

    return completer.future;
  }

  @override
  Future<void> cancelAll() async {
    _cancelGeneration++;
    await FFmpegKit.cancel();
  }
}

class ExportProgressSnapshot {
  const ExportProgressSnapshot({
    required this.progress,
    required this.phaseLabel,
    required this.detailLabel,
    required this.encoder,
    this.processedBytes = 0,
    this.totalEstimatedBytes = 1,
    this.estimatedRemainingSec,
  });

  /// Byte-ratio progress (`processedBytes / totalEstimatedBytes`) clamped cleanly to 0.0..1.0.
  final double progress;
  final String phaseLabel;
  final String detailLabel;
  final SelectedEncoder encoder;
  final int processedBytes;
  final int totalEstimatedBytes;
  final int? estimatedRemainingSec;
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
    this.audioCodec,
    this.audioBitrateBps,
    this.videoBitrateBps,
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

  /// Audio codec / bitrates actually used (after any encoder availability fallback).
  final TargetAudioCodec? audioCodec;
  final int? audioBitrateBps;
  final int? videoBitrateBps;
}

class BatchExportPipeline {
  BatchExportPipeline({
    required FfmpegExecutor ffmpegExecutor,
    required MediaPickerChannel mediaPickerChannel,
    required ExportServiceChannel exportServiceChannel,
    Future<Directory> Function()? tempRootProvider,
    int? overrideBatchSize,
  }) : _ffmpeg = ffmpegExecutor,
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
  bool _running = false;

  static const String _tempDirPrefix = 'daytool_export_';

  /// Deletes any orphaned temp directories left over from process termination.
  static Future<void> cleanupOrphanedTempDirs({
    Future<Directory> Function()? tempRootProvider,
  }) async {
    try {
      final root = await (tempRootProvider ?? getTemporaryDirectory)();
      if (!await root.exists()) return;
      await for (final entity in root.list()) {
        if (entity is Directory &&
            p.basename(entity.path).startsWith(_tempDirPrefix)) {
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
    try {
      await _ffmpeg.cancelAll();
    } catch (_) {}
  }

  Future<ExportExecutionResult> execute({
    required List<MediaClip> clips,
    required ExportSettings settings,
    required OutputDimensions dimensions,
    required DeviceSpec? deviceSpec,
    required void Function(ExportProgressSnapshot snapshot) onProgress,
    Future<void> Function(String stage, String detail)? onStage,
    String? overrideFilenamePattern,
    SizeCalibrationProfile calibration = SizeCalibrationProfile.uncalibrated,
  }) async {
    Future<void> logStage(String stage, [String detail = '']) async {
      if (onStage != null) {
        try {
          await onStage(stage, detail);
        } catch (_) {}
      }
    }

    // Do NOT reset `_cancelled` here: a cancel pressed while the job was still
    // preparing (permission prompts, metadata probing) must stop this run. The flag
    // is cleared in `finally` so a reused instance starts clean.
    final stopwatch = Stopwatch()..start();
    var activeEncoder = CodecSelector.softwareFallbackFor(settings.format);
    var runAudioCodec = settings.effectiveAudioCodec;
    var runAudioBps = settings.effectiveAudioBitrateBps(dimensions);
    var runVideoBps = settings.effectiveVideoBitrateBps(dimensions);
    var predictedTotalBytes = 0;
    var planTotalNominalMs = 0;
    Directory? workDir;

    if (_running) {
      await logStage('failed', 'pipeline_already_running');
      return ExportExecutionResult(
        audioCodec: runAudioCodec,
        audioBitrateBps: runAudioBps,
        videoBitrateBps: runVideoBps,
        status: 'failed',
        encoder: activeEncoder,
        predictedSizeBytes: 0,
        actualSizeBytes: null,
        dimensions: dimensions,
        totalDurationMs: 0,
        itemCount: clips.length,
        elapsedMs: stopwatch.elapsedMilliseconds,
        errorMessage: '書き出しが既に進行中です',
      );
    }
    _running = true;

    try {
      if (clips.isEmpty) {
        await logStage('failed', 'empty_clips');
        return ExportExecutionResult(
          audioCodec: runAudioCodec,
          audioBitrateBps: runAudioBps,
          videoBitrateBps: runVideoBps,
          status: 'failed',
          encoder: activeEncoder,
          predictedSizeBytes: 0,
          actualSizeBytes: null,
          dimensions: dimensions,
          totalDurationMs: 0,
          itemCount: 0,
          elapsedMs: stopwatch.elapsedMilliseconds,
          errorMessage: '書き出す素材がありません',
        );
      }

      final plan = TimelineMath.buildPlan(clips: clips, fps: settings.fps);
      planTotalNominalMs = plan.totalNominalDurationMs;

      if (_cancelled) {
        await logStage('cancelled', 'before ffmpeg_probe');
        return _cancelledResult(
          audio: (runAudioCodec, runAudioBps, runVideoBps),
          activeEncoder,
          predictedTotalBytes,
          dimensions,
          planTotalNominalMs,
          clips.length,
          stopwatch.elapsedMilliseconds,
        );
      }

      await logStage(
        'ffmpeg_probe',
        'format=${settings.format.id}, dims=${dimensions.width}x${dimensions.height}, '
            'fps=${settings.fps}, preferHw=${settings.preferHardwareEncoder}',
      );
      final caps = await _ffmpeg.probeCapabilities();

      // The chosen audio encoder must exist in the bundled FFmpeg; otherwise fall back
      // to the container's recommended codec (or first available supported codec / none)
      // instead of failing at the very last stage.
      final requestedAudio = settings.effectiveAudioCodec;
      if (requestedAudio.hasAudioTrack &&
          caps.encoders.isNotEmpty &&
          !caps.encoders.contains(requestedAudio.ffmpegEncoder)) {
        var fallbackAudio = settings.format.defaultAudioCodec;
        if (fallbackAudio.hasAudioTrack &&
            !caps.encoders.contains(fallbackAudio.ffmpegEncoder)) {
          fallbackAudio = settings.format.supportedAudioCodecs.firstWhere(
            (c) => !c.hasAudioTrack || caps.encoders.contains(c.ffmpegEncoder),
            orElse: () => TargetAudioCodec.none,
          );
        }
        settings = settings.copyWith(audioCodecPreference: fallbackAudio);
        await logStage(
          'audio_fallback',
          '${requestedAudio.ffmpegEncoder} unavailable -> ${fallbackAudio.ffmpegEncoder}',
        );
      }
      runAudioCodec = settings.effectiveAudioCodec;
      runAudioBps = settings.effectiveAudioBitrateBps(dimensions);
      runVideoBps = settings.effectiveVideoBitrateBps(dimensions);

      // Hybrid Auto Aspect Ratio resolution:
      // - Experimental Dynamic mode: each clip encodes in its own submitted aspect ratio + avc3/hev1
      // - Compatible Auto mode: preserves every submitted clip's aspect ratio uncropped inside unified canvas
      final mixedAspect = ExportSettings.hasMixedAspectRatios(clips);
      final useDynamicAspect =
          settings.aspectRatioPreset == AspectRatioPreset.auto &&
          settings.autoDynamicAspectSwitch &&
          settings.format.supportsDynamicAspectSwitch &&
          mixedAspect;
      final codecAlign = () {
        final cap = deviceSpec?.capabilityFor(settings.format.videoCodec);
        if (cap == null) return 2;
        final wAlign = cap.widthAlignment >= 2 && cap.widthAlignment <= 16
            ? cap.widthAlignment
            : 2;
        final hAlign = cap.heightAlignment >= 2 && cap.heightAlignment <= 16
            ? cap.heightAlignment
            : 2;
        final chosen = wAlign >= hAlign ? wAlign : hAlign;
        return chosen.isOdd ? chosen * 2 : chosen;
      }();

      // Under dynamic aspect switch, validate HW support against the worst-case per-clip
      // dimensions so a panoramic clip does not crash MediaCodec mid-export and force a full restart.
      var codecCheckDims = dimensions;
      if (useDynamicAspect) {
        var worstW = dimensions.width;
        var worstH = dimensions.height;
        for (final c in clips) {
          final cd = settings.resolveClipDimensions(c, alignment: codecAlign);
          if (cd.width > worstW) worstW = cd.width;
          if (cd.height > worstH) worstH = cd.height;
        }
        codecCheckDims = OutputDimensions(worstW, worstH);
      }

      activeEncoder = CodecSelector.select(
        format: settings.format,
        dimensions: codecCheckDims,
        fps: settings.fps,
        videoBitrateBps: settings.effectiveVideoBitrateBps(codecCheckDims),
        deviceSpec: deviceSpec,
        availableFfmpegEncoders: caps.encoders.isEmpty ? null : caps.encoders,
        forceSoftware: !settings.preferHardwareEncoder,
        resolutionId: settings.resolutionPreset.id,
      );
      await logStage(
        'encoder_selected',
        '${activeEncoder.backend.id}:${activeEncoder.ffmpegEncoderName} '
            '(cbr=${activeEncoder.supportsCbr}, preferHw=${settings.preferHardwareEncoder})',
      );

      final predicted = FileSizePredictor.predictDetailed(
        settings: settings,
        dimensions: dimensions,
        clips: clips,
        totalDurationSec: plan.totalExactDurationSec,
        totalFrames: plan.totalFrames,
        encoder: activeEncoder,
        calibration: calibration,
      );
      predictedTotalBytes = predicted.totalBytes;
      final baselineTotalBytes = predicted.totalBytes > 0
          ? predicted.totalBytes
          : 1;
      final totalSecSafe = plan.totalExactDurationSec > 0
          ? plan.totalExactDurationSec
          : 1.0;

      // Per-clip predicted byte budgets so byte progress stays smooth & proportional
      final clipPredictedBytes = List<int>.generate(plan.segments.length, (idx) {
        final seg = plan.segments[idx];
        return ((baselineTotalBytes * (seg.exactDurationSec / totalSecSafe))
                .round())
            .clamp(1, baselineTotalBytes);
      });
      // Reserve ~4% of total byte budget for Stage 2 final mux + audio encode & Stage 3 save
      final baseMuxReserveBytes = (baselineTotalBytes * 0.04).round().clamp(
        1,
        baselineTotalBytes,
      );
      int effectiveMuxReserve(int completedBytes) {
        final dynamicReserve = (completedBytes * 0.04).round();
        return dynamicReserve > baseMuxReserveBytes
            ? dynamicReserve
            : baseMuxReserveBytes;
      }

      if (_cancelled) {
        await logStage('cancelled', 'before workdir_create');
        return _cancelledResult(
          audio: (runAudioCodec, runAudioBps, runVideoBps),
          activeEncoder,
          predictedTotalBytes,
          dimensions,
          planTotalNominalMs,
          clips.length,
          stopwatch.elapsedMilliseconds,
        );
      }

      final tempRoot = await (_tempRootProvider ?? getTemporaryDirectory)();
      await tempRoot.create(recursive: true);
      final activeWorkDir = await tempRoot.createTemp(_tempDirPrefix);
      workDir = activeWorkDir;

      final rawBatchSize = _overrideBatchSize ?? computeBatchSize(deviceSpec);
      final batchSize = rawBatchSize < 1 ? 1 : rawBatchSize;
      final interExt = settings.format.intermediateExt;
      final totalClips = plan.segments.length;
      final totalDurationMs = (plan.totalExactDurationSec * 1000).round().clamp(
        1,
        1 << 30,
      );

      // Real-time byte progress & EWMA throughput estimator for accurate ETA ("あと約○分")
      var completedEquivalentBytes = 0;
      var smoothedBytesPerSec = 0.0;
      var lastSpeedSampleMs = 0;
      var lastSpeedSampleBytes = 0;

      int? computeEtaSeconds(int processedBytes, int totalBytes) {
        final elapsedMs = stopwatch.elapsedMilliseconds;
        if (processedBytes <= 0 || totalBytes <= processedBytes) return 0;
        if (elapsedMs < 1200) return null;

        final ratio = processedBytes / totalBytes;
        if (ratio < 0.015) return null;

        final overallBps = processedBytes / (elapsedMs / 1000.0);
        final deltaMs = elapsedMs - lastSpeedSampleMs;
        final deltaBytes = processedBytes - lastSpeedSampleBytes;
        if (deltaMs >= 500 && deltaBytes > 0) {
          final instantBps = deltaBytes / (deltaMs / 1000.0);
          smoothedBytesPerSec = smoothedBytesPerSec <= 0
              ? instantBps
              : (0.3 * instantBps + 0.7 * smoothedBytesPerSec);
          lastSpeedSampleMs = elapsedMs;
          lastSpeedSampleBytes = processedBytes;
        }

        final effectiveBps = smoothedBytesPerSec > 0
            ? (0.65 * smoothedBytesPerSec + 0.35 * overallBps)
            : overallBps;
        if (effectiveBps <= 1.0) return null;
        return ((totalBytes - processedBytes) / effectiveBps).ceil().clamp(
          1,
          36000,
        );
      }

      void emitByteProgress({
        required int processedBytes,
        required int totalBytes,
        required String phaseLabel,
        required String detailLabel,
        double maxClamp = 0.995,
      }) {
        final safeTotal = totalBytes > 0 ? totalBytes : 1;
        final maxProcessedForClamp = maxClamp < 1.0
            ? (safeTotal * maxClamp).floor().clamp(0, safeTotal)
            : safeTotal;
        final safeProcessed = processedBytes.clamp(0, maxProcessedForClamp);
        final rawRatio = (safeProcessed / safeTotal).clamp(0.0, maxClamp);
        onProgress(
          ExportProgressSnapshot(
            progress: rawRatio,
            phaseLabel: phaseLabel,
            detailLabel: detailLabel,
            encoder: activeEncoder,
            processedBytes: safeProcessed,
            totalEstimatedBytes: safeTotal,
            estimatedRemainingSec: computeEtaSeconds(safeProcessed, safeTotal),
          ),
        );
      }

      final completedBatchFiles = <String>[];
      final currentBatchChunks = <String>[];
      var batchIndex = 0;

      // Stage 1a: Normalize clips in 1-clip micro-chunks (O(1) RAM, uncompressed pcm_s16le audio)
      for (var i = 0; i < totalClips; i++) {
        if (_cancelled) {
          await logStage('cancelled', 'before clip ${i + 1}/$totalClips');
          return _cancelledResult(
            audio: (runAudioCodec, runAudioBps, runVideoBps),
            activeEncoder,
            predictedTotalBytes,
            dimensions,
            planTotalNominalMs,
            totalClips,
            stopwatch.elapsedMilliseconds,
          );
        }

        final segment = plan.segments[i];
        final clip = segment.clip;
        final chunkPath = p.join(
          activeWorkDir.path,
          'chunk_${i.toString().padLeft(5, '0')}.$interExt',
        );

        final segDurationMs = (segment.exactDurationSec * 1000.0).clamp(
          1.0,
          1e9,
        );
        final clipDims = useDynamicAspect
            ? settings.resolveClipDimensions(clip, alignment: codecAlign)
            : dimensions;
        // Under Auto + compatible mixed-aspect mode, protect submitted clip aspect ratio from cropping
        final FitMode? autoFitOverride =
            (settings.aspectRatioPreset == AspectRatioPreset.auto &&
                !useDynamicAspect &&
                mixedAspect &&
                settings.fitMode == FitMode.fill)
            ? FitMode.fit
            : null;

        // Remaining expected bytes for clips after i
        var remainingAfterThis = effectiveMuxReserve(completedEquivalentBytes);
        for (var j = i + 1; j < totalClips; j++) {
          remainingAfterThis += clipPredictedBytes[j];
        }

        String? predecodedTempPath;
        String? stagedInputTempPath;
        late FfmpegRunResult result;
        var restartWithSoftware = false;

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
              activeWorkDir.path,
              'pre_${i.toString().padLeft(5, '0')}.png',
            );
            await _mediaPicker.predecodeImage(
              uri: clip.uri,
              targetPath: predecodedTempPath,
              maxDimension: _maxPredecodeDimension(clipDims),
            );
            inputPath = predecodedTempPath;
            usedImagePredecode = true;
            resolveMode = 'predecoded';
          } else {
            final prepared = await _mediaPicker.prepareInputForExport(
              uri: clip.uri,
              targetDirPath: activeWorkDir.path,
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
            final clampedInner = innerTimeMs.toDouble().clamp(
              0.0,
              segDurationMs,
            );
            final clipFrac = (clampedInner / segDurationMs).clamp(0.0, 1.0);
            final inFlightBytes = (clipPredictedBytes[i] * clipFrac).round();
            final currentProcessed = completedEquivalentBytes + inFlightBytes;
            final dynamicTotal =
                completedEquivalentBytes +
                clipPredictedBytes[i] +
                remainingAfterThis;
            emitByteProgress(
              processedBytes: currentProcessed,
              totalBytes: dynamicTotal,
              phaseLabel: '処理中',
              detailLabel: clip.displayName,
              maxClamp: 0.94,
            );
          }

          emitChunkProgress(0);

          var effectiveSegment = segment;

          Future<FfmpegRunResult> runChunk({
            required String pathToUse,
            required SelectedEncoder encoderToUse,
            PlannedClipSegment? segmentToUse,
          }) {
            final args = FfmpegCommandBuilder.buildMicroChunkCommand(
              segment: segmentToUse ?? effectiveSegment,
              resolvedInputPath: pathToUse,
              outputPath: chunkPath,
              settings: settings,
              dimensions: clipDims,
              encoder: encoderToUse,
              useZscaleTonemap: caps.hasZscaleTonemap,
              overrideFitMode: autoFitOverride,
            );
            return _ffmpeg.run(arguments: args, onTimeMs: emitChunkProgress);
          }

          if (_cancelled) {
            result = const FfmpegRunResult(
              success: false,
              cancelled: true,
              outputLog: '',
            );
          } else {
            await logStage(
              'ffmpeg_exec',
              'clip ${i + 1}/$totalClips mode=$resolveMode dims=${clipDims.width}x${clipDims.height} encoder=${activeEncoder.ffmpegEncoderName}',
            );
            result = await runChunk(
              pathToUse: inputPath,
              encoderToUse: activeEncoder,
            );
          }

          // Fallback 0: Silent video whose metadata probe failed (left default hasAudio: true) -> retry with synthetic silence
          if (!result.success &&
              !result.cancelled &&
              !_cancelled &&
              clip.isVideo &&
              effectiveSegment.clip.hasAudio &&
              _isMissingAudioStreamError(result.outputLog)) {
            await _safeDeleteFile(chunkPath);
            await logStage(
              'silent_audio_fallback',
              'clip ${i + 1}/$totalClips: retrying with synthetic silence',
            );
            effectiveSegment = PlannedClipSegment(
              index: segment.index,
              clip: clip.copyWith(hasAudio: false),
              nominalDurationMs: segment.nominalDurationMs,
              startFrame: segment.startFrame,
              endFrame: segment.endFrame,
              allocatedFrames: segment.allocatedFrames,
              exactDurationSec: segment.exactDurationSec,
              exactAudioSamples: segment.exactAudioSamples,
            );
            if (_cancelled) {
              result = const FfmpegRunResult(
                success: false,
                cancelled: true,
                outputLog: '',
              );
            } else {
              emitChunkProgress(0);
              result = await runChunk(
                pathToUse: inputPath,
                encoderToUse: activeEncoder,
                segmentToUse: effectiveSegment,
              );
            }
          }

          // Fallback 1: Image format unsupported by FFmpeg (e.g. exotic HEIC/RAW) -> Android ImageDecoder
          if (!result.success &&
              !result.cancelled &&
              !_cancelled &&
              !clip.isVideo &&
              !usedImagePredecode) {
            try {
              await _safeDeleteFile(chunkPath);
              await logStage(
                'image_decoder_fallback',
                'clip ${i + 1}/$totalClips mode=predecoded encoder=${activeEncoder.ffmpegEncoderName}',
              );
              predecodedTempPath = p.join(
                activeWorkDir.path,
                'pre_fb_${i.toString().padLeft(5, '0')}.png',
              );
              await _mediaPicker.predecodeImage(
                uri: clip.uri,
                targetPath: predecodedTempPath,
                maxDimension: _maxPredecodeDimension(clipDims),
              );
              inputPath = predecodedTempPath;
              usedImagePredecode = true;
              resolveMode = 'predecoded';
              if (_cancelled) {
                result = const FfmpegRunResult(
                  success: false,
                  cancelled: true,
                  outputLog: '',
                );
              } else {
                result = await runChunk(
                  pathToUse: inputPath,
                  encoderToUse: activeEncoder,
                );
              }
            } catch (_) {
              // Keep original error if ImageDecoder also fails
            }
          }

          // Fallback 2: HW MediaCodec HAL runtime error -> automatic Full GPL SW fallback
          if (!result.success &&
              !result.cancelled &&
              !_cancelled &&
              activeEncoder.isHardware) {
            activeEncoder = CodecSelector.softwareFallbackFor(
              settings.format,
              reason:
                  'HW MediaCodec 失敗のため SW (${CodecSelector.softwareFallbackFor(settings.format).ffmpegEncoderName}) へ自動切替',
            );
            await logStage(
              'hw_fallback_sw',
              'clip ${i + 1}/$totalClips mode=$resolveMode -> ${activeEncoder.ffmpegEncoderName}',
            );
            if (_cancelled) {
              result = const FfmpegRunResult(
                success: false,
                cancelled: true,
                outputLog: '',
              );
            } else if (currentBatchChunks.isNotEmpty ||
                completedBatchFiles.isNotEmpty) {
              // Earlier chunks were HW-encoded. Their SPS/PPS differ from the SW encoder's,
              // and Stage 2 stream-copies every chunk, so mixing encoders would corrupt
              // playback after the switch point: re-encode everything with SW instead.
              restartWithSoftware = true;
            } else {
              await _safeDeleteFile(chunkPath);
              emitChunkProgress(0);
              result = await runChunk(
                pathToUse: inputPath,
                encoderToUse: activeEncoder,
              );
            }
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

        if (restartWithSoftware && !_cancelled) {
          await logStage(
            'hw_fallback_restart',
            'clip ${i + 1}/$totalClips: re-encoding all clips with ${activeEncoder.ffmpegEncoderName}',
          );
          for (final stale in [
            ...currentBatchChunks,
            ...completedBatchFiles,
            chunkPath,
          ]) {
            await _safeDeleteFile(stale);
          }
          currentBatchChunks.clear();
          completedBatchFiles.clear();
          batchIndex = 0;
          completedEquivalentBytes = 0;
          smoothedBytesPerSec = 0.0;
          lastSpeedSampleBytes = 0;
          lastSpeedSampleMs = stopwatch.elapsedMilliseconds;
          i = -1; // the for-loop increment restarts Stage 1a at clip 0
          continue;
        }

        if (_cancelled || result.cancelled) {
          await logStage('cancelled', 'during clip ${i + 1}/$totalClips');
          return _cancelledResult(
            audio: (runAudioCodec, runAudioBps, runVideoBps),
            activeEncoder,
            predictedTotalBytes,
            dimensions,
            planTotalNominalMs,
            totalClips,
            stopwatch.elapsedMilliseconds,
          );
        }

        if (!result.success) {
          final errMsg = _compactError(result.outputLog, clip.displayName);
          await logStage('failed', errMsg);
          return ExportExecutionResult(
            audioCodec: runAudioCodec,
            audioBitrateBps: runAudioBps,
            videoBitrateBps: runVideoBps,
            status: 'failed',
            encoder: activeEncoder,
            predictedSizeBytes: predictedTotalBytes,
            actualSizeBytes: null,
            dimensions: dimensions,
            totalDurationMs: planTotalNominalMs,
            itemCount: totalClips,
            elapsedMs: stopwatch.elapsedMilliseconds,
            errorMessage: errMsg,
          );
        }

        // Measure actual final-equivalent bytes produced for clip i (subtract uncompressed PCM, add target audio)
        var actualClipEquivBytes = clipPredictedBytes[i];
        try {
          final chunkFile = File(chunkPath);
          if (await chunkFile.exists()) {
            final rawChunkLen = await chunkFile.length();
            final intermediatePcmBytes = segment.exactAudioSamples * 4;
            final targetAudioBytes =
                ((segment.exactDurationSec *
                            predicted.effectiveAudioBitrateBps) /
                        8.0)
                    .round();
            final videoPayloadEst = rawChunkLen - intermediatePcmBytes;
            if (videoPayloadEst > 0) {
              actualClipEquivBytes = (videoPayloadEst + targetAudioBytes).clamp(
                1,
                1 << 40,
              );
            }
          }
        } catch (_) {}

        completedEquivalentBytes += actualClipEquivBytes;
        currentBatchChunks.add(chunkPath);

        final postClipRemaining =
            remainingAfterThis -
            effectiveMuxReserve(completedEquivalentBytes - actualClipEquivBytes) +
            effectiveMuxReserve(completedEquivalentBytes);

        emitByteProgress(
          processedBytes: completedEquivalentBytes,
          totalBytes: completedEquivalentBytes + postClipRemaining,
          phaseLabel: '処理中',
          detailLabel: clip.displayName,
          maxClamp: 0.94,
        );

        // Stage 1b: Compact 50-100 micro-chunks into a lossless batch file & delete consumed chunks
        final shouldCompact =
            currentBatchChunks.length >= batchSize ||
            (i == totalClips - 1 && completedBatchFiles.isNotEmpty);
        if (shouldCompact) {
          await logStage(
            'batch_compact',
            'batch ${batchIndex + 1} (${currentBatchChunks.length} chunks)',
          );
          emitByteProgress(
            processedBytes: completedEquivalentBytes,
            totalBytes: completedEquivalentBytes + postClipRemaining,
            phaseLabel: '処理中',
            detailLabel: '${currentBatchChunks.length}件を集約中',
            maxClamp: 0.94,
          );

          final listPath = p.join(
            activeWorkDir.path,
            'batch_${batchIndex.toString().padLeft(4, '0')}_list.txt',
          );
          final batchPath = p.join(
            activeWorkDir.path,
            'batch_${batchIndex.toString().padLeft(4, '0')}.$interExt',
          );
          await _writeConcatList(listPath, currentBatchChunks);

          if (_cancelled) {
            await _safeDeleteFile(listPath);
            await logStage('cancelled', 'before batch_compact');
            return _cancelledResult(
              audio: (runAudioCodec, runAudioBps, runVideoBps),
              activeEncoder,
              predictedTotalBytes,
              dimensions,
              planTotalNominalMs,
              totalClips,
              stopwatch.elapsedMilliseconds,
            );
          }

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
              audio: (runAudioCodec, runAudioBps, runVideoBps),
              activeEncoder,
              predictedTotalBytes,
              dimensions,
              planTotalNominalMs,
              totalClips,
              stopwatch.elapsedMilliseconds,
            );
          }
          if (!compactRes.success) {
            final errMsg = _compactError(compactRes.outputLog, 'バッチ結合');
            await logStage('failed', errMsg);
            return ExportExecutionResult(
              audioCodec: runAudioCodec,
              audioBitrateBps: runAudioBps,
              videoBitrateBps: runVideoBps,
              status: 'failed',
              encoder: activeEncoder,
              predictedSizeBytes: predictedTotalBytes,
              actualSizeBytes: null,
              dimensions: dimensions,
              totalDurationMs: planTotalNominalMs,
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
      final finalInputs = completedBatchFiles.isNotEmpty
          ? completedBatchFiles
          : currentBatchChunks;
      final finalListPath = p.join(activeWorkDir.path, 'final_concat_list.txt');
      await _writeConcatList(finalListPath, finalInputs);

      final displayName = settings.resolveOutputFilename(
        clipCount: totalClips,
        firstClipName: clips.isNotEmpty ? clips.first.displayName : null,
        resolvedDims: dimensions,
        overridePattern: overrideFilenamePattern,
      );
      // Use a reserved internal temp filename so custom display names (e.g.
      // chunk_00000.mkv / batch_0000.mkv) never collide in-place with Stage 1 inputs.
      final finalTempPath = p.join(
        activeWorkDir.path,
        'final_output.${settings.format.container}',
      );

      if (_cancelled) {
        await logStage('cancelled', 'before final_concat');
        return _cancelledResult(
          audio: (runAudioCodec, runAudioBps, runVideoBps),
          activeEncoder,
          predictedTotalBytes,
          dimensions,
          planTotalNominalMs,
          totalClips,
          stopwatch.elapsedMilliseconds,
        );
      }

      await logStage(
        'final_concat',
        'inputs=${finalInputs.length}, out=$displayName, dynamic=$useDynamicAspect, '
            'audio=${runAudioCodec.id}@${runAudioBps}bps',
      );
      final stage2MuxReserve = effectiveMuxReserve(completedEquivalentBytes);
      final stage2Total = completedEquivalentBytes + stage2MuxReserve;
      emitByteProgress(
        processedBytes: completedEquivalentBytes,
        totalBytes: stage2Total,
        phaseLabel: '処理中',
        detailLabel: displayName,
        maxClamp: 0.985,
      );

      final finalRes = await _ffmpeg.run(
        arguments: FfmpegCommandBuilder.buildFinalConcatCommand(
          concatListPath: finalListPath,
          finalOutputPath: finalTempPath,
          settings: settings,
          dimensions: dimensions,
          dynamicAspectSwitch: useDynamicAspect,
        ),
        onTimeMs: (ms) {
          final ratio = (ms / totalDurationMs).clamp(0.0, 1.0);
          final muxDone = (stage2MuxReserve * 0.85 * ratio).round();
          emitByteProgress(
            processedBytes: completedEquivalentBytes + muxDone,
            totalBytes: stage2Total,
            phaseLabel: '処理中',
            detailLabel: displayName,
            maxClamp: 0.985,
          );
        },
      );

      if (_cancelled || finalRes.cancelled) {
        await logStage('cancelled', 'during final_concat');
        return _cancelledResult(
          audio: (runAudioCodec, runAudioBps, runVideoBps),
          activeEncoder,
          predictedTotalBytes,
          dimensions,
          planTotalNominalMs,
          totalClips,
          stopwatch.elapsedMilliseconds,
        );
      }

      if (!finalRes.success) {
        final errMsg = _compactError(finalRes.outputLog, '最終結合');
        await logStage('failed', errMsg);
        return ExportExecutionResult(
          audioCodec: runAudioCodec,
          audioBitrateBps: runAudioBps,
          videoBitrateBps: runVideoBps,
          status: 'failed',
          encoder: activeEncoder,
          predictedSizeBytes: predictedTotalBytes,
          actualSizeBytes: null,
          dimensions: dimensions,
          totalDurationMs: planTotalNominalMs,
          itemCount: totalClips,
          elapsedMs: stopwatch.elapsedMilliseconds,
          errorMessage: errMsg,
        );
      }

      if (_cancelled) {
        await logStage('cancelled', 'before mediastore_save');
        return _cancelledResult(
          audio: (runAudioCodec, runAudioBps, runVideoBps),
          activeEncoder,
          predictedTotalBytes,
          dimensions,
          planTotalNominalMs,
          totalClips,
          stopwatch.elapsedMilliseconds,
        );
      }

      // Stage 3: Publish to Android Movies/DAYTOOL/ via MediaStore
      await logStage('mediastore_save', 'Movies/DAYTOOL/$displayName');
      final finalSize = await File(finalTempPath).exists()
          ? await File(finalTempPath).length()
          : stage2Total;
      emitByteProgress(
        processedBytes: (finalSize * 0.99).round(),
        totalBytes: finalSize > 0 ? finalSize : 1,
        phaseLabel: '処理中',
        detailLabel: 'Movies/DAYTOOL/$displayName',
        maxClamp: 0.995,
      );

      if (_cancelled) {
        await logStage('cancelled', 'before mediastore_save_call');
        return _cancelledResult(
          audio: (runAudioCodec, runAudioBps, runVideoBps),
          activeEncoder,
          predictedTotalBytes,
          dimensions,
          planTotalNominalMs,
          totalClips,
          stopwatch.elapsedMilliseconds,
        );
      }

      final saved = await _exportService.saveVideoToMediaStore(
        sourcePath: finalTempPath,
        displayName: displayName,
        mimeType: settings.format.mimeType,
      );

      await logStage(
        'completed',
        '${saved.relativePath} (${saved.sizeBytes} bytes)',
      );
      onProgress(
        ExportProgressSnapshot(
          progress: 1.0,
          phaseLabel: '完了',
          detailLabel: saved.relativePath,
          encoder: activeEncoder,
          processedBytes: saved.sizeBytes,
          totalEstimatedBytes: saved.sizeBytes > 0 ? saved.sizeBytes : 1,
          estimatedRemainingSec: 0,
        ),
      );

      return ExportExecutionResult(
        audioCodec: runAudioCodec,
        audioBitrateBps: runAudioBps,
        videoBitrateBps: runVideoBps,
        status: 'success',
        encoder: activeEncoder,
        predictedSizeBytes: predictedTotalBytes,
        actualSizeBytes: saved.sizeBytes,
        dimensions: dimensions,
        totalDurationMs: planTotalNominalMs,
        itemCount: totalClips,
        elapsedMs: stopwatch.elapsedMilliseconds,
        savedVideo: saved,
      );
    } catch (e) {
      await logStage(_cancelled ? 'cancelled' : 'failed', e.toString());
      return ExportExecutionResult(
        audioCodec: runAudioCodec,
        audioBitrateBps: runAudioBps,
        videoBitrateBps: runVideoBps,
        status: _cancelled ? 'cancelled' : 'failed',
        encoder: activeEncoder,
        predictedSizeBytes: predictedTotalBytes,
        actualSizeBytes: null,
        dimensions: dimensions,
        totalDurationMs: planTotalNominalMs,
        itemCount: clips.length,
        elapsedMs: stopwatch.elapsedMilliseconds,
        errorMessage: _cancelled ? null : e.toString(),
      );
    } finally {
      stopwatch.stop();
      _cancelled = false;
      _running = false;
      // 100% guaranteed cleanup of all micro-chunks, batches, concat lists, predecoded PNGs, and temp output
      final dirToClean = workDir;
      if (dirToClean != null) {
        try {
          if (await dirToClean.exists()) {
            await dirToClean.delete(recursive: true);
          }
        } catch (_) {}
      }
    }
  }

  static bool _isMissingAudioStreamError(String outputLog) {
    final lower = outputLog.toLowerCase();
    return lower.contains('matches no streams') ||
        lower.contains("stream specifier ':a'") ||
        lower.contains('stream specifier ":a"') ||
        lower.contains('does not contain any stream');
  }

  static int _maxPredecodeDimension(OutputDimensions dims) {
    final longest = dims.width >= dims.height ? dims.width : dims.height;
    // Keep up to 2x target longest side (capped at 7680 for 8K) for crisp Lanczos downsampling
    return (longest * 2).clamp(1920, 7680);
  }

  static Future<void> _writeConcatList(
    String listPath,
    List<String> paths,
  ) async {
    final buf = StringBuffer();
    for (final filePath in paths) {
      if (filePath.contains('\n') ||
          filePath.contains('\r') ||
          filePath.contains('\x00')) {
        throw const FormatException('Concat input path contains illegal control characters');
      }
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
    int elapsedMs, {
    required (TargetAudioCodec, int, int) audio,
  }) {
    return ExportExecutionResult(
      status: 'cancelled',
      encoder: encoder,
      predictedSizeBytes: predictedBytes,
      actualSizeBytes: null,
      dimensions: dimensions,
      totalDurationMs: totalDurationMs,
      itemCount: itemCount,
      elapsedMs: elapsedMs,
      audioCodec: audio.$1,
      audioBitrateBps: audio.$2,
      videoBitrateBps: audio.$3,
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
