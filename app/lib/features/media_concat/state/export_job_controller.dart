import 'dart:async';

import 'package:drift/drift.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:uuid/uuid.dart';

import '../../../core/config/app_config.dart';
import '../../../core/db/app_database.dart';
import '../../../core/network/sync_service.dart';
import '../../../core/platform/device_spec_channel.dart';
import '../../../core/platform/export_service_channel.dart';
import '../../../core/providers.dart';
import '../../auth/session_store.dart';
import '../../device_info/device_info_screen.dart';
import '../domain/export_preset.dart';
import '../domain/file_size_predictor.dart';
import '../domain/media_clip.dart';
import '../domain/timeline_math.dart';
import '../engine/batch_export_pipeline.dart';
import '../engine/codec_selector.dart';
import 'export_settings_controller.dart';
import 'timeline_controller.dart';

class ExportJobState {
  const ExportJobState({
    this.running = false,
    this.cancelling = false,
    this.minimizedToBackground = false,
    this.progress = 0.0,
    this.processedBytes = 0,
    this.totalEstimatedBytes = 1,
    this.estimatedRemainingSec,
    this.phaseLabel = '処理中',
    this.detailLabel = '',
    this.elapsedSeconds = 0,
    this.encoderLabel = '',
    this.lastResult,
  });

  final bool running;
  final bool cancelling;
  final bool minimizedToBackground;
  final double progress;
  final int processedBytes;
  final int totalEstimatedBytes;
  final int? estimatedRemainingSec;
  final String phaseLabel;
  final String detailLabel;
  final int elapsedSeconds;
  final String encoderLabel;
  final ExportExecutionResult? lastResult;

  /// Percentage derived directly from `processedBytes / totalEstimatedBytes`.
  int get bytePercent {
    final safeProgress = progress.isFinite ? progress.clamp(0.0, 1.0) : 0.0;
    if (totalEstimatedBytes <= 0) {
      final raw = (safeProgress * 100).round().clamp(0, 100);
      return safeProgress < 1.0 && raw >= 100 ? 99 : raw;
    }
    final ratio = (processedBytes / totalEstimatedBytes).clamp(0.0, 1.0);
    final raw = (ratio * 100).round().clamp(0, 100);
    return safeProgress < 1.0 && raw >= 100 ? 99 : raw;
  }

  ExportJobState copyWith({
    bool? running,
    bool? cancelling,
    bool? minimizedToBackground,
    double? progress,
    int? processedBytes,
    int? totalEstimatedBytes,
    int? estimatedRemainingSec,
    bool clearEstimatedRemaining = false,
    String? phaseLabel,
    String? detailLabel,
    int? elapsedSeconds,
    String? encoderLabel,
    ExportExecutionResult? lastResult,
    bool clearLastResult = false,
  }) {
    return ExportJobState(
      running: running ?? this.running,
      cancelling: cancelling ?? this.cancelling,
      minimizedToBackground:
          minimizedToBackground ?? this.minimizedToBackground,
      progress: progress ?? this.progress,
      processedBytes: processedBytes ?? this.processedBytes,
      totalEstimatedBytes: totalEstimatedBytes ?? this.totalEstimatedBytes,
      estimatedRemainingSec: clearEstimatedRemaining
          ? null
          : (estimatedRemainingSec ?? this.estimatedRemainingSec),
      phaseLabel: phaseLabel ?? this.phaseLabel,
      detailLabel: detailLabel ?? this.detailLabel,
      elapsedSeconds: elapsedSeconds ?? this.elapsedSeconds,
      encoderLabel: encoderLabel ?? this.encoderLabel,
      lastResult: clearLastResult ? null : (lastResult ?? this.lastResult),
    );
  }
}

final ffmpegExecutorProvider = Provider<FfmpegExecutor>((ref) {
  return RealFfmpegKitExecutor();
});

class ExportJobController extends Notifier<ExportJobState> {
  BatchExportPipeline? _activePipeline;

  /// Set by [cancelExport]; honoured even when cancel is pressed before the
  /// pipeline exists (permission prompts, metadata probing), which used to be lost.
  bool _cancelRequested = false;
  Timer? _elapsedTimer;
  StreamSubscription<ExportServiceEvent>? _serviceEventSub;
  DateTime? _lastNotifUpdate;

  @override
  ExportJobState build() {
    ref.onDispose(() {
      _cancelRequested = true;
      _elapsedTimer?.cancel();
      _elapsedTimer = null;
      unawaited(_serviceEventSub?.cancel().catchError((_) {}));
      _serviceEventSub = null;
      final pipeline = _activePipeline;
      _activePipeline = null;
      if (pipeline != null) {
        unawaited(pipeline.cancel().catchError((_) {}));
      }
    });
    return const ExportJobState();
  }

  void minimizeToBackground() {
    if (!state.running) return;
    state = state.copyWith(minimizedToBackground: true);
  }

  void restoreOverlay() {
    if (!state.running) return;
    state = state.copyWith(minimizedToBackground: false);
  }

  Future<ExportExecutionResult?> startExport({
    List<MediaClip>? subsetClips,
    String? overrideFilenamePattern,
  }) async {
    if (state.running) return null;
    _cancelRequested = false;
    _lastNotifUpdate = null;

    final timelineCtrl = ref.read(timelineControllerProvider.notifier);
    final initialClips =
        subsetClips ?? ref.read(timelineControllerProvider).clips;
    if (initialClips.isEmpty) return null;

    final settings = ref.read(exportSettingsControllerProvider);
    final exportService = ref.read(exportServiceChannelProvider);
    final mediaPicker = ref.read(mediaPickerChannelProvider);
    final ffmpeg = ref.read(ffmpegExecutorProvider);
    final diagnostics = ref.read(diagnosticsChannelProvider);
    final calibration = ref.read(sizeCalibrationProfileProvider);
    final db = ref.read(appDatabaseProvider);
    final sessionStore = ref.read(sessionStoreProvider);
    final syncService = ref.read(syncServiceProvider);

    final startedAtMs = DateTime.now().millisecondsSinceEpoch;
    final initialDims = settings.resolveDimensionsForClips(initialClips);

    // Marked running before the first await: until then a double tap on 書き出し
    // passed the `state.running` check twice and started two exports at once.
    final int initialPredBytes;
    if (subsetClips == null) {
      initialPredBytes = ref.read(predictedFileSizeProvider).totalBytes;
    } else {
      final subsetPlan = TimelineMath.buildPlan(
        clips: initialClips,
        fps: settings.fps,
      );
      initialPredBytes = FileSizePredictor.predictDetailed(
        settings: settings,
        dimensions: initialDims,
        clips: initialClips,
        totalDurationSec: subsetPlan.totalExactDurationSec,
        totalFrames: subsetPlan.totalFrames,
        encoder: ref.read(activePredictedEncoderProvider),
        calibration: calibration,
      ).totalBytes;
    }

    state = ExportJobState(
      running: true,
      minimizedToBackground: false,
      progress: 0.0,
      processedBytes: 0,
      totalEstimatedBytes: initialPredBytes > 0 ? initialPredBytes : 1,
      estimatedRemainingSec: null,
      phaseLabel: '処理中',
      detailLabel: '',
      elapsedSeconds: 0,
      encoderLabel: '',
    );

    Future<void> safeStage(String stage, [String detail = '']) async {
      try {
        await diagnostics.recordExportStage(stage, detail);
      } catch (_) {}
    }

    Future<ExportExecutionResult> finishPrePipelineCancelled(
      String stageDetail, {
      List<MediaClip>? clips,
      OutputDimensions? dims,
    }) async {
      final activeClips = clips ?? initialClips;
      final activeDims = dims ?? initialDims;
      final cancelledAtMs = DateTime.now().millisecondsSinceEpoch;
      final elapsed =
          cancelledAtMs >= startedAtMs ? cancelledAtMs - startedAtMs : 0;
      await safeStage('cancelled', stageDetail);
      final cancelled = ExportExecutionResult(
        status: 'cancelled',
        encoder: CodecSelector.softwareFallbackFor(settings.format),
        predictedSizeBytes: initialPredBytes,
        actualSizeBytes: null,
        dimensions: activeDims,
        totalDurationMs: activeClips.fold<int>(
          0,
          (acc, c) => acc + c.effectiveDurationMs,
        ),
        itemCount: activeClips.length,
        elapsedMs: elapsed,
      );
      await _recordLog(
        db: db,
        sessionStore: sessionStore,
        sync: syncService,
        result: cancelled,
        settings: settings,
        startedAtMs: startedAtMs,
        finishedAtMs: cancelledAtMs,
      );
      if (ref.mounted) {
        state = state.copyWith(
          running: false,
          cancelling: false,
          minimizedToBackground: false,
          lastResult: cancelled,
        );
        ref.invalidate(diagnosticsReportProvider);
      }
      return cancelled;
    }

    var fgsActive = false;

    try {
      try {
        await diagnostics.resetExportStageLog(
          'build=${AppConfig.buildCommitSha}, items=${initialClips.length}, '
          'format=${settings.format.id}, dims=${initialDims.width}x${initialDims.height}, '
          'fps=${settings.fps}, preferHw=${settings.preferHardwareEncoder}',
        );
      } catch (_) {}

      if (_cancelRequested) {
        return await finishPrePipelineCancelled('before notif_permission');
      }

      await safeStage('notif_permission', 'requesting');
      final notifGranted = await exportService.requestNotificationPermission();
      await safeStage('notif_permission', 'granted=$notifGranted');
      if (_cancelRequested) {
        return await finishPrePipelineCancelled('after notif_permission');
      }

      // API 24-28: the public Movies folder needs WRITE_EXTERNAL_STORAGE. Ask now so a
      // denial does not throw away a finished encode at the very last step.
      final canSave = await exportService.ensureLegacyWritePermission();
      await safeStage('storage_permission', 'granted=$canSave');
      if (_cancelRequested) {
        return await finishPrePipelineCancelled('after storage_permission');
      }
      if (!canSave) {
        final deniedAtMs = DateTime.now().millisecondsSinceEpoch;
        final denied = ExportExecutionResult(
          status: 'failed',
          encoder: CodecSelector.softwareFallbackFor(settings.format),
          predictedSizeBytes: initialPredBytes,
          actualSizeBytes: null,
          dimensions: initialDims,
          totalDurationMs: initialClips.fold<int>(0, (acc, c) => acc + c.effectiveDurationMs),
          itemCount: initialClips.length,
          elapsedMs: deniedAtMs >= startedAtMs ? deniedAtMs - startedAtMs : 0,
          errorMessage: 'ムービーへの保存が許可されていません（設定 → アプリ → DAYTOOL → 権限 → ストレージ）',
        );
        await _recordLog(
          db: db,
          sessionStore: sessionStore,
          sync: syncService,
          result: denied,
          settings: settings,
          startedAtMs: startedAtMs,
          finishedAtMs: deniedAtMs,
        );
        if (ref.mounted) {
          state = state.copyWith(
            running: false,
            cancelling: false,
            minimizedToBackground: false,
            lastResult: denied,
          );
        }
        return denied;
      }

      await Future<void>.delayed(const Duration(milliseconds: 120));
      if (_cancelRequested) {
        return await finishPrePipelineCancelled('before fgs_start');
      }

      await safeStage('fgs_start', 'requesting');
      fgsActive = await exportService.startForegroundExport(
        title: 'DAYTOOL 処理中',
        subtitle: '処理中',
        progress: 0,
        elapsedSec: 0,
      );
      await safeStage(
        'fgs_start',
        fgsActive ? 'started' : 'fallback_foreground_only',
      );
      if (_cancelRequested) {
        return await finishPrePipelineCancelled('after fgs_start');
      }

      _elapsedTimer?.cancel();
      _elapsedTimer = Timer.periodic(const Duration(seconds: 1), (_) {
        if (!ref.mounted || !state.running) return;
        final nextSec = state.elapsedSeconds + 1;
        state = state.copyWith(elapsedSeconds: nextSec);
        if (fgsActive) {
          unawaited(
            exportService
                .updateForegroundExport(
                  title: 'DAYTOOL 処理中',
                  subtitle: _formatEtaSubtitle(state.estimatedRemainingSec),
                  progress: state.bytePercent,
                  elapsedSec: nextSec,
                )
                .catchError((_) {}),
          );
        }
      });

      final pipeline = BatchExportPipeline(
        ffmpegExecutor: ffmpeg,
        mediaPickerChannel: mediaPicker,
        exportServiceChannel: exportService,
      );
      _activePipeline = pipeline;
      if (_cancelRequested) {
        await pipeline.cancel();
        return await finishPrePipelineCancelled('before probe_clips');
      }

      await _serviceEventSub?.cancel();
      _serviceEventSub = exportService.events.listen((event) {
        if (!ref.mounted) return;
        if (event.type == ExportServiceEventType.cancelRequested ||
            event.type == ExportServiceEventType.fgsTimeout) {
          unawaited(cancelExport());
        }
      }, onError: (_) {});

      await safeStage('probe_clips', 'checking ${initialClips.length} clips');
      final clips = await timelineCtrl.probeAllUnprobedBeforeExport(
        targetClips: initialClips,
        isCancelled: () => _cancelRequested,
      );
      if (_cancelRequested) {
        return await finishPrePipelineCancelled('after probe_clips', clips: clips);
      }

      await safeStage('device_spec', 'reading');
      DeviceSpec? spec;
      if (ref.mounted) {
        try {
          spec = await ref.read(deviceSpecProvider.future);
        } catch (_) {
          spec = null;
        }
      }
      if (_cancelRequested) {
        return await finishPrePipelineCancelled('after device_spec', clips: clips);
      }

      final effectiveFps = settings.resolveFpsRange(deviceSpec: spec).clampFps(settings.fps);
      final effectiveSettings = effectiveFps == settings.fps
          ? settings
          : settings.copyWith(fps: effectiveFps);
      final codecCap = spec?.capabilityFor(effectiveSettings.format.videoCodec);
      final wAlign =
          (codecCap != null && codecCap.widthAlignment >= 2 && codecCap.widthAlignment <= 16)
              ? codecCap.widthAlignment
              : 2;
      final hAlign =
          (codecCap != null && codecCap.heightAlignment >= 2 && codecCap.heightAlignment <= 16)
              ? codecCap.heightAlignment
              : 2;
      final rawAlign = wAlign >= hAlign ? wAlign : hAlign;
      final align = rawAlign.isOdd ? rawAlign * 2 : rawAlign;
      final dims = effectiveSettings.resolveDimensionsForClips(clips, alignment: align);

      // Recompute calibration against the resolved DeviceSpec & encoder instead of stale cold-start SW profile.
      var effectiveCalibration = calibration;
      try {
        final resolvedEncoder = CodecSelector.select(
          format: effectiveSettings.format,
          dimensions: dims,
          fps: effectiveSettings.fps,
          videoBitrateBps: effectiveSettings.effectiveVideoBitrateBps(dims),
          deviceSpec: spec,
          forceSoftware: !effectiveSettings.preferHardwareEncoder,
          resolutionId: effectiveSettings.resolutionPreset.id,
        );
        final logs = await db.getExportLogs();
        effectiveCalibration = SizeCalibrationProfile.fromLogs(
          logs: logs,
          encoderBackend: resolvedEncoder.backend.id,
          videoCodec: effectiveSettings.format.videoCodec,
          container: effectiveSettings.format.container,
          audioCodecId: effectiveSettings.effectiveAudioCodec.id,
          defaultAudioCodecId: effectiveSettings.format.defaultAudioCodec.id,
        );
      } catch (_) {}

      final result = await pipeline.execute(
        clips: clips,
        settings: effectiveSettings,
        dimensions: dims,
        deviceSpec: spec,
        overrideFilenamePattern: overrideFilenamePattern,
        calibration: effectiveCalibration,
        onStage: (stage, detail) => safeStage(stage, detail),
        onProgress: (snap) {
          if (!ref.mounted) return;
          state = state.copyWith(
            progress: snap.progress,
            processedBytes: snap.processedBytes,
            totalEstimatedBytes: snap.totalEstimatedBytes,
            estimatedRemainingSec: snap.estimatedRemainingSec,
            clearEstimatedRemaining: snap.estimatedRemainingSec == null,
            phaseLabel: '処理中',
            detailLabel: snap.detailLabel,
            encoderLabel:
                '${snap.encoder.backend.label} (${snap.encoder.ffmpegEncoderName})',
          );

          if (fgsActive) {
            final now = DateTime.now();
            final elapsed = _lastNotifUpdate == null
                ? null
                : now.difference(_lastNotifUpdate!);
            if (elapsed == null ||
                elapsed.isNegative ||
                elapsed >= const Duration(milliseconds: 500)) {
              _lastNotifUpdate = now;
              unawaited(
                exportService
                    .updateForegroundExport(
                      title: 'DAYTOOL 処理中',
                      subtitle: _formatEtaSubtitle(snap.estimatedRemainingSec),
                      progress: state.bytePercent,
                      elapsedSec: state.elapsedSeconds,
                    )
                    .catchError((_) {}),
              );
            }
          }
        },
      );

      final finishedAtMs = DateTime.now().millisecondsSinceEpoch;
      await _recordLog(
        db: db,
        sessionStore: sessionStore,
        sync: syncService,
        result: result,
        settings: effectiveSettings,
        startedAtMs: startedAtMs,
        finishedAtMs: finishedAtMs,
      );

      try {
        if (result.status == 'success' && result.savedVideo != null) {
          await exportService.notifyExportFinished(
            title: 'DAYTOOL 書き出し完了',
            body: result.savedVideo!.relativePath,
          );
        } else if (result.status == 'failed') {
          await exportService.notifyExportFinished(
            title: 'DAYTOOL 書き出しエラー',
            body: result.errorMessage ?? '処理に失敗しました',
          );
        }
      } catch (_) {}

      if (ref.mounted) {
        final doneBytes = result.actualSizeBytes ?? state.totalEstimatedBytes;
        state = state.copyWith(
          running: false,
          cancelling: false,
          minimizedToBackground: false,
          progress: result.status == 'success' ? 1.0 : state.progress,
          processedBytes:
              result.status == 'success' ? doneBytes : state.processedBytes,
          totalEstimatedBytes: result.status == 'success'
              ? (doneBytes > 0 ? doneBytes : 1)
              : state.totalEstimatedBytes,
          estimatedRemainingSec: 0,
          lastResult: result,
        );
        ref.invalidate(diagnosticsReportProvider);
      }
      return result;
    } catch (e, st) {
      await safeStage('unexpected_error', e.toString());
      try {
        await diagnostics.recordDartFatal(
          source: 'ExportJobController.startExport',
          error: e.toString(),
          stack: st.toString(),
        );
      } catch (_) {}

      final finishedAtMs = DateTime.now().millisecondsSinceEpoch;
      final totalMs = initialClips.fold<int>(
        0,
        (acc, c) => acc + c.effectiveDurationMs,
      );
      final fallbackResult = ExportExecutionResult(
        status: 'failed',
        encoder: CodecSelector.softwareFallbackFor(settings.format),
        predictedSizeBytes: initialPredBytes,
        actualSizeBytes: null,
        dimensions: initialDims,
        totalDurationMs: totalMs,
        itemCount: initialClips.length,
        elapsedMs: finishedAtMs >= startedAtMs ? finishedAtMs - startedAtMs : 0,
        errorMessage: e.toString(),
      );
      await _recordLog(
        db: db,
        sessionStore: sessionStore,
        sync: syncService,
        result: fallbackResult,
        settings: settings,
        startedAtMs: startedAtMs,
        finishedAtMs: finishedAtMs,
      );

      if (ref.mounted) {
        state = state.copyWith(
          running: false,
          cancelling: false,
          minimizedToBackground: false,
          lastResult: fallbackResult,
        );
        ref.invalidate(diagnosticsReportProvider);
      }
      return fallbackResult;
    } finally {
      _elapsedTimer?.cancel();
      _elapsedTimer = null;
      try {
        await _serviceEventSub?.cancel();
      } catch (_) {}
      _serviceEventSub = null;
      _activePipeline = null;
      try {
        await exportService.stopForegroundExport();
      } catch (_) {}
      if (ref.mounted && state.running) {
        state = state.copyWith(
          running: false,
          cancelling: false,
          minimizedToBackground: false,
        );
      }
    }
  }

  static String _formatEtaSubtitle(int? remainingSec) {
    if (remainingSec == null) return '処理中';
    if (remainingSec <= 0 || remainingSec < 60) return 'あと1分未満';
    final mins = (remainingSec / 60).ceil();
    return 'あと約$mins分';
  }

  Future<void> cancelExport() async {
    if (!ref.mounted || !state.running || state.cancelling) return;
    _cancelRequested = true;
    state = state.copyWith(cancelling: true, phaseLabel: '処理中');
    try {
      await _activePipeline?.cancel();
    } catch (_) {}
  }

  void clearLastResult() {
    if (!ref.mounted) return;
    state = state.copyWith(clearLastResult: true);
  }

  /// Records the export using the settings snapshot the job actually ran with
  /// (the user may change the panel while a background export is running).
  Future<void> _recordLog({
    required AppDatabase db,
    required SessionStore sessionStore,
    required SyncService sync,
    required ExportExecutionResult result,
    required ExportSettings settings,
    required int startedAtMs,
    required int finishedAtMs,
  }) async {
    try {
      final deviceId = await sessionStore.getOrCreateDeviceId();
      final audioCodec = result.audioCodec ?? settings.effectiveAudioCodec;

      await db.insertExportLog(
        ExportLogsTableCompanion.insert(
          id: const Uuid().v4(),
          deviceId: deviceId,
          startedAt: startedAtMs,
          finishedAt: finishedAtMs,
          elapsedMs: result.elapsedMs,
          itemCount: result.itemCount,
          totalDurationMs: result.totalDurationMs,
          aspectRatioLabel: settings.aspectRatioLabel,
          width: result.dimensions.width,
          height: result.dimensions.height,
          fps: settings.fps,
          fitMode: settings.fitMode.id,
          container: settings.format.container,
          videoCodec: settings.format.videoCodec,
          encoderBackend: result.encoder.backend.id,
          encoderName: result.encoder.ffmpegEncoderName,
          videoBitrateBps:
              result.videoBitrateBps ??
              settings.effectiveVideoBitrateBps(result.dimensions),
          audioBitrateBps:
              result.audioBitrateBps ??
              settings.effectiveAudioBitrateBps(result.dimensions),
          audioCodec: Value(audioCodec.id),
          predictedSizeBytes: result.predictedSizeBytes,
          actualSizeBytes: Value(result.actualSizeBytes),
          status: result.status,
          errorMessage: Value(result.errorMessage),
          outputDisplayName: Value(result.savedVideo?.displayName),
          createdAt: finishedAtMs,
          updatedAt: finishedAtMs,
        ),
      );

      await sync.refreshPendingCount();
      unawaited(sync.syncIfPossible(force: false).catchError((_) => false));
    } catch (_) {}
  }
}

final exportJobControllerProvider =
    NotifierProvider<ExportJobController, ExportJobState>(
      ExportJobController.new,
    );
