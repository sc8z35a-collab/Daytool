import 'dart:async';

import 'package:drift/drift.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:uuid/uuid.dart';

import '../../../core/db/app_database.dart';
import '../../../core/platform/device_spec_channel.dart';
import '../../../core/platform/export_service_channel.dart';
import '../../../core/providers.dart';
import '../../device_info/device_info_screen.dart';
import '../engine/batch_export_pipeline.dart';
import 'export_settings_controller.dart';
import 'timeline_controller.dart';

class ExportJobState {
  const ExportJobState({
    this.running = false,
    this.cancelling = false,
    this.progress = 0.0,
    this.phaseLabel = '',
    this.detailLabel = '',
    this.elapsedSeconds = 0,
    this.encoderLabel = '',
    this.lastResult,
  });

  final bool running;
  final bool cancelling;
  final double progress;
  final String phaseLabel;
  final String detailLabel;
  final int elapsedSeconds;
  final String encoderLabel;
  final ExportExecutionResult? lastResult;

  ExportJobState copyWith({
    bool? running,
    bool? cancelling,
    double? progress,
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
      progress: progress ?? this.progress,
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
  Timer? _elapsedTimer;
  StreamSubscription<ExportServiceEvent>? _serviceEventSub;
  DateTime? _lastNotifUpdate;

  @override
  ExportJobState build() {
    ref.onDispose(() {
      _elapsedTimer?.cancel();
      _serviceEventSub?.cancel();
    });
    return const ExportJobState();
  }

  Future<ExportExecutionResult?> startExport() async {
    if (state.running) return null;

    final timelineCtrl = ref.read(timelineControllerProvider.notifier);
    final initialClips = ref.read(timelineControllerProvider).clips;
    if (initialClips.isEmpty) return null;

    final settings = ref.read(exportSettingsControllerProvider);
    final exportService = ref.read(exportServiceChannelProvider);
    final mediaPicker = ref.read(mediaPickerChannelProvider);
    final ffmpeg = ref.read(ffmpegExecutorProvider);

    final startedAtMs = DateTime.now().millisecondsSinceEpoch;
    await exportService.requestNotificationPermission();

    state = const ExportJobState(
      running: true,
      progress: 0.0,
      phaseLabel: '素材メタデータを確認中...',
      detailLabel: '',
      elapsedSeconds: 0,
      encoderLabel: '',
    );

    await exportService.startForegroundExport(
      title: 'DAYTOOL 書き出し中',
      subtitle: '準備中...',
      progress: 0,
      elapsedSec: 0,
    );

    _elapsedTimer?.cancel();
    _elapsedTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (!state.running) return;
      final nextSec = state.elapsedSeconds + 1;
      state = state.copyWith(elapsedSeconds: nextSec);
      unawaited(
        exportService.updateForegroundExport(
          title: 'DAYTOOL 書き出し中',
          subtitle: state.phaseLabel,
          progress: (state.progress * 100).round(),
          elapsedSec: nextSec,
        ),
      );
    });

    final pipeline = BatchExportPipeline(
      ffmpegExecutor: ffmpeg,
      mediaPickerChannel: mediaPicker,
      exportServiceChannel: exportService,
    );
    _activePipeline = pipeline;

    await _serviceEventSub?.cancel();
    _serviceEventSub = exportService.events.listen((event) {
      if (event.type == ExportServiceEventType.cancelRequested ||
          event.type == ExportServiceEventType.fgsTimeout) {
        unawaited(cancelExport());
      }
    });

    try {
      // Ensure every unprobed clip (e.g. from bulk folder scan) has exact duration/rotation/HDR flags
      final clips = await timelineCtrl.probeAllUnprobedBeforeExport(
        onProgress: (done, total) {
          state = state.copyWith(
            phaseLabel: '素材解析中 ($done/$total)',
          );
        },
      );

      DeviceSpec? spec;
      try {
        spec = await ref.read(deviceSpecProvider.future);
      } catch (_) {
        spec = null;
      }
      final dims = ref.read(resolvedOutputDimensionsProvider);

      final result = await pipeline.execute(
        clips: clips,
        settings: settings,
        dimensions: dims,
        deviceSpec: spec,
        onProgress: (snap) {
          state = state.copyWith(
            progress: snap.progress,
            phaseLabel: snap.phaseLabel,
            detailLabel: snap.detailLabel,
            encoderLabel:
                '${snap.encoder.backend.label} (${snap.encoder.ffmpegEncoderName})',
          );

          final now = DateTime.now();
          if (_lastNotifUpdate == null ||
              now.difference(_lastNotifUpdate!) >= const Duration(milliseconds: 500)) {
            _lastNotifUpdate = now;
            unawaited(
              exportService.updateForegroundExport(
                title: 'DAYTOOL 書き出し中',
                subtitle: snap.phaseLabel,
                progress: (snap.progress * 100).round(),
                elapsedSec: state.elapsedSeconds,
              ),
            );
          }
        },
      );

      final finishedAtMs = DateTime.now().millisecondsSinceEpoch;

      // Immediately persist export log locally (offline-first) and trigger background sync if online
      await _recordLog(
        result: result,
        startedAtMs: startedAtMs,
        finishedAtMs: finishedAtMs,
      );

      state = state.copyWith(
        running: false,
        cancelling: false,
        progress: result.status == 'success' ? 1.0 : state.progress,
        lastResult: result,
      );
      return result;
    } finally {
      _elapsedTimer?.cancel();
      _elapsedTimer = null;
      await _serviceEventSub?.cancel();
      _serviceEventSub = null;
      _activePipeline = null;
      await exportService.stopForegroundExport();
    }
  }

  Future<void> cancelExport() async {
    if (!state.running || state.cancelling) return;
    state = state.copyWith(cancelling: true, phaseLabel: 'キャンセル中...');
    await _activePipeline?.cancel();
  }

  void clearLastResult() {
    state = state.copyWith(clearLastResult: true);
  }

  Future<void> _recordLog({
    required ExportExecutionResult result,
    required int startedAtMs,
    required int finishedAtMs,
  }) async {
    try {
      final db = ref.read(appDatabaseProvider);
      final sessionStore = ref.read(sessionStoreProvider);
      final settings = ref.read(exportSettingsControllerProvider);
      final deviceId = await sessionStore.getOrCreateDeviceId();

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
          videoBitrateBps: settings.effectiveVideoBitrateBps(result.dimensions),
          audioBitrateBps: settings.effectiveAudioBitrateBps(result.dimensions),
          predictedSizeBytes: result.predictedSizeBytes,
          actualSizeBytes: Value(result.actualSizeBytes),
          status: result.status,
          errorMessage: Value(result.errorMessage),
          outputDisplayName: Value(result.savedVideo?.displayName),
          createdAt: finishedAtMs,
          updatedAt: finishedAtMs,
        ),
      );

      final sync = ref.read(syncServiceProvider);
      await sync.refreshPendingCount();
      unawaited(sync.syncIfPossible(force: false));
    } catch (_) {}
  }
}

final exportJobControllerProvider =
    NotifierProvider<ExportJobController, ExportJobState>(
  ExportJobController.new,
);
