import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/providers.dart';
import '../../device_info/device_info_screen.dart';
import '../../export_logs/export_logs_screen.dart';
import '../domain/export_preset.dart';
import '../domain/file_size_predictor.dart';
import '../domain/timeline_math.dart';
import '../engine/codec_selector.dart';
import 'timeline_controller.dart';

class ExportSettingsController extends Notifier<ExportSettings> {
  static const _settingKey = 'concat.export_settings';

  @override
  ExportSettings build() {
    // Forced defaults on fresh session: H.264 (MP4), Auto aspect ratio, FHD (1080p)
    return ExportSettings.forcedDefaults();
  }

  /// Resets to forced defaults (H.264 MP4 + Aspect Ratio Auto + FHD) on fresh open.
  void resetToForcedDefaults() {
    state = ExportSettings.forcedDefaults();
  }

  /// Restores settings embedded inside an auto-saved draft.
  void applyRestoredSettings(ExportSettings restored) {
    final spec = ref.read(deviceSpecProvider).asData?.value;
    final range = restored.resolveFpsRange(deviceSpec: spec);
    state = restored.copyWith(fps: range.clampFps(restored.fps));
  }

  void setAspectRatio(AspectRatioPreset preset) {
    state = state.copyWith(aspectRatioPreset: preset);
    _persist();
  }

  void setCustomAspectRatio(int w, int h) {
    state = state.copyWith(
      aspectRatioPreset: AspectRatioPreset.custom,
      customAspectW: w.clamp(1, 99),
      customAspectH: h.clamp(1, 99),
    );
    _persist();
  }

  void setResolution(ResolutionPreset preset) {
    final next = state.copyWith(resolutionPreset: preset);
    final spec = ref.read(deviceSpecProvider).asData?.value;
    final range = next.resolveFpsRange(deviceSpec: spec);
    state = next.copyWith(fps: range.clampFps(next.fps));
    _persist();
  }

  void setFps(int fps) {
    final spec = ref.read(deviceSpecProvider).asData?.value;
    final range = state.resolveFpsRange(deviceSpec: spec);
    state = state.copyWith(fps: range.clampFps(fps));
    _persist();
  }

  void setFitMode(FitMode mode) {
    state = state.copyWith(fitMode: mode);
    _persist();
  }

  void setFormat(ExportFormat format) {
    final nextBitrate = format.isProRes
        ? state.videoBitrateBps
        : format.defaultBitrateBps;
    final next = state.copyWith(
      format: format,
      videoBitrateBps: nextBitrate,
    );
    final spec = ref.read(deviceSpecProvider).asData?.value;
    final range = next.resolveFpsRange(deviceSpec: spec);
    state = next.copyWith(fps: range.clampFps(next.fps));
    _persist();
  }

  void setVideoBitrateBps(int bps) {
    final clamped = bps.clamp(
      ExportSettings.minBitrateBps,
      state.format.maxSwBitrateBps,
    );
    state = state.copyWith(videoBitrateBps: clamped);
    _persist();
  }

  void setProResProfile(ProResProfile profile) {
    state = state.copyWith(proResProfile: profile);
    _persist();
  }

  void setPreferHardwareEncoder(bool preferHardwareEncoder) {
    final next = state.copyWith(preferHardwareEncoder: preferHardwareEncoder);
    final spec = ref.read(deviceSpecProvider).asData?.value;
    final range = next.resolveFpsRange(deviceSpec: spec);
    state = next.copyWith(fps: range.clampFps(next.fps));
    _persist();
  }

  void setOutputFilenamePattern(String pattern) {
    state = state.copyWith(outputFilenamePattern: pattern);
    _persist();
  }

  void setAutoDynamicAspectSwitch(bool enabled) {
    state = state.copyWith(autoDynamicAspectSwitch: enabled);
    _persist();
  }

  void _persist() {
    unawaited(() async {
      try {
        final db = ref.read(appDatabaseProvider);
        await db.upsertLocalSetting(_settingKey, jsonEncode(state.toJson()));
        await ref.read(syncServiceProvider).refreshPendingCount();
        unawaited(ref.read(syncServiceProvider).syncIfPossible(force: false));
      } catch (_) {}
    }());
  }
}

final exportSettingsControllerProvider =
    NotifierProvider<ExportSettingsController, ExportSettings>(
  ExportSettingsController.new,
);

/// Dynamic min..max FPS range supported by the currently selected codec, resolution, and HW/SW mode.
final codecFpsRangeProvider = Provider<CodecFpsRange>((ref) {
  final settings = ref.watch(exportSettingsControllerProvider);
  final spec = ref.watch(deviceSpecProvider).asData?.value;
  return settings.resolveFpsRange(deviceSpec: spec);
});

/// Resolved even-aligned output W×H taking all clips (hybrid Auto envelope) & codec alignment into account.
final resolvedOutputDimensionsProvider = Provider<OutputDimensions>((ref) {
  final settings = ref.watch(exportSettingsControllerProvider);
  final clips = ref.watch(timelineControllerProvider.select((s) => s.clips));
  final spec = ref.watch(deviceSpecProvider).asData?.value;
  final codecCap = spec?.capabilityFor(settings.format.videoCodec);
  final align = (codecCap != null && codecCap.widthAlignment >= 2)
      ? (codecCap.widthAlignment <= 16 ? codecCap.widthAlignment : 2)
      : 2;

  return settings.resolveDimensionsForClips(clips, alignment: align);
});

/// Exact cumulative-boundary timeline plan (frames & 48kHz audio samples).
final timelinePlanProvider = Provider<TimelinePlan>((ref) {
  final clips = ref.watch(timelineControllerProvider.select((s) => s.clips));
  final fps = ref.watch(exportSettingsControllerProvider.select((s) => s.fps));
  return TimelineMath.buildPlan(clips: clips, fps: fps);
});

/// Active encoder prediction (HW MediaCodec vs SW Full GPL) for live UI & accurate size modeling.
final activePredictedEncoderProvider = Provider<SelectedEncoder>((ref) {
  final settings = ref.watch(exportSettingsControllerProvider);
  final dims = ref.watch(resolvedOutputDimensionsProvider);
  final spec = ref.watch(deviceSpecProvider).asData?.value;
  return CodecSelector.select(
    format: settings.format,
    dimensions: dims,
    fps: settings.fps,
    videoBitrateBps: settings.effectiveVideoBitrateBps(dims),
    deviceSpec: spec,
    forceSoftware: !settings.preferHardwareEncoder,
  );
});

/// On-device empirical EWMA size calibration profile learned from local ExportLogsTable.
final sizeCalibrationProfileProvider = Provider<SizeCalibrationProfile>((ref) {
  final settings = ref.watch(exportSettingsControllerProvider);
  final encoder = ref.watch(activePredictedEncoderProvider);
  final logs = ref.watch(exportLogsStreamProvider).asData?.value ?? const [];
  return SizeCalibrationProfile.fromLogs(
    logs: logs,
    encoderBackend: encoder.backend.id,
    videoCodec: settings.format.videoCodec,
    container: settings.format.container,
  );
});

/// 2-tier real-time predicted output file size (physics/codec model + on-device EWMA calibration).
final predictedFileSizeProvider = Provider<PredictedFileSize>((ref) {
  final settings = ref.watch(exportSettingsControllerProvider);
  final dims = ref.watch(resolvedOutputDimensionsProvider);
  final clips = ref.watch(timelineControllerProvider.select((s) => s.clips));
  final plan = ref.watch(timelinePlanProvider);
  final encoder = ref.watch(activePredictedEncoderProvider);
  final calibration = ref.watch(sizeCalibrationProfileProvider);

  return FileSizePredictor.predictDetailed(
    settings: settings,
    dimensions: dims,
    clips: clips,
    totalDurationSec: plan.totalExactDurationSec,
    totalFrames: plan.totalFrames,
    encoder: encoder,
    calibration: calibration,
  );
});
