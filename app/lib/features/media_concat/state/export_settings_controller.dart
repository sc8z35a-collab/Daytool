import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/platform/device_spec_channel.dart';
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
  static const _persistDebounce = Duration(milliseconds: 600);

  Timer? _persistTimer;
  bool _filenameTouched = false;

  @override
  ExportSettings build() {
    ref.onDispose(() => _persistTimer?.cancel());
    ref.listen<AsyncValue<DeviceSpec>>(deviceSpecProvider, (_, next) {
      final spec = next.asData?.value;
      if (spec == null || !ref.mounted) return;
      final range = state.resolveFpsRange(deviceSpec: spec);
      final clamped = range.clampFps(state.fps);
      if (clamped != state.fps) {
        state = state.copyWith(fps: clamped);
      }
    });
    // The user's filename pattern survives app restarts (everything else starts fresh).
    Future.microtask(_restorePersistedFilenamePattern);
    // Forced defaults on fresh session: H.264 (MP4), Auto aspect ratio, FHD (1080p)
    return ExportSettings.forcedDefaults();
  }

  Future<void> _restorePersistedFilenamePattern() async {
    if (!ref.mounted) return;
    try {
      final db = ref.read(appDatabaseProvider);
      final row = await db.getSetting(_settingKey);
      if (!ref.mounted || row == null || _filenameTouched) return;
      final saved = ExportSettings.fromJson(
        jsonDecode(row.settingValue) as Map<String, dynamic>,
      ).outputFilenamePattern;
      if (saved.trim().isEmpty || saved == state.outputFilenamePattern) return;
      state = state.copyWith(outputFilenamePattern: saved);
    } catch (_) {
      // Missing / corrupt persisted settings: keep defaults.
    }
  }

  /// Resets to forced defaults (H.264 MP4 + Aspect Ratio Auto + FHD) on fresh open.
  /// The customised output filename pattern is kept across sessions.
  void resetToForcedDefaults() {
    state = ExportSettings.forcedDefaults().copyWith(
      outputFilenamePattern: state.outputFilenamePattern,
    );
  }

  /// Restores settings embedded inside an auto-saved draft.
  void applyRestoredSettings(ExportSettings restored) {
    _filenameTouched = true;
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
    final audioPref = state.audioCodecPreference;
    final next = state.copyWith(
      format: format,
      videoBitrateBps: nextBitrate,
      autoDynamicAspectSwitch: format.supportsDynamicAspectSwitch
          ? state.autoDynamicAspectSwitch
          : false,
      // Keep the chosen audio codec only when the new container can carry it.
      clearAudioCodecPreference:
          audioPref != null && !format.supportedAudioCodecs.contains(audioPref),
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
    _filenameTouched = true;
    state = state.copyWith(
      outputFilenamePattern: ExportSettings.clampFilenamePattern(pattern),
    );
    _persist();
  }

  /// Selects the audio codec; ignored when the current container cannot carry it.
  void setAudioCodec(TargetAudioCodec codec) {
    if (!state.format.supportedAudioCodecs.contains(codec)) return;
    state = state.copyWith(audioCodecPreference: codec);
    _persist();
  }

  /// Sets the audio bitrate in kbps, or `null` for automatic selection.
  void setAudioBitrateKbps(int? kbps) {
    state = kbps == null
        ? state.copyWith(clearAudioBitrate: true)
        : state.copyWith(
            audioBitrateKbps: kbps.clamp(
              ExportSettings.minAudioBitrateKbps,
              ExportSettings.maxAudioBitrateKbps,
            ),
          );
    _persist();
  }

  void setAutoDynamicAspectSwitch(bool enabled) {
    state = state.copyWith(autoDynamicAspectSwitch: enabled);
    _persist();
  }

  /// Debounced persistence: slider drags and typing would otherwise write the DB
  /// and kick a sync attempt on every single change event.
  void _persist() {
    _persistTimer?.cancel();
    _persistTimer = Timer(_persistDebounce, () => unawaited(_flushPersist()));
  }

  Future<void> _flushPersist() async {
    if (!ref.mounted) return;
    try {
      final db = ref.read(appDatabaseProvider);
      final sync = ref.read(syncServiceProvider);
      final encoded = jsonEncode(state.toJson());
      await db.upsertLocalSetting(_settingKey, encoded);
      await sync.refreshPendingCount();
      unawaited(sync.syncIfPossible(force: false).catchError((_) => false));
    } catch (_) {}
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
  final wAlign =
      (codecCap != null && codecCap.widthAlignment >= 2 && codecCap.widthAlignment <= 16)
          ? codecCap.widthAlignment
          : 2;
  final hAlign =
      (codecCap != null && codecCap.heightAlignment >= 2 && codecCap.heightAlignment <= 16)
          ? codecCap.heightAlignment
          : 2;
  final align = wAlign >= hAlign ? wAlign : hAlign;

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
    resolutionId: settings.resolutionPreset.id,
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
    audioCodecId: settings.effectiveAudioCodec.id,
    defaultAudioCodecId: settings.format.defaultAudioCodec.id,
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
