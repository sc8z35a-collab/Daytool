import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/providers.dart';
import '../../device_info/device_info_screen.dart';
import '../domain/export_preset.dart';
import '../domain/file_size_predictor.dart';
import '../domain/timeline_math.dart';
import 'timeline_controller.dart';

class ExportSettingsController extends Notifier<ExportSettings> {
  static const _settingKey = 'concat.export_settings';

  @override
  ExportSettings build() {
    Future.microtask(_restoreSettings);
    return const ExportSettings();
  }

  Future<void> _restoreSettings() async {
    try {
      final db = ref.read(appDatabaseProvider);
      final saved = await db.getSetting(_settingKey);
      if (saved != null && saved.settingValue.isNotEmpty) {
        final map = jsonDecode(saved.settingValue) as Map<String, dynamic>;
        state = ExportSettings.fromJson(map);
      }
    } catch (_) {}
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
    state = state.copyWith(resolutionPreset: preset);
    _persist();
  }

  void setFps(int fps) {
    if (!kSupportedFpsOptions.contains(fps)) return;
    state = state.copyWith(fps: fps);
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
    state = state.copyWith(
      format: format,
      videoBitrateBps: nextBitrate,
    );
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
    state = state.copyWith(preferHardwareEncoder: preferHardwareEncoder);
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

/// Resolved even-aligned output W×H taking first clip dimensions & codec alignment into account.
final resolvedOutputDimensionsProvider = Provider<OutputDimensions>((ref) {
  final settings = ref.watch(exportSettingsControllerProvider);
  final firstClip = ref.watch(
    timelineControllerProvider.select((s) => s.firstClip),
  );
  final spec = ref.watch(deviceSpecProvider).asData?.value;
  final codecCap = spec?.capabilityFor(settings.format.videoCodec);
  final align = (codecCap != null && codecCap.widthAlignment >= 2)
      ? (codecCap.widthAlignment <= 16 ? codecCap.widthAlignment : 2)
      : 2;

  return settings.resolveDimensions(
    firstClipWidth: firstClip?.width,
    firstClipHeight: firstClip?.height,
    alignment: align,
  );
});

/// Exact cumulative-boundary timeline plan (frames & 48kHz audio samples).
final timelinePlanProvider = Provider<TimelinePlan>((ref) {
  final clips = ref.watch(timelineControllerProvider.select((s) => s.clips));
  final fps = ref.watch(exportSettingsControllerProvider.select((s) => s.fps));
  return TimelineMath.buildPlan(clips: clips, fps: fps);
});

/// Real-time predicted output file size updated immediately on any setting or timeline change.
final predictedFileSizeProvider = Provider<PredictedFileSize>((ref) {
  final settings = ref.watch(exportSettingsControllerProvider);
  final dims = ref.watch(resolvedOutputDimensionsProvider);
  final plan = ref.watch(timelinePlanProvider);
  return FileSizePredictor.predict(
    settings: settings,
    dimensions: dims,
    totalDurationSec: plan.totalExactDurationSec,
    totalFrames: plan.totalFrames,
  );
});
