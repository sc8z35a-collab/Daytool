import 'package:flutter/services.dart';

import 'simbench_models.dart';

class SimBenchChannel {
  const SimBenchChannel();

  static const MethodChannel _methods = MethodChannel('io.github.sc8z35a.daytool/simbench');
  static const EventChannel _events = EventChannel('io.github.sc8z35a.daytool/simbench_events');
  static Stream<Map<String, dynamic>>? _sharedEventsStream;

  Stream<Map<String, dynamic>> events() {
    return _sharedEventsStream ??= _events.receiveBroadcastStream().map((event) {
      if (event is Map) {
        return event.map((k, v) => MapEntry(k.toString(), v));
      }
      return const <String, dynamic>{};
    }).asBroadcastStream();
  }

  Future<bool> enterShell() async {
    return (await _methods.invokeMethod<bool>('enterShell')) ?? false;
  }

  Future<bool> leaveShell() async {
    return (await _methods.invokeMethod<bool>('leaveShell')) ?? false;
  }

  Future<SimBenchEnvironment> probeEnvironment({required String trustTier}) async {
    final raw = await _methods.invokeMapMethod<Object?, Object?>(
      'probeEnvironment',
      {'trustTier': trustTier},
    );
    return SimBenchEnvironment.fromMap(raw ?? const {});
  }

  Future<List<SimBenchPreset>> listPresets() async {
    final raw = await _methods.invokeListMethod<Object?>('listPresets');
    if (raw == null || raw.isEmpty) return kSimBenchBuiltinPresets;
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(SimBenchPreset.fromMap)
        .toList(growable: false);
  }

  Future<SimBenchConfig> saveConfig(SimBenchConfig config) async {
    final raw = await _methods.invokeMapMethod<Object?, Object?>(
      'saveConfig',
      {
        'qualityTierId': config.qualityTier.id,
        'optoThermalEnabled': config.optoThermalEnabled,
        'modalAudioEnabled': config.modalAudioEnabled,
        'lockAuthoredPhysics': config.lockAuthoredPhysics,
        'slowMotionScale': config.slowMotionScale,
        'lastPresetId': config.lastPresetId,
        'exportFormat': config.exportFormat,
        'exportFps': config.exportFps,
      },
    );
    return raw != null ? SimBenchConfig.fromMap(raw) : config;
  }

  Future<bool> launchSandbox({
    required String trustTier,
    required String presetId,
    required SimBenchQualityTier tier,
  }) async {
    return (await _methods.invokeMethod<bool>(
          'launchSandbox',
          {
            'trustTier': trustTier,
            'presetId': presetId,
            'qualityTierId': tier.id,
          },
        )) ??
        false;
  }

  Future<bool> quarantineAndLaunchJson({
    required String trustTier,
    required String rawJson,
    required SimBenchQualityTier tier,
  }) async {
    return (await _methods.invokeMethod<bool>(
          'quarantineAndLaunchJson',
          {
            'trustTier': trustTier,
            'rawJson': rawJson,
            'qualityTierId': tier.id,
          },
        )) ??
        false;
  }

  Future<bool> startDualGearExport({
    required String presetId,
    required String format,
    required int fps,
    required bool lockAuthoredPhysics,
  }) async {
    return (await _methods.invokeMethod<bool>(
          'startDualGearExport',
          {
            'presetId': presetId,
            'format': format,
            'fps': fps,
            'lockAuthoredPhysics': lockAuthoredPhysics,
          },
        )) ??
        false;
  }

  Future<List<SimBenchDiagEntry>> getZeroPiiDiagnostics() async {
    final raw = await _methods.invokeListMethod<Object?>('getZeroPiiDiagnostics');
    if (raw == null) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(SimBenchDiagEntry.fromMap)
        .toList(growable: false);
  }

  Future<bool> wipeAllData() async {
    return (await _methods.invokeMethod<bool>('wipeAllData')) ?? false;
  }
}
