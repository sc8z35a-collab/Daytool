import 'dart:async';

import 'package:flutter/services.dart';

import 'simbench_models.dart';

class SimBenchChannel {
  const SimBenchChannel();

  static const MethodChannel _methods = MethodChannel('io.github.sc8z35a.daytool/simbench');
  static const EventChannel _events = EventChannel('io.github.sc8z35a.daytool/simbench_events');
  static StreamController<Map<String, dynamic>>? _sharedController;
  static StreamSubscription<dynamic>? _sharedNativeSub;

  static bool _asBool(Object? raw) => raw == true;

  static Map<Object?, Object?>? _asMap(Object? raw) => raw is Map ? raw : null;

  static List<Object?>? _asList(Object? raw) => raw is List ? raw : null;

  Stream<Map<String, dynamic>> events() {
    var controller = _sharedController;
    if (controller == null || controller.isClosed) {
      controller = StreamController<Map<String, dynamic>>.broadcast(
        onListen: () {
          if (_sharedNativeSub != null) return;
          _sharedNativeSub = _events.receiveBroadcastStream().listen(
            (event) {
              final ctrl = _sharedController;
              if (ctrl == null || ctrl.isClosed) return;
              if (event is Map) {
                final mapped = <String, dynamic>{};
                event.forEach((k, v) {
                  if (k != null) mapped[k.toString()] = v;
                });
                ctrl.add(mapped);
              }
            },
            onError: (Object err, StackTrace st) {
              final ctrl = _sharedController;
              if (ctrl != null && !ctrl.isClosed) {
                ctrl.addError(err, st);
              }
            },
          );
        },
        onCancel: () {
          final sub = _sharedNativeSub;
          _sharedNativeSub = null;
          if (sub != null) {
            unawaited(sub.cancel().catchError((_) {}));
          }
        },
      );
      _sharedController = controller;
    }
    return controller.stream;
  }

  Future<bool> enterShell() async {
    return _asBool(await _methods.invokeMethod<Object?>('enterShell'));
  }

  Future<bool> leaveShell() async {
    return _asBool(await _methods.invokeMethod<Object?>('leaveShell'));
  }

  Future<SimBenchEnvironment> probeEnvironment({required String trustTier}) async {
    final raw = _asMap(
      await _methods.invokeMethod<Object?>(
        'probeEnvironment',
        {'trustTier': trustTier},
      ),
    );
    return SimBenchEnvironment.fromMap(raw ?? const {});
  }

  Future<List<SimBenchPreset>> listPresets() async {
    final raw = _asList(await _methods.invokeMethod<Object?>('listPresets'));
    if (raw == null || raw.isEmpty) return kSimBenchBuiltinPresets;
    final parsed = raw
        .whereType<Map<Object?, Object?>>()
        .map(SimBenchPreset.fromMap)
        .where((p) => p.id.isNotEmpty)
        .toList(growable: false);
    return parsed.isEmpty ? kSimBenchBuiltinPresets : parsed;
  }

  Future<SimBenchConfig> saveConfig(SimBenchConfig config) async {
    final raw = _asMap(
      await _methods.invokeMethod<Object?>(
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
      ),
    );
    return raw != null ? SimBenchConfig.fromMap(raw) : config;
  }

  Future<bool> launchSandbox({
    required String trustTier,
    required String presetId,
    required SimBenchQualityTier tier,
  }) async {
    return _asBool(
      await _methods.invokeMethod<Object?>(
        'launchSandbox',
        {
          'trustTier': trustTier,
          'presetId': presetId,
          'qualityTierId': tier.id,
        },
      ),
    );
  }

  Future<bool> quarantineAndLaunchJson({
    required String trustTier,
    required String rawJson,
    required SimBenchQualityTier tier,
  }) async {
    return _asBool(
      await _methods.invokeMethod<Object?>(
        'quarantineAndLaunchJson',
        {
          'trustTier': trustTier,
          'rawJson': rawJson,
          'qualityTierId': tier.id,
        },
      ),
    );
  }

  Future<bool> startDualGearExport({
    required String presetId,
    required String format,
    required int fps,
    required bool lockAuthoredPhysics,
  }) async {
    return _asBool(
      await _methods.invokeMethod<Object?>(
        'startDualGearExport',
        {
          'presetId': presetId,
          'format': format,
          'fps': fps,
          'lockAuthoredPhysics': lockAuthoredPhysics,
        },
      ),
    );
  }

  Future<List<SimBenchDiagEntry>> getZeroPiiDiagnostics() async {
    final raw = _asList(await _methods.invokeMethod<Object?>('getZeroPiiDiagnostics'));
    if (raw == null) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(SimBenchDiagEntry.fromMap)
        .toList(growable: false);
  }

  Future<bool> wipeAllData() async {
    return _asBool(await _methods.invokeMethod<Object?>('wipeAllData'));
  }
}
