import 'dart:async';

import 'package:flutter/services.dart';

class PickedFileBytes {
  const PickedFileBytes({
    required this.name,
    required this.bytes,
    required this.size,
    required this.truncated,
  });

  final String name;
  final Uint8List bytes;
  final int size;
  final bool truncated;
}

class ExpertNativeBridge {
  const ExpertNativeBridge._();

  static const _hw = MethodChannel('io.github.sc8z35a.experttool/hardware');
  static const _sensors = MethodChannel('io.github.sc8z35a.experttool/sensors');
  static const _sensorStream = EventChannel('io.github.sc8z35a.experttool/sensor_stream');
  static const _signal = MethodChannel('io.github.sc8z35a.experttool/signal_gen');

  static Future<Map<String, dynamic>> probeSystemInfo() async {
    final raw = await _hw.invokeMethod<Map<Object?, Object?>>('probeSystemInfo');
    return _deepStringMap(raw ?? const {});
  }

  static Future<List<Map<String, dynamic>>> probeMediaCodecs() async {
    final raw = await _hw.invokeMethod<List<Object?>>('probeMediaCodecs');
    if (raw == null) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(_deepStringMap)
        .toList(growable: false);
  }

  static Future<Map<String, dynamic>> probeNetworkInterfaces() async {
    final raw = await _hw.invokeMethod<Map<Object?, Object?>>('probeNetworkInterfaces');
    return _deepStringMap(raw ?? const {});
  }

  static Future<PickedFileBytes?> pickFileBytes() async {
    final raw = await _hw.invokeMethod<Map<Object?, Object?>>('pickFileBytes');
    if (raw == null) return null;
    final bytes = raw['bytes'];
    if (bytes is! Uint8List) return null;
    return PickedFileBytes(
      name: (raw['name'] ?? 'file').toString(),
      bytes: bytes,
      size: (raw['size'] as num?)?.toInt() ?? bytes.length,
      truncated: raw['truncated'] == true,
    );
  }

  static Future<List<Map<String, dynamic>>> listSensors() async {
    final raw = await _sensors.invokeMethod<List<Object?>>('listSensors');
    if (raw == null) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(_deepStringMap)
        .toList(growable: false);
  }

  static Stream<Map<String, dynamic>> sensorStream() {
    return _sensorStream.receiveBroadcastStream().map((event) {
      if (event is Map<Object?, Object?>) return _deepStringMap(event);
      return const <String, dynamic>{};
    });
  }

  static Future<Map<String, dynamic>> startSignal({
    required String waveform,
    required double frequencyHz,
    required double gainDb,
    required double pan,
    required bool invertRightPhase,
    required double sweepStartHz,
    required double sweepEndHz,
    required double sweepDurationSec,
  }) async {
    final raw = await _signal.invokeMethod<Map<Object?, Object?>>('start', {
      'waveform': waveform,
      'frequencyHz': frequencyHz,
      'gainDb': gainDb,
      'pan': pan,
      'invertRightPhase': invertRightPhase,
      'sweepStartHz': sweepStartHz,
      'sweepEndHz': sweepEndHz,
      'sweepDurationSec': sweepDurationSec,
    });
    return _deepStringMap(raw ?? const {});
  }

  static Future<Map<String, dynamic>> updateSignal({
    required String waveform,
    required double frequencyHz,
    required double gainDb,
    required double pan,
    required bool invertRightPhase,
    required double sweepStartHz,
    required double sweepEndHz,
    required double sweepDurationSec,
  }) async {
    final raw = await _signal.invokeMethod<Map<Object?, Object?>>('update', {
      'waveform': waveform,
      'frequencyHz': frequencyHz,
      'gainDb': gainDb,
      'pan': pan,
      'invertRightPhase': invertRightPhase,
      'sweepStartHz': sweepStartHz,
      'sweepEndHz': sweepEndHz,
      'sweepDurationSec': sweepDurationSec,
    });
    return _deepStringMap(raw ?? const {});
  }

  static Future<Map<String, dynamic>> stopSignal() async {
    final raw = await _signal.invokeMethod<Map<Object?, Object?>>('stop');
    return _deepStringMap(raw ?? const {});
  }

  static Map<String, dynamic> _deepStringMap(Map<Object?, Object?> input) {
    final out = <String, dynamic>{};
    input.forEach((k, v) {
      out[k.toString()] = _normalize(v);
    });
    return out;
  }

  static dynamic _normalize(Object? value) {
    if (value is Map<Object?, Object?>) return _deepStringMap(value);
    if (value is List<Object?>) return value.map(_normalize).toList(growable: false);
    return value;
  }
}
