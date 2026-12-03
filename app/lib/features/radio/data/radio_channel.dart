import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'radio_models.dart';

final radioChannelProvider = Provider<RadioChannel>((ref) => RadioChannel());

class RadioChannel {
  static const MethodChannel _method = MethodChannel('io.github.sc8z35a.daytool/radio');
  static const EventChannel _events = EventChannel('io.github.sc8z35a.daytool/radio_events');
  static Stream<RadioEngineEvent>? _eventStream;

  static int _asInt(Object? raw, int fallback) =>
      (raw is num && raw.isFinite) ? raw.toInt() : fallback;

  Stream<RadioEngineEvent> events() {
    if (_eventStream != null) {
      return _eventStream!;
    }
    StreamSubscription<dynamic>? upstream;
    late final StreamController<RadioEngineEvent> controller;
    controller = StreamController<RadioEngineEvent>.broadcast(
      onListen: () {
        upstream ??= _events.receiveBroadcastStream().listen(
          (raw) {
            if (controller.isClosed) return;
            if (raw is Map) {
              controller.add(RadioEngineEvent.fromMap(raw));
            } else {
              controller.add(const RadioEngineEvent(type: 'unknown'));
            }
          },
          onError: (Object err, StackTrace st) {
            if (!controller.isClosed) {
              controller.addError(err, st);
            }
          },
        );
      },
      onCancel: () {
        final sub = upstream;
        upstream = null;
        if (sub != null) {
          unawaited(sub.cancel());
        }
        if (identical(_eventStream, controller.stream)) {
          _eventStream = null;
        }
        if (!controller.isClosed) {
          unawaited(controller.close());
        }
      },
    );
    _eventStream = controller.stream;
    return controller.stream;
  }

  Future<RadioEnvironment> checkEnvironment() async {
    final raw = await _method.invokeMethod<Object?>('checkEnvironment');
    if (raw is! Map) {
      return const RadioEnvironment(
        apiLevel: 0,
        is64Bit: false,
        nativeAvailable: false,
        platformSupported: false,
        allowed: false,
        reasons: ['Android プラットフォーム環境を取得できませんでした'],
        recommendedUltraAllowed: false,
        deviceTotalRamMb: 0,
        deviceModel: '',
        ignoringBatteryOptimizations: true,
        isHyperOsDevice: false,
        installedPackCount: 0,
      );
    }
    return RadioEnvironment.fromMap(raw);
  }

  Future<int> startRadio({
    required int stationId,
    required RadioQualityTier qualityTier,
  }) async {
    final raw = await _method.invokeMethod<Object?>('startRadio', {
      'stationId': stationId,
      'qualityTier': qualityTier.nativeCode,
    });
    return _asInt(raw, -1);
  }

  Future<int> stopRadio() async {
    final raw = await _method.invokeMethod<Object?>('stopRadio');
    return _asInt(raw, -1);
  }

  Future<int> selectStation(int stationId) async {
    final raw = await _method.invokeMethod<Object?>('selectStation', {
      'stationId': stationId,
    });
    return _asInt(raw, -1);
  }

  Future<int> setQualityTier(RadioQualityTier tier) async {
    final raw = await _method.invokeMethod<Object?>('setQualityTier', {
      'qualityTier': tier.nativeCode,
    });
    return _asInt(raw, -1);
  }

  Future<int> startAircheck(String stationLabel) async {
    final raw = await _method.invokeMethod<Object?>('startAircheck', {
      'stationLabel': stationLabel,
    });
    return _asInt(raw, -1);
  }

  Future<int> stopAircheck() async {
    final raw = await _method.invokeMethod<Object?>('stopAircheck');
    return _asInt(raw, -1);
  }

  Future<List<SavedAircheck>> listAirchecks() async {
    final raw = await _method.invokeMethod<Object?>('listAirchecks');
    if (raw is! List) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(SavedAircheck.fromMap)
        .toList(growable: false);
  }

  Future<List<InstalledRadioPack>> listPacks() async {
    final raw = await _method.invokeMethod<Object?>('listPacks');
    if (raw is! List) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(InstalledRadioPack.fromMap)
        .toList(growable: false);
  }

  Future<bool> schedulePackDownload({
    required String url,
    required String fileName,
    required String sha256,
    required int estimatedBytes,
  }) async {
    final raw = await _method.invokeMethod<Object?>('schedulePackDownload', {
      'url': url,
      'fileName': fileName,
      'sha256': sha256,
      'estimatedBytes': estimatedBytes,
    });
    return raw == true;
  }

  Future<RadioPackManifest> loadPackManifest() async {
    try {
      final raw = await rootBundle.loadString('assets/radio/pack_manifest.json');
      return RadioPackManifest.fromJsonString(raw);
    } catch (_) {
      return const RadioPackManifest();
    }
  }

  Future<bool> openBatterySettings() async {
    final raw = await _method.invokeMethod<Object?>('openBatterySettings');
    return raw == true;
  }
}
