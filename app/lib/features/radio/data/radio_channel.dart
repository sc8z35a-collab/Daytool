import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'radio_models.dart';

final radioChannelProvider = Provider<RadioChannel>((ref) => RadioChannel());

class RadioChannel {
  static const MethodChannel _method = MethodChannel('io.github.sc8z35a.daytool/radio');
  static const EventChannel _events = EventChannel('io.github.sc8z35a.daytool/radio_events');
  static Stream<RadioEngineEvent>? _eventStream;

  Stream<RadioEngineEvent> events() {
    return _eventStream ??= _events.receiveBroadcastStream().map((raw) {
      if (raw is Map) {
        return RadioEngineEvent.fromMap(raw);
      }
      return const RadioEngineEvent(type: 'unknown');
    }).asBroadcastStream();
  }

  Future<RadioEnvironment> checkEnvironment() async {
    final raw = await _method.invokeMethod<Map<Object?, Object?>>('checkEnvironment');
    if (raw == null) {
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
    final rc = await _method.invokeMethod<int>('startRadio', {
      'stationId': stationId,
      'qualityTier': qualityTier.nativeCode,
    });
    return rc ?? -1;
  }

  Future<int> stopRadio() async {
    final rc = await _method.invokeMethod<int>('stopRadio');
    return rc ?? -1;
  }

  Future<int> selectStation(int stationId) async {
    final rc = await _method.invokeMethod<int>('selectStation', {
      'stationId': stationId,
    });
    return rc ?? -1;
  }

  Future<int> setQualityTier(RadioQualityTier tier) async {
    final rc = await _method.invokeMethod<int>('setQualityTier', {
      'qualityTier': tier.nativeCode,
    });
    return rc ?? -1;
  }

  Future<int> startAircheck(String stationLabel) async {
    final rc = await _method.invokeMethod<int>('startAircheck', {
      'stationLabel': stationLabel,
    });
    return rc ?? -1;
  }

  Future<int> stopAircheck() async {
    final rc = await _method.invokeMethod<int>('stopAircheck');
    return rc ?? -1;
  }

  Future<List<SavedAircheck>> listAirchecks() async {
    final raw = await _method.invokeMethod<List<Object?>>('listAirchecks');
    if (raw == null) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(SavedAircheck.fromMap)
        .toList(growable: false);
  }

  Future<List<InstalledRadioPack>> listPacks() async {
    final raw = await _method.invokeMethod<List<Object?>>('listPacks');
    if (raw == null) return const [];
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
    final ok = await _method.invokeMethod<bool>('schedulePackDownload', {
      'url': url,
      'fileName': fileName,
      'sha256': sha256,
      'estimatedBytes': estimatedBytes,
    });
    return ok ?? false;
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
    final ok = await _method.invokeMethod<bool>('openBatterySettings');
    return ok ?? false;
  }
}
