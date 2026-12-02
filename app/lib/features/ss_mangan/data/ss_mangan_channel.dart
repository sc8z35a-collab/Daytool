import 'dart:async';

import 'package:flutter/services.dart';

import 'ss_mangan_models.dart';

/// Platform channel bridge to Android `SsManganChannelHandler`.
class SsManganChannel {
  const SsManganChannel();

  static const MethodChannel _methods = MethodChannel('io.github.sc8z35a.daytool/ss_mangan');
  static const EventChannel _events = EventChannel('io.github.sc8z35a.daytool/ss_mangan_events');
  static Stream<Map<String, dynamic>>? _sharedStateEventsStream;

  static Map<String, dynamic> _asStringMap(Map<Object?, Object?> raw) {
    final result = <String, dynamic>{};
    raw.forEach((key, value) {
      if (key != null) {
        result[key.toString()] = value;
      }
    });
    return result;
  }

  Stream<Map<String, dynamic>> stateEvents() {
    return _sharedStateEventsStream ??= _events
        .receiveBroadcastStream()
        .where((e) => e is Map)
        .map((e) => _asStringMap(e as Map<Object?, Object?>))
        .asBroadcastStream();
  }

  Future<void> enterShell() async {
    await _methods.invokeMethod<void>('enterShell');
  }

  Future<void> leaveShell() async {
    await _methods.invokeMethod<void>('leaveShell');
  }

  Future<SsManganEnvironment> probeEnvironment({required String trustTier}) async {
    final raw = await _methods.invokeMapMethod<Object?, Object?>('probeEnvironment', {
      'trustTier': trustTier,
    });
    return SsManganEnvironment.fromMap(raw != null ? _asStringMap(raw) : const {});
  }

  Future<SsManganConfig> saveConfig({
    required SsManganWebPreset webSearchPreset,
    required SsManganDohPreset dohResolver,
    String? braveApiKey,
    bool clearBraveApiKey = false,
    required String customSearxngUrl,
    required SsManganProxyType externalProxyType,
    required String externalProxyHost,
    required int externalProxyPort,
    required bool airlockDefaultEnabled,
    required bool fingerprintObserverEnabled,
    required String uBlacklistRules,
  }) async {
    final args = <String, dynamic>{
      'webSearchPresetId': webSearchPreset.id,
      'dohResolverId': dohResolver.id,
      'clearBraveApiKey': clearBraveApiKey,
      'customSearxngUrl': customSearxngUrl.trim(),
      'externalProxyType': externalProxyType.id,
      'externalProxyHost': externalProxyHost.trim(),
      'externalProxyPort': externalProxyPort,
      'airlockDefaultEnabled': airlockDefaultEnabled,
      'fingerprintObserverEnabled': fingerprintObserverEnabled,
      'uBlacklistRules': uBlacklistRules,
    };
    if (braveApiKey != null && braveApiKey.trim().isNotEmpty) {
      args['braveApiKey'] = braveApiKey.trim();
    }
    final raw = await _methods.invokeMapMethod<Object?, Object?>('saveConfig', args);
    return SsManganConfig.fromMap(raw != null ? _asStringMap(raw) : const {});
  }

  Future<void> launchSession({required String trustTier}) async {
    await _methods.invokeMethod<void>('launchSession', {
      'trustTier': trustTier,
    });
  }

  Future<void> wipeAllData() async {
    await _methods.invokeMethod<void>('wipeAllData');
  }

  Future<List<SsManganDiagEntry>> getZeroPiiDiagnostics() async {
    final raw = await _methods.invokeListMethod<dynamic>('getZeroPiiDiagnostics');
    if (raw == null) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map((m) => SsManganDiagEntry.fromMap(_asStringMap(m)))
        .toList(growable: false);
  }
}
