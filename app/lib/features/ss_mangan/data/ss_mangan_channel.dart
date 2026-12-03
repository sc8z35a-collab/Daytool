import 'dart:async';

import 'package:flutter/services.dart';

import 'ss_mangan_models.dart';

/// Platform channel bridge to Android `SsManganChannelHandler`.
class SsManganChannel {
  const SsManganChannel();

  static const MethodChannel _methods = MethodChannel('io.github.sc8z35a.daytool/ss_mangan');
  static const EventChannel _events = EventChannel('io.github.sc8z35a.daytool/ss_mangan_events');
  static StreamController<Map<String, dynamic>>? _sharedController;
  static StreamSubscription<dynamic>? _sharedNativeSub;

  static Map<String, dynamic> _asStringMap(Map<Object?, Object?> raw) {
    final result = <String, dynamic>{};
    raw.forEach((key, value) {
      if (key != null) {
        result[key.toString()] = value;
      }
    });
    return result;
  }

  static Map<Object?, Object?>? _asMap(Object? raw) => raw is Map ? raw : null;

  static List<Object?>? _asList(Object? raw) => raw is List ? raw : null;

  Stream<Map<String, dynamic>> stateEvents() {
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
                ctrl.add(_asStringMap(event));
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

  Future<void> enterShell() async {
    await _methods.invokeMethod<Object?>('enterShell');
  }

  Future<void> leaveShell() async {
    await _methods.invokeMethod<Object?>('leaveShell');
  }

  Future<SsManganEnvironment> probeEnvironment({required String trustTier}) async {
    final raw = _asMap(
      await _methods.invokeMethod<Object?>('probeEnvironment', {
        'trustTier': trustTier,
      }),
    );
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
    final clampedPort = externalProxyPort.clamp(0, 65535);
    final args = <String, dynamic>{
      'webSearchPresetId': webSearchPreset.id,
      'dohResolverId': dohResolver.id,
      'clearBraveApiKey': clearBraveApiKey,
      'customSearxngUrl': customSearxngUrl.trim(),
      'externalProxyType': externalProxyType.id,
      'externalProxyHost': externalProxyHost.trim(),
      'externalProxyPort': clampedPort,
      'airlockDefaultEnabled': airlockDefaultEnabled,
      'fingerprintObserverEnabled': fingerprintObserverEnabled,
      'uBlacklistRules': uBlacklistRules,
    };
    if (braveApiKey != null && braveApiKey.trim().isNotEmpty) {
      args['braveApiKey'] = braveApiKey.trim();
    }
    try {
      final raw = _asMap(await _methods.invokeMethod<Object?>('saveConfig', args));
      return SsManganConfig.fromMap(raw != null ? _asStringMap(raw) : const {});
    } finally {
      args.remove('braveApiKey');
    }
  }

  Future<void> launchSession({required String trustTier}) async {
    await _methods.invokeMethod<Object?>('launchSession', {
      'trustTier': trustTier,
    });
  }

  Future<void> wipeAllData() async {
    await _methods.invokeMethod<Object?>('wipeAllData');
  }

  Future<List<SsManganDiagEntry>> getZeroPiiDiagnostics() async {
    final raw = _asList(await _methods.invokeMethod<Object?>('getZeroPiiDiagnostics'));
    if (raw == null) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map((m) => SsManganDiagEntry.fromMap(_asStringMap(m)))
        .toList(growable: false);
  }
}
