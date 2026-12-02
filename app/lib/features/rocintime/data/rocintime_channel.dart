import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'rocintime_models.dart';

final rocinTimeChannelProvider = Provider<RocinTimeChannel>(
  (ref) => RocinTimeChannel(),
);

/// Platform channel bridge to `RocinTimeChannelHandler` (`librocintime_core.so`).
///
/// Every `Uint8List` passphrase passed in is zeroed immediately in a `finally` block
/// after the method call returns (and is also overwritten on the JVM side by Rust JNI).
class RocinTimeChannel {
  RocinTimeChannel({
    MethodChannel? methodChannel,
    EventChannel? eventChannel,
  })  : _method = methodChannel ?? const MethodChannel('io.github.sc8z35a.daytool/rocintime'),
        _events = eventChannel ?? _defaultEvents,
        _useDefaultEvents = eventChannel == null;

  static const EventChannel _defaultEvents =
      EventChannel('io.github.sc8z35a.daytool/rocintime_events');
  static Stream<RocinTimeProgressEvent>? _sharedProgressStream;

  final MethodChannel _method;
  final EventChannel _events;
  final bool _useDefaultEvents;
  Stream<RocinTimeProgressEvent>? _localProgressStream;

  Stream<RocinTimeProgressEvent> progressEvents() {
    if (_useDefaultEvents) {
      return _sharedProgressStream ??= _events
          .receiveBroadcastStream()
          .where((e) => e is Map)
          .map((e) => RocinTimeProgressEvent.fromMap(e as Map<Object?, Object?>))
          .asBroadcastStream();
    }
    return _localProgressStream ??= _events
        .receiveBroadcastStream()
        .where((e) => e is Map)
        .map((e) => RocinTimeProgressEvent.fromMap(e as Map<Object?, Object?>))
        .asBroadcastStream();
  }

  Future<RocinTimeEnvironment> checkEnvironment() async {
    final res = await _method.invokeMethod<Map<Object?, Object?>>('checkEnvironment');
    return RocinTimeEnvironment.fromMap(res ?? const {});
  }

  Future<void> enterRocinTime() async {
    await _method.invokeMethod<bool>('enterRocinTime');
  }

  Future<void> leaveRocinTime() async {
    await _method.invokeMethod<bool>('leaveRocinTime');
  }

  Future<List<RocinTimePickedFile>> pickMediaFiles() async {
    final raw = await _method.invokeMethod<List<Object?>>('pickMediaFiles');
    if (raw == null) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(RocinTimePickedFile.fromMap)
        .toList(growable: false);
  }

  Future<List<RocinTimePickedFile>> pickCapsuleZips() async {
    final raw = await _method.invokeMethod<List<Object?>>('pickCapsuleZips');
    if (raw == null) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(RocinTimePickedFile.fromMap)
        .toList(growable: false);
  }

  Future<RocinTimeCompatReport> diagnoseMediaCompat(String uri, int entryType) async {
    final res = await _method.invokeMethod<Map<Object?, Object?>>('diagnoseMediaCompat', {
      'uri': uri,
      'entryType': entryType,
    });
    return RocinTimeCompatReport.fromMap(res ?? const {});
  }

  Future<RocinTimeQuorum> fetchQuorumRound({String? customRelay}) async {
    final res = await _method.invokeMethod<Map<Object?, Object?>>('fetchQuorumRound', {
      if (customRelay != null && customRelay.trim().isNotEmpty) 'customRelay': customRelay.trim(),
    });
    return RocinTimeQuorum.fromMap(res ?? const {});
  }

  Future<String> fetchBeaconSignature(int round, {String? customRelay}) async {
    final res = await _method.invokeMethod<Map<Object?, Object?>>('fetchBeaconSignature', {
      'round': round,
      if (customRelay != null && customRelay.trim().isNotEmpty) 'customRelay': customRelay.trim(),
    });
    return (res?['signatureHex'] as String?) ?? '';
  }

  Future<bool> verifyRecoveryQuiz({
    required List<String> sheet,
    required List<int> indices,
    required List<String> answers,
  }) async {
    try {
      final ok = await _method.invokeMethod<bool>('verifyRecoveryQuiz', {
        'sheet': sheet,
        'indices': indices,
        'answers': answers,
      });
      return ok ?? false;
    } on MissingPluginException {
      return verifyRecoveryQuizLocal(sheet, indices, answers);
    }
  }

  Future<RocinTimeSealResult> sealCapsule({
    String? inlineText,
    String inlineTextName = 'letter_2036.txt',
    required List<String> mediaUris,
    required int currentRound,
    required bool timelockOnly,
    required bool acknowledgeTimelockOnly,
    Uint8List? passphrase,
    bool sanitizeMedia = true,
  }) async {
    try {
      final res = await _method.invokeMethod<Map<Object?, Object?>>('sealCapsule', {
        if (inlineText != null && inlineText.isNotEmpty) 'inlineText': inlineText,
        'inlineTextName': inlineTextName,
        'mediaUris': mediaUris,
        'currentRound': currentRound,
        'timelockOnly': timelockOnly,
        'acknowledgeTimelockOnly': acknowledgeTimelockOnly,
        'sanitizeMedia': sanitizeMedia,
        if (passphrase != null && passphrase.isNotEmpty) 'passphrase': passphrase,
      });
      return RocinTimeSealResult.fromMap(res ?? const {});
    } finally {
      passphrase?.fillRange(0, passphrase.length, 0);
    }
  }

  Future<bool> requestDeleteOriginals(List<String> uris) async {
    final ok = await _method.invokeMethod<bool>('requestDeleteOriginals', {
      'uris': uris,
    });
    return ok ?? false;
  }

  Future<RocinTimeHealthSummary> inspectCapsuleHealth(String uri) async {
    final res = await _method.invokeMethod<Map<Object?, Object?>>('inspectCapsuleHealth', {
      'uri': uri,
    });
    return RocinTimeHealthSummary.fromMap(res ?? const {});
  }

  Future<RocinTimeScrubResult> scrubRepairCapsules(List<String> uris) async {
    final res = await _method.invokeMethod<Map<Object?, Object?>>('scrubRepairCapsules', {
      'uris': uris,
    });
    return RocinTimeScrubResult.fromMap(res ?? const {});
  }

  Future<RocinTimeUnlockResult> unlockCapsules({
    required List<String> uris,
    required String sigHex,
    Uint8List? passphrase,
    List<String>? recoveryLines,
  }) async {
    try {
      final res = await _method.invokeMethod<Map<Object?, Object?>>('unlockCapsules', {
        'uris': uris,
        'sigHex': sigHex,
        if (passphrase != null && passphrase.isNotEmpty) 'passphrase': passphrase,
        if (recoveryLines != null && recoveryLines.isNotEmpty) 'recoveryLines': recoveryLines,
      });
      return RocinTimeUnlockResult.fromMap(res ?? const {});
    } finally {
      passphrase?.fillRange(0, passphrase.length, 0);
    }
  }

  Future<void> cancelOperation() async {
    await _method.invokeMethod<bool>('cancelOperation');
  }
}
