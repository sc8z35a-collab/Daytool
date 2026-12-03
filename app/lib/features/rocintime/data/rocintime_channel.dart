import 'dart:async';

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

  static Map<Object?, Object?> _asMap(Object? raw) =>
      raw is Map<Object?, Object?> ? raw : const <Object?, Object?>{};

  Stream<RocinTimeProgressEvent> _createManagedStream({required bool isShared}) {
    StreamSubscription<dynamic>? upstream;
    late final StreamController<RocinTimeProgressEvent> controller;
    controller = StreamController<RocinTimeProgressEvent>.broadcast(
      onListen: () {
        upstream ??= _events.receiveBroadcastStream().listen(
          (e) {
            if (e is Map && !controller.isClosed) {
              controller.add(RocinTimeProgressEvent.fromMap(e));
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
        if (isShared) {
          if (identical(_sharedProgressStream, controller.stream)) {
            _sharedProgressStream = null;
          }
        } else {
          if (identical(_localProgressStream, controller.stream)) {
            _localProgressStream = null;
          }
        }
        if (!controller.isClosed) {
          unawaited(controller.close());
        }
      },
    );
    return controller.stream;
  }

  Stream<RocinTimeProgressEvent> progressEvents() {
    if (_useDefaultEvents) {
      return _sharedProgressStream ??= _createManagedStream(isShared: true);
    }
    return _localProgressStream ??= _createManagedStream(isShared: false);
  }

  Future<RocinTimeEnvironment> checkEnvironment() async {
    final res = await _method.invokeMethod<Object?>('checkEnvironment');
    return RocinTimeEnvironment.fromMap(_asMap(res));
  }

  Future<void> enterRocinTime() async {
    await _method.invokeMethod<Object?>('enterRocinTime');
  }

  Future<void> leaveRocinTime() async {
    await _method.invokeMethod<Object?>('leaveRocinTime');
  }

  Future<List<RocinTimePickedFile>> pickMediaFiles() async {
    final raw = await _method.invokeMethod<Object?>('pickMediaFiles');
    if (raw is! List) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(RocinTimePickedFile.fromMap)
        .toList(growable: false);
  }

  Future<List<RocinTimePickedFile>> pickCapsuleZips() async {
    final raw = await _method.invokeMethod<Object?>('pickCapsuleZips');
    if (raw is! List) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(RocinTimePickedFile.fromMap)
        .toList(growable: false);
  }

  Future<RocinTimeCompatReport> diagnoseMediaCompat(String uri, int entryType) async {
    final res = await _method.invokeMethod<Object?>('diagnoseMediaCompat', {
      'uri': uri,
      'entryType': entryType,
    });
    return RocinTimeCompatReport.fromMap(_asMap(res));
  }

  Future<RocinTimeQuorum> fetchQuorumRound({String? customRelay}) async {
    final res = await _method.invokeMethod<Object?>('fetchQuorumRound', {
      if (customRelay != null && customRelay.trim().isNotEmpty) 'customRelay': customRelay.trim(),
    });
    return RocinTimeQuorum.fromMap(_asMap(res));
  }

  Future<String> fetchBeaconSignature(int round, {String? customRelay}) async {
    final res = _asMap(
      await _method.invokeMethod<Object?>('fetchBeaconSignature', {
        'round': round,
        if (customRelay != null && customRelay.trim().isNotEmpty)
          'customRelay': customRelay.trim(),
      }),
    );
    final rawSig = res['signatureHex'];
    return rawSig is String ? rawSig.trim() : '';
  }

  Future<bool> verifyRecoveryQuiz({
    required List<String> sheet,
    required List<int> indices,
    required List<String> answers,
  }) async {
    try {
      final ok = await _method.invokeMethod<Object?>('verifyRecoveryQuiz', {
        'sheet': sheet,
        'indices': indices,
        'answers': answers,
      });
      return ok == true;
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
      final res = await _method.invokeMethod<Object?>('sealCapsule', {
        if (inlineText != null && inlineText.isNotEmpty) 'inlineText': inlineText,
        'inlineTextName': inlineTextName,
        'mediaUris': mediaUris,
        'currentRound': currentRound,
        'timelockOnly': timelockOnly,
        'acknowledgeTimelockOnly': acknowledgeTimelockOnly,
        'sanitizeMedia': sanitizeMedia,
        if (passphrase != null && passphrase.isNotEmpty) 'passphrase': passphrase,
      });
      return RocinTimeSealResult.fromMap(_asMap(res));
    } finally {
      passphrase?.fillRange(0, passphrase.length, 0);
    }
  }

  Future<bool> requestDeleteOriginals(List<String> uris) async {
    final ok = await _method.invokeMethod<Object?>('requestDeleteOriginals', {
      'uris': uris,
    });
    return ok == true;
  }

  Future<RocinTimeHealthSummary> inspectCapsuleHealth(String uri) async {
    final res = await _method.invokeMethod<Object?>('inspectCapsuleHealth', {
      'uri': uri,
    });
    return RocinTimeHealthSummary.fromMap(_asMap(res));
  }

  Future<RocinTimeScrubResult> scrubRepairCapsules(List<String> uris) async {
    final res = await _method.invokeMethod<Object?>('scrubRepairCapsules', {
      'uris': uris,
    });
    return RocinTimeScrubResult.fromMap(_asMap(res));
  }

  Future<RocinTimeUnlockResult> unlockCapsules({
    required List<String> uris,
    required String sigHex,
    Uint8List? passphrase,
    List<String>? recoveryLines,
  }) async {
    try {
      final res = await _method.invokeMethod<Object?>('unlockCapsules', {
        'uris': uris,
        'sigHex': sigHex,
        if (passphrase != null && passphrase.isNotEmpty) 'passphrase': passphrase,
        if (recoveryLines != null && recoveryLines.isNotEmpty) 'recoveryLines': recoveryLines,
      });
      return RocinTimeUnlockResult.fromMap(_asMap(res));
    } finally {
      passphrase?.fillRange(0, passphrase.length, 0);
    }
  }

  Future<void> cancelOperation() async {
    await _method.invokeMethod<Object?>('cancelOperation');
  }
}
