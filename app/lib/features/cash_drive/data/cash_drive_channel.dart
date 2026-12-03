import 'dart:async';

import 'package:flutter/services.dart';

import 'cash_drive_models.dart';

/// Platform channel bridge to Android `CashDriveChannelHandler`.
class CashDriveChannel {
  const CashDriveChannel();

  static const MethodChannel _methods = MethodChannel('io.github.sc8z35a.daytool/cash_drive');
  static const EventChannel _events = EventChannel('io.github.sc8z35a.daytool/cash_drive_events');
  static Stream<Map<String, dynamic>>? _runtimeEventsStream;

  static Map<String, dynamic> _asStringMap(Object? raw) {
    if (raw is! Map) return const <String, dynamic>{};
    final out = <String, dynamic>{};
    raw.forEach((k, v) {
      if (k != null) {
        out[k.toString()] = v;
      }
    });
    return out;
  }

  Stream<Map<String, dynamic>> runtimeEvents() {
    if (_runtimeEventsStream != null) {
      return _runtimeEventsStream!;
    }
    StreamSubscription<dynamic>? upstream;
    late final StreamController<Map<String, dynamic>> controller;
    controller = StreamController<Map<String, dynamic>>.broadcast(
      onListen: () {
        upstream ??= _events.receiveBroadcastStream().listen(
          (e) {
            if (e is Map && !controller.isClosed) {
              controller.add(_asStringMap(e));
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
        if (identical(_runtimeEventsStream, controller.stream)) {
          _runtimeEventsStream = null;
        }
        if (!controller.isClosed) {
          unawaited(controller.close());
        }
      },
    );
    _runtimeEventsStream = controller.stream;
    return controller.stream;
  }

  Future<void> enterCashDrive() async {
    await _methods.invokeMethod<void>('enterCashDrive');
  }

  Future<void> leaveCashDrive() async {
    await _methods.invokeMethod<void>('leaveCashDrive');
  }

  Future<CashDriveEnvironment> probeEnvironment({
    required String expectedManifestSha256,
    required String trustTier,
  }) async {
    final raw = await _methods.invokeMethod<Object?>('probeEnvironment', {
      'expectedManifestSha256': expectedManifestSha256,
      'trustTier': trustTier,
    });
    return CashDriveEnvironment.fromMap(_asStringMap(raw));
  }

  Future<Map<String, CashDriveEntryRuntimeState>> getRuntimeStates() async {
    final raw = await _methods.invokeMethod<Object?>('getRuntimeStates');
    if (raw is! Map) return const {};
    final out = <String, CashDriveEntryRuntimeState>{};
    raw.forEach((k, v) {
      if (k != null && v is Map) {
        final key = k.toString();
        out[key] = CashDriveEntryRuntimeState.fromMap(_asStringMap(v));
      }
    });
    return out;
  }

  Future<void> setPacingMode(String entryId, CashDriveFramePacingMode mode) async {
    await _methods.invokeMethod<void>('setPacingMode', {
      'entryId': entryId,
      'modeId': mode.id,
    });
  }

  Future<void> clearQuarantine(String entryId) async {
    await _methods.invokeMethod<void>('clearQuarantine', {'entryId': entryId});
  }

  Future<void> wipeEntryData(String entryId) async {
    await _methods.invokeMethod<void>('wipeEntryData', {'entryId': entryId});
  }

  Future<List<CashDriveFailureCapsule>> listFailureCapsules(String entryId) async {
    final raw = await _methods.invokeMethod<Object?>('listFailureCapsules', {
      'entryId': entryId,
    });
    if (raw is! List) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map((m) => CashDriveFailureCapsule.fromMap(_asStringMap(m)))
        .toList(growable: false);
  }

  Future<void> launchEntry({
    required CashDriveEntry entry,
    required String expectedManifestSha256,
    required String trustTier,
  }) async {
    await _methods.invokeMethod<void>('launchEntry', {
      'entryId': entry.id,
      'title': entry.title,
      'runtime': entry.runtime.id,
      'entrypoint': entry.entrypoint,
      'cdpakAssetPath': entry.packageInfo.assetPath,
      'cdpakSha256': entry.packageInfo.sha256,
      'needsWasm': entry.capabilities.wasm,
      'failureCapsule': entry.capabilities.failureCapsule,
      'targetFps': entry.capabilities.targetFps,
      'expectedManifestSha256': expectedManifestSha256,
      'trustTier': trustTier,
    });
  }

  Future<Map<String, dynamic>> exportSnapshotSaf({
    required String entryId,
    required Uint8List passphraseBytes,
  }) async {
    try {
      final raw = await _methods.invokeMethod<Object?>('exportSnapshotSaf', {
        'entryId': entryId,
        'passphrase': passphraseBytes,
      });
      if (raw is! Map) return const {'cancelled': true};
      return _asStringMap(raw);
    } finally {
      passphraseBytes.fillRange(0, passphraseBytes.length, 0);
    }
  }

  Future<Map<String, dynamic>> importSnapshotSaf({
    String entryId = '',
    required Uint8List passphraseBytes,
  }) async {
    try {
      final raw = await _methods.invokeMethod<Object?>('importSnapshotSaf', {
        'entryId': entryId,
        'passphrase': passphraseBytes,
      });
      if (raw is! Map) return const {'cancelled': true};
      return _asStringMap(raw);
    } finally {
      passphraseBytes.fillRange(0, passphraseBytes.length, 0);
    }
  }
}
