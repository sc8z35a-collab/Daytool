import 'dart:async';

import 'package:flutter/services.dart';

import 'cash_drive_models.dart';

/// Platform channel bridge to Android `CashDriveChannelHandler`.
class CashDriveChannel {
  const CashDriveChannel();

  static const MethodChannel _methods = MethodChannel('io.github.sc8z35a.daytool/cash_drive');
  static const EventChannel _events = EventChannel('io.github.sc8z35a.daytool/cash_drive_events');
  static Stream<Map<String, dynamic>>? _runtimeEventsStream;

  static Map<String, dynamic> _asStringMap(Map<dynamic, dynamic> raw) =>
      raw.map((k, v) => MapEntry(k.toString(), v));

  Stream<Map<String, dynamic>> runtimeEvents() {
    return _runtimeEventsStream ??= _events
        .receiveBroadcastStream()
        .where((e) => e is Map)
        .map((e) => _asStringMap(e as Map))
        .asBroadcastStream();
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
    final raw = await _methods.invokeMapMethod<String, dynamic>('probeEnvironment', {
      'expectedManifestSha256': expectedManifestSha256,
      'trustTier': trustTier,
    });
    return CashDriveEnvironment.fromMap(raw ?? const {});
  }

  Future<Map<String, CashDriveEntryRuntimeState>> getRuntimeStates() async {
    final raw = await _methods.invokeMapMethod<String, dynamic>('getRuntimeStates');
    if (raw == null) return const {};
    final out = <String, CashDriveEntryRuntimeState>{};
    for (final e in raw.entries) {
      if (e.value is Map) {
        out[e.key] = CashDriveEntryRuntimeState.fromMap(
          _asStringMap(e.value as Map),
        );
      }
    }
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
    final raw = await _methods.invokeListMethod<dynamic>('listFailureCapsules', {
      'entryId': entryId,
    });
    if (raw == null) return const [];
    return raw
        .whereType<Map>()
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
    final res = await _methods.invokeMapMethod<String, dynamic>('exportSnapshotSaf', {
      'entryId': entryId,
      'passphrase': passphraseBytes,
    });
    return res ?? const {'cancelled': true};
  }

  Future<Map<String, dynamic>> importSnapshotSaf({
    String entryId = '',
    required Uint8List passphraseBytes,
  }) async {
    final res = await _methods.invokeMapMethod<String, dynamic>('importSnapshotSaf', {
      'entryId': entryId,
      'passphrase': passphraseBytes,
    });
    return res ?? const {'cancelled': true};
  }
}
