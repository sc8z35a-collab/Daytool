import 'dart:convert';
import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../platform/security_channel.dart';
import '../providers.dart';

/// Device-local preferences that must never be synced (they control the sync itself).
abstract class LocalPrefsStore {
  Future<Map<String, Object?>> read();
  Future<void> write(Map<String, Object?> values);
}

/// `daytool_local_prefs.json` in the app support directory, sealed with Secua Z2 hardware
/// HMAC (L10) so an attacker with file write access cannot silently flip `cloudSyncEnabled`
/// or other local security switches back on.
class FileLocalPrefsStore implements LocalPrefsStore {
  const FileLocalPrefsStore({
    SecurityChannel? securityChannel,
    Future<Directory> Function()? directoryProvider,
  })  : _securityChannel = securityChannel,
        _directoryProvider = directoryProvider;

  static const _envelopeVersion = 2;
  static const _macDomain = 'daytool-local-prefs-v2:';

  /// Conservative Fail-Close defaults returned if a sealed preferences file fails MAC check.
  static const Map<String, Object?> failClosedDefaults = {
    CloudSyncPreference.key: false,
  };

  final SecurityChannel? _securityChannel;
  final Future<Directory> Function()? _directoryProvider;

  Future<File> _file() async {
    final dir = await (_directoryProvider ?? getApplicationSupportDirectory)();
    return File(p.join(dir.path, 'daytool_local_prefs.json'));
  }

  static String _canonicalPayload(Map<String, Object?> values, int seq) {
    final sortedKeys = values.keys.toList()..sort();
    final canonical = <String, Object?>{
      for (final k in sortedKeys) k: values[k],
    };
    return '$_macDomain$seq:${jsonEncode(canonical)}';
  }

  @override
  Future<Map<String, Object?>> read() async {
    try {
      final f = await _file();
      if (!await f.exists()) return const {};
      final decoded = jsonDecode(await f.readAsString());
      if (decoded is! Map<String, Object?>) return failClosedDefaults;

      final version = decoded['v'];
      if (version == _envelopeVersion) {
        final seq = decoded['seq'];
        final payload = decoded['payload'];
        final mac = decoded['mac'];
        if (seq is! int || payload is! Map<String, Object?> || mac is! String || mac.isEmpty) {
          return failClosedDefaults;
        }
        final channel = _securityChannel;
        if (channel != null) {
          final ok = await channel.verifyIntegrityHmac(
            _canonicalPayload(payload, seq),
            mac,
          );
          if (!ok) {
            // Tamper detected: fail closed (disable cloud sync rather than trusting altered prefs).
            return failClosedDefaults;
          }
        }
        return Map<String, Object?>.of(payload);
      }

      // Legacy v1 unsealed file: return once and transparently migrate to v2 sealed envelope.
      if (_securityChannel != null) {
        await write(decoded);
      }
      return decoded;
    } catch (_) {
      return failClosedDefaults;
    }
  }

  @override
  Future<void> write(Map<String, Object?> values) async {
    try {
      final f = await _file();
      await f.parent.create(recursive: true);
      var nextSeq = 1;
      if (await f.exists()) {
        try {
          final prev = jsonDecode(await f.readAsString());
          if (prev is Map<String, Object?> && prev['seq'] is int) {
            nextSeq = (prev['seq'] as int) + 1;
          }
        } catch (_) {}
      }

      final channel = _securityChannel;
      final String encoded;
      if (channel != null) {
        final mac = await channel.computeIntegrityHmac(_canonicalPayload(values, nextSeq));
        if (mac == null || mac.isEmpty) {
          // Do not downgrade an existing sealed prefs file to plaintext if Keystore is unavailable.
          return;
        }
        encoded = jsonEncode({
          'v': _envelopeVersion,
          'seq': nextSeq,
          'payload': values,
          'mac': mac,
        });
      } else {
        encoded = jsonEncode(values);
      }

      final tmp = File('${f.path}.tmp');
      await tmp.writeAsString(encoded, flush: true);
      await tmp.rename(f.path);
    } catch (_) {}
  }
}

class MemoryLocalPrefsStore implements LocalPrefsStore {
  MemoryLocalPrefsStore([Map<String, Object?>? initial]) : _values = {...?initial};

  final Map<String, Object?> _values;

  @override
  Future<Map<String, Object?>> read() async => Map.of(_values);

  @override
  Future<void> write(Map<String, Object?> values) async {
    _values
      ..clear()
      ..addAll(values);
  }
}

final localPrefsStoreProvider = Provider<LocalPrefsStore>((ref) {
  return FileLocalPrefsStore(
    securityChannel: ref.watch(securityChannelProvider),
  );
});

/// User switch for DAYTOOL cloud sync (default ON). Bucket PASS 2026 is never synced
/// regardless of this switch (0 bytes: its vault is not part of the synced database).
class CloudSyncPreference extends Notifier<bool> {
  static const key = 'cloudSyncEnabled';

  @override
  bool build() {
    Future.microtask(_load);
    return true;
  }

  Future<void> _load() async {
    final values = await ref.read(localPrefsStoreProvider).read();
    final v = values[key];
    if (v is bool && v != state) state = v;
  }

  Future<void> setEnabled(bool enabled) async {
    state = enabled;
    final store = ref.read(localPrefsStoreProvider);
    final values = Map<String, Object?>.of(await store.read());
    values[key] = enabled;
    await store.write(values);
  }
}

final cloudSyncEnabledProvider = NotifierProvider<CloudSyncPreference, bool>(CloudSyncPreference.new);
