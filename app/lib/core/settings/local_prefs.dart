import 'dart:async';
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
  static const int maxPrefsBytes = 65536;
  static final Map<String, Future<void>> _writeQueues = {};
  static int _tmpCounter = 0;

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

  static Object? _canonicalizeValue(Object? value) {
    if (value is Map) {
      final entries = value.entries
          .map((e) => MapEntry(e.key.toString(), _canonicalizeValue(e.value)))
          .toList()
        ..sort((a, b) => a.key.compareTo(b.key));
      return <String, Object?>{
        for (final entry in entries) entry.key: entry.value,
      };
    }
    if (value is List) {
      return value.map(_canonicalizeValue).toList(growable: false);
    }
    return value;
  }

  static String _canonicalPayload(Map<String, Object?> values, int seq) {
    final canonical = _canonicalizeValue(values);
    return '$_macDomain$seq:${jsonEncode(canonical)}';
  }

  static Future<T> _serializePath<T>(String path, Future<T> Function() action) {
    final key = p.canonicalize(path);
    final previous = _writeQueues[key] ?? Future<void>.value();
    final completer = Completer<T>();
    final next = previous.catchError((_) {}).then((_) async {
      try {
        completer.complete(await action());
      } catch (e, st) {
        completer.completeError(e, st);
      }
    });
    _writeQueues[key] = next.whenComplete(() {
      if (identical(_writeQueues[key], next)) {
        _writeQueues.remove(key);
      }
    });
    return completer.future;
  }

  @override
  Future<Map<String, Object?>> read() async {
    try {
      final f = await _file();
      return await _serializePath(f.path, () async {
        if (FileSystemEntity.isLinkSync(f.path)) return failClosedDefaults;
        if (!await f.exists()) return const <String, Object?>{};
        final len = await f.length();
        if (len > maxPrefsBytes) return failClosedDefaults;
        final decoded = jsonDecode(await f.readAsString());
        if (decoded is! Map<String, Object?>) return failClosedDefaults;

        final version = decoded['v'];
        if (version == _envelopeVersion) {
          final seq = decoded['seq'];
          final payload = decoded['payload'];
          final mac = decoded['mac'];
          if (seq is! int ||
              seq < 1 ||
              payload is! Map<String, Object?> ||
              mac is! String ||
              mac.isEmpty) {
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

        // Reject tampered/downgraded v2 envelopes (e.g. altered version or stripped fields).
        if (decoded.containsKey('v') ||
            decoded.containsKey('mac') ||
            decoded.containsKey('seq') ||
            decoded.containsKey('payload')) {
          return failClosedDefaults;
        }

        // Legacy v1 unsealed file: never allow an unsealed file to act as a signing oracle
        // to enable cloud sync when hardware sealing is active; only fail-safe (false)
        // legacy entries migrate cleanly to a v2 sealed envelope.
        if (_securityChannel != null) {
          if (decoded[CloudSyncPreference.key] != false) {
            return failClosedDefaults;
          }
          try {
            await _writeUnlocked(f, decoded);
          } catch (_) {}
        }
        return Map<String, Object?>.of(decoded);
      });
    } catch (_) {
      return failClosedDefaults;
    }
  }

  @override
  Future<void> write(Map<String, Object?> values) async {
    final f = await _file();
    await _serializePath(f.path, () => _writeUnlocked(f, values));
  }

  static const int _maxSeq = 0x7ffffffffffffffe;

  Future<void> _writeUnlocked(File f, Map<String, Object?> values) async {
    File? tmp;
    try {
      if (FileSystemEntity.isLinkSync(f.path)) {
        throw FileSystemException('Refusing to write local prefs through symbolic link', f.path);
      }
      await f.parent.create(recursive: true);
      var nextSeq = 1;
      if (await f.exists()) {
        try {
          if (await f.length() <= maxPrefsBytes) {
            final prev = jsonDecode(await f.readAsString());
            if (prev is Map<String, Object?> && prev['seq'] is int) {
              final prevSeq = prev['seq'] as int;
              if (prevSeq >= 1) {
                nextSeq = prevSeq < _maxSeq ? prevSeq + 1 : _maxSeq;
              }
            }
          }
        } catch (_) {}
      }

      final channel = _securityChannel;
      final String encoded;
      if (channel != null) {
        final mac = await channel.computeIntegrityHmac(_canonicalPayload(values, nextSeq));
        if (mac == null || mac.isEmpty) {
          // Do not downgrade an existing sealed prefs file to plaintext or silently succeed.
          throw StateError('Unable to compute hardware HMAC for local prefs (Fail-Close).');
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

      final nonce = ++_tmpCounter;
      tmp = File('${f.path}.${DateTime.now().microsecondsSinceEpoch}.$nonce.tmp');
      await tmp.writeAsString(encoded, flush: true);
      if (FileSystemEntity.isLinkSync(f.path)) {
        throw FileSystemException('Refusing to replace symbolic link', f.path);
      }
      await tmp.rename(f.path);
    } catch (_) {
      if (tmp != null) {
        try {
          if (await tmp.exists()) await tmp.delete();
        } catch (_) {}
      }
      rethrow;
    }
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

  Future<bool>? _loadFuture;
  bool _hasLocalOverride = false;
  Future<void> _writeChain = Future<void>.value();

  @override
  bool build() {
    _hasLocalOverride = false;
    _loadFuture = null;
    _writeChain = Future<void>.value();
    Future.microtask(() => unawaited(ensureLoaded().catchError((_) => false)));
    return true;
  }

  /// Waits for the initial disk/HMAC read to complete and returns the authoritative setting.
  Future<bool> ensureLoaded() async {
    final existing = _loadFuture;
    if (existing != null) {
      await existing;
      return ref.mounted ? state : false;
    }
    final next = _load();
    _loadFuture = next;
    await next;
    return ref.mounted ? state : false;
  }

  Future<bool> _load() async {
    if (!ref.mounted) return false;
    final store = ref.read(localPrefsStoreProvider);
    try {
      final values = await store.read();
      if (!ref.mounted) return false;
      final v = values[key];
      final loaded = v is bool ? v : true;
      if (!_hasLocalOverride && loaded != state) {
        state = loaded;
      }
      return state;
    } catch (_) {
      _loadFuture = null;
      if (!ref.mounted) return false;
      if (!_hasLocalOverride && state != false) {
        state = false;
      }
      return state;
    }
  }

  Future<void> setEnabled(bool enabled) async {
    if (!ref.mounted) return;
    final prevState = state;
    _hasLocalOverride = true;
    state = enabled;
    final store = ref.read(localPrefsStoreProvider);
    final nextWrite = _writeChain.catchError((_) {}).then((_) async {
      Map<String, Object?> values;
      try {
        values = Map<String, Object?>.of(await store.read());
      } catch (_) {
        values = <String, Object?>{};
      }
      values[key] = enabled;
      await store.write(values);
    });
    _writeChain = nextWrite;
    try {
      await nextWrite;
    } catch (_) {
      // Fail-closed: if turning sync ON failed to persist, roll back; if turning sync OFF
      // failed to persist, keep in-memory false while surfacing the persistence error.
      if (ref.mounted && enabled) {
        state = prevState;
      }
      rethrow;
    }
  }
}

final cloudSyncEnabledProvider = NotifierProvider<CloudSyncPreference, bool>(CloudSyncPreference.new);
