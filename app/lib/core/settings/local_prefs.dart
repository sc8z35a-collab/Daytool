import 'dart:convert';
import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

/// Device-local preferences that must never be synced (they control the sync itself).
abstract class LocalPrefsStore {
  Future<Map<String, Object?>> read();
  Future<void> write(Map<String, Object?> values);
}

/// `daytool_local_prefs.json` in the app support directory.
class FileLocalPrefsStore implements LocalPrefsStore {
  const FileLocalPrefsStore();

  Future<File> _file() async {
    final dir = await getApplicationSupportDirectory();
    return File(p.join(dir.path, 'daytool_local_prefs.json'));
  }

  @override
  Future<Map<String, Object?>> read() async {
    try {
      final f = await _file();
      if (!await f.exists()) return const {};
      final decoded = jsonDecode(await f.readAsString());
      return decoded is Map<String, Object?> ? decoded : const {};
    } catch (_) {
      return const {};
    }
  }

  @override
  Future<void> write(Map<String, Object?> values) async {
    try {
      final f = await _file();
      final tmp = File('${f.path}.tmp');
      await tmp.writeAsString(jsonEncode(values), flush: true);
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

final localPrefsStoreProvider = Provider<LocalPrefsStore>((ref) => const FileLocalPrefsStore());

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
