import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';

import 'package:crypto/crypto.dart' as crypto;
import 'package:drift/drift.dart';
import 'package:drift/native.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:sqlite3/sqlite3.dart' as sqlite;

import '../platform/security_channel.dart';

/// Thrown when encrypted database support (`SQLite3MultipleCiphers`) is unavailable
/// or the encryption key cannot be verified (Fail-Close, Secua Z2 L10 / Q18:A).
class EncryptedDatabaseException implements Exception {
  const EncryptedDatabaseException(this.message);

  final String message;

  @override
  String toString() => 'EncryptedDatabaseException: $message';
}

/// Abstract key-value store for the DB master seed so tests stay deterministic.
abstract class DatabaseSeedStore {
  Future<String?> read(String key);
  Future<void> write(String key, String value);
}

class SecureStorageDatabaseSeedStore implements DatabaseSeedStore {
  const SecureStorageDatabaseSeedStore([FlutterSecureStorage? storage])
      : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(resetOnError: false),
            );

  final FlutterSecureStorage _storage;

  @override
  Future<String?> read(String key) => _storage.read(key: key);

  @override
  Future<void> write(String key, String value) =>
      _storage.write(key: key, value: value);
}

class MemoryDatabaseSeedStore implements DatabaseSeedStore {
  final Map<String, String> _map = {};

  @override
  Future<String?> read(String key) async => _map[key];

  @override
  Future<void> write(String key, String value) async {
    _map[key] = value;
  }
}

/// Manages the 256-bit SQLite encryption key (Secua Z2 L10 + Novel Idea #1 Tier-1 KDF).
///
/// The random 32-byte seed is held in AndroidKeyStore-backed `FlutterSecureStorage`
/// (`resetOnError: false`). When available on Android, it is passed into Secua Z2's
/// Tier-1 Persistent Integrity-Coupled KDF (`signingPin + deviceLocked + bootState`,
/// domain `daytool-db-v1`), so OS OTA and signed app updates derive the identical key
/// while re-signed clones or unlocked bootloaders derive a different key.
class DatabaseKeyManager {
  DatabaseKeyManager({
    DatabaseSeedStore? seedStore,
    SecurityChannel? securityChannel,
  })  : _seedStore = seedStore ?? const SecureStorageDatabaseSeedStore(),
        _securityChannel = securityChannel;

  static const _seedKey = 'daytool_db_master_seed_v1';
  static const _kdfDomain = 'daytool-db-v1';

  final DatabaseSeedStore _seedStore;
  final SecurityChannel? _securityChannel;
  Future<String>? _inFlightKey;
  bool? _inFlightAllowCreate;

  Future<String> getOrCreateKeyHex({bool allowCreate = true}) {
    final existing = _inFlightKey;
    if (existing != null && _inFlightAllowCreate == allowCreate) return existing;
    final next = _getOrCreateKeyHexInternal(allowCreate: allowCreate);
    _inFlightKey = next;
    _inFlightAllowCreate = allowCreate;
    return next.whenComplete(() {
      if (identical(_inFlightKey, next)) {
        _inFlightKey = null;
        _inFlightAllowCreate = null;
      }
    });
  }

  Future<String> _getOrCreateKeyHexInternal({required bool allowCreate}) async {
    var seedHex = (await _seedStore.read(_seedKey))?.trim();
    if (seedHex == null || !isValidHex64(seedHex)) {
      if (!allowCreate) {
        throw const EncryptedDatabaseException(
          'Existing encrypted database master seed is missing or corrupted (Fail-Close).',
        );
      }
      final rng = Random.secure();
      final bytes = List<int>.generate(32, (_) => rng.nextInt(256));
      try {
        seedHex = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
      } finally {
        bytes.fillRange(0, bytes.length, 0);
      }
      await _seedStore.write(_seedKey, seedHex);
    } else {
      seedHex = seedHex.toLowerCase();
    }

    final channel = _securityChannel;
    if (channel != null) {
      final coupled = await channel.derivePersistentSubkey(
        ikmHex: seedHex,
        domain: _kdfDomain,
      );
      if (coupled == null || !isValidHex64(coupled)) {
        throw const EncryptedDatabaseException(
          'Failed to derive Tier-1 persistent database key (Fail-Close).',
        );
      }
      return coupled.toLowerCase();
    }

    // Deterministic domain-separated fallback when native channel is unavailable (host tests).
    final fallbackDigest = crypto.sha256.convert(
      utf8.encode('SECUA-Z2-DB-FALLBACK-v1:$seedHex'),
    );
    return fallbackDigest.toString().toLowerCase();
  }

  static final RegExp _hex64Pattern = RegExp(r'^[0-9a-fA-F]{64}$');

  static bool isValidHex64(String value) =>
      value.length == 64 && _hex64Pattern.hasMatch(value);
}

/// Verifies `SQLite3MultipleCiphers` is linked and active on [db].
void assertSqliteEncryptionActive(sqlite.Database db) {
  final rows = db.select('PRAGMA cipher;');
  if (rows.isEmpty) {
    throw const EncryptedDatabaseException(
      'SQLite3MultipleCiphers is not linked (PRAGMA cipher returned empty).',
    );
  }
}

/// Applies the 256-bit raw hex key to an opened `SQLite3MultipleCiphers` database
/// and verifies the key can read the schema (Fail-Close on wrong key or missing cipher).
void applyDatabaseKey(sqlite.Database db, String keyHex) {
  if (!DatabaseKeyManager.isValidHex64(keyHex)) {
    throw const EncryptedDatabaseException('Invalid 256-bit hex key');
  }
  assertSqliteEncryptionActive(db);
  db.execute("PRAGMA key = \"x'${keyHex.toLowerCase()}'\";");
  // Force header/page-1 decryption check right away.
  db.select('SELECT count(*) FROM sqlite_master;');
}

/// Atomically migrates a legacy plaintext SQLite DB (`daytool_local.sqlite`) into
/// an encrypted SQLite3MultipleCiphers DB (`daytool_local_enc.sqlite`) without data loss.
///
/// Steps:
/// 1. If [encryptedFile] already exists, clean up any leftover [plaintextFile] + WAL/SHM.
/// 2. Otherwise, if [plaintextFile] exists:
///    - Open plaintext DB and run `VACUUM INTO` into a sibling temp file (flushes WAL).
///    - Open the temp file and run `PRAGMA rekey = "x'<keyHex>'"` to encrypt all pages in place.
///    - Verify reopening the temp file with `PRAGMA key` succeeds.
///    - Atomically rename temp file -> [encryptedFile].
///    - Overwrite and delete legacy [plaintextFile] (+ `-wal` / `-shm`).
void migratePlaintextToEncryptedIfNeeded({
  required File plaintextFile,
  required File encryptedFile,
  required String keyHex,
}) {
  if (!DatabaseKeyManager.isValidHex64(keyHex)) {
    throw const EncryptedDatabaseException('Invalid 256-bit hex key');
  }
  if (p.canonicalize(plaintextFile.path) == p.canonicalize(encryptedFile.path)) {
    throw const EncryptedDatabaseException(
      'Plaintext and encrypted database paths must be distinct.',
    );
  }
  if (FileSystemEntity.isLinkSync(plaintextFile.path) ||
      FileSystemEntity.isLinkSync(encryptedFile.path)) {
    throw const EncryptedDatabaseException(
      'Refusing to migrate database through symbolic link.',
    );
  }
  if (encryptedFile.existsSync()) {
    final encLen = encryptedFile.lengthSync();
    final plainExists = plaintextFile.existsSync();
    if (encLen == 0 && plainExists && plaintextFile.lengthSync() > 0) {
      // Remove empty stub left by an aborted open and proceed migrating plaintext.
      _secureDeleteSqliteSet(encryptedFile);
    } else if (encLen > 0) {
      if (plainExists) {
        // Verify the encrypted DB actually opens with `keyHex` before deleting plaintext.
        final verifyDb = sqlite.sqlite3.open(encryptedFile.path);
        try {
          applyDatabaseKey(verifyDb, keyHex);
        } finally {
          verifyDb.close();
        }
      }
      _secureDeleteSqliteSet(plaintextFile);
      return;
    } else {
      return;
    }
  }
  if (!plaintextFile.existsSync()) {
    return;
  }

  final tmpFile = File('${encryptedFile.path}.migrating');
  _secureDeleteSqliteSet(tmpFile);
  encryptedFile.parent.createSync(recursive: true);

  try {
    // 1. Consolidate plaintext DB (including any WAL frames) into a standalone temp copy.
    final plainDb = sqlite.sqlite3.open(plaintextFile.path);
    try {
      assertSqliteEncryptionActive(plainDb);
      final escapedTmp = tmpFile.path.replaceAll("'", "''");
      plainDb.execute("VACUUM INTO '$escapedTmp';");
    } finally {
      plainDb.close();
    }

    // 2. Encrypt the standalone temp copy in-place via SQLite3MultipleCiphers `PRAGMA rekey`.
    final rekeyDb = sqlite.sqlite3.open(tmpFile.path);
    try {
      assertSqliteEncryptionActive(rekeyDb);
      rekeyDb.execute("PRAGMA rekey = \"x'${keyHex.toLowerCase()}'\";");
    } finally {
      rekeyDb.close();
    }

    // 3. Verify the encrypted copy opens cleanly with the key before replacing/deleting plaintext.
    final verifyDb = sqlite.sqlite3.open(tmpFile.path);
    try {
      applyDatabaseKey(verifyDb, keyHex);
    } finally {
      verifyDb.close();
    }

    // 4. Atomic swap into final encrypted path and clean up legacy plaintext files.
    tmpFile.renameSync(encryptedFile.path);
    _secureDeleteSqliteSet(tmpFile);
    _secureDeleteSqliteSet(plaintextFile);
  } catch (e) {
    _secureDeleteSqliteSet(tmpFile);
    rethrow;
  }
}

void _secureDeleteSqliteSet(File base) {
  for (final suffix in const ['', '-wal', '-shm', '-journal']) {
    final f = suffix.isEmpty ? base : File('${base.path}$suffix');
    try {
      if (FileSystemEntity.isLinkSync(f.path)) {
        Link(f.path).deleteSync();
        continue;
      }
      if (f.existsSync()) {
        final len = f.lengthSync();
        if (len > 0) {
          // Open without O_TRUNC (`append` + seek 0) so existing blocks are overwritten in place.
          final raf = f.openSync(mode: FileMode.append);
          try {
            raf.setPositionSync(0);
            final zeros = List<int>.filled(len < 65536 ? len : 65536, 0);
            var remaining = len;
            while (remaining > 0) {
              final chunk = remaining < zeros.length ? remaining : zeros.length;
              raf.writeFromSync(zeros, 0, chunk);
              remaining -= chunk;
            }
            raf.flushSync();
          } finally {
            raf.closeSync();
          }
        }
        f.deleteSync();
      }
    } catch (_) {
      try {
        if (FileSystemEntity.isLinkSync(f.path)) {
          Link(f.path).deleteSync();
        } else if (f.existsSync()) {
          f.deleteSync();
        }
      } catch (_) {}
    }
  }
}

/// Top-level factory so the `setup` closure passed to [NativeDatabase.createInBackground]
/// captures ONLY the sendable [keyHex] string and never an outer scope or FFI handle.
void Function(sqlite.Database) _encryptedSetupForKey(String keyHex) {
  return (rawDb) {
    applyDatabaseKey(rawDb, keyHex);
    rawDb.execute('PRAGMA journal_mode = WAL;');
    rawDb.execute('PRAGMA foreign_keys = ON;');
  };
}

/// Opens the encrypted Drift [QueryExecutor] for `AppDatabase` (Secua Z2 L10 / Q18:A).
///
/// Automatically migrates any legacy plaintext `daytool_local.sqlite` created by prior
/// versions of DAYTOOL into `daytool_local_enc.sqlite` before opening Drift.
QueryExecutor openEncryptedAppDatabase({
  DatabaseKeyManager? keyManager,
  Future<Directory> Function()? directoryProvider,
}) {
  final manager = keyManager ?? DatabaseKeyManager();
  final dirFn = directoryProvider ?? getApplicationDocumentsDirectory;
  return LazyDatabase(() async {
    final dir = await dirFn();
    final legacyPlaintext = File(p.join(dir.path, 'daytool_local.sqlite'));
    final encryptedFile = File(p.join(dir.path, 'daytool_local_enc.sqlite'));
    if (FileSystemEntity.isLinkSync(legacyPlaintext.path) ||
        FileSystemEntity.isLinkSync(encryptedFile.path)) {
      throw const EncryptedDatabaseException(
        'Refusing to open database through symbolic link.',
      );
    }
    await encryptedFile.parent.create(recursive: true);

    final existingEncDb =
        await encryptedFile.exists() && await encryptedFile.length() > 0;
    final keyHex = await manager.getOrCreateKeyHex(allowCreate: !existingEncDb);

    if (await legacyPlaintext.exists()) {
      final plainPath = legacyPlaintext.path;
      final encPath = encryptedFile.path;
      await Isolate.run(
        () => migratePlaintextToEncryptedIfNeeded(
          plaintextFile: File(plainPath),
          encryptedFile: File(encPath),
          keyHex: keyHex,
        ),
      );
    }

    return NativeDatabase.createInBackground(
      encryptedFile,
      setup: _encryptedSetupForKey(keyHex),
    );
  });
}
