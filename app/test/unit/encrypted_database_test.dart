import 'dart:convert';
import 'dart:io';

import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/db/encrypted_database.dart';
import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:sqlite3/sqlite3.dart' as sqlite;

void main() {
  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });
  test('SQLite3MultipleCiphers encrypts AppDatabase on disk and rejects wrong key', () async {
    final tempDir = await Directory.systemTemp.createTemp('daytool_enc_db_test_');
    addTearDown(() async {
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    });

    final seedStore = MemoryDatabaseSeedStore();
    final keyManager = DatabaseKeyManager(seedStore: seedStore);
    const secretValue = 'TOP_SECRET_TIMELINE_DRAFT_VALUE_999';

    final db = AppDatabase(
      openEncryptedAppDatabase(
        keyManager: keyManager,
        directoryProvider: () async => tempDir,
      ),
    );
    await db.upsertLocalSetting('secret_key', secretValue, nowMs: 123456);
    await db.saveTimelineDraft(
      draftId: 'draft-1',
      title: 'Private Vacation Edit',
      settingsJson: '{"secret":"$secretValue"}',
      orderedClipJsonEntries: const [MapEntry('clip-1', '{"uri":"content://private/1"}')],
    );
    await db.close();

    final encFile = File(p.join(tempDir.path, 'daytool_local_enc.sqlite'));
    expect(encFile.existsSync(), isTrue);

    // 1. Raw bytes on disk must NOT contain the SQLite plaintext header or secret strings.
    final rawBytes = encFile.readAsBytesSync();
    final asciiView = latin1.decode(rawBytes, allowInvalid: true);
    expect(asciiView.startsWith('SQLite format 3'), isFalse);
    expect(asciiView.contains(secretValue), isFalse);
    expect(asciiView.contains('Private Vacation Edit'), isFalse);

    // 2. Opening without the key or with a wrong key MUST fail.
    final wrongDb = sqlite.sqlite3.open(encFile.path);
    try {
      expect(
        () => applyDatabaseKey(wrongDb, '00' * 32),
        throwsA(isA<sqlite.SqliteException>()),
      );
    } finally {
      wrongDb.close();
    }

    // 3. Reopening with the same key manager reads all rows cleanly.
    final reopened = AppDatabase(
      openEncryptedAppDatabase(
        keyManager: keyManager,
        directoryProvider: () async => tempDir,
      ),
    );
    final setting = await reopened.getSetting('secret_key');
    final draft = await reopened.loadTimelineDraft('draft-1');
    expect(setting?.settingValue, secretValue);
    expect(draft.draft?.title, 'Private Vacation Edit');
    expect(draft.items.length, 1);
    await reopened.close();
  });

  test('Losslessly migrates legacy plaintext daytool_local.sqlite to encrypted DB and deletes plaintext', () async {
    final tempDir = await Directory.systemTemp.createTemp('daytool_migrate_db_test_');
    addTearDown(() async {
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    });

    final legacyFile = File(p.join(tempDir.path, 'daytool_local.sqlite'));
    const sentinel = 'LEGACY_USER_SETTING_MUST_SURVIVE_MIGRATION';

    // Create a legacy plaintext AppDatabase.
    final legacyDb = AppDatabase(NativeDatabase(legacyFile));
    await legacyDb.upsertLocalSetting('theme_mode', sentinel, nowMs: 42);
    await legacyDb.setMeta('last_synced_at', '987654');
    await legacyDb.close();

    // Confirm legacy file starts with plaintext SQLite magic and contains sentinel.
    expect(
      latin1.decode(legacyFile.readAsBytesSync(), allowInvalid: true).startsWith('SQLite format 3'),
      isTrue,
    );

    // Open through encrypted loader -> triggers atomic lossless migration.
    final keyManager = DatabaseKeyManager(seedStore: MemoryDatabaseSeedStore());
    final migratedDb = AppDatabase(
      openEncryptedAppDatabase(
        keyManager: keyManager,
        directoryProvider: () async => tempDir,
      ),
    );

    final migratedSetting = await migratedDb.getSetting('theme_mode');
    final syncedAt = await migratedDb.getLastSyncedAt();
    expect(migratedSetting?.settingValue, sentinel);
    expect(syncedAt, 987654);
    await migratedDb.close();

    // Legacy plaintext file is removed, encrypted file exists and hides sentinel.
    expect(legacyFile.existsSync(), isFalse);
    final encFile = File(p.join(tempDir.path, 'daytool_local_enc.sqlite'));
    expect(encFile.existsSync(), isTrue);
    final encBytes = latin1.decode(encFile.readAsBytesSync(), allowInvalid: true);
    expect(encBytes.startsWith('SQLite format 3'), isFalse);
    expect(encBytes.contains(sentinel), isFalse);
  });
}
