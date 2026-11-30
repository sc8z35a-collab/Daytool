import 'package:drift/drift.dart';
import 'package:drift_flutter/drift_flutter.dart';

part 'app_database.g.dart';

/// Sync status flags for offline-first delta synchronization.
class SyncFlag {
  const SyncFlag._();

  static const int synced = 0;
  static const int pendingUpsert = 1;
  static const int pendingDelete = 2;
}

class UserSettingsTable extends Table {
  @override
  String get tableName => 'user_settings';

  TextColumn get settingKey => text()();
  TextColumn get settingValue => text()();
  IntColumn get updatedAt => integer()();
  IntColumn get deletedAt => integer().nullable()();
  IntColumn get syncStatus =>
      integer().withDefault(const Constant(SyncFlag.pendingUpsert))();

  @override
  Set<Column> get primaryKey => {settingKey};
}

class ExportLogsTable extends Table {
  @override
  String get tableName => 'export_logs';

  TextColumn get id => text()();
  TextColumn get deviceId => text()();
  TextColumn get toolId => text().withDefault(const Constant('media_concat'))();
  IntColumn get startedAt => integer()();
  IntColumn get finishedAt => integer()();
  IntColumn get elapsedMs => integer()();
  IntColumn get itemCount => integer()();
  IntColumn get totalDurationMs => integer()();
  TextColumn get aspectRatioLabel => text()();
  IntColumn get width => integer()();
  IntColumn get height => integer()();
  IntColumn get fps => integer()();
  TextColumn get fitMode => text()();
  TextColumn get container => text()();
  TextColumn get videoCodec => text()();
  TextColumn get encoderBackend => text()();
  TextColumn get encoderName => text()();
  IntColumn get videoBitrateBps => integer()();
  IntColumn get audioBitrateBps => integer()();

  /// Stage 2 audio codec id (`aac`, `opus`, `none`, ...). Added in schema v2;
  /// null for logs written before v2 or pulled from a server that lacks the field.
  TextColumn get audioCodec => text().nullable()();
  IntColumn get predictedSizeBytes => integer()();
  IntColumn get actualSizeBytes => integer().nullable()();
  TextColumn get status => text()();
  TextColumn get errorMessage => text().nullable()();
  TextColumn get outputDisplayName => text().nullable()();
  IntColumn get createdAt => integer()();
  IntColumn get updatedAt => integer()();
  IntColumn get deletedAt => integer().nullable()();
  IntColumn get syncStatus =>
      integer().withDefault(const Constant(SyncFlag.pendingUpsert))();

  @override
  Set<Column> get primaryKey => {id};
}

class SyncMetaTable extends Table {
  @override
  String get tableName => 'sync_meta';

  TextColumn get key => text()();
  TextColumn get value => text()();

  @override
  Set<Column> get primaryKey => {key};
}

/// Local-only timeline draft header (never uploaded to D1).
class TimelineDraftsTable extends Table {
  @override
  String get tableName => 'timeline_drafts';

  TextColumn get id => text()();
  TextColumn get title => text()();
  TextColumn get settingsJson => text()();
  IntColumn get updatedAt => integer()();

  @override
  Set<Column> get primaryKey => {id};
}

/// Local-only timeline draft clips (never uploaded to D1).
class TimelineDraftItemsTable extends Table {
  @override
  String get tableName => 'timeline_draft_items';

  TextColumn get id => text()();
  TextColumn get draftId => text()();
  IntColumn get position => integer()();
  TextColumn get clipJson => text()();

  /// Clip ids are only unique inside one draft (v1 used `{id}` alone, so saving a
  /// draft that shared a clip with another auto-save failed on the UNIQUE constraint).
  @override
  Set<Column> get primaryKey => {draftId, id};
}

@DriftDatabase(
  tables: [
    UserSettingsTable,
    ExportLogsTable,
    SyncMetaTable,
    TimelineDraftsTable,
    TimelineDraftItemsTable,
  ],
)
class AppDatabase extends _$AppDatabase {
  AppDatabase([QueryExecutor? executor]) : super(executor ?? _openConnection());

  /// Maximum rows per table in one sync request (the Worker rejects more than 200).
  static const int syncBatchLimit = 200;

  @override
  int get schemaVersion => 2;

  @override
  MigrationStrategy get migration => MigrationStrategy(
    onCreate: (m) => m.createAll(),
    onUpgrade: (m, from, to) async {
      if (from < 2) {
        await m.addColumn(exportLogsTable, exportLogsTable.audioCodec);
        // Rebuild with the composite (draft_id, id) primary key, copying rows.
        await m.alterTable(TableMigration(timelineDraftItemsTable));
      }
    },
  );

  static QueryExecutor _openConnection() {
    return driftDatabase(name: 'daytool_local');
  }

  // --- Sync Meta Helpers ---

  Future<String?> getMeta(String key) async {
    final row = await (select(
      syncMetaTable,
    )..where((t) => t.key.equals(key))).getSingleOrNull();
    return row?.value;
  }

  Future<void> setMeta(String key, String value) async {
    await into(syncMetaTable).insertOnConflictUpdate(
      SyncMetaTableCompanion.insert(key: key, value: value),
    );
  }

  Future<int> getLastSyncedAt() async {
    final raw = await getMeta('last_synced_at');
    return int.tryParse(raw ?? '0') ?? 0;
  }

  Future<void> setLastSyncedAt(int epochMs) async {
    await setMeta('last_synced_at', epochMs.toString());
  }

  /// Binds local sync state to [userId] (the signed-in account).
  ///
  /// The delta cursor and device-profile hash belong to one account. When another
  /// account signs in on this device, the cursor is reset (full pull of the new
  /// account) and rows still pending from the previous account are kept local
  /// instead of being uploaded into the new account. Returns true when it changed.
  Future<bool> bindSyncOwner(String userId) async {
    final owner = await getMeta('sync_owner_user_id');
    if (owner == userId) return false;
    await transaction(() async {
      if (owner != null) {
        await (update(userSettingsTable)
              ..where((t) => t.syncStatus.isNotValue(SyncFlag.synced)))
            .write(const UserSettingsTableCompanion(syncStatus: Value(SyncFlag.synced)));
        await (update(exportLogsTable)
              ..where((t) => t.syncStatus.isNotValue(SyncFlag.synced)))
            .write(const ExportLogsTableCompanion(syncStatus: Value(SyncFlag.synced)));
      }
      await setMeta('last_synced_at', '0');
      await (delete(syncMetaTable)..where((t) => t.key.equals('last_device_spec_hash'))).go();
      await setMeta('sync_owner_user_id', userId);
    });
    return true;
  }

  // --- User Settings Helpers ---

  Future<void> upsertLocalSetting(
    String key,
    String jsonValue, {
    int? nowMs,
  }) async {
    final ts = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    await into(userSettingsTable).insertOnConflictUpdate(
      UserSettingsTableCompanion.insert(
        settingKey: key,
        settingValue: jsonValue,
        updatedAt: ts,
        deletedAt: const Value(null),
        syncStatus: const Value(SyncFlag.pendingUpsert),
      ),
    );
  }

  Future<UserSettingsTableData?> getSetting(String key) async {
    final row =
        await (select(userSettingsTable)
              ..where((t) => t.settingKey.equals(key) & t.deletedAt.isNull()))
            .getSingleOrNull();
    return row;
  }

  Future<List<UserSettingsTableData>> getPendingSettings({int? limit}) {
    final query = select(userSettingsTable)
      ..where((t) => t.syncStatus.isNotValue(SyncFlag.synced))
      ..orderBy([(t) => OrderingTerm.asc(t.updatedAt)]);
    if (limit != null) query.limit(limit);
    return query.get();
  }

  /// Applies server rows, but never overwrites a local row that still has
  /// unsent changes: those are uploaded on the next round and the server
  /// resolves the conflict (last write to reach the server wins).
  Future<void> applyRemoteSettings(
    List<Map<String, dynamic>> remoteSettings,
  ) async {
    await batch((b) {
      for (final item in remoteSettings) {
        final row = UserSettingsTableCompanion.insert(
          settingKey: item['settingKey'] as String,
          settingValue: item['settingValue'] as String,
          updatedAt: item['updatedAt'] as int,
          deletedAt: Value(item['deletedAt'] as int?),
          syncStatus: const Value(SyncFlag.synced),
        );
        b.insert(
          userSettingsTable,
          row,
          onConflict: DoUpdate<$UserSettingsTableTable, UserSettingsTableData>(
            (_) => row,
            where: (old) => old.syncStatus.equals(SyncFlag.synced),
          ),
        );
      }
    });
  }

  /// Marks uploaded settings as synced only if they were not edited again while
  /// the request was in flight (compare-and-set on `updatedAt`).
  Future<void> markSettingsSynced(
    Map<String, int> uploadedUpdatedAtByKey,
  ) async {
    if (uploadedUpdatedAtByKey.isEmpty) return;
    await transaction(() async {
      for (final entry in uploadedUpdatedAtByKey.entries) {
        await (update(userSettingsTable)..where(
              (t) =>
                  t.settingKey.equals(entry.key) &
                  t.updatedAt.equals(entry.value),
            ))
            .write(
              const UserSettingsTableCompanion(
                syncStatus: Value(SyncFlag.synced),
              ),
            );
      }
    });
  }

  // --- Export Logs Helpers ---

  Future<void> insertExportLog(ExportLogsTableCompanion entry) async {
    await into(exportLogsTable).insertOnConflictUpdate(entry);
  }

  Stream<List<ExportLogsTableData>> watchExportLogs() {
    return (select(exportLogsTable)
          ..where((t) => t.deletedAt.isNull())
          ..orderBy([(t) => OrderingTerm.desc(t.startedAt)]))
        .watch();
  }

  Future<List<ExportLogsTableData>> getExportLogs() {
    return (select(exportLogsTable)
          ..where((t) => t.deletedAt.isNull())
          ..orderBy([(t) => OrderingTerm.desc(t.startedAt)]))
        .get();
  }

  Future<List<ExportLogsTableData>> getPendingExportLogs({int? limit}) {
    final query = select(exportLogsTable)
      ..where((t) => t.syncStatus.isNotValue(SyncFlag.synced))
      ..orderBy([(t) => OrderingTerm.asc(t.updatedAt)]);
    if (limit != null) query.limit(limit);
    return query.get();
  }

  Future<void> softDeleteExportLog(String id, {int? nowMs}) async {
    final ts = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    await (update(exportLogsTable)..where((t) => t.id.equals(id))).write(
      ExportLogsTableCompanion(
        deletedAt: Value(ts),
        updatedAt: Value(ts),
        syncStatus: const Value(SyncFlag.pendingDelete),
      ),
    );
  }

  /// Compare-and-set on `updatedAt`, see [markSettingsSynced].
  Future<void> markExportLogsSynced(
    Map<String, int> uploadedUpdatedAtById,
  ) async {
    if (uploadedUpdatedAtById.isEmpty) return;
    await transaction(() async {
      for (final entry in uploadedUpdatedAtById.entries) {
        await (update(exportLogsTable)..where(
              (t) => t.id.equals(entry.key) & t.updatedAt.equals(entry.value),
            ))
            .write(
              const ExportLogsTableCompanion(
                syncStatus: Value(SyncFlag.synced),
              ),
            );
      }
    });
  }

  /// Applies server rows without clobbering unsent local edits (see
  /// [applyRemoteSettings]). `audioCodec` is only written when the server sent it,
  /// so a server without that column never erases the locally recorded codec.
  Future<void> applyRemoteExportLogs(
    List<Map<String, dynamic>> remoteLogs,
  ) async {
    await batch((b) {
      for (final log in remoteLogs) {
        final row = ExportLogsTableCompanion.insert(
          id: log['id'] as String,
          deviceId: log['deviceId'] as String,
          toolId: Value((log['toolId'] as String?) ?? 'media_concat'),
          startedAt: log['startedAt'] as int,
          finishedAt: log['finishedAt'] as int,
          elapsedMs: log['elapsedMs'] as int,
          itemCount: log['itemCount'] as int,
          totalDurationMs: log['totalDurationMs'] as int,
          aspectRatioLabel: log['aspectRatioLabel'] as String,
          width: log['width'] as int,
          height: log['height'] as int,
          fps: log['fps'] as int,
          fitMode: log['fitMode'] as String,
          container: log['container'] as String,
          videoCodec: log['videoCodec'] as String,
          encoderBackend: log['encoderBackend'] as String,
          encoderName: log['encoderName'] as String,
          videoBitrateBps: log['videoBitrateBps'] as int,
          audioBitrateBps: log['audioBitrateBps'] as int,
          audioCodec: log['audioCodec'] is String
              ? Value(log['audioCodec'] as String)
              : const Value.absent(),
          predictedSizeBytes: log['predictedSizeBytes'] as int,
          actualSizeBytes: Value(log['actualSizeBytes'] as int?),
          status: log['status'] as String,
          errorMessage: Value(log['errorMessage'] as String?),
          outputDisplayName: Value(log['outputDisplayName'] as String?),
          createdAt: log['createdAt'] as int,
          updatedAt: log['updatedAt'] as int,
          deletedAt: Value(log['deletedAt'] as int?),
          syncStatus: const Value(SyncFlag.synced),
        );
        b.insert(
          exportLogsTable,
          row,
          onConflict: DoUpdate<$ExportLogsTableTable, ExportLogsTableData>(
            (_) => row,
            where: (old) => old.syncStatus.equals(SyncFlag.synced),
          ),
        );
      }
    });
  }

  /// COUNT(*) queries instead of loading every pending row into memory.
  Future<int> countPendingSyncItems() async {
    final settingsCount = userSettingsTable.settingKey.count();
    final logsCount = exportLogsTable.id.count();
    final settingsRow =
        await (selectOnly(userSettingsTable)
              ..addColumns([settingsCount])
              ..where(userSettingsTable.syncStatus.isNotValue(SyncFlag.synced)))
            .getSingle();
    final logsRow =
        await (selectOnly(exportLogsTable)
              ..addColumns([logsCount])
              ..where(exportLogsTable.syncStatus.isNotValue(SyncFlag.synced)))
            .getSingle();
    return (settingsRow.read(settingsCount) ?? 0) +
        (logsRow.read(logsCount) ?? 0);
  }

  // --- Timeline Draft Persistence (Local Only) ---

  Future<void> saveTimelineDraft({
    required String draftId,
    required String title,
    required String settingsJson,
    required List<MapEntry<String, String>> orderedClipJsonEntries,
  }) async {
    final now = DateTime.now().millisecondsSinceEpoch;
    await transaction(() async {
      await into(timelineDraftsTable).insertOnConflictUpdate(
        TimelineDraftsTableCompanion.insert(
          id: draftId,
          title: title,
          settingsJson: settingsJson,
          updatedAt: now,
        ),
      );
      await (delete(
        timelineDraftItemsTable,
      )..where((t) => t.draftId.equals(draftId))).go();
      await batch((b) {
        for (var i = 0; i < orderedClipJsonEntries.length; i++) {
          final entry = orderedClipJsonEntries[i];
          b.insert(
            timelineDraftItemsTable,
            TimelineDraftItemsTableCompanion.insert(
              id: entry.key,
              draftId: draftId,
              position: i,
              clipJson: entry.value,
            ),
          );
        }
      });
    });
  }

  Future<
    ({TimelineDraftsTableData? draft, List<TimelineDraftItemsTableData> items})
  >
  loadTimelineDraft(String draftId) async {
    final draft = await (select(
      timelineDraftsTable,
    )..where((t) => t.id.equals(draftId))).getSingleOrNull();
    if (draft == null) {
      return (draft: null, items: <TimelineDraftItemsTableData>[]);
    }
    final items =
        await (select(timelineDraftItemsTable)
              ..where((t) => t.draftId.equals(draftId))
              ..orderBy([(t) => OrderingTerm.asc(t.position)]))
            .get();
    return (draft: draft, items: items);
  }

  Future<List<TimelineDraftsTableData>> listTimelineDrafts({int limit = 10}) {
    return (select(timelineDraftsTable)
          ..orderBy([(t) => OrderingTerm.desc(t.updatedAt)])
          ..limit(limit))
        .get();
  }

  Future<void> deleteTimelineDraft(String draftId) async {
    await transaction(() async {
      await (delete(
        timelineDraftItemsTable,
      )..where((t) => t.draftId.equals(draftId))).go();
      await (delete(
        timelineDraftsTable,
      )..where((t) => t.id.equals(draftId))).go();
    });
  }
}
