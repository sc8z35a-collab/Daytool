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
  IntColumn get syncStatus => integer().withDefault(const Constant(SyncFlag.pendingUpsert))();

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
  IntColumn get predictedSizeBytes => integer()();
  IntColumn get actualSizeBytes => integer().nullable()();
  TextColumn get status => text()();
  TextColumn get errorMessage => text().nullable()();
  TextColumn get outputDisplayName => text().nullable()();
  IntColumn get createdAt => integer()();
  IntColumn get updatedAt => integer()();
  IntColumn get deletedAt => integer().nullable()();
  IntColumn get syncStatus => integer().withDefault(const Constant(SyncFlag.pendingUpsert))();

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

  @override
  Set<Column> get primaryKey => {id};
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

  @override
  int get schemaVersion => 1;

  static QueryExecutor _openConnection() {
    return driftDatabase(name: 'daytool_local');
  }

  // --- Sync Meta Helpers ---

  Future<String?> getMeta(String key) async {
    final row = await (select(syncMetaTable)..where((t) => t.key.equals(key)))
        .getSingleOrNull();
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

  // --- User Settings Helpers ---

  Future<void> upsertLocalSetting(String key, String jsonValue, {int? nowMs}) async {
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
    final row = await (select(userSettingsTable)
          ..where((t) => t.settingKey.equals(key) & t.deletedAt.isNull()))
        .getSingleOrNull();
    return row;
  }

  Future<List<UserSettingsTableData>> getPendingSettings() {
    return (select(userSettingsTable)
          ..where((t) => t.syncStatus.isNotValue(SyncFlag.synced)))
        .get();
  }

  Future<void> applyRemoteSettings(
    List<Map<String, dynamic>> remoteSettings,
  ) async {
    await batch((b) {
      for (final item in remoteSettings) {
        final key = item['settingKey'] as String;
        final value = item['settingValue'] as String;
        final updatedAt = item['updatedAt'] as int;
        final deletedAt = item['deletedAt'] as int?;
        b.insert(
          userSettingsTable,
          UserSettingsTableCompanion.insert(
            settingKey: key,
            settingValue: value,
            updatedAt: updatedAt,
            deletedAt: Value(deletedAt),
            syncStatus: const Value(SyncFlag.synced),
          ),
          mode: InsertMode.insertOrReplace,
        );
      }
    });
  }

  Future<void> markSettingsSynced(List<String> keys) async {
    if (keys.isEmpty) return;
    await (update(userSettingsTable)..where((t) => t.settingKey.isIn(keys)))
        .write(const UserSettingsTableCompanion(syncStatus: Value(SyncFlag.synced)));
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

  Future<List<ExportLogsTableData>> getPendingExportLogs() {
    return (select(exportLogsTable)
          ..where((t) => t.syncStatus.isNotValue(SyncFlag.synced)))
        .get();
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

  Future<void> markExportLogsSynced(List<String> ids) async {
    if (ids.isEmpty) return;
    await (update(exportLogsTable)..where((t) => t.id.isIn(ids)))
        .write(const ExportLogsTableCompanion(syncStatus: Value(SyncFlag.synced)));
  }

  Future<void> applyRemoteExportLogs(
    List<Map<String, dynamic>> remoteLogs,
  ) async {
    await batch((b) {
      for (final log in remoteLogs) {
        b.insert(
          exportLogsTable,
          ExportLogsTableCompanion.insert(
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
            predictedSizeBytes: log['predictedSizeBytes'] as int,
            actualSizeBytes: Value(log['actualSizeBytes'] as int?),
            status: log['status'] as String,
            errorMessage: Value(log['errorMessage'] as String?),
            outputDisplayName: Value(log['outputDisplayName'] as String?),
            createdAt: log['createdAt'] as int,
            updatedAt: log['updatedAt'] as int,
            deletedAt: Value(log['deletedAt'] as int?),
            syncStatus: const Value(SyncFlag.synced),
          ),
          mode: InsertMode.insertOrReplace,
        );
      }
    });
  }

  Future<int> countPendingSyncItems() async {
    final settings = await getPendingSettings();
    final logs = await getPendingExportLogs();
    return settings.length + logs.length;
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
      await (delete(timelineDraftItemsTable)
            ..where((t) => t.draftId.equals(draftId)))
          .go();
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

  Future<({TimelineDraftsTableData? draft, List<TimelineDraftItemsTableData> items})>
      loadTimelineDraft(String draftId) async {
    final draft = await (select(timelineDraftsTable)
          ..where((t) => t.id.equals(draftId)))
        .getSingleOrNull();
    if (draft == null) {
      return (draft: null, items: <TimelineDraftItemsTableData>[]);
    }
    final items = await (select(timelineDraftItemsTable)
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
      await (delete(timelineDraftItemsTable)
            ..where((t) => t.draftId.equals(draftId)))
          .go();
      await (delete(timelineDraftsTable)..where((t) => t.id.equals(draftId))).go();
    });
  }
}
