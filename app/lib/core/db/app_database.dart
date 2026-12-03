import 'package:drift/drift.dart';

import 'encrypted_database.dart';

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

/// Country Itizu: local-only anti-reset lock state (NEVER uploaded to Cloudflare D1).
class ItizuLockStateTable extends Table {
  @override
  String get tableName => 'itizu_lock_state';

  TextColumn get id => text()();
  IntColumn get stateSeq => integer().withDefault(const Constant(0))();
  BoolColumn get isLocked => boolean().withDefault(const Constant(false))();
  BoolColumn get tamperHalted => boolean().withDefault(const Constant(false))();
  TextColumn get tamperReason => text().withDefault(const Constant(''))();
  TextColumn get missionId => text().nullable()();
  IntColumn get season => integer().withDefault(const Constant(1))();
  TextColumn get seasonCommitRoot => text().withDefault(const Constant(''))();
  TextColumn get seasonScheduleJson => text().withDefault(const Constant('[]'))();
  IntColumn get spotIndex => integer().withDefault(const Constant(0))();
  TextColumn get spotId => text().nullable()();
  TextColumn get spotName => text().nullable()();
  TextColumn get municipality => text().nullable()();
  TextColumn get areaGroup => text().nullable()();
  RealColumn get targetLat => real().nullable()();
  RealColumn get targetLon => real().nullable()();
  IntColumn get drawnAtUtcMs => integer().nullable()();
  IntColumn get drawnElapsedMs => integer().nullable()();
  IntColumn get drawnBootCount => integer().withDefault(const Constant(-1))();
  RealColumn get startLat => real().nullable()();
  RealColumn get startLon => real().nullable()();
  RealColumn get startGeodesicDistanceM => real().nullable()();
  RealColumn get plannedRouteDistanceM => real().nullable()();
  RealColumn get plannedElevationGainM => real().nullable()();
  TextColumn get plannedRoutePolylineJson => text().withDefault(const Constant('[]'))();
  TextColumn get bicycleProfile => text().withDefault(const Constant('paved'))();
  TextColumn get merkleProofJson => text().withDefault(const Constant('[]'))();
  IntColumn get chainHeadSeq => integer().withDefault(const Constant(0))();
  TextColumn get chainHeadSha512 => text().withDefault(const Constant(''))();
  TextColumn get sealHmacHex => text().withDefault(const Constant(''))();
  TextColumn get sealEcdsaSigBase64 => text().withDefault(const Constant(''))();
  IntColumn get updatedAtMs => integer()();

  @override
  Set<Column> get primaryKey => {id};
}

/// Country Itizu: local-only detailed arrival telemetry & hash-chained proof log (NEVER synced to D1).
class ItizuArrivalRecordsTable extends Table {
  @override
  String get tableName => 'itizu_arrival_records';

  TextColumn get missionId => text()();
  IntColumn get season => integer()();
  IntColumn get completionNumber => integer()();
  TextColumn get spotId => text()();
  TextColumn get spotName => text()();
  TextColumn get municipality => text()();
  TextColumn get areaGroup => text()();
  RealColumn get targetLat => real()();
  RealColumn get targetLon => real()();
  IntColumn get drawnAtUtcMs => integer()();
  IntColumn get arrivedAtUtcMs => integer()();
  IntColumn get monotonicDurationMs => integer()();
  RealColumn get startLat => real().nullable()();
  RealColumn get startLon => real().nullable()();
  RealColumn get startGeodesicDistanceM => real()();
  RealColumn get plannedRouteDistanceM => real()();
  RealColumn get plannedElevationGainM => real()();
  RealColumn get actualEkfDistanceM => real()();
  RealColumn get actualElevationGainM => real()();
  RealColumn get avgSpeedKmh => real()();
  RealColumn get maxSpeedKmh => real()();
  TextColumn get bicycleProfile => text()();
  TextColumn get arrivalNetworkMode => text()();
  RealColumn get finalGeodesicDistanceM => real()();
  RealColumn get finalWeightedAccuracyM => real()();
  IntColumn get satellitesUsed => integer()();
  IntColumn get l5LockCount => integer()();
  IntColumn get qzssLockCount => integer()();
  RealColumn get meanBasebandCn0DbHz => real()();
  RealColumn get spoofCheckScore => real()();
  IntColumn get gnssStallRecoveries => integer()();
  BoolColumn get hasGpxTrack => boolean().withDefault(const Constant(false))();
  TextColumn get skyplotJson => text().withDefault(const Constant('[]'))();
  TextColumn get seasonCommitRoot => text().withDefault(const Constant(''))();
  TextColumn get merkleProofJson => text().withDefault(const Constant('[]'))();
  TextColumn get prevEntrySha512 => text()();
  TextColumn get entrySha512 => text()();
  TextColumn get keystoreEcdsaSigBase64 => text()();

  @override
  Set<Column> get primaryKey => {missionId};
}

/// Country Itizu: optional local-only GPX track points (recording defaults OFF, NEVER synced to D1).
class ItizuTrackPointsTable extends Table {
  @override
  String get tableName => 'itizu_track_points';

  TextColumn get missionId => text()();
  IntColumn get seq => integer()();
  IntColumn get timestampUtcMs => integer()();
  IntColumn get elapsedMs => integer()();
  RealColumn get lat => real()();
  RealColumn get lon => real()();
  RealColumn get elevationM => real()();
  RealColumn get speedMps => real()();
  RealColumn get accuracyM => real()();
  BoolColumn get isOfflineGnss => boolean()();
  RealColumn get cumulativeDistanceM => real()();

  @override
  Set<Column> get primaryKey => {missionId, seq};
}

/// Country Itizu: per-season non-repeating visited spot progress (NEVER synced to D1).
class ItizuSpotProgressTable extends Table {
  @override
  String get tableName => 'itizu_spot_progress';

  IntColumn get season => integer()();
  TextColumn get spotId => text()();
  TextColumn get missionId => text()();
  IntColumn get completedAtUtcMs => integer()();

  @override
  Set<Column> get primaryKey => {season, spotId};
}

/// Country Itizu: local-only preferences & verified offline pack metadata (NEVER synced to D1).
class ItizuPrefsTable extends Table {
  @override
  String get tableName => 'itizu_local_prefs';

  TextColumn get key => text()();
  TextColumn get value => text()();
  IntColumn get updatedAtMs => integer()();

  @override
  Set<Column> get primaryKey => {key};
}

@DriftDatabase(
  tables: [
    UserSettingsTable,
    ExportLogsTable,
    SyncMetaTable,
    TimelineDraftsTable,
    TimelineDraftItemsTable,
    ItizuLockStateTable,
    ItizuArrivalRecordsTable,
    ItizuTrackPointsTable,
    ItizuSpotProgressTable,
    ItizuPrefsTable,
  ],
)
class AppDatabase extends _$AppDatabase {
  AppDatabase([QueryExecutor? executor]) : super(executor ?? _openConnection());

  /// Maximum rows per table in one sync request (the Worker rejects more than 200).
  static const int syncBatchLimit = 200;

  @override
  int get schemaVersion => 3;

  @override
  MigrationStrategy get migration => MigrationStrategy(
    onCreate: (m) => m.createAll(),
    onUpgrade: (m, from, to) async {
      if (from < 2) {
        await m.addColumn(exportLogsTable, exportLogsTable.audioCodec);
        // Rebuild with the composite (draft_id, id) primary key, copying rows.
        await m.alterTable(TableMigration(timelineDraftItemsTable));
      }
      if (from < 3) {
        await m.createTable(itizuLockStateTable);
        await m.createTable(itizuArrivalRecordsTable);
        await m.createTable(itizuTrackPointsTable);
        await m.createTable(itizuSpotProgressTable);
        await m.createTable(itizuPrefsTable);
      }
    },
  );

  static QueryExecutor _openConnection() {
    return openEncryptedAppDatabase();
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

  static int? _safeFiniteInt(Object? raw) {
    if (raw is int) return raw;
    if (raw is double && raw.isFinite) return raw.toInt();
    return null;
  }

  Future<int> getLastSyncedAt() async {
    final raw = await getMeta('last_synced_at');
    final parsed = int.tryParse(raw ?? '0') ?? 0;
    return parsed < 0 ? 0 : parsed;
  }

  Future<void> setLastSyncedAt(int epochMs) async {
    final safe = epochMs < 0 ? 0 : epochMs;
    await setMeta('last_synced_at', safe.toString());
  }

  /// Binds local sync state to [userId] (the signed-in account).
  ///
  /// The delta cursor and device-profile hash belong to one account. When another
  /// account signs in on this device, the cursor is reset (full pull of the new
  /// account) and rows still pending from the previous account are kept local
  /// instead of being uploaded into the new account. Returns true when it changed.
  Future<bool> bindSyncOwner(String userId) {
    return transaction<bool>(() async {
      final owner = await getMeta('sync_owner_user_id');
      if (owner == userId) return false;
      if (owner != null) {
        // Switching accounts: clear synced account-owned tables so previous account
        // data never leaks to the new account or blocks its cloud pull via stale LWW timestamps.
        await delete(userSettingsTable).go();
        await delete(exportLogsTable).go();
      }
      await setMeta('last_synced_at', '0');
      await (delete(syncMetaTable)..where((t) => t.key.equals('last_device_spec_hash'))).go();
      await setMeta('sync_owner_user_id', userId);
      return true;
    });
  }

  // --- User Settings Helpers ---

  Future<void> upsertLocalSetting(
    String key,
    String jsonValue, {
    int? nowMs,
  }) async {
    await transaction(() async {
      var ts = nowMs ?? DateTime.now().millisecondsSinceEpoch;
      if (nowMs == null) {
        final existing = await (select(userSettingsTable)
              ..where((t) => t.settingKey.equals(key)))
            .getSingleOrNull();
        if (existing != null && ts <= existing.updatedAt) {
          ts = existing.updatedAt + 1;
        }
      }
      await into(userSettingsTable).insertOnConflictUpdate(
        UserSettingsTableCompanion.insert(
          settingKey: key,
          settingValue: jsonValue,
          updatedAt: ts,
          deletedAt: const Value(null),
          syncStatus: const Value(SyncFlag.pendingUpsert),
        ),
      );
    });
  }

  Future<UserSettingsTableData?> getSetting(String key) async {
    final row =
        await (select(userSettingsTable)
              ..where((t) => t.settingKey.equals(key) & t.deletedAt.isNull()))
            .getSingleOrNull();
    return row;
  }

  Future<List<UserSettingsTableData>> getPendingSettings({int? limit}) {
    if (limit != null && limit <= 0) {
      return Future<List<UserSettingsTableData>>.value(const []);
    }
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
        final settingKey = item['settingKey'];
        final settingValue = item['settingValue'];
        final remoteUpdatedAt = _safeFiniteInt(item['updatedAt']);
        if (settingKey is! String ||
            settingKey.isEmpty ||
            settingValue is! String ||
            remoteUpdatedAt == null ||
            remoteUpdatedAt < 0) {
          continue;
        }
        final rawDeletedAt = item['deletedAt'];
        final deletedAt = rawDeletedAt == null ? null : _safeFiniteInt(rawDeletedAt);
        if (rawDeletedAt != null && deletedAt == null) continue;
        final row = UserSettingsTableCompanion.insert(
          settingKey: settingKey,
          settingValue: settingValue,
          updatedAt: remoteUpdatedAt,
          deletedAt: Value(deletedAt),
          syncStatus: const Value(SyncFlag.synced),
        );
        b.insert(
          userSettingsTable,
          row,
          onConflict: DoUpdate<$UserSettingsTableTable, UserSettingsTableData>(
            (_) => row,
            where: (old) =>
                old.syncStatus.equals(SyncFlag.synced) &
                old.updatedAt.isSmallerOrEqualValue(remoteUpdatedAt),
          ),
        );
      }
    });
  }

  /// Marks uploaded settings as synced only if they were not edited again while
  /// the request was in flight (compare-and-set on `updatedAt`), optionally aligning
  /// fast-clock local `updatedAt` down to the server's clamped timestamp.
  Future<void> markSettingsSynced(
    Map<String, int> uploadedUpdatedAtByKey, {
    Map<String, int>? serverUpdatedAtByKey,
    int? maxAllowedUpdatedAt,
  }) async {
    if (uploadedUpdatedAtByKey.isEmpty) return;
    await transaction(() async {
      for (final entry in uploadedUpdatedAtByKey.entries) {
        int? alignedUpdatedAt;
        final serverTs = serverUpdatedAtByKey?[entry.key];
        if (serverTs != null && serverTs >= 0 && serverTs < entry.value) {
          alignedUpdatedAt = serverTs;
        } else if (maxAllowedUpdatedAt != null &&
            maxAllowedUpdatedAt >= 0 &&
            entry.value > maxAllowedUpdatedAt) {
          alignedUpdatedAt = maxAllowedUpdatedAt;
        }
        await (update(userSettingsTable)..where(
              (t) =>
                  t.settingKey.equals(entry.key) &
                  t.updatedAt.equals(entry.value),
            ))
            .write(
              UserSettingsTableCompanion(
                syncStatus: const Value(SyncFlag.synced),
                updatedAt: alignedUpdatedAt != null
                    ? Value(alignedUpdatedAt)
                    : const Value.absent(),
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
    if (limit != null && limit <= 0) {
      return Future<List<ExportLogsTableData>>.value(const []);
    }
    final query = select(exportLogsTable)
      ..where((t) => t.syncStatus.isNotValue(SyncFlag.synced))
      ..orderBy([(t) => OrderingTerm.asc(t.updatedAt)]);
    if (limit != null) query.limit(limit);
    return query.get();
  }

  Future<void> softDeleteExportLog(String id, {int? nowMs}) async {
    await transaction(() async {
      var ts = nowMs ?? DateTime.now().millisecondsSinceEpoch;
      if (nowMs == null) {
        final existing = await (select(exportLogsTable)
              ..where((t) => t.id.equals(id)))
            .getSingleOrNull();
        if (existing != null && ts <= existing.updatedAt) {
          ts = existing.updatedAt + 1;
        }
      }
      await (update(exportLogsTable)..where((t) => t.id.equals(id))).write(
        ExportLogsTableCompanion(
          deletedAt: Value(ts),
          updatedAt: Value(ts),
          syncStatus: const Value(SyncFlag.pendingDelete),
        ),
      );
    });
  }

  /// Compare-and-set on `updatedAt`, see [markSettingsSynced].
  Future<void> markExportLogsSynced(
    Map<String, int> uploadedUpdatedAtById, {
    Map<String, int>? serverUpdatedAtById,
    int? maxAllowedUpdatedAt,
  }) async {
    if (uploadedUpdatedAtById.isEmpty) return;
    await transaction(() async {
      for (final entry in uploadedUpdatedAtById.entries) {
        int? alignedUpdatedAt;
        final serverTs = serverUpdatedAtById?[entry.key];
        if (serverTs != null && serverTs >= 0 && serverTs < entry.value) {
          alignedUpdatedAt = serverTs;
        } else if (maxAllowedUpdatedAt != null &&
            maxAllowedUpdatedAt >= 0 &&
            entry.value > maxAllowedUpdatedAt) {
          alignedUpdatedAt = maxAllowedUpdatedAt;
        }
        await (update(exportLogsTable)..where(
              (t) => t.id.equals(entry.key) & t.updatedAt.equals(entry.value),
            ))
            .write(
              ExportLogsTableCompanion(
                syncStatus: const Value(SyncFlag.synced),
                updatedAt: alignedUpdatedAt != null
                    ? Value(alignedUpdatedAt)
                    : const Value.absent(),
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
        final id = log['id'];
        final deviceId = log['deviceId'];
        final startedAt = _safeFiniteInt(log['startedAt']);
        final finishedAt = _safeFiniteInt(log['finishedAt']);
        final elapsedMs = _safeFiniteInt(log['elapsedMs']);
        final itemCount = _safeFiniteInt(log['itemCount']);
        final totalDurationMs = _safeFiniteInt(log['totalDurationMs']);
        final aspectRatioLabel = log['aspectRatioLabel'];
        final width = _safeFiniteInt(log['width']);
        final height = _safeFiniteInt(log['height']);
        final fps = _safeFiniteInt(log['fps']);
        final fitMode = log['fitMode'];
        final container = log['container'];
        final videoCodec = log['videoCodec'];
        final encoderBackend = log['encoderBackend'];
        final encoderName = log['encoderName'];
        final videoBitrateBps = _safeFiniteInt(log['videoBitrateBps']);
        final audioBitrateBps = _safeFiniteInt(log['audioBitrateBps']);
        final predictedSizeBytes = _safeFiniteInt(log['predictedSizeBytes']);
        final status = log['status'];
        final createdAt = _safeFiniteInt(log['createdAt']);
        final remoteUpdatedAt = _safeFiniteInt(log['updatedAt']);
        if (id is! String ||
            id.isEmpty ||
            deviceId is! String ||
            startedAt == null ||
            finishedAt == null ||
            elapsedMs == null ||
            itemCount == null ||
            totalDurationMs == null ||
            aspectRatioLabel is! String ||
            width == null ||
            height == null ||
            fps == null ||
            fitMode is! String ||
            container is! String ||
            videoCodec is! String ||
            encoderBackend is! String ||
            encoderName is! String ||
            videoBitrateBps == null ||
            audioBitrateBps == null ||
            predictedSizeBytes == null ||
            status is! String ||
            createdAt == null ||
            remoteUpdatedAt == null ||
            remoteUpdatedAt < 0) {
          continue;
        }
        final rawActual = log['actualSizeBytes'];
        final actualSizeBytes = rawActual == null ? null : _safeFiniteInt(rawActual);
        final rawDeletedAt = log['deletedAt'];
        final deletedAt = rawDeletedAt == null ? null : _safeFiniteInt(rawDeletedAt);
        if ((rawActual != null && actualSizeBytes == null) ||
            (rawDeletedAt != null && deletedAt == null)) {
          continue;
        }
        final rawToolId = log['toolId'];
        final rawErrMsg = log['errorMessage'];
        final rawOutputName = log['outputDisplayName'];
        final row = ExportLogsTableCompanion.insert(
          id: id,
          deviceId: deviceId,
          toolId: Value(rawToolId is String && rawToolId.isNotEmpty ? rawToolId : 'media_concat'),
          startedAt: startedAt,
          finishedAt: finishedAt,
          elapsedMs: elapsedMs,
          itemCount: itemCount,
          totalDurationMs: totalDurationMs,
          aspectRatioLabel: aspectRatioLabel,
          width: width,
          height: height,
          fps: fps,
          fitMode: fitMode,
          container: container,
          videoCodec: videoCodec,
          encoderBackend: encoderBackend,
          encoderName: encoderName,
          videoBitrateBps: videoBitrateBps,
          audioBitrateBps: audioBitrateBps,
          audioCodec: log['audioCodec'] is String
              ? Value(log['audioCodec'] as String)
              : const Value.absent(),
          predictedSizeBytes: predictedSizeBytes,
          actualSizeBytes: Value(actualSizeBytes),
          status: status,
          errorMessage: Value(rawErrMsg is String ? rawErrMsg : null),
          outputDisplayName: Value(rawOutputName is String ? rawOutputName : null),
          createdAt: createdAt,
          updatedAt: remoteUpdatedAt,
          deletedAt: Value(deletedAt),
          syncStatus: const Value(SyncFlag.synced),
        );
        b.insert(
          exportLogsTable,
          row,
          onConflict: DoUpdate<$ExportLogsTableTable, ExportLogsTableData>(
            (_) => row,
            where: (old) =>
                old.syncStatus.equals(SyncFlag.synced) &
                old.updatedAt.isSmallerOrEqualValue(remoteUpdatedAt),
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
    final seenIds = <String>{};
    final dedupedEntries = <MapEntry<String, String>>[];
    for (final entry in orderedClipJsonEntries) {
      if (seenIds.add(entry.key)) {
        dedupedEntries.add(entry);
      }
    }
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
        for (var i = 0; i < dedupedEntries.length; i++) {
          final entry = dedupedEntries[i];
          b.insert(
            timelineDraftItemsTable,
            TimelineDraftItemsTableCompanion.insert(
              id: entry.key,
              draftId: draftId,
              position: i,
              clipJson: entry.value,
            ),
            mode: InsertMode.insertOrReplace,
          );
        }
      });
    });
  }

  Future<
    ({TimelineDraftsTableData? draft, List<TimelineDraftItemsTableData> items})
  >
  loadTimelineDraft(String draftId) {
    return transaction(() async {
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
    });
  }

  Future<List<TimelineDraftsTableData>> listTimelineDrafts({int limit = 10}) {
    if (limit <= 0) {
      return Future<List<TimelineDraftsTableData>>.value(const []);
    }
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

  // --- Country Itizu Local-Only Persistence (NEVER synced to Cloudflare D1) ---

  Future<ItizuLockStateTableData?> getItizuLockState() {
    return (select(itizuLockStateTable)
          ..where((t) => t.id.equals('primary')))
        .getSingleOrNull();
  }

  Future<void> upsertItizuLockState(ItizuLockStateTableCompanion entry) async {
    await transaction(() async {
      await into(itizuLockStateTable).insertOnConflictUpdate(entry);
    });
    // Force durable WAL sync so abrupt task-kill / power loss never loses an active lock.
    try {
      await customStatement('PRAGMA wal_checkpoint(PASSIVE);');
    } catch (_) {
      // In-memory test databases do not use WAL files.
    }
  }

  Future<void> recordItizuArrivalAndUpdateState({
    required ItizuArrivalRecordsTableCompanion arrival,
    required ItizuSpotProgressTableCompanion progress,
    required ItizuLockStateTableCompanion nextLockState,
  }) async {
    await transaction(() async {
      await into(itizuArrivalRecordsTable).insertOnConflictUpdate(arrival);
      await into(itizuSpotProgressTable).insertOnConflictUpdate(progress);
      await into(itizuLockStateTable).insertOnConflictUpdate(nextLockState);
    });
    try {
      await customStatement('PRAGMA wal_checkpoint(TRUNCATE);');
    } catch (_) {}
  }

  Future<List<ItizuArrivalRecordsTableData>> getItizuArrivalRecords() {
    return (select(itizuArrivalRecordsTable)
          ..orderBy([(t) => OrderingTerm.desc(t.completionNumber)]))
        .get();
  }

  Stream<List<ItizuArrivalRecordsTableData>> watchItizuArrivalRecords() {
    return (select(itizuArrivalRecordsTable)
          ..orderBy([(t) => OrderingTerm.desc(t.completionNumber)]))
        .watch();
  }

  Future<List<ItizuSpotProgressTableData>> getItizuVisitedSpotsForSeason(
    int season,
  ) {
    return (select(itizuSpotProgressTable)
          ..where((t) => t.season.equals(season)))
        .get();
  }

  Future<void> insertItizuTrackPoint(ItizuTrackPointsTableCompanion point) async {
    await into(itizuTrackPointsTable).insertOnConflictUpdate(point);
  }

  Future<List<ItizuTrackPointsTableData>> getItizuTrackPoints(
    String missionId,
  ) {
    return (select(itizuTrackPointsTable)
          ..where((t) => t.missionId.equals(missionId))
          ..orderBy([(t) => OrderingTerm.asc(t.seq)]))
        .get();
  }

  Future<String?> getItizuPref(String key) async {
    final row = await (select(itizuPrefsTable)
          ..where((t) => t.key.equals(key)))
        .getSingleOrNull();
    return row?.value;
  }

  Future<void> setItizuPref(String key, String value, {int? nowMs}) async {
    await into(itizuPrefsTable).insertOnConflictUpdate(
      ItizuPrefsTableCompanion.insert(
        key: key,
        value: value,
        updatedAtMs: nowMs ?? DateTime.now().millisecondsSinceEpoch,
      ),
    );
  }
}
