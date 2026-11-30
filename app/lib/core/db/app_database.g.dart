// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'app_database.dart';

// ignore_for_file: type=lint
class $UserSettingsTableTable extends UserSettingsTable
    with TableInfo<$UserSettingsTableTable, UserSettingsTableData> {
  @override
  final GeneratedDatabase attachedDatabase;
  final String? _alias;
  $UserSettingsTableTable(this.attachedDatabase, [this._alias]);
  static const VerificationMeta _settingKeyMeta = const VerificationMeta(
    'settingKey',
  );
  @override
  late final GeneratedColumn<String> settingKey = GeneratedColumn<String>(
    'setting_key',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _settingValueMeta = const VerificationMeta(
    'settingValue',
  );
  @override
  late final GeneratedColumn<String> settingValue = GeneratedColumn<String>(
    'setting_value',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _updatedAtMeta = const VerificationMeta(
    'updatedAt',
  );
  @override
  late final GeneratedColumn<int> updatedAt = GeneratedColumn<int>(
    'updated_at',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _deletedAtMeta = const VerificationMeta(
    'deletedAt',
  );
  @override
  late final GeneratedColumn<int> deletedAt = GeneratedColumn<int>(
    'deleted_at',
    aliasedName,
    true,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _syncStatusMeta = const VerificationMeta(
    'syncStatus',
  );
  @override
  late final GeneratedColumn<int> syncStatus = GeneratedColumn<int>(
    'sync_status',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
    defaultValue: const Constant(SyncFlag.pendingUpsert),
  );
  @override
  List<GeneratedColumn> get $columns => [
    settingKey,
    settingValue,
    updatedAt,
    deletedAt,
    syncStatus,
  ];
  @override
  String get aliasedName => _alias ?? actualTableName;
  @override
  String get actualTableName => $name;
  static const String $name = 'user_settings';
  @override
  VerificationContext validateIntegrity(
    Insertable<UserSettingsTableData> instance, {
    bool isInserting = false,
  }) {
    final context = VerificationContext();
    final data = instance.toColumns(true);
    if (data.containsKey('setting_key')) {
      context.handle(
        _settingKeyMeta,
        settingKey.isAcceptableOrUnknown(data['setting_key']!, _settingKeyMeta),
      );
    } else if (isInserting) {
      context.missing(_settingKeyMeta);
    }
    if (data.containsKey('setting_value')) {
      context.handle(
        _settingValueMeta,
        settingValue.isAcceptableOrUnknown(
          data['setting_value']!,
          _settingValueMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_settingValueMeta);
    }
    if (data.containsKey('updated_at')) {
      context.handle(
        _updatedAtMeta,
        updatedAt.isAcceptableOrUnknown(data['updated_at']!, _updatedAtMeta),
      );
    } else if (isInserting) {
      context.missing(_updatedAtMeta);
    }
    if (data.containsKey('deleted_at')) {
      context.handle(
        _deletedAtMeta,
        deletedAt.isAcceptableOrUnknown(data['deleted_at']!, _deletedAtMeta),
      );
    }
    if (data.containsKey('sync_status')) {
      context.handle(
        _syncStatusMeta,
        syncStatus.isAcceptableOrUnknown(data['sync_status']!, _syncStatusMeta),
      );
    }
    return context;
  }

  @override
  Set<GeneratedColumn> get $primaryKey => {settingKey};
  @override
  UserSettingsTableData map(Map<String, dynamic> data, {String? tablePrefix}) {
    final effectivePrefix = tablePrefix != null ? '$tablePrefix.' : '';
    return UserSettingsTableData(
      settingKey: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}setting_key'],
      )!,
      settingValue: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}setting_value'],
      )!,
      updatedAt: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}updated_at'],
      )!,
      deletedAt: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}deleted_at'],
      ),
      syncStatus: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}sync_status'],
      )!,
    );
  }

  @override
  $UserSettingsTableTable createAlias(String alias) {
    return $UserSettingsTableTable(attachedDatabase, alias);
  }
}

class UserSettingsTableData extends DataClass
    implements Insertable<UserSettingsTableData> {
  final String settingKey;
  final String settingValue;
  final int updatedAt;
  final int? deletedAt;
  final int syncStatus;
  const UserSettingsTableData({
    required this.settingKey,
    required this.settingValue,
    required this.updatedAt,
    this.deletedAt,
    required this.syncStatus,
  });
  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    map['setting_key'] = Variable<String>(settingKey);
    map['setting_value'] = Variable<String>(settingValue);
    map['updated_at'] = Variable<int>(updatedAt);
    if (!nullToAbsent || deletedAt != null) {
      map['deleted_at'] = Variable<int>(deletedAt);
    }
    map['sync_status'] = Variable<int>(syncStatus);
    return map;
  }

  UserSettingsTableCompanion toCompanion(bool nullToAbsent) {
    return UserSettingsTableCompanion(
      settingKey: Value(settingKey),
      settingValue: Value(settingValue),
      updatedAt: Value(updatedAt),
      deletedAt: deletedAt == null && nullToAbsent
          ? const Value.absent()
          : Value(deletedAt),
      syncStatus: Value(syncStatus),
    );
  }

  factory UserSettingsTableData.fromJson(
    Map<String, dynamic> json, {
    ValueSerializer? serializer,
  }) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return UserSettingsTableData(
      settingKey: serializer.fromJson<String>(json['settingKey']),
      settingValue: serializer.fromJson<String>(json['settingValue']),
      updatedAt: serializer.fromJson<int>(json['updatedAt']),
      deletedAt: serializer.fromJson<int?>(json['deletedAt']),
      syncStatus: serializer.fromJson<int>(json['syncStatus']),
    );
  }
  @override
  Map<String, dynamic> toJson({ValueSerializer? serializer}) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return <String, dynamic>{
      'settingKey': serializer.toJson<String>(settingKey),
      'settingValue': serializer.toJson<String>(settingValue),
      'updatedAt': serializer.toJson<int>(updatedAt),
      'deletedAt': serializer.toJson<int?>(deletedAt),
      'syncStatus': serializer.toJson<int>(syncStatus),
    };
  }

  UserSettingsTableData copyWith({
    String? settingKey,
    String? settingValue,
    int? updatedAt,
    Value<int?> deletedAt = const Value.absent(),
    int? syncStatus,
  }) => UserSettingsTableData(
    settingKey: settingKey ?? this.settingKey,
    settingValue: settingValue ?? this.settingValue,
    updatedAt: updatedAt ?? this.updatedAt,
    deletedAt: deletedAt.present ? deletedAt.value : this.deletedAt,
    syncStatus: syncStatus ?? this.syncStatus,
  );
  UserSettingsTableData copyWithCompanion(UserSettingsTableCompanion data) {
    return UserSettingsTableData(
      settingKey: data.settingKey.present
          ? data.settingKey.value
          : this.settingKey,
      settingValue: data.settingValue.present
          ? data.settingValue.value
          : this.settingValue,
      updatedAt: data.updatedAt.present ? data.updatedAt.value : this.updatedAt,
      deletedAt: data.deletedAt.present ? data.deletedAt.value : this.deletedAt,
      syncStatus: data.syncStatus.present
          ? data.syncStatus.value
          : this.syncStatus,
    );
  }

  @override
  String toString() {
    return (StringBuffer('UserSettingsTableData(')
          ..write('settingKey: $settingKey, ')
          ..write('settingValue: $settingValue, ')
          ..write('updatedAt: $updatedAt, ')
          ..write('deletedAt: $deletedAt, ')
          ..write('syncStatus: $syncStatus')
          ..write(')'))
        .toString();
  }

  @override
  int get hashCode =>
      Object.hash(settingKey, settingValue, updatedAt, deletedAt, syncStatus);
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is UserSettingsTableData &&
          other.settingKey == this.settingKey &&
          other.settingValue == this.settingValue &&
          other.updatedAt == this.updatedAt &&
          other.deletedAt == this.deletedAt &&
          other.syncStatus == this.syncStatus);
}

class UserSettingsTableCompanion
    extends UpdateCompanion<UserSettingsTableData> {
  final Value<String> settingKey;
  final Value<String> settingValue;
  final Value<int> updatedAt;
  final Value<int?> deletedAt;
  final Value<int> syncStatus;
  final Value<int> rowid;
  const UserSettingsTableCompanion({
    this.settingKey = const Value.absent(),
    this.settingValue = const Value.absent(),
    this.updatedAt = const Value.absent(),
    this.deletedAt = const Value.absent(),
    this.syncStatus = const Value.absent(),
    this.rowid = const Value.absent(),
  });
  UserSettingsTableCompanion.insert({
    required String settingKey,
    required String settingValue,
    required int updatedAt,
    this.deletedAt = const Value.absent(),
    this.syncStatus = const Value.absent(),
    this.rowid = const Value.absent(),
  }) : settingKey = Value(settingKey),
       settingValue = Value(settingValue),
       updatedAt = Value(updatedAt);
  static Insertable<UserSettingsTableData> custom({
    Expression<String>? settingKey,
    Expression<String>? settingValue,
    Expression<int>? updatedAt,
    Expression<int>? deletedAt,
    Expression<int>? syncStatus,
    Expression<int>? rowid,
  }) {
    return RawValuesInsertable({
      if (settingKey != null) 'setting_key': settingKey,
      if (settingValue != null) 'setting_value': settingValue,
      if (updatedAt != null) 'updated_at': updatedAt,
      if (deletedAt != null) 'deleted_at': deletedAt,
      if (syncStatus != null) 'sync_status': syncStatus,
      if (rowid != null) 'rowid': rowid,
    });
  }

  UserSettingsTableCompanion copyWith({
    Value<String>? settingKey,
    Value<String>? settingValue,
    Value<int>? updatedAt,
    Value<int?>? deletedAt,
    Value<int>? syncStatus,
    Value<int>? rowid,
  }) {
    return UserSettingsTableCompanion(
      settingKey: settingKey ?? this.settingKey,
      settingValue: settingValue ?? this.settingValue,
      updatedAt: updatedAt ?? this.updatedAt,
      deletedAt: deletedAt ?? this.deletedAt,
      syncStatus: syncStatus ?? this.syncStatus,
      rowid: rowid ?? this.rowid,
    );
  }

  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    if (settingKey.present) {
      map['setting_key'] = Variable<String>(settingKey.value);
    }
    if (settingValue.present) {
      map['setting_value'] = Variable<String>(settingValue.value);
    }
    if (updatedAt.present) {
      map['updated_at'] = Variable<int>(updatedAt.value);
    }
    if (deletedAt.present) {
      map['deleted_at'] = Variable<int>(deletedAt.value);
    }
    if (syncStatus.present) {
      map['sync_status'] = Variable<int>(syncStatus.value);
    }
    if (rowid.present) {
      map['rowid'] = Variable<int>(rowid.value);
    }
    return map;
  }

  @override
  String toString() {
    return (StringBuffer('UserSettingsTableCompanion(')
          ..write('settingKey: $settingKey, ')
          ..write('settingValue: $settingValue, ')
          ..write('updatedAt: $updatedAt, ')
          ..write('deletedAt: $deletedAt, ')
          ..write('syncStatus: $syncStatus, ')
          ..write('rowid: $rowid')
          ..write(')'))
        .toString();
  }
}

class $ExportLogsTableTable extends ExportLogsTable
    with TableInfo<$ExportLogsTableTable, ExportLogsTableData> {
  @override
  final GeneratedDatabase attachedDatabase;
  final String? _alias;
  $ExportLogsTableTable(this.attachedDatabase, [this._alias]);
  static const VerificationMeta _idMeta = const VerificationMeta('id');
  @override
  late final GeneratedColumn<String> id = GeneratedColumn<String>(
    'id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _deviceIdMeta = const VerificationMeta(
    'deviceId',
  );
  @override
  late final GeneratedColumn<String> deviceId = GeneratedColumn<String>(
    'device_id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _toolIdMeta = const VerificationMeta('toolId');
  @override
  late final GeneratedColumn<String> toolId = GeneratedColumn<String>(
    'tool_id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
    defaultValue: const Constant('media_concat'),
  );
  static const VerificationMeta _startedAtMeta = const VerificationMeta(
    'startedAt',
  );
  @override
  late final GeneratedColumn<int> startedAt = GeneratedColumn<int>(
    'started_at',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _finishedAtMeta = const VerificationMeta(
    'finishedAt',
  );
  @override
  late final GeneratedColumn<int> finishedAt = GeneratedColumn<int>(
    'finished_at',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _elapsedMsMeta = const VerificationMeta(
    'elapsedMs',
  );
  @override
  late final GeneratedColumn<int> elapsedMs = GeneratedColumn<int>(
    'elapsed_ms',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _itemCountMeta = const VerificationMeta(
    'itemCount',
  );
  @override
  late final GeneratedColumn<int> itemCount = GeneratedColumn<int>(
    'item_count',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _totalDurationMsMeta = const VerificationMeta(
    'totalDurationMs',
  );
  @override
  late final GeneratedColumn<int> totalDurationMs = GeneratedColumn<int>(
    'total_duration_ms',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _aspectRatioLabelMeta = const VerificationMeta(
    'aspectRatioLabel',
  );
  @override
  late final GeneratedColumn<String> aspectRatioLabel = GeneratedColumn<String>(
    'aspect_ratio_label',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _widthMeta = const VerificationMeta('width');
  @override
  late final GeneratedColumn<int> width = GeneratedColumn<int>(
    'width',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _heightMeta = const VerificationMeta('height');
  @override
  late final GeneratedColumn<int> height = GeneratedColumn<int>(
    'height',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _fpsMeta = const VerificationMeta('fps');
  @override
  late final GeneratedColumn<int> fps = GeneratedColumn<int>(
    'fps',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _fitModeMeta = const VerificationMeta(
    'fitMode',
  );
  @override
  late final GeneratedColumn<String> fitMode = GeneratedColumn<String>(
    'fit_mode',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _containerMeta = const VerificationMeta(
    'container',
  );
  @override
  late final GeneratedColumn<String> container = GeneratedColumn<String>(
    'container',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _videoCodecMeta = const VerificationMeta(
    'videoCodec',
  );
  @override
  late final GeneratedColumn<String> videoCodec = GeneratedColumn<String>(
    'video_codec',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _encoderBackendMeta = const VerificationMeta(
    'encoderBackend',
  );
  @override
  late final GeneratedColumn<String> encoderBackend = GeneratedColumn<String>(
    'encoder_backend',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _encoderNameMeta = const VerificationMeta(
    'encoderName',
  );
  @override
  late final GeneratedColumn<String> encoderName = GeneratedColumn<String>(
    'encoder_name',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _videoBitrateBpsMeta = const VerificationMeta(
    'videoBitrateBps',
  );
  @override
  late final GeneratedColumn<int> videoBitrateBps = GeneratedColumn<int>(
    'video_bitrate_bps',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _audioBitrateBpsMeta = const VerificationMeta(
    'audioBitrateBps',
  );
  @override
  late final GeneratedColumn<int> audioBitrateBps = GeneratedColumn<int>(
    'audio_bitrate_bps',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _audioCodecMeta = const VerificationMeta(
    'audioCodec',
  );
  @override
  late final GeneratedColumn<String> audioCodec = GeneratedColumn<String>(
    'audio_codec',
    aliasedName,
    true,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _predictedSizeBytesMeta =
      const VerificationMeta('predictedSizeBytes');
  @override
  late final GeneratedColumn<int> predictedSizeBytes = GeneratedColumn<int>(
    'predicted_size_bytes',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _actualSizeBytesMeta = const VerificationMeta(
    'actualSizeBytes',
  );
  @override
  late final GeneratedColumn<int> actualSizeBytes = GeneratedColumn<int>(
    'actual_size_bytes',
    aliasedName,
    true,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _statusMeta = const VerificationMeta('status');
  @override
  late final GeneratedColumn<String> status = GeneratedColumn<String>(
    'status',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _errorMessageMeta = const VerificationMeta(
    'errorMessage',
  );
  @override
  late final GeneratedColumn<String> errorMessage = GeneratedColumn<String>(
    'error_message',
    aliasedName,
    true,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _outputDisplayNameMeta = const VerificationMeta(
    'outputDisplayName',
  );
  @override
  late final GeneratedColumn<String> outputDisplayName =
      GeneratedColumn<String>(
        'output_display_name',
        aliasedName,
        true,
        type: DriftSqlType.string,
        requiredDuringInsert: false,
      );
  static const VerificationMeta _createdAtMeta = const VerificationMeta(
    'createdAt',
  );
  @override
  late final GeneratedColumn<int> createdAt = GeneratedColumn<int>(
    'created_at',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _updatedAtMeta = const VerificationMeta(
    'updatedAt',
  );
  @override
  late final GeneratedColumn<int> updatedAt = GeneratedColumn<int>(
    'updated_at',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _deletedAtMeta = const VerificationMeta(
    'deletedAt',
  );
  @override
  late final GeneratedColumn<int> deletedAt = GeneratedColumn<int>(
    'deleted_at',
    aliasedName,
    true,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _syncStatusMeta = const VerificationMeta(
    'syncStatus',
  );
  @override
  late final GeneratedColumn<int> syncStatus = GeneratedColumn<int>(
    'sync_status',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
    defaultValue: const Constant(SyncFlag.pendingUpsert),
  );
  @override
  List<GeneratedColumn> get $columns => [
    id,
    deviceId,
    toolId,
    startedAt,
    finishedAt,
    elapsedMs,
    itemCount,
    totalDurationMs,
    aspectRatioLabel,
    width,
    height,
    fps,
    fitMode,
    container,
    videoCodec,
    encoderBackend,
    encoderName,
    videoBitrateBps,
    audioBitrateBps,
    audioCodec,
    predictedSizeBytes,
    actualSizeBytes,
    status,
    errorMessage,
    outputDisplayName,
    createdAt,
    updatedAt,
    deletedAt,
    syncStatus,
  ];
  @override
  String get aliasedName => _alias ?? actualTableName;
  @override
  String get actualTableName => $name;
  static const String $name = 'export_logs';
  @override
  VerificationContext validateIntegrity(
    Insertable<ExportLogsTableData> instance, {
    bool isInserting = false,
  }) {
    final context = VerificationContext();
    final data = instance.toColumns(true);
    if (data.containsKey('id')) {
      context.handle(_idMeta, id.isAcceptableOrUnknown(data['id']!, _idMeta));
    } else if (isInserting) {
      context.missing(_idMeta);
    }
    if (data.containsKey('device_id')) {
      context.handle(
        _deviceIdMeta,
        deviceId.isAcceptableOrUnknown(data['device_id']!, _deviceIdMeta),
      );
    } else if (isInserting) {
      context.missing(_deviceIdMeta);
    }
    if (data.containsKey('tool_id')) {
      context.handle(
        _toolIdMeta,
        toolId.isAcceptableOrUnknown(data['tool_id']!, _toolIdMeta),
      );
    }
    if (data.containsKey('started_at')) {
      context.handle(
        _startedAtMeta,
        startedAt.isAcceptableOrUnknown(data['started_at']!, _startedAtMeta),
      );
    } else if (isInserting) {
      context.missing(_startedAtMeta);
    }
    if (data.containsKey('finished_at')) {
      context.handle(
        _finishedAtMeta,
        finishedAt.isAcceptableOrUnknown(data['finished_at']!, _finishedAtMeta),
      );
    } else if (isInserting) {
      context.missing(_finishedAtMeta);
    }
    if (data.containsKey('elapsed_ms')) {
      context.handle(
        _elapsedMsMeta,
        elapsedMs.isAcceptableOrUnknown(data['elapsed_ms']!, _elapsedMsMeta),
      );
    } else if (isInserting) {
      context.missing(_elapsedMsMeta);
    }
    if (data.containsKey('item_count')) {
      context.handle(
        _itemCountMeta,
        itemCount.isAcceptableOrUnknown(data['item_count']!, _itemCountMeta),
      );
    } else if (isInserting) {
      context.missing(_itemCountMeta);
    }
    if (data.containsKey('total_duration_ms')) {
      context.handle(
        _totalDurationMsMeta,
        totalDurationMs.isAcceptableOrUnknown(
          data['total_duration_ms']!,
          _totalDurationMsMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_totalDurationMsMeta);
    }
    if (data.containsKey('aspect_ratio_label')) {
      context.handle(
        _aspectRatioLabelMeta,
        aspectRatioLabel.isAcceptableOrUnknown(
          data['aspect_ratio_label']!,
          _aspectRatioLabelMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_aspectRatioLabelMeta);
    }
    if (data.containsKey('width')) {
      context.handle(
        _widthMeta,
        width.isAcceptableOrUnknown(data['width']!, _widthMeta),
      );
    } else if (isInserting) {
      context.missing(_widthMeta);
    }
    if (data.containsKey('height')) {
      context.handle(
        _heightMeta,
        height.isAcceptableOrUnknown(data['height']!, _heightMeta),
      );
    } else if (isInserting) {
      context.missing(_heightMeta);
    }
    if (data.containsKey('fps')) {
      context.handle(
        _fpsMeta,
        fps.isAcceptableOrUnknown(data['fps']!, _fpsMeta),
      );
    } else if (isInserting) {
      context.missing(_fpsMeta);
    }
    if (data.containsKey('fit_mode')) {
      context.handle(
        _fitModeMeta,
        fitMode.isAcceptableOrUnknown(data['fit_mode']!, _fitModeMeta),
      );
    } else if (isInserting) {
      context.missing(_fitModeMeta);
    }
    if (data.containsKey('container')) {
      context.handle(
        _containerMeta,
        container.isAcceptableOrUnknown(data['container']!, _containerMeta),
      );
    } else if (isInserting) {
      context.missing(_containerMeta);
    }
    if (data.containsKey('video_codec')) {
      context.handle(
        _videoCodecMeta,
        videoCodec.isAcceptableOrUnknown(data['video_codec']!, _videoCodecMeta),
      );
    } else if (isInserting) {
      context.missing(_videoCodecMeta);
    }
    if (data.containsKey('encoder_backend')) {
      context.handle(
        _encoderBackendMeta,
        encoderBackend.isAcceptableOrUnknown(
          data['encoder_backend']!,
          _encoderBackendMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_encoderBackendMeta);
    }
    if (data.containsKey('encoder_name')) {
      context.handle(
        _encoderNameMeta,
        encoderName.isAcceptableOrUnknown(
          data['encoder_name']!,
          _encoderNameMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_encoderNameMeta);
    }
    if (data.containsKey('video_bitrate_bps')) {
      context.handle(
        _videoBitrateBpsMeta,
        videoBitrateBps.isAcceptableOrUnknown(
          data['video_bitrate_bps']!,
          _videoBitrateBpsMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_videoBitrateBpsMeta);
    }
    if (data.containsKey('audio_bitrate_bps')) {
      context.handle(
        _audioBitrateBpsMeta,
        audioBitrateBps.isAcceptableOrUnknown(
          data['audio_bitrate_bps']!,
          _audioBitrateBpsMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_audioBitrateBpsMeta);
    }
    if (data.containsKey('audio_codec')) {
      context.handle(
        _audioCodecMeta,
        audioCodec.isAcceptableOrUnknown(data['audio_codec']!, _audioCodecMeta),
      );
    }
    if (data.containsKey('predicted_size_bytes')) {
      context.handle(
        _predictedSizeBytesMeta,
        predictedSizeBytes.isAcceptableOrUnknown(
          data['predicted_size_bytes']!,
          _predictedSizeBytesMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_predictedSizeBytesMeta);
    }
    if (data.containsKey('actual_size_bytes')) {
      context.handle(
        _actualSizeBytesMeta,
        actualSizeBytes.isAcceptableOrUnknown(
          data['actual_size_bytes']!,
          _actualSizeBytesMeta,
        ),
      );
    }
    if (data.containsKey('status')) {
      context.handle(
        _statusMeta,
        status.isAcceptableOrUnknown(data['status']!, _statusMeta),
      );
    } else if (isInserting) {
      context.missing(_statusMeta);
    }
    if (data.containsKey('error_message')) {
      context.handle(
        _errorMessageMeta,
        errorMessage.isAcceptableOrUnknown(
          data['error_message']!,
          _errorMessageMeta,
        ),
      );
    }
    if (data.containsKey('output_display_name')) {
      context.handle(
        _outputDisplayNameMeta,
        outputDisplayName.isAcceptableOrUnknown(
          data['output_display_name']!,
          _outputDisplayNameMeta,
        ),
      );
    }
    if (data.containsKey('created_at')) {
      context.handle(
        _createdAtMeta,
        createdAt.isAcceptableOrUnknown(data['created_at']!, _createdAtMeta),
      );
    } else if (isInserting) {
      context.missing(_createdAtMeta);
    }
    if (data.containsKey('updated_at')) {
      context.handle(
        _updatedAtMeta,
        updatedAt.isAcceptableOrUnknown(data['updated_at']!, _updatedAtMeta),
      );
    } else if (isInserting) {
      context.missing(_updatedAtMeta);
    }
    if (data.containsKey('deleted_at')) {
      context.handle(
        _deletedAtMeta,
        deletedAt.isAcceptableOrUnknown(data['deleted_at']!, _deletedAtMeta),
      );
    }
    if (data.containsKey('sync_status')) {
      context.handle(
        _syncStatusMeta,
        syncStatus.isAcceptableOrUnknown(data['sync_status']!, _syncStatusMeta),
      );
    }
    return context;
  }

  @override
  Set<GeneratedColumn> get $primaryKey => {id};
  @override
  ExportLogsTableData map(Map<String, dynamic> data, {String? tablePrefix}) {
    final effectivePrefix = tablePrefix != null ? '$tablePrefix.' : '';
    return ExportLogsTableData(
      id: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}id'],
      )!,
      deviceId: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}device_id'],
      )!,
      toolId: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}tool_id'],
      )!,
      startedAt: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}started_at'],
      )!,
      finishedAt: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}finished_at'],
      )!,
      elapsedMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}elapsed_ms'],
      )!,
      itemCount: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}item_count'],
      )!,
      totalDurationMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}total_duration_ms'],
      )!,
      aspectRatioLabel: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}aspect_ratio_label'],
      )!,
      width: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}width'],
      )!,
      height: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}height'],
      )!,
      fps: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}fps'],
      )!,
      fitMode: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}fit_mode'],
      )!,
      container: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}container'],
      )!,
      videoCodec: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}video_codec'],
      )!,
      encoderBackend: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}encoder_backend'],
      )!,
      encoderName: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}encoder_name'],
      )!,
      videoBitrateBps: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}video_bitrate_bps'],
      )!,
      audioBitrateBps: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}audio_bitrate_bps'],
      )!,
      audioCodec: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}audio_codec'],
      ),
      predictedSizeBytes: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}predicted_size_bytes'],
      )!,
      actualSizeBytes: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}actual_size_bytes'],
      ),
      status: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}status'],
      )!,
      errorMessage: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}error_message'],
      ),
      outputDisplayName: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}output_display_name'],
      ),
      createdAt: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}created_at'],
      )!,
      updatedAt: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}updated_at'],
      )!,
      deletedAt: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}deleted_at'],
      ),
      syncStatus: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}sync_status'],
      )!,
    );
  }

  @override
  $ExportLogsTableTable createAlias(String alias) {
    return $ExportLogsTableTable(attachedDatabase, alias);
  }
}

class ExportLogsTableData extends DataClass
    implements Insertable<ExportLogsTableData> {
  final String id;
  final String deviceId;
  final String toolId;
  final int startedAt;
  final int finishedAt;
  final int elapsedMs;
  final int itemCount;
  final int totalDurationMs;
  final String aspectRatioLabel;
  final int width;
  final int height;
  final int fps;
  final String fitMode;
  final String container;
  final String videoCodec;
  final String encoderBackend;
  final String encoderName;
  final int videoBitrateBps;
  final int audioBitrateBps;

  /// Stage 2 audio codec id (`aac`, `opus`, `none`, ...). Added in schema v2;
  /// null for logs written before v2 or pulled from a server that lacks the field.
  final String? audioCodec;
  final int predictedSizeBytes;
  final int? actualSizeBytes;
  final String status;
  final String? errorMessage;
  final String? outputDisplayName;
  final int createdAt;
  final int updatedAt;
  final int? deletedAt;
  final int syncStatus;
  const ExportLogsTableData({
    required this.id,
    required this.deviceId,
    required this.toolId,
    required this.startedAt,
    required this.finishedAt,
    required this.elapsedMs,
    required this.itemCount,
    required this.totalDurationMs,
    required this.aspectRatioLabel,
    required this.width,
    required this.height,
    required this.fps,
    required this.fitMode,
    required this.container,
    required this.videoCodec,
    required this.encoderBackend,
    required this.encoderName,
    required this.videoBitrateBps,
    required this.audioBitrateBps,
    this.audioCodec,
    required this.predictedSizeBytes,
    this.actualSizeBytes,
    required this.status,
    this.errorMessage,
    this.outputDisplayName,
    required this.createdAt,
    required this.updatedAt,
    this.deletedAt,
    required this.syncStatus,
  });
  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    map['id'] = Variable<String>(id);
    map['device_id'] = Variable<String>(deviceId);
    map['tool_id'] = Variable<String>(toolId);
    map['started_at'] = Variable<int>(startedAt);
    map['finished_at'] = Variable<int>(finishedAt);
    map['elapsed_ms'] = Variable<int>(elapsedMs);
    map['item_count'] = Variable<int>(itemCount);
    map['total_duration_ms'] = Variable<int>(totalDurationMs);
    map['aspect_ratio_label'] = Variable<String>(aspectRatioLabel);
    map['width'] = Variable<int>(width);
    map['height'] = Variable<int>(height);
    map['fps'] = Variable<int>(fps);
    map['fit_mode'] = Variable<String>(fitMode);
    map['container'] = Variable<String>(container);
    map['video_codec'] = Variable<String>(videoCodec);
    map['encoder_backend'] = Variable<String>(encoderBackend);
    map['encoder_name'] = Variable<String>(encoderName);
    map['video_bitrate_bps'] = Variable<int>(videoBitrateBps);
    map['audio_bitrate_bps'] = Variable<int>(audioBitrateBps);
    if (!nullToAbsent || audioCodec != null) {
      map['audio_codec'] = Variable<String>(audioCodec);
    }
    map['predicted_size_bytes'] = Variable<int>(predictedSizeBytes);
    if (!nullToAbsent || actualSizeBytes != null) {
      map['actual_size_bytes'] = Variable<int>(actualSizeBytes);
    }
    map['status'] = Variable<String>(status);
    if (!nullToAbsent || errorMessage != null) {
      map['error_message'] = Variable<String>(errorMessage);
    }
    if (!nullToAbsent || outputDisplayName != null) {
      map['output_display_name'] = Variable<String>(outputDisplayName);
    }
    map['created_at'] = Variable<int>(createdAt);
    map['updated_at'] = Variable<int>(updatedAt);
    if (!nullToAbsent || deletedAt != null) {
      map['deleted_at'] = Variable<int>(deletedAt);
    }
    map['sync_status'] = Variable<int>(syncStatus);
    return map;
  }

  ExportLogsTableCompanion toCompanion(bool nullToAbsent) {
    return ExportLogsTableCompanion(
      id: Value(id),
      deviceId: Value(deviceId),
      toolId: Value(toolId),
      startedAt: Value(startedAt),
      finishedAt: Value(finishedAt),
      elapsedMs: Value(elapsedMs),
      itemCount: Value(itemCount),
      totalDurationMs: Value(totalDurationMs),
      aspectRatioLabel: Value(aspectRatioLabel),
      width: Value(width),
      height: Value(height),
      fps: Value(fps),
      fitMode: Value(fitMode),
      container: Value(container),
      videoCodec: Value(videoCodec),
      encoderBackend: Value(encoderBackend),
      encoderName: Value(encoderName),
      videoBitrateBps: Value(videoBitrateBps),
      audioBitrateBps: Value(audioBitrateBps),
      audioCodec: audioCodec == null && nullToAbsent
          ? const Value.absent()
          : Value(audioCodec),
      predictedSizeBytes: Value(predictedSizeBytes),
      actualSizeBytes: actualSizeBytes == null && nullToAbsent
          ? const Value.absent()
          : Value(actualSizeBytes),
      status: Value(status),
      errorMessage: errorMessage == null && nullToAbsent
          ? const Value.absent()
          : Value(errorMessage),
      outputDisplayName: outputDisplayName == null && nullToAbsent
          ? const Value.absent()
          : Value(outputDisplayName),
      createdAt: Value(createdAt),
      updatedAt: Value(updatedAt),
      deletedAt: deletedAt == null && nullToAbsent
          ? const Value.absent()
          : Value(deletedAt),
      syncStatus: Value(syncStatus),
    );
  }

  factory ExportLogsTableData.fromJson(
    Map<String, dynamic> json, {
    ValueSerializer? serializer,
  }) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return ExportLogsTableData(
      id: serializer.fromJson<String>(json['id']),
      deviceId: serializer.fromJson<String>(json['deviceId']),
      toolId: serializer.fromJson<String>(json['toolId']),
      startedAt: serializer.fromJson<int>(json['startedAt']),
      finishedAt: serializer.fromJson<int>(json['finishedAt']),
      elapsedMs: serializer.fromJson<int>(json['elapsedMs']),
      itemCount: serializer.fromJson<int>(json['itemCount']),
      totalDurationMs: serializer.fromJson<int>(json['totalDurationMs']),
      aspectRatioLabel: serializer.fromJson<String>(json['aspectRatioLabel']),
      width: serializer.fromJson<int>(json['width']),
      height: serializer.fromJson<int>(json['height']),
      fps: serializer.fromJson<int>(json['fps']),
      fitMode: serializer.fromJson<String>(json['fitMode']),
      container: serializer.fromJson<String>(json['container']),
      videoCodec: serializer.fromJson<String>(json['videoCodec']),
      encoderBackend: serializer.fromJson<String>(json['encoderBackend']),
      encoderName: serializer.fromJson<String>(json['encoderName']),
      videoBitrateBps: serializer.fromJson<int>(json['videoBitrateBps']),
      audioBitrateBps: serializer.fromJson<int>(json['audioBitrateBps']),
      audioCodec: serializer.fromJson<String?>(json['audioCodec']),
      predictedSizeBytes: serializer.fromJson<int>(json['predictedSizeBytes']),
      actualSizeBytes: serializer.fromJson<int?>(json['actualSizeBytes']),
      status: serializer.fromJson<String>(json['status']),
      errorMessage: serializer.fromJson<String?>(json['errorMessage']),
      outputDisplayName: serializer.fromJson<String?>(
        json['outputDisplayName'],
      ),
      createdAt: serializer.fromJson<int>(json['createdAt']),
      updatedAt: serializer.fromJson<int>(json['updatedAt']),
      deletedAt: serializer.fromJson<int?>(json['deletedAt']),
      syncStatus: serializer.fromJson<int>(json['syncStatus']),
    );
  }
  @override
  Map<String, dynamic> toJson({ValueSerializer? serializer}) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return <String, dynamic>{
      'id': serializer.toJson<String>(id),
      'deviceId': serializer.toJson<String>(deviceId),
      'toolId': serializer.toJson<String>(toolId),
      'startedAt': serializer.toJson<int>(startedAt),
      'finishedAt': serializer.toJson<int>(finishedAt),
      'elapsedMs': serializer.toJson<int>(elapsedMs),
      'itemCount': serializer.toJson<int>(itemCount),
      'totalDurationMs': serializer.toJson<int>(totalDurationMs),
      'aspectRatioLabel': serializer.toJson<String>(aspectRatioLabel),
      'width': serializer.toJson<int>(width),
      'height': serializer.toJson<int>(height),
      'fps': serializer.toJson<int>(fps),
      'fitMode': serializer.toJson<String>(fitMode),
      'container': serializer.toJson<String>(container),
      'videoCodec': serializer.toJson<String>(videoCodec),
      'encoderBackend': serializer.toJson<String>(encoderBackend),
      'encoderName': serializer.toJson<String>(encoderName),
      'videoBitrateBps': serializer.toJson<int>(videoBitrateBps),
      'audioBitrateBps': serializer.toJson<int>(audioBitrateBps),
      'audioCodec': serializer.toJson<String?>(audioCodec),
      'predictedSizeBytes': serializer.toJson<int>(predictedSizeBytes),
      'actualSizeBytes': serializer.toJson<int?>(actualSizeBytes),
      'status': serializer.toJson<String>(status),
      'errorMessage': serializer.toJson<String?>(errorMessage),
      'outputDisplayName': serializer.toJson<String?>(outputDisplayName),
      'createdAt': serializer.toJson<int>(createdAt),
      'updatedAt': serializer.toJson<int>(updatedAt),
      'deletedAt': serializer.toJson<int?>(deletedAt),
      'syncStatus': serializer.toJson<int>(syncStatus),
    };
  }

  ExportLogsTableData copyWith({
    String? id,
    String? deviceId,
    String? toolId,
    int? startedAt,
    int? finishedAt,
    int? elapsedMs,
    int? itemCount,
    int? totalDurationMs,
    String? aspectRatioLabel,
    int? width,
    int? height,
    int? fps,
    String? fitMode,
    String? container,
    String? videoCodec,
    String? encoderBackend,
    String? encoderName,
    int? videoBitrateBps,
    int? audioBitrateBps,
    Value<String?> audioCodec = const Value.absent(),
    int? predictedSizeBytes,
    Value<int?> actualSizeBytes = const Value.absent(),
    String? status,
    Value<String?> errorMessage = const Value.absent(),
    Value<String?> outputDisplayName = const Value.absent(),
    int? createdAt,
    int? updatedAt,
    Value<int?> deletedAt = const Value.absent(),
    int? syncStatus,
  }) => ExportLogsTableData(
    id: id ?? this.id,
    deviceId: deviceId ?? this.deviceId,
    toolId: toolId ?? this.toolId,
    startedAt: startedAt ?? this.startedAt,
    finishedAt: finishedAt ?? this.finishedAt,
    elapsedMs: elapsedMs ?? this.elapsedMs,
    itemCount: itemCount ?? this.itemCount,
    totalDurationMs: totalDurationMs ?? this.totalDurationMs,
    aspectRatioLabel: aspectRatioLabel ?? this.aspectRatioLabel,
    width: width ?? this.width,
    height: height ?? this.height,
    fps: fps ?? this.fps,
    fitMode: fitMode ?? this.fitMode,
    container: container ?? this.container,
    videoCodec: videoCodec ?? this.videoCodec,
    encoderBackend: encoderBackend ?? this.encoderBackend,
    encoderName: encoderName ?? this.encoderName,
    videoBitrateBps: videoBitrateBps ?? this.videoBitrateBps,
    audioBitrateBps: audioBitrateBps ?? this.audioBitrateBps,
    audioCodec: audioCodec.present ? audioCodec.value : this.audioCodec,
    predictedSizeBytes: predictedSizeBytes ?? this.predictedSizeBytes,
    actualSizeBytes: actualSizeBytes.present
        ? actualSizeBytes.value
        : this.actualSizeBytes,
    status: status ?? this.status,
    errorMessage: errorMessage.present ? errorMessage.value : this.errorMessage,
    outputDisplayName: outputDisplayName.present
        ? outputDisplayName.value
        : this.outputDisplayName,
    createdAt: createdAt ?? this.createdAt,
    updatedAt: updatedAt ?? this.updatedAt,
    deletedAt: deletedAt.present ? deletedAt.value : this.deletedAt,
    syncStatus: syncStatus ?? this.syncStatus,
  );
  ExportLogsTableData copyWithCompanion(ExportLogsTableCompanion data) {
    return ExportLogsTableData(
      id: data.id.present ? data.id.value : this.id,
      deviceId: data.deviceId.present ? data.deviceId.value : this.deviceId,
      toolId: data.toolId.present ? data.toolId.value : this.toolId,
      startedAt: data.startedAt.present ? data.startedAt.value : this.startedAt,
      finishedAt: data.finishedAt.present
          ? data.finishedAt.value
          : this.finishedAt,
      elapsedMs: data.elapsedMs.present ? data.elapsedMs.value : this.elapsedMs,
      itemCount: data.itemCount.present ? data.itemCount.value : this.itemCount,
      totalDurationMs: data.totalDurationMs.present
          ? data.totalDurationMs.value
          : this.totalDurationMs,
      aspectRatioLabel: data.aspectRatioLabel.present
          ? data.aspectRatioLabel.value
          : this.aspectRatioLabel,
      width: data.width.present ? data.width.value : this.width,
      height: data.height.present ? data.height.value : this.height,
      fps: data.fps.present ? data.fps.value : this.fps,
      fitMode: data.fitMode.present ? data.fitMode.value : this.fitMode,
      container: data.container.present ? data.container.value : this.container,
      videoCodec: data.videoCodec.present
          ? data.videoCodec.value
          : this.videoCodec,
      encoderBackend: data.encoderBackend.present
          ? data.encoderBackend.value
          : this.encoderBackend,
      encoderName: data.encoderName.present
          ? data.encoderName.value
          : this.encoderName,
      videoBitrateBps: data.videoBitrateBps.present
          ? data.videoBitrateBps.value
          : this.videoBitrateBps,
      audioBitrateBps: data.audioBitrateBps.present
          ? data.audioBitrateBps.value
          : this.audioBitrateBps,
      audioCodec: data.audioCodec.present
          ? data.audioCodec.value
          : this.audioCodec,
      predictedSizeBytes: data.predictedSizeBytes.present
          ? data.predictedSizeBytes.value
          : this.predictedSizeBytes,
      actualSizeBytes: data.actualSizeBytes.present
          ? data.actualSizeBytes.value
          : this.actualSizeBytes,
      status: data.status.present ? data.status.value : this.status,
      errorMessage: data.errorMessage.present
          ? data.errorMessage.value
          : this.errorMessage,
      outputDisplayName: data.outputDisplayName.present
          ? data.outputDisplayName.value
          : this.outputDisplayName,
      createdAt: data.createdAt.present ? data.createdAt.value : this.createdAt,
      updatedAt: data.updatedAt.present ? data.updatedAt.value : this.updatedAt,
      deletedAt: data.deletedAt.present ? data.deletedAt.value : this.deletedAt,
      syncStatus: data.syncStatus.present
          ? data.syncStatus.value
          : this.syncStatus,
    );
  }

  @override
  String toString() {
    return (StringBuffer('ExportLogsTableData(')
          ..write('id: $id, ')
          ..write('deviceId: $deviceId, ')
          ..write('toolId: $toolId, ')
          ..write('startedAt: $startedAt, ')
          ..write('finishedAt: $finishedAt, ')
          ..write('elapsedMs: $elapsedMs, ')
          ..write('itemCount: $itemCount, ')
          ..write('totalDurationMs: $totalDurationMs, ')
          ..write('aspectRatioLabel: $aspectRatioLabel, ')
          ..write('width: $width, ')
          ..write('height: $height, ')
          ..write('fps: $fps, ')
          ..write('fitMode: $fitMode, ')
          ..write('container: $container, ')
          ..write('videoCodec: $videoCodec, ')
          ..write('encoderBackend: $encoderBackend, ')
          ..write('encoderName: $encoderName, ')
          ..write('videoBitrateBps: $videoBitrateBps, ')
          ..write('audioBitrateBps: $audioBitrateBps, ')
          ..write('audioCodec: $audioCodec, ')
          ..write('predictedSizeBytes: $predictedSizeBytes, ')
          ..write('actualSizeBytes: $actualSizeBytes, ')
          ..write('status: $status, ')
          ..write('errorMessage: $errorMessage, ')
          ..write('outputDisplayName: $outputDisplayName, ')
          ..write('createdAt: $createdAt, ')
          ..write('updatedAt: $updatedAt, ')
          ..write('deletedAt: $deletedAt, ')
          ..write('syncStatus: $syncStatus')
          ..write(')'))
        .toString();
  }

  @override
  int get hashCode => Object.hashAll([
    id,
    deviceId,
    toolId,
    startedAt,
    finishedAt,
    elapsedMs,
    itemCount,
    totalDurationMs,
    aspectRatioLabel,
    width,
    height,
    fps,
    fitMode,
    container,
    videoCodec,
    encoderBackend,
    encoderName,
    videoBitrateBps,
    audioBitrateBps,
    audioCodec,
    predictedSizeBytes,
    actualSizeBytes,
    status,
    errorMessage,
    outputDisplayName,
    createdAt,
    updatedAt,
    deletedAt,
    syncStatus,
  ]);
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is ExportLogsTableData &&
          other.id == this.id &&
          other.deviceId == this.deviceId &&
          other.toolId == this.toolId &&
          other.startedAt == this.startedAt &&
          other.finishedAt == this.finishedAt &&
          other.elapsedMs == this.elapsedMs &&
          other.itemCount == this.itemCount &&
          other.totalDurationMs == this.totalDurationMs &&
          other.aspectRatioLabel == this.aspectRatioLabel &&
          other.width == this.width &&
          other.height == this.height &&
          other.fps == this.fps &&
          other.fitMode == this.fitMode &&
          other.container == this.container &&
          other.videoCodec == this.videoCodec &&
          other.encoderBackend == this.encoderBackend &&
          other.encoderName == this.encoderName &&
          other.videoBitrateBps == this.videoBitrateBps &&
          other.audioBitrateBps == this.audioBitrateBps &&
          other.audioCodec == this.audioCodec &&
          other.predictedSizeBytes == this.predictedSizeBytes &&
          other.actualSizeBytes == this.actualSizeBytes &&
          other.status == this.status &&
          other.errorMessage == this.errorMessage &&
          other.outputDisplayName == this.outputDisplayName &&
          other.createdAt == this.createdAt &&
          other.updatedAt == this.updatedAt &&
          other.deletedAt == this.deletedAt &&
          other.syncStatus == this.syncStatus);
}

class ExportLogsTableCompanion extends UpdateCompanion<ExportLogsTableData> {
  final Value<String> id;
  final Value<String> deviceId;
  final Value<String> toolId;
  final Value<int> startedAt;
  final Value<int> finishedAt;
  final Value<int> elapsedMs;
  final Value<int> itemCount;
  final Value<int> totalDurationMs;
  final Value<String> aspectRatioLabel;
  final Value<int> width;
  final Value<int> height;
  final Value<int> fps;
  final Value<String> fitMode;
  final Value<String> container;
  final Value<String> videoCodec;
  final Value<String> encoderBackend;
  final Value<String> encoderName;
  final Value<int> videoBitrateBps;
  final Value<int> audioBitrateBps;
  final Value<String?> audioCodec;
  final Value<int> predictedSizeBytes;
  final Value<int?> actualSizeBytes;
  final Value<String> status;
  final Value<String?> errorMessage;
  final Value<String?> outputDisplayName;
  final Value<int> createdAt;
  final Value<int> updatedAt;
  final Value<int?> deletedAt;
  final Value<int> syncStatus;
  final Value<int> rowid;
  const ExportLogsTableCompanion({
    this.id = const Value.absent(),
    this.deviceId = const Value.absent(),
    this.toolId = const Value.absent(),
    this.startedAt = const Value.absent(),
    this.finishedAt = const Value.absent(),
    this.elapsedMs = const Value.absent(),
    this.itemCount = const Value.absent(),
    this.totalDurationMs = const Value.absent(),
    this.aspectRatioLabel = const Value.absent(),
    this.width = const Value.absent(),
    this.height = const Value.absent(),
    this.fps = const Value.absent(),
    this.fitMode = const Value.absent(),
    this.container = const Value.absent(),
    this.videoCodec = const Value.absent(),
    this.encoderBackend = const Value.absent(),
    this.encoderName = const Value.absent(),
    this.videoBitrateBps = const Value.absent(),
    this.audioBitrateBps = const Value.absent(),
    this.audioCodec = const Value.absent(),
    this.predictedSizeBytes = const Value.absent(),
    this.actualSizeBytes = const Value.absent(),
    this.status = const Value.absent(),
    this.errorMessage = const Value.absent(),
    this.outputDisplayName = const Value.absent(),
    this.createdAt = const Value.absent(),
    this.updatedAt = const Value.absent(),
    this.deletedAt = const Value.absent(),
    this.syncStatus = const Value.absent(),
    this.rowid = const Value.absent(),
  });
  ExportLogsTableCompanion.insert({
    required String id,
    required String deviceId,
    this.toolId = const Value.absent(),
    required int startedAt,
    required int finishedAt,
    required int elapsedMs,
    required int itemCount,
    required int totalDurationMs,
    required String aspectRatioLabel,
    required int width,
    required int height,
    required int fps,
    required String fitMode,
    required String container,
    required String videoCodec,
    required String encoderBackend,
    required String encoderName,
    required int videoBitrateBps,
    required int audioBitrateBps,
    this.audioCodec = const Value.absent(),
    required int predictedSizeBytes,
    this.actualSizeBytes = const Value.absent(),
    required String status,
    this.errorMessage = const Value.absent(),
    this.outputDisplayName = const Value.absent(),
    required int createdAt,
    required int updatedAt,
    this.deletedAt = const Value.absent(),
    this.syncStatus = const Value.absent(),
    this.rowid = const Value.absent(),
  }) : id = Value(id),
       deviceId = Value(deviceId),
       startedAt = Value(startedAt),
       finishedAt = Value(finishedAt),
       elapsedMs = Value(elapsedMs),
       itemCount = Value(itemCount),
       totalDurationMs = Value(totalDurationMs),
       aspectRatioLabel = Value(aspectRatioLabel),
       width = Value(width),
       height = Value(height),
       fps = Value(fps),
       fitMode = Value(fitMode),
       container = Value(container),
       videoCodec = Value(videoCodec),
       encoderBackend = Value(encoderBackend),
       encoderName = Value(encoderName),
       videoBitrateBps = Value(videoBitrateBps),
       audioBitrateBps = Value(audioBitrateBps),
       predictedSizeBytes = Value(predictedSizeBytes),
       status = Value(status),
       createdAt = Value(createdAt),
       updatedAt = Value(updatedAt);
  static Insertable<ExportLogsTableData> custom({
    Expression<String>? id,
    Expression<String>? deviceId,
    Expression<String>? toolId,
    Expression<int>? startedAt,
    Expression<int>? finishedAt,
    Expression<int>? elapsedMs,
    Expression<int>? itemCount,
    Expression<int>? totalDurationMs,
    Expression<String>? aspectRatioLabel,
    Expression<int>? width,
    Expression<int>? height,
    Expression<int>? fps,
    Expression<String>? fitMode,
    Expression<String>? container,
    Expression<String>? videoCodec,
    Expression<String>? encoderBackend,
    Expression<String>? encoderName,
    Expression<int>? videoBitrateBps,
    Expression<int>? audioBitrateBps,
    Expression<String>? audioCodec,
    Expression<int>? predictedSizeBytes,
    Expression<int>? actualSizeBytes,
    Expression<String>? status,
    Expression<String>? errorMessage,
    Expression<String>? outputDisplayName,
    Expression<int>? createdAt,
    Expression<int>? updatedAt,
    Expression<int>? deletedAt,
    Expression<int>? syncStatus,
    Expression<int>? rowid,
  }) {
    return RawValuesInsertable({
      if (id != null) 'id': id,
      if (deviceId != null) 'device_id': deviceId,
      if (toolId != null) 'tool_id': toolId,
      if (startedAt != null) 'started_at': startedAt,
      if (finishedAt != null) 'finished_at': finishedAt,
      if (elapsedMs != null) 'elapsed_ms': elapsedMs,
      if (itemCount != null) 'item_count': itemCount,
      if (totalDurationMs != null) 'total_duration_ms': totalDurationMs,
      if (aspectRatioLabel != null) 'aspect_ratio_label': aspectRatioLabel,
      if (width != null) 'width': width,
      if (height != null) 'height': height,
      if (fps != null) 'fps': fps,
      if (fitMode != null) 'fit_mode': fitMode,
      if (container != null) 'container': container,
      if (videoCodec != null) 'video_codec': videoCodec,
      if (encoderBackend != null) 'encoder_backend': encoderBackend,
      if (encoderName != null) 'encoder_name': encoderName,
      if (videoBitrateBps != null) 'video_bitrate_bps': videoBitrateBps,
      if (audioBitrateBps != null) 'audio_bitrate_bps': audioBitrateBps,
      if (audioCodec != null) 'audio_codec': audioCodec,
      if (predictedSizeBytes != null)
        'predicted_size_bytes': predictedSizeBytes,
      if (actualSizeBytes != null) 'actual_size_bytes': actualSizeBytes,
      if (status != null) 'status': status,
      if (errorMessage != null) 'error_message': errorMessage,
      if (outputDisplayName != null) 'output_display_name': outputDisplayName,
      if (createdAt != null) 'created_at': createdAt,
      if (updatedAt != null) 'updated_at': updatedAt,
      if (deletedAt != null) 'deleted_at': deletedAt,
      if (syncStatus != null) 'sync_status': syncStatus,
      if (rowid != null) 'rowid': rowid,
    });
  }

  ExportLogsTableCompanion copyWith({
    Value<String>? id,
    Value<String>? deviceId,
    Value<String>? toolId,
    Value<int>? startedAt,
    Value<int>? finishedAt,
    Value<int>? elapsedMs,
    Value<int>? itemCount,
    Value<int>? totalDurationMs,
    Value<String>? aspectRatioLabel,
    Value<int>? width,
    Value<int>? height,
    Value<int>? fps,
    Value<String>? fitMode,
    Value<String>? container,
    Value<String>? videoCodec,
    Value<String>? encoderBackend,
    Value<String>? encoderName,
    Value<int>? videoBitrateBps,
    Value<int>? audioBitrateBps,
    Value<String?>? audioCodec,
    Value<int>? predictedSizeBytes,
    Value<int?>? actualSizeBytes,
    Value<String>? status,
    Value<String?>? errorMessage,
    Value<String?>? outputDisplayName,
    Value<int>? createdAt,
    Value<int>? updatedAt,
    Value<int?>? deletedAt,
    Value<int>? syncStatus,
    Value<int>? rowid,
  }) {
    return ExportLogsTableCompanion(
      id: id ?? this.id,
      deviceId: deviceId ?? this.deviceId,
      toolId: toolId ?? this.toolId,
      startedAt: startedAt ?? this.startedAt,
      finishedAt: finishedAt ?? this.finishedAt,
      elapsedMs: elapsedMs ?? this.elapsedMs,
      itemCount: itemCount ?? this.itemCount,
      totalDurationMs: totalDurationMs ?? this.totalDurationMs,
      aspectRatioLabel: aspectRatioLabel ?? this.aspectRatioLabel,
      width: width ?? this.width,
      height: height ?? this.height,
      fps: fps ?? this.fps,
      fitMode: fitMode ?? this.fitMode,
      container: container ?? this.container,
      videoCodec: videoCodec ?? this.videoCodec,
      encoderBackend: encoderBackend ?? this.encoderBackend,
      encoderName: encoderName ?? this.encoderName,
      videoBitrateBps: videoBitrateBps ?? this.videoBitrateBps,
      audioBitrateBps: audioBitrateBps ?? this.audioBitrateBps,
      audioCodec: audioCodec ?? this.audioCodec,
      predictedSizeBytes: predictedSizeBytes ?? this.predictedSizeBytes,
      actualSizeBytes: actualSizeBytes ?? this.actualSizeBytes,
      status: status ?? this.status,
      errorMessage: errorMessage ?? this.errorMessage,
      outputDisplayName: outputDisplayName ?? this.outputDisplayName,
      createdAt: createdAt ?? this.createdAt,
      updatedAt: updatedAt ?? this.updatedAt,
      deletedAt: deletedAt ?? this.deletedAt,
      syncStatus: syncStatus ?? this.syncStatus,
      rowid: rowid ?? this.rowid,
    );
  }

  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    if (id.present) {
      map['id'] = Variable<String>(id.value);
    }
    if (deviceId.present) {
      map['device_id'] = Variable<String>(deviceId.value);
    }
    if (toolId.present) {
      map['tool_id'] = Variable<String>(toolId.value);
    }
    if (startedAt.present) {
      map['started_at'] = Variable<int>(startedAt.value);
    }
    if (finishedAt.present) {
      map['finished_at'] = Variable<int>(finishedAt.value);
    }
    if (elapsedMs.present) {
      map['elapsed_ms'] = Variable<int>(elapsedMs.value);
    }
    if (itemCount.present) {
      map['item_count'] = Variable<int>(itemCount.value);
    }
    if (totalDurationMs.present) {
      map['total_duration_ms'] = Variable<int>(totalDurationMs.value);
    }
    if (aspectRatioLabel.present) {
      map['aspect_ratio_label'] = Variable<String>(aspectRatioLabel.value);
    }
    if (width.present) {
      map['width'] = Variable<int>(width.value);
    }
    if (height.present) {
      map['height'] = Variable<int>(height.value);
    }
    if (fps.present) {
      map['fps'] = Variable<int>(fps.value);
    }
    if (fitMode.present) {
      map['fit_mode'] = Variable<String>(fitMode.value);
    }
    if (container.present) {
      map['container'] = Variable<String>(container.value);
    }
    if (videoCodec.present) {
      map['video_codec'] = Variable<String>(videoCodec.value);
    }
    if (encoderBackend.present) {
      map['encoder_backend'] = Variable<String>(encoderBackend.value);
    }
    if (encoderName.present) {
      map['encoder_name'] = Variable<String>(encoderName.value);
    }
    if (videoBitrateBps.present) {
      map['video_bitrate_bps'] = Variable<int>(videoBitrateBps.value);
    }
    if (audioBitrateBps.present) {
      map['audio_bitrate_bps'] = Variable<int>(audioBitrateBps.value);
    }
    if (audioCodec.present) {
      map['audio_codec'] = Variable<String>(audioCodec.value);
    }
    if (predictedSizeBytes.present) {
      map['predicted_size_bytes'] = Variable<int>(predictedSizeBytes.value);
    }
    if (actualSizeBytes.present) {
      map['actual_size_bytes'] = Variable<int>(actualSizeBytes.value);
    }
    if (status.present) {
      map['status'] = Variable<String>(status.value);
    }
    if (errorMessage.present) {
      map['error_message'] = Variable<String>(errorMessage.value);
    }
    if (outputDisplayName.present) {
      map['output_display_name'] = Variable<String>(outputDisplayName.value);
    }
    if (createdAt.present) {
      map['created_at'] = Variable<int>(createdAt.value);
    }
    if (updatedAt.present) {
      map['updated_at'] = Variable<int>(updatedAt.value);
    }
    if (deletedAt.present) {
      map['deleted_at'] = Variable<int>(deletedAt.value);
    }
    if (syncStatus.present) {
      map['sync_status'] = Variable<int>(syncStatus.value);
    }
    if (rowid.present) {
      map['rowid'] = Variable<int>(rowid.value);
    }
    return map;
  }

  @override
  String toString() {
    return (StringBuffer('ExportLogsTableCompanion(')
          ..write('id: $id, ')
          ..write('deviceId: $deviceId, ')
          ..write('toolId: $toolId, ')
          ..write('startedAt: $startedAt, ')
          ..write('finishedAt: $finishedAt, ')
          ..write('elapsedMs: $elapsedMs, ')
          ..write('itemCount: $itemCount, ')
          ..write('totalDurationMs: $totalDurationMs, ')
          ..write('aspectRatioLabel: $aspectRatioLabel, ')
          ..write('width: $width, ')
          ..write('height: $height, ')
          ..write('fps: $fps, ')
          ..write('fitMode: $fitMode, ')
          ..write('container: $container, ')
          ..write('videoCodec: $videoCodec, ')
          ..write('encoderBackend: $encoderBackend, ')
          ..write('encoderName: $encoderName, ')
          ..write('videoBitrateBps: $videoBitrateBps, ')
          ..write('audioBitrateBps: $audioBitrateBps, ')
          ..write('audioCodec: $audioCodec, ')
          ..write('predictedSizeBytes: $predictedSizeBytes, ')
          ..write('actualSizeBytes: $actualSizeBytes, ')
          ..write('status: $status, ')
          ..write('errorMessage: $errorMessage, ')
          ..write('outputDisplayName: $outputDisplayName, ')
          ..write('createdAt: $createdAt, ')
          ..write('updatedAt: $updatedAt, ')
          ..write('deletedAt: $deletedAt, ')
          ..write('syncStatus: $syncStatus, ')
          ..write('rowid: $rowid')
          ..write(')'))
        .toString();
  }
}

class $SyncMetaTableTable extends SyncMetaTable
    with TableInfo<$SyncMetaTableTable, SyncMetaTableData> {
  @override
  final GeneratedDatabase attachedDatabase;
  final String? _alias;
  $SyncMetaTableTable(this.attachedDatabase, [this._alias]);
  static const VerificationMeta _keyMeta = const VerificationMeta('key');
  @override
  late final GeneratedColumn<String> key = GeneratedColumn<String>(
    'key',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _valueMeta = const VerificationMeta('value');
  @override
  late final GeneratedColumn<String> value = GeneratedColumn<String>(
    'value',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  @override
  List<GeneratedColumn> get $columns => [key, value];
  @override
  String get aliasedName => _alias ?? actualTableName;
  @override
  String get actualTableName => $name;
  static const String $name = 'sync_meta';
  @override
  VerificationContext validateIntegrity(
    Insertable<SyncMetaTableData> instance, {
    bool isInserting = false,
  }) {
    final context = VerificationContext();
    final data = instance.toColumns(true);
    if (data.containsKey('key')) {
      context.handle(
        _keyMeta,
        key.isAcceptableOrUnknown(data['key']!, _keyMeta),
      );
    } else if (isInserting) {
      context.missing(_keyMeta);
    }
    if (data.containsKey('value')) {
      context.handle(
        _valueMeta,
        value.isAcceptableOrUnknown(data['value']!, _valueMeta),
      );
    } else if (isInserting) {
      context.missing(_valueMeta);
    }
    return context;
  }

  @override
  Set<GeneratedColumn> get $primaryKey => {key};
  @override
  SyncMetaTableData map(Map<String, dynamic> data, {String? tablePrefix}) {
    final effectivePrefix = tablePrefix != null ? '$tablePrefix.' : '';
    return SyncMetaTableData(
      key: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}key'],
      )!,
      value: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}value'],
      )!,
    );
  }

  @override
  $SyncMetaTableTable createAlias(String alias) {
    return $SyncMetaTableTable(attachedDatabase, alias);
  }
}

class SyncMetaTableData extends DataClass
    implements Insertable<SyncMetaTableData> {
  final String key;
  final String value;
  const SyncMetaTableData({required this.key, required this.value});
  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    map['key'] = Variable<String>(key);
    map['value'] = Variable<String>(value);
    return map;
  }

  SyncMetaTableCompanion toCompanion(bool nullToAbsent) {
    return SyncMetaTableCompanion(key: Value(key), value: Value(value));
  }

  factory SyncMetaTableData.fromJson(
    Map<String, dynamic> json, {
    ValueSerializer? serializer,
  }) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return SyncMetaTableData(
      key: serializer.fromJson<String>(json['key']),
      value: serializer.fromJson<String>(json['value']),
    );
  }
  @override
  Map<String, dynamic> toJson({ValueSerializer? serializer}) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return <String, dynamic>{
      'key': serializer.toJson<String>(key),
      'value': serializer.toJson<String>(value),
    };
  }

  SyncMetaTableData copyWith({String? key, String? value}) =>
      SyncMetaTableData(key: key ?? this.key, value: value ?? this.value);
  SyncMetaTableData copyWithCompanion(SyncMetaTableCompanion data) {
    return SyncMetaTableData(
      key: data.key.present ? data.key.value : this.key,
      value: data.value.present ? data.value.value : this.value,
    );
  }

  @override
  String toString() {
    return (StringBuffer('SyncMetaTableData(')
          ..write('key: $key, ')
          ..write('value: $value')
          ..write(')'))
        .toString();
  }

  @override
  int get hashCode => Object.hash(key, value);
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is SyncMetaTableData &&
          other.key == this.key &&
          other.value == this.value);
}

class SyncMetaTableCompanion extends UpdateCompanion<SyncMetaTableData> {
  final Value<String> key;
  final Value<String> value;
  final Value<int> rowid;
  const SyncMetaTableCompanion({
    this.key = const Value.absent(),
    this.value = const Value.absent(),
    this.rowid = const Value.absent(),
  });
  SyncMetaTableCompanion.insert({
    required String key,
    required String value,
    this.rowid = const Value.absent(),
  }) : key = Value(key),
       value = Value(value);
  static Insertable<SyncMetaTableData> custom({
    Expression<String>? key,
    Expression<String>? value,
    Expression<int>? rowid,
  }) {
    return RawValuesInsertable({
      if (key != null) 'key': key,
      if (value != null) 'value': value,
      if (rowid != null) 'rowid': rowid,
    });
  }

  SyncMetaTableCompanion copyWith({
    Value<String>? key,
    Value<String>? value,
    Value<int>? rowid,
  }) {
    return SyncMetaTableCompanion(
      key: key ?? this.key,
      value: value ?? this.value,
      rowid: rowid ?? this.rowid,
    );
  }

  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    if (key.present) {
      map['key'] = Variable<String>(key.value);
    }
    if (value.present) {
      map['value'] = Variable<String>(value.value);
    }
    if (rowid.present) {
      map['rowid'] = Variable<int>(rowid.value);
    }
    return map;
  }

  @override
  String toString() {
    return (StringBuffer('SyncMetaTableCompanion(')
          ..write('key: $key, ')
          ..write('value: $value, ')
          ..write('rowid: $rowid')
          ..write(')'))
        .toString();
  }
}

class $TimelineDraftsTableTable extends TimelineDraftsTable
    with TableInfo<$TimelineDraftsTableTable, TimelineDraftsTableData> {
  @override
  final GeneratedDatabase attachedDatabase;
  final String? _alias;
  $TimelineDraftsTableTable(this.attachedDatabase, [this._alias]);
  static const VerificationMeta _idMeta = const VerificationMeta('id');
  @override
  late final GeneratedColumn<String> id = GeneratedColumn<String>(
    'id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _titleMeta = const VerificationMeta('title');
  @override
  late final GeneratedColumn<String> title = GeneratedColumn<String>(
    'title',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _settingsJsonMeta = const VerificationMeta(
    'settingsJson',
  );
  @override
  late final GeneratedColumn<String> settingsJson = GeneratedColumn<String>(
    'settings_json',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _updatedAtMeta = const VerificationMeta(
    'updatedAt',
  );
  @override
  late final GeneratedColumn<int> updatedAt = GeneratedColumn<int>(
    'updated_at',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  @override
  List<GeneratedColumn> get $columns => [id, title, settingsJson, updatedAt];
  @override
  String get aliasedName => _alias ?? actualTableName;
  @override
  String get actualTableName => $name;
  static const String $name = 'timeline_drafts';
  @override
  VerificationContext validateIntegrity(
    Insertable<TimelineDraftsTableData> instance, {
    bool isInserting = false,
  }) {
    final context = VerificationContext();
    final data = instance.toColumns(true);
    if (data.containsKey('id')) {
      context.handle(_idMeta, id.isAcceptableOrUnknown(data['id']!, _idMeta));
    } else if (isInserting) {
      context.missing(_idMeta);
    }
    if (data.containsKey('title')) {
      context.handle(
        _titleMeta,
        title.isAcceptableOrUnknown(data['title']!, _titleMeta),
      );
    } else if (isInserting) {
      context.missing(_titleMeta);
    }
    if (data.containsKey('settings_json')) {
      context.handle(
        _settingsJsonMeta,
        settingsJson.isAcceptableOrUnknown(
          data['settings_json']!,
          _settingsJsonMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_settingsJsonMeta);
    }
    if (data.containsKey('updated_at')) {
      context.handle(
        _updatedAtMeta,
        updatedAt.isAcceptableOrUnknown(data['updated_at']!, _updatedAtMeta),
      );
    } else if (isInserting) {
      context.missing(_updatedAtMeta);
    }
    return context;
  }

  @override
  Set<GeneratedColumn> get $primaryKey => {id};
  @override
  TimelineDraftsTableData map(
    Map<String, dynamic> data, {
    String? tablePrefix,
  }) {
    final effectivePrefix = tablePrefix != null ? '$tablePrefix.' : '';
    return TimelineDraftsTableData(
      id: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}id'],
      )!,
      title: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}title'],
      )!,
      settingsJson: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}settings_json'],
      )!,
      updatedAt: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}updated_at'],
      )!,
    );
  }

  @override
  $TimelineDraftsTableTable createAlias(String alias) {
    return $TimelineDraftsTableTable(attachedDatabase, alias);
  }
}

class TimelineDraftsTableData extends DataClass
    implements Insertable<TimelineDraftsTableData> {
  final String id;
  final String title;
  final String settingsJson;
  final int updatedAt;
  const TimelineDraftsTableData({
    required this.id,
    required this.title,
    required this.settingsJson,
    required this.updatedAt,
  });
  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    map['id'] = Variable<String>(id);
    map['title'] = Variable<String>(title);
    map['settings_json'] = Variable<String>(settingsJson);
    map['updated_at'] = Variable<int>(updatedAt);
    return map;
  }

  TimelineDraftsTableCompanion toCompanion(bool nullToAbsent) {
    return TimelineDraftsTableCompanion(
      id: Value(id),
      title: Value(title),
      settingsJson: Value(settingsJson),
      updatedAt: Value(updatedAt),
    );
  }

  factory TimelineDraftsTableData.fromJson(
    Map<String, dynamic> json, {
    ValueSerializer? serializer,
  }) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return TimelineDraftsTableData(
      id: serializer.fromJson<String>(json['id']),
      title: serializer.fromJson<String>(json['title']),
      settingsJson: serializer.fromJson<String>(json['settingsJson']),
      updatedAt: serializer.fromJson<int>(json['updatedAt']),
    );
  }
  @override
  Map<String, dynamic> toJson({ValueSerializer? serializer}) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return <String, dynamic>{
      'id': serializer.toJson<String>(id),
      'title': serializer.toJson<String>(title),
      'settingsJson': serializer.toJson<String>(settingsJson),
      'updatedAt': serializer.toJson<int>(updatedAt),
    };
  }

  TimelineDraftsTableData copyWith({
    String? id,
    String? title,
    String? settingsJson,
    int? updatedAt,
  }) => TimelineDraftsTableData(
    id: id ?? this.id,
    title: title ?? this.title,
    settingsJson: settingsJson ?? this.settingsJson,
    updatedAt: updatedAt ?? this.updatedAt,
  );
  TimelineDraftsTableData copyWithCompanion(TimelineDraftsTableCompanion data) {
    return TimelineDraftsTableData(
      id: data.id.present ? data.id.value : this.id,
      title: data.title.present ? data.title.value : this.title,
      settingsJson: data.settingsJson.present
          ? data.settingsJson.value
          : this.settingsJson,
      updatedAt: data.updatedAt.present ? data.updatedAt.value : this.updatedAt,
    );
  }

  @override
  String toString() {
    return (StringBuffer('TimelineDraftsTableData(')
          ..write('id: $id, ')
          ..write('title: $title, ')
          ..write('settingsJson: $settingsJson, ')
          ..write('updatedAt: $updatedAt')
          ..write(')'))
        .toString();
  }

  @override
  int get hashCode => Object.hash(id, title, settingsJson, updatedAt);
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is TimelineDraftsTableData &&
          other.id == this.id &&
          other.title == this.title &&
          other.settingsJson == this.settingsJson &&
          other.updatedAt == this.updatedAt);
}

class TimelineDraftsTableCompanion
    extends UpdateCompanion<TimelineDraftsTableData> {
  final Value<String> id;
  final Value<String> title;
  final Value<String> settingsJson;
  final Value<int> updatedAt;
  final Value<int> rowid;
  const TimelineDraftsTableCompanion({
    this.id = const Value.absent(),
    this.title = const Value.absent(),
    this.settingsJson = const Value.absent(),
    this.updatedAt = const Value.absent(),
    this.rowid = const Value.absent(),
  });
  TimelineDraftsTableCompanion.insert({
    required String id,
    required String title,
    required String settingsJson,
    required int updatedAt,
    this.rowid = const Value.absent(),
  }) : id = Value(id),
       title = Value(title),
       settingsJson = Value(settingsJson),
       updatedAt = Value(updatedAt);
  static Insertable<TimelineDraftsTableData> custom({
    Expression<String>? id,
    Expression<String>? title,
    Expression<String>? settingsJson,
    Expression<int>? updatedAt,
    Expression<int>? rowid,
  }) {
    return RawValuesInsertable({
      if (id != null) 'id': id,
      if (title != null) 'title': title,
      if (settingsJson != null) 'settings_json': settingsJson,
      if (updatedAt != null) 'updated_at': updatedAt,
      if (rowid != null) 'rowid': rowid,
    });
  }

  TimelineDraftsTableCompanion copyWith({
    Value<String>? id,
    Value<String>? title,
    Value<String>? settingsJson,
    Value<int>? updatedAt,
    Value<int>? rowid,
  }) {
    return TimelineDraftsTableCompanion(
      id: id ?? this.id,
      title: title ?? this.title,
      settingsJson: settingsJson ?? this.settingsJson,
      updatedAt: updatedAt ?? this.updatedAt,
      rowid: rowid ?? this.rowid,
    );
  }

  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    if (id.present) {
      map['id'] = Variable<String>(id.value);
    }
    if (title.present) {
      map['title'] = Variable<String>(title.value);
    }
    if (settingsJson.present) {
      map['settings_json'] = Variable<String>(settingsJson.value);
    }
    if (updatedAt.present) {
      map['updated_at'] = Variable<int>(updatedAt.value);
    }
    if (rowid.present) {
      map['rowid'] = Variable<int>(rowid.value);
    }
    return map;
  }

  @override
  String toString() {
    return (StringBuffer('TimelineDraftsTableCompanion(')
          ..write('id: $id, ')
          ..write('title: $title, ')
          ..write('settingsJson: $settingsJson, ')
          ..write('updatedAt: $updatedAt, ')
          ..write('rowid: $rowid')
          ..write(')'))
        .toString();
  }
}

class $TimelineDraftItemsTableTable extends TimelineDraftItemsTable
    with TableInfo<$TimelineDraftItemsTableTable, TimelineDraftItemsTableData> {
  @override
  final GeneratedDatabase attachedDatabase;
  final String? _alias;
  $TimelineDraftItemsTableTable(this.attachedDatabase, [this._alias]);
  static const VerificationMeta _idMeta = const VerificationMeta('id');
  @override
  late final GeneratedColumn<String> id = GeneratedColumn<String>(
    'id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _draftIdMeta = const VerificationMeta(
    'draftId',
  );
  @override
  late final GeneratedColumn<String> draftId = GeneratedColumn<String>(
    'draft_id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _positionMeta = const VerificationMeta(
    'position',
  );
  @override
  late final GeneratedColumn<int> position = GeneratedColumn<int>(
    'position',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _clipJsonMeta = const VerificationMeta(
    'clipJson',
  );
  @override
  late final GeneratedColumn<String> clipJson = GeneratedColumn<String>(
    'clip_json',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  @override
  List<GeneratedColumn> get $columns => [id, draftId, position, clipJson];
  @override
  String get aliasedName => _alias ?? actualTableName;
  @override
  String get actualTableName => $name;
  static const String $name = 'timeline_draft_items';
  @override
  VerificationContext validateIntegrity(
    Insertable<TimelineDraftItemsTableData> instance, {
    bool isInserting = false,
  }) {
    final context = VerificationContext();
    final data = instance.toColumns(true);
    if (data.containsKey('id')) {
      context.handle(_idMeta, id.isAcceptableOrUnknown(data['id']!, _idMeta));
    } else if (isInserting) {
      context.missing(_idMeta);
    }
    if (data.containsKey('draft_id')) {
      context.handle(
        _draftIdMeta,
        draftId.isAcceptableOrUnknown(data['draft_id']!, _draftIdMeta),
      );
    } else if (isInserting) {
      context.missing(_draftIdMeta);
    }
    if (data.containsKey('position')) {
      context.handle(
        _positionMeta,
        position.isAcceptableOrUnknown(data['position']!, _positionMeta),
      );
    } else if (isInserting) {
      context.missing(_positionMeta);
    }
    if (data.containsKey('clip_json')) {
      context.handle(
        _clipJsonMeta,
        clipJson.isAcceptableOrUnknown(data['clip_json']!, _clipJsonMeta),
      );
    } else if (isInserting) {
      context.missing(_clipJsonMeta);
    }
    return context;
  }

  @override
  Set<GeneratedColumn> get $primaryKey => {draftId, id};
  @override
  TimelineDraftItemsTableData map(
    Map<String, dynamic> data, {
    String? tablePrefix,
  }) {
    final effectivePrefix = tablePrefix != null ? '$tablePrefix.' : '';
    return TimelineDraftItemsTableData(
      id: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}id'],
      )!,
      draftId: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}draft_id'],
      )!,
      position: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}position'],
      )!,
      clipJson: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}clip_json'],
      )!,
    );
  }

  @override
  $TimelineDraftItemsTableTable createAlias(String alias) {
    return $TimelineDraftItemsTableTable(attachedDatabase, alias);
  }
}

class TimelineDraftItemsTableData extends DataClass
    implements Insertable<TimelineDraftItemsTableData> {
  final String id;
  final String draftId;
  final int position;
  final String clipJson;
  const TimelineDraftItemsTableData({
    required this.id,
    required this.draftId,
    required this.position,
    required this.clipJson,
  });
  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    map['id'] = Variable<String>(id);
    map['draft_id'] = Variable<String>(draftId);
    map['position'] = Variable<int>(position);
    map['clip_json'] = Variable<String>(clipJson);
    return map;
  }

  TimelineDraftItemsTableCompanion toCompanion(bool nullToAbsent) {
    return TimelineDraftItemsTableCompanion(
      id: Value(id),
      draftId: Value(draftId),
      position: Value(position),
      clipJson: Value(clipJson),
    );
  }

  factory TimelineDraftItemsTableData.fromJson(
    Map<String, dynamic> json, {
    ValueSerializer? serializer,
  }) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return TimelineDraftItemsTableData(
      id: serializer.fromJson<String>(json['id']),
      draftId: serializer.fromJson<String>(json['draftId']),
      position: serializer.fromJson<int>(json['position']),
      clipJson: serializer.fromJson<String>(json['clipJson']),
    );
  }
  @override
  Map<String, dynamic> toJson({ValueSerializer? serializer}) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return <String, dynamic>{
      'id': serializer.toJson<String>(id),
      'draftId': serializer.toJson<String>(draftId),
      'position': serializer.toJson<int>(position),
      'clipJson': serializer.toJson<String>(clipJson),
    };
  }

  TimelineDraftItemsTableData copyWith({
    String? id,
    String? draftId,
    int? position,
    String? clipJson,
  }) => TimelineDraftItemsTableData(
    id: id ?? this.id,
    draftId: draftId ?? this.draftId,
    position: position ?? this.position,
    clipJson: clipJson ?? this.clipJson,
  );
  TimelineDraftItemsTableData copyWithCompanion(
    TimelineDraftItemsTableCompanion data,
  ) {
    return TimelineDraftItemsTableData(
      id: data.id.present ? data.id.value : this.id,
      draftId: data.draftId.present ? data.draftId.value : this.draftId,
      position: data.position.present ? data.position.value : this.position,
      clipJson: data.clipJson.present ? data.clipJson.value : this.clipJson,
    );
  }

  @override
  String toString() {
    return (StringBuffer('TimelineDraftItemsTableData(')
          ..write('id: $id, ')
          ..write('draftId: $draftId, ')
          ..write('position: $position, ')
          ..write('clipJson: $clipJson')
          ..write(')'))
        .toString();
  }

  @override
  int get hashCode => Object.hash(id, draftId, position, clipJson);
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is TimelineDraftItemsTableData &&
          other.id == this.id &&
          other.draftId == this.draftId &&
          other.position == this.position &&
          other.clipJson == this.clipJson);
}

class TimelineDraftItemsTableCompanion
    extends UpdateCompanion<TimelineDraftItemsTableData> {
  final Value<String> id;
  final Value<String> draftId;
  final Value<int> position;
  final Value<String> clipJson;
  final Value<int> rowid;
  const TimelineDraftItemsTableCompanion({
    this.id = const Value.absent(),
    this.draftId = const Value.absent(),
    this.position = const Value.absent(),
    this.clipJson = const Value.absent(),
    this.rowid = const Value.absent(),
  });
  TimelineDraftItemsTableCompanion.insert({
    required String id,
    required String draftId,
    required int position,
    required String clipJson,
    this.rowid = const Value.absent(),
  }) : id = Value(id),
       draftId = Value(draftId),
       position = Value(position),
       clipJson = Value(clipJson);
  static Insertable<TimelineDraftItemsTableData> custom({
    Expression<String>? id,
    Expression<String>? draftId,
    Expression<int>? position,
    Expression<String>? clipJson,
    Expression<int>? rowid,
  }) {
    return RawValuesInsertable({
      if (id != null) 'id': id,
      if (draftId != null) 'draft_id': draftId,
      if (position != null) 'position': position,
      if (clipJson != null) 'clip_json': clipJson,
      if (rowid != null) 'rowid': rowid,
    });
  }

  TimelineDraftItemsTableCompanion copyWith({
    Value<String>? id,
    Value<String>? draftId,
    Value<int>? position,
    Value<String>? clipJson,
    Value<int>? rowid,
  }) {
    return TimelineDraftItemsTableCompanion(
      id: id ?? this.id,
      draftId: draftId ?? this.draftId,
      position: position ?? this.position,
      clipJson: clipJson ?? this.clipJson,
      rowid: rowid ?? this.rowid,
    );
  }

  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    if (id.present) {
      map['id'] = Variable<String>(id.value);
    }
    if (draftId.present) {
      map['draft_id'] = Variable<String>(draftId.value);
    }
    if (position.present) {
      map['position'] = Variable<int>(position.value);
    }
    if (clipJson.present) {
      map['clip_json'] = Variable<String>(clipJson.value);
    }
    if (rowid.present) {
      map['rowid'] = Variable<int>(rowid.value);
    }
    return map;
  }

  @override
  String toString() {
    return (StringBuffer('TimelineDraftItemsTableCompanion(')
          ..write('id: $id, ')
          ..write('draftId: $draftId, ')
          ..write('position: $position, ')
          ..write('clipJson: $clipJson, ')
          ..write('rowid: $rowid')
          ..write(')'))
        .toString();
  }
}

abstract class _$AppDatabase extends GeneratedDatabase {
  _$AppDatabase(QueryExecutor e) : super(e);
  $AppDatabaseManager get managers => $AppDatabaseManager(this);
  late final $UserSettingsTableTable userSettingsTable =
      $UserSettingsTableTable(this);
  late final $ExportLogsTableTable exportLogsTable = $ExportLogsTableTable(
    this,
  );
  late final $SyncMetaTableTable syncMetaTable = $SyncMetaTableTable(this);
  late final $TimelineDraftsTableTable timelineDraftsTable =
      $TimelineDraftsTableTable(this);
  late final $TimelineDraftItemsTableTable timelineDraftItemsTable =
      $TimelineDraftItemsTableTable(this);
  @override
  Iterable<TableInfo<Table, Object?>> get allTables =>
      allSchemaEntities.whereType<TableInfo<Table, Object?>>();
  @override
  List<DatabaseSchemaEntity> get allSchemaEntities => [
    userSettingsTable,
    exportLogsTable,
    syncMetaTable,
    timelineDraftsTable,
    timelineDraftItemsTable,
  ];
}

typedef $$UserSettingsTableTableCreateCompanionBuilder =
    UserSettingsTableCompanion Function({
      required String settingKey,
      required String settingValue,
      required int updatedAt,
      Value<int?> deletedAt,
      Value<int> syncStatus,
      Value<int> rowid,
    });
typedef $$UserSettingsTableTableUpdateCompanionBuilder =
    UserSettingsTableCompanion Function({
      Value<String> settingKey,
      Value<String> settingValue,
      Value<int> updatedAt,
      Value<int?> deletedAt,
      Value<int> syncStatus,
      Value<int> rowid,
    });

class $$UserSettingsTableTableFilterComposer
    extends Composer<_$AppDatabase, $UserSettingsTableTable> {
  $$UserSettingsTableTableFilterComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnFilters<String> get settingKey => $composableBuilder(
    column: $table.settingKey,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get settingValue => $composableBuilder(
    column: $table.settingValue,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get updatedAt => $composableBuilder(
    column: $table.updatedAt,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get deletedAt => $composableBuilder(
    column: $table.deletedAt,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get syncStatus => $composableBuilder(
    column: $table.syncStatus,
    builder: (column) => ColumnFilters(column),
  );
}

class $$UserSettingsTableTableOrderingComposer
    extends Composer<_$AppDatabase, $UserSettingsTableTable> {
  $$UserSettingsTableTableOrderingComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnOrderings<String> get settingKey => $composableBuilder(
    column: $table.settingKey,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get settingValue => $composableBuilder(
    column: $table.settingValue,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get updatedAt => $composableBuilder(
    column: $table.updatedAt,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get deletedAt => $composableBuilder(
    column: $table.deletedAt,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get syncStatus => $composableBuilder(
    column: $table.syncStatus,
    builder: (column) => ColumnOrderings(column),
  );
}

class $$UserSettingsTableTableAnnotationComposer
    extends Composer<_$AppDatabase, $UserSettingsTableTable> {
  $$UserSettingsTableTableAnnotationComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  GeneratedColumn<String> get settingKey => $composableBuilder(
    column: $table.settingKey,
    builder: (column) => column,
  );

  GeneratedColumn<String> get settingValue => $composableBuilder(
    column: $table.settingValue,
    builder: (column) => column,
  );

  GeneratedColumn<int> get updatedAt =>
      $composableBuilder(column: $table.updatedAt, builder: (column) => column);

  GeneratedColumn<int> get deletedAt =>
      $composableBuilder(column: $table.deletedAt, builder: (column) => column);

  GeneratedColumn<int> get syncStatus => $composableBuilder(
    column: $table.syncStatus,
    builder: (column) => column,
  );
}

class $$UserSettingsTableTableTableManager
    extends
        RootTableManager<
          _$AppDatabase,
          $UserSettingsTableTable,
          UserSettingsTableData,
          $$UserSettingsTableTableFilterComposer,
          $$UserSettingsTableTableOrderingComposer,
          $$UserSettingsTableTableAnnotationComposer,
          $$UserSettingsTableTableCreateCompanionBuilder,
          $$UserSettingsTableTableUpdateCompanionBuilder,
          (
            UserSettingsTableData,
            BaseReferences<
              _$AppDatabase,
              $UserSettingsTableTable,
              UserSettingsTableData
            >,
          ),
          UserSettingsTableData,
          PrefetchHooks Function()
        > {
  $$UserSettingsTableTableTableManager(
    _$AppDatabase db,
    $UserSettingsTableTable table,
  ) : super(
        TableManagerState(
          db: db,
          table: table,
          createFilteringComposer: () =>
              $$UserSettingsTableTableFilterComposer($db: db, $table: table),
          createOrderingComposer: () =>
              $$UserSettingsTableTableOrderingComposer($db: db, $table: table),
          createComputedFieldComposer: () =>
              $$UserSettingsTableTableAnnotationComposer(
                $db: db,
                $table: table,
              ),
          updateCompanionCallback:
              ({
                Value<String> settingKey = const Value.absent(),
                Value<String> settingValue = const Value.absent(),
                Value<int> updatedAt = const Value.absent(),
                Value<int?> deletedAt = const Value.absent(),
                Value<int> syncStatus = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => UserSettingsTableCompanion(
                settingKey: settingKey,
                settingValue: settingValue,
                updatedAt: updatedAt,
                deletedAt: deletedAt,
                syncStatus: syncStatus,
                rowid: rowid,
              ),
          createCompanionCallback:
              ({
                required String settingKey,
                required String settingValue,
                required int updatedAt,
                Value<int?> deletedAt = const Value.absent(),
                Value<int> syncStatus = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => UserSettingsTableCompanion.insert(
                settingKey: settingKey,
                settingValue: settingValue,
                updatedAt: updatedAt,
                deletedAt: deletedAt,
                syncStatus: syncStatus,
                rowid: rowid,
              ),
          withReferenceMapper: (p0) => p0
              .map(
                (e) => (
                  e.readTable<$UserSettingsTableTable, UserSettingsTableData>(
                    table,
                  ),
                  BaseReferences<
                    _$AppDatabase,
                    $UserSettingsTableTable,
                    UserSettingsTableData
                  >(db, table, e),
                ),
              )
              .toList(),
          prefetchHooksCallback: null,
        ),
      );
}

typedef $$UserSettingsTableTableProcessedTableManager =
    ProcessedTableManager<
      _$AppDatabase,
      $UserSettingsTableTable,
      UserSettingsTableData,
      $$UserSettingsTableTableFilterComposer,
      $$UserSettingsTableTableOrderingComposer,
      $$UserSettingsTableTableAnnotationComposer,
      $$UserSettingsTableTableCreateCompanionBuilder,
      $$UserSettingsTableTableUpdateCompanionBuilder,
      (
        UserSettingsTableData,
        BaseReferences<
          _$AppDatabase,
          $UserSettingsTableTable,
          UserSettingsTableData
        >,
      ),
      UserSettingsTableData,
      PrefetchHooks Function()
    >;
typedef $$ExportLogsTableTableCreateCompanionBuilder =
    ExportLogsTableCompanion Function({
      required String id,
      required String deviceId,
      Value<String> toolId,
      required int startedAt,
      required int finishedAt,
      required int elapsedMs,
      required int itemCount,
      required int totalDurationMs,
      required String aspectRatioLabel,
      required int width,
      required int height,
      required int fps,
      required String fitMode,
      required String container,
      required String videoCodec,
      required String encoderBackend,
      required String encoderName,
      required int videoBitrateBps,
      required int audioBitrateBps,
      Value<String?> audioCodec,
      required int predictedSizeBytes,
      Value<int?> actualSizeBytes,
      required String status,
      Value<String?> errorMessage,
      Value<String?> outputDisplayName,
      required int createdAt,
      required int updatedAt,
      Value<int?> deletedAt,
      Value<int> syncStatus,
      Value<int> rowid,
    });
typedef $$ExportLogsTableTableUpdateCompanionBuilder =
    ExportLogsTableCompanion Function({
      Value<String> id,
      Value<String> deviceId,
      Value<String> toolId,
      Value<int> startedAt,
      Value<int> finishedAt,
      Value<int> elapsedMs,
      Value<int> itemCount,
      Value<int> totalDurationMs,
      Value<String> aspectRatioLabel,
      Value<int> width,
      Value<int> height,
      Value<int> fps,
      Value<String> fitMode,
      Value<String> container,
      Value<String> videoCodec,
      Value<String> encoderBackend,
      Value<String> encoderName,
      Value<int> videoBitrateBps,
      Value<int> audioBitrateBps,
      Value<String?> audioCodec,
      Value<int> predictedSizeBytes,
      Value<int?> actualSizeBytes,
      Value<String> status,
      Value<String?> errorMessage,
      Value<String?> outputDisplayName,
      Value<int> createdAt,
      Value<int> updatedAt,
      Value<int?> deletedAt,
      Value<int> syncStatus,
      Value<int> rowid,
    });

class $$ExportLogsTableTableFilterComposer
    extends Composer<_$AppDatabase, $ExportLogsTableTable> {
  $$ExportLogsTableTableFilterComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnFilters<String> get id => $composableBuilder(
    column: $table.id,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get deviceId => $composableBuilder(
    column: $table.deviceId,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get toolId => $composableBuilder(
    column: $table.toolId,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get startedAt => $composableBuilder(
    column: $table.startedAt,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get finishedAt => $composableBuilder(
    column: $table.finishedAt,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get elapsedMs => $composableBuilder(
    column: $table.elapsedMs,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get itemCount => $composableBuilder(
    column: $table.itemCount,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get totalDurationMs => $composableBuilder(
    column: $table.totalDurationMs,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get aspectRatioLabel => $composableBuilder(
    column: $table.aspectRatioLabel,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get width => $composableBuilder(
    column: $table.width,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get height => $composableBuilder(
    column: $table.height,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get fps => $composableBuilder(
    column: $table.fps,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get fitMode => $composableBuilder(
    column: $table.fitMode,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get container => $composableBuilder(
    column: $table.container,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get videoCodec => $composableBuilder(
    column: $table.videoCodec,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get encoderBackend => $composableBuilder(
    column: $table.encoderBackend,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get encoderName => $composableBuilder(
    column: $table.encoderName,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get videoBitrateBps => $composableBuilder(
    column: $table.videoBitrateBps,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get audioBitrateBps => $composableBuilder(
    column: $table.audioBitrateBps,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get audioCodec => $composableBuilder(
    column: $table.audioCodec,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get predictedSizeBytes => $composableBuilder(
    column: $table.predictedSizeBytes,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get actualSizeBytes => $composableBuilder(
    column: $table.actualSizeBytes,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get status => $composableBuilder(
    column: $table.status,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get errorMessage => $composableBuilder(
    column: $table.errorMessage,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get outputDisplayName => $composableBuilder(
    column: $table.outputDisplayName,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get createdAt => $composableBuilder(
    column: $table.createdAt,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get updatedAt => $composableBuilder(
    column: $table.updatedAt,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get deletedAt => $composableBuilder(
    column: $table.deletedAt,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get syncStatus => $composableBuilder(
    column: $table.syncStatus,
    builder: (column) => ColumnFilters(column),
  );
}

class $$ExportLogsTableTableOrderingComposer
    extends Composer<_$AppDatabase, $ExportLogsTableTable> {
  $$ExportLogsTableTableOrderingComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnOrderings<String> get id => $composableBuilder(
    column: $table.id,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get deviceId => $composableBuilder(
    column: $table.deviceId,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get toolId => $composableBuilder(
    column: $table.toolId,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get startedAt => $composableBuilder(
    column: $table.startedAt,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get finishedAt => $composableBuilder(
    column: $table.finishedAt,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get elapsedMs => $composableBuilder(
    column: $table.elapsedMs,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get itemCount => $composableBuilder(
    column: $table.itemCount,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get totalDurationMs => $composableBuilder(
    column: $table.totalDurationMs,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get aspectRatioLabel => $composableBuilder(
    column: $table.aspectRatioLabel,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get width => $composableBuilder(
    column: $table.width,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get height => $composableBuilder(
    column: $table.height,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get fps => $composableBuilder(
    column: $table.fps,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get fitMode => $composableBuilder(
    column: $table.fitMode,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get container => $composableBuilder(
    column: $table.container,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get videoCodec => $composableBuilder(
    column: $table.videoCodec,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get encoderBackend => $composableBuilder(
    column: $table.encoderBackend,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get encoderName => $composableBuilder(
    column: $table.encoderName,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get videoBitrateBps => $composableBuilder(
    column: $table.videoBitrateBps,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get audioBitrateBps => $composableBuilder(
    column: $table.audioBitrateBps,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get audioCodec => $composableBuilder(
    column: $table.audioCodec,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get predictedSizeBytes => $composableBuilder(
    column: $table.predictedSizeBytes,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get actualSizeBytes => $composableBuilder(
    column: $table.actualSizeBytes,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get status => $composableBuilder(
    column: $table.status,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get errorMessage => $composableBuilder(
    column: $table.errorMessage,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get outputDisplayName => $composableBuilder(
    column: $table.outputDisplayName,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get createdAt => $composableBuilder(
    column: $table.createdAt,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get updatedAt => $composableBuilder(
    column: $table.updatedAt,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get deletedAt => $composableBuilder(
    column: $table.deletedAt,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get syncStatus => $composableBuilder(
    column: $table.syncStatus,
    builder: (column) => ColumnOrderings(column),
  );
}

class $$ExportLogsTableTableAnnotationComposer
    extends Composer<_$AppDatabase, $ExportLogsTableTable> {
  $$ExportLogsTableTableAnnotationComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  GeneratedColumn<String> get id =>
      $composableBuilder(column: $table.id, builder: (column) => column);

  GeneratedColumn<String> get deviceId =>
      $composableBuilder(column: $table.deviceId, builder: (column) => column);

  GeneratedColumn<String> get toolId =>
      $composableBuilder(column: $table.toolId, builder: (column) => column);

  GeneratedColumn<int> get startedAt =>
      $composableBuilder(column: $table.startedAt, builder: (column) => column);

  GeneratedColumn<int> get finishedAt => $composableBuilder(
    column: $table.finishedAt,
    builder: (column) => column,
  );

  GeneratedColumn<int> get elapsedMs =>
      $composableBuilder(column: $table.elapsedMs, builder: (column) => column);

  GeneratedColumn<int> get itemCount =>
      $composableBuilder(column: $table.itemCount, builder: (column) => column);

  GeneratedColumn<int> get totalDurationMs => $composableBuilder(
    column: $table.totalDurationMs,
    builder: (column) => column,
  );

  GeneratedColumn<String> get aspectRatioLabel => $composableBuilder(
    column: $table.aspectRatioLabel,
    builder: (column) => column,
  );

  GeneratedColumn<int> get width =>
      $composableBuilder(column: $table.width, builder: (column) => column);

  GeneratedColumn<int> get height =>
      $composableBuilder(column: $table.height, builder: (column) => column);

  GeneratedColumn<int> get fps =>
      $composableBuilder(column: $table.fps, builder: (column) => column);

  GeneratedColumn<String> get fitMode =>
      $composableBuilder(column: $table.fitMode, builder: (column) => column);

  GeneratedColumn<String> get container =>
      $composableBuilder(column: $table.container, builder: (column) => column);

  GeneratedColumn<String> get videoCodec => $composableBuilder(
    column: $table.videoCodec,
    builder: (column) => column,
  );

  GeneratedColumn<String> get encoderBackend => $composableBuilder(
    column: $table.encoderBackend,
    builder: (column) => column,
  );

  GeneratedColumn<String> get encoderName => $composableBuilder(
    column: $table.encoderName,
    builder: (column) => column,
  );

  GeneratedColumn<int> get videoBitrateBps => $composableBuilder(
    column: $table.videoBitrateBps,
    builder: (column) => column,
  );

  GeneratedColumn<int> get audioBitrateBps => $composableBuilder(
    column: $table.audioBitrateBps,
    builder: (column) => column,
  );

  GeneratedColumn<String> get audioCodec => $composableBuilder(
    column: $table.audioCodec,
    builder: (column) => column,
  );

  GeneratedColumn<int> get predictedSizeBytes => $composableBuilder(
    column: $table.predictedSizeBytes,
    builder: (column) => column,
  );

  GeneratedColumn<int> get actualSizeBytes => $composableBuilder(
    column: $table.actualSizeBytes,
    builder: (column) => column,
  );

  GeneratedColumn<String> get status =>
      $composableBuilder(column: $table.status, builder: (column) => column);

  GeneratedColumn<String> get errorMessage => $composableBuilder(
    column: $table.errorMessage,
    builder: (column) => column,
  );

  GeneratedColumn<String> get outputDisplayName => $composableBuilder(
    column: $table.outputDisplayName,
    builder: (column) => column,
  );

  GeneratedColumn<int> get createdAt =>
      $composableBuilder(column: $table.createdAt, builder: (column) => column);

  GeneratedColumn<int> get updatedAt =>
      $composableBuilder(column: $table.updatedAt, builder: (column) => column);

  GeneratedColumn<int> get deletedAt =>
      $composableBuilder(column: $table.deletedAt, builder: (column) => column);

  GeneratedColumn<int> get syncStatus => $composableBuilder(
    column: $table.syncStatus,
    builder: (column) => column,
  );
}

class $$ExportLogsTableTableTableManager
    extends
        RootTableManager<
          _$AppDatabase,
          $ExportLogsTableTable,
          ExportLogsTableData,
          $$ExportLogsTableTableFilterComposer,
          $$ExportLogsTableTableOrderingComposer,
          $$ExportLogsTableTableAnnotationComposer,
          $$ExportLogsTableTableCreateCompanionBuilder,
          $$ExportLogsTableTableUpdateCompanionBuilder,
          (
            ExportLogsTableData,
            BaseReferences<
              _$AppDatabase,
              $ExportLogsTableTable,
              ExportLogsTableData
            >,
          ),
          ExportLogsTableData,
          PrefetchHooks Function()
        > {
  $$ExportLogsTableTableTableManager(
    _$AppDatabase db,
    $ExportLogsTableTable table,
  ) : super(
        TableManagerState(
          db: db,
          table: table,
          createFilteringComposer: () =>
              $$ExportLogsTableTableFilterComposer($db: db, $table: table),
          createOrderingComposer: () =>
              $$ExportLogsTableTableOrderingComposer($db: db, $table: table),
          createComputedFieldComposer: () =>
              $$ExportLogsTableTableAnnotationComposer($db: db, $table: table),
          updateCompanionCallback:
              ({
                Value<String> id = const Value.absent(),
                Value<String> deviceId = const Value.absent(),
                Value<String> toolId = const Value.absent(),
                Value<int> startedAt = const Value.absent(),
                Value<int> finishedAt = const Value.absent(),
                Value<int> elapsedMs = const Value.absent(),
                Value<int> itemCount = const Value.absent(),
                Value<int> totalDurationMs = const Value.absent(),
                Value<String> aspectRatioLabel = const Value.absent(),
                Value<int> width = const Value.absent(),
                Value<int> height = const Value.absent(),
                Value<int> fps = const Value.absent(),
                Value<String> fitMode = const Value.absent(),
                Value<String> container = const Value.absent(),
                Value<String> videoCodec = const Value.absent(),
                Value<String> encoderBackend = const Value.absent(),
                Value<String> encoderName = const Value.absent(),
                Value<int> videoBitrateBps = const Value.absent(),
                Value<int> audioBitrateBps = const Value.absent(),
                Value<String?> audioCodec = const Value.absent(),
                Value<int> predictedSizeBytes = const Value.absent(),
                Value<int?> actualSizeBytes = const Value.absent(),
                Value<String> status = const Value.absent(),
                Value<String?> errorMessage = const Value.absent(),
                Value<String?> outputDisplayName = const Value.absent(),
                Value<int> createdAt = const Value.absent(),
                Value<int> updatedAt = const Value.absent(),
                Value<int?> deletedAt = const Value.absent(),
                Value<int> syncStatus = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => ExportLogsTableCompanion(
                id: id,
                deviceId: deviceId,
                toolId: toolId,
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
                audioCodec: audioCodec,
                predictedSizeBytes: predictedSizeBytes,
                actualSizeBytes: actualSizeBytes,
                status: status,
                errorMessage: errorMessage,
                outputDisplayName: outputDisplayName,
                createdAt: createdAt,
                updatedAt: updatedAt,
                deletedAt: deletedAt,
                syncStatus: syncStatus,
                rowid: rowid,
              ),
          createCompanionCallback:
              ({
                required String id,
                required String deviceId,
                Value<String> toolId = const Value.absent(),
                required int startedAt,
                required int finishedAt,
                required int elapsedMs,
                required int itemCount,
                required int totalDurationMs,
                required String aspectRatioLabel,
                required int width,
                required int height,
                required int fps,
                required String fitMode,
                required String container,
                required String videoCodec,
                required String encoderBackend,
                required String encoderName,
                required int videoBitrateBps,
                required int audioBitrateBps,
                Value<String?> audioCodec = const Value.absent(),
                required int predictedSizeBytes,
                Value<int?> actualSizeBytes = const Value.absent(),
                required String status,
                Value<String?> errorMessage = const Value.absent(),
                Value<String?> outputDisplayName = const Value.absent(),
                required int createdAt,
                required int updatedAt,
                Value<int?> deletedAt = const Value.absent(),
                Value<int> syncStatus = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => ExportLogsTableCompanion.insert(
                id: id,
                deviceId: deviceId,
                toolId: toolId,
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
                audioCodec: audioCodec,
                predictedSizeBytes: predictedSizeBytes,
                actualSizeBytes: actualSizeBytes,
                status: status,
                errorMessage: errorMessage,
                outputDisplayName: outputDisplayName,
                createdAt: createdAt,
                updatedAt: updatedAt,
                deletedAt: deletedAt,
                syncStatus: syncStatus,
                rowid: rowid,
              ),
          withReferenceMapper: (p0) => p0
              .map(
                (e) => (
                  e.readTable<$ExportLogsTableTable, ExportLogsTableData>(
                    table,
                  ),
                  BaseReferences<
                    _$AppDatabase,
                    $ExportLogsTableTable,
                    ExportLogsTableData
                  >(db, table, e),
                ),
              )
              .toList(),
          prefetchHooksCallback: null,
        ),
      );
}

typedef $$ExportLogsTableTableProcessedTableManager =
    ProcessedTableManager<
      _$AppDatabase,
      $ExportLogsTableTable,
      ExportLogsTableData,
      $$ExportLogsTableTableFilterComposer,
      $$ExportLogsTableTableOrderingComposer,
      $$ExportLogsTableTableAnnotationComposer,
      $$ExportLogsTableTableCreateCompanionBuilder,
      $$ExportLogsTableTableUpdateCompanionBuilder,
      (
        ExportLogsTableData,
        BaseReferences<
          _$AppDatabase,
          $ExportLogsTableTable,
          ExportLogsTableData
        >,
      ),
      ExportLogsTableData,
      PrefetchHooks Function()
    >;
typedef $$SyncMetaTableTableCreateCompanionBuilder =
    SyncMetaTableCompanion Function({
      required String key,
      required String value,
      Value<int> rowid,
    });
typedef $$SyncMetaTableTableUpdateCompanionBuilder =
    SyncMetaTableCompanion Function({
      Value<String> key,
      Value<String> value,
      Value<int> rowid,
    });

class $$SyncMetaTableTableFilterComposer
    extends Composer<_$AppDatabase, $SyncMetaTableTable> {
  $$SyncMetaTableTableFilterComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnFilters<String> get key => $composableBuilder(
    column: $table.key,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get value => $composableBuilder(
    column: $table.value,
    builder: (column) => ColumnFilters(column),
  );
}

class $$SyncMetaTableTableOrderingComposer
    extends Composer<_$AppDatabase, $SyncMetaTableTable> {
  $$SyncMetaTableTableOrderingComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnOrderings<String> get key => $composableBuilder(
    column: $table.key,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get value => $composableBuilder(
    column: $table.value,
    builder: (column) => ColumnOrderings(column),
  );
}

class $$SyncMetaTableTableAnnotationComposer
    extends Composer<_$AppDatabase, $SyncMetaTableTable> {
  $$SyncMetaTableTableAnnotationComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  GeneratedColumn<String> get key =>
      $composableBuilder(column: $table.key, builder: (column) => column);

  GeneratedColumn<String> get value =>
      $composableBuilder(column: $table.value, builder: (column) => column);
}

class $$SyncMetaTableTableTableManager
    extends
        RootTableManager<
          _$AppDatabase,
          $SyncMetaTableTable,
          SyncMetaTableData,
          $$SyncMetaTableTableFilterComposer,
          $$SyncMetaTableTableOrderingComposer,
          $$SyncMetaTableTableAnnotationComposer,
          $$SyncMetaTableTableCreateCompanionBuilder,
          $$SyncMetaTableTableUpdateCompanionBuilder,
          (
            SyncMetaTableData,
            BaseReferences<
              _$AppDatabase,
              $SyncMetaTableTable,
              SyncMetaTableData
            >,
          ),
          SyncMetaTableData,
          PrefetchHooks Function()
        > {
  $$SyncMetaTableTableTableManager(_$AppDatabase db, $SyncMetaTableTable table)
    : super(
        TableManagerState(
          db: db,
          table: table,
          createFilteringComposer: () =>
              $$SyncMetaTableTableFilterComposer($db: db, $table: table),
          createOrderingComposer: () =>
              $$SyncMetaTableTableOrderingComposer($db: db, $table: table),
          createComputedFieldComposer: () =>
              $$SyncMetaTableTableAnnotationComposer($db: db, $table: table),
          updateCompanionCallback:
              ({
                Value<String> key = const Value.absent(),
                Value<String> value = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) =>
                  SyncMetaTableCompanion(key: key, value: value, rowid: rowid),
          createCompanionCallback:
              ({
                required String key,
                required String value,
                Value<int> rowid = const Value.absent(),
              }) => SyncMetaTableCompanion.insert(
                key: key,
                value: value,
                rowid: rowid,
              ),
          withReferenceMapper: (p0) => p0
              .map(
                (e) => (
                  e.readTable<$SyncMetaTableTable, SyncMetaTableData>(table),
                  BaseReferences<
                    _$AppDatabase,
                    $SyncMetaTableTable,
                    SyncMetaTableData
                  >(db, table, e),
                ),
              )
              .toList(),
          prefetchHooksCallback: null,
        ),
      );
}

typedef $$SyncMetaTableTableProcessedTableManager =
    ProcessedTableManager<
      _$AppDatabase,
      $SyncMetaTableTable,
      SyncMetaTableData,
      $$SyncMetaTableTableFilterComposer,
      $$SyncMetaTableTableOrderingComposer,
      $$SyncMetaTableTableAnnotationComposer,
      $$SyncMetaTableTableCreateCompanionBuilder,
      $$SyncMetaTableTableUpdateCompanionBuilder,
      (
        SyncMetaTableData,
        BaseReferences<_$AppDatabase, $SyncMetaTableTable, SyncMetaTableData>,
      ),
      SyncMetaTableData,
      PrefetchHooks Function()
    >;
typedef $$TimelineDraftsTableTableCreateCompanionBuilder =
    TimelineDraftsTableCompanion Function({
      required String id,
      required String title,
      required String settingsJson,
      required int updatedAt,
      Value<int> rowid,
    });
typedef $$TimelineDraftsTableTableUpdateCompanionBuilder =
    TimelineDraftsTableCompanion Function({
      Value<String> id,
      Value<String> title,
      Value<String> settingsJson,
      Value<int> updatedAt,
      Value<int> rowid,
    });

class $$TimelineDraftsTableTableFilterComposer
    extends Composer<_$AppDatabase, $TimelineDraftsTableTable> {
  $$TimelineDraftsTableTableFilterComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnFilters<String> get id => $composableBuilder(
    column: $table.id,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get title => $composableBuilder(
    column: $table.title,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get settingsJson => $composableBuilder(
    column: $table.settingsJson,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get updatedAt => $composableBuilder(
    column: $table.updatedAt,
    builder: (column) => ColumnFilters(column),
  );
}

class $$TimelineDraftsTableTableOrderingComposer
    extends Composer<_$AppDatabase, $TimelineDraftsTableTable> {
  $$TimelineDraftsTableTableOrderingComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnOrderings<String> get id => $composableBuilder(
    column: $table.id,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get title => $composableBuilder(
    column: $table.title,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get settingsJson => $composableBuilder(
    column: $table.settingsJson,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get updatedAt => $composableBuilder(
    column: $table.updatedAt,
    builder: (column) => ColumnOrderings(column),
  );
}

class $$TimelineDraftsTableTableAnnotationComposer
    extends Composer<_$AppDatabase, $TimelineDraftsTableTable> {
  $$TimelineDraftsTableTableAnnotationComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  GeneratedColumn<String> get id =>
      $composableBuilder(column: $table.id, builder: (column) => column);

  GeneratedColumn<String> get title =>
      $composableBuilder(column: $table.title, builder: (column) => column);

  GeneratedColumn<String> get settingsJson => $composableBuilder(
    column: $table.settingsJson,
    builder: (column) => column,
  );

  GeneratedColumn<int> get updatedAt =>
      $composableBuilder(column: $table.updatedAt, builder: (column) => column);
}

class $$TimelineDraftsTableTableTableManager
    extends
        RootTableManager<
          _$AppDatabase,
          $TimelineDraftsTableTable,
          TimelineDraftsTableData,
          $$TimelineDraftsTableTableFilterComposer,
          $$TimelineDraftsTableTableOrderingComposer,
          $$TimelineDraftsTableTableAnnotationComposer,
          $$TimelineDraftsTableTableCreateCompanionBuilder,
          $$TimelineDraftsTableTableUpdateCompanionBuilder,
          (
            TimelineDraftsTableData,
            BaseReferences<
              _$AppDatabase,
              $TimelineDraftsTableTable,
              TimelineDraftsTableData
            >,
          ),
          TimelineDraftsTableData,
          PrefetchHooks Function()
        > {
  $$TimelineDraftsTableTableTableManager(
    _$AppDatabase db,
    $TimelineDraftsTableTable table,
  ) : super(
        TableManagerState(
          db: db,
          table: table,
          createFilteringComposer: () =>
              $$TimelineDraftsTableTableFilterComposer($db: db, $table: table),
          createOrderingComposer: () =>
              $$TimelineDraftsTableTableOrderingComposer(
                $db: db,
                $table: table,
              ),
          createComputedFieldComposer: () =>
              $$TimelineDraftsTableTableAnnotationComposer(
                $db: db,
                $table: table,
              ),
          updateCompanionCallback:
              ({
                Value<String> id = const Value.absent(),
                Value<String> title = const Value.absent(),
                Value<String> settingsJson = const Value.absent(),
                Value<int> updatedAt = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => TimelineDraftsTableCompanion(
                id: id,
                title: title,
                settingsJson: settingsJson,
                updatedAt: updatedAt,
                rowid: rowid,
              ),
          createCompanionCallback:
              ({
                required String id,
                required String title,
                required String settingsJson,
                required int updatedAt,
                Value<int> rowid = const Value.absent(),
              }) => TimelineDraftsTableCompanion.insert(
                id: id,
                title: title,
                settingsJson: settingsJson,
                updatedAt: updatedAt,
                rowid: rowid,
              ),
          withReferenceMapper: (p0) => p0
              .map(
                (e) => (
                  e.readTable<
                    $TimelineDraftsTableTable,
                    TimelineDraftsTableData
                  >(table),
                  BaseReferences<
                    _$AppDatabase,
                    $TimelineDraftsTableTable,
                    TimelineDraftsTableData
                  >(db, table, e),
                ),
              )
              .toList(),
          prefetchHooksCallback: null,
        ),
      );
}

typedef $$TimelineDraftsTableTableProcessedTableManager =
    ProcessedTableManager<
      _$AppDatabase,
      $TimelineDraftsTableTable,
      TimelineDraftsTableData,
      $$TimelineDraftsTableTableFilterComposer,
      $$TimelineDraftsTableTableOrderingComposer,
      $$TimelineDraftsTableTableAnnotationComposer,
      $$TimelineDraftsTableTableCreateCompanionBuilder,
      $$TimelineDraftsTableTableUpdateCompanionBuilder,
      (
        TimelineDraftsTableData,
        BaseReferences<
          _$AppDatabase,
          $TimelineDraftsTableTable,
          TimelineDraftsTableData
        >,
      ),
      TimelineDraftsTableData,
      PrefetchHooks Function()
    >;
typedef $$TimelineDraftItemsTableTableCreateCompanionBuilder =
    TimelineDraftItemsTableCompanion Function({
      required String id,
      required String draftId,
      required int position,
      required String clipJson,
      Value<int> rowid,
    });
typedef $$TimelineDraftItemsTableTableUpdateCompanionBuilder =
    TimelineDraftItemsTableCompanion Function({
      Value<String> id,
      Value<String> draftId,
      Value<int> position,
      Value<String> clipJson,
      Value<int> rowid,
    });

class $$TimelineDraftItemsTableTableFilterComposer
    extends Composer<_$AppDatabase, $TimelineDraftItemsTableTable> {
  $$TimelineDraftItemsTableTableFilterComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnFilters<String> get id => $composableBuilder(
    column: $table.id,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get draftId => $composableBuilder(
    column: $table.draftId,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get position => $composableBuilder(
    column: $table.position,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get clipJson => $composableBuilder(
    column: $table.clipJson,
    builder: (column) => ColumnFilters(column),
  );
}

class $$TimelineDraftItemsTableTableOrderingComposer
    extends Composer<_$AppDatabase, $TimelineDraftItemsTableTable> {
  $$TimelineDraftItemsTableTableOrderingComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnOrderings<String> get id => $composableBuilder(
    column: $table.id,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get draftId => $composableBuilder(
    column: $table.draftId,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get position => $composableBuilder(
    column: $table.position,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get clipJson => $composableBuilder(
    column: $table.clipJson,
    builder: (column) => ColumnOrderings(column),
  );
}

class $$TimelineDraftItemsTableTableAnnotationComposer
    extends Composer<_$AppDatabase, $TimelineDraftItemsTableTable> {
  $$TimelineDraftItemsTableTableAnnotationComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  GeneratedColumn<String> get id =>
      $composableBuilder(column: $table.id, builder: (column) => column);

  GeneratedColumn<String> get draftId =>
      $composableBuilder(column: $table.draftId, builder: (column) => column);

  GeneratedColumn<int> get position =>
      $composableBuilder(column: $table.position, builder: (column) => column);

  GeneratedColumn<String> get clipJson =>
      $composableBuilder(column: $table.clipJson, builder: (column) => column);
}

class $$TimelineDraftItemsTableTableTableManager
    extends
        RootTableManager<
          _$AppDatabase,
          $TimelineDraftItemsTableTable,
          TimelineDraftItemsTableData,
          $$TimelineDraftItemsTableTableFilterComposer,
          $$TimelineDraftItemsTableTableOrderingComposer,
          $$TimelineDraftItemsTableTableAnnotationComposer,
          $$TimelineDraftItemsTableTableCreateCompanionBuilder,
          $$TimelineDraftItemsTableTableUpdateCompanionBuilder,
          (
            TimelineDraftItemsTableData,
            BaseReferences<
              _$AppDatabase,
              $TimelineDraftItemsTableTable,
              TimelineDraftItemsTableData
            >,
          ),
          TimelineDraftItemsTableData,
          PrefetchHooks Function()
        > {
  $$TimelineDraftItemsTableTableTableManager(
    _$AppDatabase db,
    $TimelineDraftItemsTableTable table,
  ) : super(
        TableManagerState(
          db: db,
          table: table,
          createFilteringComposer: () =>
              $$TimelineDraftItemsTableTableFilterComposer(
                $db: db,
                $table: table,
              ),
          createOrderingComposer: () =>
              $$TimelineDraftItemsTableTableOrderingComposer(
                $db: db,
                $table: table,
              ),
          createComputedFieldComposer: () =>
              $$TimelineDraftItemsTableTableAnnotationComposer(
                $db: db,
                $table: table,
              ),
          updateCompanionCallback:
              ({
                Value<String> id = const Value.absent(),
                Value<String> draftId = const Value.absent(),
                Value<int> position = const Value.absent(),
                Value<String> clipJson = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => TimelineDraftItemsTableCompanion(
                id: id,
                draftId: draftId,
                position: position,
                clipJson: clipJson,
                rowid: rowid,
              ),
          createCompanionCallback:
              ({
                required String id,
                required String draftId,
                required int position,
                required String clipJson,
                Value<int> rowid = const Value.absent(),
              }) => TimelineDraftItemsTableCompanion.insert(
                id: id,
                draftId: draftId,
                position: position,
                clipJson: clipJson,
                rowid: rowid,
              ),
          withReferenceMapper: (p0) => p0
              .map(
                (e) => (
                  e.readTable<
                    $TimelineDraftItemsTableTable,
                    TimelineDraftItemsTableData
                  >(table),
                  BaseReferences<
                    _$AppDatabase,
                    $TimelineDraftItemsTableTable,
                    TimelineDraftItemsTableData
                  >(db, table, e),
                ),
              )
              .toList(),
          prefetchHooksCallback: null,
        ),
      );
}

typedef $$TimelineDraftItemsTableTableProcessedTableManager =
    ProcessedTableManager<
      _$AppDatabase,
      $TimelineDraftItemsTableTable,
      TimelineDraftItemsTableData,
      $$TimelineDraftItemsTableTableFilterComposer,
      $$TimelineDraftItemsTableTableOrderingComposer,
      $$TimelineDraftItemsTableTableAnnotationComposer,
      $$TimelineDraftItemsTableTableCreateCompanionBuilder,
      $$TimelineDraftItemsTableTableUpdateCompanionBuilder,
      (
        TimelineDraftItemsTableData,
        BaseReferences<
          _$AppDatabase,
          $TimelineDraftItemsTableTable,
          TimelineDraftItemsTableData
        >,
      ),
      TimelineDraftItemsTableData,
      PrefetchHooks Function()
    >;

class $AppDatabaseManager {
  final _$AppDatabase _db;
  $AppDatabaseManager(this._db);
  $$UserSettingsTableTableTableManager get userSettingsTable =>
      $$UserSettingsTableTableTableManager(_db, _db.userSettingsTable);
  $$ExportLogsTableTableTableManager get exportLogsTable =>
      $$ExportLogsTableTableTableManager(_db, _db.exportLogsTable);
  $$SyncMetaTableTableTableManager get syncMetaTable =>
      $$SyncMetaTableTableTableManager(_db, _db.syncMetaTable);
  $$TimelineDraftsTableTableTableManager get timelineDraftsTable =>
      $$TimelineDraftsTableTableTableManager(_db, _db.timelineDraftsTable);
  $$TimelineDraftItemsTableTableTableManager get timelineDraftItemsTable =>
      $$TimelineDraftItemsTableTableTableManager(
        _db,
        _db.timelineDraftItemsTable,
      );
}
