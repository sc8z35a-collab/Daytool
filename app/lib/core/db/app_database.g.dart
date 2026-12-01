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

class $ItizuLockStateTableTable extends ItizuLockStateTable
    with TableInfo<$ItizuLockStateTableTable, ItizuLockStateTableData> {
  @override
  final GeneratedDatabase attachedDatabase;
  final String? _alias;
  $ItizuLockStateTableTable(this.attachedDatabase, [this._alias]);
  static const VerificationMeta _idMeta = const VerificationMeta('id');
  @override
  late final GeneratedColumn<String> id = GeneratedColumn<String>(
    'id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _stateSeqMeta = const VerificationMeta(
    'stateSeq',
  );
  @override
  late final GeneratedColumn<int> stateSeq = GeneratedColumn<int>(
    'state_seq',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
    defaultValue: const Constant(0),
  );
  static const VerificationMeta _isLockedMeta = const VerificationMeta(
    'isLocked',
  );
  @override
  late final GeneratedColumn<bool> isLocked = GeneratedColumn<bool>(
    'is_locked',
    aliasedName,
    false,
    type: DriftSqlType.bool,
    requiredDuringInsert: false,
    defaultConstraints: GeneratedColumn.constraintIsAlways(
      'CHECK ("is_locked" IN (0, 1))',
    ),
    defaultValue: const Constant(false),
  );
  static const VerificationMeta _tamperHaltedMeta = const VerificationMeta(
    'tamperHalted',
  );
  @override
  late final GeneratedColumn<bool> tamperHalted = GeneratedColumn<bool>(
    'tamper_halted',
    aliasedName,
    false,
    type: DriftSqlType.bool,
    requiredDuringInsert: false,
    defaultConstraints: GeneratedColumn.constraintIsAlways(
      'CHECK ("tamper_halted" IN (0, 1))',
    ),
    defaultValue: const Constant(false),
  );
  static const VerificationMeta _tamperReasonMeta = const VerificationMeta(
    'tamperReason',
  );
  @override
  late final GeneratedColumn<String> tamperReason = GeneratedColumn<String>(
    'tamper_reason',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
    defaultValue: const Constant(''),
  );
  static const VerificationMeta _missionIdMeta = const VerificationMeta(
    'missionId',
  );
  @override
  late final GeneratedColumn<String> missionId = GeneratedColumn<String>(
    'mission_id',
    aliasedName,
    true,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _seasonMeta = const VerificationMeta('season');
  @override
  late final GeneratedColumn<int> season = GeneratedColumn<int>(
    'season',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
    defaultValue: const Constant(1),
  );
  static const VerificationMeta _seasonCommitRootMeta = const VerificationMeta(
    'seasonCommitRoot',
  );
  @override
  late final GeneratedColumn<String> seasonCommitRoot = GeneratedColumn<String>(
    'season_commit_root',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
    defaultValue: const Constant(''),
  );
  static const VerificationMeta _seasonScheduleJsonMeta =
      const VerificationMeta('seasonScheduleJson');
  @override
  late final GeneratedColumn<String> seasonScheduleJson =
      GeneratedColumn<String>(
        'season_schedule_json',
        aliasedName,
        false,
        type: DriftSqlType.string,
        requiredDuringInsert: false,
        defaultValue: const Constant('[]'),
      );
  static const VerificationMeta _spotIndexMeta = const VerificationMeta(
    'spotIndex',
  );
  @override
  late final GeneratedColumn<int> spotIndex = GeneratedColumn<int>(
    'spot_index',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
    defaultValue: const Constant(0),
  );
  static const VerificationMeta _spotIdMeta = const VerificationMeta('spotId');
  @override
  late final GeneratedColumn<String> spotId = GeneratedColumn<String>(
    'spot_id',
    aliasedName,
    true,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _spotNameMeta = const VerificationMeta(
    'spotName',
  );
  @override
  late final GeneratedColumn<String> spotName = GeneratedColumn<String>(
    'spot_name',
    aliasedName,
    true,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _municipalityMeta = const VerificationMeta(
    'municipality',
  );
  @override
  late final GeneratedColumn<String> municipality = GeneratedColumn<String>(
    'municipality',
    aliasedName,
    true,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _areaGroupMeta = const VerificationMeta(
    'areaGroup',
  );
  @override
  late final GeneratedColumn<String> areaGroup = GeneratedColumn<String>(
    'area_group',
    aliasedName,
    true,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _targetLatMeta = const VerificationMeta(
    'targetLat',
  );
  @override
  late final GeneratedColumn<double> targetLat = GeneratedColumn<double>(
    'target_lat',
    aliasedName,
    true,
    type: DriftSqlType.double,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _targetLonMeta = const VerificationMeta(
    'targetLon',
  );
  @override
  late final GeneratedColumn<double> targetLon = GeneratedColumn<double>(
    'target_lon',
    aliasedName,
    true,
    type: DriftSqlType.double,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _drawnAtUtcMsMeta = const VerificationMeta(
    'drawnAtUtcMs',
  );
  @override
  late final GeneratedColumn<int> drawnAtUtcMs = GeneratedColumn<int>(
    'drawn_at_utc_ms',
    aliasedName,
    true,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _drawnElapsedMsMeta = const VerificationMeta(
    'drawnElapsedMs',
  );
  @override
  late final GeneratedColumn<int> drawnElapsedMs = GeneratedColumn<int>(
    'drawn_elapsed_ms',
    aliasedName,
    true,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _drawnBootCountMeta = const VerificationMeta(
    'drawnBootCount',
  );
  @override
  late final GeneratedColumn<int> drawnBootCount = GeneratedColumn<int>(
    'drawn_boot_count',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
    defaultValue: const Constant(-1),
  );
  static const VerificationMeta _startLatMeta = const VerificationMeta(
    'startLat',
  );
  @override
  late final GeneratedColumn<double> startLat = GeneratedColumn<double>(
    'start_lat',
    aliasedName,
    true,
    type: DriftSqlType.double,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _startLonMeta = const VerificationMeta(
    'startLon',
  );
  @override
  late final GeneratedColumn<double> startLon = GeneratedColumn<double>(
    'start_lon',
    aliasedName,
    true,
    type: DriftSqlType.double,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _startGeodesicDistanceMMeta =
      const VerificationMeta('startGeodesicDistanceM');
  @override
  late final GeneratedColumn<double> startGeodesicDistanceM =
      GeneratedColumn<double>(
        'start_geodesic_distance_m',
        aliasedName,
        true,
        type: DriftSqlType.double,
        requiredDuringInsert: false,
      );
  static const VerificationMeta _plannedRouteDistanceMMeta =
      const VerificationMeta('plannedRouteDistanceM');
  @override
  late final GeneratedColumn<double> plannedRouteDistanceM =
      GeneratedColumn<double>(
        'planned_route_distance_m',
        aliasedName,
        true,
        type: DriftSqlType.double,
        requiredDuringInsert: false,
      );
  static const VerificationMeta _plannedElevationGainMMeta =
      const VerificationMeta('plannedElevationGainM');
  @override
  late final GeneratedColumn<double> plannedElevationGainM =
      GeneratedColumn<double>(
        'planned_elevation_gain_m',
        aliasedName,
        true,
        type: DriftSqlType.double,
        requiredDuringInsert: false,
      );
  static const VerificationMeta _plannedRoutePolylineJsonMeta =
      const VerificationMeta('plannedRoutePolylineJson');
  @override
  late final GeneratedColumn<String> plannedRoutePolylineJson =
      GeneratedColumn<String>(
        'planned_route_polyline_json',
        aliasedName,
        false,
        type: DriftSqlType.string,
        requiredDuringInsert: false,
        defaultValue: const Constant('[]'),
      );
  static const VerificationMeta _bicycleProfileMeta = const VerificationMeta(
    'bicycleProfile',
  );
  @override
  late final GeneratedColumn<String> bicycleProfile = GeneratedColumn<String>(
    'bicycle_profile',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
    defaultValue: const Constant('paved'),
  );
  static const VerificationMeta _merkleProofJsonMeta = const VerificationMeta(
    'merkleProofJson',
  );
  @override
  late final GeneratedColumn<String> merkleProofJson = GeneratedColumn<String>(
    'merkle_proof_json',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
    defaultValue: const Constant('[]'),
  );
  static const VerificationMeta _chainHeadSeqMeta = const VerificationMeta(
    'chainHeadSeq',
  );
  @override
  late final GeneratedColumn<int> chainHeadSeq = GeneratedColumn<int>(
    'chain_head_seq',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: false,
    defaultValue: const Constant(0),
  );
  static const VerificationMeta _chainHeadSha512Meta = const VerificationMeta(
    'chainHeadSha512',
  );
  @override
  late final GeneratedColumn<String> chainHeadSha512 = GeneratedColumn<String>(
    'chain_head_sha512',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
    defaultValue: const Constant(''),
  );
  static const VerificationMeta _sealHmacHexMeta = const VerificationMeta(
    'sealHmacHex',
  );
  @override
  late final GeneratedColumn<String> sealHmacHex = GeneratedColumn<String>(
    'seal_hmac_hex',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
    defaultValue: const Constant(''),
  );
  static const VerificationMeta _sealEcdsaSigBase64Meta =
      const VerificationMeta('sealEcdsaSigBase64');
  @override
  late final GeneratedColumn<String> sealEcdsaSigBase64 =
      GeneratedColumn<String>(
        'seal_ecdsa_sig_base64',
        aliasedName,
        false,
        type: DriftSqlType.string,
        requiredDuringInsert: false,
        defaultValue: const Constant(''),
      );
  static const VerificationMeta _updatedAtMsMeta = const VerificationMeta(
    'updatedAtMs',
  );
  @override
  late final GeneratedColumn<int> updatedAtMs = GeneratedColumn<int>(
    'updated_at_ms',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  @override
  List<GeneratedColumn> get $columns => [
    id,
    stateSeq,
    isLocked,
    tamperHalted,
    tamperReason,
    missionId,
    season,
    seasonCommitRoot,
    seasonScheduleJson,
    spotIndex,
    spotId,
    spotName,
    municipality,
    areaGroup,
    targetLat,
    targetLon,
    drawnAtUtcMs,
    drawnElapsedMs,
    drawnBootCount,
    startLat,
    startLon,
    startGeodesicDistanceM,
    plannedRouteDistanceM,
    plannedElevationGainM,
    plannedRoutePolylineJson,
    bicycleProfile,
    merkleProofJson,
    chainHeadSeq,
    chainHeadSha512,
    sealHmacHex,
    sealEcdsaSigBase64,
    updatedAtMs,
  ];
  @override
  String get aliasedName => _alias ?? actualTableName;
  @override
  String get actualTableName => $name;
  static const String $name = 'itizu_lock_state';
  @override
  VerificationContext validateIntegrity(
    Insertable<ItizuLockStateTableData> instance, {
    bool isInserting = false,
  }) {
    final context = VerificationContext();
    final data = instance.toColumns(true);
    if (data.containsKey('id')) {
      context.handle(_idMeta, id.isAcceptableOrUnknown(data['id']!, _idMeta));
    } else if (isInserting) {
      context.missing(_idMeta);
    }
    if (data.containsKey('state_seq')) {
      context.handle(
        _stateSeqMeta,
        stateSeq.isAcceptableOrUnknown(data['state_seq']!, _stateSeqMeta),
      );
    }
    if (data.containsKey('is_locked')) {
      context.handle(
        _isLockedMeta,
        isLocked.isAcceptableOrUnknown(data['is_locked']!, _isLockedMeta),
      );
    }
    if (data.containsKey('tamper_halted')) {
      context.handle(
        _tamperHaltedMeta,
        tamperHalted.isAcceptableOrUnknown(
          data['tamper_halted']!,
          _tamperHaltedMeta,
        ),
      );
    }
    if (data.containsKey('tamper_reason')) {
      context.handle(
        _tamperReasonMeta,
        tamperReason.isAcceptableOrUnknown(
          data['tamper_reason']!,
          _tamperReasonMeta,
        ),
      );
    }
    if (data.containsKey('mission_id')) {
      context.handle(
        _missionIdMeta,
        missionId.isAcceptableOrUnknown(data['mission_id']!, _missionIdMeta),
      );
    }
    if (data.containsKey('season')) {
      context.handle(
        _seasonMeta,
        season.isAcceptableOrUnknown(data['season']!, _seasonMeta),
      );
    }
    if (data.containsKey('season_commit_root')) {
      context.handle(
        _seasonCommitRootMeta,
        seasonCommitRoot.isAcceptableOrUnknown(
          data['season_commit_root']!,
          _seasonCommitRootMeta,
        ),
      );
    }
    if (data.containsKey('season_schedule_json')) {
      context.handle(
        _seasonScheduleJsonMeta,
        seasonScheduleJson.isAcceptableOrUnknown(
          data['season_schedule_json']!,
          _seasonScheduleJsonMeta,
        ),
      );
    }
    if (data.containsKey('spot_index')) {
      context.handle(
        _spotIndexMeta,
        spotIndex.isAcceptableOrUnknown(data['spot_index']!, _spotIndexMeta),
      );
    }
    if (data.containsKey('spot_id')) {
      context.handle(
        _spotIdMeta,
        spotId.isAcceptableOrUnknown(data['spot_id']!, _spotIdMeta),
      );
    }
    if (data.containsKey('spot_name')) {
      context.handle(
        _spotNameMeta,
        spotName.isAcceptableOrUnknown(data['spot_name']!, _spotNameMeta),
      );
    }
    if (data.containsKey('municipality')) {
      context.handle(
        _municipalityMeta,
        municipality.isAcceptableOrUnknown(
          data['municipality']!,
          _municipalityMeta,
        ),
      );
    }
    if (data.containsKey('area_group')) {
      context.handle(
        _areaGroupMeta,
        areaGroup.isAcceptableOrUnknown(data['area_group']!, _areaGroupMeta),
      );
    }
    if (data.containsKey('target_lat')) {
      context.handle(
        _targetLatMeta,
        targetLat.isAcceptableOrUnknown(data['target_lat']!, _targetLatMeta),
      );
    }
    if (data.containsKey('target_lon')) {
      context.handle(
        _targetLonMeta,
        targetLon.isAcceptableOrUnknown(data['target_lon']!, _targetLonMeta),
      );
    }
    if (data.containsKey('drawn_at_utc_ms')) {
      context.handle(
        _drawnAtUtcMsMeta,
        drawnAtUtcMs.isAcceptableOrUnknown(
          data['drawn_at_utc_ms']!,
          _drawnAtUtcMsMeta,
        ),
      );
    }
    if (data.containsKey('drawn_elapsed_ms')) {
      context.handle(
        _drawnElapsedMsMeta,
        drawnElapsedMs.isAcceptableOrUnknown(
          data['drawn_elapsed_ms']!,
          _drawnElapsedMsMeta,
        ),
      );
    }
    if (data.containsKey('drawn_boot_count')) {
      context.handle(
        _drawnBootCountMeta,
        drawnBootCount.isAcceptableOrUnknown(
          data['drawn_boot_count']!,
          _drawnBootCountMeta,
        ),
      );
    }
    if (data.containsKey('start_lat')) {
      context.handle(
        _startLatMeta,
        startLat.isAcceptableOrUnknown(data['start_lat']!, _startLatMeta),
      );
    }
    if (data.containsKey('start_lon')) {
      context.handle(
        _startLonMeta,
        startLon.isAcceptableOrUnknown(data['start_lon']!, _startLonMeta),
      );
    }
    if (data.containsKey('start_geodesic_distance_m')) {
      context.handle(
        _startGeodesicDistanceMMeta,
        startGeodesicDistanceM.isAcceptableOrUnknown(
          data['start_geodesic_distance_m']!,
          _startGeodesicDistanceMMeta,
        ),
      );
    }
    if (data.containsKey('planned_route_distance_m')) {
      context.handle(
        _plannedRouteDistanceMMeta,
        plannedRouteDistanceM.isAcceptableOrUnknown(
          data['planned_route_distance_m']!,
          _plannedRouteDistanceMMeta,
        ),
      );
    }
    if (data.containsKey('planned_elevation_gain_m')) {
      context.handle(
        _plannedElevationGainMMeta,
        plannedElevationGainM.isAcceptableOrUnknown(
          data['planned_elevation_gain_m']!,
          _plannedElevationGainMMeta,
        ),
      );
    }
    if (data.containsKey('planned_route_polyline_json')) {
      context.handle(
        _plannedRoutePolylineJsonMeta,
        plannedRoutePolylineJson.isAcceptableOrUnknown(
          data['planned_route_polyline_json']!,
          _plannedRoutePolylineJsonMeta,
        ),
      );
    }
    if (data.containsKey('bicycle_profile')) {
      context.handle(
        _bicycleProfileMeta,
        bicycleProfile.isAcceptableOrUnknown(
          data['bicycle_profile']!,
          _bicycleProfileMeta,
        ),
      );
    }
    if (data.containsKey('merkle_proof_json')) {
      context.handle(
        _merkleProofJsonMeta,
        merkleProofJson.isAcceptableOrUnknown(
          data['merkle_proof_json']!,
          _merkleProofJsonMeta,
        ),
      );
    }
    if (data.containsKey('chain_head_seq')) {
      context.handle(
        _chainHeadSeqMeta,
        chainHeadSeq.isAcceptableOrUnknown(
          data['chain_head_seq']!,
          _chainHeadSeqMeta,
        ),
      );
    }
    if (data.containsKey('chain_head_sha512')) {
      context.handle(
        _chainHeadSha512Meta,
        chainHeadSha512.isAcceptableOrUnknown(
          data['chain_head_sha512']!,
          _chainHeadSha512Meta,
        ),
      );
    }
    if (data.containsKey('seal_hmac_hex')) {
      context.handle(
        _sealHmacHexMeta,
        sealHmacHex.isAcceptableOrUnknown(
          data['seal_hmac_hex']!,
          _sealHmacHexMeta,
        ),
      );
    }
    if (data.containsKey('seal_ecdsa_sig_base64')) {
      context.handle(
        _sealEcdsaSigBase64Meta,
        sealEcdsaSigBase64.isAcceptableOrUnknown(
          data['seal_ecdsa_sig_base64']!,
          _sealEcdsaSigBase64Meta,
        ),
      );
    }
    if (data.containsKey('updated_at_ms')) {
      context.handle(
        _updatedAtMsMeta,
        updatedAtMs.isAcceptableOrUnknown(
          data['updated_at_ms']!,
          _updatedAtMsMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_updatedAtMsMeta);
    }
    return context;
  }

  @override
  Set<GeneratedColumn> get $primaryKey => {id};
  @override
  ItizuLockStateTableData map(
    Map<String, dynamic> data, {
    String? tablePrefix,
  }) {
    final effectivePrefix = tablePrefix != null ? '$tablePrefix.' : '';
    return ItizuLockStateTableData(
      id: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}id'],
      )!,
      stateSeq: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}state_seq'],
      )!,
      isLocked: attachedDatabase.typeMapping.read(
        DriftSqlType.bool,
        data['${effectivePrefix}is_locked'],
      )!,
      tamperHalted: attachedDatabase.typeMapping.read(
        DriftSqlType.bool,
        data['${effectivePrefix}tamper_halted'],
      )!,
      tamperReason: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}tamper_reason'],
      )!,
      missionId: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}mission_id'],
      ),
      season: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}season'],
      )!,
      seasonCommitRoot: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}season_commit_root'],
      )!,
      seasonScheduleJson: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}season_schedule_json'],
      )!,
      spotIndex: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}spot_index'],
      )!,
      spotId: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}spot_id'],
      ),
      spotName: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}spot_name'],
      ),
      municipality: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}municipality'],
      ),
      areaGroup: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}area_group'],
      ),
      targetLat: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}target_lat'],
      ),
      targetLon: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}target_lon'],
      ),
      drawnAtUtcMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}drawn_at_utc_ms'],
      ),
      drawnElapsedMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}drawn_elapsed_ms'],
      ),
      drawnBootCount: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}drawn_boot_count'],
      )!,
      startLat: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}start_lat'],
      ),
      startLon: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}start_lon'],
      ),
      startGeodesicDistanceM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}start_geodesic_distance_m'],
      ),
      plannedRouteDistanceM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}planned_route_distance_m'],
      ),
      plannedElevationGainM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}planned_elevation_gain_m'],
      ),
      plannedRoutePolylineJson: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}planned_route_polyline_json'],
      )!,
      bicycleProfile: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}bicycle_profile'],
      )!,
      merkleProofJson: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}merkle_proof_json'],
      )!,
      chainHeadSeq: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}chain_head_seq'],
      )!,
      chainHeadSha512: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}chain_head_sha512'],
      )!,
      sealHmacHex: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}seal_hmac_hex'],
      )!,
      sealEcdsaSigBase64: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}seal_ecdsa_sig_base64'],
      )!,
      updatedAtMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}updated_at_ms'],
      )!,
    );
  }

  @override
  $ItizuLockStateTableTable createAlias(String alias) {
    return $ItizuLockStateTableTable(attachedDatabase, alias);
  }
}

class ItizuLockStateTableData extends DataClass
    implements Insertable<ItizuLockStateTableData> {
  final String id;
  final int stateSeq;
  final bool isLocked;
  final bool tamperHalted;
  final String tamperReason;
  final String? missionId;
  final int season;
  final String seasonCommitRoot;
  final String seasonScheduleJson;
  final int spotIndex;
  final String? spotId;
  final String? spotName;
  final String? municipality;
  final String? areaGroup;
  final double? targetLat;
  final double? targetLon;
  final int? drawnAtUtcMs;
  final int? drawnElapsedMs;
  final int drawnBootCount;
  final double? startLat;
  final double? startLon;
  final double? startGeodesicDistanceM;
  final double? plannedRouteDistanceM;
  final double? plannedElevationGainM;
  final String plannedRoutePolylineJson;
  final String bicycleProfile;
  final String merkleProofJson;
  final int chainHeadSeq;
  final String chainHeadSha512;
  final String sealHmacHex;
  final String sealEcdsaSigBase64;
  final int updatedAtMs;
  const ItizuLockStateTableData({
    required this.id,
    required this.stateSeq,
    required this.isLocked,
    required this.tamperHalted,
    required this.tamperReason,
    this.missionId,
    required this.season,
    required this.seasonCommitRoot,
    required this.seasonScheduleJson,
    required this.spotIndex,
    this.spotId,
    this.spotName,
    this.municipality,
    this.areaGroup,
    this.targetLat,
    this.targetLon,
    this.drawnAtUtcMs,
    this.drawnElapsedMs,
    required this.drawnBootCount,
    this.startLat,
    this.startLon,
    this.startGeodesicDistanceM,
    this.plannedRouteDistanceM,
    this.plannedElevationGainM,
    required this.plannedRoutePolylineJson,
    required this.bicycleProfile,
    required this.merkleProofJson,
    required this.chainHeadSeq,
    required this.chainHeadSha512,
    required this.sealHmacHex,
    required this.sealEcdsaSigBase64,
    required this.updatedAtMs,
  });
  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    map['id'] = Variable<String>(id);
    map['state_seq'] = Variable<int>(stateSeq);
    map['is_locked'] = Variable<bool>(isLocked);
    map['tamper_halted'] = Variable<bool>(tamperHalted);
    map['tamper_reason'] = Variable<String>(tamperReason);
    if (!nullToAbsent || missionId != null) {
      map['mission_id'] = Variable<String>(missionId);
    }
    map['season'] = Variable<int>(season);
    map['season_commit_root'] = Variable<String>(seasonCommitRoot);
    map['season_schedule_json'] = Variable<String>(seasonScheduleJson);
    map['spot_index'] = Variable<int>(spotIndex);
    if (!nullToAbsent || spotId != null) {
      map['spot_id'] = Variable<String>(spotId);
    }
    if (!nullToAbsent || spotName != null) {
      map['spot_name'] = Variable<String>(spotName);
    }
    if (!nullToAbsent || municipality != null) {
      map['municipality'] = Variable<String>(municipality);
    }
    if (!nullToAbsent || areaGroup != null) {
      map['area_group'] = Variable<String>(areaGroup);
    }
    if (!nullToAbsent || targetLat != null) {
      map['target_lat'] = Variable<double>(targetLat);
    }
    if (!nullToAbsent || targetLon != null) {
      map['target_lon'] = Variable<double>(targetLon);
    }
    if (!nullToAbsent || drawnAtUtcMs != null) {
      map['drawn_at_utc_ms'] = Variable<int>(drawnAtUtcMs);
    }
    if (!nullToAbsent || drawnElapsedMs != null) {
      map['drawn_elapsed_ms'] = Variable<int>(drawnElapsedMs);
    }
    map['drawn_boot_count'] = Variable<int>(drawnBootCount);
    if (!nullToAbsent || startLat != null) {
      map['start_lat'] = Variable<double>(startLat);
    }
    if (!nullToAbsent || startLon != null) {
      map['start_lon'] = Variable<double>(startLon);
    }
    if (!nullToAbsent || startGeodesicDistanceM != null) {
      map['start_geodesic_distance_m'] = Variable<double>(
        startGeodesicDistanceM,
      );
    }
    if (!nullToAbsent || plannedRouteDistanceM != null) {
      map['planned_route_distance_m'] = Variable<double>(plannedRouteDistanceM);
    }
    if (!nullToAbsent || plannedElevationGainM != null) {
      map['planned_elevation_gain_m'] = Variable<double>(plannedElevationGainM);
    }
    map['planned_route_polyline_json'] = Variable<String>(
      plannedRoutePolylineJson,
    );
    map['bicycle_profile'] = Variable<String>(bicycleProfile);
    map['merkle_proof_json'] = Variable<String>(merkleProofJson);
    map['chain_head_seq'] = Variable<int>(chainHeadSeq);
    map['chain_head_sha512'] = Variable<String>(chainHeadSha512);
    map['seal_hmac_hex'] = Variable<String>(sealHmacHex);
    map['seal_ecdsa_sig_base64'] = Variable<String>(sealEcdsaSigBase64);
    map['updated_at_ms'] = Variable<int>(updatedAtMs);
    return map;
  }

  ItizuLockStateTableCompanion toCompanion(bool nullToAbsent) {
    return ItizuLockStateTableCompanion(
      id: Value(id),
      stateSeq: Value(stateSeq),
      isLocked: Value(isLocked),
      tamperHalted: Value(tamperHalted),
      tamperReason: Value(tamperReason),
      missionId: missionId == null && nullToAbsent
          ? const Value.absent()
          : Value(missionId),
      season: Value(season),
      seasonCommitRoot: Value(seasonCommitRoot),
      seasonScheduleJson: Value(seasonScheduleJson),
      spotIndex: Value(spotIndex),
      spotId: spotId == null && nullToAbsent
          ? const Value.absent()
          : Value(spotId),
      spotName: spotName == null && nullToAbsent
          ? const Value.absent()
          : Value(spotName),
      municipality: municipality == null && nullToAbsent
          ? const Value.absent()
          : Value(municipality),
      areaGroup: areaGroup == null && nullToAbsent
          ? const Value.absent()
          : Value(areaGroup),
      targetLat: targetLat == null && nullToAbsent
          ? const Value.absent()
          : Value(targetLat),
      targetLon: targetLon == null && nullToAbsent
          ? const Value.absent()
          : Value(targetLon),
      drawnAtUtcMs: drawnAtUtcMs == null && nullToAbsent
          ? const Value.absent()
          : Value(drawnAtUtcMs),
      drawnElapsedMs: drawnElapsedMs == null && nullToAbsent
          ? const Value.absent()
          : Value(drawnElapsedMs),
      drawnBootCount: Value(drawnBootCount),
      startLat: startLat == null && nullToAbsent
          ? const Value.absent()
          : Value(startLat),
      startLon: startLon == null && nullToAbsent
          ? const Value.absent()
          : Value(startLon),
      startGeodesicDistanceM: startGeodesicDistanceM == null && nullToAbsent
          ? const Value.absent()
          : Value(startGeodesicDistanceM),
      plannedRouteDistanceM: plannedRouteDistanceM == null && nullToAbsent
          ? const Value.absent()
          : Value(plannedRouteDistanceM),
      plannedElevationGainM: plannedElevationGainM == null && nullToAbsent
          ? const Value.absent()
          : Value(plannedElevationGainM),
      plannedRoutePolylineJson: Value(plannedRoutePolylineJson),
      bicycleProfile: Value(bicycleProfile),
      merkleProofJson: Value(merkleProofJson),
      chainHeadSeq: Value(chainHeadSeq),
      chainHeadSha512: Value(chainHeadSha512),
      sealHmacHex: Value(sealHmacHex),
      sealEcdsaSigBase64: Value(sealEcdsaSigBase64),
      updatedAtMs: Value(updatedAtMs),
    );
  }

  factory ItizuLockStateTableData.fromJson(
    Map<String, dynamic> json, {
    ValueSerializer? serializer,
  }) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return ItizuLockStateTableData(
      id: serializer.fromJson<String>(json['id']),
      stateSeq: serializer.fromJson<int>(json['stateSeq']),
      isLocked: serializer.fromJson<bool>(json['isLocked']),
      tamperHalted: serializer.fromJson<bool>(json['tamperHalted']),
      tamperReason: serializer.fromJson<String>(json['tamperReason']),
      missionId: serializer.fromJson<String?>(json['missionId']),
      season: serializer.fromJson<int>(json['season']),
      seasonCommitRoot: serializer.fromJson<String>(json['seasonCommitRoot']),
      seasonScheduleJson: serializer.fromJson<String>(
        json['seasonScheduleJson'],
      ),
      spotIndex: serializer.fromJson<int>(json['spotIndex']),
      spotId: serializer.fromJson<String?>(json['spotId']),
      spotName: serializer.fromJson<String?>(json['spotName']),
      municipality: serializer.fromJson<String?>(json['municipality']),
      areaGroup: serializer.fromJson<String?>(json['areaGroup']),
      targetLat: serializer.fromJson<double?>(json['targetLat']),
      targetLon: serializer.fromJson<double?>(json['targetLon']),
      drawnAtUtcMs: serializer.fromJson<int?>(json['drawnAtUtcMs']),
      drawnElapsedMs: serializer.fromJson<int?>(json['drawnElapsedMs']),
      drawnBootCount: serializer.fromJson<int>(json['drawnBootCount']),
      startLat: serializer.fromJson<double?>(json['startLat']),
      startLon: serializer.fromJson<double?>(json['startLon']),
      startGeodesicDistanceM: serializer.fromJson<double?>(
        json['startGeodesicDistanceM'],
      ),
      plannedRouteDistanceM: serializer.fromJson<double?>(
        json['plannedRouteDistanceM'],
      ),
      plannedElevationGainM: serializer.fromJson<double?>(
        json['plannedElevationGainM'],
      ),
      plannedRoutePolylineJson: serializer.fromJson<String>(
        json['plannedRoutePolylineJson'],
      ),
      bicycleProfile: serializer.fromJson<String>(json['bicycleProfile']),
      merkleProofJson: serializer.fromJson<String>(json['merkleProofJson']),
      chainHeadSeq: serializer.fromJson<int>(json['chainHeadSeq']),
      chainHeadSha512: serializer.fromJson<String>(json['chainHeadSha512']),
      sealHmacHex: serializer.fromJson<String>(json['sealHmacHex']),
      sealEcdsaSigBase64: serializer.fromJson<String>(
        json['sealEcdsaSigBase64'],
      ),
      updatedAtMs: serializer.fromJson<int>(json['updatedAtMs']),
    );
  }
  @override
  Map<String, dynamic> toJson({ValueSerializer? serializer}) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return <String, dynamic>{
      'id': serializer.toJson<String>(id),
      'stateSeq': serializer.toJson<int>(stateSeq),
      'isLocked': serializer.toJson<bool>(isLocked),
      'tamperHalted': serializer.toJson<bool>(tamperHalted),
      'tamperReason': serializer.toJson<String>(tamperReason),
      'missionId': serializer.toJson<String?>(missionId),
      'season': serializer.toJson<int>(season),
      'seasonCommitRoot': serializer.toJson<String>(seasonCommitRoot),
      'seasonScheduleJson': serializer.toJson<String>(seasonScheduleJson),
      'spotIndex': serializer.toJson<int>(spotIndex),
      'spotId': serializer.toJson<String?>(spotId),
      'spotName': serializer.toJson<String?>(spotName),
      'municipality': serializer.toJson<String?>(municipality),
      'areaGroup': serializer.toJson<String?>(areaGroup),
      'targetLat': serializer.toJson<double?>(targetLat),
      'targetLon': serializer.toJson<double?>(targetLon),
      'drawnAtUtcMs': serializer.toJson<int?>(drawnAtUtcMs),
      'drawnElapsedMs': serializer.toJson<int?>(drawnElapsedMs),
      'drawnBootCount': serializer.toJson<int>(drawnBootCount),
      'startLat': serializer.toJson<double?>(startLat),
      'startLon': serializer.toJson<double?>(startLon),
      'startGeodesicDistanceM': serializer.toJson<double?>(
        startGeodesicDistanceM,
      ),
      'plannedRouteDistanceM': serializer.toJson<double?>(
        plannedRouteDistanceM,
      ),
      'plannedElevationGainM': serializer.toJson<double?>(
        plannedElevationGainM,
      ),
      'plannedRoutePolylineJson': serializer.toJson<String>(
        plannedRoutePolylineJson,
      ),
      'bicycleProfile': serializer.toJson<String>(bicycleProfile),
      'merkleProofJson': serializer.toJson<String>(merkleProofJson),
      'chainHeadSeq': serializer.toJson<int>(chainHeadSeq),
      'chainHeadSha512': serializer.toJson<String>(chainHeadSha512),
      'sealHmacHex': serializer.toJson<String>(sealHmacHex),
      'sealEcdsaSigBase64': serializer.toJson<String>(sealEcdsaSigBase64),
      'updatedAtMs': serializer.toJson<int>(updatedAtMs),
    };
  }

  ItizuLockStateTableData copyWith({
    String? id,
    int? stateSeq,
    bool? isLocked,
    bool? tamperHalted,
    String? tamperReason,
    Value<String?> missionId = const Value.absent(),
    int? season,
    String? seasonCommitRoot,
    String? seasonScheduleJson,
    int? spotIndex,
    Value<String?> spotId = const Value.absent(),
    Value<String?> spotName = const Value.absent(),
    Value<String?> municipality = const Value.absent(),
    Value<String?> areaGroup = const Value.absent(),
    Value<double?> targetLat = const Value.absent(),
    Value<double?> targetLon = const Value.absent(),
    Value<int?> drawnAtUtcMs = const Value.absent(),
    Value<int?> drawnElapsedMs = const Value.absent(),
    int? drawnBootCount,
    Value<double?> startLat = const Value.absent(),
    Value<double?> startLon = const Value.absent(),
    Value<double?> startGeodesicDistanceM = const Value.absent(),
    Value<double?> plannedRouteDistanceM = const Value.absent(),
    Value<double?> plannedElevationGainM = const Value.absent(),
    String? plannedRoutePolylineJson,
    String? bicycleProfile,
    String? merkleProofJson,
    int? chainHeadSeq,
    String? chainHeadSha512,
    String? sealHmacHex,
    String? sealEcdsaSigBase64,
    int? updatedAtMs,
  }) => ItizuLockStateTableData(
    id: id ?? this.id,
    stateSeq: stateSeq ?? this.stateSeq,
    isLocked: isLocked ?? this.isLocked,
    tamperHalted: tamperHalted ?? this.tamperHalted,
    tamperReason: tamperReason ?? this.tamperReason,
    missionId: missionId.present ? missionId.value : this.missionId,
    season: season ?? this.season,
    seasonCommitRoot: seasonCommitRoot ?? this.seasonCommitRoot,
    seasonScheduleJson: seasonScheduleJson ?? this.seasonScheduleJson,
    spotIndex: spotIndex ?? this.spotIndex,
    spotId: spotId.present ? spotId.value : this.spotId,
    spotName: spotName.present ? spotName.value : this.spotName,
    municipality: municipality.present ? municipality.value : this.municipality,
    areaGroup: areaGroup.present ? areaGroup.value : this.areaGroup,
    targetLat: targetLat.present ? targetLat.value : this.targetLat,
    targetLon: targetLon.present ? targetLon.value : this.targetLon,
    drawnAtUtcMs: drawnAtUtcMs.present ? drawnAtUtcMs.value : this.drawnAtUtcMs,
    drawnElapsedMs: drawnElapsedMs.present
        ? drawnElapsedMs.value
        : this.drawnElapsedMs,
    drawnBootCount: drawnBootCount ?? this.drawnBootCount,
    startLat: startLat.present ? startLat.value : this.startLat,
    startLon: startLon.present ? startLon.value : this.startLon,
    startGeodesicDistanceM: startGeodesicDistanceM.present
        ? startGeodesicDistanceM.value
        : this.startGeodesicDistanceM,
    plannedRouteDistanceM: plannedRouteDistanceM.present
        ? plannedRouteDistanceM.value
        : this.plannedRouteDistanceM,
    plannedElevationGainM: plannedElevationGainM.present
        ? plannedElevationGainM.value
        : this.plannedElevationGainM,
    plannedRoutePolylineJson:
        plannedRoutePolylineJson ?? this.plannedRoutePolylineJson,
    bicycleProfile: bicycleProfile ?? this.bicycleProfile,
    merkleProofJson: merkleProofJson ?? this.merkleProofJson,
    chainHeadSeq: chainHeadSeq ?? this.chainHeadSeq,
    chainHeadSha512: chainHeadSha512 ?? this.chainHeadSha512,
    sealHmacHex: sealHmacHex ?? this.sealHmacHex,
    sealEcdsaSigBase64: sealEcdsaSigBase64 ?? this.sealEcdsaSigBase64,
    updatedAtMs: updatedAtMs ?? this.updatedAtMs,
  );
  ItizuLockStateTableData copyWithCompanion(ItizuLockStateTableCompanion data) {
    return ItizuLockStateTableData(
      id: data.id.present ? data.id.value : this.id,
      stateSeq: data.stateSeq.present ? data.stateSeq.value : this.stateSeq,
      isLocked: data.isLocked.present ? data.isLocked.value : this.isLocked,
      tamperHalted: data.tamperHalted.present
          ? data.tamperHalted.value
          : this.tamperHalted,
      tamperReason: data.tamperReason.present
          ? data.tamperReason.value
          : this.tamperReason,
      missionId: data.missionId.present ? data.missionId.value : this.missionId,
      season: data.season.present ? data.season.value : this.season,
      seasonCommitRoot: data.seasonCommitRoot.present
          ? data.seasonCommitRoot.value
          : this.seasonCommitRoot,
      seasonScheduleJson: data.seasonScheduleJson.present
          ? data.seasonScheduleJson.value
          : this.seasonScheduleJson,
      spotIndex: data.spotIndex.present ? data.spotIndex.value : this.spotIndex,
      spotId: data.spotId.present ? data.spotId.value : this.spotId,
      spotName: data.spotName.present ? data.spotName.value : this.spotName,
      municipality: data.municipality.present
          ? data.municipality.value
          : this.municipality,
      areaGroup: data.areaGroup.present ? data.areaGroup.value : this.areaGroup,
      targetLat: data.targetLat.present ? data.targetLat.value : this.targetLat,
      targetLon: data.targetLon.present ? data.targetLon.value : this.targetLon,
      drawnAtUtcMs: data.drawnAtUtcMs.present
          ? data.drawnAtUtcMs.value
          : this.drawnAtUtcMs,
      drawnElapsedMs: data.drawnElapsedMs.present
          ? data.drawnElapsedMs.value
          : this.drawnElapsedMs,
      drawnBootCount: data.drawnBootCount.present
          ? data.drawnBootCount.value
          : this.drawnBootCount,
      startLat: data.startLat.present ? data.startLat.value : this.startLat,
      startLon: data.startLon.present ? data.startLon.value : this.startLon,
      startGeodesicDistanceM: data.startGeodesicDistanceM.present
          ? data.startGeodesicDistanceM.value
          : this.startGeodesicDistanceM,
      plannedRouteDistanceM: data.plannedRouteDistanceM.present
          ? data.plannedRouteDistanceM.value
          : this.plannedRouteDistanceM,
      plannedElevationGainM: data.plannedElevationGainM.present
          ? data.plannedElevationGainM.value
          : this.plannedElevationGainM,
      plannedRoutePolylineJson: data.plannedRoutePolylineJson.present
          ? data.plannedRoutePolylineJson.value
          : this.plannedRoutePolylineJson,
      bicycleProfile: data.bicycleProfile.present
          ? data.bicycleProfile.value
          : this.bicycleProfile,
      merkleProofJson: data.merkleProofJson.present
          ? data.merkleProofJson.value
          : this.merkleProofJson,
      chainHeadSeq: data.chainHeadSeq.present
          ? data.chainHeadSeq.value
          : this.chainHeadSeq,
      chainHeadSha512: data.chainHeadSha512.present
          ? data.chainHeadSha512.value
          : this.chainHeadSha512,
      sealHmacHex: data.sealHmacHex.present
          ? data.sealHmacHex.value
          : this.sealHmacHex,
      sealEcdsaSigBase64: data.sealEcdsaSigBase64.present
          ? data.sealEcdsaSigBase64.value
          : this.sealEcdsaSigBase64,
      updatedAtMs: data.updatedAtMs.present
          ? data.updatedAtMs.value
          : this.updatedAtMs,
    );
  }

  @override
  String toString() {
    return (StringBuffer('ItizuLockStateTableData(')
          ..write('id: $id, ')
          ..write('stateSeq: $stateSeq, ')
          ..write('isLocked: $isLocked, ')
          ..write('tamperHalted: $tamperHalted, ')
          ..write('tamperReason: $tamperReason, ')
          ..write('missionId: $missionId, ')
          ..write('season: $season, ')
          ..write('seasonCommitRoot: $seasonCommitRoot, ')
          ..write('seasonScheduleJson: $seasonScheduleJson, ')
          ..write('spotIndex: $spotIndex, ')
          ..write('spotId: $spotId, ')
          ..write('spotName: $spotName, ')
          ..write('municipality: $municipality, ')
          ..write('areaGroup: $areaGroup, ')
          ..write('targetLat: $targetLat, ')
          ..write('targetLon: $targetLon, ')
          ..write('drawnAtUtcMs: $drawnAtUtcMs, ')
          ..write('drawnElapsedMs: $drawnElapsedMs, ')
          ..write('drawnBootCount: $drawnBootCount, ')
          ..write('startLat: $startLat, ')
          ..write('startLon: $startLon, ')
          ..write('startGeodesicDistanceM: $startGeodesicDistanceM, ')
          ..write('plannedRouteDistanceM: $plannedRouteDistanceM, ')
          ..write('plannedElevationGainM: $plannedElevationGainM, ')
          ..write('plannedRoutePolylineJson: $plannedRoutePolylineJson, ')
          ..write('bicycleProfile: $bicycleProfile, ')
          ..write('merkleProofJson: $merkleProofJson, ')
          ..write('chainHeadSeq: $chainHeadSeq, ')
          ..write('chainHeadSha512: $chainHeadSha512, ')
          ..write('sealHmacHex: $sealHmacHex, ')
          ..write('sealEcdsaSigBase64: $sealEcdsaSigBase64, ')
          ..write('updatedAtMs: $updatedAtMs')
          ..write(')'))
        .toString();
  }

  @override
  int get hashCode => Object.hashAll([
    id,
    stateSeq,
    isLocked,
    tamperHalted,
    tamperReason,
    missionId,
    season,
    seasonCommitRoot,
    seasonScheduleJson,
    spotIndex,
    spotId,
    spotName,
    municipality,
    areaGroup,
    targetLat,
    targetLon,
    drawnAtUtcMs,
    drawnElapsedMs,
    drawnBootCount,
    startLat,
    startLon,
    startGeodesicDistanceM,
    plannedRouteDistanceM,
    plannedElevationGainM,
    plannedRoutePolylineJson,
    bicycleProfile,
    merkleProofJson,
    chainHeadSeq,
    chainHeadSha512,
    sealHmacHex,
    sealEcdsaSigBase64,
    updatedAtMs,
  ]);
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is ItizuLockStateTableData &&
          other.id == this.id &&
          other.stateSeq == this.stateSeq &&
          other.isLocked == this.isLocked &&
          other.tamperHalted == this.tamperHalted &&
          other.tamperReason == this.tamperReason &&
          other.missionId == this.missionId &&
          other.season == this.season &&
          other.seasonCommitRoot == this.seasonCommitRoot &&
          other.seasonScheduleJson == this.seasonScheduleJson &&
          other.spotIndex == this.spotIndex &&
          other.spotId == this.spotId &&
          other.spotName == this.spotName &&
          other.municipality == this.municipality &&
          other.areaGroup == this.areaGroup &&
          other.targetLat == this.targetLat &&
          other.targetLon == this.targetLon &&
          other.drawnAtUtcMs == this.drawnAtUtcMs &&
          other.drawnElapsedMs == this.drawnElapsedMs &&
          other.drawnBootCount == this.drawnBootCount &&
          other.startLat == this.startLat &&
          other.startLon == this.startLon &&
          other.startGeodesicDistanceM == this.startGeodesicDistanceM &&
          other.plannedRouteDistanceM == this.plannedRouteDistanceM &&
          other.plannedElevationGainM == this.plannedElevationGainM &&
          other.plannedRoutePolylineJson == this.plannedRoutePolylineJson &&
          other.bicycleProfile == this.bicycleProfile &&
          other.merkleProofJson == this.merkleProofJson &&
          other.chainHeadSeq == this.chainHeadSeq &&
          other.chainHeadSha512 == this.chainHeadSha512 &&
          other.sealHmacHex == this.sealHmacHex &&
          other.sealEcdsaSigBase64 == this.sealEcdsaSigBase64 &&
          other.updatedAtMs == this.updatedAtMs);
}

class ItizuLockStateTableCompanion
    extends UpdateCompanion<ItizuLockStateTableData> {
  final Value<String> id;
  final Value<int> stateSeq;
  final Value<bool> isLocked;
  final Value<bool> tamperHalted;
  final Value<String> tamperReason;
  final Value<String?> missionId;
  final Value<int> season;
  final Value<String> seasonCommitRoot;
  final Value<String> seasonScheduleJson;
  final Value<int> spotIndex;
  final Value<String?> spotId;
  final Value<String?> spotName;
  final Value<String?> municipality;
  final Value<String?> areaGroup;
  final Value<double?> targetLat;
  final Value<double?> targetLon;
  final Value<int?> drawnAtUtcMs;
  final Value<int?> drawnElapsedMs;
  final Value<int> drawnBootCount;
  final Value<double?> startLat;
  final Value<double?> startLon;
  final Value<double?> startGeodesicDistanceM;
  final Value<double?> plannedRouteDistanceM;
  final Value<double?> plannedElevationGainM;
  final Value<String> plannedRoutePolylineJson;
  final Value<String> bicycleProfile;
  final Value<String> merkleProofJson;
  final Value<int> chainHeadSeq;
  final Value<String> chainHeadSha512;
  final Value<String> sealHmacHex;
  final Value<String> sealEcdsaSigBase64;
  final Value<int> updatedAtMs;
  final Value<int> rowid;
  const ItizuLockStateTableCompanion({
    this.id = const Value.absent(),
    this.stateSeq = const Value.absent(),
    this.isLocked = const Value.absent(),
    this.tamperHalted = const Value.absent(),
    this.tamperReason = const Value.absent(),
    this.missionId = const Value.absent(),
    this.season = const Value.absent(),
    this.seasonCommitRoot = const Value.absent(),
    this.seasonScheduleJson = const Value.absent(),
    this.spotIndex = const Value.absent(),
    this.spotId = const Value.absent(),
    this.spotName = const Value.absent(),
    this.municipality = const Value.absent(),
    this.areaGroup = const Value.absent(),
    this.targetLat = const Value.absent(),
    this.targetLon = const Value.absent(),
    this.drawnAtUtcMs = const Value.absent(),
    this.drawnElapsedMs = const Value.absent(),
    this.drawnBootCount = const Value.absent(),
    this.startLat = const Value.absent(),
    this.startLon = const Value.absent(),
    this.startGeodesicDistanceM = const Value.absent(),
    this.plannedRouteDistanceM = const Value.absent(),
    this.plannedElevationGainM = const Value.absent(),
    this.plannedRoutePolylineJson = const Value.absent(),
    this.bicycleProfile = const Value.absent(),
    this.merkleProofJson = const Value.absent(),
    this.chainHeadSeq = const Value.absent(),
    this.chainHeadSha512 = const Value.absent(),
    this.sealHmacHex = const Value.absent(),
    this.sealEcdsaSigBase64 = const Value.absent(),
    this.updatedAtMs = const Value.absent(),
    this.rowid = const Value.absent(),
  });
  ItizuLockStateTableCompanion.insert({
    required String id,
    this.stateSeq = const Value.absent(),
    this.isLocked = const Value.absent(),
    this.tamperHalted = const Value.absent(),
    this.tamperReason = const Value.absent(),
    this.missionId = const Value.absent(),
    this.season = const Value.absent(),
    this.seasonCommitRoot = const Value.absent(),
    this.seasonScheduleJson = const Value.absent(),
    this.spotIndex = const Value.absent(),
    this.spotId = const Value.absent(),
    this.spotName = const Value.absent(),
    this.municipality = const Value.absent(),
    this.areaGroup = const Value.absent(),
    this.targetLat = const Value.absent(),
    this.targetLon = const Value.absent(),
    this.drawnAtUtcMs = const Value.absent(),
    this.drawnElapsedMs = const Value.absent(),
    this.drawnBootCount = const Value.absent(),
    this.startLat = const Value.absent(),
    this.startLon = const Value.absent(),
    this.startGeodesicDistanceM = const Value.absent(),
    this.plannedRouteDistanceM = const Value.absent(),
    this.plannedElevationGainM = const Value.absent(),
    this.plannedRoutePolylineJson = const Value.absent(),
    this.bicycleProfile = const Value.absent(),
    this.merkleProofJson = const Value.absent(),
    this.chainHeadSeq = const Value.absent(),
    this.chainHeadSha512 = const Value.absent(),
    this.sealHmacHex = const Value.absent(),
    this.sealEcdsaSigBase64 = const Value.absent(),
    required int updatedAtMs,
    this.rowid = const Value.absent(),
  }) : id = Value(id),
       updatedAtMs = Value(updatedAtMs);
  static Insertable<ItizuLockStateTableData> custom({
    Expression<String>? id,
    Expression<int>? stateSeq,
    Expression<bool>? isLocked,
    Expression<bool>? tamperHalted,
    Expression<String>? tamperReason,
    Expression<String>? missionId,
    Expression<int>? season,
    Expression<String>? seasonCommitRoot,
    Expression<String>? seasonScheduleJson,
    Expression<int>? spotIndex,
    Expression<String>? spotId,
    Expression<String>? spotName,
    Expression<String>? municipality,
    Expression<String>? areaGroup,
    Expression<double>? targetLat,
    Expression<double>? targetLon,
    Expression<int>? drawnAtUtcMs,
    Expression<int>? drawnElapsedMs,
    Expression<int>? drawnBootCount,
    Expression<double>? startLat,
    Expression<double>? startLon,
    Expression<double>? startGeodesicDistanceM,
    Expression<double>? plannedRouteDistanceM,
    Expression<double>? plannedElevationGainM,
    Expression<String>? plannedRoutePolylineJson,
    Expression<String>? bicycleProfile,
    Expression<String>? merkleProofJson,
    Expression<int>? chainHeadSeq,
    Expression<String>? chainHeadSha512,
    Expression<String>? sealHmacHex,
    Expression<String>? sealEcdsaSigBase64,
    Expression<int>? updatedAtMs,
    Expression<int>? rowid,
  }) {
    return RawValuesInsertable({
      if (id != null) 'id': id,
      if (stateSeq != null) 'state_seq': stateSeq,
      if (isLocked != null) 'is_locked': isLocked,
      if (tamperHalted != null) 'tamper_halted': tamperHalted,
      if (tamperReason != null) 'tamper_reason': tamperReason,
      if (missionId != null) 'mission_id': missionId,
      if (season != null) 'season': season,
      if (seasonCommitRoot != null) 'season_commit_root': seasonCommitRoot,
      if (seasonScheduleJson != null)
        'season_schedule_json': seasonScheduleJson,
      if (spotIndex != null) 'spot_index': spotIndex,
      if (spotId != null) 'spot_id': spotId,
      if (spotName != null) 'spot_name': spotName,
      if (municipality != null) 'municipality': municipality,
      if (areaGroup != null) 'area_group': areaGroup,
      if (targetLat != null) 'target_lat': targetLat,
      if (targetLon != null) 'target_lon': targetLon,
      if (drawnAtUtcMs != null) 'drawn_at_utc_ms': drawnAtUtcMs,
      if (drawnElapsedMs != null) 'drawn_elapsed_ms': drawnElapsedMs,
      if (drawnBootCount != null) 'drawn_boot_count': drawnBootCount,
      if (startLat != null) 'start_lat': startLat,
      if (startLon != null) 'start_lon': startLon,
      if (startGeodesicDistanceM != null)
        'start_geodesic_distance_m': startGeodesicDistanceM,
      if (plannedRouteDistanceM != null)
        'planned_route_distance_m': plannedRouteDistanceM,
      if (plannedElevationGainM != null)
        'planned_elevation_gain_m': plannedElevationGainM,
      if (plannedRoutePolylineJson != null)
        'planned_route_polyline_json': plannedRoutePolylineJson,
      if (bicycleProfile != null) 'bicycle_profile': bicycleProfile,
      if (merkleProofJson != null) 'merkle_proof_json': merkleProofJson,
      if (chainHeadSeq != null) 'chain_head_seq': chainHeadSeq,
      if (chainHeadSha512 != null) 'chain_head_sha512': chainHeadSha512,
      if (sealHmacHex != null) 'seal_hmac_hex': sealHmacHex,
      if (sealEcdsaSigBase64 != null)
        'seal_ecdsa_sig_base64': sealEcdsaSigBase64,
      if (updatedAtMs != null) 'updated_at_ms': updatedAtMs,
      if (rowid != null) 'rowid': rowid,
    });
  }

  ItizuLockStateTableCompanion copyWith({
    Value<String>? id,
    Value<int>? stateSeq,
    Value<bool>? isLocked,
    Value<bool>? tamperHalted,
    Value<String>? tamperReason,
    Value<String?>? missionId,
    Value<int>? season,
    Value<String>? seasonCommitRoot,
    Value<String>? seasonScheduleJson,
    Value<int>? spotIndex,
    Value<String?>? spotId,
    Value<String?>? spotName,
    Value<String?>? municipality,
    Value<String?>? areaGroup,
    Value<double?>? targetLat,
    Value<double?>? targetLon,
    Value<int?>? drawnAtUtcMs,
    Value<int?>? drawnElapsedMs,
    Value<int>? drawnBootCount,
    Value<double?>? startLat,
    Value<double?>? startLon,
    Value<double?>? startGeodesicDistanceM,
    Value<double?>? plannedRouteDistanceM,
    Value<double?>? plannedElevationGainM,
    Value<String>? plannedRoutePolylineJson,
    Value<String>? bicycleProfile,
    Value<String>? merkleProofJson,
    Value<int>? chainHeadSeq,
    Value<String>? chainHeadSha512,
    Value<String>? sealHmacHex,
    Value<String>? sealEcdsaSigBase64,
    Value<int>? updatedAtMs,
    Value<int>? rowid,
  }) {
    return ItizuLockStateTableCompanion(
      id: id ?? this.id,
      stateSeq: stateSeq ?? this.stateSeq,
      isLocked: isLocked ?? this.isLocked,
      tamperHalted: tamperHalted ?? this.tamperHalted,
      tamperReason: tamperReason ?? this.tamperReason,
      missionId: missionId ?? this.missionId,
      season: season ?? this.season,
      seasonCommitRoot: seasonCommitRoot ?? this.seasonCommitRoot,
      seasonScheduleJson: seasonScheduleJson ?? this.seasonScheduleJson,
      spotIndex: spotIndex ?? this.spotIndex,
      spotId: spotId ?? this.spotId,
      spotName: spotName ?? this.spotName,
      municipality: municipality ?? this.municipality,
      areaGroup: areaGroup ?? this.areaGroup,
      targetLat: targetLat ?? this.targetLat,
      targetLon: targetLon ?? this.targetLon,
      drawnAtUtcMs: drawnAtUtcMs ?? this.drawnAtUtcMs,
      drawnElapsedMs: drawnElapsedMs ?? this.drawnElapsedMs,
      drawnBootCount: drawnBootCount ?? this.drawnBootCount,
      startLat: startLat ?? this.startLat,
      startLon: startLon ?? this.startLon,
      startGeodesicDistanceM:
          startGeodesicDistanceM ?? this.startGeodesicDistanceM,
      plannedRouteDistanceM:
          plannedRouteDistanceM ?? this.plannedRouteDistanceM,
      plannedElevationGainM:
          plannedElevationGainM ?? this.plannedElevationGainM,
      plannedRoutePolylineJson:
          plannedRoutePolylineJson ?? this.plannedRoutePolylineJson,
      bicycleProfile: bicycleProfile ?? this.bicycleProfile,
      merkleProofJson: merkleProofJson ?? this.merkleProofJson,
      chainHeadSeq: chainHeadSeq ?? this.chainHeadSeq,
      chainHeadSha512: chainHeadSha512 ?? this.chainHeadSha512,
      sealHmacHex: sealHmacHex ?? this.sealHmacHex,
      sealEcdsaSigBase64: sealEcdsaSigBase64 ?? this.sealEcdsaSigBase64,
      updatedAtMs: updatedAtMs ?? this.updatedAtMs,
      rowid: rowid ?? this.rowid,
    );
  }

  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    if (id.present) {
      map['id'] = Variable<String>(id.value);
    }
    if (stateSeq.present) {
      map['state_seq'] = Variable<int>(stateSeq.value);
    }
    if (isLocked.present) {
      map['is_locked'] = Variable<bool>(isLocked.value);
    }
    if (tamperHalted.present) {
      map['tamper_halted'] = Variable<bool>(tamperHalted.value);
    }
    if (tamperReason.present) {
      map['tamper_reason'] = Variable<String>(tamperReason.value);
    }
    if (missionId.present) {
      map['mission_id'] = Variable<String>(missionId.value);
    }
    if (season.present) {
      map['season'] = Variable<int>(season.value);
    }
    if (seasonCommitRoot.present) {
      map['season_commit_root'] = Variable<String>(seasonCommitRoot.value);
    }
    if (seasonScheduleJson.present) {
      map['season_schedule_json'] = Variable<String>(seasonScheduleJson.value);
    }
    if (spotIndex.present) {
      map['spot_index'] = Variable<int>(spotIndex.value);
    }
    if (spotId.present) {
      map['spot_id'] = Variable<String>(spotId.value);
    }
    if (spotName.present) {
      map['spot_name'] = Variable<String>(spotName.value);
    }
    if (municipality.present) {
      map['municipality'] = Variable<String>(municipality.value);
    }
    if (areaGroup.present) {
      map['area_group'] = Variable<String>(areaGroup.value);
    }
    if (targetLat.present) {
      map['target_lat'] = Variable<double>(targetLat.value);
    }
    if (targetLon.present) {
      map['target_lon'] = Variable<double>(targetLon.value);
    }
    if (drawnAtUtcMs.present) {
      map['drawn_at_utc_ms'] = Variable<int>(drawnAtUtcMs.value);
    }
    if (drawnElapsedMs.present) {
      map['drawn_elapsed_ms'] = Variable<int>(drawnElapsedMs.value);
    }
    if (drawnBootCount.present) {
      map['drawn_boot_count'] = Variable<int>(drawnBootCount.value);
    }
    if (startLat.present) {
      map['start_lat'] = Variable<double>(startLat.value);
    }
    if (startLon.present) {
      map['start_lon'] = Variable<double>(startLon.value);
    }
    if (startGeodesicDistanceM.present) {
      map['start_geodesic_distance_m'] = Variable<double>(
        startGeodesicDistanceM.value,
      );
    }
    if (plannedRouteDistanceM.present) {
      map['planned_route_distance_m'] = Variable<double>(
        plannedRouteDistanceM.value,
      );
    }
    if (plannedElevationGainM.present) {
      map['planned_elevation_gain_m'] = Variable<double>(
        plannedElevationGainM.value,
      );
    }
    if (plannedRoutePolylineJson.present) {
      map['planned_route_polyline_json'] = Variable<String>(
        plannedRoutePolylineJson.value,
      );
    }
    if (bicycleProfile.present) {
      map['bicycle_profile'] = Variable<String>(bicycleProfile.value);
    }
    if (merkleProofJson.present) {
      map['merkle_proof_json'] = Variable<String>(merkleProofJson.value);
    }
    if (chainHeadSeq.present) {
      map['chain_head_seq'] = Variable<int>(chainHeadSeq.value);
    }
    if (chainHeadSha512.present) {
      map['chain_head_sha512'] = Variable<String>(chainHeadSha512.value);
    }
    if (sealHmacHex.present) {
      map['seal_hmac_hex'] = Variable<String>(sealHmacHex.value);
    }
    if (sealEcdsaSigBase64.present) {
      map['seal_ecdsa_sig_base64'] = Variable<String>(sealEcdsaSigBase64.value);
    }
    if (updatedAtMs.present) {
      map['updated_at_ms'] = Variable<int>(updatedAtMs.value);
    }
    if (rowid.present) {
      map['rowid'] = Variable<int>(rowid.value);
    }
    return map;
  }

  @override
  String toString() {
    return (StringBuffer('ItizuLockStateTableCompanion(')
          ..write('id: $id, ')
          ..write('stateSeq: $stateSeq, ')
          ..write('isLocked: $isLocked, ')
          ..write('tamperHalted: $tamperHalted, ')
          ..write('tamperReason: $tamperReason, ')
          ..write('missionId: $missionId, ')
          ..write('season: $season, ')
          ..write('seasonCommitRoot: $seasonCommitRoot, ')
          ..write('seasonScheduleJson: $seasonScheduleJson, ')
          ..write('spotIndex: $spotIndex, ')
          ..write('spotId: $spotId, ')
          ..write('spotName: $spotName, ')
          ..write('municipality: $municipality, ')
          ..write('areaGroup: $areaGroup, ')
          ..write('targetLat: $targetLat, ')
          ..write('targetLon: $targetLon, ')
          ..write('drawnAtUtcMs: $drawnAtUtcMs, ')
          ..write('drawnElapsedMs: $drawnElapsedMs, ')
          ..write('drawnBootCount: $drawnBootCount, ')
          ..write('startLat: $startLat, ')
          ..write('startLon: $startLon, ')
          ..write('startGeodesicDistanceM: $startGeodesicDistanceM, ')
          ..write('plannedRouteDistanceM: $plannedRouteDistanceM, ')
          ..write('plannedElevationGainM: $plannedElevationGainM, ')
          ..write('plannedRoutePolylineJson: $plannedRoutePolylineJson, ')
          ..write('bicycleProfile: $bicycleProfile, ')
          ..write('merkleProofJson: $merkleProofJson, ')
          ..write('chainHeadSeq: $chainHeadSeq, ')
          ..write('chainHeadSha512: $chainHeadSha512, ')
          ..write('sealHmacHex: $sealHmacHex, ')
          ..write('sealEcdsaSigBase64: $sealEcdsaSigBase64, ')
          ..write('updatedAtMs: $updatedAtMs, ')
          ..write('rowid: $rowid')
          ..write(')'))
        .toString();
  }
}

class $ItizuArrivalRecordsTableTable extends ItizuArrivalRecordsTable
    with
        TableInfo<
          $ItizuArrivalRecordsTableTable,
          ItizuArrivalRecordsTableData
        > {
  @override
  final GeneratedDatabase attachedDatabase;
  final String? _alias;
  $ItizuArrivalRecordsTableTable(this.attachedDatabase, [this._alias]);
  static const VerificationMeta _missionIdMeta = const VerificationMeta(
    'missionId',
  );
  @override
  late final GeneratedColumn<String> missionId = GeneratedColumn<String>(
    'mission_id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _seasonMeta = const VerificationMeta('season');
  @override
  late final GeneratedColumn<int> season = GeneratedColumn<int>(
    'season',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _completionNumberMeta = const VerificationMeta(
    'completionNumber',
  );
  @override
  late final GeneratedColumn<int> completionNumber = GeneratedColumn<int>(
    'completion_number',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _spotIdMeta = const VerificationMeta('spotId');
  @override
  late final GeneratedColumn<String> spotId = GeneratedColumn<String>(
    'spot_id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _spotNameMeta = const VerificationMeta(
    'spotName',
  );
  @override
  late final GeneratedColumn<String> spotName = GeneratedColumn<String>(
    'spot_name',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _municipalityMeta = const VerificationMeta(
    'municipality',
  );
  @override
  late final GeneratedColumn<String> municipality = GeneratedColumn<String>(
    'municipality',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _areaGroupMeta = const VerificationMeta(
    'areaGroup',
  );
  @override
  late final GeneratedColumn<String> areaGroup = GeneratedColumn<String>(
    'area_group',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _targetLatMeta = const VerificationMeta(
    'targetLat',
  );
  @override
  late final GeneratedColumn<double> targetLat = GeneratedColumn<double>(
    'target_lat',
    aliasedName,
    false,
    type: DriftSqlType.double,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _targetLonMeta = const VerificationMeta(
    'targetLon',
  );
  @override
  late final GeneratedColumn<double> targetLon = GeneratedColumn<double>(
    'target_lon',
    aliasedName,
    false,
    type: DriftSqlType.double,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _drawnAtUtcMsMeta = const VerificationMeta(
    'drawnAtUtcMs',
  );
  @override
  late final GeneratedColumn<int> drawnAtUtcMs = GeneratedColumn<int>(
    'drawn_at_utc_ms',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _arrivedAtUtcMsMeta = const VerificationMeta(
    'arrivedAtUtcMs',
  );
  @override
  late final GeneratedColumn<int> arrivedAtUtcMs = GeneratedColumn<int>(
    'arrived_at_utc_ms',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _monotonicDurationMsMeta =
      const VerificationMeta('monotonicDurationMs');
  @override
  late final GeneratedColumn<int> monotonicDurationMs = GeneratedColumn<int>(
    'monotonic_duration_ms',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _startLatMeta = const VerificationMeta(
    'startLat',
  );
  @override
  late final GeneratedColumn<double> startLat = GeneratedColumn<double>(
    'start_lat',
    aliasedName,
    true,
    type: DriftSqlType.double,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _startLonMeta = const VerificationMeta(
    'startLon',
  );
  @override
  late final GeneratedColumn<double> startLon = GeneratedColumn<double>(
    'start_lon',
    aliasedName,
    true,
    type: DriftSqlType.double,
    requiredDuringInsert: false,
  );
  static const VerificationMeta _startGeodesicDistanceMMeta =
      const VerificationMeta('startGeodesicDistanceM');
  @override
  late final GeneratedColumn<double> startGeodesicDistanceM =
      GeneratedColumn<double>(
        'start_geodesic_distance_m',
        aliasedName,
        false,
        type: DriftSqlType.double,
        requiredDuringInsert: true,
      );
  static const VerificationMeta _plannedRouteDistanceMMeta =
      const VerificationMeta('plannedRouteDistanceM');
  @override
  late final GeneratedColumn<double> plannedRouteDistanceM =
      GeneratedColumn<double>(
        'planned_route_distance_m',
        aliasedName,
        false,
        type: DriftSqlType.double,
        requiredDuringInsert: true,
      );
  static const VerificationMeta _plannedElevationGainMMeta =
      const VerificationMeta('plannedElevationGainM');
  @override
  late final GeneratedColumn<double> plannedElevationGainM =
      GeneratedColumn<double>(
        'planned_elevation_gain_m',
        aliasedName,
        false,
        type: DriftSqlType.double,
        requiredDuringInsert: true,
      );
  static const VerificationMeta _actualEkfDistanceMMeta =
      const VerificationMeta('actualEkfDistanceM');
  @override
  late final GeneratedColumn<double> actualEkfDistanceM =
      GeneratedColumn<double>(
        'actual_ekf_distance_m',
        aliasedName,
        false,
        type: DriftSqlType.double,
        requiredDuringInsert: true,
      );
  static const VerificationMeta _actualElevationGainMMeta =
      const VerificationMeta('actualElevationGainM');
  @override
  late final GeneratedColumn<double> actualElevationGainM =
      GeneratedColumn<double>(
        'actual_elevation_gain_m',
        aliasedName,
        false,
        type: DriftSqlType.double,
        requiredDuringInsert: true,
      );
  static const VerificationMeta _avgSpeedKmhMeta = const VerificationMeta(
    'avgSpeedKmh',
  );
  @override
  late final GeneratedColumn<double> avgSpeedKmh = GeneratedColumn<double>(
    'avg_speed_kmh',
    aliasedName,
    false,
    type: DriftSqlType.double,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _maxSpeedKmhMeta = const VerificationMeta(
    'maxSpeedKmh',
  );
  @override
  late final GeneratedColumn<double> maxSpeedKmh = GeneratedColumn<double>(
    'max_speed_kmh',
    aliasedName,
    false,
    type: DriftSqlType.double,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _bicycleProfileMeta = const VerificationMeta(
    'bicycleProfile',
  );
  @override
  late final GeneratedColumn<String> bicycleProfile = GeneratedColumn<String>(
    'bicycle_profile',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _arrivalNetworkModeMeta =
      const VerificationMeta('arrivalNetworkMode');
  @override
  late final GeneratedColumn<String> arrivalNetworkMode =
      GeneratedColumn<String>(
        'arrival_network_mode',
        aliasedName,
        false,
        type: DriftSqlType.string,
        requiredDuringInsert: true,
      );
  static const VerificationMeta _finalGeodesicDistanceMMeta =
      const VerificationMeta('finalGeodesicDistanceM');
  @override
  late final GeneratedColumn<double> finalGeodesicDistanceM =
      GeneratedColumn<double>(
        'final_geodesic_distance_m',
        aliasedName,
        false,
        type: DriftSqlType.double,
        requiredDuringInsert: true,
      );
  static const VerificationMeta _finalWeightedAccuracyMMeta =
      const VerificationMeta('finalWeightedAccuracyM');
  @override
  late final GeneratedColumn<double> finalWeightedAccuracyM =
      GeneratedColumn<double>(
        'final_weighted_accuracy_m',
        aliasedName,
        false,
        type: DriftSqlType.double,
        requiredDuringInsert: true,
      );
  static const VerificationMeta _satellitesUsedMeta = const VerificationMeta(
    'satellitesUsed',
  );
  @override
  late final GeneratedColumn<int> satellitesUsed = GeneratedColumn<int>(
    'satellites_used',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _l5LockCountMeta = const VerificationMeta(
    'l5LockCount',
  );
  @override
  late final GeneratedColumn<int> l5LockCount = GeneratedColumn<int>(
    'l5_lock_count',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _qzssLockCountMeta = const VerificationMeta(
    'qzssLockCount',
  );
  @override
  late final GeneratedColumn<int> qzssLockCount = GeneratedColumn<int>(
    'qzss_lock_count',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _meanBasebandCn0DbHzMeta =
      const VerificationMeta('meanBasebandCn0DbHz');
  @override
  late final GeneratedColumn<double> meanBasebandCn0DbHz =
      GeneratedColumn<double>(
        'mean_baseband_cn0_db_hz',
        aliasedName,
        false,
        type: DriftSqlType.double,
        requiredDuringInsert: true,
      );
  static const VerificationMeta _spoofCheckScoreMeta = const VerificationMeta(
    'spoofCheckScore',
  );
  @override
  late final GeneratedColumn<double> spoofCheckScore = GeneratedColumn<double>(
    'spoof_check_score',
    aliasedName,
    false,
    type: DriftSqlType.double,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _gnssStallRecoveriesMeta =
      const VerificationMeta('gnssStallRecoveries');
  @override
  late final GeneratedColumn<int> gnssStallRecoveries = GeneratedColumn<int>(
    'gnss_stall_recoveries',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _hasGpxTrackMeta = const VerificationMeta(
    'hasGpxTrack',
  );
  @override
  late final GeneratedColumn<bool> hasGpxTrack = GeneratedColumn<bool>(
    'has_gpx_track',
    aliasedName,
    false,
    type: DriftSqlType.bool,
    requiredDuringInsert: false,
    defaultConstraints: GeneratedColumn.constraintIsAlways(
      'CHECK ("has_gpx_track" IN (0, 1))',
    ),
    defaultValue: const Constant(false),
  );
  static const VerificationMeta _skyplotJsonMeta = const VerificationMeta(
    'skyplotJson',
  );
  @override
  late final GeneratedColumn<String> skyplotJson = GeneratedColumn<String>(
    'skyplot_json',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
    defaultValue: const Constant('[]'),
  );
  static const VerificationMeta _seasonCommitRootMeta = const VerificationMeta(
    'seasonCommitRoot',
  );
  @override
  late final GeneratedColumn<String> seasonCommitRoot = GeneratedColumn<String>(
    'season_commit_root',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
    defaultValue: const Constant(''),
  );
  static const VerificationMeta _merkleProofJsonMeta = const VerificationMeta(
    'merkleProofJson',
  );
  @override
  late final GeneratedColumn<String> merkleProofJson = GeneratedColumn<String>(
    'merkle_proof_json',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: false,
    defaultValue: const Constant('[]'),
  );
  static const VerificationMeta _prevEntrySha512Meta = const VerificationMeta(
    'prevEntrySha512',
  );
  @override
  late final GeneratedColumn<String> prevEntrySha512 = GeneratedColumn<String>(
    'prev_entry_sha512',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _entrySha512Meta = const VerificationMeta(
    'entrySha512',
  );
  @override
  late final GeneratedColumn<String> entrySha512 = GeneratedColumn<String>(
    'entry_sha512',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _keystoreEcdsaSigBase64Meta =
      const VerificationMeta('keystoreEcdsaSigBase64');
  @override
  late final GeneratedColumn<String> keystoreEcdsaSigBase64 =
      GeneratedColumn<String>(
        'keystore_ecdsa_sig_base64',
        aliasedName,
        false,
        type: DriftSqlType.string,
        requiredDuringInsert: true,
      );
  @override
  List<GeneratedColumn> get $columns => [
    missionId,
    season,
    completionNumber,
    spotId,
    spotName,
    municipality,
    areaGroup,
    targetLat,
    targetLon,
    drawnAtUtcMs,
    arrivedAtUtcMs,
    monotonicDurationMs,
    startLat,
    startLon,
    startGeodesicDistanceM,
    plannedRouteDistanceM,
    plannedElevationGainM,
    actualEkfDistanceM,
    actualElevationGainM,
    avgSpeedKmh,
    maxSpeedKmh,
    bicycleProfile,
    arrivalNetworkMode,
    finalGeodesicDistanceM,
    finalWeightedAccuracyM,
    satellitesUsed,
    l5LockCount,
    qzssLockCount,
    meanBasebandCn0DbHz,
    spoofCheckScore,
    gnssStallRecoveries,
    hasGpxTrack,
    skyplotJson,
    seasonCommitRoot,
    merkleProofJson,
    prevEntrySha512,
    entrySha512,
    keystoreEcdsaSigBase64,
  ];
  @override
  String get aliasedName => _alias ?? actualTableName;
  @override
  String get actualTableName => $name;
  static const String $name = 'itizu_arrival_records';
  @override
  VerificationContext validateIntegrity(
    Insertable<ItizuArrivalRecordsTableData> instance, {
    bool isInserting = false,
  }) {
    final context = VerificationContext();
    final data = instance.toColumns(true);
    if (data.containsKey('mission_id')) {
      context.handle(
        _missionIdMeta,
        missionId.isAcceptableOrUnknown(data['mission_id']!, _missionIdMeta),
      );
    } else if (isInserting) {
      context.missing(_missionIdMeta);
    }
    if (data.containsKey('season')) {
      context.handle(
        _seasonMeta,
        season.isAcceptableOrUnknown(data['season']!, _seasonMeta),
      );
    } else if (isInserting) {
      context.missing(_seasonMeta);
    }
    if (data.containsKey('completion_number')) {
      context.handle(
        _completionNumberMeta,
        completionNumber.isAcceptableOrUnknown(
          data['completion_number']!,
          _completionNumberMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_completionNumberMeta);
    }
    if (data.containsKey('spot_id')) {
      context.handle(
        _spotIdMeta,
        spotId.isAcceptableOrUnknown(data['spot_id']!, _spotIdMeta),
      );
    } else if (isInserting) {
      context.missing(_spotIdMeta);
    }
    if (data.containsKey('spot_name')) {
      context.handle(
        _spotNameMeta,
        spotName.isAcceptableOrUnknown(data['spot_name']!, _spotNameMeta),
      );
    } else if (isInserting) {
      context.missing(_spotNameMeta);
    }
    if (data.containsKey('municipality')) {
      context.handle(
        _municipalityMeta,
        municipality.isAcceptableOrUnknown(
          data['municipality']!,
          _municipalityMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_municipalityMeta);
    }
    if (data.containsKey('area_group')) {
      context.handle(
        _areaGroupMeta,
        areaGroup.isAcceptableOrUnknown(data['area_group']!, _areaGroupMeta),
      );
    } else if (isInserting) {
      context.missing(_areaGroupMeta);
    }
    if (data.containsKey('target_lat')) {
      context.handle(
        _targetLatMeta,
        targetLat.isAcceptableOrUnknown(data['target_lat']!, _targetLatMeta),
      );
    } else if (isInserting) {
      context.missing(_targetLatMeta);
    }
    if (data.containsKey('target_lon')) {
      context.handle(
        _targetLonMeta,
        targetLon.isAcceptableOrUnknown(data['target_lon']!, _targetLonMeta),
      );
    } else if (isInserting) {
      context.missing(_targetLonMeta);
    }
    if (data.containsKey('drawn_at_utc_ms')) {
      context.handle(
        _drawnAtUtcMsMeta,
        drawnAtUtcMs.isAcceptableOrUnknown(
          data['drawn_at_utc_ms']!,
          _drawnAtUtcMsMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_drawnAtUtcMsMeta);
    }
    if (data.containsKey('arrived_at_utc_ms')) {
      context.handle(
        _arrivedAtUtcMsMeta,
        arrivedAtUtcMs.isAcceptableOrUnknown(
          data['arrived_at_utc_ms']!,
          _arrivedAtUtcMsMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_arrivedAtUtcMsMeta);
    }
    if (data.containsKey('monotonic_duration_ms')) {
      context.handle(
        _monotonicDurationMsMeta,
        monotonicDurationMs.isAcceptableOrUnknown(
          data['monotonic_duration_ms']!,
          _monotonicDurationMsMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_monotonicDurationMsMeta);
    }
    if (data.containsKey('start_lat')) {
      context.handle(
        _startLatMeta,
        startLat.isAcceptableOrUnknown(data['start_lat']!, _startLatMeta),
      );
    }
    if (data.containsKey('start_lon')) {
      context.handle(
        _startLonMeta,
        startLon.isAcceptableOrUnknown(data['start_lon']!, _startLonMeta),
      );
    }
    if (data.containsKey('start_geodesic_distance_m')) {
      context.handle(
        _startGeodesicDistanceMMeta,
        startGeodesicDistanceM.isAcceptableOrUnknown(
          data['start_geodesic_distance_m']!,
          _startGeodesicDistanceMMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_startGeodesicDistanceMMeta);
    }
    if (data.containsKey('planned_route_distance_m')) {
      context.handle(
        _plannedRouteDistanceMMeta,
        plannedRouteDistanceM.isAcceptableOrUnknown(
          data['planned_route_distance_m']!,
          _plannedRouteDistanceMMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_plannedRouteDistanceMMeta);
    }
    if (data.containsKey('planned_elevation_gain_m')) {
      context.handle(
        _plannedElevationGainMMeta,
        plannedElevationGainM.isAcceptableOrUnknown(
          data['planned_elevation_gain_m']!,
          _plannedElevationGainMMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_plannedElevationGainMMeta);
    }
    if (data.containsKey('actual_ekf_distance_m')) {
      context.handle(
        _actualEkfDistanceMMeta,
        actualEkfDistanceM.isAcceptableOrUnknown(
          data['actual_ekf_distance_m']!,
          _actualEkfDistanceMMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_actualEkfDistanceMMeta);
    }
    if (data.containsKey('actual_elevation_gain_m')) {
      context.handle(
        _actualElevationGainMMeta,
        actualElevationGainM.isAcceptableOrUnknown(
          data['actual_elevation_gain_m']!,
          _actualElevationGainMMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_actualElevationGainMMeta);
    }
    if (data.containsKey('avg_speed_kmh')) {
      context.handle(
        _avgSpeedKmhMeta,
        avgSpeedKmh.isAcceptableOrUnknown(
          data['avg_speed_kmh']!,
          _avgSpeedKmhMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_avgSpeedKmhMeta);
    }
    if (data.containsKey('max_speed_kmh')) {
      context.handle(
        _maxSpeedKmhMeta,
        maxSpeedKmh.isAcceptableOrUnknown(
          data['max_speed_kmh']!,
          _maxSpeedKmhMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_maxSpeedKmhMeta);
    }
    if (data.containsKey('bicycle_profile')) {
      context.handle(
        _bicycleProfileMeta,
        bicycleProfile.isAcceptableOrUnknown(
          data['bicycle_profile']!,
          _bicycleProfileMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_bicycleProfileMeta);
    }
    if (data.containsKey('arrival_network_mode')) {
      context.handle(
        _arrivalNetworkModeMeta,
        arrivalNetworkMode.isAcceptableOrUnknown(
          data['arrival_network_mode']!,
          _arrivalNetworkModeMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_arrivalNetworkModeMeta);
    }
    if (data.containsKey('final_geodesic_distance_m')) {
      context.handle(
        _finalGeodesicDistanceMMeta,
        finalGeodesicDistanceM.isAcceptableOrUnknown(
          data['final_geodesic_distance_m']!,
          _finalGeodesicDistanceMMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_finalGeodesicDistanceMMeta);
    }
    if (data.containsKey('final_weighted_accuracy_m')) {
      context.handle(
        _finalWeightedAccuracyMMeta,
        finalWeightedAccuracyM.isAcceptableOrUnknown(
          data['final_weighted_accuracy_m']!,
          _finalWeightedAccuracyMMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_finalWeightedAccuracyMMeta);
    }
    if (data.containsKey('satellites_used')) {
      context.handle(
        _satellitesUsedMeta,
        satellitesUsed.isAcceptableOrUnknown(
          data['satellites_used']!,
          _satellitesUsedMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_satellitesUsedMeta);
    }
    if (data.containsKey('l5_lock_count')) {
      context.handle(
        _l5LockCountMeta,
        l5LockCount.isAcceptableOrUnknown(
          data['l5_lock_count']!,
          _l5LockCountMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_l5LockCountMeta);
    }
    if (data.containsKey('qzss_lock_count')) {
      context.handle(
        _qzssLockCountMeta,
        qzssLockCount.isAcceptableOrUnknown(
          data['qzss_lock_count']!,
          _qzssLockCountMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_qzssLockCountMeta);
    }
    if (data.containsKey('mean_baseband_cn0_db_hz')) {
      context.handle(
        _meanBasebandCn0DbHzMeta,
        meanBasebandCn0DbHz.isAcceptableOrUnknown(
          data['mean_baseband_cn0_db_hz']!,
          _meanBasebandCn0DbHzMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_meanBasebandCn0DbHzMeta);
    }
    if (data.containsKey('spoof_check_score')) {
      context.handle(
        _spoofCheckScoreMeta,
        spoofCheckScore.isAcceptableOrUnknown(
          data['spoof_check_score']!,
          _spoofCheckScoreMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_spoofCheckScoreMeta);
    }
    if (data.containsKey('gnss_stall_recoveries')) {
      context.handle(
        _gnssStallRecoveriesMeta,
        gnssStallRecoveries.isAcceptableOrUnknown(
          data['gnss_stall_recoveries']!,
          _gnssStallRecoveriesMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_gnssStallRecoveriesMeta);
    }
    if (data.containsKey('has_gpx_track')) {
      context.handle(
        _hasGpxTrackMeta,
        hasGpxTrack.isAcceptableOrUnknown(
          data['has_gpx_track']!,
          _hasGpxTrackMeta,
        ),
      );
    }
    if (data.containsKey('skyplot_json')) {
      context.handle(
        _skyplotJsonMeta,
        skyplotJson.isAcceptableOrUnknown(
          data['skyplot_json']!,
          _skyplotJsonMeta,
        ),
      );
    }
    if (data.containsKey('season_commit_root')) {
      context.handle(
        _seasonCommitRootMeta,
        seasonCommitRoot.isAcceptableOrUnknown(
          data['season_commit_root']!,
          _seasonCommitRootMeta,
        ),
      );
    }
    if (data.containsKey('merkle_proof_json')) {
      context.handle(
        _merkleProofJsonMeta,
        merkleProofJson.isAcceptableOrUnknown(
          data['merkle_proof_json']!,
          _merkleProofJsonMeta,
        ),
      );
    }
    if (data.containsKey('prev_entry_sha512')) {
      context.handle(
        _prevEntrySha512Meta,
        prevEntrySha512.isAcceptableOrUnknown(
          data['prev_entry_sha512']!,
          _prevEntrySha512Meta,
        ),
      );
    } else if (isInserting) {
      context.missing(_prevEntrySha512Meta);
    }
    if (data.containsKey('entry_sha512')) {
      context.handle(
        _entrySha512Meta,
        entrySha512.isAcceptableOrUnknown(
          data['entry_sha512']!,
          _entrySha512Meta,
        ),
      );
    } else if (isInserting) {
      context.missing(_entrySha512Meta);
    }
    if (data.containsKey('keystore_ecdsa_sig_base64')) {
      context.handle(
        _keystoreEcdsaSigBase64Meta,
        keystoreEcdsaSigBase64.isAcceptableOrUnknown(
          data['keystore_ecdsa_sig_base64']!,
          _keystoreEcdsaSigBase64Meta,
        ),
      );
    } else if (isInserting) {
      context.missing(_keystoreEcdsaSigBase64Meta);
    }
    return context;
  }

  @override
  Set<GeneratedColumn> get $primaryKey => {missionId};
  @override
  ItizuArrivalRecordsTableData map(
    Map<String, dynamic> data, {
    String? tablePrefix,
  }) {
    final effectivePrefix = tablePrefix != null ? '$tablePrefix.' : '';
    return ItizuArrivalRecordsTableData(
      missionId: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}mission_id'],
      )!,
      season: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}season'],
      )!,
      completionNumber: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}completion_number'],
      )!,
      spotId: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}spot_id'],
      )!,
      spotName: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}spot_name'],
      )!,
      municipality: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}municipality'],
      )!,
      areaGroup: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}area_group'],
      )!,
      targetLat: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}target_lat'],
      )!,
      targetLon: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}target_lon'],
      )!,
      drawnAtUtcMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}drawn_at_utc_ms'],
      )!,
      arrivedAtUtcMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}arrived_at_utc_ms'],
      )!,
      monotonicDurationMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}monotonic_duration_ms'],
      )!,
      startLat: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}start_lat'],
      ),
      startLon: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}start_lon'],
      ),
      startGeodesicDistanceM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}start_geodesic_distance_m'],
      )!,
      plannedRouteDistanceM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}planned_route_distance_m'],
      )!,
      plannedElevationGainM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}planned_elevation_gain_m'],
      )!,
      actualEkfDistanceM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}actual_ekf_distance_m'],
      )!,
      actualElevationGainM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}actual_elevation_gain_m'],
      )!,
      avgSpeedKmh: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}avg_speed_kmh'],
      )!,
      maxSpeedKmh: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}max_speed_kmh'],
      )!,
      bicycleProfile: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}bicycle_profile'],
      )!,
      arrivalNetworkMode: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}arrival_network_mode'],
      )!,
      finalGeodesicDistanceM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}final_geodesic_distance_m'],
      )!,
      finalWeightedAccuracyM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}final_weighted_accuracy_m'],
      )!,
      satellitesUsed: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}satellites_used'],
      )!,
      l5LockCount: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}l5_lock_count'],
      )!,
      qzssLockCount: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}qzss_lock_count'],
      )!,
      meanBasebandCn0DbHz: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}mean_baseband_cn0_db_hz'],
      )!,
      spoofCheckScore: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}spoof_check_score'],
      )!,
      gnssStallRecoveries: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}gnss_stall_recoveries'],
      )!,
      hasGpxTrack: attachedDatabase.typeMapping.read(
        DriftSqlType.bool,
        data['${effectivePrefix}has_gpx_track'],
      )!,
      skyplotJson: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}skyplot_json'],
      )!,
      seasonCommitRoot: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}season_commit_root'],
      )!,
      merkleProofJson: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}merkle_proof_json'],
      )!,
      prevEntrySha512: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}prev_entry_sha512'],
      )!,
      entrySha512: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}entry_sha512'],
      )!,
      keystoreEcdsaSigBase64: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}keystore_ecdsa_sig_base64'],
      )!,
    );
  }

  @override
  $ItizuArrivalRecordsTableTable createAlias(String alias) {
    return $ItizuArrivalRecordsTableTable(attachedDatabase, alias);
  }
}

class ItizuArrivalRecordsTableData extends DataClass
    implements Insertable<ItizuArrivalRecordsTableData> {
  final String missionId;
  final int season;
  final int completionNumber;
  final String spotId;
  final String spotName;
  final String municipality;
  final String areaGroup;
  final double targetLat;
  final double targetLon;
  final int drawnAtUtcMs;
  final int arrivedAtUtcMs;
  final int monotonicDurationMs;
  final double? startLat;
  final double? startLon;
  final double startGeodesicDistanceM;
  final double plannedRouteDistanceM;
  final double plannedElevationGainM;
  final double actualEkfDistanceM;
  final double actualElevationGainM;
  final double avgSpeedKmh;
  final double maxSpeedKmh;
  final String bicycleProfile;
  final String arrivalNetworkMode;
  final double finalGeodesicDistanceM;
  final double finalWeightedAccuracyM;
  final int satellitesUsed;
  final int l5LockCount;
  final int qzssLockCount;
  final double meanBasebandCn0DbHz;
  final double spoofCheckScore;
  final int gnssStallRecoveries;
  final bool hasGpxTrack;
  final String skyplotJson;
  final String seasonCommitRoot;
  final String merkleProofJson;
  final String prevEntrySha512;
  final String entrySha512;
  final String keystoreEcdsaSigBase64;
  const ItizuArrivalRecordsTableData({
    required this.missionId,
    required this.season,
    required this.completionNumber,
    required this.spotId,
    required this.spotName,
    required this.municipality,
    required this.areaGroup,
    required this.targetLat,
    required this.targetLon,
    required this.drawnAtUtcMs,
    required this.arrivedAtUtcMs,
    required this.monotonicDurationMs,
    this.startLat,
    this.startLon,
    required this.startGeodesicDistanceM,
    required this.plannedRouteDistanceM,
    required this.plannedElevationGainM,
    required this.actualEkfDistanceM,
    required this.actualElevationGainM,
    required this.avgSpeedKmh,
    required this.maxSpeedKmh,
    required this.bicycleProfile,
    required this.arrivalNetworkMode,
    required this.finalGeodesicDistanceM,
    required this.finalWeightedAccuracyM,
    required this.satellitesUsed,
    required this.l5LockCount,
    required this.qzssLockCount,
    required this.meanBasebandCn0DbHz,
    required this.spoofCheckScore,
    required this.gnssStallRecoveries,
    required this.hasGpxTrack,
    required this.skyplotJson,
    required this.seasonCommitRoot,
    required this.merkleProofJson,
    required this.prevEntrySha512,
    required this.entrySha512,
    required this.keystoreEcdsaSigBase64,
  });
  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    map['mission_id'] = Variable<String>(missionId);
    map['season'] = Variable<int>(season);
    map['completion_number'] = Variable<int>(completionNumber);
    map['spot_id'] = Variable<String>(spotId);
    map['spot_name'] = Variable<String>(spotName);
    map['municipality'] = Variable<String>(municipality);
    map['area_group'] = Variable<String>(areaGroup);
    map['target_lat'] = Variable<double>(targetLat);
    map['target_lon'] = Variable<double>(targetLon);
    map['drawn_at_utc_ms'] = Variable<int>(drawnAtUtcMs);
    map['arrived_at_utc_ms'] = Variable<int>(arrivedAtUtcMs);
    map['monotonic_duration_ms'] = Variable<int>(monotonicDurationMs);
    if (!nullToAbsent || startLat != null) {
      map['start_lat'] = Variable<double>(startLat);
    }
    if (!nullToAbsent || startLon != null) {
      map['start_lon'] = Variable<double>(startLon);
    }
    map['start_geodesic_distance_m'] = Variable<double>(startGeodesicDistanceM);
    map['planned_route_distance_m'] = Variable<double>(plannedRouteDistanceM);
    map['planned_elevation_gain_m'] = Variable<double>(plannedElevationGainM);
    map['actual_ekf_distance_m'] = Variable<double>(actualEkfDistanceM);
    map['actual_elevation_gain_m'] = Variable<double>(actualElevationGainM);
    map['avg_speed_kmh'] = Variable<double>(avgSpeedKmh);
    map['max_speed_kmh'] = Variable<double>(maxSpeedKmh);
    map['bicycle_profile'] = Variable<String>(bicycleProfile);
    map['arrival_network_mode'] = Variable<String>(arrivalNetworkMode);
    map['final_geodesic_distance_m'] = Variable<double>(finalGeodesicDistanceM);
    map['final_weighted_accuracy_m'] = Variable<double>(finalWeightedAccuracyM);
    map['satellites_used'] = Variable<int>(satellitesUsed);
    map['l5_lock_count'] = Variable<int>(l5LockCount);
    map['qzss_lock_count'] = Variable<int>(qzssLockCount);
    map['mean_baseband_cn0_db_hz'] = Variable<double>(meanBasebandCn0DbHz);
    map['spoof_check_score'] = Variable<double>(spoofCheckScore);
    map['gnss_stall_recoveries'] = Variable<int>(gnssStallRecoveries);
    map['has_gpx_track'] = Variable<bool>(hasGpxTrack);
    map['skyplot_json'] = Variable<String>(skyplotJson);
    map['season_commit_root'] = Variable<String>(seasonCommitRoot);
    map['merkle_proof_json'] = Variable<String>(merkleProofJson);
    map['prev_entry_sha512'] = Variable<String>(prevEntrySha512);
    map['entry_sha512'] = Variable<String>(entrySha512);
    map['keystore_ecdsa_sig_base64'] = Variable<String>(keystoreEcdsaSigBase64);
    return map;
  }

  ItizuArrivalRecordsTableCompanion toCompanion(bool nullToAbsent) {
    return ItizuArrivalRecordsTableCompanion(
      missionId: Value(missionId),
      season: Value(season),
      completionNumber: Value(completionNumber),
      spotId: Value(spotId),
      spotName: Value(spotName),
      municipality: Value(municipality),
      areaGroup: Value(areaGroup),
      targetLat: Value(targetLat),
      targetLon: Value(targetLon),
      drawnAtUtcMs: Value(drawnAtUtcMs),
      arrivedAtUtcMs: Value(arrivedAtUtcMs),
      monotonicDurationMs: Value(monotonicDurationMs),
      startLat: startLat == null && nullToAbsent
          ? const Value.absent()
          : Value(startLat),
      startLon: startLon == null && nullToAbsent
          ? const Value.absent()
          : Value(startLon),
      startGeodesicDistanceM: Value(startGeodesicDistanceM),
      plannedRouteDistanceM: Value(plannedRouteDistanceM),
      plannedElevationGainM: Value(plannedElevationGainM),
      actualEkfDistanceM: Value(actualEkfDistanceM),
      actualElevationGainM: Value(actualElevationGainM),
      avgSpeedKmh: Value(avgSpeedKmh),
      maxSpeedKmh: Value(maxSpeedKmh),
      bicycleProfile: Value(bicycleProfile),
      arrivalNetworkMode: Value(arrivalNetworkMode),
      finalGeodesicDistanceM: Value(finalGeodesicDistanceM),
      finalWeightedAccuracyM: Value(finalWeightedAccuracyM),
      satellitesUsed: Value(satellitesUsed),
      l5LockCount: Value(l5LockCount),
      qzssLockCount: Value(qzssLockCount),
      meanBasebandCn0DbHz: Value(meanBasebandCn0DbHz),
      spoofCheckScore: Value(spoofCheckScore),
      gnssStallRecoveries: Value(gnssStallRecoveries),
      hasGpxTrack: Value(hasGpxTrack),
      skyplotJson: Value(skyplotJson),
      seasonCommitRoot: Value(seasonCommitRoot),
      merkleProofJson: Value(merkleProofJson),
      prevEntrySha512: Value(prevEntrySha512),
      entrySha512: Value(entrySha512),
      keystoreEcdsaSigBase64: Value(keystoreEcdsaSigBase64),
    );
  }

  factory ItizuArrivalRecordsTableData.fromJson(
    Map<String, dynamic> json, {
    ValueSerializer? serializer,
  }) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return ItizuArrivalRecordsTableData(
      missionId: serializer.fromJson<String>(json['missionId']),
      season: serializer.fromJson<int>(json['season']),
      completionNumber: serializer.fromJson<int>(json['completionNumber']),
      spotId: serializer.fromJson<String>(json['spotId']),
      spotName: serializer.fromJson<String>(json['spotName']),
      municipality: serializer.fromJson<String>(json['municipality']),
      areaGroup: serializer.fromJson<String>(json['areaGroup']),
      targetLat: serializer.fromJson<double>(json['targetLat']),
      targetLon: serializer.fromJson<double>(json['targetLon']),
      drawnAtUtcMs: serializer.fromJson<int>(json['drawnAtUtcMs']),
      arrivedAtUtcMs: serializer.fromJson<int>(json['arrivedAtUtcMs']),
      monotonicDurationMs: serializer.fromJson<int>(
        json['monotonicDurationMs'],
      ),
      startLat: serializer.fromJson<double?>(json['startLat']),
      startLon: serializer.fromJson<double?>(json['startLon']),
      startGeodesicDistanceM: serializer.fromJson<double>(
        json['startGeodesicDistanceM'],
      ),
      plannedRouteDistanceM: serializer.fromJson<double>(
        json['plannedRouteDistanceM'],
      ),
      plannedElevationGainM: serializer.fromJson<double>(
        json['plannedElevationGainM'],
      ),
      actualEkfDistanceM: serializer.fromJson<double>(
        json['actualEkfDistanceM'],
      ),
      actualElevationGainM: serializer.fromJson<double>(
        json['actualElevationGainM'],
      ),
      avgSpeedKmh: serializer.fromJson<double>(json['avgSpeedKmh']),
      maxSpeedKmh: serializer.fromJson<double>(json['maxSpeedKmh']),
      bicycleProfile: serializer.fromJson<String>(json['bicycleProfile']),
      arrivalNetworkMode: serializer.fromJson<String>(
        json['arrivalNetworkMode'],
      ),
      finalGeodesicDistanceM: serializer.fromJson<double>(
        json['finalGeodesicDistanceM'],
      ),
      finalWeightedAccuracyM: serializer.fromJson<double>(
        json['finalWeightedAccuracyM'],
      ),
      satellitesUsed: serializer.fromJson<int>(json['satellitesUsed']),
      l5LockCount: serializer.fromJson<int>(json['l5LockCount']),
      qzssLockCount: serializer.fromJson<int>(json['qzssLockCount']),
      meanBasebandCn0DbHz: serializer.fromJson<double>(
        json['meanBasebandCn0DbHz'],
      ),
      spoofCheckScore: serializer.fromJson<double>(json['spoofCheckScore']),
      gnssStallRecoveries: serializer.fromJson<int>(
        json['gnssStallRecoveries'],
      ),
      hasGpxTrack: serializer.fromJson<bool>(json['hasGpxTrack']),
      skyplotJson: serializer.fromJson<String>(json['skyplotJson']),
      seasonCommitRoot: serializer.fromJson<String>(json['seasonCommitRoot']),
      merkleProofJson: serializer.fromJson<String>(json['merkleProofJson']),
      prevEntrySha512: serializer.fromJson<String>(json['prevEntrySha512']),
      entrySha512: serializer.fromJson<String>(json['entrySha512']),
      keystoreEcdsaSigBase64: serializer.fromJson<String>(
        json['keystoreEcdsaSigBase64'],
      ),
    );
  }
  @override
  Map<String, dynamic> toJson({ValueSerializer? serializer}) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return <String, dynamic>{
      'missionId': serializer.toJson<String>(missionId),
      'season': serializer.toJson<int>(season),
      'completionNumber': serializer.toJson<int>(completionNumber),
      'spotId': serializer.toJson<String>(spotId),
      'spotName': serializer.toJson<String>(spotName),
      'municipality': serializer.toJson<String>(municipality),
      'areaGroup': serializer.toJson<String>(areaGroup),
      'targetLat': serializer.toJson<double>(targetLat),
      'targetLon': serializer.toJson<double>(targetLon),
      'drawnAtUtcMs': serializer.toJson<int>(drawnAtUtcMs),
      'arrivedAtUtcMs': serializer.toJson<int>(arrivedAtUtcMs),
      'monotonicDurationMs': serializer.toJson<int>(monotonicDurationMs),
      'startLat': serializer.toJson<double?>(startLat),
      'startLon': serializer.toJson<double?>(startLon),
      'startGeodesicDistanceM': serializer.toJson<double>(
        startGeodesicDistanceM,
      ),
      'plannedRouteDistanceM': serializer.toJson<double>(plannedRouteDistanceM),
      'plannedElevationGainM': serializer.toJson<double>(plannedElevationGainM),
      'actualEkfDistanceM': serializer.toJson<double>(actualEkfDistanceM),
      'actualElevationGainM': serializer.toJson<double>(actualElevationGainM),
      'avgSpeedKmh': serializer.toJson<double>(avgSpeedKmh),
      'maxSpeedKmh': serializer.toJson<double>(maxSpeedKmh),
      'bicycleProfile': serializer.toJson<String>(bicycleProfile),
      'arrivalNetworkMode': serializer.toJson<String>(arrivalNetworkMode),
      'finalGeodesicDistanceM': serializer.toJson<double>(
        finalGeodesicDistanceM,
      ),
      'finalWeightedAccuracyM': serializer.toJson<double>(
        finalWeightedAccuracyM,
      ),
      'satellitesUsed': serializer.toJson<int>(satellitesUsed),
      'l5LockCount': serializer.toJson<int>(l5LockCount),
      'qzssLockCount': serializer.toJson<int>(qzssLockCount),
      'meanBasebandCn0DbHz': serializer.toJson<double>(meanBasebandCn0DbHz),
      'spoofCheckScore': serializer.toJson<double>(spoofCheckScore),
      'gnssStallRecoveries': serializer.toJson<int>(gnssStallRecoveries),
      'hasGpxTrack': serializer.toJson<bool>(hasGpxTrack),
      'skyplotJson': serializer.toJson<String>(skyplotJson),
      'seasonCommitRoot': serializer.toJson<String>(seasonCommitRoot),
      'merkleProofJson': serializer.toJson<String>(merkleProofJson),
      'prevEntrySha512': serializer.toJson<String>(prevEntrySha512),
      'entrySha512': serializer.toJson<String>(entrySha512),
      'keystoreEcdsaSigBase64': serializer.toJson<String>(
        keystoreEcdsaSigBase64,
      ),
    };
  }

  ItizuArrivalRecordsTableData copyWith({
    String? missionId,
    int? season,
    int? completionNumber,
    String? spotId,
    String? spotName,
    String? municipality,
    String? areaGroup,
    double? targetLat,
    double? targetLon,
    int? drawnAtUtcMs,
    int? arrivedAtUtcMs,
    int? monotonicDurationMs,
    Value<double?> startLat = const Value.absent(),
    Value<double?> startLon = const Value.absent(),
    double? startGeodesicDistanceM,
    double? plannedRouteDistanceM,
    double? plannedElevationGainM,
    double? actualEkfDistanceM,
    double? actualElevationGainM,
    double? avgSpeedKmh,
    double? maxSpeedKmh,
    String? bicycleProfile,
    String? arrivalNetworkMode,
    double? finalGeodesicDistanceM,
    double? finalWeightedAccuracyM,
    int? satellitesUsed,
    int? l5LockCount,
    int? qzssLockCount,
    double? meanBasebandCn0DbHz,
    double? spoofCheckScore,
    int? gnssStallRecoveries,
    bool? hasGpxTrack,
    String? skyplotJson,
    String? seasonCommitRoot,
    String? merkleProofJson,
    String? prevEntrySha512,
    String? entrySha512,
    String? keystoreEcdsaSigBase64,
  }) => ItizuArrivalRecordsTableData(
    missionId: missionId ?? this.missionId,
    season: season ?? this.season,
    completionNumber: completionNumber ?? this.completionNumber,
    spotId: spotId ?? this.spotId,
    spotName: spotName ?? this.spotName,
    municipality: municipality ?? this.municipality,
    areaGroup: areaGroup ?? this.areaGroup,
    targetLat: targetLat ?? this.targetLat,
    targetLon: targetLon ?? this.targetLon,
    drawnAtUtcMs: drawnAtUtcMs ?? this.drawnAtUtcMs,
    arrivedAtUtcMs: arrivedAtUtcMs ?? this.arrivedAtUtcMs,
    monotonicDurationMs: monotonicDurationMs ?? this.monotonicDurationMs,
    startLat: startLat.present ? startLat.value : this.startLat,
    startLon: startLon.present ? startLon.value : this.startLon,
    startGeodesicDistanceM:
        startGeodesicDistanceM ?? this.startGeodesicDistanceM,
    plannedRouteDistanceM: plannedRouteDistanceM ?? this.plannedRouteDistanceM,
    plannedElevationGainM: plannedElevationGainM ?? this.plannedElevationGainM,
    actualEkfDistanceM: actualEkfDistanceM ?? this.actualEkfDistanceM,
    actualElevationGainM: actualElevationGainM ?? this.actualElevationGainM,
    avgSpeedKmh: avgSpeedKmh ?? this.avgSpeedKmh,
    maxSpeedKmh: maxSpeedKmh ?? this.maxSpeedKmh,
    bicycleProfile: bicycleProfile ?? this.bicycleProfile,
    arrivalNetworkMode: arrivalNetworkMode ?? this.arrivalNetworkMode,
    finalGeodesicDistanceM:
        finalGeodesicDistanceM ?? this.finalGeodesicDistanceM,
    finalWeightedAccuracyM:
        finalWeightedAccuracyM ?? this.finalWeightedAccuracyM,
    satellitesUsed: satellitesUsed ?? this.satellitesUsed,
    l5LockCount: l5LockCount ?? this.l5LockCount,
    qzssLockCount: qzssLockCount ?? this.qzssLockCount,
    meanBasebandCn0DbHz: meanBasebandCn0DbHz ?? this.meanBasebandCn0DbHz,
    spoofCheckScore: spoofCheckScore ?? this.spoofCheckScore,
    gnssStallRecoveries: gnssStallRecoveries ?? this.gnssStallRecoveries,
    hasGpxTrack: hasGpxTrack ?? this.hasGpxTrack,
    skyplotJson: skyplotJson ?? this.skyplotJson,
    seasonCommitRoot: seasonCommitRoot ?? this.seasonCommitRoot,
    merkleProofJson: merkleProofJson ?? this.merkleProofJson,
    prevEntrySha512: prevEntrySha512 ?? this.prevEntrySha512,
    entrySha512: entrySha512 ?? this.entrySha512,
    keystoreEcdsaSigBase64:
        keystoreEcdsaSigBase64 ?? this.keystoreEcdsaSigBase64,
  );
  ItizuArrivalRecordsTableData copyWithCompanion(
    ItizuArrivalRecordsTableCompanion data,
  ) {
    return ItizuArrivalRecordsTableData(
      missionId: data.missionId.present ? data.missionId.value : this.missionId,
      season: data.season.present ? data.season.value : this.season,
      completionNumber: data.completionNumber.present
          ? data.completionNumber.value
          : this.completionNumber,
      spotId: data.spotId.present ? data.spotId.value : this.spotId,
      spotName: data.spotName.present ? data.spotName.value : this.spotName,
      municipality: data.municipality.present
          ? data.municipality.value
          : this.municipality,
      areaGroup: data.areaGroup.present ? data.areaGroup.value : this.areaGroup,
      targetLat: data.targetLat.present ? data.targetLat.value : this.targetLat,
      targetLon: data.targetLon.present ? data.targetLon.value : this.targetLon,
      drawnAtUtcMs: data.drawnAtUtcMs.present
          ? data.drawnAtUtcMs.value
          : this.drawnAtUtcMs,
      arrivedAtUtcMs: data.arrivedAtUtcMs.present
          ? data.arrivedAtUtcMs.value
          : this.arrivedAtUtcMs,
      monotonicDurationMs: data.monotonicDurationMs.present
          ? data.monotonicDurationMs.value
          : this.monotonicDurationMs,
      startLat: data.startLat.present ? data.startLat.value : this.startLat,
      startLon: data.startLon.present ? data.startLon.value : this.startLon,
      startGeodesicDistanceM: data.startGeodesicDistanceM.present
          ? data.startGeodesicDistanceM.value
          : this.startGeodesicDistanceM,
      plannedRouteDistanceM: data.plannedRouteDistanceM.present
          ? data.plannedRouteDistanceM.value
          : this.plannedRouteDistanceM,
      plannedElevationGainM: data.plannedElevationGainM.present
          ? data.plannedElevationGainM.value
          : this.plannedElevationGainM,
      actualEkfDistanceM: data.actualEkfDistanceM.present
          ? data.actualEkfDistanceM.value
          : this.actualEkfDistanceM,
      actualElevationGainM: data.actualElevationGainM.present
          ? data.actualElevationGainM.value
          : this.actualElevationGainM,
      avgSpeedKmh: data.avgSpeedKmh.present
          ? data.avgSpeedKmh.value
          : this.avgSpeedKmh,
      maxSpeedKmh: data.maxSpeedKmh.present
          ? data.maxSpeedKmh.value
          : this.maxSpeedKmh,
      bicycleProfile: data.bicycleProfile.present
          ? data.bicycleProfile.value
          : this.bicycleProfile,
      arrivalNetworkMode: data.arrivalNetworkMode.present
          ? data.arrivalNetworkMode.value
          : this.arrivalNetworkMode,
      finalGeodesicDistanceM: data.finalGeodesicDistanceM.present
          ? data.finalGeodesicDistanceM.value
          : this.finalGeodesicDistanceM,
      finalWeightedAccuracyM: data.finalWeightedAccuracyM.present
          ? data.finalWeightedAccuracyM.value
          : this.finalWeightedAccuracyM,
      satellitesUsed: data.satellitesUsed.present
          ? data.satellitesUsed.value
          : this.satellitesUsed,
      l5LockCount: data.l5LockCount.present
          ? data.l5LockCount.value
          : this.l5LockCount,
      qzssLockCount: data.qzssLockCount.present
          ? data.qzssLockCount.value
          : this.qzssLockCount,
      meanBasebandCn0DbHz: data.meanBasebandCn0DbHz.present
          ? data.meanBasebandCn0DbHz.value
          : this.meanBasebandCn0DbHz,
      spoofCheckScore: data.spoofCheckScore.present
          ? data.spoofCheckScore.value
          : this.spoofCheckScore,
      gnssStallRecoveries: data.gnssStallRecoveries.present
          ? data.gnssStallRecoveries.value
          : this.gnssStallRecoveries,
      hasGpxTrack: data.hasGpxTrack.present
          ? data.hasGpxTrack.value
          : this.hasGpxTrack,
      skyplotJson: data.skyplotJson.present
          ? data.skyplotJson.value
          : this.skyplotJson,
      seasonCommitRoot: data.seasonCommitRoot.present
          ? data.seasonCommitRoot.value
          : this.seasonCommitRoot,
      merkleProofJson: data.merkleProofJson.present
          ? data.merkleProofJson.value
          : this.merkleProofJson,
      prevEntrySha512: data.prevEntrySha512.present
          ? data.prevEntrySha512.value
          : this.prevEntrySha512,
      entrySha512: data.entrySha512.present
          ? data.entrySha512.value
          : this.entrySha512,
      keystoreEcdsaSigBase64: data.keystoreEcdsaSigBase64.present
          ? data.keystoreEcdsaSigBase64.value
          : this.keystoreEcdsaSigBase64,
    );
  }

  @override
  String toString() {
    return (StringBuffer('ItizuArrivalRecordsTableData(')
          ..write('missionId: $missionId, ')
          ..write('season: $season, ')
          ..write('completionNumber: $completionNumber, ')
          ..write('spotId: $spotId, ')
          ..write('spotName: $spotName, ')
          ..write('municipality: $municipality, ')
          ..write('areaGroup: $areaGroup, ')
          ..write('targetLat: $targetLat, ')
          ..write('targetLon: $targetLon, ')
          ..write('drawnAtUtcMs: $drawnAtUtcMs, ')
          ..write('arrivedAtUtcMs: $arrivedAtUtcMs, ')
          ..write('monotonicDurationMs: $monotonicDurationMs, ')
          ..write('startLat: $startLat, ')
          ..write('startLon: $startLon, ')
          ..write('startGeodesicDistanceM: $startGeodesicDistanceM, ')
          ..write('plannedRouteDistanceM: $plannedRouteDistanceM, ')
          ..write('plannedElevationGainM: $plannedElevationGainM, ')
          ..write('actualEkfDistanceM: $actualEkfDistanceM, ')
          ..write('actualElevationGainM: $actualElevationGainM, ')
          ..write('avgSpeedKmh: $avgSpeedKmh, ')
          ..write('maxSpeedKmh: $maxSpeedKmh, ')
          ..write('bicycleProfile: $bicycleProfile, ')
          ..write('arrivalNetworkMode: $arrivalNetworkMode, ')
          ..write('finalGeodesicDistanceM: $finalGeodesicDistanceM, ')
          ..write('finalWeightedAccuracyM: $finalWeightedAccuracyM, ')
          ..write('satellitesUsed: $satellitesUsed, ')
          ..write('l5LockCount: $l5LockCount, ')
          ..write('qzssLockCount: $qzssLockCount, ')
          ..write('meanBasebandCn0DbHz: $meanBasebandCn0DbHz, ')
          ..write('spoofCheckScore: $spoofCheckScore, ')
          ..write('gnssStallRecoveries: $gnssStallRecoveries, ')
          ..write('hasGpxTrack: $hasGpxTrack, ')
          ..write('skyplotJson: $skyplotJson, ')
          ..write('seasonCommitRoot: $seasonCommitRoot, ')
          ..write('merkleProofJson: $merkleProofJson, ')
          ..write('prevEntrySha512: $prevEntrySha512, ')
          ..write('entrySha512: $entrySha512, ')
          ..write('keystoreEcdsaSigBase64: $keystoreEcdsaSigBase64')
          ..write(')'))
        .toString();
  }

  @override
  int get hashCode => Object.hashAll([
    missionId,
    season,
    completionNumber,
    spotId,
    spotName,
    municipality,
    areaGroup,
    targetLat,
    targetLon,
    drawnAtUtcMs,
    arrivedAtUtcMs,
    monotonicDurationMs,
    startLat,
    startLon,
    startGeodesicDistanceM,
    plannedRouteDistanceM,
    plannedElevationGainM,
    actualEkfDistanceM,
    actualElevationGainM,
    avgSpeedKmh,
    maxSpeedKmh,
    bicycleProfile,
    arrivalNetworkMode,
    finalGeodesicDistanceM,
    finalWeightedAccuracyM,
    satellitesUsed,
    l5LockCount,
    qzssLockCount,
    meanBasebandCn0DbHz,
    spoofCheckScore,
    gnssStallRecoveries,
    hasGpxTrack,
    skyplotJson,
    seasonCommitRoot,
    merkleProofJson,
    prevEntrySha512,
    entrySha512,
    keystoreEcdsaSigBase64,
  ]);
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is ItizuArrivalRecordsTableData &&
          other.missionId == this.missionId &&
          other.season == this.season &&
          other.completionNumber == this.completionNumber &&
          other.spotId == this.spotId &&
          other.spotName == this.spotName &&
          other.municipality == this.municipality &&
          other.areaGroup == this.areaGroup &&
          other.targetLat == this.targetLat &&
          other.targetLon == this.targetLon &&
          other.drawnAtUtcMs == this.drawnAtUtcMs &&
          other.arrivedAtUtcMs == this.arrivedAtUtcMs &&
          other.monotonicDurationMs == this.monotonicDurationMs &&
          other.startLat == this.startLat &&
          other.startLon == this.startLon &&
          other.startGeodesicDistanceM == this.startGeodesicDistanceM &&
          other.plannedRouteDistanceM == this.plannedRouteDistanceM &&
          other.plannedElevationGainM == this.plannedElevationGainM &&
          other.actualEkfDistanceM == this.actualEkfDistanceM &&
          other.actualElevationGainM == this.actualElevationGainM &&
          other.avgSpeedKmh == this.avgSpeedKmh &&
          other.maxSpeedKmh == this.maxSpeedKmh &&
          other.bicycleProfile == this.bicycleProfile &&
          other.arrivalNetworkMode == this.arrivalNetworkMode &&
          other.finalGeodesicDistanceM == this.finalGeodesicDistanceM &&
          other.finalWeightedAccuracyM == this.finalWeightedAccuracyM &&
          other.satellitesUsed == this.satellitesUsed &&
          other.l5LockCount == this.l5LockCount &&
          other.qzssLockCount == this.qzssLockCount &&
          other.meanBasebandCn0DbHz == this.meanBasebandCn0DbHz &&
          other.spoofCheckScore == this.spoofCheckScore &&
          other.gnssStallRecoveries == this.gnssStallRecoveries &&
          other.hasGpxTrack == this.hasGpxTrack &&
          other.skyplotJson == this.skyplotJson &&
          other.seasonCommitRoot == this.seasonCommitRoot &&
          other.merkleProofJson == this.merkleProofJson &&
          other.prevEntrySha512 == this.prevEntrySha512 &&
          other.entrySha512 == this.entrySha512 &&
          other.keystoreEcdsaSigBase64 == this.keystoreEcdsaSigBase64);
}

class ItizuArrivalRecordsTableCompanion
    extends UpdateCompanion<ItizuArrivalRecordsTableData> {
  final Value<String> missionId;
  final Value<int> season;
  final Value<int> completionNumber;
  final Value<String> spotId;
  final Value<String> spotName;
  final Value<String> municipality;
  final Value<String> areaGroup;
  final Value<double> targetLat;
  final Value<double> targetLon;
  final Value<int> drawnAtUtcMs;
  final Value<int> arrivedAtUtcMs;
  final Value<int> monotonicDurationMs;
  final Value<double?> startLat;
  final Value<double?> startLon;
  final Value<double> startGeodesicDistanceM;
  final Value<double> plannedRouteDistanceM;
  final Value<double> plannedElevationGainM;
  final Value<double> actualEkfDistanceM;
  final Value<double> actualElevationGainM;
  final Value<double> avgSpeedKmh;
  final Value<double> maxSpeedKmh;
  final Value<String> bicycleProfile;
  final Value<String> arrivalNetworkMode;
  final Value<double> finalGeodesicDistanceM;
  final Value<double> finalWeightedAccuracyM;
  final Value<int> satellitesUsed;
  final Value<int> l5LockCount;
  final Value<int> qzssLockCount;
  final Value<double> meanBasebandCn0DbHz;
  final Value<double> spoofCheckScore;
  final Value<int> gnssStallRecoveries;
  final Value<bool> hasGpxTrack;
  final Value<String> skyplotJson;
  final Value<String> seasonCommitRoot;
  final Value<String> merkleProofJson;
  final Value<String> prevEntrySha512;
  final Value<String> entrySha512;
  final Value<String> keystoreEcdsaSigBase64;
  final Value<int> rowid;
  const ItizuArrivalRecordsTableCompanion({
    this.missionId = const Value.absent(),
    this.season = const Value.absent(),
    this.completionNumber = const Value.absent(),
    this.spotId = const Value.absent(),
    this.spotName = const Value.absent(),
    this.municipality = const Value.absent(),
    this.areaGroup = const Value.absent(),
    this.targetLat = const Value.absent(),
    this.targetLon = const Value.absent(),
    this.drawnAtUtcMs = const Value.absent(),
    this.arrivedAtUtcMs = const Value.absent(),
    this.monotonicDurationMs = const Value.absent(),
    this.startLat = const Value.absent(),
    this.startLon = const Value.absent(),
    this.startGeodesicDistanceM = const Value.absent(),
    this.plannedRouteDistanceM = const Value.absent(),
    this.plannedElevationGainM = const Value.absent(),
    this.actualEkfDistanceM = const Value.absent(),
    this.actualElevationGainM = const Value.absent(),
    this.avgSpeedKmh = const Value.absent(),
    this.maxSpeedKmh = const Value.absent(),
    this.bicycleProfile = const Value.absent(),
    this.arrivalNetworkMode = const Value.absent(),
    this.finalGeodesicDistanceM = const Value.absent(),
    this.finalWeightedAccuracyM = const Value.absent(),
    this.satellitesUsed = const Value.absent(),
    this.l5LockCount = const Value.absent(),
    this.qzssLockCount = const Value.absent(),
    this.meanBasebandCn0DbHz = const Value.absent(),
    this.spoofCheckScore = const Value.absent(),
    this.gnssStallRecoveries = const Value.absent(),
    this.hasGpxTrack = const Value.absent(),
    this.skyplotJson = const Value.absent(),
    this.seasonCommitRoot = const Value.absent(),
    this.merkleProofJson = const Value.absent(),
    this.prevEntrySha512 = const Value.absent(),
    this.entrySha512 = const Value.absent(),
    this.keystoreEcdsaSigBase64 = const Value.absent(),
    this.rowid = const Value.absent(),
  });
  ItizuArrivalRecordsTableCompanion.insert({
    required String missionId,
    required int season,
    required int completionNumber,
    required String spotId,
    required String spotName,
    required String municipality,
    required String areaGroup,
    required double targetLat,
    required double targetLon,
    required int drawnAtUtcMs,
    required int arrivedAtUtcMs,
    required int monotonicDurationMs,
    this.startLat = const Value.absent(),
    this.startLon = const Value.absent(),
    required double startGeodesicDistanceM,
    required double plannedRouteDistanceM,
    required double plannedElevationGainM,
    required double actualEkfDistanceM,
    required double actualElevationGainM,
    required double avgSpeedKmh,
    required double maxSpeedKmh,
    required String bicycleProfile,
    required String arrivalNetworkMode,
    required double finalGeodesicDistanceM,
    required double finalWeightedAccuracyM,
    required int satellitesUsed,
    required int l5LockCount,
    required int qzssLockCount,
    required double meanBasebandCn0DbHz,
    required double spoofCheckScore,
    required int gnssStallRecoveries,
    this.hasGpxTrack = const Value.absent(),
    this.skyplotJson = const Value.absent(),
    this.seasonCommitRoot = const Value.absent(),
    this.merkleProofJson = const Value.absent(),
    required String prevEntrySha512,
    required String entrySha512,
    required String keystoreEcdsaSigBase64,
    this.rowid = const Value.absent(),
  }) : missionId = Value(missionId),
       season = Value(season),
       completionNumber = Value(completionNumber),
       spotId = Value(spotId),
       spotName = Value(spotName),
       municipality = Value(municipality),
       areaGroup = Value(areaGroup),
       targetLat = Value(targetLat),
       targetLon = Value(targetLon),
       drawnAtUtcMs = Value(drawnAtUtcMs),
       arrivedAtUtcMs = Value(arrivedAtUtcMs),
       monotonicDurationMs = Value(monotonicDurationMs),
       startGeodesicDistanceM = Value(startGeodesicDistanceM),
       plannedRouteDistanceM = Value(plannedRouteDistanceM),
       plannedElevationGainM = Value(plannedElevationGainM),
       actualEkfDistanceM = Value(actualEkfDistanceM),
       actualElevationGainM = Value(actualElevationGainM),
       avgSpeedKmh = Value(avgSpeedKmh),
       maxSpeedKmh = Value(maxSpeedKmh),
       bicycleProfile = Value(bicycleProfile),
       arrivalNetworkMode = Value(arrivalNetworkMode),
       finalGeodesicDistanceM = Value(finalGeodesicDistanceM),
       finalWeightedAccuracyM = Value(finalWeightedAccuracyM),
       satellitesUsed = Value(satellitesUsed),
       l5LockCount = Value(l5LockCount),
       qzssLockCount = Value(qzssLockCount),
       meanBasebandCn0DbHz = Value(meanBasebandCn0DbHz),
       spoofCheckScore = Value(spoofCheckScore),
       gnssStallRecoveries = Value(gnssStallRecoveries),
       prevEntrySha512 = Value(prevEntrySha512),
       entrySha512 = Value(entrySha512),
       keystoreEcdsaSigBase64 = Value(keystoreEcdsaSigBase64);
  static Insertable<ItizuArrivalRecordsTableData> custom({
    Expression<String>? missionId,
    Expression<int>? season,
    Expression<int>? completionNumber,
    Expression<String>? spotId,
    Expression<String>? spotName,
    Expression<String>? municipality,
    Expression<String>? areaGroup,
    Expression<double>? targetLat,
    Expression<double>? targetLon,
    Expression<int>? drawnAtUtcMs,
    Expression<int>? arrivedAtUtcMs,
    Expression<int>? monotonicDurationMs,
    Expression<double>? startLat,
    Expression<double>? startLon,
    Expression<double>? startGeodesicDistanceM,
    Expression<double>? plannedRouteDistanceM,
    Expression<double>? plannedElevationGainM,
    Expression<double>? actualEkfDistanceM,
    Expression<double>? actualElevationGainM,
    Expression<double>? avgSpeedKmh,
    Expression<double>? maxSpeedKmh,
    Expression<String>? bicycleProfile,
    Expression<String>? arrivalNetworkMode,
    Expression<double>? finalGeodesicDistanceM,
    Expression<double>? finalWeightedAccuracyM,
    Expression<int>? satellitesUsed,
    Expression<int>? l5LockCount,
    Expression<int>? qzssLockCount,
    Expression<double>? meanBasebandCn0DbHz,
    Expression<double>? spoofCheckScore,
    Expression<int>? gnssStallRecoveries,
    Expression<bool>? hasGpxTrack,
    Expression<String>? skyplotJson,
    Expression<String>? seasonCommitRoot,
    Expression<String>? merkleProofJson,
    Expression<String>? prevEntrySha512,
    Expression<String>? entrySha512,
    Expression<String>? keystoreEcdsaSigBase64,
    Expression<int>? rowid,
  }) {
    return RawValuesInsertable({
      if (missionId != null) 'mission_id': missionId,
      if (season != null) 'season': season,
      if (completionNumber != null) 'completion_number': completionNumber,
      if (spotId != null) 'spot_id': spotId,
      if (spotName != null) 'spot_name': spotName,
      if (municipality != null) 'municipality': municipality,
      if (areaGroup != null) 'area_group': areaGroup,
      if (targetLat != null) 'target_lat': targetLat,
      if (targetLon != null) 'target_lon': targetLon,
      if (drawnAtUtcMs != null) 'drawn_at_utc_ms': drawnAtUtcMs,
      if (arrivedAtUtcMs != null) 'arrived_at_utc_ms': arrivedAtUtcMs,
      if (monotonicDurationMs != null)
        'monotonic_duration_ms': monotonicDurationMs,
      if (startLat != null) 'start_lat': startLat,
      if (startLon != null) 'start_lon': startLon,
      if (startGeodesicDistanceM != null)
        'start_geodesic_distance_m': startGeodesicDistanceM,
      if (plannedRouteDistanceM != null)
        'planned_route_distance_m': plannedRouteDistanceM,
      if (plannedElevationGainM != null)
        'planned_elevation_gain_m': plannedElevationGainM,
      if (actualEkfDistanceM != null)
        'actual_ekf_distance_m': actualEkfDistanceM,
      if (actualElevationGainM != null)
        'actual_elevation_gain_m': actualElevationGainM,
      if (avgSpeedKmh != null) 'avg_speed_kmh': avgSpeedKmh,
      if (maxSpeedKmh != null) 'max_speed_kmh': maxSpeedKmh,
      if (bicycleProfile != null) 'bicycle_profile': bicycleProfile,
      if (arrivalNetworkMode != null)
        'arrival_network_mode': arrivalNetworkMode,
      if (finalGeodesicDistanceM != null)
        'final_geodesic_distance_m': finalGeodesicDistanceM,
      if (finalWeightedAccuracyM != null)
        'final_weighted_accuracy_m': finalWeightedAccuracyM,
      if (satellitesUsed != null) 'satellites_used': satellitesUsed,
      if (l5LockCount != null) 'l5_lock_count': l5LockCount,
      if (qzssLockCount != null) 'qzss_lock_count': qzssLockCount,
      if (meanBasebandCn0DbHz != null)
        'mean_baseband_cn0_db_hz': meanBasebandCn0DbHz,
      if (spoofCheckScore != null) 'spoof_check_score': spoofCheckScore,
      if (gnssStallRecoveries != null)
        'gnss_stall_recoveries': gnssStallRecoveries,
      if (hasGpxTrack != null) 'has_gpx_track': hasGpxTrack,
      if (skyplotJson != null) 'skyplot_json': skyplotJson,
      if (seasonCommitRoot != null) 'season_commit_root': seasonCommitRoot,
      if (merkleProofJson != null) 'merkle_proof_json': merkleProofJson,
      if (prevEntrySha512 != null) 'prev_entry_sha512': prevEntrySha512,
      if (entrySha512 != null) 'entry_sha512': entrySha512,
      if (keystoreEcdsaSigBase64 != null)
        'keystore_ecdsa_sig_base64': keystoreEcdsaSigBase64,
      if (rowid != null) 'rowid': rowid,
    });
  }

  ItizuArrivalRecordsTableCompanion copyWith({
    Value<String>? missionId,
    Value<int>? season,
    Value<int>? completionNumber,
    Value<String>? spotId,
    Value<String>? spotName,
    Value<String>? municipality,
    Value<String>? areaGroup,
    Value<double>? targetLat,
    Value<double>? targetLon,
    Value<int>? drawnAtUtcMs,
    Value<int>? arrivedAtUtcMs,
    Value<int>? monotonicDurationMs,
    Value<double?>? startLat,
    Value<double?>? startLon,
    Value<double>? startGeodesicDistanceM,
    Value<double>? plannedRouteDistanceM,
    Value<double>? plannedElevationGainM,
    Value<double>? actualEkfDistanceM,
    Value<double>? actualElevationGainM,
    Value<double>? avgSpeedKmh,
    Value<double>? maxSpeedKmh,
    Value<String>? bicycleProfile,
    Value<String>? arrivalNetworkMode,
    Value<double>? finalGeodesicDistanceM,
    Value<double>? finalWeightedAccuracyM,
    Value<int>? satellitesUsed,
    Value<int>? l5LockCount,
    Value<int>? qzssLockCount,
    Value<double>? meanBasebandCn0DbHz,
    Value<double>? spoofCheckScore,
    Value<int>? gnssStallRecoveries,
    Value<bool>? hasGpxTrack,
    Value<String>? skyplotJson,
    Value<String>? seasonCommitRoot,
    Value<String>? merkleProofJson,
    Value<String>? prevEntrySha512,
    Value<String>? entrySha512,
    Value<String>? keystoreEcdsaSigBase64,
    Value<int>? rowid,
  }) {
    return ItizuArrivalRecordsTableCompanion(
      missionId: missionId ?? this.missionId,
      season: season ?? this.season,
      completionNumber: completionNumber ?? this.completionNumber,
      spotId: spotId ?? this.spotId,
      spotName: spotName ?? this.spotName,
      municipality: municipality ?? this.municipality,
      areaGroup: areaGroup ?? this.areaGroup,
      targetLat: targetLat ?? this.targetLat,
      targetLon: targetLon ?? this.targetLon,
      drawnAtUtcMs: drawnAtUtcMs ?? this.drawnAtUtcMs,
      arrivedAtUtcMs: arrivedAtUtcMs ?? this.arrivedAtUtcMs,
      monotonicDurationMs: monotonicDurationMs ?? this.monotonicDurationMs,
      startLat: startLat ?? this.startLat,
      startLon: startLon ?? this.startLon,
      startGeodesicDistanceM:
          startGeodesicDistanceM ?? this.startGeodesicDistanceM,
      plannedRouteDistanceM:
          plannedRouteDistanceM ?? this.plannedRouteDistanceM,
      plannedElevationGainM:
          plannedElevationGainM ?? this.plannedElevationGainM,
      actualEkfDistanceM: actualEkfDistanceM ?? this.actualEkfDistanceM,
      actualElevationGainM: actualElevationGainM ?? this.actualElevationGainM,
      avgSpeedKmh: avgSpeedKmh ?? this.avgSpeedKmh,
      maxSpeedKmh: maxSpeedKmh ?? this.maxSpeedKmh,
      bicycleProfile: bicycleProfile ?? this.bicycleProfile,
      arrivalNetworkMode: arrivalNetworkMode ?? this.arrivalNetworkMode,
      finalGeodesicDistanceM:
          finalGeodesicDistanceM ?? this.finalGeodesicDistanceM,
      finalWeightedAccuracyM:
          finalWeightedAccuracyM ?? this.finalWeightedAccuracyM,
      satellitesUsed: satellitesUsed ?? this.satellitesUsed,
      l5LockCount: l5LockCount ?? this.l5LockCount,
      qzssLockCount: qzssLockCount ?? this.qzssLockCount,
      meanBasebandCn0DbHz: meanBasebandCn0DbHz ?? this.meanBasebandCn0DbHz,
      spoofCheckScore: spoofCheckScore ?? this.spoofCheckScore,
      gnssStallRecoveries: gnssStallRecoveries ?? this.gnssStallRecoveries,
      hasGpxTrack: hasGpxTrack ?? this.hasGpxTrack,
      skyplotJson: skyplotJson ?? this.skyplotJson,
      seasonCommitRoot: seasonCommitRoot ?? this.seasonCommitRoot,
      merkleProofJson: merkleProofJson ?? this.merkleProofJson,
      prevEntrySha512: prevEntrySha512 ?? this.prevEntrySha512,
      entrySha512: entrySha512 ?? this.entrySha512,
      keystoreEcdsaSigBase64:
          keystoreEcdsaSigBase64 ?? this.keystoreEcdsaSigBase64,
      rowid: rowid ?? this.rowid,
    );
  }

  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    if (missionId.present) {
      map['mission_id'] = Variable<String>(missionId.value);
    }
    if (season.present) {
      map['season'] = Variable<int>(season.value);
    }
    if (completionNumber.present) {
      map['completion_number'] = Variable<int>(completionNumber.value);
    }
    if (spotId.present) {
      map['spot_id'] = Variable<String>(spotId.value);
    }
    if (spotName.present) {
      map['spot_name'] = Variable<String>(spotName.value);
    }
    if (municipality.present) {
      map['municipality'] = Variable<String>(municipality.value);
    }
    if (areaGroup.present) {
      map['area_group'] = Variable<String>(areaGroup.value);
    }
    if (targetLat.present) {
      map['target_lat'] = Variable<double>(targetLat.value);
    }
    if (targetLon.present) {
      map['target_lon'] = Variable<double>(targetLon.value);
    }
    if (drawnAtUtcMs.present) {
      map['drawn_at_utc_ms'] = Variable<int>(drawnAtUtcMs.value);
    }
    if (arrivedAtUtcMs.present) {
      map['arrived_at_utc_ms'] = Variable<int>(arrivedAtUtcMs.value);
    }
    if (monotonicDurationMs.present) {
      map['monotonic_duration_ms'] = Variable<int>(monotonicDurationMs.value);
    }
    if (startLat.present) {
      map['start_lat'] = Variable<double>(startLat.value);
    }
    if (startLon.present) {
      map['start_lon'] = Variable<double>(startLon.value);
    }
    if (startGeodesicDistanceM.present) {
      map['start_geodesic_distance_m'] = Variable<double>(
        startGeodesicDistanceM.value,
      );
    }
    if (plannedRouteDistanceM.present) {
      map['planned_route_distance_m'] = Variable<double>(
        plannedRouteDistanceM.value,
      );
    }
    if (plannedElevationGainM.present) {
      map['planned_elevation_gain_m'] = Variable<double>(
        plannedElevationGainM.value,
      );
    }
    if (actualEkfDistanceM.present) {
      map['actual_ekf_distance_m'] = Variable<double>(actualEkfDistanceM.value);
    }
    if (actualElevationGainM.present) {
      map['actual_elevation_gain_m'] = Variable<double>(
        actualElevationGainM.value,
      );
    }
    if (avgSpeedKmh.present) {
      map['avg_speed_kmh'] = Variable<double>(avgSpeedKmh.value);
    }
    if (maxSpeedKmh.present) {
      map['max_speed_kmh'] = Variable<double>(maxSpeedKmh.value);
    }
    if (bicycleProfile.present) {
      map['bicycle_profile'] = Variable<String>(bicycleProfile.value);
    }
    if (arrivalNetworkMode.present) {
      map['arrival_network_mode'] = Variable<String>(arrivalNetworkMode.value);
    }
    if (finalGeodesicDistanceM.present) {
      map['final_geodesic_distance_m'] = Variable<double>(
        finalGeodesicDistanceM.value,
      );
    }
    if (finalWeightedAccuracyM.present) {
      map['final_weighted_accuracy_m'] = Variable<double>(
        finalWeightedAccuracyM.value,
      );
    }
    if (satellitesUsed.present) {
      map['satellites_used'] = Variable<int>(satellitesUsed.value);
    }
    if (l5LockCount.present) {
      map['l5_lock_count'] = Variable<int>(l5LockCount.value);
    }
    if (qzssLockCount.present) {
      map['qzss_lock_count'] = Variable<int>(qzssLockCount.value);
    }
    if (meanBasebandCn0DbHz.present) {
      map['mean_baseband_cn0_db_hz'] = Variable<double>(
        meanBasebandCn0DbHz.value,
      );
    }
    if (spoofCheckScore.present) {
      map['spoof_check_score'] = Variable<double>(spoofCheckScore.value);
    }
    if (gnssStallRecoveries.present) {
      map['gnss_stall_recoveries'] = Variable<int>(gnssStallRecoveries.value);
    }
    if (hasGpxTrack.present) {
      map['has_gpx_track'] = Variable<bool>(hasGpxTrack.value);
    }
    if (skyplotJson.present) {
      map['skyplot_json'] = Variable<String>(skyplotJson.value);
    }
    if (seasonCommitRoot.present) {
      map['season_commit_root'] = Variable<String>(seasonCommitRoot.value);
    }
    if (merkleProofJson.present) {
      map['merkle_proof_json'] = Variable<String>(merkleProofJson.value);
    }
    if (prevEntrySha512.present) {
      map['prev_entry_sha512'] = Variable<String>(prevEntrySha512.value);
    }
    if (entrySha512.present) {
      map['entry_sha512'] = Variable<String>(entrySha512.value);
    }
    if (keystoreEcdsaSigBase64.present) {
      map['keystore_ecdsa_sig_base64'] = Variable<String>(
        keystoreEcdsaSigBase64.value,
      );
    }
    if (rowid.present) {
      map['rowid'] = Variable<int>(rowid.value);
    }
    return map;
  }

  @override
  String toString() {
    return (StringBuffer('ItizuArrivalRecordsTableCompanion(')
          ..write('missionId: $missionId, ')
          ..write('season: $season, ')
          ..write('completionNumber: $completionNumber, ')
          ..write('spotId: $spotId, ')
          ..write('spotName: $spotName, ')
          ..write('municipality: $municipality, ')
          ..write('areaGroup: $areaGroup, ')
          ..write('targetLat: $targetLat, ')
          ..write('targetLon: $targetLon, ')
          ..write('drawnAtUtcMs: $drawnAtUtcMs, ')
          ..write('arrivedAtUtcMs: $arrivedAtUtcMs, ')
          ..write('monotonicDurationMs: $monotonicDurationMs, ')
          ..write('startLat: $startLat, ')
          ..write('startLon: $startLon, ')
          ..write('startGeodesicDistanceM: $startGeodesicDistanceM, ')
          ..write('plannedRouteDistanceM: $plannedRouteDistanceM, ')
          ..write('plannedElevationGainM: $plannedElevationGainM, ')
          ..write('actualEkfDistanceM: $actualEkfDistanceM, ')
          ..write('actualElevationGainM: $actualElevationGainM, ')
          ..write('avgSpeedKmh: $avgSpeedKmh, ')
          ..write('maxSpeedKmh: $maxSpeedKmh, ')
          ..write('bicycleProfile: $bicycleProfile, ')
          ..write('arrivalNetworkMode: $arrivalNetworkMode, ')
          ..write('finalGeodesicDistanceM: $finalGeodesicDistanceM, ')
          ..write('finalWeightedAccuracyM: $finalWeightedAccuracyM, ')
          ..write('satellitesUsed: $satellitesUsed, ')
          ..write('l5LockCount: $l5LockCount, ')
          ..write('qzssLockCount: $qzssLockCount, ')
          ..write('meanBasebandCn0DbHz: $meanBasebandCn0DbHz, ')
          ..write('spoofCheckScore: $spoofCheckScore, ')
          ..write('gnssStallRecoveries: $gnssStallRecoveries, ')
          ..write('hasGpxTrack: $hasGpxTrack, ')
          ..write('skyplotJson: $skyplotJson, ')
          ..write('seasonCommitRoot: $seasonCommitRoot, ')
          ..write('merkleProofJson: $merkleProofJson, ')
          ..write('prevEntrySha512: $prevEntrySha512, ')
          ..write('entrySha512: $entrySha512, ')
          ..write('keystoreEcdsaSigBase64: $keystoreEcdsaSigBase64, ')
          ..write('rowid: $rowid')
          ..write(')'))
        .toString();
  }
}

class $ItizuTrackPointsTableTable extends ItizuTrackPointsTable
    with TableInfo<$ItizuTrackPointsTableTable, ItizuTrackPointsTableData> {
  @override
  final GeneratedDatabase attachedDatabase;
  final String? _alias;
  $ItizuTrackPointsTableTable(this.attachedDatabase, [this._alias]);
  static const VerificationMeta _missionIdMeta = const VerificationMeta(
    'missionId',
  );
  @override
  late final GeneratedColumn<String> missionId = GeneratedColumn<String>(
    'mission_id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _seqMeta = const VerificationMeta('seq');
  @override
  late final GeneratedColumn<int> seq = GeneratedColumn<int>(
    'seq',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _timestampUtcMsMeta = const VerificationMeta(
    'timestampUtcMs',
  );
  @override
  late final GeneratedColumn<int> timestampUtcMs = GeneratedColumn<int>(
    'timestamp_utc_ms',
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
  static const VerificationMeta _latMeta = const VerificationMeta('lat');
  @override
  late final GeneratedColumn<double> lat = GeneratedColumn<double>(
    'lat',
    aliasedName,
    false,
    type: DriftSqlType.double,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _lonMeta = const VerificationMeta('lon');
  @override
  late final GeneratedColumn<double> lon = GeneratedColumn<double>(
    'lon',
    aliasedName,
    false,
    type: DriftSqlType.double,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _elevationMMeta = const VerificationMeta(
    'elevationM',
  );
  @override
  late final GeneratedColumn<double> elevationM = GeneratedColumn<double>(
    'elevation_m',
    aliasedName,
    false,
    type: DriftSqlType.double,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _speedMpsMeta = const VerificationMeta(
    'speedMps',
  );
  @override
  late final GeneratedColumn<double> speedMps = GeneratedColumn<double>(
    'speed_mps',
    aliasedName,
    false,
    type: DriftSqlType.double,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _accuracyMMeta = const VerificationMeta(
    'accuracyM',
  );
  @override
  late final GeneratedColumn<double> accuracyM = GeneratedColumn<double>(
    'accuracy_m',
    aliasedName,
    false,
    type: DriftSqlType.double,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _isOfflineGnssMeta = const VerificationMeta(
    'isOfflineGnss',
  );
  @override
  late final GeneratedColumn<bool> isOfflineGnss = GeneratedColumn<bool>(
    'is_offline_gnss',
    aliasedName,
    false,
    type: DriftSqlType.bool,
    requiredDuringInsert: true,
    defaultConstraints: GeneratedColumn.constraintIsAlways(
      'CHECK ("is_offline_gnss" IN (0, 1))',
    ),
  );
  static const VerificationMeta _cumulativeDistanceMMeta =
      const VerificationMeta('cumulativeDistanceM');
  @override
  late final GeneratedColumn<double> cumulativeDistanceM =
      GeneratedColumn<double>(
        'cumulative_distance_m',
        aliasedName,
        false,
        type: DriftSqlType.double,
        requiredDuringInsert: true,
      );
  @override
  List<GeneratedColumn> get $columns => [
    missionId,
    seq,
    timestampUtcMs,
    elapsedMs,
    lat,
    lon,
    elevationM,
    speedMps,
    accuracyM,
    isOfflineGnss,
    cumulativeDistanceM,
  ];
  @override
  String get aliasedName => _alias ?? actualTableName;
  @override
  String get actualTableName => $name;
  static const String $name = 'itizu_track_points';
  @override
  VerificationContext validateIntegrity(
    Insertable<ItizuTrackPointsTableData> instance, {
    bool isInserting = false,
  }) {
    final context = VerificationContext();
    final data = instance.toColumns(true);
    if (data.containsKey('mission_id')) {
      context.handle(
        _missionIdMeta,
        missionId.isAcceptableOrUnknown(data['mission_id']!, _missionIdMeta),
      );
    } else if (isInserting) {
      context.missing(_missionIdMeta);
    }
    if (data.containsKey('seq')) {
      context.handle(
        _seqMeta,
        seq.isAcceptableOrUnknown(data['seq']!, _seqMeta),
      );
    } else if (isInserting) {
      context.missing(_seqMeta);
    }
    if (data.containsKey('timestamp_utc_ms')) {
      context.handle(
        _timestampUtcMsMeta,
        timestampUtcMs.isAcceptableOrUnknown(
          data['timestamp_utc_ms']!,
          _timestampUtcMsMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_timestampUtcMsMeta);
    }
    if (data.containsKey('elapsed_ms')) {
      context.handle(
        _elapsedMsMeta,
        elapsedMs.isAcceptableOrUnknown(data['elapsed_ms']!, _elapsedMsMeta),
      );
    } else if (isInserting) {
      context.missing(_elapsedMsMeta);
    }
    if (data.containsKey('lat')) {
      context.handle(
        _latMeta,
        lat.isAcceptableOrUnknown(data['lat']!, _latMeta),
      );
    } else if (isInserting) {
      context.missing(_latMeta);
    }
    if (data.containsKey('lon')) {
      context.handle(
        _lonMeta,
        lon.isAcceptableOrUnknown(data['lon']!, _lonMeta),
      );
    } else if (isInserting) {
      context.missing(_lonMeta);
    }
    if (data.containsKey('elevation_m')) {
      context.handle(
        _elevationMMeta,
        elevationM.isAcceptableOrUnknown(data['elevation_m']!, _elevationMMeta),
      );
    } else if (isInserting) {
      context.missing(_elevationMMeta);
    }
    if (data.containsKey('speed_mps')) {
      context.handle(
        _speedMpsMeta,
        speedMps.isAcceptableOrUnknown(data['speed_mps']!, _speedMpsMeta),
      );
    } else if (isInserting) {
      context.missing(_speedMpsMeta);
    }
    if (data.containsKey('accuracy_m')) {
      context.handle(
        _accuracyMMeta,
        accuracyM.isAcceptableOrUnknown(data['accuracy_m']!, _accuracyMMeta),
      );
    } else if (isInserting) {
      context.missing(_accuracyMMeta);
    }
    if (data.containsKey('is_offline_gnss')) {
      context.handle(
        _isOfflineGnssMeta,
        isOfflineGnss.isAcceptableOrUnknown(
          data['is_offline_gnss']!,
          _isOfflineGnssMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_isOfflineGnssMeta);
    }
    if (data.containsKey('cumulative_distance_m')) {
      context.handle(
        _cumulativeDistanceMMeta,
        cumulativeDistanceM.isAcceptableOrUnknown(
          data['cumulative_distance_m']!,
          _cumulativeDistanceMMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_cumulativeDistanceMMeta);
    }
    return context;
  }

  @override
  Set<GeneratedColumn> get $primaryKey => {missionId, seq};
  @override
  ItizuTrackPointsTableData map(
    Map<String, dynamic> data, {
    String? tablePrefix,
  }) {
    final effectivePrefix = tablePrefix != null ? '$tablePrefix.' : '';
    return ItizuTrackPointsTableData(
      missionId: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}mission_id'],
      )!,
      seq: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}seq'],
      )!,
      timestampUtcMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}timestamp_utc_ms'],
      )!,
      elapsedMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}elapsed_ms'],
      )!,
      lat: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}lat'],
      )!,
      lon: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}lon'],
      )!,
      elevationM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}elevation_m'],
      )!,
      speedMps: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}speed_mps'],
      )!,
      accuracyM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}accuracy_m'],
      )!,
      isOfflineGnss: attachedDatabase.typeMapping.read(
        DriftSqlType.bool,
        data['${effectivePrefix}is_offline_gnss'],
      )!,
      cumulativeDistanceM: attachedDatabase.typeMapping.read(
        DriftSqlType.double,
        data['${effectivePrefix}cumulative_distance_m'],
      )!,
    );
  }

  @override
  $ItizuTrackPointsTableTable createAlias(String alias) {
    return $ItizuTrackPointsTableTable(attachedDatabase, alias);
  }
}

class ItizuTrackPointsTableData extends DataClass
    implements Insertable<ItizuTrackPointsTableData> {
  final String missionId;
  final int seq;
  final int timestampUtcMs;
  final int elapsedMs;
  final double lat;
  final double lon;
  final double elevationM;
  final double speedMps;
  final double accuracyM;
  final bool isOfflineGnss;
  final double cumulativeDistanceM;
  const ItizuTrackPointsTableData({
    required this.missionId,
    required this.seq,
    required this.timestampUtcMs,
    required this.elapsedMs,
    required this.lat,
    required this.lon,
    required this.elevationM,
    required this.speedMps,
    required this.accuracyM,
    required this.isOfflineGnss,
    required this.cumulativeDistanceM,
  });
  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    map['mission_id'] = Variable<String>(missionId);
    map['seq'] = Variable<int>(seq);
    map['timestamp_utc_ms'] = Variable<int>(timestampUtcMs);
    map['elapsed_ms'] = Variable<int>(elapsedMs);
    map['lat'] = Variable<double>(lat);
    map['lon'] = Variable<double>(lon);
    map['elevation_m'] = Variable<double>(elevationM);
    map['speed_mps'] = Variable<double>(speedMps);
    map['accuracy_m'] = Variable<double>(accuracyM);
    map['is_offline_gnss'] = Variable<bool>(isOfflineGnss);
    map['cumulative_distance_m'] = Variable<double>(cumulativeDistanceM);
    return map;
  }

  ItizuTrackPointsTableCompanion toCompanion(bool nullToAbsent) {
    return ItizuTrackPointsTableCompanion(
      missionId: Value(missionId),
      seq: Value(seq),
      timestampUtcMs: Value(timestampUtcMs),
      elapsedMs: Value(elapsedMs),
      lat: Value(lat),
      lon: Value(lon),
      elevationM: Value(elevationM),
      speedMps: Value(speedMps),
      accuracyM: Value(accuracyM),
      isOfflineGnss: Value(isOfflineGnss),
      cumulativeDistanceM: Value(cumulativeDistanceM),
    );
  }

  factory ItizuTrackPointsTableData.fromJson(
    Map<String, dynamic> json, {
    ValueSerializer? serializer,
  }) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return ItizuTrackPointsTableData(
      missionId: serializer.fromJson<String>(json['missionId']),
      seq: serializer.fromJson<int>(json['seq']),
      timestampUtcMs: serializer.fromJson<int>(json['timestampUtcMs']),
      elapsedMs: serializer.fromJson<int>(json['elapsedMs']),
      lat: serializer.fromJson<double>(json['lat']),
      lon: serializer.fromJson<double>(json['lon']),
      elevationM: serializer.fromJson<double>(json['elevationM']),
      speedMps: serializer.fromJson<double>(json['speedMps']),
      accuracyM: serializer.fromJson<double>(json['accuracyM']),
      isOfflineGnss: serializer.fromJson<bool>(json['isOfflineGnss']),
      cumulativeDistanceM: serializer.fromJson<double>(
        json['cumulativeDistanceM'],
      ),
    );
  }
  @override
  Map<String, dynamic> toJson({ValueSerializer? serializer}) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return <String, dynamic>{
      'missionId': serializer.toJson<String>(missionId),
      'seq': serializer.toJson<int>(seq),
      'timestampUtcMs': serializer.toJson<int>(timestampUtcMs),
      'elapsedMs': serializer.toJson<int>(elapsedMs),
      'lat': serializer.toJson<double>(lat),
      'lon': serializer.toJson<double>(lon),
      'elevationM': serializer.toJson<double>(elevationM),
      'speedMps': serializer.toJson<double>(speedMps),
      'accuracyM': serializer.toJson<double>(accuracyM),
      'isOfflineGnss': serializer.toJson<bool>(isOfflineGnss),
      'cumulativeDistanceM': serializer.toJson<double>(cumulativeDistanceM),
    };
  }

  ItizuTrackPointsTableData copyWith({
    String? missionId,
    int? seq,
    int? timestampUtcMs,
    int? elapsedMs,
    double? lat,
    double? lon,
    double? elevationM,
    double? speedMps,
    double? accuracyM,
    bool? isOfflineGnss,
    double? cumulativeDistanceM,
  }) => ItizuTrackPointsTableData(
    missionId: missionId ?? this.missionId,
    seq: seq ?? this.seq,
    timestampUtcMs: timestampUtcMs ?? this.timestampUtcMs,
    elapsedMs: elapsedMs ?? this.elapsedMs,
    lat: lat ?? this.lat,
    lon: lon ?? this.lon,
    elevationM: elevationM ?? this.elevationM,
    speedMps: speedMps ?? this.speedMps,
    accuracyM: accuracyM ?? this.accuracyM,
    isOfflineGnss: isOfflineGnss ?? this.isOfflineGnss,
    cumulativeDistanceM: cumulativeDistanceM ?? this.cumulativeDistanceM,
  );
  ItizuTrackPointsTableData copyWithCompanion(
    ItizuTrackPointsTableCompanion data,
  ) {
    return ItizuTrackPointsTableData(
      missionId: data.missionId.present ? data.missionId.value : this.missionId,
      seq: data.seq.present ? data.seq.value : this.seq,
      timestampUtcMs: data.timestampUtcMs.present
          ? data.timestampUtcMs.value
          : this.timestampUtcMs,
      elapsedMs: data.elapsedMs.present ? data.elapsedMs.value : this.elapsedMs,
      lat: data.lat.present ? data.lat.value : this.lat,
      lon: data.lon.present ? data.lon.value : this.lon,
      elevationM: data.elevationM.present
          ? data.elevationM.value
          : this.elevationM,
      speedMps: data.speedMps.present ? data.speedMps.value : this.speedMps,
      accuracyM: data.accuracyM.present ? data.accuracyM.value : this.accuracyM,
      isOfflineGnss: data.isOfflineGnss.present
          ? data.isOfflineGnss.value
          : this.isOfflineGnss,
      cumulativeDistanceM: data.cumulativeDistanceM.present
          ? data.cumulativeDistanceM.value
          : this.cumulativeDistanceM,
    );
  }

  @override
  String toString() {
    return (StringBuffer('ItizuTrackPointsTableData(')
          ..write('missionId: $missionId, ')
          ..write('seq: $seq, ')
          ..write('timestampUtcMs: $timestampUtcMs, ')
          ..write('elapsedMs: $elapsedMs, ')
          ..write('lat: $lat, ')
          ..write('lon: $lon, ')
          ..write('elevationM: $elevationM, ')
          ..write('speedMps: $speedMps, ')
          ..write('accuracyM: $accuracyM, ')
          ..write('isOfflineGnss: $isOfflineGnss, ')
          ..write('cumulativeDistanceM: $cumulativeDistanceM')
          ..write(')'))
        .toString();
  }

  @override
  int get hashCode => Object.hash(
    missionId,
    seq,
    timestampUtcMs,
    elapsedMs,
    lat,
    lon,
    elevationM,
    speedMps,
    accuracyM,
    isOfflineGnss,
    cumulativeDistanceM,
  );
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is ItizuTrackPointsTableData &&
          other.missionId == this.missionId &&
          other.seq == this.seq &&
          other.timestampUtcMs == this.timestampUtcMs &&
          other.elapsedMs == this.elapsedMs &&
          other.lat == this.lat &&
          other.lon == this.lon &&
          other.elevationM == this.elevationM &&
          other.speedMps == this.speedMps &&
          other.accuracyM == this.accuracyM &&
          other.isOfflineGnss == this.isOfflineGnss &&
          other.cumulativeDistanceM == this.cumulativeDistanceM);
}

class ItizuTrackPointsTableCompanion
    extends UpdateCompanion<ItizuTrackPointsTableData> {
  final Value<String> missionId;
  final Value<int> seq;
  final Value<int> timestampUtcMs;
  final Value<int> elapsedMs;
  final Value<double> lat;
  final Value<double> lon;
  final Value<double> elevationM;
  final Value<double> speedMps;
  final Value<double> accuracyM;
  final Value<bool> isOfflineGnss;
  final Value<double> cumulativeDistanceM;
  final Value<int> rowid;
  const ItizuTrackPointsTableCompanion({
    this.missionId = const Value.absent(),
    this.seq = const Value.absent(),
    this.timestampUtcMs = const Value.absent(),
    this.elapsedMs = const Value.absent(),
    this.lat = const Value.absent(),
    this.lon = const Value.absent(),
    this.elevationM = const Value.absent(),
    this.speedMps = const Value.absent(),
    this.accuracyM = const Value.absent(),
    this.isOfflineGnss = const Value.absent(),
    this.cumulativeDistanceM = const Value.absent(),
    this.rowid = const Value.absent(),
  });
  ItizuTrackPointsTableCompanion.insert({
    required String missionId,
    required int seq,
    required int timestampUtcMs,
    required int elapsedMs,
    required double lat,
    required double lon,
    required double elevationM,
    required double speedMps,
    required double accuracyM,
    required bool isOfflineGnss,
    required double cumulativeDistanceM,
    this.rowid = const Value.absent(),
  }) : missionId = Value(missionId),
       seq = Value(seq),
       timestampUtcMs = Value(timestampUtcMs),
       elapsedMs = Value(elapsedMs),
       lat = Value(lat),
       lon = Value(lon),
       elevationM = Value(elevationM),
       speedMps = Value(speedMps),
       accuracyM = Value(accuracyM),
       isOfflineGnss = Value(isOfflineGnss),
       cumulativeDistanceM = Value(cumulativeDistanceM);
  static Insertable<ItizuTrackPointsTableData> custom({
    Expression<String>? missionId,
    Expression<int>? seq,
    Expression<int>? timestampUtcMs,
    Expression<int>? elapsedMs,
    Expression<double>? lat,
    Expression<double>? lon,
    Expression<double>? elevationM,
    Expression<double>? speedMps,
    Expression<double>? accuracyM,
    Expression<bool>? isOfflineGnss,
    Expression<double>? cumulativeDistanceM,
    Expression<int>? rowid,
  }) {
    return RawValuesInsertable({
      if (missionId != null) 'mission_id': missionId,
      if (seq != null) 'seq': seq,
      if (timestampUtcMs != null) 'timestamp_utc_ms': timestampUtcMs,
      if (elapsedMs != null) 'elapsed_ms': elapsedMs,
      if (lat != null) 'lat': lat,
      if (lon != null) 'lon': lon,
      if (elevationM != null) 'elevation_m': elevationM,
      if (speedMps != null) 'speed_mps': speedMps,
      if (accuracyM != null) 'accuracy_m': accuracyM,
      if (isOfflineGnss != null) 'is_offline_gnss': isOfflineGnss,
      if (cumulativeDistanceM != null)
        'cumulative_distance_m': cumulativeDistanceM,
      if (rowid != null) 'rowid': rowid,
    });
  }

  ItizuTrackPointsTableCompanion copyWith({
    Value<String>? missionId,
    Value<int>? seq,
    Value<int>? timestampUtcMs,
    Value<int>? elapsedMs,
    Value<double>? lat,
    Value<double>? lon,
    Value<double>? elevationM,
    Value<double>? speedMps,
    Value<double>? accuracyM,
    Value<bool>? isOfflineGnss,
    Value<double>? cumulativeDistanceM,
    Value<int>? rowid,
  }) {
    return ItizuTrackPointsTableCompanion(
      missionId: missionId ?? this.missionId,
      seq: seq ?? this.seq,
      timestampUtcMs: timestampUtcMs ?? this.timestampUtcMs,
      elapsedMs: elapsedMs ?? this.elapsedMs,
      lat: lat ?? this.lat,
      lon: lon ?? this.lon,
      elevationM: elevationM ?? this.elevationM,
      speedMps: speedMps ?? this.speedMps,
      accuracyM: accuracyM ?? this.accuracyM,
      isOfflineGnss: isOfflineGnss ?? this.isOfflineGnss,
      cumulativeDistanceM: cumulativeDistanceM ?? this.cumulativeDistanceM,
      rowid: rowid ?? this.rowid,
    );
  }

  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    if (missionId.present) {
      map['mission_id'] = Variable<String>(missionId.value);
    }
    if (seq.present) {
      map['seq'] = Variable<int>(seq.value);
    }
    if (timestampUtcMs.present) {
      map['timestamp_utc_ms'] = Variable<int>(timestampUtcMs.value);
    }
    if (elapsedMs.present) {
      map['elapsed_ms'] = Variable<int>(elapsedMs.value);
    }
    if (lat.present) {
      map['lat'] = Variable<double>(lat.value);
    }
    if (lon.present) {
      map['lon'] = Variable<double>(lon.value);
    }
    if (elevationM.present) {
      map['elevation_m'] = Variable<double>(elevationM.value);
    }
    if (speedMps.present) {
      map['speed_mps'] = Variable<double>(speedMps.value);
    }
    if (accuracyM.present) {
      map['accuracy_m'] = Variable<double>(accuracyM.value);
    }
    if (isOfflineGnss.present) {
      map['is_offline_gnss'] = Variable<bool>(isOfflineGnss.value);
    }
    if (cumulativeDistanceM.present) {
      map['cumulative_distance_m'] = Variable<double>(
        cumulativeDistanceM.value,
      );
    }
    if (rowid.present) {
      map['rowid'] = Variable<int>(rowid.value);
    }
    return map;
  }

  @override
  String toString() {
    return (StringBuffer('ItizuTrackPointsTableCompanion(')
          ..write('missionId: $missionId, ')
          ..write('seq: $seq, ')
          ..write('timestampUtcMs: $timestampUtcMs, ')
          ..write('elapsedMs: $elapsedMs, ')
          ..write('lat: $lat, ')
          ..write('lon: $lon, ')
          ..write('elevationM: $elevationM, ')
          ..write('speedMps: $speedMps, ')
          ..write('accuracyM: $accuracyM, ')
          ..write('isOfflineGnss: $isOfflineGnss, ')
          ..write('cumulativeDistanceM: $cumulativeDistanceM, ')
          ..write('rowid: $rowid')
          ..write(')'))
        .toString();
  }
}

class $ItizuSpotProgressTableTable extends ItizuSpotProgressTable
    with TableInfo<$ItizuSpotProgressTableTable, ItizuSpotProgressTableData> {
  @override
  final GeneratedDatabase attachedDatabase;
  final String? _alias;
  $ItizuSpotProgressTableTable(this.attachedDatabase, [this._alias]);
  static const VerificationMeta _seasonMeta = const VerificationMeta('season');
  @override
  late final GeneratedColumn<int> season = GeneratedColumn<int>(
    'season',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _spotIdMeta = const VerificationMeta('spotId');
  @override
  late final GeneratedColumn<String> spotId = GeneratedColumn<String>(
    'spot_id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _missionIdMeta = const VerificationMeta(
    'missionId',
  );
  @override
  late final GeneratedColumn<String> missionId = GeneratedColumn<String>(
    'mission_id',
    aliasedName,
    false,
    type: DriftSqlType.string,
    requiredDuringInsert: true,
  );
  static const VerificationMeta _completedAtUtcMsMeta = const VerificationMeta(
    'completedAtUtcMs',
  );
  @override
  late final GeneratedColumn<int> completedAtUtcMs = GeneratedColumn<int>(
    'completed_at_utc_ms',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  @override
  List<GeneratedColumn> get $columns => [
    season,
    spotId,
    missionId,
    completedAtUtcMs,
  ];
  @override
  String get aliasedName => _alias ?? actualTableName;
  @override
  String get actualTableName => $name;
  static const String $name = 'itizu_spot_progress';
  @override
  VerificationContext validateIntegrity(
    Insertable<ItizuSpotProgressTableData> instance, {
    bool isInserting = false,
  }) {
    final context = VerificationContext();
    final data = instance.toColumns(true);
    if (data.containsKey('season')) {
      context.handle(
        _seasonMeta,
        season.isAcceptableOrUnknown(data['season']!, _seasonMeta),
      );
    } else if (isInserting) {
      context.missing(_seasonMeta);
    }
    if (data.containsKey('spot_id')) {
      context.handle(
        _spotIdMeta,
        spotId.isAcceptableOrUnknown(data['spot_id']!, _spotIdMeta),
      );
    } else if (isInserting) {
      context.missing(_spotIdMeta);
    }
    if (data.containsKey('mission_id')) {
      context.handle(
        _missionIdMeta,
        missionId.isAcceptableOrUnknown(data['mission_id']!, _missionIdMeta),
      );
    } else if (isInserting) {
      context.missing(_missionIdMeta);
    }
    if (data.containsKey('completed_at_utc_ms')) {
      context.handle(
        _completedAtUtcMsMeta,
        completedAtUtcMs.isAcceptableOrUnknown(
          data['completed_at_utc_ms']!,
          _completedAtUtcMsMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_completedAtUtcMsMeta);
    }
    return context;
  }

  @override
  Set<GeneratedColumn> get $primaryKey => {season, spotId};
  @override
  ItizuSpotProgressTableData map(
    Map<String, dynamic> data, {
    String? tablePrefix,
  }) {
    final effectivePrefix = tablePrefix != null ? '$tablePrefix.' : '';
    return ItizuSpotProgressTableData(
      season: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}season'],
      )!,
      spotId: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}spot_id'],
      )!,
      missionId: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}mission_id'],
      )!,
      completedAtUtcMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}completed_at_utc_ms'],
      )!,
    );
  }

  @override
  $ItizuSpotProgressTableTable createAlias(String alias) {
    return $ItizuSpotProgressTableTable(attachedDatabase, alias);
  }
}

class ItizuSpotProgressTableData extends DataClass
    implements Insertable<ItizuSpotProgressTableData> {
  final int season;
  final String spotId;
  final String missionId;
  final int completedAtUtcMs;
  const ItizuSpotProgressTableData({
    required this.season,
    required this.spotId,
    required this.missionId,
    required this.completedAtUtcMs,
  });
  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    map['season'] = Variable<int>(season);
    map['spot_id'] = Variable<String>(spotId);
    map['mission_id'] = Variable<String>(missionId);
    map['completed_at_utc_ms'] = Variable<int>(completedAtUtcMs);
    return map;
  }

  ItizuSpotProgressTableCompanion toCompanion(bool nullToAbsent) {
    return ItizuSpotProgressTableCompanion(
      season: Value(season),
      spotId: Value(spotId),
      missionId: Value(missionId),
      completedAtUtcMs: Value(completedAtUtcMs),
    );
  }

  factory ItizuSpotProgressTableData.fromJson(
    Map<String, dynamic> json, {
    ValueSerializer? serializer,
  }) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return ItizuSpotProgressTableData(
      season: serializer.fromJson<int>(json['season']),
      spotId: serializer.fromJson<String>(json['spotId']),
      missionId: serializer.fromJson<String>(json['missionId']),
      completedAtUtcMs: serializer.fromJson<int>(json['completedAtUtcMs']),
    );
  }
  @override
  Map<String, dynamic> toJson({ValueSerializer? serializer}) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return <String, dynamic>{
      'season': serializer.toJson<int>(season),
      'spotId': serializer.toJson<String>(spotId),
      'missionId': serializer.toJson<String>(missionId),
      'completedAtUtcMs': serializer.toJson<int>(completedAtUtcMs),
    };
  }

  ItizuSpotProgressTableData copyWith({
    int? season,
    String? spotId,
    String? missionId,
    int? completedAtUtcMs,
  }) => ItizuSpotProgressTableData(
    season: season ?? this.season,
    spotId: spotId ?? this.spotId,
    missionId: missionId ?? this.missionId,
    completedAtUtcMs: completedAtUtcMs ?? this.completedAtUtcMs,
  );
  ItizuSpotProgressTableData copyWithCompanion(
    ItizuSpotProgressTableCompanion data,
  ) {
    return ItizuSpotProgressTableData(
      season: data.season.present ? data.season.value : this.season,
      spotId: data.spotId.present ? data.spotId.value : this.spotId,
      missionId: data.missionId.present ? data.missionId.value : this.missionId,
      completedAtUtcMs: data.completedAtUtcMs.present
          ? data.completedAtUtcMs.value
          : this.completedAtUtcMs,
    );
  }

  @override
  String toString() {
    return (StringBuffer('ItizuSpotProgressTableData(')
          ..write('season: $season, ')
          ..write('spotId: $spotId, ')
          ..write('missionId: $missionId, ')
          ..write('completedAtUtcMs: $completedAtUtcMs')
          ..write(')'))
        .toString();
  }

  @override
  int get hashCode => Object.hash(season, spotId, missionId, completedAtUtcMs);
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is ItizuSpotProgressTableData &&
          other.season == this.season &&
          other.spotId == this.spotId &&
          other.missionId == this.missionId &&
          other.completedAtUtcMs == this.completedAtUtcMs);
}

class ItizuSpotProgressTableCompanion
    extends UpdateCompanion<ItizuSpotProgressTableData> {
  final Value<int> season;
  final Value<String> spotId;
  final Value<String> missionId;
  final Value<int> completedAtUtcMs;
  final Value<int> rowid;
  const ItizuSpotProgressTableCompanion({
    this.season = const Value.absent(),
    this.spotId = const Value.absent(),
    this.missionId = const Value.absent(),
    this.completedAtUtcMs = const Value.absent(),
    this.rowid = const Value.absent(),
  });
  ItizuSpotProgressTableCompanion.insert({
    required int season,
    required String spotId,
    required String missionId,
    required int completedAtUtcMs,
    this.rowid = const Value.absent(),
  }) : season = Value(season),
       spotId = Value(spotId),
       missionId = Value(missionId),
       completedAtUtcMs = Value(completedAtUtcMs);
  static Insertable<ItizuSpotProgressTableData> custom({
    Expression<int>? season,
    Expression<String>? spotId,
    Expression<String>? missionId,
    Expression<int>? completedAtUtcMs,
    Expression<int>? rowid,
  }) {
    return RawValuesInsertable({
      if (season != null) 'season': season,
      if (spotId != null) 'spot_id': spotId,
      if (missionId != null) 'mission_id': missionId,
      if (completedAtUtcMs != null) 'completed_at_utc_ms': completedAtUtcMs,
      if (rowid != null) 'rowid': rowid,
    });
  }

  ItizuSpotProgressTableCompanion copyWith({
    Value<int>? season,
    Value<String>? spotId,
    Value<String>? missionId,
    Value<int>? completedAtUtcMs,
    Value<int>? rowid,
  }) {
    return ItizuSpotProgressTableCompanion(
      season: season ?? this.season,
      spotId: spotId ?? this.spotId,
      missionId: missionId ?? this.missionId,
      completedAtUtcMs: completedAtUtcMs ?? this.completedAtUtcMs,
      rowid: rowid ?? this.rowid,
    );
  }

  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    if (season.present) {
      map['season'] = Variable<int>(season.value);
    }
    if (spotId.present) {
      map['spot_id'] = Variable<String>(spotId.value);
    }
    if (missionId.present) {
      map['mission_id'] = Variable<String>(missionId.value);
    }
    if (completedAtUtcMs.present) {
      map['completed_at_utc_ms'] = Variable<int>(completedAtUtcMs.value);
    }
    if (rowid.present) {
      map['rowid'] = Variable<int>(rowid.value);
    }
    return map;
  }

  @override
  String toString() {
    return (StringBuffer('ItizuSpotProgressTableCompanion(')
          ..write('season: $season, ')
          ..write('spotId: $spotId, ')
          ..write('missionId: $missionId, ')
          ..write('completedAtUtcMs: $completedAtUtcMs, ')
          ..write('rowid: $rowid')
          ..write(')'))
        .toString();
  }
}

class $ItizuPrefsTableTable extends ItizuPrefsTable
    with TableInfo<$ItizuPrefsTableTable, ItizuPrefsTableData> {
  @override
  final GeneratedDatabase attachedDatabase;
  final String? _alias;
  $ItizuPrefsTableTable(this.attachedDatabase, [this._alias]);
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
  static const VerificationMeta _updatedAtMsMeta = const VerificationMeta(
    'updatedAtMs',
  );
  @override
  late final GeneratedColumn<int> updatedAtMs = GeneratedColumn<int>(
    'updated_at_ms',
    aliasedName,
    false,
    type: DriftSqlType.int,
    requiredDuringInsert: true,
  );
  @override
  List<GeneratedColumn> get $columns => [key, value, updatedAtMs];
  @override
  String get aliasedName => _alias ?? actualTableName;
  @override
  String get actualTableName => $name;
  static const String $name = 'itizu_local_prefs';
  @override
  VerificationContext validateIntegrity(
    Insertable<ItizuPrefsTableData> instance, {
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
    if (data.containsKey('updated_at_ms')) {
      context.handle(
        _updatedAtMsMeta,
        updatedAtMs.isAcceptableOrUnknown(
          data['updated_at_ms']!,
          _updatedAtMsMeta,
        ),
      );
    } else if (isInserting) {
      context.missing(_updatedAtMsMeta);
    }
    return context;
  }

  @override
  Set<GeneratedColumn> get $primaryKey => {key};
  @override
  ItizuPrefsTableData map(Map<String, dynamic> data, {String? tablePrefix}) {
    final effectivePrefix = tablePrefix != null ? '$tablePrefix.' : '';
    return ItizuPrefsTableData(
      key: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}key'],
      )!,
      value: attachedDatabase.typeMapping.read(
        DriftSqlType.string,
        data['${effectivePrefix}value'],
      )!,
      updatedAtMs: attachedDatabase.typeMapping.read(
        DriftSqlType.int,
        data['${effectivePrefix}updated_at_ms'],
      )!,
    );
  }

  @override
  $ItizuPrefsTableTable createAlias(String alias) {
    return $ItizuPrefsTableTable(attachedDatabase, alias);
  }
}

class ItizuPrefsTableData extends DataClass
    implements Insertable<ItizuPrefsTableData> {
  final String key;
  final String value;
  final int updatedAtMs;
  const ItizuPrefsTableData({
    required this.key,
    required this.value,
    required this.updatedAtMs,
  });
  @override
  Map<String, Expression> toColumns(bool nullToAbsent) {
    final map = <String, Expression>{};
    map['key'] = Variable<String>(key);
    map['value'] = Variable<String>(value);
    map['updated_at_ms'] = Variable<int>(updatedAtMs);
    return map;
  }

  ItizuPrefsTableCompanion toCompanion(bool nullToAbsent) {
    return ItizuPrefsTableCompanion(
      key: Value(key),
      value: Value(value),
      updatedAtMs: Value(updatedAtMs),
    );
  }

  factory ItizuPrefsTableData.fromJson(
    Map<String, dynamic> json, {
    ValueSerializer? serializer,
  }) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return ItizuPrefsTableData(
      key: serializer.fromJson<String>(json['key']),
      value: serializer.fromJson<String>(json['value']),
      updatedAtMs: serializer.fromJson<int>(json['updatedAtMs']),
    );
  }
  @override
  Map<String, dynamic> toJson({ValueSerializer? serializer}) {
    serializer ??= driftRuntimeOptions.defaultSerializer;
    return <String, dynamic>{
      'key': serializer.toJson<String>(key),
      'value': serializer.toJson<String>(value),
      'updatedAtMs': serializer.toJson<int>(updatedAtMs),
    };
  }

  ItizuPrefsTableData copyWith({
    String? key,
    String? value,
    int? updatedAtMs,
  }) => ItizuPrefsTableData(
    key: key ?? this.key,
    value: value ?? this.value,
    updatedAtMs: updatedAtMs ?? this.updatedAtMs,
  );
  ItizuPrefsTableData copyWithCompanion(ItizuPrefsTableCompanion data) {
    return ItizuPrefsTableData(
      key: data.key.present ? data.key.value : this.key,
      value: data.value.present ? data.value.value : this.value,
      updatedAtMs: data.updatedAtMs.present
          ? data.updatedAtMs.value
          : this.updatedAtMs,
    );
  }

  @override
  String toString() {
    return (StringBuffer('ItizuPrefsTableData(')
          ..write('key: $key, ')
          ..write('value: $value, ')
          ..write('updatedAtMs: $updatedAtMs')
          ..write(')'))
        .toString();
  }

  @override
  int get hashCode => Object.hash(key, value, updatedAtMs);
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is ItizuPrefsTableData &&
          other.key == this.key &&
          other.value == this.value &&
          other.updatedAtMs == this.updatedAtMs);
}

class ItizuPrefsTableCompanion extends UpdateCompanion<ItizuPrefsTableData> {
  final Value<String> key;
  final Value<String> value;
  final Value<int> updatedAtMs;
  final Value<int> rowid;
  const ItizuPrefsTableCompanion({
    this.key = const Value.absent(),
    this.value = const Value.absent(),
    this.updatedAtMs = const Value.absent(),
    this.rowid = const Value.absent(),
  });
  ItizuPrefsTableCompanion.insert({
    required String key,
    required String value,
    required int updatedAtMs,
    this.rowid = const Value.absent(),
  }) : key = Value(key),
       value = Value(value),
       updatedAtMs = Value(updatedAtMs);
  static Insertable<ItizuPrefsTableData> custom({
    Expression<String>? key,
    Expression<String>? value,
    Expression<int>? updatedAtMs,
    Expression<int>? rowid,
  }) {
    return RawValuesInsertable({
      if (key != null) 'key': key,
      if (value != null) 'value': value,
      if (updatedAtMs != null) 'updated_at_ms': updatedAtMs,
      if (rowid != null) 'rowid': rowid,
    });
  }

  ItizuPrefsTableCompanion copyWith({
    Value<String>? key,
    Value<String>? value,
    Value<int>? updatedAtMs,
    Value<int>? rowid,
  }) {
    return ItizuPrefsTableCompanion(
      key: key ?? this.key,
      value: value ?? this.value,
      updatedAtMs: updatedAtMs ?? this.updatedAtMs,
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
    if (updatedAtMs.present) {
      map['updated_at_ms'] = Variable<int>(updatedAtMs.value);
    }
    if (rowid.present) {
      map['rowid'] = Variable<int>(rowid.value);
    }
    return map;
  }

  @override
  String toString() {
    return (StringBuffer('ItizuPrefsTableCompanion(')
          ..write('key: $key, ')
          ..write('value: $value, ')
          ..write('updatedAtMs: $updatedAtMs, ')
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
  late final $ItizuLockStateTableTable itizuLockStateTable =
      $ItizuLockStateTableTable(this);
  late final $ItizuArrivalRecordsTableTable itizuArrivalRecordsTable =
      $ItizuArrivalRecordsTableTable(this);
  late final $ItizuTrackPointsTableTable itizuTrackPointsTable =
      $ItizuTrackPointsTableTable(this);
  late final $ItizuSpotProgressTableTable itizuSpotProgressTable =
      $ItizuSpotProgressTableTable(this);
  late final $ItizuPrefsTableTable itizuPrefsTable = $ItizuPrefsTableTable(
    this,
  );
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
    itizuLockStateTable,
    itizuArrivalRecordsTable,
    itizuTrackPointsTable,
    itizuSpotProgressTable,
    itizuPrefsTable,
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
typedef $$ItizuLockStateTableTableCreateCompanionBuilder =
    ItizuLockStateTableCompanion Function({
      required String id,
      Value<int> stateSeq,
      Value<bool> isLocked,
      Value<bool> tamperHalted,
      Value<String> tamperReason,
      Value<String?> missionId,
      Value<int> season,
      Value<String> seasonCommitRoot,
      Value<String> seasonScheduleJson,
      Value<int> spotIndex,
      Value<String?> spotId,
      Value<String?> spotName,
      Value<String?> municipality,
      Value<String?> areaGroup,
      Value<double?> targetLat,
      Value<double?> targetLon,
      Value<int?> drawnAtUtcMs,
      Value<int?> drawnElapsedMs,
      Value<int> drawnBootCount,
      Value<double?> startLat,
      Value<double?> startLon,
      Value<double?> startGeodesicDistanceM,
      Value<double?> plannedRouteDistanceM,
      Value<double?> plannedElevationGainM,
      Value<String> plannedRoutePolylineJson,
      Value<String> bicycleProfile,
      Value<String> merkleProofJson,
      Value<int> chainHeadSeq,
      Value<String> chainHeadSha512,
      Value<String> sealHmacHex,
      Value<String> sealEcdsaSigBase64,
      required int updatedAtMs,
      Value<int> rowid,
    });
typedef $$ItizuLockStateTableTableUpdateCompanionBuilder =
    ItizuLockStateTableCompanion Function({
      Value<String> id,
      Value<int> stateSeq,
      Value<bool> isLocked,
      Value<bool> tamperHalted,
      Value<String> tamperReason,
      Value<String?> missionId,
      Value<int> season,
      Value<String> seasonCommitRoot,
      Value<String> seasonScheduleJson,
      Value<int> spotIndex,
      Value<String?> spotId,
      Value<String?> spotName,
      Value<String?> municipality,
      Value<String?> areaGroup,
      Value<double?> targetLat,
      Value<double?> targetLon,
      Value<int?> drawnAtUtcMs,
      Value<int?> drawnElapsedMs,
      Value<int> drawnBootCount,
      Value<double?> startLat,
      Value<double?> startLon,
      Value<double?> startGeodesicDistanceM,
      Value<double?> plannedRouteDistanceM,
      Value<double?> plannedElevationGainM,
      Value<String> plannedRoutePolylineJson,
      Value<String> bicycleProfile,
      Value<String> merkleProofJson,
      Value<int> chainHeadSeq,
      Value<String> chainHeadSha512,
      Value<String> sealHmacHex,
      Value<String> sealEcdsaSigBase64,
      Value<int> updatedAtMs,
      Value<int> rowid,
    });

class $$ItizuLockStateTableTableFilterComposer
    extends Composer<_$AppDatabase, $ItizuLockStateTableTable> {
  $$ItizuLockStateTableTableFilterComposer({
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

  ColumnFilters<int> get stateSeq => $composableBuilder(
    column: $table.stateSeq,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<bool> get isLocked => $composableBuilder(
    column: $table.isLocked,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<bool> get tamperHalted => $composableBuilder(
    column: $table.tamperHalted,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get tamperReason => $composableBuilder(
    column: $table.tamperReason,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get missionId => $composableBuilder(
    column: $table.missionId,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get season => $composableBuilder(
    column: $table.season,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get seasonCommitRoot => $composableBuilder(
    column: $table.seasonCommitRoot,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get seasonScheduleJson => $composableBuilder(
    column: $table.seasonScheduleJson,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get spotIndex => $composableBuilder(
    column: $table.spotIndex,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get spotId => $composableBuilder(
    column: $table.spotId,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get spotName => $composableBuilder(
    column: $table.spotName,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get municipality => $composableBuilder(
    column: $table.municipality,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get areaGroup => $composableBuilder(
    column: $table.areaGroup,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get targetLat => $composableBuilder(
    column: $table.targetLat,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get targetLon => $composableBuilder(
    column: $table.targetLon,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get drawnAtUtcMs => $composableBuilder(
    column: $table.drawnAtUtcMs,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get drawnElapsedMs => $composableBuilder(
    column: $table.drawnElapsedMs,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get drawnBootCount => $composableBuilder(
    column: $table.drawnBootCount,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get startLat => $composableBuilder(
    column: $table.startLat,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get startLon => $composableBuilder(
    column: $table.startLon,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get startGeodesicDistanceM => $composableBuilder(
    column: $table.startGeodesicDistanceM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get plannedRouteDistanceM => $composableBuilder(
    column: $table.plannedRouteDistanceM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get plannedElevationGainM => $composableBuilder(
    column: $table.plannedElevationGainM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get plannedRoutePolylineJson => $composableBuilder(
    column: $table.plannedRoutePolylineJson,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get bicycleProfile => $composableBuilder(
    column: $table.bicycleProfile,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get merkleProofJson => $composableBuilder(
    column: $table.merkleProofJson,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get chainHeadSeq => $composableBuilder(
    column: $table.chainHeadSeq,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get chainHeadSha512 => $composableBuilder(
    column: $table.chainHeadSha512,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get sealHmacHex => $composableBuilder(
    column: $table.sealHmacHex,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get sealEcdsaSigBase64 => $composableBuilder(
    column: $table.sealEcdsaSigBase64,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get updatedAtMs => $composableBuilder(
    column: $table.updatedAtMs,
    builder: (column) => ColumnFilters(column),
  );
}

class $$ItizuLockStateTableTableOrderingComposer
    extends Composer<_$AppDatabase, $ItizuLockStateTableTable> {
  $$ItizuLockStateTableTableOrderingComposer({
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

  ColumnOrderings<int> get stateSeq => $composableBuilder(
    column: $table.stateSeq,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<bool> get isLocked => $composableBuilder(
    column: $table.isLocked,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<bool> get tamperHalted => $composableBuilder(
    column: $table.tamperHalted,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get tamperReason => $composableBuilder(
    column: $table.tamperReason,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get missionId => $composableBuilder(
    column: $table.missionId,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get season => $composableBuilder(
    column: $table.season,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get seasonCommitRoot => $composableBuilder(
    column: $table.seasonCommitRoot,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get seasonScheduleJson => $composableBuilder(
    column: $table.seasonScheduleJson,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get spotIndex => $composableBuilder(
    column: $table.spotIndex,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get spotId => $composableBuilder(
    column: $table.spotId,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get spotName => $composableBuilder(
    column: $table.spotName,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get municipality => $composableBuilder(
    column: $table.municipality,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get areaGroup => $composableBuilder(
    column: $table.areaGroup,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get targetLat => $composableBuilder(
    column: $table.targetLat,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get targetLon => $composableBuilder(
    column: $table.targetLon,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get drawnAtUtcMs => $composableBuilder(
    column: $table.drawnAtUtcMs,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get drawnElapsedMs => $composableBuilder(
    column: $table.drawnElapsedMs,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get drawnBootCount => $composableBuilder(
    column: $table.drawnBootCount,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get startLat => $composableBuilder(
    column: $table.startLat,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get startLon => $composableBuilder(
    column: $table.startLon,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get startGeodesicDistanceM => $composableBuilder(
    column: $table.startGeodesicDistanceM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get plannedRouteDistanceM => $composableBuilder(
    column: $table.plannedRouteDistanceM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get plannedElevationGainM => $composableBuilder(
    column: $table.plannedElevationGainM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get plannedRoutePolylineJson => $composableBuilder(
    column: $table.plannedRoutePolylineJson,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get bicycleProfile => $composableBuilder(
    column: $table.bicycleProfile,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get merkleProofJson => $composableBuilder(
    column: $table.merkleProofJson,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get chainHeadSeq => $composableBuilder(
    column: $table.chainHeadSeq,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get chainHeadSha512 => $composableBuilder(
    column: $table.chainHeadSha512,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get sealHmacHex => $composableBuilder(
    column: $table.sealHmacHex,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get sealEcdsaSigBase64 => $composableBuilder(
    column: $table.sealEcdsaSigBase64,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get updatedAtMs => $composableBuilder(
    column: $table.updatedAtMs,
    builder: (column) => ColumnOrderings(column),
  );
}

class $$ItizuLockStateTableTableAnnotationComposer
    extends Composer<_$AppDatabase, $ItizuLockStateTableTable> {
  $$ItizuLockStateTableTableAnnotationComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  GeneratedColumn<String> get id =>
      $composableBuilder(column: $table.id, builder: (column) => column);

  GeneratedColumn<int> get stateSeq =>
      $composableBuilder(column: $table.stateSeq, builder: (column) => column);

  GeneratedColumn<bool> get isLocked =>
      $composableBuilder(column: $table.isLocked, builder: (column) => column);

  GeneratedColumn<bool> get tamperHalted => $composableBuilder(
    column: $table.tamperHalted,
    builder: (column) => column,
  );

  GeneratedColumn<String> get tamperReason => $composableBuilder(
    column: $table.tamperReason,
    builder: (column) => column,
  );

  GeneratedColumn<String> get missionId =>
      $composableBuilder(column: $table.missionId, builder: (column) => column);

  GeneratedColumn<int> get season =>
      $composableBuilder(column: $table.season, builder: (column) => column);

  GeneratedColumn<String> get seasonCommitRoot => $composableBuilder(
    column: $table.seasonCommitRoot,
    builder: (column) => column,
  );

  GeneratedColumn<String> get seasonScheduleJson => $composableBuilder(
    column: $table.seasonScheduleJson,
    builder: (column) => column,
  );

  GeneratedColumn<int> get spotIndex =>
      $composableBuilder(column: $table.spotIndex, builder: (column) => column);

  GeneratedColumn<String> get spotId =>
      $composableBuilder(column: $table.spotId, builder: (column) => column);

  GeneratedColumn<String> get spotName =>
      $composableBuilder(column: $table.spotName, builder: (column) => column);

  GeneratedColumn<String> get municipality => $composableBuilder(
    column: $table.municipality,
    builder: (column) => column,
  );

  GeneratedColumn<String> get areaGroup =>
      $composableBuilder(column: $table.areaGroup, builder: (column) => column);

  GeneratedColumn<double> get targetLat =>
      $composableBuilder(column: $table.targetLat, builder: (column) => column);

  GeneratedColumn<double> get targetLon =>
      $composableBuilder(column: $table.targetLon, builder: (column) => column);

  GeneratedColumn<int> get drawnAtUtcMs => $composableBuilder(
    column: $table.drawnAtUtcMs,
    builder: (column) => column,
  );

  GeneratedColumn<int> get drawnElapsedMs => $composableBuilder(
    column: $table.drawnElapsedMs,
    builder: (column) => column,
  );

  GeneratedColumn<int> get drawnBootCount => $composableBuilder(
    column: $table.drawnBootCount,
    builder: (column) => column,
  );

  GeneratedColumn<double> get startLat =>
      $composableBuilder(column: $table.startLat, builder: (column) => column);

  GeneratedColumn<double> get startLon =>
      $composableBuilder(column: $table.startLon, builder: (column) => column);

  GeneratedColumn<double> get startGeodesicDistanceM => $composableBuilder(
    column: $table.startGeodesicDistanceM,
    builder: (column) => column,
  );

  GeneratedColumn<double> get plannedRouteDistanceM => $composableBuilder(
    column: $table.plannedRouteDistanceM,
    builder: (column) => column,
  );

  GeneratedColumn<double> get plannedElevationGainM => $composableBuilder(
    column: $table.plannedElevationGainM,
    builder: (column) => column,
  );

  GeneratedColumn<String> get plannedRoutePolylineJson => $composableBuilder(
    column: $table.plannedRoutePolylineJson,
    builder: (column) => column,
  );

  GeneratedColumn<String> get bicycleProfile => $composableBuilder(
    column: $table.bicycleProfile,
    builder: (column) => column,
  );

  GeneratedColumn<String> get merkleProofJson => $composableBuilder(
    column: $table.merkleProofJson,
    builder: (column) => column,
  );

  GeneratedColumn<int> get chainHeadSeq => $composableBuilder(
    column: $table.chainHeadSeq,
    builder: (column) => column,
  );

  GeneratedColumn<String> get chainHeadSha512 => $composableBuilder(
    column: $table.chainHeadSha512,
    builder: (column) => column,
  );

  GeneratedColumn<String> get sealHmacHex => $composableBuilder(
    column: $table.sealHmacHex,
    builder: (column) => column,
  );

  GeneratedColumn<String> get sealEcdsaSigBase64 => $composableBuilder(
    column: $table.sealEcdsaSigBase64,
    builder: (column) => column,
  );

  GeneratedColumn<int> get updatedAtMs => $composableBuilder(
    column: $table.updatedAtMs,
    builder: (column) => column,
  );
}

class $$ItizuLockStateTableTableTableManager
    extends
        RootTableManager<
          _$AppDatabase,
          $ItizuLockStateTableTable,
          ItizuLockStateTableData,
          $$ItizuLockStateTableTableFilterComposer,
          $$ItizuLockStateTableTableOrderingComposer,
          $$ItizuLockStateTableTableAnnotationComposer,
          $$ItizuLockStateTableTableCreateCompanionBuilder,
          $$ItizuLockStateTableTableUpdateCompanionBuilder,
          (
            ItizuLockStateTableData,
            BaseReferences<
              _$AppDatabase,
              $ItizuLockStateTableTable,
              ItizuLockStateTableData
            >,
          ),
          ItizuLockStateTableData,
          PrefetchHooks Function()
        > {
  $$ItizuLockStateTableTableTableManager(
    _$AppDatabase db,
    $ItizuLockStateTableTable table,
  ) : super(
        TableManagerState(
          db: db,
          table: table,
          createFilteringComposer: () =>
              $$ItizuLockStateTableTableFilterComposer($db: db, $table: table),
          createOrderingComposer: () =>
              $$ItizuLockStateTableTableOrderingComposer(
                $db: db,
                $table: table,
              ),
          createComputedFieldComposer: () =>
              $$ItizuLockStateTableTableAnnotationComposer(
                $db: db,
                $table: table,
              ),
          updateCompanionCallback:
              ({
                Value<String> id = const Value.absent(),
                Value<int> stateSeq = const Value.absent(),
                Value<bool> isLocked = const Value.absent(),
                Value<bool> tamperHalted = const Value.absent(),
                Value<String> tamperReason = const Value.absent(),
                Value<String?> missionId = const Value.absent(),
                Value<int> season = const Value.absent(),
                Value<String> seasonCommitRoot = const Value.absent(),
                Value<String> seasonScheduleJson = const Value.absent(),
                Value<int> spotIndex = const Value.absent(),
                Value<String?> spotId = const Value.absent(),
                Value<String?> spotName = const Value.absent(),
                Value<String?> municipality = const Value.absent(),
                Value<String?> areaGroup = const Value.absent(),
                Value<double?> targetLat = const Value.absent(),
                Value<double?> targetLon = const Value.absent(),
                Value<int?> drawnAtUtcMs = const Value.absent(),
                Value<int?> drawnElapsedMs = const Value.absent(),
                Value<int> drawnBootCount = const Value.absent(),
                Value<double?> startLat = const Value.absent(),
                Value<double?> startLon = const Value.absent(),
                Value<double?> startGeodesicDistanceM = const Value.absent(),
                Value<double?> plannedRouteDistanceM = const Value.absent(),
                Value<double?> plannedElevationGainM = const Value.absent(),
                Value<String> plannedRoutePolylineJson = const Value.absent(),
                Value<String> bicycleProfile = const Value.absent(),
                Value<String> merkleProofJson = const Value.absent(),
                Value<int> chainHeadSeq = const Value.absent(),
                Value<String> chainHeadSha512 = const Value.absent(),
                Value<String> sealHmacHex = const Value.absent(),
                Value<String> sealEcdsaSigBase64 = const Value.absent(),
                Value<int> updatedAtMs = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => ItizuLockStateTableCompanion(
                id: id,
                stateSeq: stateSeq,
                isLocked: isLocked,
                tamperHalted: tamperHalted,
                tamperReason: tamperReason,
                missionId: missionId,
                season: season,
                seasonCommitRoot: seasonCommitRoot,
                seasonScheduleJson: seasonScheduleJson,
                spotIndex: spotIndex,
                spotId: spotId,
                spotName: spotName,
                municipality: municipality,
                areaGroup: areaGroup,
                targetLat: targetLat,
                targetLon: targetLon,
                drawnAtUtcMs: drawnAtUtcMs,
                drawnElapsedMs: drawnElapsedMs,
                drawnBootCount: drawnBootCount,
                startLat: startLat,
                startLon: startLon,
                startGeodesicDistanceM: startGeodesicDistanceM,
                plannedRouteDistanceM: plannedRouteDistanceM,
                plannedElevationGainM: plannedElevationGainM,
                plannedRoutePolylineJson: plannedRoutePolylineJson,
                bicycleProfile: bicycleProfile,
                merkleProofJson: merkleProofJson,
                chainHeadSeq: chainHeadSeq,
                chainHeadSha512: chainHeadSha512,
                sealHmacHex: sealHmacHex,
                sealEcdsaSigBase64: sealEcdsaSigBase64,
                updatedAtMs: updatedAtMs,
                rowid: rowid,
              ),
          createCompanionCallback:
              ({
                required String id,
                Value<int> stateSeq = const Value.absent(),
                Value<bool> isLocked = const Value.absent(),
                Value<bool> tamperHalted = const Value.absent(),
                Value<String> tamperReason = const Value.absent(),
                Value<String?> missionId = const Value.absent(),
                Value<int> season = const Value.absent(),
                Value<String> seasonCommitRoot = const Value.absent(),
                Value<String> seasonScheduleJson = const Value.absent(),
                Value<int> spotIndex = const Value.absent(),
                Value<String?> spotId = const Value.absent(),
                Value<String?> spotName = const Value.absent(),
                Value<String?> municipality = const Value.absent(),
                Value<String?> areaGroup = const Value.absent(),
                Value<double?> targetLat = const Value.absent(),
                Value<double?> targetLon = const Value.absent(),
                Value<int?> drawnAtUtcMs = const Value.absent(),
                Value<int?> drawnElapsedMs = const Value.absent(),
                Value<int> drawnBootCount = const Value.absent(),
                Value<double?> startLat = const Value.absent(),
                Value<double?> startLon = const Value.absent(),
                Value<double?> startGeodesicDistanceM = const Value.absent(),
                Value<double?> plannedRouteDistanceM = const Value.absent(),
                Value<double?> plannedElevationGainM = const Value.absent(),
                Value<String> plannedRoutePolylineJson = const Value.absent(),
                Value<String> bicycleProfile = const Value.absent(),
                Value<String> merkleProofJson = const Value.absent(),
                Value<int> chainHeadSeq = const Value.absent(),
                Value<String> chainHeadSha512 = const Value.absent(),
                Value<String> sealHmacHex = const Value.absent(),
                Value<String> sealEcdsaSigBase64 = const Value.absent(),
                required int updatedAtMs,
                Value<int> rowid = const Value.absent(),
              }) => ItizuLockStateTableCompanion.insert(
                id: id,
                stateSeq: stateSeq,
                isLocked: isLocked,
                tamperHalted: tamperHalted,
                tamperReason: tamperReason,
                missionId: missionId,
                season: season,
                seasonCommitRoot: seasonCommitRoot,
                seasonScheduleJson: seasonScheduleJson,
                spotIndex: spotIndex,
                spotId: spotId,
                spotName: spotName,
                municipality: municipality,
                areaGroup: areaGroup,
                targetLat: targetLat,
                targetLon: targetLon,
                drawnAtUtcMs: drawnAtUtcMs,
                drawnElapsedMs: drawnElapsedMs,
                drawnBootCount: drawnBootCount,
                startLat: startLat,
                startLon: startLon,
                startGeodesicDistanceM: startGeodesicDistanceM,
                plannedRouteDistanceM: plannedRouteDistanceM,
                plannedElevationGainM: plannedElevationGainM,
                plannedRoutePolylineJson: plannedRoutePolylineJson,
                bicycleProfile: bicycleProfile,
                merkleProofJson: merkleProofJson,
                chainHeadSeq: chainHeadSeq,
                chainHeadSha512: chainHeadSha512,
                sealHmacHex: sealHmacHex,
                sealEcdsaSigBase64: sealEcdsaSigBase64,
                updatedAtMs: updatedAtMs,
                rowid: rowid,
              ),
          withReferenceMapper: (p0) => p0
              .map(
                (e) => (
                  e.readTable<
                    $ItizuLockStateTableTable,
                    ItizuLockStateTableData
                  >(table),
                  BaseReferences<
                    _$AppDatabase,
                    $ItizuLockStateTableTable,
                    ItizuLockStateTableData
                  >(db, table, e),
                ),
              )
              .toList(),
          prefetchHooksCallback: null,
        ),
      );
}

typedef $$ItizuLockStateTableTableProcessedTableManager =
    ProcessedTableManager<
      _$AppDatabase,
      $ItizuLockStateTableTable,
      ItizuLockStateTableData,
      $$ItizuLockStateTableTableFilterComposer,
      $$ItizuLockStateTableTableOrderingComposer,
      $$ItizuLockStateTableTableAnnotationComposer,
      $$ItizuLockStateTableTableCreateCompanionBuilder,
      $$ItizuLockStateTableTableUpdateCompanionBuilder,
      (
        ItizuLockStateTableData,
        BaseReferences<
          _$AppDatabase,
          $ItizuLockStateTableTable,
          ItizuLockStateTableData
        >,
      ),
      ItizuLockStateTableData,
      PrefetchHooks Function()
    >;
typedef $$ItizuArrivalRecordsTableTableCreateCompanionBuilder =
    ItizuArrivalRecordsTableCompanion Function({
      required String missionId,
      required int season,
      required int completionNumber,
      required String spotId,
      required String spotName,
      required String municipality,
      required String areaGroup,
      required double targetLat,
      required double targetLon,
      required int drawnAtUtcMs,
      required int arrivedAtUtcMs,
      required int monotonicDurationMs,
      Value<double?> startLat,
      Value<double?> startLon,
      required double startGeodesicDistanceM,
      required double plannedRouteDistanceM,
      required double plannedElevationGainM,
      required double actualEkfDistanceM,
      required double actualElevationGainM,
      required double avgSpeedKmh,
      required double maxSpeedKmh,
      required String bicycleProfile,
      required String arrivalNetworkMode,
      required double finalGeodesicDistanceM,
      required double finalWeightedAccuracyM,
      required int satellitesUsed,
      required int l5LockCount,
      required int qzssLockCount,
      required double meanBasebandCn0DbHz,
      required double spoofCheckScore,
      required int gnssStallRecoveries,
      Value<bool> hasGpxTrack,
      Value<String> skyplotJson,
      Value<String> seasonCommitRoot,
      Value<String> merkleProofJson,
      required String prevEntrySha512,
      required String entrySha512,
      required String keystoreEcdsaSigBase64,
      Value<int> rowid,
    });
typedef $$ItizuArrivalRecordsTableTableUpdateCompanionBuilder =
    ItizuArrivalRecordsTableCompanion Function({
      Value<String> missionId,
      Value<int> season,
      Value<int> completionNumber,
      Value<String> spotId,
      Value<String> spotName,
      Value<String> municipality,
      Value<String> areaGroup,
      Value<double> targetLat,
      Value<double> targetLon,
      Value<int> drawnAtUtcMs,
      Value<int> arrivedAtUtcMs,
      Value<int> monotonicDurationMs,
      Value<double?> startLat,
      Value<double?> startLon,
      Value<double> startGeodesicDistanceM,
      Value<double> plannedRouteDistanceM,
      Value<double> plannedElevationGainM,
      Value<double> actualEkfDistanceM,
      Value<double> actualElevationGainM,
      Value<double> avgSpeedKmh,
      Value<double> maxSpeedKmh,
      Value<String> bicycleProfile,
      Value<String> arrivalNetworkMode,
      Value<double> finalGeodesicDistanceM,
      Value<double> finalWeightedAccuracyM,
      Value<int> satellitesUsed,
      Value<int> l5LockCount,
      Value<int> qzssLockCount,
      Value<double> meanBasebandCn0DbHz,
      Value<double> spoofCheckScore,
      Value<int> gnssStallRecoveries,
      Value<bool> hasGpxTrack,
      Value<String> skyplotJson,
      Value<String> seasonCommitRoot,
      Value<String> merkleProofJson,
      Value<String> prevEntrySha512,
      Value<String> entrySha512,
      Value<String> keystoreEcdsaSigBase64,
      Value<int> rowid,
    });

class $$ItizuArrivalRecordsTableTableFilterComposer
    extends Composer<_$AppDatabase, $ItizuArrivalRecordsTableTable> {
  $$ItizuArrivalRecordsTableTableFilterComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnFilters<String> get missionId => $composableBuilder(
    column: $table.missionId,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get season => $composableBuilder(
    column: $table.season,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get completionNumber => $composableBuilder(
    column: $table.completionNumber,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get spotId => $composableBuilder(
    column: $table.spotId,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get spotName => $composableBuilder(
    column: $table.spotName,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get municipality => $composableBuilder(
    column: $table.municipality,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get areaGroup => $composableBuilder(
    column: $table.areaGroup,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get targetLat => $composableBuilder(
    column: $table.targetLat,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get targetLon => $composableBuilder(
    column: $table.targetLon,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get drawnAtUtcMs => $composableBuilder(
    column: $table.drawnAtUtcMs,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get arrivedAtUtcMs => $composableBuilder(
    column: $table.arrivedAtUtcMs,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get monotonicDurationMs => $composableBuilder(
    column: $table.monotonicDurationMs,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get startLat => $composableBuilder(
    column: $table.startLat,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get startLon => $composableBuilder(
    column: $table.startLon,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get startGeodesicDistanceM => $composableBuilder(
    column: $table.startGeodesicDistanceM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get plannedRouteDistanceM => $composableBuilder(
    column: $table.plannedRouteDistanceM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get plannedElevationGainM => $composableBuilder(
    column: $table.plannedElevationGainM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get actualEkfDistanceM => $composableBuilder(
    column: $table.actualEkfDistanceM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get actualElevationGainM => $composableBuilder(
    column: $table.actualElevationGainM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get avgSpeedKmh => $composableBuilder(
    column: $table.avgSpeedKmh,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get maxSpeedKmh => $composableBuilder(
    column: $table.maxSpeedKmh,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get bicycleProfile => $composableBuilder(
    column: $table.bicycleProfile,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get arrivalNetworkMode => $composableBuilder(
    column: $table.arrivalNetworkMode,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get finalGeodesicDistanceM => $composableBuilder(
    column: $table.finalGeodesicDistanceM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get finalWeightedAccuracyM => $composableBuilder(
    column: $table.finalWeightedAccuracyM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get satellitesUsed => $composableBuilder(
    column: $table.satellitesUsed,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get l5LockCount => $composableBuilder(
    column: $table.l5LockCount,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get qzssLockCount => $composableBuilder(
    column: $table.qzssLockCount,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get meanBasebandCn0DbHz => $composableBuilder(
    column: $table.meanBasebandCn0DbHz,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get spoofCheckScore => $composableBuilder(
    column: $table.spoofCheckScore,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get gnssStallRecoveries => $composableBuilder(
    column: $table.gnssStallRecoveries,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<bool> get hasGpxTrack => $composableBuilder(
    column: $table.hasGpxTrack,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get skyplotJson => $composableBuilder(
    column: $table.skyplotJson,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get seasonCommitRoot => $composableBuilder(
    column: $table.seasonCommitRoot,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get merkleProofJson => $composableBuilder(
    column: $table.merkleProofJson,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get prevEntrySha512 => $composableBuilder(
    column: $table.prevEntrySha512,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get entrySha512 => $composableBuilder(
    column: $table.entrySha512,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get keystoreEcdsaSigBase64 => $composableBuilder(
    column: $table.keystoreEcdsaSigBase64,
    builder: (column) => ColumnFilters(column),
  );
}

class $$ItizuArrivalRecordsTableTableOrderingComposer
    extends Composer<_$AppDatabase, $ItizuArrivalRecordsTableTable> {
  $$ItizuArrivalRecordsTableTableOrderingComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnOrderings<String> get missionId => $composableBuilder(
    column: $table.missionId,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get season => $composableBuilder(
    column: $table.season,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get completionNumber => $composableBuilder(
    column: $table.completionNumber,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get spotId => $composableBuilder(
    column: $table.spotId,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get spotName => $composableBuilder(
    column: $table.spotName,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get municipality => $composableBuilder(
    column: $table.municipality,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get areaGroup => $composableBuilder(
    column: $table.areaGroup,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get targetLat => $composableBuilder(
    column: $table.targetLat,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get targetLon => $composableBuilder(
    column: $table.targetLon,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get drawnAtUtcMs => $composableBuilder(
    column: $table.drawnAtUtcMs,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get arrivedAtUtcMs => $composableBuilder(
    column: $table.arrivedAtUtcMs,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get monotonicDurationMs => $composableBuilder(
    column: $table.monotonicDurationMs,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get startLat => $composableBuilder(
    column: $table.startLat,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get startLon => $composableBuilder(
    column: $table.startLon,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get startGeodesicDistanceM => $composableBuilder(
    column: $table.startGeodesicDistanceM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get plannedRouteDistanceM => $composableBuilder(
    column: $table.plannedRouteDistanceM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get plannedElevationGainM => $composableBuilder(
    column: $table.plannedElevationGainM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get actualEkfDistanceM => $composableBuilder(
    column: $table.actualEkfDistanceM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get actualElevationGainM => $composableBuilder(
    column: $table.actualElevationGainM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get avgSpeedKmh => $composableBuilder(
    column: $table.avgSpeedKmh,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get maxSpeedKmh => $composableBuilder(
    column: $table.maxSpeedKmh,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get bicycleProfile => $composableBuilder(
    column: $table.bicycleProfile,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get arrivalNetworkMode => $composableBuilder(
    column: $table.arrivalNetworkMode,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get finalGeodesicDistanceM => $composableBuilder(
    column: $table.finalGeodesicDistanceM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get finalWeightedAccuracyM => $composableBuilder(
    column: $table.finalWeightedAccuracyM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get satellitesUsed => $composableBuilder(
    column: $table.satellitesUsed,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get l5LockCount => $composableBuilder(
    column: $table.l5LockCount,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get qzssLockCount => $composableBuilder(
    column: $table.qzssLockCount,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get meanBasebandCn0DbHz => $composableBuilder(
    column: $table.meanBasebandCn0DbHz,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get spoofCheckScore => $composableBuilder(
    column: $table.spoofCheckScore,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get gnssStallRecoveries => $composableBuilder(
    column: $table.gnssStallRecoveries,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<bool> get hasGpxTrack => $composableBuilder(
    column: $table.hasGpxTrack,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get skyplotJson => $composableBuilder(
    column: $table.skyplotJson,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get seasonCommitRoot => $composableBuilder(
    column: $table.seasonCommitRoot,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get merkleProofJson => $composableBuilder(
    column: $table.merkleProofJson,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get prevEntrySha512 => $composableBuilder(
    column: $table.prevEntrySha512,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get entrySha512 => $composableBuilder(
    column: $table.entrySha512,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get keystoreEcdsaSigBase64 => $composableBuilder(
    column: $table.keystoreEcdsaSigBase64,
    builder: (column) => ColumnOrderings(column),
  );
}

class $$ItizuArrivalRecordsTableTableAnnotationComposer
    extends Composer<_$AppDatabase, $ItizuArrivalRecordsTableTable> {
  $$ItizuArrivalRecordsTableTableAnnotationComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  GeneratedColumn<String> get missionId =>
      $composableBuilder(column: $table.missionId, builder: (column) => column);

  GeneratedColumn<int> get season =>
      $composableBuilder(column: $table.season, builder: (column) => column);

  GeneratedColumn<int> get completionNumber => $composableBuilder(
    column: $table.completionNumber,
    builder: (column) => column,
  );

  GeneratedColumn<String> get spotId =>
      $composableBuilder(column: $table.spotId, builder: (column) => column);

  GeneratedColumn<String> get spotName =>
      $composableBuilder(column: $table.spotName, builder: (column) => column);

  GeneratedColumn<String> get municipality => $composableBuilder(
    column: $table.municipality,
    builder: (column) => column,
  );

  GeneratedColumn<String> get areaGroup =>
      $composableBuilder(column: $table.areaGroup, builder: (column) => column);

  GeneratedColumn<double> get targetLat =>
      $composableBuilder(column: $table.targetLat, builder: (column) => column);

  GeneratedColumn<double> get targetLon =>
      $composableBuilder(column: $table.targetLon, builder: (column) => column);

  GeneratedColumn<int> get drawnAtUtcMs => $composableBuilder(
    column: $table.drawnAtUtcMs,
    builder: (column) => column,
  );

  GeneratedColumn<int> get arrivedAtUtcMs => $composableBuilder(
    column: $table.arrivedAtUtcMs,
    builder: (column) => column,
  );

  GeneratedColumn<int> get monotonicDurationMs => $composableBuilder(
    column: $table.monotonicDurationMs,
    builder: (column) => column,
  );

  GeneratedColumn<double> get startLat =>
      $composableBuilder(column: $table.startLat, builder: (column) => column);

  GeneratedColumn<double> get startLon =>
      $composableBuilder(column: $table.startLon, builder: (column) => column);

  GeneratedColumn<double> get startGeodesicDistanceM => $composableBuilder(
    column: $table.startGeodesicDistanceM,
    builder: (column) => column,
  );

  GeneratedColumn<double> get plannedRouteDistanceM => $composableBuilder(
    column: $table.plannedRouteDistanceM,
    builder: (column) => column,
  );

  GeneratedColumn<double> get plannedElevationGainM => $composableBuilder(
    column: $table.plannedElevationGainM,
    builder: (column) => column,
  );

  GeneratedColumn<double> get actualEkfDistanceM => $composableBuilder(
    column: $table.actualEkfDistanceM,
    builder: (column) => column,
  );

  GeneratedColumn<double> get actualElevationGainM => $composableBuilder(
    column: $table.actualElevationGainM,
    builder: (column) => column,
  );

  GeneratedColumn<double> get avgSpeedKmh => $composableBuilder(
    column: $table.avgSpeedKmh,
    builder: (column) => column,
  );

  GeneratedColumn<double> get maxSpeedKmh => $composableBuilder(
    column: $table.maxSpeedKmh,
    builder: (column) => column,
  );

  GeneratedColumn<String> get bicycleProfile => $composableBuilder(
    column: $table.bicycleProfile,
    builder: (column) => column,
  );

  GeneratedColumn<String> get arrivalNetworkMode => $composableBuilder(
    column: $table.arrivalNetworkMode,
    builder: (column) => column,
  );

  GeneratedColumn<double> get finalGeodesicDistanceM => $composableBuilder(
    column: $table.finalGeodesicDistanceM,
    builder: (column) => column,
  );

  GeneratedColumn<double> get finalWeightedAccuracyM => $composableBuilder(
    column: $table.finalWeightedAccuracyM,
    builder: (column) => column,
  );

  GeneratedColumn<int> get satellitesUsed => $composableBuilder(
    column: $table.satellitesUsed,
    builder: (column) => column,
  );

  GeneratedColumn<int> get l5LockCount => $composableBuilder(
    column: $table.l5LockCount,
    builder: (column) => column,
  );

  GeneratedColumn<int> get qzssLockCount => $composableBuilder(
    column: $table.qzssLockCount,
    builder: (column) => column,
  );

  GeneratedColumn<double> get meanBasebandCn0DbHz => $composableBuilder(
    column: $table.meanBasebandCn0DbHz,
    builder: (column) => column,
  );

  GeneratedColumn<double> get spoofCheckScore => $composableBuilder(
    column: $table.spoofCheckScore,
    builder: (column) => column,
  );

  GeneratedColumn<int> get gnssStallRecoveries => $composableBuilder(
    column: $table.gnssStallRecoveries,
    builder: (column) => column,
  );

  GeneratedColumn<bool> get hasGpxTrack => $composableBuilder(
    column: $table.hasGpxTrack,
    builder: (column) => column,
  );

  GeneratedColumn<String> get skyplotJson => $composableBuilder(
    column: $table.skyplotJson,
    builder: (column) => column,
  );

  GeneratedColumn<String> get seasonCommitRoot => $composableBuilder(
    column: $table.seasonCommitRoot,
    builder: (column) => column,
  );

  GeneratedColumn<String> get merkleProofJson => $composableBuilder(
    column: $table.merkleProofJson,
    builder: (column) => column,
  );

  GeneratedColumn<String> get prevEntrySha512 => $composableBuilder(
    column: $table.prevEntrySha512,
    builder: (column) => column,
  );

  GeneratedColumn<String> get entrySha512 => $composableBuilder(
    column: $table.entrySha512,
    builder: (column) => column,
  );

  GeneratedColumn<String> get keystoreEcdsaSigBase64 => $composableBuilder(
    column: $table.keystoreEcdsaSigBase64,
    builder: (column) => column,
  );
}

class $$ItizuArrivalRecordsTableTableTableManager
    extends
        RootTableManager<
          _$AppDatabase,
          $ItizuArrivalRecordsTableTable,
          ItizuArrivalRecordsTableData,
          $$ItizuArrivalRecordsTableTableFilterComposer,
          $$ItizuArrivalRecordsTableTableOrderingComposer,
          $$ItizuArrivalRecordsTableTableAnnotationComposer,
          $$ItizuArrivalRecordsTableTableCreateCompanionBuilder,
          $$ItizuArrivalRecordsTableTableUpdateCompanionBuilder,
          (
            ItizuArrivalRecordsTableData,
            BaseReferences<
              _$AppDatabase,
              $ItizuArrivalRecordsTableTable,
              ItizuArrivalRecordsTableData
            >,
          ),
          ItizuArrivalRecordsTableData,
          PrefetchHooks Function()
        > {
  $$ItizuArrivalRecordsTableTableTableManager(
    _$AppDatabase db,
    $ItizuArrivalRecordsTableTable table,
  ) : super(
        TableManagerState(
          db: db,
          table: table,
          createFilteringComposer: () =>
              $$ItizuArrivalRecordsTableTableFilterComposer(
                $db: db,
                $table: table,
              ),
          createOrderingComposer: () =>
              $$ItizuArrivalRecordsTableTableOrderingComposer(
                $db: db,
                $table: table,
              ),
          createComputedFieldComposer: () =>
              $$ItizuArrivalRecordsTableTableAnnotationComposer(
                $db: db,
                $table: table,
              ),
          updateCompanionCallback:
              ({
                Value<String> missionId = const Value.absent(),
                Value<int> season = const Value.absent(),
                Value<int> completionNumber = const Value.absent(),
                Value<String> spotId = const Value.absent(),
                Value<String> spotName = const Value.absent(),
                Value<String> municipality = const Value.absent(),
                Value<String> areaGroup = const Value.absent(),
                Value<double> targetLat = const Value.absent(),
                Value<double> targetLon = const Value.absent(),
                Value<int> drawnAtUtcMs = const Value.absent(),
                Value<int> arrivedAtUtcMs = const Value.absent(),
                Value<int> monotonicDurationMs = const Value.absent(),
                Value<double?> startLat = const Value.absent(),
                Value<double?> startLon = const Value.absent(),
                Value<double> startGeodesicDistanceM = const Value.absent(),
                Value<double> plannedRouteDistanceM = const Value.absent(),
                Value<double> plannedElevationGainM = const Value.absent(),
                Value<double> actualEkfDistanceM = const Value.absent(),
                Value<double> actualElevationGainM = const Value.absent(),
                Value<double> avgSpeedKmh = const Value.absent(),
                Value<double> maxSpeedKmh = const Value.absent(),
                Value<String> bicycleProfile = const Value.absent(),
                Value<String> arrivalNetworkMode = const Value.absent(),
                Value<double> finalGeodesicDistanceM = const Value.absent(),
                Value<double> finalWeightedAccuracyM = const Value.absent(),
                Value<int> satellitesUsed = const Value.absent(),
                Value<int> l5LockCount = const Value.absent(),
                Value<int> qzssLockCount = const Value.absent(),
                Value<double> meanBasebandCn0DbHz = const Value.absent(),
                Value<double> spoofCheckScore = const Value.absent(),
                Value<int> gnssStallRecoveries = const Value.absent(),
                Value<bool> hasGpxTrack = const Value.absent(),
                Value<String> skyplotJson = const Value.absent(),
                Value<String> seasonCommitRoot = const Value.absent(),
                Value<String> merkleProofJson = const Value.absent(),
                Value<String> prevEntrySha512 = const Value.absent(),
                Value<String> entrySha512 = const Value.absent(),
                Value<String> keystoreEcdsaSigBase64 = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => ItizuArrivalRecordsTableCompanion(
                missionId: missionId,
                season: season,
                completionNumber: completionNumber,
                spotId: spotId,
                spotName: spotName,
                municipality: municipality,
                areaGroup: areaGroup,
                targetLat: targetLat,
                targetLon: targetLon,
                drawnAtUtcMs: drawnAtUtcMs,
                arrivedAtUtcMs: arrivedAtUtcMs,
                monotonicDurationMs: monotonicDurationMs,
                startLat: startLat,
                startLon: startLon,
                startGeodesicDistanceM: startGeodesicDistanceM,
                plannedRouteDistanceM: plannedRouteDistanceM,
                plannedElevationGainM: plannedElevationGainM,
                actualEkfDistanceM: actualEkfDistanceM,
                actualElevationGainM: actualElevationGainM,
                avgSpeedKmh: avgSpeedKmh,
                maxSpeedKmh: maxSpeedKmh,
                bicycleProfile: bicycleProfile,
                arrivalNetworkMode: arrivalNetworkMode,
                finalGeodesicDistanceM: finalGeodesicDistanceM,
                finalWeightedAccuracyM: finalWeightedAccuracyM,
                satellitesUsed: satellitesUsed,
                l5LockCount: l5LockCount,
                qzssLockCount: qzssLockCount,
                meanBasebandCn0DbHz: meanBasebandCn0DbHz,
                spoofCheckScore: spoofCheckScore,
                gnssStallRecoveries: gnssStallRecoveries,
                hasGpxTrack: hasGpxTrack,
                skyplotJson: skyplotJson,
                seasonCommitRoot: seasonCommitRoot,
                merkleProofJson: merkleProofJson,
                prevEntrySha512: prevEntrySha512,
                entrySha512: entrySha512,
                keystoreEcdsaSigBase64: keystoreEcdsaSigBase64,
                rowid: rowid,
              ),
          createCompanionCallback:
              ({
                required String missionId,
                required int season,
                required int completionNumber,
                required String spotId,
                required String spotName,
                required String municipality,
                required String areaGroup,
                required double targetLat,
                required double targetLon,
                required int drawnAtUtcMs,
                required int arrivedAtUtcMs,
                required int monotonicDurationMs,
                Value<double?> startLat = const Value.absent(),
                Value<double?> startLon = const Value.absent(),
                required double startGeodesicDistanceM,
                required double plannedRouteDistanceM,
                required double plannedElevationGainM,
                required double actualEkfDistanceM,
                required double actualElevationGainM,
                required double avgSpeedKmh,
                required double maxSpeedKmh,
                required String bicycleProfile,
                required String arrivalNetworkMode,
                required double finalGeodesicDistanceM,
                required double finalWeightedAccuracyM,
                required int satellitesUsed,
                required int l5LockCount,
                required int qzssLockCount,
                required double meanBasebandCn0DbHz,
                required double spoofCheckScore,
                required int gnssStallRecoveries,
                Value<bool> hasGpxTrack = const Value.absent(),
                Value<String> skyplotJson = const Value.absent(),
                Value<String> seasonCommitRoot = const Value.absent(),
                Value<String> merkleProofJson = const Value.absent(),
                required String prevEntrySha512,
                required String entrySha512,
                required String keystoreEcdsaSigBase64,
                Value<int> rowid = const Value.absent(),
              }) => ItizuArrivalRecordsTableCompanion.insert(
                missionId: missionId,
                season: season,
                completionNumber: completionNumber,
                spotId: spotId,
                spotName: spotName,
                municipality: municipality,
                areaGroup: areaGroup,
                targetLat: targetLat,
                targetLon: targetLon,
                drawnAtUtcMs: drawnAtUtcMs,
                arrivedAtUtcMs: arrivedAtUtcMs,
                monotonicDurationMs: monotonicDurationMs,
                startLat: startLat,
                startLon: startLon,
                startGeodesicDistanceM: startGeodesicDistanceM,
                plannedRouteDistanceM: plannedRouteDistanceM,
                plannedElevationGainM: plannedElevationGainM,
                actualEkfDistanceM: actualEkfDistanceM,
                actualElevationGainM: actualElevationGainM,
                avgSpeedKmh: avgSpeedKmh,
                maxSpeedKmh: maxSpeedKmh,
                bicycleProfile: bicycleProfile,
                arrivalNetworkMode: arrivalNetworkMode,
                finalGeodesicDistanceM: finalGeodesicDistanceM,
                finalWeightedAccuracyM: finalWeightedAccuracyM,
                satellitesUsed: satellitesUsed,
                l5LockCount: l5LockCount,
                qzssLockCount: qzssLockCount,
                meanBasebandCn0DbHz: meanBasebandCn0DbHz,
                spoofCheckScore: spoofCheckScore,
                gnssStallRecoveries: gnssStallRecoveries,
                hasGpxTrack: hasGpxTrack,
                skyplotJson: skyplotJson,
                seasonCommitRoot: seasonCommitRoot,
                merkleProofJson: merkleProofJson,
                prevEntrySha512: prevEntrySha512,
                entrySha512: entrySha512,
                keystoreEcdsaSigBase64: keystoreEcdsaSigBase64,
                rowid: rowid,
              ),
          withReferenceMapper: (p0) => p0
              .map(
                (e) => (
                  e.readTable<
                    $ItizuArrivalRecordsTableTable,
                    ItizuArrivalRecordsTableData
                  >(table),
                  BaseReferences<
                    _$AppDatabase,
                    $ItizuArrivalRecordsTableTable,
                    ItizuArrivalRecordsTableData
                  >(db, table, e),
                ),
              )
              .toList(),
          prefetchHooksCallback: null,
        ),
      );
}

typedef $$ItizuArrivalRecordsTableTableProcessedTableManager =
    ProcessedTableManager<
      _$AppDatabase,
      $ItizuArrivalRecordsTableTable,
      ItizuArrivalRecordsTableData,
      $$ItizuArrivalRecordsTableTableFilterComposer,
      $$ItizuArrivalRecordsTableTableOrderingComposer,
      $$ItizuArrivalRecordsTableTableAnnotationComposer,
      $$ItizuArrivalRecordsTableTableCreateCompanionBuilder,
      $$ItizuArrivalRecordsTableTableUpdateCompanionBuilder,
      (
        ItizuArrivalRecordsTableData,
        BaseReferences<
          _$AppDatabase,
          $ItizuArrivalRecordsTableTable,
          ItizuArrivalRecordsTableData
        >,
      ),
      ItizuArrivalRecordsTableData,
      PrefetchHooks Function()
    >;
typedef $$ItizuTrackPointsTableTableCreateCompanionBuilder =
    ItizuTrackPointsTableCompanion Function({
      required String missionId,
      required int seq,
      required int timestampUtcMs,
      required int elapsedMs,
      required double lat,
      required double lon,
      required double elevationM,
      required double speedMps,
      required double accuracyM,
      required bool isOfflineGnss,
      required double cumulativeDistanceM,
      Value<int> rowid,
    });
typedef $$ItizuTrackPointsTableTableUpdateCompanionBuilder =
    ItizuTrackPointsTableCompanion Function({
      Value<String> missionId,
      Value<int> seq,
      Value<int> timestampUtcMs,
      Value<int> elapsedMs,
      Value<double> lat,
      Value<double> lon,
      Value<double> elevationM,
      Value<double> speedMps,
      Value<double> accuracyM,
      Value<bool> isOfflineGnss,
      Value<double> cumulativeDistanceM,
      Value<int> rowid,
    });

class $$ItizuTrackPointsTableTableFilterComposer
    extends Composer<_$AppDatabase, $ItizuTrackPointsTableTable> {
  $$ItizuTrackPointsTableTableFilterComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnFilters<String> get missionId => $composableBuilder(
    column: $table.missionId,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get seq => $composableBuilder(
    column: $table.seq,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get timestampUtcMs => $composableBuilder(
    column: $table.timestampUtcMs,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get elapsedMs => $composableBuilder(
    column: $table.elapsedMs,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get lat => $composableBuilder(
    column: $table.lat,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get lon => $composableBuilder(
    column: $table.lon,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get elevationM => $composableBuilder(
    column: $table.elevationM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get speedMps => $composableBuilder(
    column: $table.speedMps,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get accuracyM => $composableBuilder(
    column: $table.accuracyM,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<bool> get isOfflineGnss => $composableBuilder(
    column: $table.isOfflineGnss,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<double> get cumulativeDistanceM => $composableBuilder(
    column: $table.cumulativeDistanceM,
    builder: (column) => ColumnFilters(column),
  );
}

class $$ItizuTrackPointsTableTableOrderingComposer
    extends Composer<_$AppDatabase, $ItizuTrackPointsTableTable> {
  $$ItizuTrackPointsTableTableOrderingComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnOrderings<String> get missionId => $composableBuilder(
    column: $table.missionId,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get seq => $composableBuilder(
    column: $table.seq,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get timestampUtcMs => $composableBuilder(
    column: $table.timestampUtcMs,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get elapsedMs => $composableBuilder(
    column: $table.elapsedMs,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get lat => $composableBuilder(
    column: $table.lat,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get lon => $composableBuilder(
    column: $table.lon,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get elevationM => $composableBuilder(
    column: $table.elevationM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get speedMps => $composableBuilder(
    column: $table.speedMps,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get accuracyM => $composableBuilder(
    column: $table.accuracyM,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<bool> get isOfflineGnss => $composableBuilder(
    column: $table.isOfflineGnss,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<double> get cumulativeDistanceM => $composableBuilder(
    column: $table.cumulativeDistanceM,
    builder: (column) => ColumnOrderings(column),
  );
}

class $$ItizuTrackPointsTableTableAnnotationComposer
    extends Composer<_$AppDatabase, $ItizuTrackPointsTableTable> {
  $$ItizuTrackPointsTableTableAnnotationComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  GeneratedColumn<String> get missionId =>
      $composableBuilder(column: $table.missionId, builder: (column) => column);

  GeneratedColumn<int> get seq =>
      $composableBuilder(column: $table.seq, builder: (column) => column);

  GeneratedColumn<int> get timestampUtcMs => $composableBuilder(
    column: $table.timestampUtcMs,
    builder: (column) => column,
  );

  GeneratedColumn<int> get elapsedMs =>
      $composableBuilder(column: $table.elapsedMs, builder: (column) => column);

  GeneratedColumn<double> get lat =>
      $composableBuilder(column: $table.lat, builder: (column) => column);

  GeneratedColumn<double> get lon =>
      $composableBuilder(column: $table.lon, builder: (column) => column);

  GeneratedColumn<double> get elevationM => $composableBuilder(
    column: $table.elevationM,
    builder: (column) => column,
  );

  GeneratedColumn<double> get speedMps =>
      $composableBuilder(column: $table.speedMps, builder: (column) => column);

  GeneratedColumn<double> get accuracyM =>
      $composableBuilder(column: $table.accuracyM, builder: (column) => column);

  GeneratedColumn<bool> get isOfflineGnss => $composableBuilder(
    column: $table.isOfflineGnss,
    builder: (column) => column,
  );

  GeneratedColumn<double> get cumulativeDistanceM => $composableBuilder(
    column: $table.cumulativeDistanceM,
    builder: (column) => column,
  );
}

class $$ItizuTrackPointsTableTableTableManager
    extends
        RootTableManager<
          _$AppDatabase,
          $ItizuTrackPointsTableTable,
          ItizuTrackPointsTableData,
          $$ItizuTrackPointsTableTableFilterComposer,
          $$ItizuTrackPointsTableTableOrderingComposer,
          $$ItizuTrackPointsTableTableAnnotationComposer,
          $$ItizuTrackPointsTableTableCreateCompanionBuilder,
          $$ItizuTrackPointsTableTableUpdateCompanionBuilder,
          (
            ItizuTrackPointsTableData,
            BaseReferences<
              _$AppDatabase,
              $ItizuTrackPointsTableTable,
              ItizuTrackPointsTableData
            >,
          ),
          ItizuTrackPointsTableData,
          PrefetchHooks Function()
        > {
  $$ItizuTrackPointsTableTableTableManager(
    _$AppDatabase db,
    $ItizuTrackPointsTableTable table,
  ) : super(
        TableManagerState(
          db: db,
          table: table,
          createFilteringComposer: () =>
              $$ItizuTrackPointsTableTableFilterComposer(
                $db: db,
                $table: table,
              ),
          createOrderingComposer: () =>
              $$ItizuTrackPointsTableTableOrderingComposer(
                $db: db,
                $table: table,
              ),
          createComputedFieldComposer: () =>
              $$ItizuTrackPointsTableTableAnnotationComposer(
                $db: db,
                $table: table,
              ),
          updateCompanionCallback:
              ({
                Value<String> missionId = const Value.absent(),
                Value<int> seq = const Value.absent(),
                Value<int> timestampUtcMs = const Value.absent(),
                Value<int> elapsedMs = const Value.absent(),
                Value<double> lat = const Value.absent(),
                Value<double> lon = const Value.absent(),
                Value<double> elevationM = const Value.absent(),
                Value<double> speedMps = const Value.absent(),
                Value<double> accuracyM = const Value.absent(),
                Value<bool> isOfflineGnss = const Value.absent(),
                Value<double> cumulativeDistanceM = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => ItizuTrackPointsTableCompanion(
                missionId: missionId,
                seq: seq,
                timestampUtcMs: timestampUtcMs,
                elapsedMs: elapsedMs,
                lat: lat,
                lon: lon,
                elevationM: elevationM,
                speedMps: speedMps,
                accuracyM: accuracyM,
                isOfflineGnss: isOfflineGnss,
                cumulativeDistanceM: cumulativeDistanceM,
                rowid: rowid,
              ),
          createCompanionCallback:
              ({
                required String missionId,
                required int seq,
                required int timestampUtcMs,
                required int elapsedMs,
                required double lat,
                required double lon,
                required double elevationM,
                required double speedMps,
                required double accuracyM,
                required bool isOfflineGnss,
                required double cumulativeDistanceM,
                Value<int> rowid = const Value.absent(),
              }) => ItizuTrackPointsTableCompanion.insert(
                missionId: missionId,
                seq: seq,
                timestampUtcMs: timestampUtcMs,
                elapsedMs: elapsedMs,
                lat: lat,
                lon: lon,
                elevationM: elevationM,
                speedMps: speedMps,
                accuracyM: accuracyM,
                isOfflineGnss: isOfflineGnss,
                cumulativeDistanceM: cumulativeDistanceM,
                rowid: rowid,
              ),
          withReferenceMapper: (p0) => p0
              .map(
                (e) => (
                  e.readTable<
                    $ItizuTrackPointsTableTable,
                    ItizuTrackPointsTableData
                  >(table),
                  BaseReferences<
                    _$AppDatabase,
                    $ItizuTrackPointsTableTable,
                    ItizuTrackPointsTableData
                  >(db, table, e),
                ),
              )
              .toList(),
          prefetchHooksCallback: null,
        ),
      );
}

typedef $$ItizuTrackPointsTableTableProcessedTableManager =
    ProcessedTableManager<
      _$AppDatabase,
      $ItizuTrackPointsTableTable,
      ItizuTrackPointsTableData,
      $$ItizuTrackPointsTableTableFilterComposer,
      $$ItizuTrackPointsTableTableOrderingComposer,
      $$ItizuTrackPointsTableTableAnnotationComposer,
      $$ItizuTrackPointsTableTableCreateCompanionBuilder,
      $$ItizuTrackPointsTableTableUpdateCompanionBuilder,
      (
        ItizuTrackPointsTableData,
        BaseReferences<
          _$AppDatabase,
          $ItizuTrackPointsTableTable,
          ItizuTrackPointsTableData
        >,
      ),
      ItizuTrackPointsTableData,
      PrefetchHooks Function()
    >;
typedef $$ItizuSpotProgressTableTableCreateCompanionBuilder =
    ItizuSpotProgressTableCompanion Function({
      required int season,
      required String spotId,
      required String missionId,
      required int completedAtUtcMs,
      Value<int> rowid,
    });
typedef $$ItizuSpotProgressTableTableUpdateCompanionBuilder =
    ItizuSpotProgressTableCompanion Function({
      Value<int> season,
      Value<String> spotId,
      Value<String> missionId,
      Value<int> completedAtUtcMs,
      Value<int> rowid,
    });

class $$ItizuSpotProgressTableTableFilterComposer
    extends Composer<_$AppDatabase, $ItizuSpotProgressTableTable> {
  $$ItizuSpotProgressTableTableFilterComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnFilters<int> get season => $composableBuilder(
    column: $table.season,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get spotId => $composableBuilder(
    column: $table.spotId,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<String> get missionId => $composableBuilder(
    column: $table.missionId,
    builder: (column) => ColumnFilters(column),
  );

  ColumnFilters<int> get completedAtUtcMs => $composableBuilder(
    column: $table.completedAtUtcMs,
    builder: (column) => ColumnFilters(column),
  );
}

class $$ItizuSpotProgressTableTableOrderingComposer
    extends Composer<_$AppDatabase, $ItizuSpotProgressTableTable> {
  $$ItizuSpotProgressTableTableOrderingComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  ColumnOrderings<int> get season => $composableBuilder(
    column: $table.season,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get spotId => $composableBuilder(
    column: $table.spotId,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<String> get missionId => $composableBuilder(
    column: $table.missionId,
    builder: (column) => ColumnOrderings(column),
  );

  ColumnOrderings<int> get completedAtUtcMs => $composableBuilder(
    column: $table.completedAtUtcMs,
    builder: (column) => ColumnOrderings(column),
  );
}

class $$ItizuSpotProgressTableTableAnnotationComposer
    extends Composer<_$AppDatabase, $ItizuSpotProgressTableTable> {
  $$ItizuSpotProgressTableTableAnnotationComposer({
    required super.$db,
    required super.$table,
    super.joinBuilder,
    super.$addJoinBuilderToRootComposer,
    super.$removeJoinBuilderFromRootComposer,
  });
  GeneratedColumn<int> get season =>
      $composableBuilder(column: $table.season, builder: (column) => column);

  GeneratedColumn<String> get spotId =>
      $composableBuilder(column: $table.spotId, builder: (column) => column);

  GeneratedColumn<String> get missionId =>
      $composableBuilder(column: $table.missionId, builder: (column) => column);

  GeneratedColumn<int> get completedAtUtcMs => $composableBuilder(
    column: $table.completedAtUtcMs,
    builder: (column) => column,
  );
}

class $$ItizuSpotProgressTableTableTableManager
    extends
        RootTableManager<
          _$AppDatabase,
          $ItizuSpotProgressTableTable,
          ItizuSpotProgressTableData,
          $$ItizuSpotProgressTableTableFilterComposer,
          $$ItizuSpotProgressTableTableOrderingComposer,
          $$ItizuSpotProgressTableTableAnnotationComposer,
          $$ItizuSpotProgressTableTableCreateCompanionBuilder,
          $$ItizuSpotProgressTableTableUpdateCompanionBuilder,
          (
            ItizuSpotProgressTableData,
            BaseReferences<
              _$AppDatabase,
              $ItizuSpotProgressTableTable,
              ItizuSpotProgressTableData
            >,
          ),
          ItizuSpotProgressTableData,
          PrefetchHooks Function()
        > {
  $$ItizuSpotProgressTableTableTableManager(
    _$AppDatabase db,
    $ItizuSpotProgressTableTable table,
  ) : super(
        TableManagerState(
          db: db,
          table: table,
          createFilteringComposer: () =>
              $$ItizuSpotProgressTableTableFilterComposer(
                $db: db,
                $table: table,
              ),
          createOrderingComposer: () =>
              $$ItizuSpotProgressTableTableOrderingComposer(
                $db: db,
                $table: table,
              ),
          createComputedFieldComposer: () =>
              $$ItizuSpotProgressTableTableAnnotationComposer(
                $db: db,
                $table: table,
              ),
          updateCompanionCallback:
              ({
                Value<int> season = const Value.absent(),
                Value<String> spotId = const Value.absent(),
                Value<String> missionId = const Value.absent(),
                Value<int> completedAtUtcMs = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => ItizuSpotProgressTableCompanion(
                season: season,
                spotId: spotId,
                missionId: missionId,
                completedAtUtcMs: completedAtUtcMs,
                rowid: rowid,
              ),
          createCompanionCallback:
              ({
                required int season,
                required String spotId,
                required String missionId,
                required int completedAtUtcMs,
                Value<int> rowid = const Value.absent(),
              }) => ItizuSpotProgressTableCompanion.insert(
                season: season,
                spotId: spotId,
                missionId: missionId,
                completedAtUtcMs: completedAtUtcMs,
                rowid: rowid,
              ),
          withReferenceMapper: (p0) => p0
              .map(
                (e) => (
                  e.readTable<
                    $ItizuSpotProgressTableTable,
                    ItizuSpotProgressTableData
                  >(table),
                  BaseReferences<
                    _$AppDatabase,
                    $ItizuSpotProgressTableTable,
                    ItizuSpotProgressTableData
                  >(db, table, e),
                ),
              )
              .toList(),
          prefetchHooksCallback: null,
        ),
      );
}

typedef $$ItizuSpotProgressTableTableProcessedTableManager =
    ProcessedTableManager<
      _$AppDatabase,
      $ItizuSpotProgressTableTable,
      ItizuSpotProgressTableData,
      $$ItizuSpotProgressTableTableFilterComposer,
      $$ItizuSpotProgressTableTableOrderingComposer,
      $$ItizuSpotProgressTableTableAnnotationComposer,
      $$ItizuSpotProgressTableTableCreateCompanionBuilder,
      $$ItizuSpotProgressTableTableUpdateCompanionBuilder,
      (
        ItizuSpotProgressTableData,
        BaseReferences<
          _$AppDatabase,
          $ItizuSpotProgressTableTable,
          ItizuSpotProgressTableData
        >,
      ),
      ItizuSpotProgressTableData,
      PrefetchHooks Function()
    >;
typedef $$ItizuPrefsTableTableCreateCompanionBuilder =
    ItizuPrefsTableCompanion Function({
      required String key,
      required String value,
      required int updatedAtMs,
      Value<int> rowid,
    });
typedef $$ItizuPrefsTableTableUpdateCompanionBuilder =
    ItizuPrefsTableCompanion Function({
      Value<String> key,
      Value<String> value,
      Value<int> updatedAtMs,
      Value<int> rowid,
    });

class $$ItizuPrefsTableTableFilterComposer
    extends Composer<_$AppDatabase, $ItizuPrefsTableTable> {
  $$ItizuPrefsTableTableFilterComposer({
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

  ColumnFilters<int> get updatedAtMs => $composableBuilder(
    column: $table.updatedAtMs,
    builder: (column) => ColumnFilters(column),
  );
}

class $$ItizuPrefsTableTableOrderingComposer
    extends Composer<_$AppDatabase, $ItizuPrefsTableTable> {
  $$ItizuPrefsTableTableOrderingComposer({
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

  ColumnOrderings<int> get updatedAtMs => $composableBuilder(
    column: $table.updatedAtMs,
    builder: (column) => ColumnOrderings(column),
  );
}

class $$ItizuPrefsTableTableAnnotationComposer
    extends Composer<_$AppDatabase, $ItizuPrefsTableTable> {
  $$ItizuPrefsTableTableAnnotationComposer({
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

  GeneratedColumn<int> get updatedAtMs => $composableBuilder(
    column: $table.updatedAtMs,
    builder: (column) => column,
  );
}

class $$ItizuPrefsTableTableTableManager
    extends
        RootTableManager<
          _$AppDatabase,
          $ItizuPrefsTableTable,
          ItizuPrefsTableData,
          $$ItizuPrefsTableTableFilterComposer,
          $$ItizuPrefsTableTableOrderingComposer,
          $$ItizuPrefsTableTableAnnotationComposer,
          $$ItizuPrefsTableTableCreateCompanionBuilder,
          $$ItizuPrefsTableTableUpdateCompanionBuilder,
          (
            ItizuPrefsTableData,
            BaseReferences<
              _$AppDatabase,
              $ItizuPrefsTableTable,
              ItizuPrefsTableData
            >,
          ),
          ItizuPrefsTableData,
          PrefetchHooks Function()
        > {
  $$ItizuPrefsTableTableTableManager(
    _$AppDatabase db,
    $ItizuPrefsTableTable table,
  ) : super(
        TableManagerState(
          db: db,
          table: table,
          createFilteringComposer: () =>
              $$ItizuPrefsTableTableFilterComposer($db: db, $table: table),
          createOrderingComposer: () =>
              $$ItizuPrefsTableTableOrderingComposer($db: db, $table: table),
          createComputedFieldComposer: () =>
              $$ItizuPrefsTableTableAnnotationComposer($db: db, $table: table),
          updateCompanionCallback:
              ({
                Value<String> key = const Value.absent(),
                Value<String> value = const Value.absent(),
                Value<int> updatedAtMs = const Value.absent(),
                Value<int> rowid = const Value.absent(),
              }) => ItizuPrefsTableCompanion(
                key: key,
                value: value,
                updatedAtMs: updatedAtMs,
                rowid: rowid,
              ),
          createCompanionCallback:
              ({
                required String key,
                required String value,
                required int updatedAtMs,
                Value<int> rowid = const Value.absent(),
              }) => ItizuPrefsTableCompanion.insert(
                key: key,
                value: value,
                updatedAtMs: updatedAtMs,
                rowid: rowid,
              ),
          withReferenceMapper: (p0) => p0
              .map(
                (e) => (
                  e.readTable<$ItizuPrefsTableTable, ItizuPrefsTableData>(
                    table,
                  ),
                  BaseReferences<
                    _$AppDatabase,
                    $ItizuPrefsTableTable,
                    ItizuPrefsTableData
                  >(db, table, e),
                ),
              )
              .toList(),
          prefetchHooksCallback: null,
        ),
      );
}

typedef $$ItizuPrefsTableTableProcessedTableManager =
    ProcessedTableManager<
      _$AppDatabase,
      $ItizuPrefsTableTable,
      ItizuPrefsTableData,
      $$ItizuPrefsTableTableFilterComposer,
      $$ItizuPrefsTableTableOrderingComposer,
      $$ItizuPrefsTableTableAnnotationComposer,
      $$ItizuPrefsTableTableCreateCompanionBuilder,
      $$ItizuPrefsTableTableUpdateCompanionBuilder,
      (
        ItizuPrefsTableData,
        BaseReferences<
          _$AppDatabase,
          $ItizuPrefsTableTable,
          ItizuPrefsTableData
        >,
      ),
      ItizuPrefsTableData,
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
  $$ItizuLockStateTableTableTableManager get itizuLockStateTable =>
      $$ItizuLockStateTableTableTableManager(_db, _db.itizuLockStateTable);
  $$ItizuArrivalRecordsTableTableTableManager get itizuArrivalRecordsTable =>
      $$ItizuArrivalRecordsTableTableTableManager(
        _db,
        _db.itizuArrivalRecordsTable,
      );
  $$ItizuTrackPointsTableTableTableManager get itizuTrackPointsTable =>
      $$ItizuTrackPointsTableTableTableManager(_db, _db.itizuTrackPointsTable);
  $$ItizuSpotProgressTableTableTableManager get itizuSpotProgressTable =>
      $$ItizuSpotProgressTableTableTableManager(
        _db,
        _db.itizuSpotProgressTable,
      );
  $$ItizuPrefsTableTableTableManager get itizuPrefsTable =>
      $$ItizuPrefsTableTableTableManager(_db, _db.itizuPrefsTable);
}
