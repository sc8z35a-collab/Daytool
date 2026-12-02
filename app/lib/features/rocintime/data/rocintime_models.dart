/// Immutable data models for Rocin'Time v1.0 Flutter layer.
///
/// No cryptographic keys ever cross into Dart. Passphrases live only inside
/// zeroizable `PassSecureBuffer` / `Uint8List` buffers that are wiped immediately
/// after the platform call.
library;

class RocinTimeEnvironment {
  const RocinTimeEnvironment({
    required this.apiLevel,
    required this.minRequiredApi,
    required this.is64Bit,
    required this.platformSupported,
    required this.nativeAvailable,
    required this.nativeVersion,
    required this.nativeLoadError,
    required this.secuaZ1Allowed,
    required this.reasons,
    required this.thermalStatus,
    required this.thermalShouldThrottle,
    required this.freeSpaceBytes,
  });

  final int apiLevel;
  final int minRequiredApi;
  final bool is64Bit;
  final bool platformSupported;
  final bool nativeAvailable;
  final String nativeVersion;
  final String nativeLoadError;
  final bool secuaZ1Allowed;
  final List<String> reasons;
  final String thermalStatus;
  final bool thermalShouldThrottle;
  final int freeSpaceBytes;

  factory RocinTimeEnvironment.fromMap(Map<Object?, Object?> m) {
    final rawReasons = (m['reasons'] as List<Object?>?) ?? const [];
    return RocinTimeEnvironment(
      apiLevel: (m['apiLevel'] as num?)?.toInt() ?? 0,
      minRequiredApi: (m['minRequiredApi'] as num?)?.toInt() ?? 36,
      is64Bit: m['is64Bit'] as bool? ?? false,
      platformSupported: m['platformSupported'] as bool? ?? false,
      nativeAvailable: m['nativeAvailable'] as bool? ?? false,
      nativeVersion: m['nativeVersion'] as String? ?? '',
      nativeLoadError: m['nativeLoadError'] as String? ?? '',
      secuaZ1Allowed: m['secuaZ1Allowed'] as bool? ?? false,
      reasons: rawReasons.map((e) => e.toString()).toList(growable: false),
      thermalStatus: m['thermalStatus'] as String? ?? 'unknown',
      thermalShouldThrottle: m['thermalShouldThrottle'] as bool? ?? false,
      freeSpaceBytes: (m['freeSpaceBytes'] as num?)?.toInt() ?? 0,
    );
  }
}

class RocinTimePickedFile {
  const RocinTimePickedFile({
    required this.uri,
    required this.name,
    required this.mime,
    required this.sizeBytes,
    required this.entryType,
    this.compatScore,
    this.compatSummary,
    this.compatWarnings = const [],
  });

  final String uri;
  final String name;
  final String mime;
  final int sizeBytes;
  /// 1 = TextUtf8, 2 = Jpeg, 3 = Video
  final int entryType;
  final int? compatScore;
  final String? compatSummary;
  final List<String> compatWarnings;

  RocinTimePickedFile copyWith({
    int? compatScore,
    String? compatSummary,
    List<String>? compatWarnings,
  }) {
    return RocinTimePickedFile(
      uri: uri,
      name: name,
      mime: mime,
      sizeBytes: sizeBytes,
      entryType: entryType,
      compatScore: compatScore ?? this.compatScore,
      compatSummary: compatSummary ?? this.compatSummary,
      compatWarnings: compatWarnings ?? this.compatWarnings,
    );
  }

  factory RocinTimePickedFile.fromMap(Map<Object?, Object?> m) {
    return RocinTimePickedFile(
      uri: m['uri'] as String? ?? '',
      name: m['name'] as String? ?? 'item',
      mime: m['mime'] as String? ?? 'application/octet-stream',
      sizeBytes: (m['sizeBytes'] as num?)?.toInt() ?? 0,
      entryType: (m['entryType'] as num?)?.toInt() ?? 1,
    );
  }
}

class RocinTimeCompatReport {
  const RocinTimeCompatReport({
    required this.score,
    required this.codecSummary,
    required this.warnings,
  });

  final int score;
  final String codecSummary;
  final List<String> warnings;

  factory RocinTimeCompatReport.fromMap(Map<Object?, Object?> m) {
    final raw = (m['warnings'] as List<Object?>?) ?? const [];
    return RocinTimeCompatReport(
      score: (m['score'] as num?)?.toInt() ?? 0,
      codecSummary: m['codecSummary'] as String? ?? '',
      warnings: raw.map((e) => e.toString()).toList(growable: false),
    );
  }
}

const int _kMaxValidUnixSeconds = 8640000000000;

DateTime _safeUtcDateTime(int unixSeconds) {
  final clamped = unixSeconds.clamp(0, _kMaxValidUnixSeconds);
  return DateTime.fromMillisecondsSinceEpoch(clamped * 1000, isUtc: true);
}

double _finiteDouble(Object? raw, {double fallback = 0.0}) {
  final value = (raw as num?)?.toDouble();
  if (value == null || !value.isFinite) return fallback;
  return value;
}

class RocinTimeQuorum {
  const RocinTimeQuorum({
    required this.currentRound,
    required this.unlockRound,
    required this.unlockUtcUnix,
    required this.lockRounds,
    required this.verifiedRelays,
  });

  final int currentRound;
  final int unlockRound;
  final int unlockUtcUnix;
  final int lockRounds;
  final List<String> verifiedRelays;

  DateTime get unlockUtcDateTime => _safeUtcDateTime(unlockUtcUnix);

  factory RocinTimeQuorum.fromMap(Map<Object?, Object?> m) {
    final relays = (m['verifiedRelays'] as List<Object?>?) ?? const [];
    return RocinTimeQuorum(
      currentRound: (m['currentRound'] as num?)?.toInt() ?? 0,
      unlockRound: (m['unlockRound'] as num?)?.toInt() ?? 0,
      unlockUtcUnix: (m['unlockUtcUnix'] as num?)?.toInt() ?? 0,
      lockRounds: (m['lockRounds'] as num?)?.toInt() ?? 0,
      verifiedRelays: relays.map((e) => e.toString()).toList(growable: false),
    );
  }
}

class RocinTimeSealResult {
  const RocinTimeSealResult({
    required this.outputZipBytes,
    required this.capsuleIdHex,
    required this.protectionMode,
    required this.createdRound,
    required this.unlockRound,
    required this.unlockUtcUnix,
    required this.geometryTier,
    required this.recoverySheet,
    required this.healthySuperblocks,
    required this.healthRatio,
    required this.savedRelativePath,
    required this.sourceMediaUris,
    this.embeddedWasm = false,
  });

  final int outputZipBytes;
  final String capsuleIdHex;
  final String protectionMode;
  final int createdRound;
  final int unlockRound;
  final int unlockUtcUnix;
  final String geometryTier;
  final List<String>? recoverySheet;
  final int healthySuperblocks;
  final double healthRatio;
  final String savedRelativePath;
  final List<String> sourceMediaUris;
  final bool embeddedWasm;

  RocinTimeSealResult clearRecoverySheet() => RocinTimeSealResult(
        outputZipBytes: outputZipBytes,
        capsuleIdHex: capsuleIdHex,
        protectionMode: protectionMode,
        createdRound: createdRound,
        unlockRound: unlockRound,
        unlockUtcUnix: unlockUtcUnix,
        geometryTier: geometryTier,
        recoverySheet: null,
        healthySuperblocks: healthySuperblocks,
        healthRatio: healthRatio,
        savedRelativePath: savedRelativePath,
        sourceMediaUris: sourceMediaUris,
        embeddedWasm: embeddedWasm,
      );

  factory RocinTimeSealResult.fromMap(Map<Object?, Object?> m) {
    final sheetRaw = m['recoverySheet'] as List<Object?>?;
    final saved = (m['saved'] as Map<Object?, Object?>?) ?? const {};
    final uris = (m['sourceMediaUris'] as List<Object?>?) ?? const [];
    return RocinTimeSealResult(
      outputZipBytes: (m['outputZipBytes'] as num?)?.toInt() ?? 0,
      capsuleIdHex: m['capsuleIdHex'] as String? ?? '',
      protectionMode: m['protectionMode'] as String? ?? 'two-factor-and',
      createdRound: (m['createdRound'] as num?)?.toInt() ?? 0,
      unlockRound: (m['unlockRound'] as num?)?.toInt() ?? 0,
      unlockUtcUnix: (m['unlockUtcUnix'] as num?)?.toInt() ?? 0,
      geometryTier: m['geometryTier'] as String? ?? '',
      recoverySheet: sheetRaw?.map((e) => e.toString()).toList(growable: false),
      healthySuperblocks: (m['healthySuperblocks'] as num?)?.toInt() ?? 0,
      healthRatio: _finiteDouble(m['healthRatio']),
      savedRelativePath: saved['relativePath'] as String? ?? '',
      sourceMediaUris: uris.map((e) => e.toString()).toList(growable: false),
      embeddedWasm: m['embeddedWasm'] as bool? ?? false,
    );
  }
}

class RocinTimeHealthSummary {
  const RocinTimeHealthSummary({
    required this.capsuleIdHex,
    required this.protectionMode,
    required this.isTestOnlyDomain,
    required this.createdRound,
    required this.unlockRound,
    required this.unlockUtcUnix,
    required this.usedCarving,
    required this.geometryTier,
    required this.healthySuperblockCopies,
    required this.totalShards,
    required this.healthyShards,
    required this.damagedShards,
    required this.healthRatio,
    required this.worstStripeMargin,
    required this.remainingBurstToleranceBytes,
    required this.recoverable,
    required this.needsRepair,
  });

  final String capsuleIdHex;
  final String protectionMode;
  final bool isTestOnlyDomain;
  final int createdRound;
  final int unlockRound;
  final int unlockUtcUnix;
  final bool usedCarving;
  final String geometryTier;
  final int healthySuperblockCopies;
  final int totalShards;
  final int healthyShards;
  final int damagedShards;
  final double healthRatio;
  final int worstStripeMargin;
  final int remainingBurstToleranceBytes;
  final bool recoverable;
  final bool needsRepair;

  bool get isTwoFactor => protectionMode == 'two-factor-and';

  DateTime get unlockUtcDateTime => _safeUtcDateTime(unlockUtcUnix);

  factory RocinTimeHealthSummary.fromMap(Map<Object?, Object?> m) {
    return RocinTimeHealthSummary(
      capsuleIdHex: m['capsule_id_hex'] as String? ?? '',
      protectionMode: m['protection_mode'] as String? ?? 'two-factor-and',
      isTestOnlyDomain: m['is_test_only_domain'] as bool? ?? false,
      createdRound: (m['created_round'] as num?)?.toInt() ?? 0,
      unlockRound: (m['unlock_round'] as num?)?.toInt() ?? 0,
      unlockUtcUnix: (m['unlock_utc_unix'] as num?)?.toInt() ?? 0,
      usedCarving: m['used_carving'] as bool? ?? false,
      geometryTier: m['geometry_tier'] as String? ?? '',
      healthySuperblockCopies: (m['healthy_superblock_copies'] as num?)?.toInt() ?? 0,
      totalShards: (m['total_shards'] as num?)?.toInt() ?? 0,
      healthyShards: (m['healthy_shards'] as num?)?.toInt() ?? 0,
      damagedShards: (m['damaged_shards'] as num?)?.toInt() ?? 0,
      healthRatio: _finiteDouble(m['health_ratio']),
      worstStripeMargin: (m['worst_stripe_margin'] as num?)?.toInt() ?? 0,
      remainingBurstToleranceBytes:
          (m['remaining_burst_tolerance_bytes'] as num?)?.toInt() ?? 0,
      recoverable: m['recoverable'] as bool? ?? false,
      needsRepair: m['needs_repair'] as bool? ?? false,
    );
  }
}

class RocinTimeScrubResult {
  const RocinTimeScrubResult({
    required this.outputZipBytes,
    required this.repairedShards,
    required this.usedCarving,
    required this.healthySuperblocks,
    required this.healthRatio,
    required this.savedRelativePath,
  });

  final int outputZipBytes;
  final int repairedShards;
  final bool usedCarving;
  final int healthySuperblocks;
  final double healthRatio;
  final String savedRelativePath;

  factory RocinTimeScrubResult.fromMap(Map<Object?, Object?> m) {
    final saved = (m['saved'] as Map<Object?, Object?>?) ?? const {};
    return RocinTimeScrubResult(
      outputZipBytes: (m['outputZipBytes'] as num?)?.toInt() ?? 0,
      repairedShards: (m['repairedShards'] as num?)?.toInt() ?? 0,
      usedCarving: m['usedCarving'] as bool? ?? false,
      healthySuperblocks: (m['healthySuperblocks'] as num?)?.toInt() ?? 0,
      healthRatio: _finiteDouble(m['healthRatio']),
      savedRelativePath: saved['relativePath'] as String? ?? '',
    );
  }
}

class RocinTimeUnlockResult {
  const RocinTimeUnlockResult({
    required this.extractedFiles,
    required this.repairedShards,
    required this.usedCarving,
    required this.unlockRound,
    required this.unlockUtcUnix,
    required this.exportedRelativePaths,
  });

  final List<String> extractedFiles;
  final int repairedShards;
  final bool usedCarving;
  final int unlockRound;
  final int unlockUtcUnix;
  final List<String> exportedRelativePaths;

  factory RocinTimeUnlockResult.fromMap(Map<Object?, Object?> m) {
    final files = (m['extractedFiles'] as List<Object?>?) ?? const [];
    final exported = (m['exportedFiles'] as List<Object?>?) ?? const [];
    final relPaths = exported
        .whereType<Map<Object?, Object?>>()
        .map((e) => e['relativePath']?.toString() ?? '')
        .where((s) => s.isNotEmpty)
        .toList(growable: false);
    return RocinTimeUnlockResult(
      extractedFiles: files.map((e) => e.toString()).toList(growable: false),
      repairedShards: (m['repairedShards'] as num?)?.toInt() ?? 0,
      usedCarving: m['usedCarving'] as bool? ?? false,
      unlockRound: (m['unlockRound'] as num?)?.toInt() ?? 0,
      unlockUtcUnix: (m['unlockUtcUnix'] as num?)?.toInt() ?? 0,
      exportedRelativePaths: relPaths,
    );
  }
}

class RocinTimeProgressEvent {
  const RocinTimeProgressEvent({
    required this.operation,
    required this.done,
    required this.total,
    required this.percent,
    required this.thermalStatus,
    required this.thermalShouldThrottle,
  });

  final String operation;
  final int done;
  final int total;
  final int percent;
  final String thermalStatus;
  final bool thermalShouldThrottle;

  factory RocinTimeProgressEvent.fromMap(Map<Object?, Object?> m) {
    return RocinTimeProgressEvent(
      operation: m['operation'] as String? ?? '',
      done: (m['done'] as num?)?.toInt() ?? 0,
      total: (m['total'] as num?)?.toInt() ?? 0,
      percent: ((m['percent'] as num?)?.toInt() ?? 0).clamp(0, 100),
      thermalStatus: m['thermalStatus'] as String? ?? 'normal',
      thermalShouldThrottle: m['thermalShouldThrottle'] as bool? ?? false,
    );
  }
}

/// Pure-Dart Crockford Base32 3-block dry-run confirmation quiz verifier
/// (matches `rocintime_core::kdf::verify_recovery_quiz` normalization).
bool verifyRecoveryQuizLocal(
  List<String> sheet,
  List<int> blockIndices,
  List<String> answers,
) {
  if (sheet.length != 4 || blockIndices.length != 3 || answers.length != 3) {
    return false;
  }
  if (blockIndices.toSet().length != 3) {
    return false;
  }
  final blocks = sheet.expand((line) => line.split('-')).toList(growable: false);
  if (blocks.length != 16) return false;
  for (var i = 0; i < 3; i++) {
    final idx = blockIndices[i];
    if (idx < 0 || idx >= 16) return false;
    final expected = blocks[idx].trim().toUpperCase();
    if (expected.isEmpty) return false;
    final norm = answers[i]
        .trim()
        .toUpperCase()
        .replaceAll('O', '0')
        .replaceAll('I', '1')
        .replaceAll('L', '1');
    if (norm != expected) return false;
  }
  return true;
}

String formatBytesHuman(int bytes) {
  final safe = bytes < 0 ? 0 : bytes;
  if (safe < 1024) return '$safe B';
  if (safe < 1024 * 1024) return '${(safe / 1024).toStringAsFixed(1)} KiB';
  if (safe < 1024 * 1024 * 1024) {
    return '${(safe / (1024 * 1024)).toStringAsFixed(2)} MiB';
  }
  return '${(safe / (1024 * 1024 * 1024)).toStringAsFixed(2)} GiB';
}

String formatUtcTimestamp(int unixSeconds) {
  if (unixSeconds <= 0 || unixSeconds > _kMaxValidUnixSeconds) return '—';
  final dt = DateTime.fromMillisecondsSinceEpoch(unixSeconds * 1000, isUtc: true);
  String p2(int n) => n.toString().padLeft(2, '0');
  return '${dt.year}-${p2(dt.month)}-${p2(dt.day)} ${p2(dt.hour)}:${p2(dt.minute)}:${p2(dt.second)} UTC';
}
