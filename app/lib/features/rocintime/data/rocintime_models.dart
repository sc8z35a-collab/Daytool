/// Immutable data models for Rocin'Time v1.0 Flutter layer.
///
/// No cryptographic keys ever cross into Dart. Passphrases live only inside
/// zeroizable `PassSecureBuffer` / `Uint8List` buffers that are wiped immediately
/// after the platform call.
library;

const int _kMaxValidUnixSeconds = 8640000000000;

String _rtStr(Object? raw, [String fallback = '']) =>
    raw is String ? raw : fallback;

bool _rtBool(Object? raw, [bool fallback = false]) =>
    raw is bool ? raw : fallback;

int _rtNonNegInt(Object? raw, [int fallback = 0]) {
  if (raw is! num || !raw.isFinite) return fallback;
  final v = raw.toInt();
  return v < 0 ? 0 : v;
}

int _rtFiniteInt(Object? raw, [int fallback = 0]) {
  if (raw is! num || !raw.isFinite) return fallback;
  return raw.toInt();
}

List<String> _rtStringList(Object? raw) {
  if (raw is! List) return const <String>[];
  return raw
      .where((e) => e != null)
      .map((e) => e.toString())
      .where((e) => e.isNotEmpty)
      .toList(growable: false);
}

DateTime _safeUtcDateTime(int unixSeconds) {
  final clamped = unixSeconds.clamp(0, _kMaxValidUnixSeconds);
  return DateTime.fromMillisecondsSinceEpoch(clamped * 1000, isUtc: true);
}

double _finiteDouble(Object? raw, {double fallback = 0.0}) {
  if (raw is! num) return fallback;
  final value = raw.toDouble();
  if (!value.isFinite) return fallback;
  return value;
}

double _unitRatio(Object? raw) => _finiteDouble(raw).clamp(0.0, 1.0);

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
    final thermal = _rtStr(m['thermalStatus']).trim();
    return RocinTimeEnvironment(
      apiLevel: _rtNonNegInt(m['apiLevel']),
      minRequiredApi: _rtNonNegInt(m['minRequiredApi'], 36),
      is64Bit: _rtBool(m['is64Bit']),
      platformSupported: _rtBool(m['platformSupported']),
      nativeAvailable: _rtBool(m['nativeAvailable']),
      nativeVersion: _rtStr(m['nativeVersion']),
      nativeLoadError: _rtStr(m['nativeLoadError']),
      secuaZ1Allowed: _rtBool(m['secuaZ1Allowed']),
      reasons: _rtStringList(m['reasons']),
      thermalStatus: thermal.isEmpty ? 'unknown' : thermal,
      thermalShouldThrottle: _rtBool(m['thermalShouldThrottle']),
      freeSpaceBytes: _rtNonNegInt(m['freeSpaceBytes']),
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
    final name = _rtStr(m['name']).trim();
    final mime = _rtStr(m['mime']).trim();
    final rawType = _rtNonNegInt(m['entryType'], 1);
    return RocinTimePickedFile(
      uri: _rtStr(m['uri']),
      name: name.isEmpty ? 'item' : name,
      mime: mime.isEmpty ? 'application/octet-stream' : mime,
      sizeBytes: _rtNonNegInt(m['sizeBytes']),
      entryType: rawType.clamp(1, 3),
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
    return RocinTimeCompatReport(
      score: _rtNonNegInt(m['score']).clamp(0, 100),
      codecSummary: _rtStr(m['codecSummary']),
      warnings: _rtStringList(m['warnings']),
    );
  }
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
    return RocinTimeQuorum(
      currentRound: _rtNonNegInt(m['currentRound']),
      unlockRound: _rtNonNegInt(m['unlockRound']),
      unlockUtcUnix: _rtNonNegInt(m['unlockUtcUnix']),
      lockRounds: _rtNonNegInt(m['lockRounds']),
      verifiedRelays: _rtStringList(m['verifiedRelays']),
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
    final sheetRaw = m['recoverySheet'];
    final List<String>? sheet = sheetRaw is List
        ? sheetRaw.where((e) => e != null).map((e) => e.toString()).toList(growable: false)
        : null;
    final savedRaw = m['saved'];
    final saved = savedRaw is Map<Object?, Object?> ? savedRaw : const <Object?, Object?>{};
    final mode = _rtStr(m['protectionMode']).trim();
    return RocinTimeSealResult(
      outputZipBytes: _rtNonNegInt(m['outputZipBytes']),
      capsuleIdHex: _rtStr(m['capsuleIdHex']),
      protectionMode: mode.isEmpty ? 'two-factor-and' : mode,
      createdRound: _rtNonNegInt(m['createdRound']),
      unlockRound: _rtNonNegInt(m['unlockRound']),
      unlockUtcUnix: _rtNonNegInt(m['unlockUtcUnix']),
      geometryTier: _rtStr(m['geometryTier']),
      recoverySheet: sheet,
      healthySuperblocks: _rtNonNegInt(m['healthySuperblocks']),
      healthRatio: _unitRatio(m['healthRatio']),
      savedRelativePath: _rtStr(saved['relativePath']),
      sourceMediaUris: _rtStringList(m['sourceMediaUris']),
      embeddedWasm: _rtBool(m['embeddedWasm']),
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
    final mode = _rtStr(m['protection_mode']).trim();
    return RocinTimeHealthSummary(
      capsuleIdHex: _rtStr(m['capsule_id_hex']),
      protectionMode: mode.isEmpty ? 'two-factor-and' : mode,
      isTestOnlyDomain: _rtBool(m['is_test_only_domain']),
      createdRound: _rtNonNegInt(m['created_round']),
      unlockRound: _rtNonNegInt(m['unlock_round']),
      unlockUtcUnix: _rtNonNegInt(m['unlock_utc_unix']),
      usedCarving: _rtBool(m['used_carving']),
      geometryTier: _rtStr(m['geometry_tier']),
      healthySuperblockCopies: _rtNonNegInt(m['healthy_superblock_copies']),
      totalShards: _rtNonNegInt(m['total_shards']),
      healthyShards: _rtNonNegInt(m['healthy_shards']),
      damagedShards: _rtNonNegInt(m['damaged_shards']),
      healthRatio: _unitRatio(m['health_ratio']),
      worstStripeMargin: _rtFiniteInt(m['worst_stripe_margin']),
      remainingBurstToleranceBytes: _rtNonNegInt(m['remaining_burst_tolerance_bytes']),
      recoverable: _rtBool(m['recoverable']),
      needsRepair: _rtBool(m['needs_repair']),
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
    final savedRaw = m['saved'];
    final saved = savedRaw is Map<Object?, Object?> ? savedRaw : const <Object?, Object?>{};
    return RocinTimeScrubResult(
      outputZipBytes: _rtNonNegInt(m['outputZipBytes']),
      repairedShards: _rtNonNegInt(m['repairedShards']),
      usedCarving: _rtBool(m['usedCarving']),
      healthySuperblocks: _rtNonNegInt(m['healthySuperblocks']),
      healthRatio: _unitRatio(m['healthRatio']),
      savedRelativePath: _rtStr(saved['relativePath']),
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
    final exportedRaw = m['exportedFiles'];
    final exported = exportedRaw is List ? exportedRaw : const <Object?>[];
    final relPaths = exported
        .whereType<Map<Object?, Object?>>()
        .map((e) => _rtStr(e['relativePath']))
        .where((s) => s.isNotEmpty)
        .toList(growable: false);
    return RocinTimeUnlockResult(
      extractedFiles: _rtStringList(m['extractedFiles']),
      repairedShards: _rtNonNegInt(m['repairedShards']),
      usedCarving: _rtBool(m['usedCarving']),
      unlockRound: _rtNonNegInt(m['unlockRound']),
      unlockUtcUnix: _rtNonNegInt(m['unlockUtcUnix']),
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
    final thermal = _rtStr(m['thermalStatus']).trim();
    return RocinTimeProgressEvent(
      operation: _rtStr(m['operation']),
      done: _rtNonNegInt(m['done']),
      total: _rtNonNegInt(m['total']),
      percent: _rtNonNegInt(m['percent']).clamp(0, 100),
      thermalStatus: thermal.isEmpty ? 'normal' : thermal,
      thermalShouldThrottle: _rtBool(m['thermalShouldThrottle']),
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
  final blocks = <String>[];
  for (final line in sheet) {
    final parts = line.trim().split('-');
    if (parts.length != 4) return false;
    blocks.addAll(parts);
  }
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
  const kib = 1024;
  const mib = 1024 * 1024;
  const gib = 1024 * 1024 * 1024;
  const tib = 1024 * 1024 * 1024 * 1024;
  if (safe < kib) return '$safe B';
  final kibVal = safe / kib;
  if (safe < mib && double.parse(kibVal.toStringAsFixed(1)) < 1024.0) {
    return '${kibVal.toStringAsFixed(1)} KiB';
  }
  final mibVal = safe / mib;
  if (safe < gib && double.parse(mibVal.toStringAsFixed(2)) < 1024.0) {
    return '${mibVal.toStringAsFixed(2)} MiB';
  }
  final gibVal = safe / gib;
  if (safe < tib && double.parse(gibVal.toStringAsFixed(2)) < 1024.0) {
    return '${gibVal.toStringAsFixed(2)} GiB';
  }
  return '${(safe / tib).toStringAsFixed(2)} TiB';
}

String formatUtcTimestamp(int unixSeconds) {
  if (unixSeconds <= 0 || unixSeconds > _kMaxValidUnixSeconds) return '—';
  final dt = DateTime.fromMillisecondsSinceEpoch(unixSeconds * 1000, isUtc: true);
  String p2(int n) => n.toString().padLeft(2, '0');
  final year = dt.year.toString().padLeft(4, '0');
  return '$year-${p2(dt.month)}-${p2(dt.day)} ${p2(dt.hour)}:${p2(dt.minute)}:${p2(dt.second)} UTC';
}
