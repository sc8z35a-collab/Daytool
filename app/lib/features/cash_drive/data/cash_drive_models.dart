import 'package:flutter/foundation.dart';

enum CashDriveCategory {
  homemadeGame('homemade_game', '自作ゲーム'),
  shelvedApp('shelved_app', 'お蔵入りアプリ'),
  prototype('prototype', '試作・実験');

  const CashDriveCategory(this.id, this.labelJa);
  final String id;
  final String labelJa;

  static CashDriveCategory fromId(String raw) =>
      values.firstWhere((e) => e.id == raw, orElse: () => CashDriveCategory.prototype);
}

enum CashDriveRuntime {
  webSandbox('web_sandbox', '隔離 WebView'),
  flutterModule('flutter_module', 'Flutter ネイティブ');

  const CashDriveRuntime(this.id, this.labelJa);
  final String id;
  final String labelJa;

  static CashDriveRuntime fromId(String raw) =>
      values.firstWhere((e) => e.id == raw, orElse: () => CashDriveRuntime.webSandbox);
}

enum CashDriveEntryStatus {
  alpha('alpha', '試作'),
  incomplete('incomplete', '未完成'),
  frozen('frozen', '凍結'),
  knownBroken('known_broken', '破損あり'),
  experimental('experimental', '実験');

  const CashDriveEntryStatus(this.id, this.labelJa);
  final String id;
  final String labelJa;

  static CashDriveEntryStatus fromId(String raw) =>
      values.firstWhere((e) => e.id == raw, orElse: () => CashDriveEntryStatus.frozen);
}

/// Novel Idea #4 (Q27:A): Retro Frame-Pacing Governor modes.
enum CashDriveFramePacingMode {
  auto('auto', '自動'),
  fps120('fps_120', '120Hz'),
  fps60('fps_60', '60Hz'),
  fps30('fps_30', '30Hz');

  const CashDriveFramePacingMode(this.id, this.shortLabel);
  final String id;
  final String shortLabel;

  static CashDriveFramePacingMode fromId(String? raw) =>
      values.firstWhere((e) => e.id == raw, orElse: () => CashDriveFramePacingMode.auto);
}

String _cdStr(Object? raw, [String fallback = '']) {
  if (raw is String) return raw;
  return fallback;
}

bool _cdBool(Object? raw, [bool fallback = false]) {
  if (raw is bool) return raw;
  return fallback;
}

int _cdNonNegInt(Object? raw, [int fallback = 0]) {
  if (raw is! num || !raw.isFinite) return fallback;
  final v = raw.toInt();
  return v < 0 ? 0 : v;
}

int _cdPositiveInt(Object? raw, int fallback, {int? max}) {
  if (raw is! num || !raw.isFinite) return fallback;
  final v = raw.toInt();
  if (v <= 0) return fallback;
  if (max != null && v > max) return max;
  return v;
}

Map<String, dynamic> _cdMap(Object? raw) {
  if (raw is! Map) return const <String, dynamic>{};
  final out = <String, dynamic>{};
  raw.forEach((k, v) {
    if (k != null) out[k.toString()] = v;
  });
  return out;
}

List<String> _cdStringList(Object? raw) {
  if (raw is! List) return const <String>[];
  return raw
      .where((e) => e != null)
      .map((e) => e.toString().trim())
      .where((e) => e.isNotEmpty)
      .toList(growable: false);
}

@immutable
class CashDrivePostMortem {
  const CashDrivePostMortem({
    required this.summary,
    required this.knownIssues,
    required this.shelvedYear,
  });

  final String summary;
  final List<String> knownIssues;
  final int shelvedYear;

  factory CashDrivePostMortem.fromJson(Map<String, dynamic> json) {
    return CashDrivePostMortem(
      summary: _cdStr(json['summary']).trim(),
      knownIssues: _cdStringList(json['knownIssues']),
      shelvedYear: _cdPositiveInt(json['shelvedYear'], 2026, max: 9999),
    );
  }
}

@immutable
class CashDriveCapabilities {
  const CashDriveCapabilities({
    required this.wasm,
    required this.failureCapsule,
    required this.targetFps,
    required this.orientation,
    required this.maxMemoryMb,
    required this.maxSaveMb,
  });

  final bool wasm;
  final bool failureCapsule;
  final int targetFps;
  final String orientation;
  final int maxMemoryMb;
  final int maxSaveMb;

  factory CashDriveCapabilities.fromJson(Map<String, dynamic> json) {
    return CashDriveCapabilities(
      wasm: _cdBool(json['wasm']),
      failureCapsule: _cdBool(json['failureCapsule']),
      targetFps: _cdPositiveInt(json['targetFps'], 60, max: 240),
      orientation: _cdStr(json['orientation'], 'adaptive'),
      maxMemoryMb: _cdPositiveInt(json['maxMemoryMb'], 256, max: 8192),
      maxSaveMb: _cdPositiveInt(json['maxSaveMb'], 16, max: 1024),
    );
  }
}

@immutable
class CashDrivePackageInfo {
  const CashDrivePackageInfo({
    required this.assetPath,
    required this.sizeBytes,
    required this.uncompressedBytes,
    required this.fileCount,
    required this.sha256,
  });

  final String assetPath;
  final int sizeBytes;
  final int uncompressedBytes;
  final int fileCount;
  final String sha256;

  factory CashDrivePackageInfo.fromJson(Map<String, dynamic> json) {
    return CashDrivePackageInfo(
      assetPath: _cdStr(json['assetPath']),
      sizeBytes: _cdNonNegInt(json['sizeBytes']),
      uncompressedBytes: _cdNonNegInt(json['uncompressedBytes']),
      fileCount: _cdNonNegInt(json['fileCount']),
      sha256: _cdStr(json['sha256']),
    );
  }
}

@immutable
class CashDriveEntry {
  const CashDriveEntry({
    required this.id,
    required this.title,
    required this.version,
    required this.category,
    required this.runtime,
    required this.status,
    required this.license,
    required this.thirdPartyNotices,
    required this.entrypoint,
    required this.postMortem,
    required this.capabilities,
    required this.packageInfo,
  });

  final String id;
  final String title;
  final String version;
  final CashDriveCategory category;
  final CashDriveRuntime runtime;
  final CashDriveEntryStatus status;
  final String license;
  final String thirdPartyNotices;
  final String entrypoint;
  final CashDrivePostMortem postMortem;
  final CashDriveCapabilities capabilities;
  final CashDrivePackageInfo packageInfo;

  factory CashDriveEntry.fromJson(Map<String, dynamic> json) {
    return CashDriveEntry(
      id: _cdStr(json['id']),
      title: _cdStr(json['title']),
      version: _cdStr(json['version'], '0.1.0'),
      category: CashDriveCategory.fromId(_cdStr(json['category'])),
      runtime: CashDriveRuntime.fromId(_cdStr(json['runtime'])),
      status: CashDriveEntryStatus.fromId(_cdStr(json['status'])),
      license: _cdStr(json['license']),
      thirdPartyNotices: _cdStr(json['thirdPartyNotices']),
      entrypoint: _cdStr(json['entrypoint']),
      postMortem: CashDrivePostMortem.fromJson(_cdMap(json['postMortem'])),
      capabilities: CashDriveCapabilities.fromJson(_cdMap(json['capabilities'])),
      packageInfo: CashDrivePackageInfo.fromJson(_cdMap(json['package'])),
    );
  }
}

@immutable
class CashDriveEntryRuntimeState {
  const CashDriveEntryRuntimeState({
    required this.entryId,
    this.launchCount = 0,
    this.totalSurvivalMs = 0,
    this.abnormalExitCount = 0,
    this.memoryLimiterKills = 0,
    this.thermalThrottleHits = 0,
    this.quarantineCount = 0,
    this.quarantined = false,
    this.peakRssKb = 0,
    this.lastExitReason = '',
    this.lastLaunchedAtMs = 0,
    this.pacingMode = CashDriveFramePacingMode.auto,
    this.epitaphJa = '未起動（生存記録なし）',
    this.saveSizeBytes = 0,
    this.capsuleCount = 0,
  });

  final String entryId;
  final int launchCount;
  final int totalSurvivalMs;
  final int abnormalExitCount;
  final int memoryLimiterKills;
  final int thermalThrottleHits;
  final int quarantineCount;
  final bool quarantined;
  final int peakRssKb;
  final String lastExitReason;
  final int lastLaunchedAtMs;
  final CashDriveFramePacingMode pacingMode;
  final String epitaphJa;
  final int saveSizeBytes;
  final int capsuleCount;

  factory CashDriveEntryRuntimeState.fromMap(Map<String, dynamic> map) {
    final epitaph = _cdStr(map['epitaphJa']);
    return CashDriveEntryRuntimeState(
      entryId: _cdStr(map['entryId']),
      launchCount: _cdNonNegInt(map['launchCount']),
      totalSurvivalMs: _cdNonNegInt(map['totalSurvivalMs']),
      abnormalExitCount: _cdNonNegInt(map['abnormalExitCount']),
      memoryLimiterKills: _cdNonNegInt(map['memoryLimiterKills']),
      thermalThrottleHits: _cdNonNegInt(map['thermalThrottleHits']),
      quarantineCount: _cdNonNegInt(map['quarantineCount']),
      quarantined: _cdBool(map['quarantined']),
      peakRssKb: _cdNonNegInt(map['peakRssKb']),
      lastExitReason: _cdStr(map['lastExitReason']),
      lastLaunchedAtMs: _cdNonNegInt(map['lastLaunchedAtMs']),
      pacingMode: CashDriveFramePacingMode.fromId(_cdStr(map['pacingMode'])),
      epitaphJa: epitaph.isEmpty ? '未起動（生存記録なし）' : epitaph,
      saveSizeBytes: _cdNonNegInt(map['saveSizeBytes']),
      capsuleCount: _cdNonNegInt(map['capsuleCount']),
    );
  }
}

@immutable
class CashDriveFailureCapsule {
  const CashDriveFailureCapsule({
    required this.capsuleId,
    required this.entryId,
    required this.createdAtMs,
    required this.seedHex,
    required this.exitReason,
    required this.effectiveFps,
    required this.eventCount,
    required this.sizeBytes,
  });

  final String capsuleId;
  final String entryId;
  final int createdAtMs;
  final String seedHex;
  final String exitReason;
  final int effectiveFps;
  final int eventCount;
  final int sizeBytes;

  factory CashDriveFailureCapsule.fromMap(Map<String, dynamic> map) {
    return CashDriveFailureCapsule(
      capsuleId: _cdStr(map['capsuleId']),
      entryId: _cdStr(map['entryId']),
      createdAtMs: _cdNonNegInt(map['createdAtMs']),
      seedHex: _cdStr(map['seedHex']),
      exitReason: _cdStr(map['exitReason']),
      effectiveFps: _cdPositiveInt(map['effectiveFps'], 60, max: 240),
      eventCount: _cdNonNegInt(map['eventCount']),
      sizeBytes: _cdNonNegInt(map['sizeBytes']),
    );
  }
}

@immutable
class CashDriveEnvironment {
  const CashDriveEnvironment({
    required this.apiLevel,
    required this.minRequiredApi,
    required this.is64Bit,
    required this.trustTier,
    required this.platformSupported,
    required this.catalogReadable,
    required this.executionAllowed,
    required this.reasons,
    required this.manifestPinVerified,
    required this.manifestSha256,
    required this.mainProcessWebViewDisabled,
    required this.runnerProcessVerified,
    required this.brokerServiceVerified,
    required this.quarantineIsolatedProcessVerified,
    required this.isolationDetailJa,
  });

  final int apiLevel;
  final int minRequiredApi;
  final bool is64Bit;
  final String trustTier;
  final bool platformSupported;
  final bool catalogReadable;
  final bool executionAllowed;
  final List<String> reasons;
  final bool manifestPinVerified;
  final String manifestSha256;
  final bool mainProcessWebViewDisabled;
  final bool runnerProcessVerified;
  final bool brokerServiceVerified;
  final bool quarantineIsolatedProcessVerified;
  final String isolationDetailJa;

  factory CashDriveEnvironment.fromMap(Map<String, dynamic> map) {
    return CashDriveEnvironment(
      apiLevel: _cdNonNegInt(map['apiLevel']),
      minRequiredApi: _cdPositiveInt(map['minRequiredApi'], 36, max: 999),
      is64Bit: _cdBool(map['is64Bit']),
      trustTier: _cdStr(map['trustTier'], 'tier_c'),
      platformSupported: _cdBool(map['platformSupported']),
      catalogReadable: _cdBool(map['catalogReadable'], true),
      executionAllowed: _cdBool(map['executionAllowed']),
      reasons: _cdStringList(map['reasons']),
      manifestPinVerified: _cdBool(map['manifestPinVerified']),
      manifestSha256: _cdStr(map['manifestSha256']),
      mainProcessWebViewDisabled: _cdBool(map['mainProcessWebViewDisabled']),
      runnerProcessVerified: _cdBool(map['runnerProcessVerified']),
      brokerServiceVerified: _cdBool(map['brokerServiceVerified']),
      quarantineIsolatedProcessVerified: _cdBool(map['quarantineIsolatedProcessVerified']),
      isolationDetailJa: _cdStr(map['isolationDetailJa']),
    );
  }
}
