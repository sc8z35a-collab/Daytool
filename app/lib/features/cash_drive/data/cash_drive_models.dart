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
    final rawIssues = json['knownIssues'];
    return CashDrivePostMortem(
      summary: (json['summary'] as String? ?? '').trim(),
      knownIssues: rawIssues is List
          ? rawIssues.map((e) => e.toString().trim()).where((e) => e.isNotEmpty).toList()
          : const [],
      shelvedYear: (json['shelvedYear'] as num?)?.toInt() ?? 2026,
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
      wasm: json['wasm'] as bool? ?? false,
      failureCapsule: json['failureCapsule'] as bool? ?? false,
      targetFps: (json['targetFps'] as num?)?.toInt() ?? 60,
      orientation: json['orientation'] as String? ?? 'adaptive',
      maxMemoryMb: (json['maxMemoryMb'] as num?)?.toInt() ?? 256,
      maxSaveMb: (json['maxSaveMb'] as num?)?.toInt() ?? 16,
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
      assetPath: json['assetPath'] as String? ?? '',
      sizeBytes: (json['sizeBytes'] as num?)?.toInt() ?? 0,
      uncompressedBytes: (json['uncompressedBytes'] as num?)?.toInt() ?? 0,
      fileCount: (json['fileCount'] as num?)?.toInt() ?? 0,
      sha256: json['sha256'] as String? ?? '',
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
      id: json['id'] as String? ?? '',
      title: json['title'] as String? ?? '',
      version: json['version'] as String? ?? '0.1.0',
      category: CashDriveCategory.fromId(json['category'] as String? ?? ''),
      runtime: CashDriveRuntime.fromId(json['runtime'] as String? ?? ''),
      status: CashDriveEntryStatus.fromId(json['status'] as String? ?? ''),
      license: json['license'] as String? ?? '',
      thirdPartyNotices: json['thirdPartyNotices'] as String? ?? '',
      entrypoint: json['entrypoint'] as String? ?? '',
      postMortem: CashDrivePostMortem.fromJson(
        (json['postMortem'] as Map?)?.cast<String, dynamic>() ?? const {},
      ),
      capabilities: CashDriveCapabilities.fromJson(
        (json['capabilities'] as Map?)?.cast<String, dynamic>() ?? const {},
      ),
      packageInfo: CashDrivePackageInfo.fromJson(
        (json['package'] as Map?)?.cast<String, dynamic>() ?? const {},
      ),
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
    return CashDriveEntryRuntimeState(
      entryId: map['entryId'] as String? ?? '',
      launchCount: (map['launchCount'] as num?)?.toInt() ?? 0,
      totalSurvivalMs: (map['totalSurvivalMs'] as num?)?.toInt() ?? 0,
      abnormalExitCount: (map['abnormalExitCount'] as num?)?.toInt() ?? 0,
      memoryLimiterKills: (map['memoryLimiterKills'] as num?)?.toInt() ?? 0,
      thermalThrottleHits: (map['thermalThrottleHits'] as num?)?.toInt() ?? 0,
      quarantineCount: (map['quarantineCount'] as num?)?.toInt() ?? 0,
      quarantined: map['quarantined'] as bool? ?? false,
      peakRssKb: (map['peakRssKb'] as num?)?.toInt() ?? 0,
      lastExitReason: map['lastExitReason'] as String? ?? '',
      lastLaunchedAtMs: (map['lastLaunchedAtMs'] as num?)?.toInt() ?? 0,
      pacingMode: CashDriveFramePacingMode.fromId(map['pacingMode'] as String?),
      epitaphJa: map['epitaphJa'] as String? ?? '未起動（生存記録なし）',
      saveSizeBytes: (map['saveSizeBytes'] as num?)?.toInt() ?? 0,
      capsuleCount: (map['capsuleCount'] as num?)?.toInt() ?? 0,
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
      capsuleId: map['capsuleId'] as String? ?? '',
      entryId: map['entryId'] as String? ?? '',
      createdAtMs: (map['createdAtMs'] as num?)?.toInt() ?? 0,
      seedHex: map['seedHex'] as String? ?? '',
      exitReason: map['exitReason'] as String? ?? '',
      effectiveFps: (map['effectiveFps'] as num?)?.toInt() ?? 60,
      eventCount: (map['eventCount'] as num?)?.toInt() ?? 0,
      sizeBytes: (map['sizeBytes'] as num?)?.toInt() ?? 0,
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
    final rawReasons = map['reasons'];
    return CashDriveEnvironment(
      apiLevel: (map['apiLevel'] as num?)?.toInt() ?? 0,
      minRequiredApi: (map['minRequiredApi'] as num?)?.toInt() ?? 36,
      is64Bit: map['is64Bit'] as bool? ?? false,
      trustTier: map['trustTier'] as String? ?? 'tier_c',
      platformSupported: map['platformSupported'] as bool? ?? false,
      catalogReadable: map['catalogReadable'] as bool? ?? true,
      executionAllowed: map['executionAllowed'] as bool? ?? false,
      reasons: rawReasons is List ? rawReasons.map((e) => e.toString()).toList() : const [],
      manifestPinVerified: map['manifestPinVerified'] as bool? ?? false,
      manifestSha256: map['manifestSha256'] as String? ?? '',
      mainProcessWebViewDisabled: map['mainProcessWebViewDisabled'] as bool? ?? false,
      runnerProcessVerified: map['runnerProcessVerified'] as bool? ?? false,
      brokerServiceVerified: map['brokerServiceVerified'] as bool? ?? false,
      quarantineIsolatedProcessVerified: map['quarantineIsolatedProcessVerified'] as bool? ?? false,
      isolationDetailJa: map['isolationDetailJa'] as String? ?? '',
    );
  }
}
