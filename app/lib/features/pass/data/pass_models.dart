/// Data models of Bucket PASS 2026 (PASS) exchanged with the Kotlin / Rust layers.
library;

T _as<T>(Object? v, T fallback) => v is T ? v : fallback;

String? _optString(Object? v) => v is String ? v : null;

int _int(Object? v, [int fallback = 0]) =>
    v is num && v.isFinite ? v.toInt() : fallback;

int _nonNegInt(Object? v, [int fallback = 0]) {
  final n = _int(v, fallback);
  return n < 0 ? fallback : n;
}

int _posInt(Object? v, int fallback) {
  final n = _int(v, fallback);
  return n > 0 ? n : fallback;
}

double _double(Object? v, [double fallback = 0]) =>
    v is num && v.isFinite ? v.toDouble() : fallback;

List<String> _strings(Object? v) =>
    v is List ? v.where((e) => e != null).map((e) => '$e').toList(growable: false) : const [];

List<Object?> _list(Object? v) => v is List ? v : const [];

Map<Object?, Object?> _map(Object? v) => v is Map ? v : const {};

const Set<String> _validResumeTtls = {'24h', '7d', 'manual'};

/// Status of the vault on this device (no secrets).
class PassStatus {
  const PassStatus({
    required this.nativeAvailable,
    required this.vaultExists,
    required this.unlocked,
    required this.lockoutRemainingMs,
    required this.failCount,
    required this.tamperHalted,
    required this.tamperReason,
    required this.protectionLevel,
    required this.strongBox,
    this.nativeError,
    this.nativeVersion = '',
    this.viaRecovery = false,
    this.backPracticeDone = false,
  });

  final bool nativeAvailable;
  final String? nativeError;
  final String nativeVersion;
  final bool vaultExists;
  final bool unlocked;
  final bool viaRecovery;
  final int lockoutRemainingMs;
  final int failCount;
  final bool tamperHalted;
  final String tamperReason;
  final String protectionLevel;
  final bool strongBox;
  final bool backPracticeDone;

  factory PassStatus.fromMap(Map<Object?, Object?> m) => PassStatus(
        nativeAvailable: _as(m['nativeAvailable'], false),
        nativeError: _optString(m['nativeError']),
        nativeVersion: _as(m['nativeVersion'], ''),
        vaultExists: _as(m['vaultExists'], false),
        unlocked: _as(m['unlocked'], false),
        viaRecovery: _as(m['viaRecovery'], false),
        lockoutRemainingMs: _nonNegInt(m['lockoutRemainingMs']),
        failCount: _nonNegInt(m['failCount']),
        tamperHalted: _as(m['tamperHalted'], false),
        tamperReason: _as(m['tamperReason'], ''),
        protectionLevel: _as(m['protectionLevel'], 'AndroidKeyStore'),
        strongBox: _as(m['strongBox'], false),
        backPracticeDone: _as(m['backPracticeDone'], false),
      );
}

class PassGateResult {
  const PassGateResult({required this.allowed, required this.reasons, this.warnings = const []});

  final bool allowed;
  final List<String> reasons;
  final List<String> warnings;

  factory PassGateResult.fromMap(Map<Object?, Object?> m) => PassGateResult(
        allowed: _as(m['allowed'], false),
        reasons: _strings(m['reasons']),
        warnings: _strings(m['warnings']),
      );
}

/// The 4 levels of the built-in password judge.
enum PassJudgeLevel {
  danger('danger', '危険'),
  blocked('blocked', 'ブロック対象'),
  ok('ok', 'OK'),
  perfect('perfect', '完全OK');

  const PassJudgeLevel(this.id, this.labelJa);
  final String id;
  final String labelJa;

  bool get canRegister => this == ok || this == perfect;

  static PassJudgeLevel fromId(Object? id) =>
      values.firstWhere((e) => e.id == id, orElse: () => PassJudgeLevel.danger);
}

class PassJudgeResult {
  const PassJudgeResult({
    required this.level,
    required this.log10Guesses,
    required this.length,
    this.reasons = const [],
    this.hints = const [],
    this.hasUpper = false,
    this.hasLower = false,
    this.hasDigit = false,
    this.hasSymbol = false,
    this.uniqueRatio = 0,
  });

  final PassJudgeLevel level;
  final double log10Guesses;
  final int length;
  final List<String> reasons;
  final List<String> hints;
  final bool hasUpper;
  final bool hasLower;
  final bool hasDigit;
  final bool hasSymbol;
  final double uniqueRatio;

  bool get canRegister => level.canRegister;

  factory PassJudgeResult.fromMap(Map<Object?, Object?> m) => PassJudgeResult(
        level: PassJudgeLevel.fromId(m['level']),
        log10Guesses: _double(m['log10Guesses']),
        length: _nonNegInt(m['length']),
        reasons: _strings(m['reasonsJa']),
        hints: _strings(m['hintsJa']),
        hasUpper: _as(m['hasUpper'], false),
        hasLower: _as(m['hasLower'], false),
        hasDigit: _as(m['hasDigit'], false),
        hasSymbol: _as(m['hasSymbol'], false),
        uniqueRatio: _double(m['uniqueRatio']).clamp(0.0, 1.0),
      );
}

class PassKdfCalibration {
  const PassKdfCalibration({
    required this.mKib,
    required this.tCost,
    required this.pLanes,
    required this.estimatedMs,
    required this.slowDevice,
  });

  final int mKib;
  final int tCost;
  final int pLanes;
  final int estimatedMs;
  final bool slowDevice;

  Map<String, Object> toMap() => {'mKib': mKib, 'tCost': tCost, 'pLanes': pLanes};

  factory PassKdfCalibration.fromMap(Map<Object?, Object?> m) => PassKdfCalibration(
        mKib: _posInt(m['mKib'], 256 * 1024),
        tCost: _posInt(m['tCost'], 6),
        pLanes: _posInt(m['pLanes'], 4),
        estimatedMs: _nonNegInt(m['estimatedMs']),
        slowDevice: _as(m['slowDevice'], false),
      );
}

class PassUnlockResult {
  const PassUnlockResult({
    required this.ok,
    this.error,
    this.failCount = 0,
    this.lockoutMs = 0,
    this.remainingMs = 0,
    this.newRecoveryCode,
    this.viaRecovery = false,
    this.message,
  });

  final bool ok;
  final String? error;
  final int failCount;
  final int lockoutMs;
  final int remainingMs;
  final String? newRecoveryCode;
  final bool viaRecovery;
  final String? message;

  factory PassUnlockResult.fromMap(Map<Object?, Object?> m) => PassUnlockResult(
        ok: _as(m['ok'], false),
        error: _optString(m['error']),
        failCount: _nonNegInt(m['failCount']),
        lockoutMs: _nonNegInt(m['lockoutMs']),
        remainingMs: _nonNegInt(m['remainingMs']),
        newRecoveryCode: _optString(m['newRecoveryCode']),
        viaRecovery: _as(m['viaRecovery'], false),
        message: _optString(m['message']) ?? _optString(m['reason']),
      );
}

class PassSecretSummary {
  const PassSecretSummary({
    required this.id,
    required this.title,
    this.username = '',
    this.url = '',
    this.notes = '',
    this.tags = const [],
    this.valueLength = 0,
    this.createdAtMs = 0,
    this.updatedAtMs = 0,
  });

  final String id;
  final String title;
  final String username;
  final String url;
  final String notes;
  final List<String> tags;
  final int valueLength;
  final int createdAtMs;
  final int updatedAtMs;

  factory PassSecretSummary.fromMap(Map<Object?, Object?> m) => PassSecretSummary(
        id: _as(m['id'], ''),
        title: _as(m['title'], ''),
        username: _as(m['username'], ''),
        url: _as(m['url'], ''),
        notes: _as(m['notes'], ''),
        tags: _strings(m['tags']),
        valueLength: _nonNegInt(m['valueLength']),
        createdAtMs: _nonNegInt(m['createdAtMs']),
        updatedAtMs: _nonNegInt(m['updatedAtMs']),
      );

  /// Lowercased text used by the in-memory search (never the protected value).
  String get searchText => '$title\n$username\n$url\n$notes\n${tags.join(' ')}'.toLowerCase();
}

/// Input of an add / edit / import. [value] is the protected string (≤ 100 chars, no
/// line breaks); everything else is metadata (encrypted too, no length limit).
class PassSecretInput {
  PassSecretInput({
    this.id,
    required this.title,
    required this.value,
    this.username = '',
    this.url = '',
    this.notes = '',
    this.tags = const [],
  });

  final String? id;
  final String title;
  final String value;
  final String username;
  final String url;
  final String notes;
  final List<String> tags;

  Map<String, Object?> toJson() => {
        if (id != null) 'id': id,
        'title': title,
        'username': username,
        'url': url,
        'notes': notes,
        'tags': tags,
        'value': value,
      };
}

class PassMediaItem {
  const PassMediaItem({
    required this.id,
    required this.name,
    required this.kind,
    required this.category,
    required this.size,
    this.mime = '',
    this.hasThumb = false,
    this.width = 0,
    this.height = 0,
    this.durationMs = 0,
    this.createdAtMs = 0,
    this.updatedAtMs = 0,
    this.stripped = false,
    this.removed = const [],
  });

  final String id;
  final String name;
  final String kind;
  final String category; // image | video | text
  final String mime;
  final int size;
  final bool hasThumb;
  final int width;
  final int height;
  final int durationMs;
  final int createdAtMs;
  final int updatedAtMs;
  final bool stripped;
  final List<String> removed;

  bool get isImage => category == 'image';
  bool get isVideo => category == 'video';
  bool get isText => category == 'text';
  bool get isMarkdown => name.toLowerCase().endsWith('.md') || name.toLowerCase().endsWith('.markdown');

  factory PassMediaItem.fromMap(Map<Object?, Object?> m) => PassMediaItem(
        id: _as(m['id'], ''),
        name: _as(m['name'], ''),
        kind: _as(m['kind'], ''),
        category: _as(m['category'], ''),
        mime: _as(m['mime'], ''),
        size: _nonNegInt(m['size']),
        hasThumb: _as(m['hasThumb'], false),
        width: _nonNegInt(m['width']),
        height: _nonNegInt(m['height']),
        durationMs: _nonNegInt(m['durationMs']),
        createdAtMs: _nonNegInt(m['createdAtMs']),
        updatedAtMs: _nonNegInt(m['updatedAtMs']),
        stripped: _as(m['stripped'], false),
        removed: _strings(m['removed']),
      );
}

class PassImportEstimate {
  const PassImportEstimate({
    required this.totalBytes,
    required this.etaMs,
    required this.freeBytes,
    required this.requiredBytes,
    required this.enoughSpace,
  });

  final int totalBytes;
  final int etaMs;
  final int freeBytes;
  final int requiredBytes;
  final bool enoughSpace;

  factory PassImportEstimate.fromMap(Map<Object?, Object?> m) => PassImportEstimate(
        totalBytes: _nonNegInt(m['totalBytes']),
        etaMs: _nonNegInt(m['etaMs']),
        freeBytes: _nonNegInt(m['freeBytes']),
        requiredBytes: _nonNegInt(m['requiredBytes']),
        enoughSpace: _as(m['enoughSpace'], false),
      );
}

/// Unfinished import (PQ6-B): only completed encrypted chunks are kept on disk.
class PassResumeJob {
  const PassResumeJob({
    required this.itemId,
    required this.name,
    required this.sourceSize,
    required this.doneBytes,
    required this.partialBytes,
    required this.createdAtMs,
    required this.expiresAtMs,
    this.sourcePath = '',
    this.kind = '',
  });

  final String itemId;
  final String name;
  final String sourcePath;
  final String kind;
  final int sourceSize;
  final int doneBytes;
  final int partialBytes;
  final int createdAtMs;

  /// -1 when cleanup is manual.
  final int expiresAtMs;

  double get progress => sourceSize > 0 ? (doneBytes / sourceSize).clamp(0.0, 1.0) : 0;

  factory PassResumeJob.fromMap(Map<Object?, Object?> m) => PassResumeJob(
        itemId: _as(m['itemId'], ''),
        name: _as(m['name'], ''),
        sourcePath: _as(m['sourcePath'], ''),
        kind: _as(m['kind'], ''),
        sourceSize: _nonNegInt(m['sourceSize']),
        doneBytes: _nonNegInt(m['doneBytes']),
        partialBytes: _nonNegInt(m['partialBytes']),
        createdAtMs: _nonNegInt(m['createdAtMs']),
        expiresAtMs: _int(m['expiresAtMs'], -1),
      );
}

class PassResumeListing {
  const PassResumeListing({required this.jobs, required this.pruned});

  final List<PassResumeJob> jobs;
  final List<PassResumeJob> pruned;

  factory PassResumeListing.fromMap(Map<Object?, Object?> m) => PassResumeListing(
        jobs: _list(m['jobs']).whereType<Map<Object?, Object?>>().map(PassResumeJob.fromMap).toList(),
        pruned: _list(m['pruned']).whereType<Map<Object?, Object?>>().map(PassResumeJob.fromMap).toList(),
      );
}

class PassVolume {
  const PassVolume({required this.path, required this.label, this.primary = false, this.removable = false});

  final String path;
  final String label;
  final bool primary;
  final bool removable;
}

class PassVolumes {
  const PassVolumes({required this.allFilesAccess, required this.volumes});

  final bool allFilesAccess;
  final List<PassVolume> volumes;

  factory PassVolumes.fromMap(Map<Object?, Object?> m) => PassVolumes(
        allFilesAccess: _as(m['allFilesAccess'], false),
        volumes: _list(m['volumes'])
            .whereType<Map<Object?, Object?>>()
            .map((v) => PassVolume(
                  path: _as(v['path'], ''),
                  label: _as(v['label'], ''),
                  primary: _as(v['primary'], false),
                  removable: _as(v['removable'], false),
                ))
            .toList(),
      );
}

class PassDirEntry {
  const PassDirEntry({
    required this.name,
    required this.path,
    required this.isDir,
    required this.size,
    required this.modifiedMs,
    required this.kind,
  });

  final String name;
  final String path;
  final bool isDir;
  final int size;
  final int modifiedMs;
  final String kind;

  factory PassDirEntry.fromMap(Map<Object?, Object?> m) => PassDirEntry(
        name: _as(m['name'], ''),
        path: _as(m['path'], ''),
        isDir: _as(m['dir'], false),
        size: _nonNegInt(m['size']),
        modifiedMs: _nonNegInt(m['modifiedMs']),
        kind: _as(m['kind'], ''),
      );
}

class PassDirListing {
  const PassDirListing({required this.path, required this.parent, required this.entries});

  final String path;
  final String parent;
  final List<PassDirEntry> entries;

  factory PassDirListing.fromMap(Map<Object?, Object?> m) => PassDirListing(
        path: _as(m['path'], ''),
        parent: _as(m['parent'], ''),
        entries: _list(m['entries']).whereType<Map<Object?, Object?>>().map(PassDirEntry.fromMap).toList(),
      );
}

class PassImeStatus {
  const PassImeStatus({
    required this.label,
    required this.packageName,
    required this.allowed,
    required this.verification,
  });

  final String label;
  final String packageName;
  final bool allowed;
  final String verification;

  static const unknown = PassImeStatus(label: '確認中', packageName: '', allowed: false, verification: '');

  factory PassImeStatus.fromMap(Map<Object?, Object?> m) => PassImeStatus(
        label: _as(m['label'], '不明'),
        packageName: _as(m['packageName'], ''),
        allowed: _as(m['allowed'], false),
        verification: _as(m['verificationJa'], ''),
      );
}

/// Engraved log event types (3 vault kinds + the separate tamper audit records).
enum PassLogType {
  passwordAccess('VAULT_PASSWORD_ACCESS', 'パスワード格納'),
  mediaAccess('VAULT_MEDIA_ACCESS', 'メディア格納'),
  authDenied('AUTH_DENIED_3X', '認証拒否（3回）'),
  tamperDetected('AUDIT_TAMPER_DETECTED', '改ざん検知（監査）'),
  tamperUnlocked('AUDIT_TAMPER_UNLOCKED', 'リカバリー解除（監査）');

  const PassLogType(this.id, this.labelJa);
  final String id;
  final String labelJa;

  bool get isAudit => this == tamperDetected || this == tamperUnlocked;

  static PassLogType fromId(Object? id) =>
      values.firstWhere((e) => e.id == id, orElse: () => PassLogType.passwordAccess);
}

class PassLogEntry {
  const PassLogEntry({
    required this.seqNo,
    required this.wallTimeMs,
    required this.monotonicMs,
    required this.bootCount,
    required this.type,
    required this.result,
    required this.vaultName,
    required this.itemId,
  });

  final int seqNo;
  final int wallTimeMs;
  final int monotonicMs;
  final int bootCount;
  final PassLogType type;
  final String result;
  final String vaultName;
  final String itemId;

  factory PassLogEntry.fromMap(Map<Object?, Object?> m) => PassLogEntry(
        seqNo: _nonNegInt(m['seqNo']),
        wallTimeMs: _nonNegInt(m['wallTimeMs']),
        monotonicMs: _nonNegInt(m['monotonicMs']),
        bootCount: _nonNegInt(m['bootCount']),
        type: PassLogType.fromId(m['eventType']),
        result: _as(m['result'], ''),
        vaultName: _as(m['vaultName'], ''),
        itemId: _as(m['itemId'], 'N/A'),
      );
}

class PassLogPage {
  const PassLogPage({required this.entries, required this.total});

  final List<PassLogEntry> entries;
  final int total;

  factory PassLogPage.fromMap(Map<Object?, Object?> m) => PassLogPage(
        entries: _list(m['entries']).whereType<Map<Object?, Object?>>().map(PassLogEntry.fromMap).toList(),
        total: _nonNegInt(m['total']),
      );
}

class PassLogVerify {
  const PassLogVerify({
    required this.ok,
    required this.entries,
    required this.checkpoints,
    required this.signaturesChecked,
    required this.full,
    this.breaks = const [],
  });

  final bool ok;
  final int entries;
  final int checkpoints;
  final int signaturesChecked;
  final bool full;
  final List<String> breaks;

  factory PassLogVerify.fromMap(Map<Object?, Object?> m) => PassLogVerify(
        ok: _as(m['ok'], false),
        entries: _nonNegInt(m['entries']),
        checkpoints: _nonNegInt(m['checkpoints']),
        signaturesChecked: _nonNegInt(m['signaturesChecked']),
        full: _as(m['full'], false),
        breaks: _list(m['breaks']).whereType<Map<Object?, Object?>>().map((b) {
          final seq = _nonNegInt(b['seqNo']);
          final reason = _as(b['reason'], '').trim();
          return '#$seq: ${reason.isEmpty ? '整合性エラー' : reason}';
        }).toList(),
      );
}

class PassArchive {
  const PassArchive({
    required this.id,
    required this.label,
    required this.entries,
    required this.verified,
    required this.summary,
    required this.importedAtMs,
  });

  final String id;
  final String label;
  final int entries;
  final bool verified;
  final String summary;
  final int importedAtMs;

  factory PassArchive.fromMap(Map<Object?, Object?> m) => PassArchive(
        id: _as(m['id'], ''),
        label: _as(m['label'], ''),
        entries: _nonNegInt(m['entries']),
        verified: _as(m['verified'], false),
        summary: _as(m['summary'], ''),
        importedAtMs: _nonNegInt(m['importedAtMs']),
      );
}

class PassVaultSettings {
  const PassVaultSettings({
    this.resumeTtl = '7d',
    this.autoMute = true,
    this.softwareDecode = false,
    this.stripJpeg = true,
    this.stripPng = true,
    this.stripVideo = true,
    this.keepOrientation = true,
    this.clipboardWarned = false,
  });

  final String resumeTtl;
  final bool autoMute;
  final bool softwareDecode;
  final bool stripJpeg;
  final bool stripPng;
  final bool stripVideo;
  final bool keepOrientation;
  final bool clipboardWarned;

  factory PassVaultSettings.fromMap(Map<Object?, Object?> m) {
    final rawTtl = _as(m['resumeTtl'], '7d');
    return PassVaultSettings(
      resumeTtl: _validResumeTtls.contains(rawTtl) ? rawTtl : '7d',
      autoMute: _as(m['autoMute'], true),
      softwareDecode: _as(m['softwareDecode'], false),
      stripJpeg: _as(m['stripJpeg'], true),
      stripPng: _as(m['stripPng'], true),
      stripVideo: _as(m['stripVideo'], true),
      keepOrientation: _as(m['keepOrientation'], true),
      clipboardWarned: _as(m['clipboardWarned'], false),
    );
  }
}

class PassMergeReport {
  const PassMergeReport(this.raw);

  final Map<Object?, Object?> raw;

  int get secretsAdded => _nonNegInt(raw['secretsAdded']);
  int get secretsRenamed => _nonNegInt(raw['secretsRenamed']);
  int get secretsSkipped => _nonNegInt(raw['secretsSkippedDuplicate']);
  int get mediaAdded => _nonNegInt(raw['mediaAdded']);
  int get mediaRenamed => _nonNegInt(raw['mediaRenamed']);
  int get mediaSkipped => _nonNegInt(raw['mediaSkippedDuplicate']);
  Map<Object?, Object?> get archive => _map(raw['archive']);
}

String formatBytes(int bytes) {
  final safeBytes = bytes < 0 ? 0 : bytes;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  var v = safeBytes.toDouble();
  var i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return i == 0 ? '$safeBytes B' : '${v.toStringAsFixed(v >= 100 ? 0 : 1)} ${units[i]}';
}

String formatDuration(int ms) {
  final safeMs = ms < 0 ? 0 : ms;
  final s = (safeMs / 1000).ceil();
  if (s < 60) return '$s秒';
  final m = s ~/ 60;
  if (m < 60) return '$m分${s % 60}秒';
  return '${m ~/ 60}時間${m % 60}分';
}
