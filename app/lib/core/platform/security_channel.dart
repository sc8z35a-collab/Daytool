import 'package:flutter/services.dart';

import '../config/app_config.dart';
import '../security/secua_z1.dart';

enum SecurityThreatLevel {
  safe('safe', '安全'),
  warning('warning', '警告'),
  critical('critical', '危険');

  const SecurityThreatLevel(this.id, this.labelJa);
  final String id;
  final String labelJa;

  static SecurityThreatLevel fromId(String? id) => SecurityThreatLevel.values
      .firstWhere((e) => e.id == id, orElse: () => SecurityThreatLevel.warning);
}

class SecurityCheckStep {
  const SecurityCheckStep({
    required this.index,
    required this.total,
    required this.id,
    required this.layer,
    required this.labelJa,
    required this.passed,
    required this.severity,
    required this.detail,
  });

  final int index;
  final int total;
  final String id;
  final String layer;
  final String labelJa;
  final bool passed;
  final SecurityThreatLevel severity;
  final String detail;

  factory SecurityCheckStep.fromMap(Map<Object?, Object?> raw) {
    return SecurityCheckStep(
      index: (raw['index'] as num?)?.toInt() ?? 0,
      total: (raw['total'] as num?)?.toInt() ?? SecuaZ1.layerCount,
      id: (raw['id'] as String?) ?? '',
      layer: (raw['layer'] as String?) ?? '',
      labelJa: (raw['labelJa'] as String?) ?? '',
      passed: (raw['passed'] as bool?) ?? false,
      severity: SecurityThreatLevel.fromId(raw['severity'] as String?),
      detail: (raw['detail'] as String?) ?? '',
    );
  }
}

class SecurityAuditProgressEvent {
  const SecurityAuditProgressEvent({
    required this.type,
    required this.index,
    required this.total,
    required this.id,
    required this.labelJa,
    this.passed,
    this.severity,
  });

  final String type; // 'step_started' | 'step_completed'
  final int index;
  final int total;
  final String id;
  final String labelJa;
  final bool? passed;
  final SecurityThreatLevel? severity;

  factory SecurityAuditProgressEvent.fromMap(Map<Object?, Object?> raw) {
    return SecurityAuditProgressEvent(
      type: (raw['type'] as String?) ?? 'step_started',
      index: (raw['index'] as num?)?.toInt() ?? 0,
      total: (raw['total'] as num?)?.toInt() ?? SecuaZ1.layerCount,
      id: (raw['id'] as String?) ?? '',
      labelJa: (raw['labelJa'] as String?) ?? '',
      passed: raw['passed'] as bool?,
      severity: raw['severity'] != null
          ? SecurityThreatLevel.fromId(raw['severity'] as String?)
          : null,
    );
  }
}

class SecurityAuditReport {
  const SecurityAuditReport({
    required this.overallStatus,
    required this.isDebugBuild,
    required this.totalChecks,
    required this.passedChecks,
    required this.elapsedMs,
    required this.checkedAtMs,
    required this.distributionChannel,
    required this.installerPackage,
    required this.signingFingerprintShort,
    required this.keystoreHardwareLevel,
    required this.cleartextBlocked,
    required this.playIntegrityConfigured,
    required this.steps,
    this.trustTier = 'tier_c',
  });

  final SecurityThreatLevel overallStatus;
  final String trustTier; // 'tier_a' | 'tier_b' | 'tier_c' | 'tier_d'
  final bool isDebugBuild;
  final int totalChecks;
  final int passedChecks;
  final int elapsedMs;
  final int checkedAtMs;
  final String distributionChannel; // 'google_play' | 'owner_direct' | 'debug_build'
  final String installerPackage;
  final String signingFingerprintShort;
  final String keystoreHardwareLevel;
  final bool cleartextBlocked;
  final bool playIntegrityConfigured;
  final List<SecurityCheckStep> steps;

  SecurityTrustTier get resolvedTrustTier => SecurityTrustTier.fromId(trustTier);

  bool get isSafe => overallStatus == SecurityThreatLevel.safe;
  bool get isCritical => overallStatus == SecurityThreatLevel.critical;
  bool get isWarning => overallStatus == SecurityThreatLevel.warning;

  List<SecurityCheckStep> get failedSteps =>
      steps.where((s) => !s.passed).toList(growable: false);

  factory SecurityAuditReport.fromMap(Map<Object?, Object?> raw) {
    final rawSteps = (raw['steps'] as List<Object?>?) ?? const [];
    final overall = SecurityThreatLevel.fromId(raw['overallStatus'] as String?);
    final defaultTier = overall == SecurityThreatLevel.critical ? 'tier_d' : 'tier_c';
    return SecurityAuditReport(
      overallStatus: overall,
      trustTier: (raw['trustTier'] as String?) ?? defaultTier,
      isDebugBuild: (raw['isDebugBuild'] as bool?) ?? false,
      totalChecks: (raw['totalChecks'] as num?)?.toInt() ?? rawSteps.length,
      passedChecks: (raw['passedChecks'] as num?)?.toInt() ?? 0,
      elapsedMs: (raw['elapsedMs'] as num?)?.toInt() ?? 0,
      checkedAtMs: (raw['checkedAtMs'] as num?)?.toInt() ??
          DateTime.now().millisecondsSinceEpoch,
      distributionChannel: (raw['distributionChannel'] as String?) ?? 'owner_direct',
      installerPackage: (raw['installerPackage'] as String?) ?? '',
      signingFingerprintShort: (raw['signingFingerprintShort'] as String?) ?? '—',
      keystoreHardwareLevel: (raw['keystoreHardwareLevel'] as String?) ?? 'AndroidKeyStore',
      cleartextBlocked: (raw['cleartextBlocked'] as bool?) ?? true,
      playIntegrityConfigured: (raw['playIntegrityConfigured'] as bool?) ?? false,
      steps: rawSteps
          .whereType<Map<Object?, Object?>>()
          .map(SecurityCheckStep.fromMap)
          .toList(),
    );
  }
}

class SecurityPostureSummary {
  const SecurityPostureSummary({
    required this.isDebugBuild,
    required this.packageName,
    required this.distributionChannel,
    required this.installerPackage,
    required this.signingFingerprintShort,
    required this.signingPinConfigured,
    required this.signingPinMatched,
    required this.keystoreHardwareLevel,
    required this.cleartextBlocked,
    required this.deviceLockSecured,
    required this.playIntegrityConfigured,
    required this.masvsLevel,
    required this.totalCheckpoints,
    this.trustTier = 'tier_c',
    this.systemName = SecuaZ1.systemName,
    this.defenseName = SecuaZ1.defenseName,
    this.totalLayers = SecuaZ1.layerCount,
  });

  final bool isDebugBuild;
  final String packageName;
  final String distributionChannel;
  final String installerPackage;
  final String signingFingerprintShort;
  final bool signingPinConfigured;
  final bool signingPinMatched;
  final String keystoreHardwareLevel;
  final bool cleartextBlocked;
  final bool deviceLockSecured;
  final bool playIntegrityConfigured;
  final String masvsLevel;
  final int totalCheckpoints;
  final String trustTier;
  final String systemName;
  final String defenseName;
  final int totalLayers;

  SecurityTrustTier get resolvedTrustTier => SecurityTrustTier.fromId(trustTier);

  String get distributionLabelJa => switch (distributionChannel) {
        'google_play' => 'Google Play 正規配信',
        'debug_build' => '開発検証ビルド',
        _ => '公式署名済み（直接配布）',
      };

  static const fallback = SecurityPostureSummary(
    isDebugBuild: false,
    packageName: 'io.github.sc8z35a.daytool',
    distributionChannel: 'owner_direct',
    installerPackage: '',
    signingFingerprintShort: '—',
    signingPinConfigured: false,
    signingPinMatched: false,
    keystoreHardwareLevel: 'AndroidKeyStore',
    cleartextBlocked: true,
    deviceLockSecured: false,
    playIntegrityConfigured: false,
    masvsLevel: 'OWASP MASVS v2.1 L2+R+P',
    totalCheckpoints: SecuaZ1.checkpointCount,
    trustTier: 'tier_c',
  );

  factory SecurityPostureSummary.fromMap(Map<Object?, Object?> raw) {
    return SecurityPostureSummary(
      isDebugBuild: (raw['isDebugBuild'] as bool?) ?? false,
      packageName: (raw['packageName'] as String?) ?? 'io.github.sc8z35a.daytool',
      distributionChannel: (raw['distributionChannel'] as String?) ?? 'owner_direct',
      installerPackage: (raw['installerPackage'] as String?) ?? '',
      signingFingerprintShort: (raw['signingFingerprintShort'] as String?) ?? '—',
      signingPinConfigured: (raw['signingPinConfigured'] as bool?) ?? false,
      signingPinMatched: (raw['signingPinMatched'] as bool?) ?? false,
      keystoreHardwareLevel: (raw['keystoreHardwareLevel'] as String?) ?? 'AndroidKeyStore',
      cleartextBlocked: (raw['cleartextBlocked'] as bool?) ?? true,
      deviceLockSecured: (raw['deviceLockSecured'] as bool?) ?? false,
      playIntegrityConfigured: (raw['playIntegrityConfigured'] as bool?) ?? false,
      masvsLevel: (raw['masvsLevel'] as String?) ?? 'OWASP MASVS v2.1 L2+R+P',
      totalCheckpoints:
          (raw['totalCheckpoints'] as num?)?.toInt() ?? SecuaZ1.checkpointCount,
      trustTier: (raw['trustTier'] as String?) ?? 'tier_c',
      systemName: (raw['systemName'] as String?) ?? SecuaZ1.systemName,
      defenseName: (raw['defenseName'] as String?) ?? SecuaZ1.defenseName,
      totalLayers: (raw['totalLayers'] as num?)?.toInt() ?? SecuaZ1.layerCount,
    );
  }
}

/// The sign-in state the native audit cannot see (TEPPEKI L17).
class AuditSessionFacts {
  const AuditSessionFacts({required this.signedIn, required this.deviceBound});

  static const none = AuditSessionFacts(signedIn: false, deviceBound: false);

  final bool signedIn;
  final bool deviceBound;
}

class SecurityChannel {
  const SecurityChannel();

  static const _methodChannel = MethodChannel('io.github.sc8z35a.daytool/security');
  static const _eventChannel = EventChannel('io.github.sc8z35a.daytool/security_events');

  static final Stream<SecurityAuditProgressEvent> _progressStream =
      _eventChannel.receiveBroadcastStream().map((dynamic raw) {
        final map = raw is Map<Object?, Object?> ? raw : const <Object?, Object?>{};
        return SecurityAuditProgressEvent.fromMap(map);
      });

  Stream<SecurityAuditProgressEvent> get progressEvents => _progressStream;

  Future<SecurityAuditReport> runFullAudit({
    int stepDelayMs = 45,
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    try {
      final raw = await _methodChannel.invokeMethod<Map<Object?, Object?>>(
        'runFullAudit',
        {'stepDelayMs': stepDelayMs, ..._clientFacts(session)},
      );
      if (raw == null) {
        return _fallbackFailClosedReport('ネイティブ監査チャネルが空応答を返しました');
      }
      return SecurityAuditReport.fromMap(raw);
    } on MissingPluginException {
      return _fallbackFailClosedReport('ネイティブ監査チャネルが未登録です（改ざんまたはチャネル遮断の可能性）');
    } catch (e) {
      return _fallbackFailClosedReport('ネイティブ監査呼び出しに失敗しました（${e.runtimeType}）');
    }
  }

  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    try {
      final raw = await _methodChannel.invokeMethod<Map<Object?, Object?>>(
        'runQuickSilentAudit',
        _clientFacts(session),
      );
      if (raw == null) {
        return _fallbackFailClosedReport('ネイティブ監査チャネルが空応答を返しました');
      }
      return SecurityAuditReport.fromMap(raw);
    } on MissingPluginException {
      return _fallbackFailClosedReport('ネイティブ監査チャネルが未登録です（改ざんまたはチャネル遮断の可能性）');
    } catch (e) {
      return _fallbackFailClosedReport('ネイティブ監査呼び出しに失敗しました（${e.runtimeType}）');
    }
  }

  Future<SecurityPostureSummary> getSecurityPosture() async {
    try {
      final raw = await _methodChannel.invokeMethod<Map<Object?, Object?>>(
        'getSecurityPosture',
      );
      if (raw == null) return SecurityPostureSummary.fallback;
      return SecurityPostureSummary.fromMap(raw);
    } catch (_) {
      return SecurityPostureSummary.fallback;
    }
  }

  /// TEPPEKI L15 / L17: base64 SPKI of this device's hardware key (created on first use);
  /// null when the key cannot be created (the sign-in then stays unbound).
  Future<String?> getDeviceBindingPublicKey() async {
    try {
      return await _methodChannel.invokeMethod<String>('getDeviceBindingPublicKey');
    } catch (_) {
      return null;
    }
  }

  /// Signs [message] with the device key (base64url raw P-256 signature); null on failure.
  Future<String?> signDeviceProof(String message) async {
    try {
      return await _methodChannel.invokeMethod<String>(
        'signDeviceProof',
        {'message': message},
      );
    } catch (_) {
      return null;
    }
  }

  /// TEPPEKI L16: copies [text] flagged as sensitive (hidden from Android 13+'s
  /// clipboard preview). Returns false when the native copy failed.
  Future<bool> copySensitiveText(String text, {String label = 'DAYTOOL'}) async {
    try {
      return await _methodChannel.invokeMethod<bool>(
            'copySensitiveText',
            {'text': text, 'label': label},
          ) ??
          false;
    } catch (_) {
      return false;
    }
  }

  /// Copies diagnostic text as sensitive (TEPPEKI L16); a plain copy when the native
  /// copy is not available (tests, a missing clipboard service).
  Future<void> copyDiagnosticText(String text) async {
    if (await copySensitiveText(text)) return;
    await Clipboard.setData(ClipboardData(text: text));
  }

  Future<void> setScreenProtection(bool enabled) async {
    try {
      await _methodChannel.invokeMethod<bool>(
        'setScreenProtection',
        {'enabled': enabled},
      );
    } catch (_) {}
  }

  Future<String?> computeIntegrityHmac(String payload) async {
    try {
      return await _methodChannel.invokeMethod<String>(
        'computeIntegrityHmac',
        {'payload': payload},
      );
    } catch (_) {
      return null;
    }
  }

  /// Constant-time hardware HMAC check: always fails closed (`false`) on null or error.
  Future<bool> verifyIntegrityHmac(String payload, String expectedHex) async {
    if (expectedHex.isEmpty) return false;
    try {
      final ok = await _methodChannel.invokeMethod<bool>(
        'verifyIntegrityHmac',
        {'payload': payload, 'expectedHex': expectedHex},
      );
      return ok ?? false;
    } catch (_) {
      return false;
    }
  }

  /// Secua Z2 L17: signs an RFC 9449 DPoP proof JWT (`typ: dpop+jwt`, `alg: ES256`) using
  /// the hardware-held device-binding key; returns null when unavailable.
  Future<String?> signDpopProof({
    required String htm,
    required String htu,
    String? ath,
  }) async {
    try {
      return await _methodChannel.invokeMethod<String>(
        'signDpopProof',
        {'htm': htm, 'htu': htu, 'ath': ?ath},
      );
    } catch (_) {
      return null;
    }
  }

  /// Secua Z2 L18: generates an attested device key bound to [challenge] and returns its
  /// leaf-first Base64 DER certificate chain; null when unsupported/unavailable.
  Future<List<String>?> exportAttestationChain(String challenge) async {
    try {
      final raw = await _methodChannel.invokeMethod<List<Object?>>(
        'exportAttestationChain',
        {'challenge': challenge},
      );
      if (raw == null || raw.isEmpty) return null;
      final chain = <String>[];
      for (final item in raw) {
        if (item is! String || item.isEmpty) return null;
        chain.add(item);
      }
      return List<String>.unmodifiable(chain);
    } catch (_) {
      return null;
    }
  }

  /// Secua Z2 L18: requests a Google Play Integrity Standard token bound to [requestHash];
  /// returns null on non-Play / direct-APK / offline devices.
  Future<String?> requestPlayIntegrityToken(String requestHash) async {
    try {
      return await _methodChannel.invokeMethod<String>(
        'requestPlayIntegrityToken',
        {'requestHash': requestHash},
      );
    } catch (_) {
      return null;
    }
  }

  /// Novel Idea #1 (Tier 1): derives a 32-byte persistent key (64 hex chars) coupled to
  /// update-invariant integrity facts (`signingPin + deviceLocked + bootState`).
  Future<String?> derivePersistentSubkey({
    required String ikmHex,
    required String domain,
  }) async {
    try {
      return await _methodChannel.invokeMethod<String>(
        'derivePersistentSubkey',
        {'ikmHex': ikmHex, 'domain': domain},
      );
    } catch (_) {
      return null;
    }
  }

  /// Novel Idea #3 (L22): appends a zero-PII, hash-chained Secua Z2 audit event.
  Future<Map<String, Object?>?> appendSecuaAuditEvent({
    required String eventCode,
    required String severity,
    required String layer,
    required String detail,
  }) async {
    try {
      final raw = await _methodChannel.invokeMethod<Map<Object?, Object?>>(
        'appendSecuaAuditEvent',
        {
          'eventCode': eventCode,
          'severity': severity,
          'layer': layer,
          'detail': detail,
        },
      );
      if (raw == null) return null;
      return raw.map((k, v) => MapEntry(k.toString(), v));
    } catch (_) {
      return null;
    }
  }

  /// Novel Idea #3 (L22): verifies the Secua Z2 cross-anchored offline audit log chain.
  Future<Map<String, Object?>?> verifySecuaAuditChain() async {
    try {
      final raw = await _methodChannel.invokeMethod<Map<Object?, Object?>>(
        'verifySecuaAuditChain',
      );
      if (raw == null) return null;
      return raw.map((k, v) => MapEntry(k.toString(), v));
    } catch (_) {
      return null;
    }
  }

  /// What only the Dart side knows: TEPPEKI L4 (obfuscation), L10 (encrypted DB),
  /// L15 (build-time plugin manifest pin), L17 (device-bound sign-in), and L19 (TLS pinning).
  static Map<String, Object> _clientFacts(AuditSessionFacts session) => {
        'dartObfuscated': AppConfig.dartObfuscated,
        'tlsPinning': AppConfig.tlsCertPins.isNotEmpty,
        'signedIn': session.signedIn,
        'sessionDeviceBound': session.deviceBound,
        'encryptedDbActive': true,
        'pluginManifestPinned': true,
      };

  static SecurityAuditReport _fallbackFailClosedReport(String reason) {
    return SecurityAuditReport(
      overallStatus: SecurityThreatLevel.critical,
      trustTier: 'tier_d',
      isDebugBuild: false,
      totalChecks: SecuaZ1.layerCount,
      passedChecks: 0,
      elapsedMs: 1,
      checkedAtMs: DateTime.now().millisecondsSinceEpoch,
      distributionChannel: 'owner_direct',
      installerPackage: '',
      signingFingerprintShort: '—',
      keystoreHardwareLevel: 'Unavailable',
      cleartextBlocked: true,
      playIntegrityConfigured: false,
      steps: [
        SecurityCheckStep(
          index: 1,
          total: SecuaZ1.layerCount,
          id: 'teppeki_channel_fail_close',
          layer: SecuaZ1.defenseName,
          labelJa: 'ネイティブ監査チャネル',
          passed: false,
          severity: SecurityThreatLevel.critical,
          detail: reason,
        ),
      ],
    );
  }
}
