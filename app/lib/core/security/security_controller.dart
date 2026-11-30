import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../platform/security_channel.dart';
import '../providers.dart';

class SecurityState {
  const SecurityState({
    this.level = SecurityThreatLevel.safe,
    this.auditing = false,
    this.currentStepIndex = 0,
    this.totalSteps = 16,
    this.currentStepLabel = '',
    this.lastReport,
    this.lockedDown = false,
    this.cloudSyncBlocked = false,
    this.screenProtected = false,
    this.tokensQuarantined = false,
    this.mitigationSummary = const [],
  });

  final SecurityThreatLevel level;
  final bool auditing;
  final int currentStepIndex;
  final int totalSteps;
  final String currentStepLabel;
  final SecurityAuditReport? lastReport;
  final bool lockedDown;
  final bool cloudSyncBlocked;
  final bool screenProtected;
  final bool tokensQuarantined;
  final List<String> mitigationSummary;

  double get auditProgress =>
      totalSteps > 0 ? (currentStepIndex / totalSteps).clamp(0.0, 1.0) : 0.0;

  SecurityState copyWith({
    SecurityThreatLevel? level,
    bool? auditing,
    int? currentStepIndex,
    int? totalSteps,
    String? currentStepLabel,
    SecurityAuditReport? lastReport,
    bool? lockedDown,
    bool? cloudSyncBlocked,
    bool? screenProtected,
    bool? tokensQuarantined,
    List<String>? mitigationSummary,
  }) {
    return SecurityState(
      level: level ?? this.level,
      auditing: auditing ?? this.auditing,
      currentStepIndex: currentStepIndex ?? this.currentStepIndex,
      totalSteps: totalSteps ?? this.totalSteps,
      currentStepLabel: currentStepLabel ?? this.currentStepLabel,
      lastReport: lastReport ?? this.lastReport,
      lockedDown: lockedDown ?? this.lockedDown,
      cloudSyncBlocked: cloudSyncBlocked ?? this.cloudSyncBlocked,
      screenProtected: screenProtected ?? this.screenProtected,
      tokensQuarantined: tokensQuarantined ?? this.tokensQuarantined,
      mitigationSummary: mitigationSummary ?? this.mitigationSummary,
    );
  }
}

/// Tiered active intrusion defense coordinator (OWASP MASVS-L2):
/// - `safe`: normal operation; forced audit displays ONLY "安全".
/// - `warning` (Root / permissive SELinux / unverified signature): blocks cloud sync & token
///   transmission, keeps offline local media tools functional (no FLAG_SECURE).
/// - `critical` (Frida / Xposed / TracerPid / tampered release APK / broken HMAC):
///   immediately quarantines session credentials, enables FLAG_SECURE, blocks all cloud traffic,
///   and engages the Security Lockdown screen.
class SecurityController extends Notifier<SecurityState> {
  StreamSubscription<SecurityAuditProgressEvent>? _progressSub;
  bool _disposed = false;

  @override
  SecurityState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
      _progressSub?.cancel();
    });
    Future.microtask(runSilentCheck);
    return const SecurityState();
  }

  static SecurityAuditReport _noopSafeReport() => const SecurityAuditReport(
        overallStatus: SecurityThreatLevel.safe,
        isDebugBuild: true,
        totalChecks: 16,
        passedChecks: 16,
        elapsedMs: 0,
        checkedAtMs: 0,
        distributionChannel: 'owner_direct',
        installerPackage: '',
        signingFingerprintShort: '—',
        keystoreHardwareLevel: 'AndroidKeyStore',
        cleartextBlocked: true,
        playIntegrityConfigured: false,
        steps: [],
      );

  /// Fast zero-delay silent audit invoked at startup and on foreground resume.
  Future<SecurityAuditReport> runSilentCheck() async {
    if (_disposed || state.auditing) return state.lastReport ?? _noopSafeReport();
    final channel = ref.read(securityChannelProvider);
    final report = await channel.runQuickSilentAudit();
    if (_disposed || state.auditing) return report;
    await _applyTieredResponse(report);
    return report;
  }

  /// User-initiated forced multi-layer Security Audit with live step streaming.
  Future<SecurityAuditReport> runForcedAudit({int stepDelayMs = 45}) async {
    if (_disposed) return _noopSafeReport();
    if (state.auditing) {
      return state.lastReport ?? await ref.read(securityChannelProvider).runQuickSilentAudit();
    }

    final channel = ref.read(securityChannelProvider);
    state = state.copyWith(
      auditing: true,
      currentStepIndex: 0,
      totalSteps: 16,
      currentStepLabel: 'セキュリティ監査を初期化中...',
    );

    unawaited(_progressSub?.cancel());
    _progressSub = channel.progressEvents.listen(
      (event) {
        if (_disposed || !state.auditing) return;
        state = state.copyWith(
          currentStepIndex: event.index,
          totalSteps: event.total > 0 ? event.total : 16,
          currentStepLabel: event.labelJa,
        );
      },
      onError: (_) {},
    );

    try {
      final report = await channel.runFullAudit(stepDelayMs: stepDelayMs);
      if (_disposed) return report;
      await _applyTieredResponse(report);
      return report;
    } finally {
      unawaited(_progressSub?.cancel());
      _progressSub = null;
      if (!_disposed) {
        state = state.copyWith(auditing: false);
      }
    }
  }

  /// Evaluates an audit report and executes tiered active countermeasures.
  Future<void> _applyTieredResponse(SecurityAuditReport report) async {
    if (_disposed) return;
    final channel = ref.read(securityChannelProvider);
    final mitigations = <String>[];

    if (report.isCritical) {
      // Layer 5 Active Intrusion Countermeasures:
      // 1. Quarantine & wipe cached session tokens so attacker cannot harvest JWT/Refresh tokens
      var quarantined = false;
      try {
        await ref.read(sessionStoreProvider).clearSession();
        quarantined = true;
        mitigations.add('認証トークン・セッション情報を即時隔離消去しました');
      } catch (_) {}

      // 2. Enforce OS FLAG_SECURE screen blackout / screenshot & screen-record block
      await channel.setScreenProtection(true);
      mitigations.add('画面キャプチャ・録画防止 (FLAG_SECURE) を強制有効化しました');

      // 3. Halt all outbound cloud sync / API requests
      mitigations.add('クラウド通信およびトークン送信を完全遮断しました');
      mitigations.add('アプリを安全なロックダウン状態へ移行しました');

      if (_disposed) return;
      state = state.copyWith(
        level: SecurityThreatLevel.critical,
        auditing: false,
        currentStepIndex: report.totalChecks,
        totalSteps: report.totalChecks,
        lastReport: report,
        lockedDown: true,
        cloudSyncBlocked: true,
        screenProtected: true,
        tokensQuarantined: quarantined,
        mitigationSummary: mitigations,
      );
      return;
    }

    if (report.isWarning) {
      // Tier 2 Advisory / Compromised OS Mitigation:
      // Restrict cloud token traffic while preserving local offline media editing.
      // FLAG_SECURE stays off: blocking screenshots app-wide on rooted phones protects
      // nothing (no secret is on screen) and breaks normal use. Only lockdown sets it.
      if (state.screenProtected) {
        await channel.setScreenProtection(false);
      }
      mitigations.add('クラウド同期・認証トークン送信を一時遮断しました');
      mitigations.add('端末内完結のオフライン動画編集機能は安全に利用可能です');

      if (_disposed) return;
      state = state.copyWith(
        level: SecurityThreatLevel.warning,
        auditing: false,
        currentStepIndex: report.totalChecks,
        totalSteps: report.totalChecks,
        lastReport: report,
        lockedDown: false,
        cloudSyncBlocked: true,
        screenProtected: false,
        tokensQuarantined: false,
        mitigationSummary: mitigations,
      );
      return;
    }

    // Safe environment
    if (state.screenProtected) {
      await channel.setScreenProtection(false);
    }
    if (_disposed) return;
    state = state.copyWith(
      level: SecurityThreatLevel.safe,
      auditing: false,
      currentStepIndex: report.totalChecks,
      totalSteps: report.totalChecks,
      lastReport: report,
      lockedDown: false,
      cloudSyncBlocked: false,
      screenProtected: false,
      tokensQuarantined: false,
      mitigationSummary: const [],
    );
  }
}

final securityControllerProvider =
    NotifierProvider<SecurityController, SecurityState>(
  SecurityController.new,
);

final securityPostureProvider = FutureProvider<SecurityPostureSummary>((ref) async {
  return ref.watch(securityChannelProvider).getSecurityPosture();
});
