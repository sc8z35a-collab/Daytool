import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../platform/security_channel.dart';
import '../providers.dart';
import 'secua_z1.dart';

class SecurityState {
  const SecurityState({
    this.level = SecurityThreatLevel.safe,
    this.auditing = false,
    this.currentStepIndex = 0,
    this.totalSteps = SecuaZ1.layerCount,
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

/// Secua Z1 active defense: reacts to the TEPPEKI 16-layer audit (see SecuaZ1):
/// - `safe`: normal operation; forced audit displays ONLY "安全".
/// - `warning` (root / unlocked bootloader / permissive SELinux / unverified signature):
///   blocks cloud sync & token transmission, keeps offline local media tools functional
///   (no FLAG_SECURE).
/// - `critical` (Frida / Xposed / TracerPid / tampered release APK / broken HMAC):
///   immediately quarantines session credentials, enables FLAG_SECURE, blocks all cloud traffic,
///   and engages the Security Lockdown screen.
class SecurityController extends Notifier<SecurityState> {
  StreamSubscription<SecurityAuditProgressEvent>? _progressSub;
  SecurityAuditCancelToken _cancelToken = SecurityAuditCancelToken();
  bool _disposed = false;
  int _auditEpoch = 0;

  @override
  SecurityState build() {
    _disposed = false;
    _auditEpoch++;
    _cancelToken = SecurityAuditCancelToken();
    _silentInFlight = null;
    _forcedInFlight = null;
    ref.onDispose(() {
      _disposed = true;
      _auditEpoch++;
      _cancelToken.cancel();
      unawaited(_progressSub?.cancel());
      _progressSub = null;
    });
    Future.microtask(() => unawaited(runSilentCheck().catchError((_) => _abortedAuditReport('サイレント監査で予期しないエラーが発生しました'))));
    // Fail-closed until the initial native audit completes so startup auto-sync
    // cannot transmit tokens on a compromised device while the audit is running.
    return const SecurityState(
      level: SecurityThreatLevel.warning,
      cloudSyncBlocked: true,
    );
  }

  static SecurityAuditReport _abortedAuditReport(String reason) =>
      SecurityAuditReport(
        overallStatus: SecurityThreatLevel.critical,
        trustTier: 'tier_d',
        isDebugBuild: false,
        totalChecks: SecuaZ1.layerCount,
        passedChecks: 0,
        elapsedMs: 0,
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
            id: 'security_audit_aborted',
            layer: SecuaZ1.defenseName,
            labelJa: 'セキュリティ監査',
            passed: false,
            severity: SecurityThreatLevel.critical,
            detail: reason,
          ),
        ],
      );

  /// A silent check already running: callers share it. Resume events come in bursts
  /// (permission dialogs, the file picker), and each one started another full audit.
  Future<SecurityAuditReport>? _silentInFlight;
  Future<SecurityAuditReport>? _forcedInFlight;

  /// Fast zero-delay silent audit invoked at startup and on foreground resume.
  Future<SecurityAuditReport> runSilentCheck() {
    if (_disposed) {
      return Future.value(_abortedAuditReport('セキュリティコントローラが破棄されました'));
    }
    final forced = _forcedInFlight;
    if (forced != null) return forced;
    final running = _silentInFlight;
    if (running != null) return running;
    final next = _runSilentCheck();
    _silentInFlight = next;
    return next.whenComplete(() {
      if (identical(_silentInFlight, next)) _silentInFlight = null;
    });
  }

  /// Sign-in state for TEPPEKI L15, read from the stored session. Bounded: a slow
  /// key store must not hold up the audit (the row is informational).
  Future<AuditSessionFacts> _sessionFacts() async {
    if (_disposed || !ref.mounted) return AuditSessionFacts.none;
    final token = _cancelToken;
    final completer = Completer<AuditSessionFacts>();
    Timer? timer;
    late void Function() onCancel;

    void finish(AuditSessionFacts facts) {
      timer?.cancel();
      timer = null;
      token.removeListener(onCancel);
      if (!completer.isCompleted) {
        completer.complete(facts);
      }
    }

    onCancel = () => finish(AuditSessionFacts.none);
    token.addListener(onCancel);
    timer = Timer(const Duration(seconds: 3), () => finish(AuditSessionFacts.none));

    try {
      unawaited(
        ref.read(sessionStoreProvider).readSession().then<void>(
          (session) {
            if (session == null) {
              finish(AuditSessionFacts.none);
            } else {
              finish(AuditSessionFacts(signedIn: true, deviceBound: session.deviceBound));
            }
          },
          onError: (Object _, StackTrace _) => finish(AuditSessionFacts.none),
        ),
      );
    } catch (_) {
      finish(AuditSessionFacts.none);
    }
    return completer.future;
  }

  Future<SecurityAuditReport> _runSilentCheck() async {
    if (_disposed || !ref.mounted) {
      return _abortedAuditReport('セキュリティコントローラが破棄されました');
    }
    if (state.auditing) {
      return _forcedInFlight ??
          state.lastReport ??
          _abortedAuditReport('監査が既に進行中です');
    }
    final epoch = ++_auditEpoch;
    final token = _cancelToken;
    final channel = ref.read(securityChannelProvider);
    final session = await _sessionFacts();
    if (_disposed || !ref.mounted || epoch != _auditEpoch || state.auditing) {
      return state.lastReport ?? _abortedAuditReport('サイレント監査が中断されました');
    }
    SecurityAuditReport report;
    try {
      report = await SecurityChannel.runWithCancelToken(
        token,
        () => channel.runQuickSilentAudit(session: session),
      );
    } catch (e) {
      report = _abortedAuditReport('サイレント監査に失敗しました (${e.runtimeType})');
    }
    if (_disposed || !ref.mounted || epoch != _auditEpoch || state.auditing) return report;
    await _applyTieredResponse(report, epoch: epoch);
    return report;
  }

  /// User-initiated forced multi-layer Security Audit with live step streaming.
  Future<SecurityAuditReport> runForcedAudit({int stepDelayMs = 45}) {
    if (_disposed) {
      return Future.value(_abortedAuditReport('セキュリティコントローラが破棄されました'));
    }
    final running = _forcedInFlight;
    if (running != null) return running;
    final next = _runForcedAudit(stepDelayMs: stepDelayMs);
    _forcedInFlight = next;
    return next.whenComplete(() {
      if (identical(_forcedInFlight, next)) _forcedInFlight = null;
    });
  }

  Future<SecurityAuditReport> _runForcedAudit({int stepDelayMs = 45}) async {
    if (_disposed || !ref.mounted) {
      return _abortedAuditReport('セキュリティコントローラが破棄されました');
    }

    final epoch = ++_auditEpoch;
    final token = _cancelToken;
    final channel = ref.read(securityChannelProvider);
    state = state.copyWith(
      auditing: true,
      currentStepIndex: 0,
      totalSteps: SecuaZ1.layerCount,
      currentStepLabel: '${SecuaZ1.systemName} を起動中...',
    );

    try {
      unawaited(_progressSub?.cancel());
      _progressSub = channel.progressEvents.listen(
        (event) {
          if (_disposed || !ref.mounted || epoch != _auditEpoch || !state.auditing) return;
          final resolvedTotal = event.total > 0 ? event.total : SecuaZ1.layerCount;
          final clampedIndex = event.index.clamp(0, resolvedTotal);
          state = state.copyWith(
            currentStepIndex: clampedIndex,
            totalSteps: resolvedTotal,
            currentStepLabel: event.labelJa,
          );
        },
        onError: (_) {},
      );

      final session = await _sessionFacts();
      if (_disposed || !ref.mounted || epoch != _auditEpoch) {
        return _abortedAuditReport('セキュリティ監査が中断されました');
      }
      SecurityAuditReport report;
      try {
        report = await SecurityChannel.runWithCancelToken(
          token,
          () => channel.runFullAudit(stepDelayMs: stepDelayMs, session: session),
        );
      } catch (e) {
        report = _abortedAuditReport('強制監査の実行に失敗しました (${e.runtimeType})');
      }
      if (_disposed || !ref.mounted || epoch != _auditEpoch) return report;
      await _applyTieredResponse(report, epoch: epoch);
      return report;
    } finally {
      unawaited(_progressSub?.cancel());
      _progressSub = null;
      if (!_disposed && ref.mounted && epoch == _auditEpoch && state.auditing) {
        state = state.copyWith(auditing: false);
      }
    }
  }

  /// Evaluates an audit report and executes tiered active countermeasures.
  Future<void> _applyTieredResponse(
    SecurityAuditReport report, {
    required int epoch,
  }) async {
    if (_disposed || !ref.mounted || epoch != _auditEpoch) return;
    final channel = ref.read(securityChannelProvider);
    final mitigations = <String>[];
    final resolvedTotal =
        report.totalChecks > 0 ? report.totalChecks : SecuaZ1.layerCount;

    if (report.isCritical) {
      // Immediately engage lockdown, cloud block, and token quarantine BEFORE awaiting
      // storage/channel mitigations so no outbound traffic or epoch race can bypass them.
      state = state.copyWith(
        level: SecurityThreatLevel.critical,
        auditing: false,
        currentStepIndex: resolvedTotal,
        totalSteps: resolvedTotal,
        lastReport: report,
        lockedDown: true,
        cloudSyncBlocked: true,
        tokensQuarantined: true,
        mitigationSummary: const [
          'クラウド通信およびトークン送信を完全遮断しました',
          'アプリを安全なロックダウン状態へ移行しました',
        ],
      );

      // Layer 5 Active Intrusion Countermeasures:
      // 1. Quarantine & wipe cached session tokens so attacker cannot harvest JWT/Refresh tokens
      try {
        await ref.read(sessionStoreProvider).clearSession();
        mitigations.add('認証トークン・セッション情報を即時隔離消去しました');
      } catch (_) {
        mitigations.add('メモリ上の認証セッションを即時隔離しました（端末鍵ストレージ消去は保留）');
      }

      if (_disposed || !ref.mounted) return;

      // 2. Enforce OS FLAG_SECURE screen blackout / screenshot & screen-record block
      var screenProtected = state.screenProtected;
      try {
        await channel.setScreenProtection(true);
        screenProtected = true;
        mitigations.add('画面キャプチャ・録画防止 (FLAG_SECURE) を強制有効化しました');
      } catch (_) {
        screenProtected = false;
      }

      // 3. Halt all outbound cloud sync / API requests
      mitigations.add('クラウド通信およびトークン送信を完全遮断しました');
      mitigations.add('アプリを安全なロックダウン状態へ移行しました');

      if (_disposed || !ref.mounted) return;
      if (state.lockedDown && state.level == SecurityThreatLevel.critical) {
        state = state.copyWith(
          screenProtected: screenProtected,
          mitigationSummary: mitigations,
        );
      }
      return;
    }

    if (report.isWarning) {
      // Tier 2 Advisory / Compromised OS Mitigation:
      // Restrict cloud token traffic while preserving local offline media editing.
      // FLAG_SECURE stays off: blocking screenshots app-wide on rooted phones protects
      // nothing (no secret is on screen) and breaks normal use. Only lockdown sets it.
      var nextScreenProtected = state.screenProtected;
      if (state.screenProtected) {
        try {
          await channel.setScreenProtection(false);
          nextScreenProtected = false;
        } catch (_) {}
      }
      mitigations.add('クラウド同期・認証トークン送信を一時遮断しました');
      mitigations.add('端末内完結のオフライン動画編集機能は安全に利用可能です');

      if (_disposed || !ref.mounted || epoch != _auditEpoch) return;
      state = state.copyWith(
        level: SecurityThreatLevel.warning,
        auditing: false,
        currentStepIndex: resolvedTotal,
        totalSteps: resolvedTotal,
        lastReport: report,
        lockedDown: false,
        cloudSyncBlocked: true,
        screenProtected: nextScreenProtected,
        tokensQuarantined: false,
        mitigationSummary: mitigations,
      );
      return;
    }

    // Safe environment
    var nextScreenProtected = state.screenProtected;
    if (state.screenProtected) {
      try {
        await channel.setScreenProtection(false);
        nextScreenProtected = false;
      } catch (_) {}
    }
    if (_disposed || !ref.mounted || epoch != _auditEpoch) return;
    state = state.copyWith(
      level: SecurityThreatLevel.safe,
      auditing: false,
      currentStepIndex: resolvedTotal,
      totalSteps: resolvedTotal,
      lastReport: report,
      lockedDown: false,
      cloudSyncBlocked: false,
      screenProtected: nextScreenProtected,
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
