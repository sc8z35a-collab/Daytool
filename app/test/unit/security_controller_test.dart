import 'dart:async';

import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/security/security_controller.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeSecurityChannel extends SecurityChannel {
  _FakeSecurityChannel({
    required this.silentReport,
    required this.fullReport,
    this.emitSteps = const [],
  });

  SecurityAuditReport silentReport;
  SecurityAuditReport fullReport;
  List<SecurityAuditProgressEvent> emitSteps;

  final StreamController<SecurityAuditProgressEvent> _controller =
      StreamController<SecurityAuditProgressEvent>.broadcast();
  final List<bool> screenProtectionCalls = [];

  @override
  Stream<SecurityAuditProgressEvent> get progressEvents => _controller.stream;

  @override
  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async =>
      silentReport;

  @override
  Future<SecurityAuditReport> runFullAudit({
    int stepDelayMs = 45,
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    for (final ev in emitSteps) {
      _controller.add(ev);
      await Future<void>.delayed(Duration.zero);
    }
    return fullReport;
  }

  @override
  Future<void> setScreenProtection(bool enabled) async {
    screenProtectionCalls.add(enabled);
  }

  void dispose() => _controller.close();
}

const _safeReport = SecurityAuditReport(
  overallStatus: SecurityThreatLevel.safe,
  isDebugBuild: false,
  totalChecks: 24,
  passedChecks: 24,
  elapsedMs: 12,
  checkedAtMs: 1700000000000,
  distributionChannel: 'owner_direct',
  installerPackage: '',
  signingFingerprintShort: 'ABCD1234…EF567890',
  keystoreHardwareLevel: 'StrongBox HSM',
  cleartextBlocked: true,
  playIntegrityConfigured: true,
  steps: [],
);

const _warningReport = SecurityAuditReport(
  overallStatus: SecurityThreatLevel.warning,
  isDebugBuild: false,
  totalChecks: 24,
  passedChecks: 23,
  elapsedMs: 15,
  checkedAtMs: 1700000000000,
  distributionChannel: 'owner_direct',
  installerPackage: '',
  signingFingerprintShort: 'ABCD1234…EF567890',
  keystoreHardwareLevel: 'TEE ハードウェア保護',
  cleartextBlocked: true,
  playIntegrityConfigured: false,
  steps: [
    SecurityCheckStep(
      index: 7,
      total: 24,
      id: 'teppeki_l7_root_os',
      layer: 'テッペキ L7',
      labelJa: '現代型 Root・OS 保護',
      passed: false,
      severity: SecurityThreatLevel.warning,
      detail: 'su binary found',
    ),
  ],
);

const _criticalReport = SecurityAuditReport(
  overallStatus: SecurityThreatLevel.critical,
  trustTier: 'tier_d',
  isDebugBuild: false,
  totalChecks: 24,
  passedChecks: 23,
  elapsedMs: 18,
  checkedAtMs: 1700000000000,
  distributionChannel: 'owner_direct',
  installerPackage: '',
  signingFingerprintShort: 'ABCD1234…EF567890',
  keystoreHardwareLevel: 'TEE ハードウェア保護',
  cleartextBlocked: true,
  playIntegrityConfigured: false,
  steps: [
    SecurityCheckStep(
      index: 6,
      total: 24,
      id: 'teppeki_l6_hook_memory',
      layer: 'テッペキ L6',
      labelJa: 'メモリ・フック注入検知',
      passed: false,
      severity: SecurityThreatLevel.critical,
      detail: 'frida-agent-64.so mapped in /proc/self/maps',
    ),
  ],
);

const _sampleSession = AuthSession(
  user: AuthUser(id: 'u1', email: 'sec@example.com'),
  deviceId: 'dev1',
  accessToken: 'jwt-secret',
  accessExpiresAtMs: 9999999999999,
  refreshToken: 'refresh-secret',
  refreshExpiresAtMs: 9999999999999,
);

void main() {
  test('SecurityController streams 24-step forced audit and keeps safe environment unblocked', () async {
    final store = MemorySessionStore();
    await store.writeSession(_sampleSession);
    final channel = _FakeSecurityChannel(
      silentReport: _safeReport,
      fullReport: _safeReport,
      emitSteps: const [
        SecurityAuditProgressEvent(
          type: 'step_started',
          index: 1,
          total: 24,
          id: 'teppeki_l1_supply_chain',
          labelJa: 'ビルド来歴と失効スナップショットを検証中...',
        ),
        SecurityAuditProgressEvent(
          type: 'step_completed',
          index: 24,
          total: 24,
          id: 'teppeki_l24_verification_gate',
          labelJa: '信頼ティア（Tier-A〜D）を総合評価中...',
          passed: true,
          severity: SecurityThreatLevel.safe,
        ),
      ],
    );
    addTearDown(channel.dispose);

    final container = ProviderContainer(
      overrides: [
        sessionStoreProvider.overrideWithValue(store),
        securityChannelProvider.overrideWithValue(channel),
      ],
    );
    addTearDown(container.dispose);

    final seenLabels = <String>[];
    container.listen(securityControllerProvider, (_, next) {
      if (next.currentStepLabel.isNotEmpty) {
        seenLabels.add('${next.currentStepIndex}/${next.totalSteps}:${next.currentStepLabel}');
      }
    });

    final report = await container
        .read(securityControllerProvider.notifier)
        .runForcedAudit(stepDelayMs: 0);

    expect(report.isSafe, isTrue);
    final state = container.read(securityControllerProvider);
    expect(state.level, SecurityThreatLevel.safe);
    expect(state.lockedDown, isFalse);
    expect(state.cloudSyncBlocked, isFalse);
    expect(state.screenProtected, isFalse);
    expect(seenLabels.any((s) => s.contains('1/24:ビルド来歴')), isTrue);
    expect(seenLabels.any((s) => s.contains('24/24:信頼ティア')), isTrue);
    expect(await store.readSession(), isNotNull);
  });

  test('SecurityController warning level blocks cloud sync but keeps screenshots allowed (FLAG_SECURE only on lockdown)', () async {
    final store = MemorySessionStore();
    await store.writeSession(_sampleSession);
    final channel = _FakeSecurityChannel(
      silentReport: _safeReport,
      fullReport: _warningReport,
    );
    addTearDown(channel.dispose);

    final container = ProviderContainer(
      overrides: [
        sessionStoreProvider.overrideWithValue(store),
        securityChannelProvider.overrideWithValue(channel),
      ],
    );
    addTearDown(container.dispose);

    await container
        .read(securityControllerProvider.notifier)
        .runForcedAudit(stepDelayMs: 0);

    final state = container.read(securityControllerProvider);
    expect(state.level, SecurityThreatLevel.warning);
    expect(state.lockedDown, isFalse);
    expect(state.cloudSyncBlocked, isTrue);
    expect(state.screenProtected, isFalse);
    expect(state.tokensQuarantined, isFalse);
    expect(channel.screenProtectionCalls, isNot(contains(true)));
    // Offline session remains intact on warning
    expect(await store.readSession(), isNotNull);
  });

  test('SecurityController critical intrusion immediately quarantines session tokens, enables FLAG_SECURE, and engages lockdown', () async {
    final store = MemorySessionStore();
    await store.writeSession(_sampleSession);
    final channel = _FakeSecurityChannel(
      silentReport: _safeReport,
      fullReport: _criticalReport,
    );
    addTearDown(channel.dispose);

    final container = ProviderContainer(
      overrides: [
        sessionStoreProvider.overrideWithValue(store),
        securityChannelProvider.overrideWithValue(channel),
      ],
    );
    addTearDown(container.dispose);

    await container
        .read(securityControllerProvider.notifier)
        .runForcedAudit(stepDelayMs: 0);

    final state = container.read(securityControllerProvider);
    expect(state.level, SecurityThreatLevel.critical);
    expect(state.lockedDown, isTrue);
    expect(state.cloudSyncBlocked, isTrue);
    expect(state.screenProtected, isTrue);
    expect(state.tokensQuarantined, isTrue);
    expect(state.mitigationSummary, isNotEmpty);
    expect(channel.screenProtectionCalls, contains(true));
    // Session tokens MUST be wiped immediately
    expect(await store.readSession(), isNull);
  });

  test('overlapping silent checks (bursts of resume events) share one audit', () async {
    final channel = _CountingSecurityChannel();
    addTearDown(channel.dispose);
    final container = ProviderContainer(
      overrides: [
        sessionStoreProvider.overrideWithValue(MemorySessionStore()),
        securityChannelProvider.overrideWithValue(channel),
      ],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(securityControllerProvider.notifier);
    await Future<void>.delayed(const Duration(milliseconds: 30)); // let the startup check finish
    final before = channel.silentCalls;

    final results = await Future.wait([ctrl.runSilentCheck(), ctrl.runSilentCheck(), ctrl.runSilentCheck()]);
    expect(channel.silentCalls - before, 1);
    expect(results.toSet(), hasLength(1));

    await ctrl.runSilentCheck(); // a later resume runs a new check
    expect(channel.silentCalls - before, 2);
  });

  test('audits tell TEPPEKI L15 whether the stored sign-in is bound to the device key', () async {
    final channel = _SessionRecordingChannel();
    addTearDown(channel.dispose);
    final store = MemorySessionStore();
    final container = ProviderContainer(
      overrides: [
        sessionStoreProvider.overrideWithValue(store),
        securityChannelProvider.overrideWithValue(channel),
      ],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(securityControllerProvider.notifier);
    await Future<void>.delayed(const Duration(milliseconds: 30)); // startup check

    // Signed out
    expect(channel.sessions.last.signedIn, isFalse);

    AuthSession session({required bool bound}) => AuthSession(
          user: const AuthUser(id: 'u1', email: 'a@example.com', displayName: 'A', avatarUrl: null),
          deviceId: 'dev-1',
          accessToken: 'a',
          accessExpiresAtMs: 1,
          refreshToken: 'r',
          refreshExpiresAtMs: 2,
          reauthRequired: false,
          deviceBound: bound,
        );

    await store.writeSession(session(bound: false));
    await ctrl.runSilentCheck();
    expect(channel.sessions.last.signedIn, isTrue);
    expect(channel.sessions.last.deviceBound, isFalse);

    await store.writeSession(session(bound: true));
    await ctrl.runForcedAudit(stepDelayMs: 0);
    expect(channel.sessions.last.signedIn, isTrue);
    expect(channel.sessions.last.deviceBound, isTrue);
  });

  test('a session store that never answers does not hold up the audit', () async {
    final channel = _SessionRecordingChannel();
    addTearDown(channel.dispose);
    final container = ProviderContainer(
      overrides: [
        sessionStoreProvider.overrideWithValue(_HangingSessionStore()),
        securityChannelProvider.overrideWithValue(channel),
      ],
    );
    addTearDown(container.dispose);

    final watch = Stopwatch()..start();
    final report = await container
        .read(securityControllerProvider.notifier)
        .runForcedAudit(stepDelayMs: 0)
        .timeout(const Duration(seconds: 10));
    expect(report.overallStatus, SecurityThreatLevel.safe);
    expect(watch.elapsed, lessThan(const Duration(seconds: 8)));
    expect(channel.sessions.last.signedIn, isFalse);
  });

  test('warning report with tier_c never escalates to critical lockdown', () async {
    final parsed = SecurityAuditReport.fromMap(const {
      'overallStatus': 'warning',
      'trustTier': 'tier_c',
      'isDebugBuild': false,
      'totalChecks': 24,
      'passedChecks': 23,
      'steps': [
        {
          'index': 7,
          'total': 24,
          'id': 'teppeki_l7_root_os',
          'layer': 'テッペキ L7',
          'labelJa': 'L7 現代型 Root・OS 保護',
          'passed': false,
          'severity': 'warning',
          'detail': 'root advisory',
        },
        {
          'index': 24,
          'total': 24,
          'id': 'teppeki_l24_verification_gate',
          'layer': 'テッペキ L24',
          'labelJa': 'L24 信頼ティア・総合検証ゲート',
          'passed': true,
          'severity': 'safe',
          'detail': '信頼ティア判定: Tier-C（一部警告による制限運用・ローカル機能利用可）',
        },
      ],
    });
    expect(parsed.isWarning, isTrue);
    expect(parsed.isCritical, isFalse);

    final store = MemorySessionStore();
    await store.writeSession(_sampleSession);
    final channel = _FakeSecurityChannel(
      silentReport: parsed,
      fullReport: parsed,
    );
    addTearDown(channel.dispose);

    final container = ProviderContainer(
      overrides: [
        sessionStoreProvider.overrideWithValue(store),
        securityChannelProvider.overrideWithValue(channel),
      ],
    );
    addTearDown(container.dispose);

    await container.read(securityControllerProvider.notifier).runSilentCheck();
    final state = container.read(securityControllerProvider);
    expect(state.level, SecurityThreatLevel.warning);
    expect(state.lockedDown, isFalse);
    expect(state.tokensQuarantined, isFalse);
    expect(await store.readSession(), isNotNull);
  });
}

class _SessionRecordingChannel extends _FakeSecurityChannel {
  _SessionRecordingChannel() : super(silentReport: _safeReport, fullReport: _safeReport);

  final List<AuditSessionFacts> sessions = [];

  @override
  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    sessions.add(session);
    return silentReport;
  }

  @override
  Future<SecurityAuditReport> runFullAudit({
    int stepDelayMs = 45,
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    sessions.add(session);
    return fullReport;
  }
}

class _HangingSessionStore extends MemorySessionStore {
  @override
  Future<AuthSession?> readSession() => Completer<AuthSession?>().future;
}

class _CountingSecurityChannel extends _FakeSecurityChannel {
  _CountingSecurityChannel() : super(silentReport: _safeReport, fullReport: _safeReport);

  int silentCalls = 0;

  @override
  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    silentCalls++;
    await Future<void>.delayed(const Duration(milliseconds: 5));
    return silentReport;
  }
}
