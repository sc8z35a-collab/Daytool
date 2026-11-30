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
  Future<SecurityAuditReport> runQuickSilentAudit() async => silentReport;

  @override
  Future<SecurityAuditReport> runFullAudit({int stepDelayMs = 45}) async {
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
  totalChecks: 16,
  passedChecks: 16,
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
  totalChecks: 16,
  passedChecks: 15,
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
      index: 10,
      total: 16,
      id: 'root_privilege_escalation',
      layer: 'Layer 3',
      labelJa: 'Root・権限昇格環境検査',
      passed: false,
      severity: SecurityThreatLevel.warning,
      detail: 'su binary found',
    ),
  ],
);

const _criticalReport = SecurityAuditReport(
  overallStatus: SecurityThreatLevel.critical,
  isDebugBuild: false,
  totalChecks: 16,
  passedChecks: 15,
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
      total: 16,
      id: 'memory_maps_injection',
      layer: 'Layer 2',
      labelJa: 'プロセスメモリ空間フック検知',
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
  test('SecurityController streams 16-step forced audit and keeps safe environment unblocked', () async {
    final store = MemorySessionStore();
    await store.writeSession(_sampleSession);
    final channel = _FakeSecurityChannel(
      silentReport: _safeReport,
      fullReport: _safeReport,
      emitSteps: const [
        SecurityAuditProgressEvent(
          type: 'step_started',
          index: 1,
          total: 16,
          id: 'apk_signature_chain',
          labelJa: 'APK 署名証明書チェーンを検証中...',
        ),
        SecurityAuditProgressEvent(
          type: 'step_completed',
          index: 16,
          total: 16,
          id: 'play_integrity_readiness',
          labelJa: 'Play Integrity・通信保護構成を検証中...',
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
    expect(seenLabels.any((s) => s.contains('1/16:APK 署名証明書')), isTrue);
    expect(seenLabels.any((s) => s.contains('16/16:Play Integrity')), isTrue);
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
}

class _CountingSecurityChannel extends _FakeSecurityChannel {
  _CountingSecurityChannel() : super(silentReport: _safeReport, fullReport: _safeReport);

  int silentCalls = 0;

  @override
  Future<SecurityAuditReport> runQuickSilentAudit() async {
    silentCalls++;
    await Future<void>.delayed(const Duration(milliseconds: 5));
    return silentReport;
  }
}
