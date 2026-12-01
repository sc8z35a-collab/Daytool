import 'dart:async';

import 'package:daytool/app.dart';
import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/security/security_controller.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/security/security_lockdown_screen.dart';
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

SecurityAuditReport _report(SecurityThreatLevel level) => SecurityAuditReport(
      overallStatus: level,
      isDebugBuild: false,
      totalChecks: 24,
      passedChecks: level == SecurityThreatLevel.safe ? 24 : 23,
      elapsedMs: 10,
      checkedAtMs: 1700000000000,
      distributionChannel: 'owner_direct',
      installerPackage: '',
      signingFingerprintShort: 'ABCD1234…EF567890',
      keystoreHardwareLevel: 'StrongBox HSM',
      cleartextBlocked: true,
      playIntegrityConfigured: false,
      steps: const [],
    );

class _SwitchableSecurityChannel extends SecurityChannel {
  SecurityThreatLevel level = SecurityThreatLevel.safe;
  Completer<void>? gate;
  int silentChecks = 0;

  @override
  Stream<SecurityAuditProgressEvent> get progressEvents => const Stream.empty();

  @override
  Future<SecurityAuditReport> runQuickSilentAudit({
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async {
    silentChecks++;
    await gate?.future;
    return _report(level);
  }

  @override
  Future<SecurityAuditReport> runFullAudit({
    int stepDelayMs = 45,
    AuditSessionFacts session = AuditSessionFacts.none,
  }) async =>
      _report(level);

  @override
  Future<void> setScreenProtection(bool enabled) async {}
}

void main() {
  testWidgets('a lockdown also covers a sub-screen (and its dialog) that was open when it engaged', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);
    final store = MemorySessionStore();
    await store.writeSession(
      const AuthSession(
        user: AuthUser(id: 'u1', email: 'lock@example.com'),
        deviceId: 'd1',
        accessToken: 'token',
        accessExpiresAtMs: 9999999999999,
        refreshToken: 'ref',
        refreshExpiresAtMs: 9999999999999,
      ),
    );
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);
    final security = _SwitchableSecurityChannel();

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          securityChannelProvider.overrideWithValue(security),
        ],
        child: DaytoolApp(
          mediaConcatBuilder: (context) => Scaffold(
            body: TextButton(
              onPressed: () => showDialog<void>(
                context: context,
                builder: (_) => const AlertDialog(content: Text('sub dialog')),
              ),
              child: const Text('sub screen'),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('メディア連結'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('sub screen'));
    await tester.pumpAndSettle();
    expect(find.text('sub dialog'), findsOneWidget);

    // An intrusion is detected (e.g. by the check that runs when the app comes back)
    security.level = SecurityThreatLevel.critical;
    final container = ProviderScope.containerOf(tester.element(find.byType(DaytoolApp)));
    await container.read(securityControllerProvider.notifier).runSilentCheck();
    await tester.pumpAndSettle();

    expect(find.text('セキュリティ保護ロックダウン'), findsOneWidget);
    expect(find.text('sub screen'), findsNothing);
    expect(find.text('sub dialog'), findsNothing);
  });

  testWidgets('the lockdown re-check button shows its progress and ignores repeated taps', (tester) async {
    final security = _SwitchableSecurityChannel()..level = SecurityThreatLevel.critical;
    final store = MemorySessionStore();
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          sessionStoreProvider.overrideWithValue(store),
          securityChannelProvider.overrideWithValue(security),
        ],
        child: const MaterialApp(home: SecurityLockdownScreen()),
      ),
    );
    final container = ProviderScope.containerOf(tester.element(find.byType(SecurityLockdownScreen)));
    await container.read(securityControllerProvider.notifier).runSilentCheck();
    await tester.pump();
    final before = security.silentChecks;

    security.gate = Completer<void>();
    await tester.tap(find.text('環境を再検証'));
    await tester.pump();
    expect(find.text('再検証中...'), findsOneWidget);
    await tester.tap(find.text('再検証中...'), warnIfMissed: false);
    await tester.pump();
    expect(security.silentChecks, before + 1);

    security.gate!.complete();
    await tester.pump();
    await tester.pump();
    expect(find.text('環境を再検証'), findsOneWidget);
  });
}
