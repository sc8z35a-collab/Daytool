import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/auth/auth_controller.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/hub/hub_screen.dart';
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FailingGoogle implements GoogleTokenFetcher {
  @override
  Future<String> fetchIdToken({required String serverClientId}) async =>
      throw const ApiException(statusCode: 0, code: 'NETWORK', message: 'ネットワークに接続できません');

  @override
  Future<void> signOut() async {}
}

void main() {
  testWidgets('a failed re-sign-in from the hub tells the user why', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);
    final store = MemorySessionStore();
    await store.writeSession(
      const AuthSession(
        user: AuthUser(id: 'u1', email: 'hub@example.com'),
        deviceId: 'd1',
        accessToken: 'expired',
        accessExpiresAtMs: 0,
        refreshToken: 'expired-refresh',
        refreshExpiresAtMs: 0,
        reauthRequired: true,
      ),
    );
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          googleTokenFetcherProvider.overrideWithValue(_FailingGoogle()),
          syncStatusProvider.overrideWith(
            (_) => Stream.value(const SyncStatusState(phase: SyncPhase.reauthRequired)),
          ),
        ],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: HubScreen(onOpenMediaConcat: () {}, onOpenDeviceInfo: () {}),
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('再認証'));
    await tester.pumpAndSettle();

    // Whatever the cause (here the build has no backend configured), it is shown
    expect(find.byType(SnackBar), findsOneWidget);
    final container = ProviderScope.containerOf(tester.element(find.byType(HubScreen)));
    final message = container.read(authControllerProvider).errorMessage;
    expect(message, isNotNull);
    expect(find.descendant(of: find.byType(SnackBar), matching: find.text(message!)), findsOneWidget);
  });
}
