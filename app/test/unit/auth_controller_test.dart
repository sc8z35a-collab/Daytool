import 'dart:async';

import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/features/auth/auth_controller.dart';
import 'package:daytool/features/auth/auth_models.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:drift/native.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

/// Secure storage that fails the way Android Keystore problems surface.
class _BrokenStore extends MemorySessionStore {
  bool failRead = false;
  bool failClear = false;
  Completer<void>? readGate;

  @override
  Future<AuthSession?> readSession() async {
    await readGate?.future;
    if (failRead) throw PlatformException(code: 'Exception encountered', message: 'read');
    return super.readSession();
  }

  @override
  Future<void> clearSession() async {
    if (failClear) throw PlatformException(code: 'Exception encountered', message: 'delete');
    return super.clearSession();
  }
}

const _session = AuthSession(
  user: AuthUser(id: 'u1', email: 'auth@example.com'),
  deviceId: 'd1',
  accessToken: 'token',
  accessExpiresAtMs: 9999999999999,
  refreshToken: 'ref',
  refreshExpiresAtMs: 9999999999999,
);

ProviderContainer _container(_BrokenStore store) {
  final db = AppDatabase(NativeDatabase.memory());
  addTearDown(db.close);
  final api = ApiClient(baseUrl: '');
  final sync = SyncService(database: db, sessionStore: store, apiClient: api);
  addTearDown(sync.dispose);
  final container = ProviderContainer(
    overrides: [
      appDatabaseProvider.overrideWithValue(db),
      sessionStoreProvider.overrideWithValue(store),
      apiClientProvider.overrideWithValue(api),
      syncServiceProvider.overrideWithValue(sync),
    ],
  );
  addTearDown(container.dispose);
  return container;
}

Future<AuthState> _settled(ProviderContainer container) async {
  container.read(authControllerProvider);
  for (var i = 0; i < 20; i++) {
    await Future<void>.delayed(Duration.zero);
    final state = container.read(authControllerProvider);
    if (state.status != AuthStatus.loading) return state;
  }
  return container.read(authControllerProvider);
}

void main() {
  test('an unreadable stored session leads to the sign-in screen, not an endless spinner', () async {
    final store = _BrokenStore()..failRead = true;
    final container = _container(store);

    final state = await _settled(container);
    expect(state.status, AuthStatus.unauthenticated);
  });

  test('sign-out finishes even when the stored session cannot be deleted', () async {
    final store = _BrokenStore();
    await store.writeSession(_session);
    final container = _container(store);
    expect((await _settled(container)).status, AuthStatus.authenticated);

    store.failClear = true;
    await container.read(authControllerProvider.notifier).signOut();
    expect(container.read(authControllerProvider).status, AuthStatus.unauthenticated);
  });

  test('a session restore that outlives its controller does not throw', () async {
    final store = _BrokenStore();
    await store.writeSession(_session);
    store.readGate = Completer<void>();
    final container = _container(store);
    container.read(authControllerProvider); // restore starts and waits on storage
    await Future<void>.delayed(Duration.zero);

    // The controller is recreated (e.g. by a security finding) mid-restore
    container.invalidate(authControllerProvider);
    container.read(authControllerProvider);

    final errors = <Object>[];
    await runZonedGuarded(() async {
      store.readGate!.complete();
      for (var i = 0; i < 20; i++) {
        await Future<void>.delayed(Duration.zero);
      }
    }, (e, _) => errors.add(e));
    expect(errors, isEmpty);
    expect(container.read(authControllerProvider).status, AuthStatus.authenticated);
  });
}
