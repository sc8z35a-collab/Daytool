import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:google_sign_in/google_sign_in.dart';

import '../../core/config/app_config.dart';
import '../../core/network/api_client.dart';
import '../../core/providers.dart';
import 'auth_models.dart';

enum AuthStatus {
  loading,
  unauthenticated,
  authenticated,
}

class AuthState {
  const AuthState({
    required this.status,
    this.session,
    this.busy = false,
    this.errorMessage,
  });

  final AuthStatus status;
  final AuthSession? session;
  final bool busy;
  final String? errorMessage;

  bool get isAuthenticated => status == AuthStatus.authenticated && session != null;
  bool get reauthRequired => session?.reauthRequired ?? false;

  AuthState copyWith({
    AuthStatus? status,
    AuthSession? session,
    bool clearSession = false,
    bool? busy,
    String? errorMessage,
    bool clearError = false,
  }) {
    return AuthState(
      status: status ?? this.status,
      session: clearSession ? null : (session ?? this.session),
      busy: busy ?? this.busy,
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
    );
  }
}

/// Abstract Google ID Token provider so sign-in can be tested deterministically.
abstract class GoogleTokenFetcher {
  Future<String> fetchIdToken({required String serverClientId});
  Future<void> signOut();
}

class RealGoogleTokenFetcher implements GoogleTokenFetcher {
  bool _initialized = false;

  Future<void> _ensureInitialized(String serverClientId) async {
    if (_initialized) return;
    await GoogleSignIn.instance.initialize(
      serverClientId: serverClientId.isEmpty ? null : serverClientId,
    );
    _initialized = true;
  }

  @override
  Future<String> fetchIdToken({required String serverClientId}) async {
    await _ensureInitialized(serverClientId);
    final account = await GoogleSignIn.instance.authenticate();
    final idToken = account.authentication.idToken;
    if (idToken == null || idToken.isEmpty) {
      throw const ApiException(
        statusCode: 0,
        code: 'MISSING_GOOGLE_ID_TOKEN',
        message: 'Google から ID Token を取得できませんでした。GOOGLE_SERVER_CLIENT_ID を確認してください。',
      );
    }
    return idToken;
  }

  @override
  Future<void> signOut() async {
    if (_initialized) {
      await GoogleSignIn.instance.signOut();
    }
  }
}

final googleTokenFetcherProvider = Provider<GoogleTokenFetcher>((ref) {
  return RealGoogleTokenFetcher();
});

class AuthController extends Notifier<AuthState> {
  @override
  AuthState build() {
    Future.microtask(_restoreSession);
    return const AuthState(status: AuthStatus.loading);
  }

  /// Restores locally persisted session immediately without requiring network.
  /// Even if offline or Refresh Token later expires, local tools stay unlocked.
  Future<void> _restoreSession() async {
    final store = ref.read(sessionStoreProvider);
    AuthSession? existing;
    try {
      existing = await store.readSession();
    } catch (_) {
      // Unreadable secure storage (Keystore trouble) used to leave the app on the
      // loading spinner forever. Signing in again writes a fresh session.
      existing = null;
    }
    if (existing != null) {
      state = AuthState(
        status: AuthStatus.authenticated,
        session: existing,
      );
      try {
        await ref.read(appDatabaseProvider).bindSyncOwner(existing.user.id);
      } catch (_) {}
      await ref.read(syncServiceProvider).startMonitoring();
    } else {
      state = const AuthState(status: AuthStatus.unauthenticated);
    }
  }

  /// First-launch online Google Sign-In or non-intrusive re-authentication.
  Future<bool> signInWithGoogle() async {
    if (state.busy) return false;
    state = state.copyWith(busy: true, clearError: true);

    try {
      if (!AppConfig.isBackendConfigured) {
        throw const ApiException(
          statusCode: 0,
          code: 'BACKEND_NOT_CONFIGURED',
          message:
              'DAYTOOL_API_BASE_URL と GOOGLE_SERVER_CLIENT_ID が未設定です。--dart-define-from-file=env.json で指定してください。',
        );
      }

      final store = ref.read(sessionStoreProvider);
      final api = ref.read(apiClientProvider);
      final google = ref.read(googleTokenFetcherProvider);
      final deviceId = await store.getOrCreateDeviceId();

      final idToken = await google.fetchIdToken(
        serverClientId: AppConfig.googleServerClientId,
      );
      final session = await api.exchangeGoogleIdToken(
        idToken: idToken,
        deviceId: deviceId,
      );

      await store.writeSession(session);
      // Another account on this device must not inherit the previous delta cursor
      // or upload the previous account's pending rows.
      await ref.read(appDatabaseProvider).bindSyncOwner(session.user.id);
      state = AuthState(
        status: AuthStatus.authenticated,
        session: session,
      );

      final syncService = ref.read(syncServiceProvider);
      await syncService.startMonitoring();
      await syncService.onReauthenticated(session);
      return true;
    } on GoogleSignInException catch (e) {
      final isCancelled = e.code == GoogleSignInExceptionCode.canceled;
      state = state.copyWith(
        busy: false,
        errorMessage: isCancelled ? null : 'Google サインインに失敗しました (${e.code.name})',
      );
      return false;
    } on ApiException catch (e) {
      state = state.copyWith(busy: false, errorMessage: e.message);
      return false;
    } catch (e) {
      state = state.copyWith(
        busy: false,
        errorMessage: '認証に失敗しました: $e',
      );
      return false;
    }
  }

  /// Explicit user-initiated sign-out.
  Future<void> signOut() async {
    final current = state.session;
    final store = ref.read(sessionStoreProvider);
    final api = ref.read(apiClientProvider);
    final google = ref.read(googleTokenFetcherProvider);

    if (current != null && api.isConfigured) {
      try {
        await api.logout(
          accessToken: current.accessToken,
          deviceId: current.deviceId,
          refreshToken: current.refreshToken,
        );
      } catch (_) {
        // Proceed with local sign-out even if offline
      }
    }

    try {
      await google.signOut();
    } catch (_) {}

    try {
      await store.clearSession();
    } catch (_) {
      // The server side was already revoked above; never leave the user stuck signed in.
    }
    state = const AuthState(status: AuthStatus.unauthenticated);
  }
}

final authControllerProvider = NotifierProvider<AuthController, AuthState>(
  AuthController.new,
);
