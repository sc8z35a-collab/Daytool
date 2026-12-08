import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:google_sign_in/google_sign_in.dart';

import '../../core/config/app_config.dart';
import '../../core/network/api_client.dart';
import '../../core/providers.dart';
import '../../core/security/security_controller.dart';
import 'auth_models.dart';
import 'session_store.dart';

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
  String? _initializedClientId;
  Future<void>? _initFuture;

  Future<void> _ensureInitialized(String serverClientId) {
    final trimmed = serverClientId.trim();
    if (_initialized && (_initializedClientId == trimmed || trimmed.isEmpty)) {
      return Future<void>.value();
    }
    final pending = _initFuture;
    if (pending != null) return pending;
    final next = GoogleSignIn.instance
        .initialize(
          serverClientId: trimmed.isEmpty ? null : trimmed,
        )
        .then((_) {
          _initialized = true;
          _initializedClientId = trimmed;
          _initFuture = null;
        })
        .catchError((Object error, StackTrace st) {
          _initFuture = null;
          Error.throwWithStackTrace(error, st);
        });
    _initFuture = next;
    return next;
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
    await _ensureInitialized(AppConfig.googleServerClientId);
    await GoogleSignIn.instance.signOut();
  }
}

final googleTokenFetcherProvider = Provider<GoogleTokenFetcher>((ref) {
  return RealGoogleTokenFetcher();
});

class AuthController extends Notifier<AuthState> {
  int _opEpoch = 0;
  bool _signingOut = false;

  @override
  AuthState build() {
    final epoch = ++_opEpoch;
    _signingOut = false;
    final buildRef = ref;
    Future.microtask(() => _restoreSession(buildRef, epoch));
    return const AuthState(status: AuthStatus.loading);
  }

  /// Immediately drops the in-memory session and resets background sync without
  /// reading disk (invoked on Secua Z2 critical token quarantine).
  void quarantineInMemorySession() {
    _opEpoch++;
    _signingOut = false;
    if (ref.mounted && ref.read(syncServiceProvider.exists)) {
      unawaited(ref.read(syncServiceProvider).resetForSignOut().catchError((_) {}));
    }
    if (ref.mounted) {
      state = const AuthState(status: AuthStatus.unauthenticated);
    }
  }

  /// Restores locally persisted session immediately without requiring network.
  /// Even if offline or Refresh Token later expires, local tools stay unlocked.
  Future<void> _restoreSession(Ref opRef, int epoch) async {
    if (!opRef.mounted || epoch != _opEpoch) return;
    // Never re-authenticate from disk while Secua Z2 quarantine or lockdown is active.
    if (opRef.read(securityControllerProvider.exists)) {
      final sec = opRef.read(securityControllerProvider);
      if (sec.tokensQuarantined || sec.lockedDown) {
        state = const AuthState(status: AuthStatus.unauthenticated);
        return;
      }
    }
    final store = opRef.read(sessionStoreProvider);
    final db = opRef.read(appDatabaseProvider);
    final syncService = opRef.read(syncServiceProvider);

    AuthSession? existing;
    try {
      existing = await store.readSession();
    } catch (_) {
      // Unreadable secure storage (Keystore trouble) used to leave the app on the
      // loading spinner forever. Signing in again writes a fresh session.
      existing = null;
    }
    if (!opRef.mounted || epoch != _opEpoch) return;
    if (opRef.read(securityControllerProvider.exists)) {
      final sec = opRef.read(securityControllerProvider);
      if (sec.tokensQuarantined || sec.lockedDown) {
        state = const AuthState(status: AuthStatus.unauthenticated);
        return;
      }
    }
    if (existing != null) {
      state = AuthState(
        status: AuthStatus.authenticated,
        session: existing,
      );
      try {
        await db.bindSyncOwner(existing.user.id);
      } catch (_) {}
      if (!opRef.mounted || epoch != _opEpoch) return;
      try {
        await syncService.startMonitoring();
      } catch (_) {}
    } else {
      state = const AuthState(status: AuthStatus.unauthenticated);
    }
  }

  /// First-launch online Google Sign-In or non-intrusive re-authentication.
  Future<bool> signInWithGoogle() async {
    if (state.busy || _signingOut) return false;
    final opRef = ref;
    final epoch = ++_opEpoch;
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

      final store = opRef.read(sessionStoreProvider);
      final api = opRef.read(apiClientProvider);
      final google = opRef.read(googleTokenFetcherProvider);
      final db = opRef.read(appDatabaseProvider);
      final syncService = opRef.read(syncServiceProvider);
      final deviceId = await store.getOrCreateDeviceId();
      if (!opRef.mounted || epoch != _opEpoch) return false;

      final idToken = await google.fetchIdToken(
        serverClientId: AppConfig.googleServerClientId,
      );
      if (!opRef.mounted || epoch != _opEpoch) return false;

      // SecurityController starts fail-closed (cloudSyncBlocked=true) until the initial
      // native silent audit finishes. Join that in-flight audit before hitting the API so
      // signing in immediately after launch does not falsely fail with SECURITY_POLICY_BLOCKED.
      if (opRef.read(securityControllerProvider).lastReport == null) {
        try {
          await opRef.read(securityControllerProvider.notifier).runSilentCheck();
        } catch (_) {}
        if (!opRef.mounted || epoch != _opEpoch) return false;
      }

      final session = await api.exchangeGoogleIdToken(
        idToken: idToken,
        deviceId: deviceId,
      );
      if (!opRef.mounted || epoch != _opEpoch) return false;

      // Another account on this device must not inherit the previous delta cursor
      // or upload the previous account's pending rows. Bind before persisting session.
      await db.bindSyncOwner(session.user.id);
      if (!opRef.mounted || epoch != _opEpoch) return false;

      await store.writeSession(session);
      if (!opRef.mounted || epoch != _opEpoch) {
        try {
          if (store is AtomicSessionStore) {
            await store.clearSessionIfMatching(
              expectedUserId: session.user.id,
              expectedRefreshToken: session.refreshToken,
            );
          } else {
            await store.clearSession();
          }
        } catch (_) {}
        return false;
      }

      state = AuthState(
        status: AuthStatus.authenticated,
        session: session,
      );

      try {
        await syncService.startMonitoring(autoSync: false);
        if (opRef.mounted && epoch == _opEpoch) {
          await syncService.onReauthenticated(session, persistSession: false);
        }
      } catch (_) {}
      return true;
    } on GoogleSignInException catch (e) {
      if (!opRef.mounted || epoch != _opEpoch) return false;
      final isCancelled = e.code == GoogleSignInExceptionCode.canceled;
      state = state.copyWith(
        busy: false,
        errorMessage: isCancelled ? null : 'Google サインインに失敗しました (${e.code.name})',
      );
      return false;
    } on ApiException catch (e) {
      if (!opRef.mounted || epoch != _opEpoch) return false;
      state = state.copyWith(busy: false, errorMessage: e.message);
      return false;
    } catch (e) {
      if (!opRef.mounted || epoch != _opEpoch) return false;
      state = state.copyWith(
        busy: false,
        errorMessage: '認証に失敗しました (${e.runtimeType})',
      );
      return false;
    }
  }

  /// Explicit user-initiated sign-out.
  Future<void> signOut() async {
    if (_signingOut) return;
    _signingOut = true;
    final opRef = ref;
    final epoch = ++_opEpoch;
    final inMemory = state.session;
    final store = opRef.read(sessionStoreProvider);
    final api = opRef.read(apiClientProvider);
    final google = opRef.read(googleTokenFetcherProvider);
    final syncService =
        opRef.read(syncServiceProvider.exists) ? opRef.read(syncServiceProvider) : null;
    state = state.copyWith(busy: true, clearError: true);

    try {
      // Read the latest rotated session from secure storage before clearing so
      // /v1/auth/logout revokes the active refresh token rather than a stale pre-rotation copy.
      AuthSession? latestSession;
      try {
        latestSession = await store.readSession();
      } catch (_) {}
      latestSession ??= inMemory;

      // Immediately stop background sync and wipe local credentials BEFORE network logout
      // so killing the app offline or during a slow request never leaves the user signed in.
      if (syncService != null) {
        try {
          await syncService.resetForSignOut();
        } catch (_) {}
      }

      try {
        await store.clearSession();
      } catch (_) {
        // Proceed with remote revocation & unauthenticated state even if Keystore delete fails.
      }

      if (latestSession != null && api.isConfigured) {
        try {
          await api.logout(
            accessToken: latestSession.accessToken,
            deviceId: latestSession.deviceId,
            refreshToken: latestSession.refreshToken,
          );
        } catch (_) {
          // Proceed with local sign-out even if offline
        }
      }

      try {
        await google.signOut();
      } catch (_) {}
    } finally {
      _signingOut = false;
      if (opRef.mounted && epoch == _opEpoch) {
        state = const AuthState(status: AuthStatus.unauthenticated);
      }
    }
  }
}

final authControllerProvider = NotifierProvider<AuthController, AuthState>(
  AuthController.new,
);
