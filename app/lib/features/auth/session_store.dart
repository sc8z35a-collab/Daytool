import 'dart:async';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:uuid/uuid.dart';

import '../../core/platform/security_channel.dart';
import 'auth_models.dart';

abstract class SessionStore {
  Future<AuthSession?> readSession();
  Future<void> writeSession(AuthSession session);
  Future<void> clearSession();
  Future<String> getOrCreateDeviceId();
}

/// Optional atomic compare-and-swap extension implemented by [SecureSessionStore]
/// and [MemorySessionStore] so token refreshes and superseded sign-ins cannot
/// resurrect quarantined/signed-out sessions or clobber newer accounts.
abstract interface class AtomicSessionStore implements SessionStore {
  Future<bool> writeSessionIfMatching({
    required String expectedUserId,
    required String expectedRefreshToken,
    required AuthSession next,
  });

  Future<bool> clearSessionIfMatching({
    required String expectedUserId,
    required String expectedRefreshToken,
  });
}

/// Encrypted Android Keystore backed session store (`flutter_secure_storage` v11+)
/// augmented with mandatory hardware-backed HMAC-SHA256 tamper-evident sealing.
class SecureSessionStore implements AtomicSessionStore {
  SecureSessionStore({
    FlutterSecureStorage? storage,
    SecurityChannel? securityChannel,
  })  : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(resetOnError: false),
            ),
        _security = securityChannel ?? const SecurityChannel();

  static const _sessionKey = 'daytool.auth.session.v1';
  static const _sessionMacKey = 'daytool.auth.session.mac.v1';
  static const _deviceIdKey = 'daytool.device.id.v1';
  static const _sealPrefixV2 = 'daytool-session-v2|';

  final FlutterSecureStorage _storage;
  final SecurityChannel _security;
  Future<void> _lockTail = Future<void>.value();
  String? _cachedDeviceId;

  Future<T> _synchronized<T>(Future<T> Function() action) {
    final prev = _lockTail;
    final gate = Completer<void>();
    _lockTail = gate.future;
    return () async {
      await prev;
      try {
        return await action();
      } finally {
        if (!gate.isCompleted) gate.complete();
      }
    }();
  }

  static String _v2MacInput(String deviceId, String raw) =>
      '$_sealPrefixV2$deviceId|$raw';

  Future<void> _clearSessionLocked() async {
    Object? firstError;
    StackTrace? firstStack;
    try {
      await _storage.delete(key: _sessionKey);
    } catch (e, st) {
      firstError = e;
      firstStack = st;
    }
    try {
      await _storage.delete(key: _sessionMacKey);
    } catch (e, st) {
      firstError ??= e;
      firstStack ??= st;
    }
    if (firstError != null) {
      Error.throwWithStackTrace(firstError, firstStack!);
    }
  }

  Future<AuthSession?> _readSessionLocked() async {
    final raw = await _storage.read(key: _sessionKey);
    if (raw == null || raw.isEmpty) return null;

    // Secua Z2 L10: mandatory MAC presence — deleting the MAC key (MAC stripping)
    // is treated as tampering and immediately quarantines the session.
    final storedMac = await _storage.read(key: _sessionMacKey);
    if (storedMac == null || storedMac.isEmpty) {
      await _clearSessionLocked();
      return null;
    }

    final decoded = AuthSession.tryDecode(raw);
    if (decoded == null) {
      await _clearSessionLocked();
      return null;
    }

    final v2Ok = await _security.verifyIntegrityHmac(
      _v2MacInput(decoded.deviceId, raw),
      storedMac,
    );
    if (v2Ok) return decoded;

    // Lossless migration path for existing v1 MACs sealed directly over `raw`.
    final legacyV1Ok = await _security.verifyIntegrityHmac(raw, storedMac);
    if (legacyV1Ok) {
      try {
        final upgradedMac = await _security.computeIntegrityHmac(
          _v2MacInput(decoded.deviceId, raw),
        );
        if (upgradedMac != null && upgradedMac.isNotEmpty) {
          await _storage.write(key: _sessionMacKey, value: upgradedMac);
        }
      } catch (_) {
        // Opportunistic MAC upgrade failure must not invalidate a verified v1 session.
      }
      return decoded;
    }

    // Tampered local session detected -> quarantine immediately.
    await _clearSessionLocked();
    return null;
  }

  Future<void> _writeSessionLocked(AuthSession session) async {
    final encoded = session.encode();
    final mac = await _security.computeIntegrityHmac(
      _v2MacInput(session.deviceId, encoded),
    );
    if (mac == null || mac.isEmpty) {
      // Fail-Close without wiping any already-verified sealed session on disk.
      throw StateError(
        'Unable to compute hardware HMAC for session seal (Fail-Close).',
      );
    }
    try {
      await _storage.write(key: _sessionKey, value: encoded);
      await _storage.write(key: _sessionMacKey, value: mac);
    } catch (_) {
      try {
        await _clearSessionLocked();
      } catch (_) {}
      rethrow;
    }
  }

  @override
  Future<AuthSession?> readSession() => _synchronized(_readSessionLocked);

  /// Writes the session together with a mandatory v2 hardware HMAC bound to
  /// `deviceId`. Refuses to persist an unsealed session if the hardware HMAC
  /// cannot be computed (Fail-Close).
  @override
  Future<void> writeSession(AuthSession session) =>
      _synchronized(() => _writeSessionLocked(session));

  @override
  Future<bool> writeSessionIfMatching({
    required String expectedUserId,
    required String expectedRefreshToken,
    required AuthSession next,
  }) =>
      _synchronized(() async {
        final current = await _readSessionLocked();
        if (current == null ||
            current.user.id != expectedUserId ||
            current.refreshToken != expectedRefreshToken) {
          return false;
        }
        await _writeSessionLocked(next);
        return true;
      });

  @override
  Future<bool> clearSessionIfMatching({
    required String expectedUserId,
    required String expectedRefreshToken,
  }) =>
      _synchronized(() async {
        final current = await _readSessionLocked();
        if (current == null ||
            current.user.id != expectedUserId ||
            current.refreshToken != expectedRefreshToken) {
          return false;
        }
        await _clearSessionLocked();
        return true;
      });

  @override
  Future<void> clearSession() => _synchronized(_clearSessionLocked);

  @override
  Future<String> getOrCreateDeviceId() => _synchronized(() async {
        final cached = _cachedDeviceId;
        if (cached != null && cached.isNotEmpty) {
          return cached;
        }
        final existing = (await _storage.read(key: _deviceIdKey))?.trim();
        if (existing != null && existing.isNotEmpty) {
          _cachedDeviceId = existing;
          return existing;
        }
        final created = const Uuid().v4();
        await _storage.write(key: _deviceIdKey, value: created);
        _cachedDeviceId = created;
        return created;
      });
}

/// In-memory session store for deterministic unit/widget testing.
class MemorySessionStore implements AtomicSessionStore {
  AuthSession? _session;
  String? _deviceId;

  @override
  Future<AuthSession?> readSession() async => _session;

  @override
  Future<void> writeSession(AuthSession session) async {
    _session = session;
  }

  @override
  Future<bool> writeSessionIfMatching({
    required String expectedUserId,
    required String expectedRefreshToken,
    required AuthSession next,
  }) async {
    final current = _session;
    if (current == null ||
        current.user.id != expectedUserId ||
        current.refreshToken != expectedRefreshToken) {
      return false;
    }
    _session = next;
    return true;
  }

  @override
  Future<bool> clearSessionIfMatching({
    required String expectedUserId,
    required String expectedRefreshToken,
  }) async {
    final current = _session;
    if (current == null ||
        current.user.id != expectedUserId ||
        current.refreshToken != expectedRefreshToken) {
      return false;
    }
    _session = null;
    return true;
  }

  @override
  Future<void> clearSession() async {
    _session = null;
  }

  @override
  Future<String> getOrCreateDeviceId() async {
    _deviceId ??= const Uuid().v4();
    return _deviceId!;
  }
}
