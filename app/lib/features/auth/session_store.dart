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

/// Encrypted Android Keystore backed session store (`flutter_secure_storage` v11+)
/// augmented with hardware-backed HMAC-SHA256 tamper-evident sealing.
class SecureSessionStore implements SessionStore {
  SecureSessionStore({
    FlutterSecureStorage? storage,
    SecurityChannel? securityChannel,
  })  : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(),
            ),
        _security = securityChannel ?? const SecurityChannel();

  static const _sessionKey = 'daytool.auth.session.v1';
  static const _sessionMacKey = 'daytool.auth.session.mac.v1';
  static const _deviceIdKey = 'daytool.device.id.v1';

  final FlutterSecureStorage _storage;
  final SecurityChannel _security;

  @override
  Future<AuthSession?> readSession() async {
    final raw = await _storage.read(key: _sessionKey);
    if (raw == null || raw.isEmpty) return null;
    final storedMac = await _storage.read(key: _sessionMacKey);
    if (storedMac != null && storedMac.isNotEmpty) {
      final intact = await _security.verifyIntegrityHmac(raw, storedMac);
      if (!intact) {
        // Tampered local session detected -> quarantine immediately
        await clearSession();
        return null;
      }
    }
    return AuthSession.tryDecode(raw);
  }

  /// Writes the session and its MAC so a reader never pairs the new session with
  /// the previous MAC: that pairing (after a failed HMAC call or a crash between
  /// the two writes) used to be treated as tampering and silently signed the user out.
  @override
  Future<void> writeSession(AuthSession session) async {
    final encoded = session.encode();
    final mac = await _security.computeIntegrityHmac(encoded);
    await _storage.delete(key: _sessionMacKey);
    await _storage.write(key: _sessionKey, value: encoded);
    if (mac != null && mac.isNotEmpty) {
      await _storage.write(key: _sessionMacKey, value: mac);
    }
  }

  @override
  Future<void> clearSession() async {
    await _storage.delete(key: _sessionKey);
    await _storage.delete(key: _sessionMacKey);
  }

  @override
  Future<String> getOrCreateDeviceId() async {
    final existing = await _storage.read(key: _deviceIdKey);
    if (existing != null && existing.isNotEmpty) {
      return existing;
    }
    final created = const Uuid().v4();
    await _storage.write(key: _deviceIdKey, value: created);
    return created;
  }
}

/// In-memory session store for deterministic unit/widget testing.
class MemorySessionStore implements SessionStore {
  AuthSession? _session;
  String? _deviceId;

  @override
  Future<AuthSession?> readSession() async => _session;

  @override
  Future<void> writeSession(AuthSession session) async {
    _session = session;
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
