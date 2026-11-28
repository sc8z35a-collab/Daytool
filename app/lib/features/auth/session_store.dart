import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:uuid/uuid.dart';

import 'auth_models.dart';

abstract class SessionStore {
  Future<AuthSession?> readSession();
  Future<void> writeSession(AuthSession session);
  Future<void> clearSession();
  Future<String> getOrCreateDeviceId();
}

/// Encrypted Android Keystore backed session store (`flutter_secure_storage` v11+).
class SecureSessionStore implements SessionStore {
  SecureSessionStore({FlutterSecureStorage? storage})
      : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(),
            );

  static const _sessionKey = 'daytool.auth.session.v1';
  static const _deviceIdKey = 'daytool.device.id.v1';

  final FlutterSecureStorage _storage;

  @override
  Future<AuthSession?> readSession() async {
    final raw = await _storage.read(key: _sessionKey);
    return AuthSession.tryDecode(raw);
  }

  @override
  Future<void> writeSession(AuthSession session) async {
    await _storage.write(key: _sessionKey, value: session.encode());
  }

  @override
  Future<void> clearSession() async {
    await _storage.delete(key: _sessionKey);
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
