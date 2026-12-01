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
/// augmented with mandatory hardware-backed HMAC-SHA256 tamper-evident sealing.
class SecureSessionStore implements SessionStore {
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

  static String _v2MacInput(String deviceId, String raw) =>
      '$_sealPrefixV2$deviceId|$raw';

  @override
  Future<AuthSession?> readSession() async {
    final raw = await _storage.read(key: _sessionKey);
    if (raw == null || raw.isEmpty) return null;

    // Secua Z2 L10: mandatory MAC presence — deleting the MAC key (MAC stripping)
    // is treated as tampering and immediately quarantines the session.
    final storedMac = await _storage.read(key: _sessionMacKey);
    if (storedMac == null || storedMac.isEmpty) {
      await clearSession();
      return null;
    }

    final decoded = AuthSession.tryDecode(raw);
    if (decoded == null) {
      await clearSession();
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
      final upgradedMac = await _security.computeIntegrityHmac(
        _v2MacInput(decoded.deviceId, raw),
      );
      if (upgradedMac != null && upgradedMac.isNotEmpty) {
        await _storage.write(key: _sessionMacKey, value: upgradedMac);
      }
      return decoded;
    }

    // Tampered local session detected -> quarantine immediately.
    await clearSession();
    return null;
  }

  /// Writes the session together with a mandatory v2 hardware HMAC bound to
  /// `deviceId`. Refuses to persist an unsealed session if the hardware HMAC
  /// cannot be computed (Fail-Close).
  @override
  Future<void> writeSession(AuthSession session) async {
    final encoded = session.encode();
    final mac = await _security.computeIntegrityHmac(
      _v2MacInput(session.deviceId, encoded),
    );
    if (mac == null || mac.isEmpty) {
      await clearSession();
      throw StateError('Unable to compute hardware HMAC for session seal (Fail-Close).');
    }
    await _storage.delete(key: _sessionMacKey);
    await _storage.write(key: _sessionKey, value: encoded);
    await _storage.write(key: _sessionMacKey, value: mac);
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
