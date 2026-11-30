import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;

/// TEPPEKI L15 proof messages, signed by the device's hardware key
/// (DeviceBindingKeys.kt). The server (backend/src/auth/device_binding.ts) builds the
/// same strings, and the native side refuses to sign anything else
/// (TeppekiCrypto.isProofMessage).
///
/// Each message names the device and the SHA-256 of one credential, so a proof is only
/// good for that credential on that device: a refresh token copied to another phone
/// cannot be refreshed there, because that phone cannot sign the proof.
class DeviceBindingMessages {
  const DeviceBindingMessages._();

  static String _sha256Hex(String value) =>
      crypto.sha256.convert(utf8.encode(value)).toString();

  /// Proof of possession at sign-in: registers the device key with the new session.
  static String signIn({required String deviceId, required String idToken}) =>
      'daytool-bind-v1\n$deviceId\n${_sha256Hex(idToken)}';

  /// Proof at every refresh of a bound session.
  static String refresh({required String deviceId, required String refreshToken}) =>
      'daytool-refresh-v1\n$deviceId\n${_sha256Hex(refreshToken)}';
}
