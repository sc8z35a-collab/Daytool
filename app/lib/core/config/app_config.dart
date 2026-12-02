/// Runtime configuration injected via `--dart-define` or `--dart-define-from-file=env.json`.
class AppConfig {
  const AppConfig._();

  /// Fallbacks only: the UI reads the installed versionName/versionCode from Android
  /// (`DiagnosticsChannel.getAppVersion`), which always follows pubspec `version`.
  static const String appVersion = '1.3.0';
  static const int appBuildNumber = 5;
  static const String packageId = 'io.github.sc8z35a.daytool';

  static const String apiBaseUrl = String.fromEnvironment(
    'DAYTOOL_API_BASE_URL',
    defaultValue: '',
  );

  static const String googleServerClientId = String.fromEnvironment(
    'GOOGLE_SERVER_CLIENT_ID',
    defaultValue: '',
  );

  static const String buildCommitSha = String.fromEnvironment(
    'DAYTOOL_BUILD_SHA',
    defaultValue: 'dev',
  );

  /// Optional comma-separated TLS pins: SHA-256 of the leaf certificate DER or of its
  /// SPKI, as 64 hex chars or `sha256/<base64>`. Leave empty for Cloudflare-managed
  /// certificates (they rotate; a stale pin blocks all sync).
  static const String tlsCertPinsRaw = String.fromEnvironment(
    'DAYTOOL_TLS_CERT_PINS',
    defaultValue: '',
  );

  static Set<String> get tlsCertPins => parseTlsPins(tlsCertPinsRaw);

  /// Set by the release workflow, which builds with `--obfuscate` (TEPPEKI L13).
  static const bool dartObfuscated = bool.fromEnvironment('DAYTOOL_OBFUSCATED');

  static final RegExp _hexPinPattern = RegExp(r'^[0-9a-f]{64}$');
  static final RegExp _spkiPinPattern = RegExp(r'^sha256/[A-Za-z0-9+/]{43}=$');

  /// Unmatchable sentinel returned when non-empty pin config contains only malformed pins,
  /// so TLS pinning fails closed rather than silently disabling pinning.
  static const String invalidTlsPinSentinel = 'invalid_tls_pin_config';

  static Set<String> parseTlsPins(String raw) {
    final tokens = raw
        .split(',')
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList(growable: false);
    if (tokens.isEmpty) return const {};

    final valid = <String>{};
    for (final token in tokens) {
      if (token.toLowerCase().startsWith('sha256/')) {
        final normalized = 'sha256/${token.substring(7)}';
        if (_spkiPinPattern.hasMatch(normalized)) {
          valid.add(normalized);
        }
      } else {
        final normalized = token.replaceAll(':', '').replaceAll(' ', '').toLowerCase();
        if (_hexPinPattern.hasMatch(normalized)) {
          valid.add(normalized);
        }
      }
    }
    if (valid.isEmpty) return const {invalidTlsPinSentinel};
    return valid;
  }

  /// Normalized base URL without trailing slash.
  static String get normalizedApiBaseUrl {
    return apiBaseUrl.trim().replaceFirst(RegExp(r'/+$'), '');
  }

  static bool get isBackendConfigured =>
      normalizedApiBaseUrl.isNotEmpty && googleServerClientId.trim().isNotEmpty;
}
