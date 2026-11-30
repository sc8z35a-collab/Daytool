/// Runtime configuration injected via `--dart-define` or `--dart-define-from-file=env.json`.
class AppConfig {
  const AppConfig._();

  /// Fallbacks only: the UI reads the installed versionName/versionCode from Android
  /// (`DiagnosticsChannel.getAppVersion`), which always follows pubspec `version`.
  static const String appVersion = '1.2.0';
  static const int appBuildNumber = 4;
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

  static Set<String> parseTlsPins(String raw) => raw
      .split(',')
      .map((s) => s.trim())
      .map(
        (s) => s.startsWith('sha256/')
            ? s
            : s.replaceAll(':', '').replaceAll(' ', '').toLowerCase(),
      )
      .where((s) => s.length == 64 || (s.startsWith('sha256/') && s.length == 51))
      .toSet();

  /// Normalized base URL without trailing slash.
  static String get normalizedApiBaseUrl {
    final trimmed = apiBaseUrl.trim();
    if (trimmed.endsWith('/')) {
      return trimmed.substring(0, trimmed.length - 1);
    }
    return trimmed;
  }

  static bool get isBackendConfigured =>
      normalizedApiBaseUrl.isNotEmpty && googleServerClientId.trim().isNotEmpty;
}
