/// Runtime configuration injected via `--dart-define` or `--dart-define-from-file=env.json`.
class AppConfig {
  const AppConfig._();

  static const String appVersion = '1.0.0';
  static const int appBuildNumber = 1;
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

  /// Optional comma-separated SHA-256 hex certificate pins for production TLS pinning.
  static const String tlsCertPinsRaw = String.fromEnvironment(
    'DAYTOOL_TLS_CERT_PINS',
    defaultValue: '',
  );

  static Set<String> get tlsCertPins => tlsCertPinsRaw
      .split(',')
      .map((s) => s.replaceAll(':', '').replaceAll(' ', '').trim().toLowerCase())
      .where((s) => s.length == 64)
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
