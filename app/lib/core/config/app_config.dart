/// Runtime configuration injected via `--dart-define` or `--dart-define-from-file=env.json`.
class AppConfig {
  const AppConfig._();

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
