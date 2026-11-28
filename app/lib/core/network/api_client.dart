import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;

import '../../features/auth/auth_models.dart';
import '../config/app_config.dart';

class ApiException implements Exception {
  const ApiException({
    required this.statusCode,
    required this.code,
    required this.message,
  });

  final int statusCode;
  final String code;
  final String message;

  bool get isRefreshTokenDead =>
      statusCode == 401 &&
      (code == 'REFRESH_TOKEN_EXPIRED' ||
          code == 'REFRESH_TOKEN_REVOKED' ||
          code == 'REFRESH_TOKEN_INVALID' ||
          code == 'USER_NOT_FOUND');

  bool get isAccessTokenExpired =>
      statusCode == 401 &&
      (code == 'ACCESS_TOKEN_EXPIRED' || code == 'INVALID_ACCESS_TOKEN');

  @override
  String toString() => 'ApiException($statusCode, $code): $message';
}

class SyncPayload {
  const SyncPayload({
    required this.lastSyncedAt,
    required this.settings,
    required this.exportLogs,
    this.deviceProfile,
  });

  final int lastSyncedAt;
  final Map<String, dynamic>? deviceProfile;
  final List<Map<String, dynamic>> settings;
  final List<Map<String, dynamic>> exportLogs;

  Map<String, dynamic> toJson() => {
        'lastSyncedAt': lastSyncedAt,
        'deviceProfile': ?deviceProfile,
        'settings': settings,
        'exportLogs': exportLogs,
      };
}

class SyncResponseData {
  const SyncResponseData({
    required this.serverTimeMs,
    required this.deviceProfileUpdated,
    required this.settings,
    required this.exportLogs,
  });

  final int serverTimeMs;
  final bool deviceProfileUpdated;
  final List<Map<String, dynamic>> settings;
  final List<Map<String, dynamic>> exportLogs;

  factory SyncResponseData.fromJson(Map<String, dynamic> json) {
    return SyncResponseData(
      serverTimeMs: json['serverTimeMs'] as int,
      deviceProfileUpdated: (json['deviceProfileUpdated'] as bool?) ?? false,
      settings: (json['settings'] as List<dynamic>? ?? const [])
          .cast<Map<String, dynamic>>(),
      exportLogs: (json['exportLogs'] as List<dynamic>? ?? const [])
          .cast<Map<String, dynamic>>(),
    );
  }
}

class ApiClient {
  ApiClient({
    String? baseUrl,
    http.Client? httpClient,
  })  : _baseUrl = (baseUrl ?? AppConfig.normalizedApiBaseUrl).trim(),
        _http = httpClient ?? http.Client();

  final String _baseUrl;
  final http.Client _http;

  bool get isConfigured => _baseUrl.isNotEmpty;

  Uri _uri(String path) {
    final normalized = _baseUrl.endsWith('/')
        ? _baseUrl.substring(0, _baseUrl.length - 1)
        : _baseUrl;
    return Uri.parse('$normalized$path');
  }

  Future<AuthSession> exchangeGoogleIdToken({
    required String idToken,
    required String deviceId,
  }) async {
    final data = await _postJson(
      '/v1/auth/google',
      body: {'idToken': idToken, 'deviceId': deviceId},
    );
    return AuthSession(
      user: AuthUser.fromJson(data['user'] as Map<String, dynamic>),
      deviceId: deviceId,
      accessToken: data['accessToken'] as String,
      accessExpiresAtMs: data['accessExpiresAt'] as int,
      refreshToken: data['refreshToken'] as String,
      refreshExpiresAtMs: data['refreshExpiresAt'] as int,
      reauthRequired: false,
    );
  }

  Future<AuthSession> refreshSession({
    required String refreshToken,
    required String deviceId,
  }) async {
    final data = await _postJson(
      '/v1/auth/refresh',
      body: {'refreshToken': refreshToken, 'deviceId': deviceId},
    );
    return AuthSession(
      user: AuthUser.fromJson(data['user'] as Map<String, dynamic>),
      deviceId: deviceId,
      accessToken: data['accessToken'] as String,
      accessExpiresAtMs: data['accessExpiresAt'] as int,
      refreshToken: data['refreshToken'] as String,
      refreshExpiresAtMs: data['refreshExpiresAt'] as int,
      reauthRequired: false,
    );
  }

  Future<void> logout({
    required String accessToken,
    required String deviceId,
    String? refreshToken,
  }) async {
    await _postJson(
      '/v1/auth/logout',
      accessToken: accessToken,
      body: {
        'deviceId': deviceId,
        'refreshToken': ?refreshToken,
      },
    );
  }

  Future<SyncResponseData> sync({
    required String accessToken,
    required SyncPayload payload,
  }) async {
    final data = await _postJson(
      '/v1/sync',
      accessToken: accessToken,
      body: payload.toJson(),
    );
    return SyncResponseData.fromJson(data);
  }

  Future<Map<String, dynamic>> _postJson(
    String path, {
    required Map<String, dynamic> body,
    String? accessToken,
  }) async {
    if (!isConfigured) {
      throw const ApiException(
        statusCode: 0,
        code: 'BACKEND_NOT_CONFIGURED',
        message: 'DAYTOOL_API_BASE_URL が未設定です。',
      );
    }

    http.Response response;
    try {
      response = await _http
          .post(
            _uri(path),
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'authorization': ?accessToken == null ? null : 'Bearer $accessToken',
            },
            body: jsonEncode(body),
          )
          .timeout(const Duration(seconds: 20));
    } on SocketException catch (e) {
      throw ApiException(
        statusCode: 0,
        code: 'NETWORK_OFFLINE',
        message: 'ネットワーク未接続: ${e.message}',
      );
    } on http.ClientException catch (e) {
      throw ApiException(
        statusCode: 0,
        code: 'NETWORK_ERROR',
        message: e.message,
      );
    }

    Map<String, dynamic> decoded;
    try {
      decoded = jsonDecode(response.body) as Map<String, dynamic>;
    } catch (_) {
      throw ApiException(
        statusCode: response.statusCode,
        code: 'INVALID_RESPONSE',
        message: 'サーバ応答の解析に失敗しました (HTTP ${response.statusCode})',
      );
    }

    if (response.statusCode < 200 || response.statusCode >= 300) {
      final err = decoded['error'] as Map<String, dynamic>?;
      throw ApiException(
        statusCode: response.statusCode,
        code: (err?['code'] as String?) ?? 'HTTP_${response.statusCode}',
        message: (err?['message'] as String?) ?? 'サーバエラー (${response.statusCode})',
      );
    }

    return decoded;
  }

  void dispose() {
    _http.close();
  }
}
