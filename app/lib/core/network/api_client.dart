import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:uuid/uuid.dart';

import '../../features/auth/auth_models.dart';
import '../config/app_config.dart';
import '../security/device_binding.dart';

class ApiException implements Exception {
  const ApiException({
    required this.statusCode,
    required this.code,
    required this.message,
  });

  final int statusCode;
  final String code;
  final String message;

  /// The stored session can no longer be refreshed and needs a new sign-in.
  /// `DEVICE_PROOF_INVALID`: the session is bound to a device key (TEPPEKI L15) and
  /// the refresh came without a valid signature from it; the server revoked it.
  bool get isRefreshTokenDead =>
      statusCode == 401 &&
      (code == 'REFRESH_TOKEN_EXPIRED' ||
          code == 'REFRESH_TOKEN_REVOKED' ||
          code == 'REFRESH_TOKEN_INVALID' ||
          code == 'DEVICE_PROOF_INVALID' ||
          code == 'DPOP_KEY_MISMATCH' ||
          code == 'USER_NOT_FOUND');

  bool get isAccessTokenExpired =>
      statusCode == 401 &&
      (code == 'ACCESS_TOKEN_EXPIRED' ||
          code == 'INVALID_ACCESS_TOKEN' ||
          code == 'ACCESS_TOKEN_REVOKED');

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
    this.hasMore = false,
  });

  final int serverTimeMs;
  final bool deviceProfileUpdated;
  final List<Map<String, dynamic>> settings;
  final List<Map<String, dynamic>> exportLogs;

  /// True when the server truncated the delta page; the cursor then points at the
  /// last returned row and the client should pull again.
  final bool hasMore;

  factory SyncResponseData.fromJson(Map<String, dynamic> json) {
    final rawServerTime = json['serverTimeMs'];
    if (rawServerTime is! num || !rawServerTime.isFinite || rawServerTime < 0) {
      throw const ApiException(
        statusCode: 200,
        code: 'INVALID_RESPONSE',
        message: '同期応答に serverTimeMs が含まれていません。',
      );
    }
    final rawSettings = json['settings'];
    final rawExportLogs = json['exportLogs'];
    if ((rawSettings != null && rawSettings is! List) ||
        (rawExportLogs != null && rawExportLogs is! List)) {
      throw const ApiException(
        statusCode: 200,
        code: 'INVALID_RESPONSE',
        message: '同期応答の配列形式が不正です。',
      );
    }
    List<Map<String, dynamic>> parseList(List<dynamic>? raw) {
      if (raw == null) return const [];
      final out = <Map<String, dynamic>>[];
      for (final item in raw) {
        if (item is! Map) {
          throw const ApiException(
            statusCode: 200,
            code: 'INVALID_RESPONSE',
            message: '同期応答の要素形式が不正です。',
          );
        }
        out.add(item.map((k, v) => MapEntry(k.toString(), v)));
      }
      return out;
    }

    return SyncResponseData(
      serverTimeMs: rawServerTime.toInt(),
      deviceProfileUpdated: json['deviceProfileUpdated'] == true,
      hasMore: json['hasMore'] == true,
      settings: parseList(rawSettings as List<dynamic>?),
      exportLogs: parseList(rawExportLogs as List<dynamic>?),
    );
  }
}

class ApiClient {
  ApiClient({
    String? baseUrl,
    http.Client? httpClient,
    Set<String>? tlsCertPins,
    bool Function()? isCloudBlockedBySecurity,
    String Function()? clientIntegrityHeader,
    Future<String?> Function()? deviceBindingPublicKey,
    Future<String?> Function(String message)? signDeviceProof,
    Future<String?> Function({
      required String htm,
      required String htu,
      String? ath,
    })? signDpopProof,
    Future<List<String>?> Function(String challenge)? exportAttestationChain,
    Future<String?> Function(String requestHash)? requestPlayIntegrityToken,
    bool allowInsecureLocalhost = kDebugMode,
  }) : _baseUrl = (baseUrl ?? AppConfig.normalizedApiBaseUrl).trim(),
       _tlsCertPins = tlsCertPins ?? AppConfig.tlsCertPins,
       _isCloudBlockedBySecurity = isCloudBlockedBySecurity,
       _clientIntegrityHeader = clientIntegrityHeader,
       _deviceBindingPublicKey = deviceBindingPublicKey,
       _signDeviceProof = signDeviceProof,
       _signDpopProof = signDpopProof,
       _exportAttestationChain = exportAttestationChain,
       _requestPlayIntegrityToken = requestPlayIntegrityToken,
       _allowInsecureLocalhost = allowInsecureLocalhost,
       _http =
           httpClient ??
           _buildPinnedClient(tlsCertPins ?? AppConfig.tlsCertPins);

  final String _baseUrl;
  final Set<String> _tlsCertPins;
  final bool Function()? _isCloudBlockedBySecurity;
  final String Function()? _clientIntegrityHeader;

  /// Secua Z2 L17 / L18: hardware device-binding key, DPoP signer, Key Attestation chain
  /// exporter, and Play Integrity client. Optional so unit tests can opt in selectively.
  final Future<String?> Function()? _deviceBindingPublicKey;
  final Future<String?> Function(String message)? _signDeviceProof;
  final Future<String?> Function({
    required String htm,
    required String htu,
    String? ath,
  })? _signDpopProof;
  final Future<List<String>?> Function(String challenge)? _exportAttestationChain;
  final Future<String?> Function(String requestHash)? _requestPlayIntegrityToken;
  final bool _allowInsecureLocalhost;
  final http.Client _http;
  final Uuid _uuid = const Uuid();

  /// Hard cap on decoded HTTP response body size to prevent OOM / gzip-bomb DoS.
  static const int maxResponseBytes = 4 * 1024 * 1024;
  static const Duration _requestTimeout = Duration(seconds: 20);

  /// Builds the HTTP client.
  ///
  /// Without pins the platform trust store is used as is (recommended for
  /// Cloudflare-managed certificates, which rotate). With pins, the check runs on
  /// the *same* TLS connection that carries the request (via `connectionFactory`)
  /// before any header or token is written, instead of a separate probe socket.
  static http.Client _buildPinnedClient(Set<String> pins) {
    final inner = HttpClient()
      ..connectionTimeout = const Duration(seconds: 15)
      ..idleTimeout = const Duration(seconds: 15);
    // Reject all invalid/self-signed/untrusted certificates unconditionally.
    inner.badCertificateCallback = (cert, host, port) => false;
    if (pins.isNotEmpty) {
      // A pinned connection must reach the server directly (no proxy tunnel).
      inner.findProxy = (_) => 'DIRECT';
      inner.connectionFactory = (uri, proxyHost, proxyPort) async {
        if (uri.scheme != 'https') {
          throw const ApiException(
            statusCode: 0,
            code: 'INSECURE_TRANSPORT',
            message: 'TLS ピニング有効時は HTTPS 接続のみ許可されます。',
          );
        }
        var cancelled = false;
        ConnectionTask<SecureSocket>? activeTask;
        void cancelConnection() {
          cancelled = true;
          activeTask?.cancel();
        }

        final startFuture = SecureSocket.startConnect(
          uri.host,
          uri.port,
          onBadCertificate: (_) => false,
        );
        unawaited(
          startFuture.then(
            (lateTask) {
              if (cancelled) {
                lateTask.cancel();
                unawaited(
                  lateTask.socket.then(
                    (s) => s.destroy(),
                    onError: (_) {},
                  ),
                );
              }
            },
            onError: (_) {},
          ),
        );

        final task = await startFuture.timeout(
          const Duration(seconds: 15),
          onTimeout: () {
            cancelled = true;
            throw TimeoutException('TLS connection setup timed out');
          },
        );
        activeTask = task;

        final verified = task.socket
            .timeout(
              const Duration(seconds: 15),
              onTimeout: () {
                cancelConnection();
                throw TimeoutException('TLS handshake timed out');
              },
            )
            .then((socket) {
              if (cancelled) {
                socket.destroy();
                throw TimeoutException('TLS handshake cancelled');
              }
              if (!TlsPinVerifier.matches(socket.peerCertificate, pins)) {
                socket.destroy();
                throw const ApiException(
                  statusCode: 0,
                  code: 'TLS_PIN_MISMATCH',
                  message: 'TLS 証明書ピン不一致のため通信を遮断しました（MITM 防御）。',
                );
              }
              return socket;
            });
        unawaited(
          task.socket.then(
            (socket) {
              if (cancelled) socket.destroy();
            },
            onError: (_) {},
          ),
        );
        return ConnectionTask.fromSocket(verified, cancelConnection);
      };
    }
    return IOClient(inner);
  }

  bool get isConfigured => _baseUrl.isNotEmpty;

  /// True when TLS pins are configured (checked on every new connection).
  bool get isTlsPinningEnabled => _tlsCertPins.isNotEmpty;

  Uri _uri(String path) {
    final normalized = _baseUrl.replaceFirst(RegExp(r'/+$'), '');
    final Uri baseParsed;
    try {
      baseParsed = Uri.parse(normalized);
    } on FormatException {
      throw const ApiException(
        statusCode: 0,
        code: 'INSECURE_TRANSPORT',
        message: '接続先 URL の形式が不正です。',
      );
    }
    if (baseParsed.hasQuery || baseParsed.hasFragment) {
      throw const ApiException(
        statusCode: 0,
        code: 'INSECURE_TRANSPORT',
        message: '接続先 URL の形式が不正です。',
      );
    }
    final Uri parsed;
    try {
      parsed = Uri.parse('$normalized$path');
    } on FormatException {
      throw const ApiException(
        statusCode: 0,
        code: 'INSECURE_TRANSPORT',
        message: '接続先 URL の形式が不正です。',
      );
    }
    if (parsed.host.isEmpty || parsed.userInfo.isNotEmpty) {
      throw const ApiException(
        statusCode: 0,
        code: 'INSECURE_TRANSPORT',
        message: '接続先 URL の形式が不正です。',
      );
    }
    // Secua Z2 L19: strictly require HTTPS in release builds (cleartext localhost only in debug).
    final isDebugLocalhost =
        _allowInsecureLocalhost &&
        parsed.scheme == 'http' &&
        (parsed.host == 'localhost' || parsed.host == '127.0.0.1');
    if (parsed.scheme != 'https' && !isDebugLocalhost) {
      throw const ApiException(
        statusCode: 0,
        code: 'INSECURE_TRANSPORT',
        message: '暗号化されていない通信はセキュリティポリシーにより遮断されました。',
      );
    }
    return parsed;
  }

  /// Secua Z2 L18: fetches a single-use server-signed challenge for Key Attestation / Play Integrity.
  /// Returns null gracefully if the backend does not yet expose `/v1/auth/challenge`.
  Future<String?> fetchAuthChallenge(String deviceId) async {
    try {
      final data = await _postJson(
        '/v1/auth/challenge',
        body: {'deviceId': deviceId},
        attachDpop: false,
      );
      final challenge = data['challenge'];
      return challenge is String && challenge.isNotEmpty ? challenge : null;
    } catch (_) {
      return null;
    }
  }

  Future<AuthSession> exchangeGoogleIdToken({
    required String idToken,
    required String deviceId,
  }) async {
    // Secua Z2 L18: obtain one-time server challenge and attest the device key BEFORE
    // reading publicKeySpki / signing deviceProof / DPoP so the attested leaf certificate
    // matches the exact device key registered on the server.
    String? attestationChallenge;
    List<String>? attestationChain;
    String? playIntegrityToken;

    if ((_exportAttestationChain != null || _requestPlayIntegrityToken != null) &&
        isConfigured &&
        _isCloudBlockedBySecurity?.call() != true) {
      attestationChallenge = await fetchAuthChallenge(deviceId);
      if (attestationChallenge != null) {
        if (_exportAttestationChain != null) {
          try {
            attestationChain = await _exportAttestationChain(attestationChallenge)
                .timeout(const Duration(seconds: 10));
          } catch (_) {}
        }
        if (_requestPlayIntegrityToken != null) {
          try {
            playIntegrityToken = await _requestPlayIntegrityToken(attestationChallenge)
                .timeout(const Duration(seconds: 10));
          } catch (_) {}
        }
      }
    }

    final hasChain = attestationChain != null && attestationChain.isNotEmpty;
    final hasIntegrity = playIntegrityToken != null && playIntegrityToken.isNotEmpty;
    final binding = await _deviceBindingFields(
      DeviceBindingMessages.signIn(deviceId: deviceId, idToken: idToken),
    );
    if (_isCloudBlockedBySecurity?.call() == true) {
      throw const ApiException(
        statusCode: 0,
        code: 'SECURITY_POLICY_BLOCKED',
        message: 'セキュリティ保護ポリシーによりクラウド通信を一時遮断しています。',
      );
    }
    final includeChain = hasChain && binding != null;
    final data = await _postJson(
      '/v1/auth/google',
      body: {
        'idToken': idToken,
        'deviceId': deviceId,
        ...?binding,
        if (attestationChallenge != null && (includeChain || hasIntegrity))
          'attestationChallenge': attestationChallenge,
        if (includeChain) 'attestationChain': attestationChain,
        if (hasIntegrity) 'playIntegrityToken': playIntegrityToken,
      },
    );
    return _sessionFrom(data, deviceId);
  }

  /// Rotates the refresh token. A session bound to the device key (TEPPEKI L17) is
  /// only refreshed with a valid signature from that key.
  Future<AuthSession> refreshSession({
    required String refreshToken,
    required String deviceId,
  }) async {
    final binding = await _deviceBindingFields(
      DeviceBindingMessages.refresh(deviceId: deviceId, refreshToken: refreshToken),
    );
    final data = await _postJson(
      '/v1/auth/refresh',
      body: {'refreshToken': refreshToken, 'deviceId': deviceId, ...?binding},
    );
    return _sessionFrom(data, deviceId);
  }

  AuthSession _sessionFrom(Map<String, dynamic> data, String deviceId) {
    final rawUser = data['user'];
    final accessToken = data['accessToken'];
    final accessExpiresAt = data['accessExpiresAt'];
    final refreshToken = data['refreshToken'];
    final refreshExpiresAt = data['refreshExpiresAt'];
    if (rawUser is! Map ||
        accessToken is! String ||
        accessToken.isEmpty ||
        accessExpiresAt is! num ||
        !accessExpiresAt.isFinite ||
        accessExpiresAt < 0 ||
        refreshToken is! String ||
        refreshToken.isEmpty ||
        refreshExpiresAt is! num ||
        !refreshExpiresAt.isFinite ||
        refreshExpiresAt < 0) {
      throw const ApiException(
        statusCode: 200,
        code: 'INVALID_RESPONSE',
        message: '認証応答の形式が不正です。',
      );
    }
    try {
      final userMap = rawUser.map((k, v) => MapEntry(k.toString(), v));
      return AuthSession(
        user: AuthUser.fromJson(userMap),
        deviceId: deviceId,
        accessToken: accessToken,
        accessExpiresAtMs: accessExpiresAt.toInt(),
        refreshToken: refreshToken,
        refreshExpiresAtMs: refreshExpiresAt.toInt(),
        reauthRequired: false,
        deviceBound: data['deviceBound'] == true,
      );
    } catch (_) {
      throw const ApiException(
        statusCode: 200,
        code: 'INVALID_RESPONSE',
        message: '認証応答のユーザー情報が不正です。',
      );
    }
  }

  /// `devicePublicKey` + `deviceProof` (a signature over [message]), or null when
  /// the device key cannot sign. The server decides what an absent proof means.
  Future<Map<String, String>?> _deviceBindingFields(String message) async {
    final publicKeyOf = _deviceBindingPublicKey;
    final sign = _signDeviceProof;
    if (publicKeyOf == null || sign == null || !isConfigured) return null;
    // The request will be refused anyway: do not touch the key store for it
    if (_isCloudBlockedBySecurity?.call() == true) return null;
    try {
      final publicKey = await publicKeyOf().timeout(const Duration(seconds: 10));
      if (publicKey == null || publicKey.isEmpty) return null;
      // One retry: the key store can be briefly busy right after boot.
      var proof = await sign(message).timeout(const Duration(seconds: 10));
      if (proof == null || proof.isEmpty) {
        await Future<void>.delayed(const Duration(milliseconds: 300));
        proof = await sign(message).timeout(const Duration(seconds: 10));
      }
      if (proof == null || proof.isEmpty) return null;
      return {'devicePublicKey': publicKey, 'deviceProof': proof};
    } catch (_) {
      return null;
    }
  }

  Future<void> logout({
    required String accessToken,
    required String deviceId,
    String? refreshToken,
  }) async {
    await _postJson(
      '/v1/auth/logout',
      accessToken: accessToken,
      body: {'deviceId': deviceId, 'refreshToken': ?refreshToken},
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

  static String _accessTokenHash(String accessToken) {
    final digest = crypto.sha256.convert(utf8.encode(accessToken)).bytes;
    return base64Url.encode(digest).replaceAll('=', '');
  }

  static String _canonicalHtu(Uri uri) => Uri(
        scheme: uri.scheme,
        host: uri.host,
        port: uri.hasPort ? uri.port : null,
        path: uri.path,
      ).toString();

  Future<Map<String, dynamic>> _postJson(
    String path, {
    required Map<String, dynamic> body,
    String? accessToken,
    bool attachDpop = true,
  }) async {
    if (!isConfigured) {
      throw const ApiException(
        statusCode: 0,
        code: 'BACKEND_NOT_CONFIGURED',
        message: 'DAYTOOL_API_BASE_URL が未設定です。',
      );
    }

    if (_isCloudBlockedBySecurity?.call() == true) {
      throw const ApiException(
        statusCode: 0,
        code: 'SECURITY_POLICY_BLOCKED',
        message: 'セキュリティ保護ポリシーによりクラウド通信を一時遮断しています。',
      );
    }

    final targetUri = _uri(path);

    String? dpopProof;
    if (attachDpop && _signDpopProof != null) {
      try {
        dpopProof = await _signDpopProof(
          htm: 'POST',
          htu: _canonicalHtu(targetUri),
          ath: accessToken != null ? _accessTokenHash(accessToken) : null,
        ).timeout(const Duration(seconds: 10));
      } catch (_) {
        dpopProof = null;
      }
    }

    if (_isCloudBlockedBySecurity?.call() == true) {
      throw const ApiException(
        statusCode: 0,
        code: 'SECURITY_POLICY_BLOCKED',
        message: 'セキュリティ保護ポリシーによりクラウド通信を一時遮断しています。',
      );
    }

    final authHeader = accessToken == null
        ? null
        : (dpopProof != null && dpopProof.isNotEmpty
            ? 'DPoP $accessToken'
            : 'Bearer $accessToken');

    final deadline = Stopwatch()..start();
    int statusCode;
    Uint8List responseBytes;
    try {
      final integrity = _clientIntegrityHeader?.call();
      final request = http.Request('POST', targetUri)
        ..followRedirects = false
        ..maxRedirects = 0
        ..headers.addAll({
          'content-type': 'application/json; charset=utf-8',
          'x-daytool-timestamp': DateTime.now().millisecondsSinceEpoch
              .toString(),
          'x-daytool-nonce': _uuid.v4(),
          'x-daytool-client-integrity': ?integrity,
          if (dpopProof != null && dpopProof.isNotEmpty) 'dpop': dpopProof,
          'authorization': ?authHeader,
        })
        ..bodyBytes = utf8.encode(jsonEncode(body));
      final streamed = await _http.send(request).timeout(_requestTimeout);
      statusCode = streamed.statusCode;

      void abortResponseStream() {
        final sub = streamed.stream.listen((_) {}, onError: (_) {});
        unawaited(sub.cancel().catchError((_) {}));
      }

      if (streamed.isRedirect || (statusCode >= 300 && statusCode < 400)) {
        abortResponseStream();
        throw ApiException(
          statusCode: statusCode,
          code: 'REDIRECT_BLOCKED',
          message: 'リダイレクト応答はセキュリティポリシーにより遮断されました。',
        );
      }

      // The server limits sign-in attempts per IP (Secua Z1); Cloudflare itself can also
      // answer 429 without a JSON body. Either way: a temporary, explained refusal.
      if (statusCode == 429) {
        abortResponseStream();
        throw const ApiException(
          statusCode: 429,
          code: 'RATE_LIMITED',
          message: '短時間にアクセスが集中したため、一時的に制限しています。1 分ほど待ってからもう一度お試しください。',
        );
      }

      final declaredLen = streamed.contentLength;
      if (declaredLen != null && declaredLen > maxResponseBytes) {
        abortResponseStream();
        throw ApiException(
          statusCode: statusCode,
          code: 'RESPONSE_TOO_LARGE',
          message: 'サーバ応答サイズが上限を超えました。',
        );
      }

      final remaining = _requestTimeout - deadline.elapsed;
      if (remaining <= Duration.zero) {
        abortResponseStream();
        throw TimeoutException('HTTP response timed out');
      }

      responseBytes = await _readStreamBounded(
        streamed.stream,
        statusCode: statusCode,
        maxBytes: maxResponseBytes,
        timeout: remaining,
      );
    } on ApiException {
      rethrow;
    } on SocketException catch (e) {
      throw ApiException(
        statusCode: 0,
        code: 'NETWORK_OFFLINE',
        message: 'ネットワーク未接続: ${e.message}',
      );
    } on TimeoutException {
      throw const ApiException(
        statusCode: 0,
        code: 'NETWORK_TIMEOUT',
        message: 'サーバの応答がタイムアウトしました。',
      );
    } on TlsException catch (e) {
      throw ApiException(
        statusCode: 0,
        code: 'TLS_ERROR',
        message: 'TLS 接続に失敗しました: ${e.message}',
      );
    } on http.ClientException catch (e) {
      throw ApiException(
        statusCode: 0,
        code: 'NETWORK_ERROR',
        message: e.message,
      );
    } on IOException catch (e) {
      throw ApiException(
        statusCode: 0,
        code: 'NETWORK_ERROR',
        message: e.toString(),
      );
    }

    if (statusCode == 204 && responseBytes.isEmpty) {
      return const <String, dynamic>{};
    }

    Map<String, dynamic> decoded;
    try {
      // Always decode as UTF-8 (http falls back to latin1 when charset is missing).
      final parsed = jsonDecode(utf8.decode(responseBytes));
      if (parsed is! Map<String, dynamic>) {
        throw const FormatException('Expected JSON object');
      }
      decoded = parsed;
    } catch (_) {
      throw ApiException(
        statusCode: statusCode,
        code: 'INVALID_RESPONSE',
        message: 'サーバ応答の解析に失敗しました (HTTP $statusCode)',
      );
    }

    if (statusCode < 200 || statusCode >= 300) {
      final rawErr = decoded['error'];
      String code = 'HTTP_$statusCode';
      String message = 'サーバエラー ($statusCode)';
      if (rawErr is Map) {
        final rawCode = rawErr['code'];
        final rawMsg = rawErr['message'];
        if (rawCode is String && rawCode.isNotEmpty) code = rawCode;
        if (rawMsg is String && rawMsg.isNotEmpty) message = rawMsg;
      } else if (rawErr is String && rawErr.isNotEmpty) {
        message = rawErr;
      }
      throw ApiException(
        statusCode: statusCode,
        code: code,
        message: message,
      );
    }

    return decoded;
  }

  static Future<Uint8List> _readStreamBounded(
    http.ByteStream stream, {
    required int statusCode,
    required int maxBytes,
    required Duration timeout,
  }) {
    final completer = Completer<Uint8List>();
    final builder = BytesBuilder(copy: false);
    var total = 0;
    StreamSubscription<List<int>>? sub;
    Timer? timer;

    void finishError(Object error, StackTrace st) {
      if (completer.isCompleted) return;
      timer?.cancel();
      final activeSub = sub;
      sub = null;
      if (activeSub != null) {
        unawaited(activeSub.cancel().catchError((_) {}));
      }
      completer.completeError(error, st);
    }

    timer = Timer(timeout, () {
      finishError(
        TimeoutException('HTTP response body timed out'),
        StackTrace.current,
      );
    });

    sub = stream.listen(
      (chunk) {
        if (completer.isCompleted) return;
        total += chunk.length;
        if (total > maxBytes) {
          finishError(
            ApiException(
              statusCode: statusCode,
              code: 'RESPONSE_TOO_LARGE',
              message: 'サーバ応答サイズが上限を超えました。',
            ),
            StackTrace.current,
          );
          return;
        }
        builder.add(chunk);
      },
      onError: finishError,
      onDone: () {
        if (completer.isCompleted) return;
        timer?.cancel();
        sub = null;
        completer.complete(builder.takeBytes());
      },
      cancelOnError: true,
    );

    return completer.future;
  }

  void dispose() {
    _http.close();
  }
}

/// Matches a peer certificate against configured pins. Each pin is the SHA-256 of
/// either the certificate DER or its SubjectPublicKeyInfo (SPKI), written as hex
/// (64 chars) or as `sha256/<base64>`. SPKI pins survive certificate renewals that
/// keep the same key; DER pins break on every renewal.
class TlsPinVerifier {
  const TlsPinVerifier._();

  static bool matches(X509Certificate? cert, Set<String> pins) {
    if (cert == null || pins.isEmpty) return false;
    final der = cert.der;
    if (der.isEmpty) return false;
    final candidates = <String>{
      ..._encodings(crypto.sha256.convert(der).bytes),
    };
    final spki = extractSpki(der);
    if (spki != null) {
      candidates.addAll(_encodings(crypto.sha256.convert(spki).bytes));
    }
    return pins.any((p) => candidates.contains(normalizePin(p)));
  }

  static Set<String> _encodings(List<int> digest) {
    final hex = digest.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    return {hex, 'sha256/${base64.encode(digest)}'};
  }

  static String normalizePin(String pin) {
    final trimmed = pin.trim();
    if (trimmed.length >= 7 && trimmed.substring(0, 7).toLowerCase() == 'sha256/') {
      return 'sha256/${trimmed.substring(7).replaceAll(' ', '')}';
    }
    return trimmed.replaceAll(':', '').replaceAll(' ', '').toLowerCase();
  }

  /// Extracts the DER-encoded SubjectPublicKeyInfo from an X.509 certificate.
  /// Returns null when the structure cannot be parsed.
  static Uint8List? extractSpki(Uint8List der) {
    try {
      final cert = _readTlv(der, 0, der.length); // Certificate SEQUENCE
      if (cert.tag != 0x30 || cert.end != der.length) return null;
      final tbs = _readTlv(der, cert.valueStart, cert.end); // TBSCertificate SEQUENCE
      if (tbs.tag != 0x30 || tbs.valueStart >= tbs.end) return null;
      var offset = tbs.valueStart;
      var index = 0;
      // Optional [0] EXPLICIT version
      final first = _readTlv(der, offset, tbs.end);
      if (first.tag == 0xA0) {
        offset = first.end;
      }
      // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
      while (offset < tbs.end) {
        final element = _readTlv(der, offset, tbs.end);
        if (index == 5) {
          if (element.tag != 0x30) return null;
          return Uint8List.sublistView(der, offset, element.end);
        }
        offset = element.end;
        index++;
      }
      return null;
    } catch (_) {
      return null;
    }
  }

  static ({int tag, int valueStart, int end}) _readTlv(
    Uint8List der,
    int offset,
    int limit,
  ) {
    if (offset < 0 || limit > der.length || offset + 2 > limit) {
      throw const FormatException('truncated');
    }
    final tag = der[offset];
    if ((tag & 0x1F) == 0x1F) {
      throw const FormatException('unsupported multi-byte tag');
    }
    var pos = offset + 1;
    var length = der[pos++];
    if (length & 0x80 != 0) {
      final numBytes = length & 0x7F;
      if (numBytes == 0 || numBytes > 4 || pos + numBytes > limit) {
        throw const FormatException('bad length');
      }
      // Reject non-canonical DER long-form leading zero bytes.
      if (der[pos] == 0) {
        throw const FormatException('non-canonical length');
      }
      length = 0;
      for (var i = 0; i < numBytes; i++) {
        length = (length << 8) | der[pos++];
      }
      if (length < 128) {
        throw const FormatException('non-canonical short length');
      }
    }
    final end = pos + length;
    if (length < 0 || end > limit) throw const FormatException('truncated');
    return (tag: tag, valueStart: pos, end: end);
  }
}
