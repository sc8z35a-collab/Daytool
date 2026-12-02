import 'dart:convert';

class AuthUser {
  const AuthUser({
    required this.id,
    required this.email,
    this.displayName,
    this.avatarUrl,
  });

  final String id;
  final String email;
  final String? displayName;
  final String? avatarUrl;

  factory AuthUser.fromJson(Map<String, dynamic> json) {
    final id = json['id'];
    final email = json['email'];
    if (id is! String || id.trim().isEmpty || email is! String || email.trim().isEmpty) {
      throw const FormatException('AuthUser requires non-empty id and email');
    }
    final displayName = json['displayName'];
    final avatarUrl = json['avatarUrl'];
    return AuthUser(
      id: id,
      email: email,
      displayName: displayName is String ? displayName : null,
      avatarUrl: avatarUrl is String ? avatarUrl : null,
    );
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'email': email,
        'displayName': displayName,
        'avatarUrl': avatarUrl,
      };
}

class AuthSession {
  const AuthSession({
    required this.user,
    required this.deviceId,
    required this.accessToken,
    required this.accessExpiresAtMs,
    required this.refreshToken,
    required this.refreshExpiresAtMs,
    this.reauthRequired = false,
    this.deviceBound = false,
  });

  final AuthUser user;
  final String deviceId;
  final String accessToken;
  final int accessExpiresAtMs;
  final String refreshToken;
  final int refreshExpiresAtMs;

  /// True when the server reported refresh token expiry/revocation upon online return.
  /// Local tool execution and log browsing MUST remain fully unlocked.
  final bool reauthRequired;

  /// TEPPEKI L15: the server tied this session to the device's hardware key, so every
  /// refresh must carry a signature only this phone can make.
  final bool deviceBound;

  bool get isAccessTokenLikelyExpired =>
      DateTime.now().millisecondsSinceEpoch >= accessExpiresAtMs - 60000;

  AuthSession copyWith({
    AuthUser? user,
    String? deviceId,
    String? accessToken,
    int? accessExpiresAtMs,
    String? refreshToken,
    int? refreshExpiresAtMs,
    bool? reauthRequired,
    bool? deviceBound,
  }) {
    return AuthSession(
      user: user ?? this.user,
      deviceId: deviceId ?? this.deviceId,
      accessToken: accessToken ?? this.accessToken,
      accessExpiresAtMs: accessExpiresAtMs ?? this.accessExpiresAtMs,
      refreshToken: refreshToken ?? this.refreshToken,
      refreshExpiresAtMs: refreshExpiresAtMs ?? this.refreshExpiresAtMs,
      reauthRequired: reauthRequired ?? this.reauthRequired,
      deviceBound: deviceBound ?? this.deviceBound,
    );
  }

  static int _requireFiniteNonNegativeInt(Object? raw, String field) {
    if (raw is int && raw >= 0) return raw;
    if (raw is double && raw.isFinite && raw >= 0) return raw.toInt();
    throw FormatException('AuthSession invalid $field');
  }

  factory AuthSession.fromJson(Map<String, dynamic> json) {
    final rawUser = json['user'];
    if (rawUser is! Map) {
      throw const FormatException('AuthSession missing user map');
    }
    final userMap = rawUser.map((k, v) => MapEntry(k.toString(), v));
    final deviceId = json['deviceId'];
    final accessToken = json['accessToken'];
    final refreshToken = json['refreshToken'];
    if (deviceId is! String ||
        deviceId.trim().isEmpty ||
        accessToken is! String ||
        accessToken.isEmpty ||
        refreshToken is! String ||
        refreshToken.isEmpty) {
      throw const FormatException('AuthSession requires non-empty credentials');
    }
    return AuthSession(
      user: AuthUser.fromJson(userMap),
      deviceId: deviceId,
      accessToken: accessToken,
      accessExpiresAtMs:
          _requireFiniteNonNegativeInt(json['accessExpiresAtMs'], 'accessExpiresAtMs'),
      refreshToken: refreshToken,
      refreshExpiresAtMs:
          _requireFiniteNonNegativeInt(json['refreshExpiresAtMs'], 'refreshExpiresAtMs'),
      reauthRequired: json['reauthRequired'] == true,
      deviceBound: json['deviceBound'] == true,
    );
  }

  Map<String, dynamic> toJson() => {
        'user': user.toJson(),
        'deviceId': deviceId,
        'accessToken': accessToken,
        'accessExpiresAtMs': accessExpiresAtMs,
        'refreshToken': refreshToken,
        'refreshExpiresAtMs': refreshExpiresAtMs,
        'reauthRequired': reauthRequired,
        'deviceBound': deviceBound,
      };

  String encode() => jsonEncode(toJson());

  static AuthSession? tryDecode(String? raw) {
    if (raw == null || raw.isEmpty) return null;
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! Map) return null;
      return AuthSession.fromJson(decoded.map((k, v) => MapEntry(k.toString(), v)));
    } catch (_) {
      return null;
    }
  }
}
