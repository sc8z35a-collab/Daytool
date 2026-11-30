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
    return AuthUser(
      id: json['id'] as String,
      email: json['email'] as String,
      displayName: json['displayName'] as String?,
      avatarUrl: json['avatarUrl'] as String?,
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

  factory AuthSession.fromJson(Map<String, dynamic> json) {
    return AuthSession(
      user: AuthUser.fromJson(json['user'] as Map<String, dynamic>),
      deviceId: json['deviceId'] as String,
      accessToken: json['accessToken'] as String,
      accessExpiresAtMs: json['accessExpiresAtMs'] as int,
      refreshToken: json['refreshToken'] as String,
      refreshExpiresAtMs: json['refreshExpiresAtMs'] as int,
      reauthRequired: (json['reauthRequired'] as bool?) ?? false,
      deviceBound: (json['deviceBound'] as bool?) ?? false,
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
      return AuthSession.fromJson(jsonDecode(raw) as Map<String, dynamic>);
    } catch (_) {
      return null;
    }
  }
}
