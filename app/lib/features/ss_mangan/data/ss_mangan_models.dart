import 'package:flutter/foundation.dart';

/// Q20:A — Free, ToS-compliant interactive privacy search web presets (no HTML scraping).
enum SsManganWebPreset {
  startpage('startpage', 'Startpage（Google匿名仲介）', 'https://www.startpage.com/'),
  ddgLite('ddg_lite', 'DuckDuckGo Lite（軽量非追跡）', 'https://lite.duckduckgo.com/lite/'),
  braveWeb('brave_web', 'Brave Search Web（独立インデックス）', 'https://search.brave.com/');

  const SsManganWebPreset(this.id, this.labelJa, this.baseUrl);
  final String id;
  final String labelJa;
  final String baseUrl;

  static SsManganWebPreset fromId(String? id) =>
      values.firstWhere((e) => e.id == id, orElse: () => SsManganWebPreset.startpage);
}

/// Q3:A — Encrypted DNS (ODoH / DoH) presets (OS UDP:53 prohibited).
enum SsManganDohPreset {
  cloudflareOdoh('cloudflare_odoh', 'Cloudflare ODoH / DoH（1.1.1.1）'),
  quad9Doh('quad9_doh', 'Quad9 DoH（マルウェア遮断）'),
  mullvadDoh('mullvad_doh', 'Mullvad DoH（広告・トラッカー遮断）');

  const SsManganDohPreset(this.id, this.labelJa);
  final String id;
  final String labelJa;

  static SsManganDohPreset fromId(String? id) =>
      values.firstWhere((e) => e.id == id, orElse: () => SsManganDohPreset.cloudflareOdoh);
}

/// Q21:A — External anonymous egress proxy types (e.g., Orbot SOCKS5 or HTTP proxy).
enum SsManganProxyType {
  none('none', 'なし（システム VPN を使用）'),
  socks5('socks5_proxy', 'SOCKS5 プロキシ（例: Orbot 127.0.0.1:9050）'),
  http('http_proxy', 'HTTP プロキシ（CONNECT）');

  const SsManganProxyType(this.id, this.labelJa);
  final String id;
  final String labelJa;

  static SsManganProxyType fromId(String? id) =>
      values.firstWhere((e) => e.id == id, orElse: () => SsManganProxyType.none);
}

int _ssmNonNegInt(Object? raw, [int fallback = 0]) {
  if (raw is int) return raw < 0 ? fallback : raw;
  if (raw is double) {
    if (!raw.isFinite || raw < 0) return fallback;
    return raw.toInt();
  }
  return fallback;
}

String _ssmStr(Object? raw, [String fallback = '']) => raw is String ? raw : fallback;

@immutable
class SsManganConfig {
  const SsManganConfig({
    this.webSearchPreset = SsManganWebPreset.startpage,
    this.dohResolver = SsManganDohPreset.cloudflareOdoh,
    this.hasBraveByok = false,
    this.braveApiKeyMasked = '',
    this.customSearxngUrl = '',
    this.externalProxyType = SsManganProxyType.none,
    this.externalProxyHost = '',
    this.externalProxyPort = 0,
    this.hasExternalProxy = false,
    this.airlockDefaultEnabled = true,
    this.fingerprintObserverEnabled = true,
    this.uBlacklistRules = '',
  });

  final SsManganWebPreset webSearchPreset;
  final SsManganDohPreset dohResolver;
  final bool hasBraveByok;
  final String braveApiKeyMasked;
  final String customSearxngUrl;
  final SsManganProxyType externalProxyType;
  final String externalProxyHost;
  final int externalProxyPort;
  final bool hasExternalProxy;
  final bool airlockDefaultEnabled;
  final bool fingerprintObserverEnabled;
  final String uBlacklistRules;

  bool get hasJsonMetaSearchSource => hasBraveByok || customSearxngUrl.trim().isNotEmpty;

  factory SsManganConfig.fromMap(Map<String, dynamic> map) {
    return SsManganConfig(
      webSearchPreset: SsManganWebPreset.fromId(_ssmStr(map['webSearchPresetId'])),
      dohResolver: SsManganDohPreset.fromId(_ssmStr(map['dohResolverId'])),
      hasBraveByok: map['hasBraveByok'] == true,
      braveApiKeyMasked: _ssmStr(map['braveApiKeyMasked']),
      customSearxngUrl: _ssmStr(map['customSearxngUrl']),
      externalProxyType: SsManganProxyType.fromId(_ssmStr(map['externalProxyType'])),
      externalProxyHost: _ssmStr(map['externalProxyHost']),
      externalProxyPort: _ssmNonNegInt(map['externalProxyPort'], 0).clamp(0, 65535),
      hasExternalProxy: map['hasExternalProxy'] == true,
      airlockDefaultEnabled: map['airlockDefaultEnabled'] != false,
      fingerprintObserverEnabled: map['fingerprintObserverEnabled'] != false,
      uBlacklistRules: _ssmStr(map['uBlacklistRules']),
    );
  }

  static final RegExp _hostnameLabelRe = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
  static final RegExp _numericLikeRe = RegExp(r'^(0x[0-9a-f]+|[0-9]+)$');
  static final RegExp _ctrlOrSpaceRe = RegExp(r'[\s\x00-\x1F\x7F]');

  static bool _isBlockedIpv4Octets(int a, int b, int c, int d) {
    if (a == 0) return true; // 0.0.0.0/8
    if (a == 10) return true; // 10.0.0.0/8
    if (a == 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
    if (a == 127) return true; // 127.0.0.0/8 (loopback)
    if (a == 169 && b == 254) return true; // 169.254.0.0/16 (link-local)
    if (a == 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
    if (a == 192 && b == 0 && c == 0) return true; // 192.0.0.0/24
    if (a == 192 && b == 0 && c == 2) return true; // 192.0.2.0/24
    if (a == 192 && b == 168) return true; // 192.168.0.0/16 (RFC1918)
    if (a == 198 && (b == 18 || b == 19)) return true; // 198.18.0.0/15
    if (a == 198 && b == 51 && c == 100) return true; // 198.51.100.0/24
    if (a == 203 && b == 0 && c == 113) return true; // 203.0.113.0/24
    if (a >= 224) return true; // multicast / reserved / broadcast
    return false;
  }

  static bool _isBlockedHost(String rawHost) {
    final host = rawHost.toLowerCase();
    if (host.isEmpty || host.startsWith('.') || host.endsWith('.') || host.contains('..')) {
      return true;
    }

    // IPv6 literal (Uri.host may keep or strip brackets depending on platform/Dart version)
    final unbracketed = (host.startsWith('[') && host.endsWith(']'))
        ? host.substring(1, host.length - 1)
        : host;
    if (unbracketed.contains(':')) {
      try {
        final bytes = Uri.parseIPv6Address(unbracketed);
        final allZero = bytes.every((b) => b == 0);
        if (allZero) return true; // ::
        final isLoopback = bytes.take(15).every((b) => b == 0) && bytes[15] == 1;
        if (isLoopback) return true; // ::1
        if ((bytes[0] & 0xfe) == 0xfc) return true; // fc00::/7 ULA
        if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) return true; // fe80::/10 link-local
        if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0xc0) return true; // fec0::/10 site-local
        if (bytes[0] == 0xff) return true; // ff00::/8 multicast
        // Discard-only 0100::/64
        if (bytes[0] == 0x01 && bytes[1] == 0x00 && bytes.sublist(2, 8).every((b) => b == 0)) {
          return true;
        }
        // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
        if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xff && bytes[3] == 0x9b) {
          if (bytes.sublist(4, 12).every((b) => b == 0)) return true;
          if (bytes[4] == 0x00 && bytes[5] == 0x01) return true;
        }
        // 6to4 2002::/16 (can embed private IPv4 in bytes[2..5])
        if (bytes[0] == 0x20 && bytes[1] == 0x02) return true;
        // Teredo 2001:0000::/32 and Documentation 2001:db8::/32
        if (bytes[0] == 0x20 && bytes[1] == 0x01) {
          if (bytes[2] == 0x00 && bytes[3] == 0x00) return true;
          if (bytes[2] == 0x0d && bytes[3] == 0xb8) return true;
        }
        // IPv4-mapped ::ffff:a.b.c.d
        final isV4Mapped =
            bytes.take(10).every((b) => b == 0) && bytes[10] == 0xff && bytes[11] == 0xff;
        if (isV4Mapped) {
          return _isBlockedIpv4Octets(bytes[12], bytes[13], bytes[14], bytes[15]);
        }
        // IPv4-compatible ::a.b.c.d
        if (bytes.take(12).every((b) => b == 0)) return true;
        return false;
      } catch (_) {
        return true; // malformed IPv6 -> fail closed
      }
    }

    if (!host.contains('.')) return true;
    if (host == 'localhost' ||
        host.endsWith('.localhost') ||
        host.endsWith('.local') ||
        host.endsWith('.internal') ||
        host.endsWith('.home.arpa')) {
      return true;
    }

    final parts = host.split('.');
    // Block numeric-only IPv4 forms (including octal/hex/shortened IPv4 literals)
    final allNumericLike = parts.every(_numericLikeRe.hasMatch);
    if (allNumericLike) {
      if (parts.length != 4) return true;
      final octets = <int>[];
      for (final p in parts) {
        if (p.length > 1 && p.startsWith('0')) return true; // reject octal/hex ambiguity
        final v = int.tryParse(p);
        if (v == null || v < 0 || v > 255) return true;
        octets.add(v);
      }
      return _isBlockedIpv4Octets(octets[0], octets[1], octets[2], octets[3]);
    }

    // Reject non-RFC1123 host labels (underscores, brackets, control chars, etc.)
    if (!parts.every(_hostnameLabelRe.hasMatch)) {
      return true;
    }
    return false;
  }

  /// Client-side validation mirroring Kotlin `SsManganGatePolicy.isValidCustomSearxngUrl`.
  static bool isValidCustomSearxngUrl(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return true;
    if (!trimmed.startsWith('https://') || trimmed.length > 512) return false;
    if (trimmed.contains('@') ||
        trimmed.contains('\\') ||
        _ctrlOrSpaceRe.hasMatch(trimmed)) {
      return false;
    }
    final uri = Uri.tryParse(trimmed);
    if (uri == null ||
        uri.scheme != 'https' ||
        !uri.hasAuthority ||
        uri.userInfo.isNotEmpty ||
        uri.hasQuery ||
        uri.hasFragment) {
      return false;
    }
    if (uri.hasPort && (uri.port < 1 || uri.port > 65535)) {
      return false;
    }
    return !_isBlockedHost(uri.host);
  }

  /// Client-side validation mirroring Kotlin `SsManganGatePolicy.isValidExternalProxy`.
  static bool isValidExternalProxy(SsManganProxyType type, String host, int port) {
    if (type == SsManganProxyType.none) return true;
    if (port < 1 || port > 65535) return false;
    final clean = host.trim();
    if (clean.isEmpty ||
        clean.length > 253 ||
        _ctrlOrSpaceRe.hasMatch(clean) ||
        clean.contains('://') ||
        clean.contains('/') ||
        clean.contains('\\') ||
        clean.contains('?') ||
        clean.contains('#') ||
        clean.contains('@')) {
      return false;
    }
    final lower = clean.toLowerCase();
    // Bracketed or bare IPv6 literal (e.g. ::1 or [::1])
    if (lower.startsWith('[') || lower.endsWith(']') || lower.contains(':')) {
      final isBracketed = lower.startsWith('[') && lower.endsWith(']');
      if ((lower.startsWith('[') || lower.endsWith(']')) && !isBracketed) {
        return false;
      }
      final candidate = isBracketed ? lower.substring(1, lower.length - 1) : lower;
      // Reject embedded host:port strings like "127.0.0.1:9050" or "proxy.local:8080"
      if (!candidate.contains(':')) return false;
      try {
        Uri.parseIPv6Address(candidate);
        return true;
      } catch (_) {
        return false;
      }
    }
    if (lower.startsWith('.') || lower.endsWith('.') || lower.contains('..')) {
      return false;
    }
    final parts = lower.split('.');
    final allNumericLike = parts.every(_numericLikeRe.hasMatch);
    if (allNumericLike) {
      if (parts.length != 4) return false;
      for (final p in parts) {
        if (p.length > 1 && p.startsWith('0')) return false;
        final v = int.tryParse(p);
        if (v == null || v < 0 || v > 255) return false;
      }
      return true;
    }
    return parts.every(_hostnameLabelRe.hasMatch);
  }
}

@immutable
class SsManganEnvironment {
  const SsManganEnvironment({
    required this.apiLevel,
    required this.minRequiredApi,
    required this.is64Bit,
    required this.trustTier,
    required this.platformSupported,
    required this.isolationVerified,
    required this.egressVerified,
    required this.vpnActive,
    required this.deviceLockSecure,
    required this.launchAllowed,
    required this.reasons,
    required this.isolationDetailJa,
    required this.config,
  });

  final int apiLevel;
  final int minRequiredApi;
  final bool is64Bit;
  final String trustTier;
  final bool platformSupported;
  final bool isolationVerified;
  final bool egressVerified;
  final bool vpnActive;
  final bool deviceLockSecure;
  final bool launchAllowed;
  final List<String> reasons;
  final String isolationDetailJa;
  final SsManganConfig config;

  factory SsManganEnvironment.fromMap(Map<String, dynamic> map) {
    final rawReasons = map['reasons'];
    final reasons = rawReasons is List
        ? rawReasons
            .where((e) => e != null)
            .map((e) => e.toString())
            .where((s) => s.isNotEmpty)
            .toList(growable: false)
        : const <String>[];
    final cfgRaw = map['config'];
    final config = cfgRaw is Map
        ? SsManganConfig.fromMap(<String, dynamic>{
            for (final entry in cfgRaw.entries)
              if (entry.key != null) entry.key.toString(): entry.value,
          })
        : const SsManganConfig();
    return SsManganEnvironment(
      apiLevel: _ssmNonNegInt(map['apiLevel'], 0),
      minRequiredApi: _ssmNonNegInt(map['minRequiredApi'], 36),
      is64Bit: map['is64Bit'] == true,
      trustTier: _ssmStr(map['trustTier'], 'tier_c'),
      platformSupported: map['platformSupported'] == true,
      isolationVerified: map['isolationVerified'] == true,
      egressVerified: map['egressVerified'] == true,
      vpnActive: map['vpnActive'] == true,
      deviceLockSecure: map['deviceLockSecure'] == true,
      launchAllowed: map['launchAllowed'] == true,
      reasons: reasons,
      isolationDetailJa: _ssmStr(map['isolationDetailJa']),
      config: config,
    );
  }
}

/// Q16:A — Strictly zero-PII diagnostic event (never contains queries, URLs, or IPs).
@immutable
class SsManganDiagEntry {
  const SsManganDiagEntry({
    required this.timestampMs,
    required this.code,
    required this.durationMs,
    required this.count,
  });

  final int timestampMs;
  final String code;
  final int durationMs;
  final int count;

  factory SsManganDiagEntry.fromMap(Map<String, dynamic> map) {
    return SsManganDiagEntry(
      timestampMs: _ssmNonNegInt(map['timestampMs'], 0),
      code: _ssmStr(map['code'], 'UNKNOWN'),
      durationMs: _ssmNonNegInt(map['latencyMs'] ?? map['durationMs'], 0),
      count: _ssmNonNegInt(map['metricValue'] ?? map['count'], 0),
    );
  }
}
