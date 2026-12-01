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
      webSearchPreset: SsManganWebPreset.fromId(map['webSearchPresetId']?.toString()),
      dohResolver: SsManganDohPreset.fromId(map['dohResolverId']?.toString()),
      hasBraveByok: map['hasBraveByok'] == true,
      braveApiKeyMasked: map['braveApiKeyMasked']?.toString() ?? '',
      customSearxngUrl: map['customSearxngUrl']?.toString() ?? '',
      externalProxyType: SsManganProxyType.fromId(map['externalProxyType']?.toString()),
      externalProxyHost: map['externalProxyHost']?.toString() ?? '',
      externalProxyPort: (map['externalProxyPort'] as num?)?.toInt() ?? 0,
      hasExternalProxy: map['hasExternalProxy'] == true,
      airlockDefaultEnabled: map['airlockDefaultEnabled'] != false,
      fingerprintObserverEnabled: map['fingerprintObserverEnabled'] != false,
      uBlacklistRules: map['uBlacklistRules']?.toString() ?? '',
    );
  }

  /// Client-side validation mirroring Kotlin `SsManganGatePolicy.isValidCustomSearxngUrl`.
  static bool isValidCustomSearxngUrl(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return true;
    if (!trimmed.startsWith('https://') || trimmed.length > 512) return false;
    if (trimmed.contains('@') || RegExp(r'[\s\x00-\x1F\x7F]').hasMatch(trimmed)) return false;
    final after = trimmed.substring('https://'.length);
    final hostPort = after.split('/').first;
    final host = hostPort.split(':').first.toLowerCase();
    if (host.isEmpty || !host.contains('.')) return false;
    if (host == 'localhost' ||
        host.endsWith('.local') ||
        host.startsWith('127.') ||
        host.startsWith('10.') ||
        host.startsWith('192.168.') ||
        host.startsWith('169.254.')) {
      return false;
    }
    return true;
  }

  /// Client-side validation mirroring Kotlin `SsManganGatePolicy.isValidExternalProxy`.
  static bool isValidExternalProxy(SsManganProxyType type, String host, int port) {
    if (type == SsManganProxyType.none) return true;
    final clean = host.trim();
    if (clean.isEmpty || clean.length > 253 || RegExp(r'[\s\x00-\x1F\x7F]').hasMatch(clean)) {
      return false;
    }
    return port >= 1 && port <= 65535;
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
        ? rawReasons.map((e) => e.toString()).toList(growable: false)
        : const <String>[];
    final cfgRaw = map['config'];
    final config = cfgRaw is Map
        ? SsManganConfig.fromMap(cfgRaw.cast<String, dynamic>())
        : const SsManganConfig();
    return SsManganEnvironment(
      apiLevel: (map['apiLevel'] as num?)?.toInt() ?? 0,
      minRequiredApi: (map['minRequiredApi'] as num?)?.toInt() ?? 36,
      is64Bit: map['is64Bit'] == true,
      trustTier: map['trustTier']?.toString() ?? 'tier_c',
      platformSupported: map['platformSupported'] == true,
      isolationVerified: map['isolationVerified'] == true,
      egressVerified: map['egressVerified'] == true,
      vpnActive: map['vpnActive'] == true,
      deviceLockSecure: map['deviceLockSecure'] == true,
      launchAllowed: map['launchAllowed'] == true,
      reasons: reasons,
      isolationDetailJa: map['isolationDetailJa']?.toString() ?? '',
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
      timestampMs: (map['timestampMs'] as num?)?.toInt() ?? 0,
      code: map['code']?.toString() ?? 'UNKNOWN',
      durationMs: ((map['latencyMs'] ?? map['durationMs']) as num?)?.toInt() ?? 0,
      count: ((map['metricValue'] ?? map['count']) as num?)?.toInt() ?? 0,
    );
  }
}
