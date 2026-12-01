import 'package:daytool/features/ss_mangan/data/ss_mangan_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('SS Mangan policy & model parsing', () {
    test('validates SearXNG HTTPS URL and blocks cleartext / SSRF hosts', () {
      expect(SsManganConfig.isValidCustomSearxngUrl(''), isTrue);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://search.example.org'), isTrue);
      expect(SsManganConfig.isValidCustomSearxngUrl('http://search.example.org'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://127.0.0.1:8080'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://192.168.0.1'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://10.0.0.1'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://localhost'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://user@search.example.org'), isFalse);
    });

    test('validates external proxy type, host, and port', () {
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.none, '', 0), isTrue);
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, '127.0.0.1', 9050), isTrue);
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.http, '127.0.0.1', 8118), isTrue);
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, '', 9050), isFalse);
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, '127.0.0.1', 0), isFalse);
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, '127.0.0.1', 65536), isFalse);
    });

    test('parses environment map and zero-PII diagnostic entry accurately', () {
      final env = SsManganEnvironment.fromMap({
        'apiLevel': 36,
        'minRequiredApi': 36,
        'is64Bit': true,
        'trustTier': 'tier_b',
        'platformSupported': true,
        'isolationVerified': true,
        'egressVerified': true,
        'vpnActive': true,
        'deviceLockSecure': true,
        'launchAllowed': true,
        'reasons': <String>[],
        'isolationDetailJa': '隔離正常',
        'config': {
          'webSearchPresetId': 'ddg_lite',
          'dohResolverId': 'quad9_doh',
          'hasBraveByok': true,
          'braveApiKeyMasked': '••••••••1234',
          'customSearxngUrl': 'https://sx.example.org',
          'externalProxyType': 'socks5_proxy',
          'externalProxyHost': '127.0.0.1',
          'externalProxyPort': 9050,
          'hasExternalProxy': true,
          'airlockDefaultEnabled': true,
          'fingerprintObserverEnabled': true,
          'uBlacklistRules': '@*://docs.rs/*',
        },
      });
      expect(env.launchAllowed, isTrue);
      expect(env.config.webSearchPreset, SsManganWebPreset.ddgLite);
      expect(env.config.dohResolver, SsManganDohPreset.quad9Doh);
      expect(env.config.hasJsonMetaSearchSource, isTrue);
      expect(env.config.externalProxyType, SsManganProxyType.socks5);

      final diag = SsManganDiagEntry.fromMap({
        'timestampMs': 1733000000000,
        'code': 'AIRLOCK_RENDERED',
        'latencyMs': 42,
        'metricValue': 1024,
      });
      expect(diag.code, 'AIRLOCK_RENDERED');
      expect(diag.durationMs, 42);
      expect(diag.count, 1024);
    });

    test('falls back safely on unknown preset ids', () {
      expect(SsManganWebPreset.fromId('unknown'), SsManganWebPreset.startpage);
      expect(SsManganDohPreset.fromId('unknown'), SsManganDohPreset.cloudflareOdoh);
      expect(SsManganProxyType.fromId('unknown'), SsManganProxyType.none);
    });
  });
}
