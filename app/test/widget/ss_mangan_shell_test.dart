import 'package:daytool/core/security/security_controller.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/ss_mangan/data/ss_mangan_channel.dart';
import 'package:daytool/features/ss_mangan/data/ss_mangan_models.dart';
import 'package:daytool/features/ss_mangan/presentation/ss_mangan_shell_screen.dart';
import 'package:daytool/features/ss_mangan/state/ss_mangan_controller.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakeSafeSecurityController extends SecurityController {
  @override
  SecurityState build() => const SecurityState();
}

class _FakeSsManganChannel extends SsManganChannel {
  _FakeSsManganChannel({
    required this.env,
    this.diags = const [],
  });

  SsManganEnvironment env;
  List<SsManganDiagEntry> diags;
  bool enterCalled = false;
  bool leaveCalled = false;
  bool launchCalled = false;
  bool wipeCalled = false;
  bool saveCalled = false;

  @override
  Stream<Map<String, dynamic>> stateEvents() => const Stream.empty();

  @override
  Future<void> enterShell() async {
    enterCalled = true;
  }

  @override
  Future<void> leaveShell() async {
    leaveCalled = true;
  }

  @override
  Future<SsManganEnvironment> probeEnvironment({required String trustTier}) async => env;

  @override
  Future<List<SsManganDiagEntry>> getZeroPiiDiagnostics() async => diags;

  @override
  Future<void> launchSession({required String trustTier}) async {
    launchCalled = true;
  }

  @override
  Future<SsManganConfig> saveConfig({
    required SsManganWebPreset webSearchPreset,
    required SsManganDohPreset dohResolver,
    String? braveApiKey,
    bool clearBraveApiKey = false,
    required String customSearxngUrl,
    required SsManganProxyType externalProxyType,
    required String externalProxyHost,
    required int externalProxyPort,
    required bool airlockDefaultEnabled,
    required bool fingerprintObserverEnabled,
    required String uBlacklistRules,
  }) async {
    saveCalled = true;
    return env.config;
  }

  @override
  Future<void> wipeAllData() async {
    wipeCalled = true;
  }
}

const _readyApi36Env = SsManganEnvironment(
  apiLevel: 36,
  minRequiredApi: 36,
  is64Bit: true,
  trustTier: 'tier_b',
  platformSupported: true,
  isolationVerified: true,
  egressVerified: true,
  vpnActive: true,
  deviceLockSecure: true,
  launchAllowed: true,
  reasons: [],
  isolationDetailJa: 'SS Mangan 隔離構成正常（:ss_mangan + isolatedProcess）',
  config: SsManganConfig(uBlacklistRules: '@*://docs.rs/*'),
);

const _failClosedNoVpnEnv = SsManganEnvironment(
  apiLevel: 36,
  minRequiredApi: 36,
  is64Bit: true,
  trustTier: 'tier_b',
  platformSupported: true,
  isolationVerified: true,
  egressVerified: false,
  vpnActive: false,
  deviceLockSecure: true,
  launchAllowed: false,
  reasons: ['匿名出口（システム VPN または外部プロキシ）が未接続のため純フェイルクローズで通信を遮断します'],
  isolationDetailJa: 'SS Mangan 隔離構成正常',
  config: SsManganConfig(),
);

Widget _wrap(Widget child, _FakeSsManganChannel channel) {
  return ProviderScope(
    overrides: [
      securityControllerProvider.overrideWith(_FakeSafeSecurityController.new),
      ssManganChannelProvider.overrideWithValue(channel),
    ],
    child: MaterialApp(
      theme: DaytoolTheme.build(),
      home: child,
    ),
  );
}

void main() {
  testWidgets('allows biometric launch when API 36+ and VPN active', (tester) async {
    final channel = _FakeSsManganChannel(
      env: _readyApi36Env,
      diags: const [
        SsManganDiagEntry(
          timestampMs: 1,
          code: 'AIRLOCK_RENDERED',
          durationMs: 35,
          count: 1,
        ),
      ],
    );
    await tester.pumpWidget(_wrap(const SsManganShellScreen(), channel));
    await tester.pumpAndSettle();

    expect(channel.enterCalled, isTrue);
    expect(find.text('セキュリティー・シークレット・マンガン'), findsOneWidget);
    expect(find.text('システム VPN 接続中'), findsOneWidget);

    final launchBtn = find.byKey(const ValueKey('ss_mangan_launch_btn'));
    expect(launchBtn, findsOneWidget);
    await tester.tap(launchBtn);
    await tester.pumpAndSettle();
    expect(channel.launchCalled, isTrue);

    // Open zero-PII diagnostics sheet
    await tester.tap(find.byKey(const ValueKey('ss_mangan_diag_btn')));
    await tester.pumpAndSettle();
    expect(find.text('AIRLOCK_RENDERED'), findsOneWidget);
  });

  testWidgets('Q21:A pure fail-closed disables launch button without VPN/proxy', (tester) async {
    final channel = _FakeSsManganChannel(env: _failClosedNoVpnEnv);
    await tester.pumpWidget(_wrap(const SsManganShellScreen(), channel));
    await tester.pumpAndSettle();

    expect(find.text('匿名出口未接続（遮断）'), findsOneWidget);
    final btn = tester.widget<FilledButton>(find.byKey(const ValueKey('ss_mangan_launch_btn')));
    expect(btn.onPressed, isNull);
  });

  testWidgets('full wipe button requires confirmation and invokes channel wipeAllData', (tester) async {
    final channel = _FakeSsManganChannel(env: _readyApi36Env);
    await tester.pumpWidget(_wrap(const SsManganShellScreen(), channel));
    await tester.pumpAndSettle();

    final wipeBtn = find.byKey(const ValueKey('ss_mangan_wipe_btn'));
    await tester.scrollUntilVisible(
      wipeBtn,
      300,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(wipeBtn);
    await tester.pumpAndSettle();

    expect(find.text('SS Mangan を完全消去しますか？'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('ss_mangan_confirm_wipe_btn')));
    await tester.pumpAndSettle();
    expect(channel.wipeCalled, isTrue);
  });
}
