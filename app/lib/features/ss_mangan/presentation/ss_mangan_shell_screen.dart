import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/theme/daytool_theme.dart';
import '../data/ss_mangan_channel.dart';
import '../data/ss_mangan_models.dart';
import '../state/ss_mangan_controller.dart';

/// Main setup & launch shell for **SS Mangan** (セキュリティー・シークレット・マンガン).
///
/// Runs inside DAYTOOL's main process (where `WebView.disableWebView()` stays active to
/// protect Secua Z2 L6) and manages fail-closed egress readiness, hardware-encrypted
/// BYOK/proxy/uBlacklist preferences, zero-PII diagnostics, full crypto-shred wipe, and
/// biometric-gated launch of the isolated `:ss_mangan` ephemeral search & WebView process.
class SsManganShellScreen extends ConsumerStatefulWidget {
  const SsManganShellScreen({super.key});

  static const routeName = '/ss_mangan';

  @override
  ConsumerState<SsManganShellScreen> createState() => _SsManganShellScreenState();
}

class _SsManganShellScreenState extends ConsumerState<SsManganShellScreen> {
  late final SsManganChannel _channel;
  final TextEditingController _braveKeyCtrl = TextEditingController();
  final TextEditingController _searxngCtrl = TextEditingController();
  final TextEditingController _proxyHostCtrl = TextEditingController();
  final TextEditingController _proxyPortCtrl = TextEditingController();
  final TextEditingController _uBlacklistCtrl = TextEditingController();

  SsManganWebPreset _webPreset = SsManganWebPreset.startpage;
  SsManganDohPreset _dohPreset = SsManganDohPreset.cloudflareOdoh;
  SsManganProxyType _proxyType = SsManganProxyType.none;
  bool _airlockEnabled = true;
  bool _fpObserverEnabled = true;
  bool _clearBraveKeyRequested = false;
  bool _formHydrated = false;
  bool _dialogOpen = false;

  @override
  void initState() {
    super.initState();
    _channel = ref.read(ssManganChannelProvider);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || _formHydrated) return;
      final env = ref.read(ssManganControllerProvider).env;
      if (env != null) {
        setState(() => _hydrateFromConfig(env.config));
      }
    });
  }

  @override
  void dispose() {
    _braveKeyCtrl.clear();
    _braveKeyCtrl.dispose();
    _searxngCtrl.clear();
    _searxngCtrl.dispose();
    _proxyHostCtrl.clear();
    _proxyHostCtrl.dispose();
    _proxyPortCtrl.clear();
    _proxyPortCtrl.dispose();
    _uBlacklistCtrl.clear();
    _uBlacklistCtrl.dispose();
    unawaited(_channel.leaveShell().catchError((_) {}));
    super.dispose();
  }

  void _hydrateFromConfig(SsManganConfig cfg) {
    _webPreset = cfg.webSearchPreset;
    _dohPreset = cfg.dohResolver;
    _proxyType = cfg.externalProxyType;
    _searxngCtrl.text = cfg.customSearxngUrl;
    _proxyHostCtrl.text = cfg.externalProxyHost;
    _proxyPortCtrl.text = cfg.externalProxyPort > 0 ? cfg.externalProxyPort.toString() : '';
    _airlockEnabled = cfg.airlockDefaultEnabled;
    _fpObserverEnabled = cfg.fingerprintObserverEnabled;
    _uBlacklistCtrl.text = cfg.uBlacklistRules;
    _clearBraveKeyRequested = false;
    _formHydrated = true;
  }

  Future<void> _saveCurrentConfig() async {
    if (ref.read(ssManganControllerProvider).busy) return;
    final parsedPort = int.tryParse(_proxyPortCtrl.text.trim());
    final effectivePort = _proxyType == SsManganProxyType.none ? 0 : (parsedPort ?? -1);
    final ok = await ref.read(ssManganControllerProvider.notifier).saveConfig(
          webSearchPreset: _webPreset,
          dohResolver: _dohPreset,
          braveApiKey: _braveKeyCtrl.text,
          clearBraveApiKey: _clearBraveKeyRequested,
          customSearxngUrl: _searxngCtrl.text,
          externalProxyType: _proxyType,
          externalProxyHost: _proxyHostCtrl.text,
          externalProxyPort: effectivePort,
          airlockDefaultEnabled: _airlockEnabled,
          fingerprintObserverEnabled: _fpObserverEnabled,
          uBlacklistRules: _uBlacklistCtrl.text,
        );
    if (ok && mounted) {
      _braveKeyCtrl.clear();
      final updatedEnv = ref.read(ssManganControllerProvider).env;
      setState(() {
        _clearBraveKeyRequested = false;
        if (updatedEnv != null) {
          _hydrateFromConfig(updatedEnv.config);
        }
      });
    }
  }

  Future<void> _confirmWipeAll() async {
    if (_dialogOpen) return;
    _dialogOpen = true;
    bool? confirmed;
    try {
      confirmed = await showDialog<bool>(
        context: context,
        builder: (dlgCtx) => AlertDialog(
          scrollable: true,
          title: const Text(
            'SS Mangan を完全消去しますか？',
            style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
          ),
          content: const Text(
            '稼働中の :ss_mangan セッションを強制終了し、ハードウェア鍵・BYOK API キー・外部プロキシ設定・'
            'uBlacklist ルール・app_webview_ss_mangan ディレクトリをすべて消去します。',
            style: TextStyle(fontSize: 12.5, height: 1.5),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(dlgCtx).pop(false),
              child: const Text('キャンセル'),
            ),
            FilledButton(
              key: const ValueKey('ss_mangan_confirm_wipe_btn'),
              style: FilledButton.styleFrom(backgroundColor: DaytoolColors.danger),
              onPressed: () => Navigator.of(dlgCtx).pop(true),
              child: const Text('完全消去'),
            ),
          ],
        ),
      );
    } finally {
      _dialogOpen = false;
    }
    if (confirmed == true && mounted) {
      final wiped = await ref.read(ssManganControllerProvider.notifier).wipeAllData();
      if (!mounted || !wiped) return;
      _braveKeyCtrl.clear();
      _searxngCtrl.clear();
      _proxyHostCtrl.clear();
      _proxyPortCtrl.clear();
      _uBlacklistCtrl.clear();
      final env = ref.read(ssManganControllerProvider).env;
      setState(() {
        _clearBraveKeyRequested = false;
        if (env != null) {
          _hydrateFromConfig(env.config);
        } else {
          _formHydrated = false;
        }
      });
    }
  }

  Future<void> _showDiagnosticsSheet() async {
    if (_dialogOpen) return;
    _dialogOpen = true;
    try {
      await showModalBottomSheet<void>(
        context: context,
        isScrollControlled: true,
        backgroundColor: DaytoolColors.background,
        shape: const RoundedRectangleBorder(
          borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
        ),
        builder: (sheetCtx) {
          return SafeArea(
            child: Padding(
              padding: const EdgeInsets.fromLTRB(16, 14, 16, 20),
              child: Consumer(
                builder: (context, sheetRef, _) {
                  final entries = sheetRef.watch(
                    ssManganControllerProvider.select((s) => s.diagnostics),
                  );
                  return Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      const Text(
                        'ゼロ PII メモリ内診断（最大 256 件・再起動で消滅）',
                        style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 6),
                      const Text(
                        '検索語・URL・IP・ドメイン・ヘッダは一切記録せず、イベント種別・所要時間・件数のみ保持します。',
                        style: TextStyle(fontSize: 11.5, color: DaytoolColors.inkMuted),
                      ),
                      const SizedBox(height: 12),
                      ConstrainedBox(
                        constraints: const BoxConstraints(maxHeight: 320),
                        child: entries.isEmpty
                            ? const Center(
                                child: Padding(
                                  padding: EdgeInsets.all(24),
                                  child: Text(
                                    '記録されたイベントはありません',
                                    style: TextStyle(fontSize: 12, color: DaytoolColors.inkMuted),
                                  ),
                                ),
                              )
                            : ListView.separated(
                                shrinkWrap: true,
                                itemCount: entries.length,
                                separatorBuilder: (_, _) =>
                                    const Divider(height: 1, color: DaytoolColors.border),
                                itemBuilder: (_, idx) {
                                  final e = entries[entries.length - 1 - idx];
                                  return Padding(
                                    padding: const EdgeInsets.symmetric(vertical: 8),
                                    child: Row(
                                      children: [
                                        Expanded(
                                          child: Text(
                                            e.code,
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: DaytoolTheme.monoNumeric.copyWith(
                                              fontSize: 11,
                                              fontWeight: FontWeight.w600,
                                            ),
                                          ),
                                        ),
                                        const SizedBox(width: 8),
                                        Text(
                                          '${e.durationMs}ms · n=${e.count}',
                                          style: DaytoolTheme.monoNumeric.copyWith(
                                            fontSize: 11,
                                            color: DaytoolColors.inkMuted,
                                          ),
                                        ),
                                      ],
                                    ),
                                  );
                                },
                              ),
                      ),
                    ],
                  );
                },
              ),
            ),
          );
        },
      );
    } finally {
      _dialogOpen = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final st = ref.watch(ssManganControllerProvider);
    final ctrl = ref.read(ssManganControllerProvider.notifier);

    ref.listen<SsManganEnvironment?>(
      ssManganControllerProvider.select((s) => s.env),
      (_, next) {
        if (next != null && !_formHydrated && mounted) {
          setState(() => _hydrateFromConfig(next.config));
        }
      },
    );
    ref.listen<String?>(
      ssManganControllerProvider.select((s) => s.statusMessage),
      (prev, next) {
        if (next != null && next != prev && mounted) {
          final m = ScaffoldMessenger.maybeOf(context);
          m?.hideCurrentSnackBar();
          m?.showSnackBar(SnackBar(content: Text(next)));
        }
      },
    );
    ref.listen<String?>(
      ssManganControllerProvider.select((s) => s.errorMessage),
      (prev, next) {
        if (next != null && next != prev && mounted) {
          final m = ScaffoldMessenger.maybeOf(context);
          m?.hideCurrentSnackBar();
          m?.showSnackBar(
            SnackBar(
              backgroundColor: DaytoolColors.danger,
              content: Text(next),
            ),
          );
        }
      },
    );

    final env = st.env;

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        title: const Text(
          'SS Mangan',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
        ),
        actions: [
          IconButton(
            key: const ValueKey('ss_mangan_diag_btn'),
            tooltip: 'ゼロ PII 診断ログ',
            icon: const Icon(Icons.monitor_heart_outlined, size: 20),
            onPressed: _showDiagnosticsSheet,
          ),
          IconButton(
            key: const ValueKey('ss_mangan_refresh_btn'),
            tooltip: '状態を再確認',
            icon: const Icon(Icons.refresh_rounded, size: 20),
            onPressed: st.busy ? null : () => ctrl.refresh(),
          ),
        ],
      ),
      body: SafeArea(
        child: st.loading && env == null
            ? const Center(
                child: SizedBox(
                  width: 24,
                  height: 24,
                  child: CircularProgressIndicator(
                    strokeWidth: 1.8,
                    color: DaytoolColors.ink,
                  ),
                ),
              )
            : ListView(
                padding: const EdgeInsets.fromLTRB(16, 12, 16, 28),
                children: [
                  const Text(
                    'セキュリティー・シークレット・マンガン',
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 4),
                  const Text(
                    '全揮発（履歴・Cookie・キャッシュ自動焼却） / Airlock ゼロJS先読み / '
                    'isolatedProcess 事前検疫 / 純フェイルクローズ匿名出口',
                    style: TextStyle(
                      fontSize: 12,
                      height: 1.45,
                      color: DaytoolColors.inkMuted,
                    ),
                  ),
                  const SizedBox(height: 14),

                  // 1. Environment & Fail-Closed Egress Readiness Card
                  _SectionCard(
                    title: '起動ゲート・匿名出口ステータス（純フェイルクローズ）',
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        if (env != null) ...[
                          Wrap(
                            spacing: 8,
                            runSpacing: 8,
                            children: [
                              _StatusChip(
                                label: 'API ${env.apiLevel} / 64-bit',
                                ok: env.platformSupported,
                              ),
                              _StatusChip(
                                label: 'Secua Z2 (${env.trustTier})',
                                ok: env.trustTier != 'tier_d',
                              ),
                              _StatusChip(
                                label: ':ss_mangan 隔離',
                                ok: env.isolationVerified,
                              ),
                              _StatusChip(
                                label: env.vpnActive
                                    ? 'システム VPN 接続中'
                                    : env.config.hasExternalProxy
                                        ? '外部プロキシ構成済'
                                        : '匿名出口未接続（遮断）',
                                ok: env.egressVerified,
                              ),
                              _StatusChip(
                                label: env.deviceLockSecure ? '生体/端末ロック有効' : '端末ロック未設定',
                                ok: env.deviceLockSecure,
                              ),
                            ],
                          ),
                          if (env.isolationDetailJa.isNotEmpty) ...[
                            const SizedBox(height: 8),
                            Text(
                              env.isolationDetailJa,
                              style: const TextStyle(
                                fontSize: 11.5,
                                color: DaytoolColors.inkMuted,
                              ),
                            ),
                          ],
                          if (env.reasons.isNotEmpty) ...[
                            const SizedBox(height: 10),
                            Container(
                              padding: const EdgeInsets.all(10),
                              decoration: BoxDecoration(
                                color: DaytoolColors.surface,
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: DaytoolColors.warning, width: 0.8),
                              ),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  for (final r in env.reasons)
                                    Padding(
                                      padding: const EdgeInsets.only(bottom: 3),
                                      child: Text(
                                        '• $r',
                                        style: const TextStyle(
                                          fontSize: 11.5,
                                          height: 1.4,
                                          color: DaytoolColors.warning,
                                          fontWeight: FontWeight.w500,
                                        ),
                                      ),
                                    ),
                                ],
                              ),
                            ),
                          ],
                        ],
                        const SizedBox(height: 12),
                        FilledButton.icon(
                          key: const ValueKey('ss_mangan_launch_btn'),
                          onPressed: (!st.busy && (env?.launchAllowed ?? false))
                              ? () => ctrl.launchSession()
                              : null,
                          icon: const Icon(Icons.fingerprint_rounded, size: 19),
                          label: Text(
                            (env?.launchAllowed ?? false)
                                ? '生体認証で隔離セッションを起動'
                                : '匿名出口・安全要件を満たすと起動できます',
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),

                  // 2. Hybrid Search Engine & Encrypted DNS
                  _SectionCard(
                    title: '検索プリセット・暗号化 DNS（日本リージョン固定 ja-JP）',
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          '無料・規約準拠インタラクティブ検索（既定）',
                          style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                        ),
                        const SizedBox(height: 8),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: [
                            for (final p in SsManganWebPreset.values)
                              ChoiceChip(
                                label: Text(p.labelJa),
                                selected: _webPreset == p,
                                onSelected: st.busy
                                    ? null
                                    : (_) => setState(() => _webPreset = p),
                              ),
                          ],
                        ),
                        const SizedBox(height: 14),
                        const Text(
                          '暗号化 DNS（ODoH / DoH・OS UDP:53 禁止）',
                          style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                        ),
                        const SizedBox(height: 8),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: [
                            for (final d in SsManganDohPreset.values)
                              ChoiceChip(
                                label: Text(d.labelJa),
                                selected: _dohPreset == d,
                                onSelected: st.busy
                                    ? null
                                    : (_) => setState(() => _dohPreset = d),
                              ),
                          ],
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),

                  // 3. Defense Toggles (Idea #1 & Idea #2)
                  _SectionCard(
                    title: 'エアロック先読み・漏洩予算ガード（案1・案2）',
                    child: Column(
                      children: [
                        SwitchListTile(
                          contentPadding: EdgeInsets.zero,
                          value: _airlockEnabled,
                          onChanged: st.busy
                              ? null
                              : (v) => setState(() => _airlockEnabled = v),
                          title: const Text(
                            'Airlock ゼロ JS 先読み（既定 ON）',
                            style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                          ),
                          subtitle: const Text(
                            'リンク先 HTML を隔離検疫＋Rust ammonia で無害化してから表示。必要時のみ WebView へ昇格。',
                            style: TextStyle(fontSize: 11.5, color: DaytoolColors.inkMuted),
                          ),
                        ),
                        const Divider(height: 1, color: DaytoolColors.border),
                        SwitchListTile(
                          contentPadding: EdgeInsets.zero,
                          value: _fpObserverEnabled,
                          onChanged: st.busy
                              ? null
                              : (v) => setState(() => _fpObserverEnabled = v),
                          title: const Text(
                            'プライバシー漏洩予算＆自動焼却（既定 ON）',
                            style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                          ),
                          subtitle: const Text(
                            'Canvas/WebGL/Audio 指紋試行や別ドメイン遷移で ProfileStore を自動ローテート・旧プロファイル焼却。',
                            style: TextStyle(fontSize: 11.5, color: DaytoolColors.inkMuted),
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),

                  // 4. Optional BYOK JSON Meta-Search & External Proxy
                  _SectionCard(
                    title: '任意拡張：BYOK JSON メタ検索 ＆ 外部匿名プロキシ',
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        TextField(
                          key: const ValueKey('ss_mangan_brave_key_field'),
                          controller: _braveKeyCtrl,
                          enabled: !st.busy,
                          obscureText: true,
                          enableSuggestions: false,
                          autocorrect: false,
                          onChanged: (v) {
                            if (_clearBraveKeyRequested && v.trim().isNotEmpty) {
                              setState(() => _clearBraveKeyRequested = false);
                            }
                          },
                          decoration: InputDecoration(
                            labelText: 'Brave Search API キー（BYOK・月\$5無料枠対応）',
                            hintText: (env?.config.hasBraveByok ?? false)
                                ? '保存済 (${env!.config.braveApiKeyMasked}) — 上書きする場合のみ入力'
                                : '未設定（無料インタラクティブ検索のみ利用）',
                          ),
                        ),
                        if (env?.config.hasBraveByok ?? false)
                          Align(
                            alignment: Alignment.centerRight,
                            child: TextButton(
                              onPressed: st.busy
                                  ? null
                                  : () => setState(
                                        () => _clearBraveKeyRequested = !_clearBraveKeyRequested,
                                      ),
                              child: Text(
                                _clearBraveKeyRequested ? 'API キー削除を取消' : '保存済 API キーを削除予約',
                              ),
                            ),
                          ),
                        const SizedBox(height: 10),
                        TextField(
                          key: const ValueKey('ss_mangan_searxng_field'),
                          controller: _searxngCtrl,
                          enabled: !st.busy,
                          enableSuggestions: false,
                          autocorrect: false,
                          keyboardType: TextInputType.url,
                          decoration: const InputDecoration(
                            labelText: '自前 SearXNG HTTPS URL（任意・JSON API）',
                            hintText: 'https://search.example.org',
                          ),
                        ),
                        const SizedBox(height: 14),
                        const Text(
                          '外部プロキシ（システム VPN を使わない場合の匿名出口）',
                          style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                        ),
                        const SizedBox(height: 8),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: [
                            for (final t in SsManganProxyType.values)
                              ChoiceChip(
                                label: Text(t.labelJa),
                                selected: _proxyType == t,
                                onSelected: st.busy
                                    ? null
                                    : (_) => setState(() => _proxyType = t),
                              ),
                          ],
                        ),
                        if (_proxyType != SsManganProxyType.none) ...[
                          const SizedBox(height: 10),
                          LayoutBuilder(
                            builder: (context, constraints) {
                              final hostField = TextField(
                                key: const ValueKey('ss_mangan_proxy_host_field'),
                                controller: _proxyHostCtrl,
                                enabled: !st.busy,
                                enableSuggestions: false,
                                autocorrect: false,
                                decoration: const InputDecoration(
                                  labelText: 'プロキシホスト',
                                  hintText: '127.0.0.1',
                                ),
                              );
                              final portField = TextField(
                                key: const ValueKey('ss_mangan_proxy_port_field'),
                                controller: _proxyPortCtrl,
                                enabled: !st.busy,
                                keyboardType: TextInputType.number,
                                decoration: const InputDecoration(
                                  labelText: 'ポート',
                                  hintText: '9050',
                                ),
                              );
                              final textScale = MediaQuery.textScalerOf(context).scale(1.0);
                              if (constraints.maxWidth < 300 || textScale >= 1.5) {
                                return Column(
                                  crossAxisAlignment: CrossAxisAlignment.stretch,
                                  children: [
                                    hostField,
                                    const SizedBox(height: 8),
                                    portField,
                                  ],
                                );
                              }
                              return Row(
                                children: [
                                  Expanded(flex: 3, child: hostField),
                                  const SizedBox(width: 10),
                                  Expanded(flex: 2, child: portField),
                                ],
                              );
                            },
                          ),
                        ],
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),

                  // 5. Idea #3 uBlacklist On-Device Noise-Reduction Rules
                  _SectionCard(
                    title: '端末内ノイズ除去ルール（uBlacklist 互換・案3）',
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        const Text(
                          '通常行はブロック（例: *://*.spam-farm.example/*）、先頭 @ は公式・一次資料ブースト（例: @*://docs.rs/*）。',
                          style: TextStyle(fontSize: 11.5, color: DaytoolColors.inkMuted),
                        ),
                        const SizedBox(height: 8),
                        TextField(
                          key: const ValueKey('ss_mangan_ublacklist_field'),
                          controller: _uBlacklistCtrl,
                          enabled: !st.busy,
                          maxLines: 5,
                          enableSuggestions: false,
                          autocorrect: false,
                          style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5),
                          decoration: const InputDecoration(
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 12),
                        FilledButton.icon(
                          key: const ValueKey('ss_mangan_save_config_btn'),
                          onPressed: st.busy ? null : _saveCurrentConfig,
                          icon: const Icon(Icons.lock_outline_rounded, size: 17),
                          label: const Text('設定をハードウェア暗号化保存'),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 16),

                  // 6. Panic / Full Crypto-Shred Wipe
                  OutlinedButton.icon(
                    key: const ValueKey('ss_mangan_wipe_btn'),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: DaytoolColors.danger,
                      side: const BorderSide(color: DaytoolColors.danger, width: 0.9),
                    ),
                    onPressed: st.busy ? null : _confirmWipeAll,
                    icon: const Icon(Icons.delete_forever_outlined, size: 18),
                    label: const Text('設定・BYOKキー・WebView残留データを完全消去'),
                  ),
                ],
              ),
      ),
    );
  }
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({
    required this.title,
    required this.child,
  });

  final String title;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: DaytoolColors.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: const BorderSide(color: DaytoolColors.border, width: 0.75),
      ),
      clipBehavior: Clip.antiAlias,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              title,
              style: const TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                color: DaytoolColors.ink,
              ),
            ),
            const SizedBox(height: 10),
            child,
          ],
        ),
      ),
    );
  }
}

class _StatusChip extends StatelessWidget {
  const _StatusChip({
    required this.label,
    required this.ok,
  });

  final String label;
  final bool ok;

  @override
  Widget build(BuildContext context) {
    final fg = ok ? DaytoolColors.inkSecondary : DaytoolColors.warning;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 5),
      decoration: BoxDecoration(
        color: DaytoolColors.background,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(
          color: ok ? DaytoolColors.border : DaytoolColors.warning,
          width: 0.75,
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(
            ok ? Icons.check_circle_outline_rounded : Icons.warning_amber_rounded,
            size: 13,
            color: fg,
          ),
          const SizedBox(width: 5),
          Flexible(
            child: Text(
              label,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: fg),
            ),
          ),
        ],
      ),
    );
  }
}
