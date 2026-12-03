import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/platform/plugin_exporter_channel.dart';
import '../../../core/providers.dart';
import '../../../core/theme/daytool_theme.dart';
import '../data/cash_drive_models.dart';
import 'muse_plugin_bundler.dart';
import 'muse_plugin_models.dart';

/// Overridable provider for unit/widget tests.
final musePluginBundlerProvider = Provider<MusePluginBundler>((ref) {
  return const MusePluginBundler();
});

/// Native Cash Drive `flutter_module` screen for **MUSE Browser plugin** (Q13:A, Q15:A, Q17:A).
///
/// - Operates 100% offline inside DAYTOOL (0 network bytes, Secua Z2 / Cash Drive compliant).
/// - Available on Android API 24+ while `:cash_drive` isolated runner stays API 36+ (Q17:A).
/// - Verifies `.cdpak` SHA-256 against the verified Cash Drive manifest pin before any export.
/// - Dual output: self-contained single-file `muse-browser-plugin.md` + `muse-browser-plugin.zip`
///   + one-tap Muse AI chat clipboard copy.
class MuseBrowserPluginScreen extends ConsumerStatefulWidget {
  const MuseBrowserPluginScreen({
    super.key,
    required this.entry,
  });

  final CashDriveEntry entry;

  @override
  ConsumerState<MuseBrowserPluginScreen> createState() => _MuseBrowserPluginScreenState();
}

class _MuseBrowserPluginScreenState extends ConsumerState<MuseBrowserPluginScreen> {
  MusePluginPreset _preset = const MusePluginPreset();
  Uint8List? _verifiedBytes;
  String? _integrityError;
  String? _busyAction;
  bool _loading = true;
  int _verifySeq = 0;

  @override
  void initState() {
    super.initState();
    _verifyBundledPayload();
  }

  @override
  void didUpdateWidget(covariant MuseBrowserPluginScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.entry.id != widget.entry.id ||
        oldWidget.entry.packageInfo.sha256 != widget.entry.packageInfo.sha256 ||
        oldWidget.entry.packageInfo.assetPath != widget.entry.packageInfo.assetPath) {
      _verifyBundledPayload();
    }
  }

  Future<void> _verifyBundledPayload() async {
    if (_busyAction != null) return;
    final seq = ++_verifySeq;
    setState(() {
      _loading = true;
      _integrityError = null;
      _verifiedBytes = null;
    });
    try {
      final bytes = await ref.read(musePluginBundlerProvider).loadVerifiedPackageBytes(widget.entry);
      if (!mounted || seq != _verifySeq) return;
      setState(() {
        _verifiedBytes = bytes;
        _loading = false;
      });
    } catch (e) {
      if (!mounted || seq != _verifySeq) return;
      setState(() {
        _verifiedBytes = null;
        _integrityError = e is MusePluginIntegrityException ? e.message : 'バンドル検証エラー（Fail-Close）';
        _loading = false;
      });
    }
  }

  void _snack(String msg, {bool error = false}) {
    if (!mounted) return;
    ScaffoldMessenger.maybeOf(context)
      ?..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          content: Text(msg),
          backgroundColor: error ? DaytoolColors.danger : null,
        ),
      );
  }

  Future<void> _runBusy(String id, Future<void> Function(Uint8List verifiedBytes) body) async {
    final bytes = _verifiedBytes;
    if (_busyAction != null || bytes == null) return;
    setState(() => _busyAction = id);
    try {
      await body(bytes);
    } finally {
      if (mounted) setState(() => _busyAction = null);
    }
  }

  String _buildMarkdown(Uint8List verifiedBytes) {
    return MusePluginBundler.buildBootstrapMarkdown(
      entry: widget.entry,
      verifiedCdpakBytes: verifiedBytes,
      preset: _preset,
    );
  }

  String _buildZipPrompt() {
    return MusePluginBundler.buildZipLaunchPrompt(
      entry: widget.entry,
      preset: _preset,
    );
  }

  Future<void> _saveMarkdown() => _runBusy('save_md', (verifiedBytes) async {
        final mdBytes = utf8.encode(_buildMarkdown(verifiedBytes));
        try {
          final saved = await ref.read(pluginExporterChannelProvider).saveToDownloads(
                bytes: mdBytes,
                fileName: MusePluginBundler.markdownFileName,
              );
          _snack('保存しました: ${saved.relativePath}（Muse AI チャットにそのまま添付できます）');
        } on PluginExportException catch (e) {
          _snack(e.message, error: true);
        } catch (_) {
          _snack('Markdown ファイルの保存に失敗しました', error: true);
        }
      });

  Future<void> _shareMarkdown() => _runBusy('share_md', (verifiedBytes) async {
        final mdBytes = utf8.encode(_buildMarkdown(verifiedBytes));
        try {
          await ref.read(pluginExporterChannelProvider).share(
                bytes: mdBytes,
                fileName: MusePluginBundler.markdownFileName,
                subject: 'MUSE Browser plugin v${widget.entry.version} (Bootstrap .md)',
                text: 'Meta Muse AI チャットへ添付し、「このファイルの指示に従って導入して」と送信してください。',
              );
        } on PluginExportException catch (e) {
          _snack(e.message, error: true);
        } catch (_) {
          _snack('Markdown ファイルの共有に失敗しました', error: true);
        }
      });

  Future<void> _saveZip() => _runBusy('save_zip', (verifiedBytes) async {
        try {
          final saved = await ref.read(pluginExporterChannelProvider).saveToDownloads(
                bytes: verifiedBytes,
                fileName: MusePluginBundler.zipFileName,
              );
          _snack('保存しました: ${saved.relativePath}（起動プロンプトと一緒に Muse チャットへ添付）');
        } on PluginExportException catch (e) {
          _snack(e.message, error: true);
        } catch (_) {
          _snack('ZIP ファイルの保存に失敗しました', error: true);
        }
      });

  Future<void> _shareZip() => _runBusy('share_zip', (verifiedBytes) async {
        try {
          await ref.read(pluginExporterChannelProvider).share(
                bytes: verifiedBytes,
                fileName: MusePluginBundler.zipFileName,
                subject: 'MUSE Browser plugin v${widget.entry.version} (.zip)',
                text: _buildZipPrompt(),
              );
        } on PluginExportException catch (e) {
          _snack(e.message, error: true);
        } catch (_) {
          _snack('ZIP ファイルの共有に失敗しました', error: true);
        }
      });

  Future<void> _copyFullBootstrap() => _runBusy('copy_md', (verifiedBytes) async {
        try {
          await Clipboard.setData(ClipboardData(text: _buildMarkdown(verifiedBytes)));
          if (!mounted) return;
          HapticFeedback.selectionClick();
          _snack('単一ブートストラップ（.md 全文）をコピーしました。Muse AI チャットに貼り付けて送信してください');
        } catch (_) {
          _snack('クリップボードへのコピーに失敗しました', error: true);
        }
      });

  Future<void> _copyZipPrompt() => _runBusy('copy_prompt', (_) async {
        try {
          await Clipboard.setData(ClipboardData(text: _buildZipPrompt()));
          if (!mounted) return;
          HapticFeedback.selectionClick();
          _snack('ZIP 添付用の起動プロンプトをコピーしました');
        } catch (_) {
          _snack('クリップボードへのコピーに失敗しました', error: true);
        }
      });

  @override
  Widget build(BuildContext context) {
    final entry = widget.entry;
    final verified = _verifiedBytes != null;
    final zipPrompt = _buildZipPrompt();
    final safeFileCount = entry.packageInfo.fileCount < 0 ? 0 : entry.packageInfo.fileCount;
    final safeSizeBytes = entry.packageInfo.sizeBytes < 0 ? 0 : entry.packageInfo.sizeBytes;

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        title: const Text(
          'MUSE Browser plugin',
          overflow: TextOverflow.ellipsis,
          style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700, letterSpacing: 0.4),
        ),
        actions: [
          IconButton(
            tooltip: 'SHA-256 再検証',
            icon: const Icon(Icons.verified_user_outlined, size: 19),
            onPressed: (_loading || _busyAction != null) ? null : _verifyBundledPayload,
          ),
          const SizedBox(width: 4),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 10, 16, 28),
          children: [
            // 1. Integrity & Offline Banner
            _SectionCard(
              key: const ValueKey('muse_plugin_integrity_card'),
              title: verified
                  ? 'SHA-256 検証済 · 完全オフライン出力（通信 0 B）'
                  : (_loading ? 'バンドル SHA-256 を検証中...' : 'Fail-Close 検証エラー'),
              borderColor: verified
                  ? DaytoolColors.border
                  : (_loading ? DaytoolColors.border : DaytoolColors.danger),
              child: _loading
                  ? const Center(
                      child: Padding(
                        padding: EdgeInsets.symmetric(vertical: 12),
                        child: SizedBox(
                          width: 20,
                          height: 20,
                          child: CircularProgressIndicator(strokeWidth: 1.8),
                        ),
                      ),
                    )
                  : _integrityError != null
                      ? Text(
                          _integrityError!,
                          style: const TextStyle(fontSize: 12, color: DaytoolColors.danger),
                        )
                      : Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'v${entry.version} · $safeFileCount files · '
                              '${(safeSizeBytes / 1024).toStringAsFixed(1)} KiB · ${entry.license}',
                              style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5),
                            ),
                            const SizedBox(height: 6),
                            Text(
                              'SHA-256: ${entry.packageInfo.sha256}',
                              style: DaytoolTheme.monoNumeric.copyWith(
                                fontSize: 10.5,
                                color: DaytoolColors.inkMuted,
                              ),
                            ),
                          ],
                        ),
            ),
            const SizedBox(height: 12),

            // 2. Muse Secure VM 2026-12-01 Spec Baseline
            _SectionCard(
              title: '対象 Muse Secure VM 仕様（2026-12-01 調査準拠）',
              child: Text(
                '• CPU/RAM: AMD EPYC 9D25 2 vCPU / 8 GiB RAM（スワップなし・空き 1 GiB 未満で自動 HTTP 縮退）\n'
                '• 永続先: /home/hatch/workspace/muse-browser-plugin（100 GiB 永続領域・/opt/hatch 非書換）\n'
                '• ブラウザ: 同梱 /opt/meta-chromium/chrome + Playwright 1.65.2（広告/トラッカー遮断・永続 0700 プロファイル）\n'
                '• 検索: ローカル SearXNG 2026.11.30+ac80ddb03（AGPL-3.0・Docker不要）+ 内蔵ゼロ依存マルチエンジン RRF + 任意 BYOK\n'
                '• 通信: Sentinel 198.19.0.1:3128・合成 DNS 198.18.0.0/16・CA バンドル完全適合',
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 11,
                  height: 1.5,
                  color: DaytoolColors.inkMuted,
                ),
              ),
            ),
            const SizedBox(height: 12),

            // 3. Preset Configuration
            _SectionCard(
              title: 'Muse VM 動作プリセット設定',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('検索エンジン構成', style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final m in MuseSearchMode.values)
                        ChoiceChip(
                          key: ValueKey('muse_search_mode_${m.id}'),
                          label: Text(m.labelJa),
                          selected: _preset.searchMode == m,
                          onSelected: (_) => setState(() => _preset = _preset.copyWith(searchMode: m)),
                        ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Text(
                    _preset.searchMode.descriptionJa,
                    style: const TextStyle(fontSize: 11, color: DaytoolColors.inkMuted),
                  ),
                  const SizedBox(height: 12),

                  const Text('ブラウザ取得パイプライン', style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final b in MuseBrowserMode.values)
                        ChoiceChip(
                          key: ValueKey('muse_browser_mode_${b.id}'),
                          label: Text(b.labelJa),
                          selected: _preset.browserMode == b,
                          onSelected: (_) => setState(() => _preset = _preset.copyWith(browserMode: b)),
                        ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Text(
                    _preset.browserMode.descriptionJa,
                    style: const TextStyle(fontSize: 11, color: DaytoolColors.inkMuted),
                  ),
                  const SizedBox(height: 12),

                  const Text('トークン分割バジェット（ロスレスページネーション）',
                      style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final t in MuseTokenBudget.values)
                        ChoiceChip(
                          key: ValueKey('muse_budget_${t.id}'),
                          label: Text(t.labelJa),
                          selected: _preset.tokenBudget == t,
                          onSelected: (_) => setState(() => _preset = _preset.copyWith(tokenBudget: t)),
                        ),
                    ],
                  ),
                  const SizedBox(height: 10),

                  const Text('同時タブ上限（8 GiB スワップなし OOM 防止）',
                      style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    children: [
                      for (final cap in const [2, 3])
                        ChoiceChip(
                          label: Text('最大 $cap タブ${cap == 2 ? "（推奨）" : ""}'),
                          selected: _preset.maxConcurrentTabs == cap,
                          onSelected: (_) => setState(() => _preset = _preset.copyWith(maxConcurrentTabs: cap)),
                        ),
                    ],
                  ),
                  const SizedBox(height: 8),

                  SwitchListTile.adaptive(
                    contentPadding: EdgeInsets.zero,
                    dense: true,
                    title: const Text('永続共有プロファイル（data/browser_profile, 0700）',
                        style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                    subtitle: const Text('Muse 本体の authd とは完全分離。muse-browse profile clear で即時消去可',
                        style: TextStyle(fontSize: 11)),
                    value: _preset.persistentProfile,
                    onChanged: (v) => setState(() => _preset = _preset.copyWith(persistentProfile: v)),
                  ),
                  SwitchListTile.adaptive(
                    contentPadding: EdgeInsets.zero,
                    dense: true,
                    title: const Text('SearXNG (AGPL-3.0) + Playwright 1.65.2 を VM 導入時に自動構成',
                        style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                    subtitle: const Text('OFF 時は Python 標準ライブラリ完結モード（--no-external）で導入',
                        style: TextStyle(fontSize: 11)),
                    value: _preset.installExternalStack,
                    onChanged: (v) => setState(() => _preset = _preset.copyWith(installExternalStack: v)),
                  ),
                  SwitchListTile.adaptive(
                    contentPadding: EdgeInsets.zero,
                    dense: true,
                    title: const Text('診断ログ内の検索語・URL を SHA-256 匿名化',
                        style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                    subtitle: const Text('diagnostics.jsonl に平文クエリを残さない（認証情報は常に非出力）',
                        style: TextStyle(fontSize: 11)),
                    value: _preset.redactQueriesInLogs,
                    onChanged: (v) => setState(() => _preset = _preset.copyWith(redactQueriesInLogs: v)),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),

            // 4. Dual Export Actions (Q15:A)
            _SectionCard(
              title: '出力・Muse AI チャット貼付（デュアル出力）',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const Text(
                    '方法 1（推奨・モバイル/Web/WhatsApp 共通）: 単一自己完結ファイル `muse-browser-plugin.md` をダウンロードまたは共有し、Muse AI のチャットへ添付（または全文コピー貼付）して送信します。',
                    style: TextStyle(fontSize: 11.5, height: 1.45, color: DaytoolColors.inkMuted),
                  ),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      FilledButton.icon(
                        key: const ValueKey('muse_save_md_btn'),
                        onPressed: verified && _busyAction == null ? _saveMarkdown : null,
                        icon: const Icon(Icons.download_rounded, size: 17),
                        label: const Text('単一 .md を保存'),
                      ),
                      OutlinedButton.icon(
                        key: const ValueKey('muse_share_md_btn'),
                        onPressed: verified && _busyAction == null ? _shareMarkdown : null,
                        icon: const Icon(Icons.ios_share_rounded, size: 16),
                        label: const Text('.md を共有'),
                      ),
                      OutlinedButton.icon(
                        key: const ValueKey('muse_copy_md_btn'),
                        onPressed: verified && _busyAction == null ? _copyFullBootstrap : null,
                        icon: const Icon(Icons.copy_all_rounded, size: 16),
                        label: const Text('.md 全文コピー'),
                      ),
                    ],
                  ),
                  const Divider(height: 24),
                  const Text(
                    '方法 2（ZIP 添付対応クライアント向け）: `muse-browser-plugin.zip` をダウンロード保存し、下の起動プロンプトをコピーして一緒に送信します。',
                    style: TextStyle(fontSize: 11.5, height: 1.45, color: DaytoolColors.inkMuted),
                  ),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      FilledButton.tonalIcon(
                        key: const ValueKey('muse_save_zip_btn'),
                        onPressed: verified && _busyAction == null ? _saveZip : null,
                        icon: const Icon(Icons.folder_zip_outlined, size: 17),
                        label: const Text('.zip を保存'),
                      ),
                      OutlinedButton.icon(
                        key: const ValueKey('muse_share_zip_btn'),
                        onPressed: verified && _busyAction == null ? _shareZip : null,
                        icon: const Icon(Icons.ios_share_rounded, size: 16),
                        label: const Text('.zip を共有'),
                      ),
                      OutlinedButton.icon(
                        key: const ValueKey('muse_copy_prompt_btn'),
                        onPressed: verified && _busyAction == null ? _copyZipPrompt : null,
                        icon: const Icon(Icons.content_copy_rounded, size: 16),
                        label: const Text('起動プロンプトをコピー'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),

            // 5. Launch Prompt Preview
            _SectionCard(
              title: 'Muse AI チャット貼付用プロンプト（プレビュー）',
              child: SelectableText(
                zipPrompt,
                key: const ValueKey('muse_prompt_preview'),
                style: DaytoolTheme.monoNumeric.copyWith(fontSize: 10.5, height: 1.45),
              ),
            ),
            const SizedBox(height: 12),

            // 6. Security & License Summary
            const _SectionCard(
              title: 'セキュリティ境界・ライセンス注意事項',
              child: Text(
                '• Sentinel 準拠: 198.19.0.1:3128 経由・認証/送信承認を迂回しません。\n'
                '• CAPTCHA / 認証壁: 自動突破せず HUMAN_HANDOFF_REQUIRED としてユーザーへ引き継ぎます。\n'
                '• OWASP LLM01 防御: 非表示 DOM・ゼロ幅/Bidi/Tag 文字を除去し、ランダム 96-bit nonce で隔離します。\n'
                '• SSRF 防御: file/javascript/data/内部 IP/メタデータ/Sentinel ゲートウェイを全遮断（リダイレクト毎再検証）。\n'
                '• ライセンス: プラグイン本体 GPL-3.0-or-later。Muse VM 側任意導入コンポーネントとして SearXNG (AGPL-3.0-or-later) および Playwright 1.65.2 (Apache-2.0) を使用します。',
                style: TextStyle(fontSize: 11.5, height: 1.5, color: DaytoolColors.inkMuted),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({
    super.key,
    required this.title,
    required this.child,
    this.borderColor = DaytoolColors.border,
  });

  final String title;
  final Widget child;
  final Color borderColor;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: DaytoolColors.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(color: borderColor, width: 0.8),
      ),
      clipBehavior: Clip.antiAlias,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              title,
              style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 8),
            child,
          ],
        ),
      ),
    );
  }
}
