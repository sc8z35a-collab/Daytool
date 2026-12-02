import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/motion/daytool_motion.dart';
import '../../core/platform/plugin_exporter_channel.dart';
import '../../core/providers.dart';
import '../../core/theme/daytool_theme.dart';
import 'markdown_lite.dart';
import 'plugin_catalog.dart';

/// Bundled (offline) android-play-forge catalog. Overridable in tests.
final pluginCatalogProvider = Provider<PluginCatalog>((ref) => PluginCatalog());

final pluginManifestProvider = FutureProvider<PluginManifest>((ref) {
  return ref.watch(pluginCatalogProvider).loadManifest();
});

/// MANUAL_JA.md, verified against the manifest SHA-256 before it is shown.
final pluginManualProvider = FutureProvider<String>((ref) async {
  final manifest = await ref.watch(pluginManifestProvider.future);
  return ref.watch(pluginCatalogProvider).loadManual(manifest);
});

/// "AI アプリ化プラグイン": save / share the android-play-forge packages, build the launch
/// prompt for the chosen AI and read the manual — fully offline, no new dependencies.
class AiPluginScreen extends ConsumerStatefulWidget {
  const AiPluginScreen({super.key});

  @override
  ConsumerState<AiPluginScreen> createState() => _AiPluginScreenState();
}

class _AiPluginScreenState extends ConsumerState<AiPluginScreen> {
  final TextEditingController _targetCtrl = TextEditingController();
  String? _selectedId;
  ProjectDomainHint _domain = ProjectDomainHint.auto;
  String? _busyAction;
  final Map<String, bool> _verified = {};

  @override
  void dispose() {
    _targetCtrl.dispose();
    super.dispose();
  }

  void _snack(String message, {bool error = false}) {
    if (!mounted) return; // called after awaits (clipboard, save, share)
    final messenger = ScaffoldMessenger.maybeOf(context);
    messenger?.hideCurrentSnackBar();
    messenger?.showSnackBar(
      SnackBar(
        content: Text(message),
        backgroundColor: error ? DaytoolColors.danger : null,
      ),
    );
  }

  Future<Uint8List?> _loadVerified(PluginPackageInfo pkg) async {
    try {
      final bytes = await ref.read(pluginCatalogProvider).loadVerifiedPackage(pkg);
      if (mounted) setState(() => _verified[pkg.id] = true);
      return bytes;
    } on PluginIntegrityException {
      if (mounted) setState(() => _verified[pkg.id] = false);
      _snack('改ざんまたは破損を検出したため、保存・共有を中止しました（SHA-256 不一致）', error: true);
      return null;
    } catch (_) {
      _snack('プラグインパッケージの読み込みに失敗しました', error: true);
      return null;
    }
  }

  Future<void> _run(String action, Future<void> Function() body) async {
    if (_busyAction != null) return;
    setState(() => _busyAction = action);
    try {
      await body();
    } finally {
      if (mounted) setState(() => _busyAction = null);
    }
  }

  Future<void> _save(PluginPackageInfo pkg) => _run('save', () async {
        final bytes = await _loadVerified(pkg);
        if (bytes == null || !mounted) return;
        try {
          final saved = await ref.read(pluginExporterChannelProvider).saveToDownloads(bytes: bytes, fileName: pkg.fileName);
          final location = saved.relativePath.trim().isNotEmpty
              ? saved.relativePath
              : (saved.displayName.trim().isNotEmpty ? saved.displayName : pkg.fileName);
          _snack('保存しました: $location');
        } on PluginExportException catch (e) {
          _snack(e.message, error: true);
        } catch (_) {
          _snack('プラグインの保存に失敗しました', error: true);
        }
      });

  Future<void> _share(PluginPackageInfo pkg, PluginManifest manifest) => _run('share', () async {
        final bytes = await _loadVerified(pkg);
        if (bytes == null || !mounted) return;
        try {
          await ref.read(pluginExporterChannelProvider).share(
                bytes: bytes,
                fileName: pkg.fileName,
                subject: 'android-play-forge ${manifest.version}（${pkg.title}）',
                text: '導入: ${pkg.installHint}\nSHA-256: ${pkg.sha256}',
              );
        } on PluginExportException catch (e) {
          _snack(e.message, error: true);
        } catch (_) {
          _snack('プラグインの共有に失敗しました', error: true);
        }
      });

  Future<void> _copyPrompt(String prompt) async {
    try {
      await Clipboard.setData(ClipboardData(text: prompt));
      if (!mounted) return;
      HapticFeedback.selectionClick();
      _snack('起動プロンプトをコピーしました。AI のチャットに貼り付けてください');
    } catch (_) {
      _snack('クリップボードへのコピーに失敗しました', error: true);
    }
  }

  void _openManual() {
    Navigator.of(context).push(
      DaytoolPageRoute<void>(builder: (_) => const PluginManualScreen()),
    );
  }

  @override
  Widget build(BuildContext context) {
    final manifestAsync = ref.watch(pluginManifestProvider);
    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        title: const Text('AI アプリ化プラグイン'),
        actions: [
          IconButton(
            tooltip: '説明書',
            icon: const Icon(Icons.menu_book_outlined, size: 19),
            onPressed: _openManual,
          ),
          const SizedBox(width: 4),
        ],
      ),
      body: manifestAsync.when(
        loading: () => const Center(
          child: SizedBox(width: 22, height: 22, child: CircularProgressIndicator(strokeWidth: 1.6)),
        ),
        error: (err, _) => Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.error_outline_rounded, color: DaytoolColors.danger),
                const SizedBox(height: 8),
                const Text('プラグイン情報を読み込めませんでした', style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                const SizedBox(height: 4),
                Text('$err', textAlign: TextAlign.center, style: const TextStyle(fontSize: 11, color: DaytoolColors.inkMuted)),
                const SizedBox(height: 12),
                OutlinedButton(
                  onPressed: () => ref.invalidate(pluginManifestProvider),
                  child: const Text('再読み込み'),
                ),
              ],
            ),
          ),
        ),
        data: (manifest) => _buildContent(context, manifest),
      ),
    );
  }

  Widget _buildContent(BuildContext context, PluginManifest manifest) {
    final selected = manifest.byId(_selectedId ?? '') ?? manifest.recommendedPackage;
    final prompt = PluginPromptBuilder.build(
      package: selected,
      version: manifest.version,
      target: _targetCtrl.text,
      domain: _domain,
    );

    final packageSection = <Widget>[
      StaggeredEntrance(index: 0, child: _HeaderCard(manifest: manifest)),
      const SizedBox(height: 18),
      const _SectionTitle('使う AI を選ぶ'),
      const SizedBox(height: 8),
      for (var i = 0; i < manifest.packages.length; i++) ...[
        StaggeredEntrance(
          index: i + 1,
          child: _PackageTile(
            key: ValueKey('plugin_pkg_${manifest.packages[i].id}'),
            pkg: manifest.packages[i],
            selected: manifest.packages[i].id == selected.id,
            verified: _verified[manifest.packages[i].id],
            onTap: () => setState(() => _selectedId = manifest.packages[i].id),
          ),
        ),
        const SizedBox(height: 8),
      ],
      const SizedBox(height: 6),
      Row(
        children: [
          Expanded(
            child: FilledButton.icon(
              key: const ValueKey('plugin_save_button'),
              onPressed: _busyAction == null ? () => _save(selected) : null,
              icon: _busyAction == 'save'
                  ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 1.6, color: DaytoolColors.background))
                  : const Icon(Icons.download_rounded, size: 17),
              label: const Text(
                'Download/DAYTOOL に保存',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ),
          const SizedBox(width: 10),
          OutlinedButton.icon(
            key: const ValueKey('plugin_share_button'),
            onPressed: _busyAction == null ? () => _share(selected, manifest) : null,
            icon: _busyAction == 'share'
                ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 1.6))
                : const Icon(Icons.ios_share_rounded, size: 16),
            label: const Text('共有', maxLines: 1, overflow: TextOverflow.ellipsis),
          ),
        ],
      ),
      const SizedBox(height: 8),
      _HintBox(
        icon: Icons.install_mobile_outlined,
        text: '導入: ${selected.installHint}',
      ),
    ];

    final promptSection = <Widget>[
      const _SectionTitle('AI に貼る起動プロンプト'),
      const SizedBox(height: 8),
      TextField(
        key: const ValueKey('plugin_target_field'),
        controller: _targetCtrl,
        onChanged: (_) => setState(() {}),
        textInputAction: TextInputAction.done,
        decoration: const InputDecoration(
          labelText: '対象（GitHub URL またはプロジェクトのパス）',
          hintText: 'https://github.com/owner/repo',
          prefixIcon: Icon(Icons.folder_open_outlined, size: 18),
        ),
        style: const TextStyle(fontSize: 13),
      ),
      const SizedBox(height: 10),
      Wrap(
        spacing: 6,
        runSpacing: 6,
        children: [
          for (final d in ProjectDomainHint.values)
            ChoiceChip(
              label: Text(d.label),
              selected: _domain == d,
              onSelected: (_) => setState(() => _domain = d),
            ),
        ],
      ),
      const SizedBox(height: 10),
      Container(
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: DaytoolColors.surface,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: DaytoolColors.border, width: 0.75),
        ),
        child: SelectableText(
          prompt,
          key: const ValueKey('plugin_prompt_text'),
          style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5, height: 1.5, fontWeight: FontWeight.w400),
        ),
      ),
      const SizedBox(height: 8),
      Align(
        alignment: Alignment.centerRight,
        child: OutlinedButton.icon(
          key: const ValueKey('plugin_copy_prompt'),
          onPressed: () => _copyPrompt(prompt),
          icon: const Icon(Icons.copy_rounded, size: 15),
          label: const Text('プロンプトをコピー'),
        ),
      ),
      const SizedBox(height: 18),
      const _SectionTitle('説明書（オフライン）'),
      const SizedBox(height: 8),
      DaytoolPressable(
        key: const ValueKey('plugin_open_manual'),
        onTap: _openManual,
        child: Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: DaytoolColors.surface,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: DaytoolColors.border, width: 0.75),
          ),
          child: const Row(
            children: [
              Icon(Icons.menu_book_outlined, size: 20, color: DaytoolColors.ink),
              SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('完全説明書を開く', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w600)),
                    SizedBox(height: 2),
                    Text(
                      '使い方・AI 別の導入・7 ドメイン・セキュリティ・長期運営・FAQ（機内モードでも閲覧可）',
                      style: TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary),
                    ),
                  ],
                ),
              ),
              Icon(Icons.chevron_right_rounded, size: 18, color: DaytoolColors.inkMuted),
            ],
          ),
        ),
      ),
      const SizedBox(height: 24),
    ];

    return SafeArea(
      child: LayoutBuilder(
        builder: (context, constraints) {
          if (constraints.maxWidth >= 720) {
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(child: ListView(padding: const EdgeInsets.all(16), children: packageSection)),
                const VerticalDivider(width: 1),
                Expanded(child: ListView(padding: const EdgeInsets.all(16), children: promptSection)),
              ],
            );
          }
          return ListView(
            padding: const EdgeInsets.all(16),
            children: [...packageSection, const SizedBox(height: 18), ...promptSection],
          );
        },
      ),
    );
  }
}

class _HeaderCard extends StatelessWidget {
  const _HeaderCard({required this.manifest});

  final PluginManifest manifest;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: DaytoolColors.border, width: 0.75),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.smart_toy_outlined, size: 20, color: DaytoolColors.ink),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  '${manifest.plugin} v${manifest.version}',
                  style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w700, letterSpacing: 0.2),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          const Text(
            '任意のプロジェクトや GitHub リポジトリを、元の機能を一切落とさずに Google Play 商用 Android アプリへ変換する AI 用プラグインです。'
            'Web 画面の登録手順から署名済み APK / AAB の受け取りまで AI が案内します。',
            style: TextStyle(fontSize: 12, height: 1.5, color: DaytoolColors.inkSecondary),
          ),
          const SizedBox(height: 10),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              const _Tag('Claude Code / Codex / Antigravity'),
              _Tag('検証日 ${manifest.verifiedAt}'),
              _Tag('${manifest.license} License'),
              const _Tag('オフライン同梱・SHA-256 検証'),
            ],
          ),
        ],
      ),
    );
  }
}

class _PackageTile extends StatelessWidget {
  const _PackageTile({
    super.key,
    required this.pkg,
    required this.selected,
    required this.verified,
    required this.onTap,
  });

  final PluginPackageInfo pkg;
  final bool selected;
  final bool? verified;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return DaytoolPressable(
      onTap: onTap,
      child: AnimatedContainer(
        duration: DaytoolMotion.reduceMotion(context)
            ? Duration.zero
            : DaytoolMotion.fast,
        curve: DaytoolMotion.smooth,
        padding: const EdgeInsets.fromLTRB(12, 11, 12, 11),
        decoration: BoxDecoration(
          color: selected ? DaytoolColors.background : DaytoolColors.surface,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(
            color: selected ? DaytoolColors.ink : DaytoolColors.border,
            width: selected ? 1.2 : 0.75,
          ),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Padding(
              padding: const EdgeInsets.only(top: 1),
              child: Icon(
                selected ? Icons.radio_button_checked_rounded : Icons.radio_button_unchecked_rounded,
                size: 18,
                color: selected ? DaytoolColors.ink : DaytoolColors.inkMuted,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Flexible(
                        child: Text(pkg.title, style: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600)),
                      ),
                      if (pkg.recommended) ...[
                        const SizedBox(width: 6),
                        const _Tag('推奨', strong: true),
                      ],
                    ],
                  ),
                  const SizedBox(height: 2),
                  Text(pkg.target, style: const TextStyle(fontSize: 11, color: DaytoolColors.inkMuted)),
                  const SizedBox(height: 4),
                  Text(
                    pkg.description,
                    maxLines: 3,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 11.5, height: 1.4, color: DaytoolColors.inkSecondary),
                  ),
                  const SizedBox(height: 6),
                  // Wrap (not Row): the size label and the integrity badge must never overflow
                  // on narrow phones or with large accessibility font scales.
                  Wrap(
                    spacing: 10,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(
                        '${formatPluginBytes(pkg.sizeBytes)} · ${pkg.fileCount} ファイル',
                        style: DaytoolTheme.monoNumeric.copyWith(fontSize: 10.5, color: DaytoolColors.inkMuted),
                      ),
                      if (verified != null) _IntegrityBadge(ok: verified!),
                    ],
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _IntegrityBadge extends StatelessWidget {
  const _IntegrityBadge({required this.ok});

  final bool ok;

  @override
  Widget build(BuildContext context) {
    final color = ok ? DaytoolColors.success : DaytoolColors.danger;
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(ok ? Icons.verified_outlined : Icons.gpp_bad_outlined, size: 13, color: color),
        const SizedBox(width: 3),
        Text(ok ? 'SHA-256 確認済み' : 'SHA-256 不一致', style: TextStyle(fontSize: 10.5, color: color, fontWeight: FontWeight.w600)),
      ],
    );
  }
}

class _Tag extends StatelessWidget {
  const _Tag(this.text, {this.strong = false});

  final String text;
  final bool strong;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2.5),
      decoration: BoxDecoration(
        color: strong ? DaytoolColors.ink : DaytoolColors.background,
        borderRadius: BorderRadius.circular(5),
        border: Border.all(color: strong ? DaytoolColors.ink : DaytoolColors.border, width: 0.75),
      ),
      child: Text(
        text,
        style: TextStyle(
          fontSize: 10.5,
          fontWeight: FontWeight.w600,
          color: strong ? DaytoolColors.background : DaytoolColors.inkSecondary,
        ),
      ),
    );
  }
}

class _HintBox extends StatelessWidget {
  const _HintBox({required this.icon, required this.text});

  final IconData icon;
  final String text;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: DaytoolColors.border, width: 0.75),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, size: 15, color: DaytoolColors.inkSecondary),
          const SizedBox(width: 8),
          Expanded(
            child: Text(text, style: const TextStyle(fontSize: 11.5, height: 1.45, color: DaytoolColors.inkSecondary)),
          ),
        ],
      ),
    );
  }
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    return Text(
      text,
      style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700, color: DaytoolColors.ink, letterSpacing: 0.3),
    );
  }
}

/// Offline manual viewer (MANUAL_JA.md bundled in the APK, SHA-256 verified before display).
class PluginManualScreen extends ConsumerWidget {
  const PluginManualScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final manualAsync = ref.watch(pluginManualProvider);
    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(title: const Text('android-play-forge 説明書')),
      body: manualAsync.when(
        loading: () => const Center(
          child: SizedBox(width: 22, height: 22, child: CircularProgressIndicator(strokeWidth: 1.6)),
        ),
        error: (err, _) => Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  err is PluginIntegrityException
                      ? '説明書の改ざんまたは破損を検出したため表示を中止しました（SHA-256 不一致）'
                      : '説明書を読み込めませんでした: $err',
                  textAlign: TextAlign.center,
                  style: const TextStyle(color: DaytoolColors.danger, fontSize: 12.5),
                ),
                const SizedBox(height: 12),
                OutlinedButton(
                  onPressed: () => ref.invalidate(pluginManualProvider),
                  child: const Text('再読み込み'),
                ),
              ],
            ),
          ),
        ),
        data: (markdown) => SafeArea(
          child: Scrollbar(
            child: SingleChildScrollView(
              padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
              child: Center(
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 820),
                  child: MarkdownLite(markdown),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
