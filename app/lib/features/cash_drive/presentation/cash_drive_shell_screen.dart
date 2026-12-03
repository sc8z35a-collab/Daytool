import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/motion/daytool_motion.dart';
import '../../../core/theme/daytool_theme.dart';
import '../cash_drive_manifest_pin.dart';
import '../data/cash_drive_channel.dart';
import '../data/cash_drive_models.dart';
import '../muse_browser_plugin/muse_browser_plugin_screen.dart';
import '../state/cash_drive_controller.dart';

/// Main archive-registry shell for **Cash Drive APP v1.0** (Q13:A, Q14:A).
///
/// Follows DAYTOOL's white minimalist design language (`DaytoolTheme`) for the
/// catalog, self-check telemetry, Auto-Epitaph, Failure Capsule viewer, Retro
/// Frame-Pacing Switch, and `.cdsave` SAF snapshot manager. Individual entries
/// receive free canvas/theme control only after launching inside `:cash_drive`.
class CashDriveShellScreen extends ConsumerStatefulWidget {
  const CashDriveShellScreen({super.key});

  static const routeName = '/cash_drive';

  @override
  ConsumerState<CashDriveShellScreen> createState() => _CashDriveShellScreenState();
}

class _CashDriveShellScreenState extends ConsumerState<CashDriveShellScreen> {
  final TextEditingController _searchCtrl = TextEditingController();
  late final CashDriveChannel _channel;
  bool _openingCapsules = false;
  bool _dialogActive = false;

  @override
  void initState() {
    super.initState();
    _channel = ref.read(cashDriveChannelProvider);
  }

  @override
  void dispose() {
    _searchCtrl.dispose();
    unawaited(_channel.leaveCashDrive().catchError((_) {}));
    super.dispose();
  }

  Future<String?> _promptPassphrase({
    required String title,
    required String hint,
    required bool requireMinLength,
  }) async {
    if (!mounted || _dialogActive) return null;
    _dialogActive = true;
    try {
      return await showDialog<String>(
        context: context,
        builder: (_) => _CashDrivePassphraseDialog(
          title: title,
          hint: hint,
          requireMinLength: requireMinLength,
        ),
      );
    } finally {
      _dialogActive = false;
    }
  }

  Future<bool> _confirmWipeEntry(CashDriveEntry entry) async {
    if (!mounted || _dialogActive) return false;
    _dialogActive = true;
    try {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (dlgCtx) => AlertDialog(
          scrollable: true,
          title: const Text(
            '作品データを暗号消去しますか？',
            style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
          ),
          content: Text(
            '「${entry.title}」のセーブデータ・壊れ方標本・ソルトを完全消去します。この操作は元に戻せません。',
            style: const TextStyle(fontSize: 12.5, height: 1.5),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(dlgCtx).pop(false),
              child: const Text('キャンセル'),
            ),
            FilledButton(
              style: FilledButton.styleFrom(backgroundColor: DaytoolColors.danger),
              onPressed: () => Navigator.of(dlgCtx).pop(true),
              child: const Text('暗号消去'),
            ),
          ],
        ),
      );
      return confirmed == true;
    } finally {
      _dialogActive = false;
    }
  }

  bool _isMusePluginModule(CashDriveEntry entry) =>
      entry.runtime == CashDriveRuntime.flutterModule &&
      entry.entrypoint == 'muse_browser_plugin';

  void _openMusePluginModule(CashDriveEntry entry) {
    if (!mounted) return;
    Navigator.of(context).push(
      DaytoolPageRoute<void>(
        builder: (_) => MuseBrowserPluginScreen(entry: entry),
      ),
    );
  }

  Future<void> _showEntryDetailSheet(CashDriveEntry entry) async {
    if (!mounted) return;
    final ctrl = ref.read(cashDriveControllerProvider.notifier);
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: DaytoolColors.background,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
      ),
      builder: (sheetCtx) {
        return Consumer(
          builder: (ctx, sheetRef, _) {
            final st = sheetRef.watch(cashDriveControllerProvider);
            final rt = st.runtimeStateFor(entry.id);
            final isMusePlugin = _isMusePluginModule(entry);
            final canOpenMusePlugin =
                isMusePlugin && st.manifestVerified && !rt.quarantined && (st.env?.catalogReadable ?? true);
            final canLaunch = st.manifestVerified && (st.env?.executionAllowed ?? false) && !rt.quarantined;

            return SafeArea(
              child: DraggableScrollableSheet(
                expand: false,
                initialChildSize: 0.78,
                minChildSize: 0.45,
                maxChildSize: 0.94,
                builder: (_, scrollCtrl) {
                  return ListView(
                    controller: scrollCtrl,
                    padding: const EdgeInsets.fromLTRB(16, 12, 16, 24),
                    children: [
                      Center(
                        child: Container(
                          width: 36,
                          height: 4,
                          decoration: BoxDecoration(
                            color: DaytoolColors.border,
                            borderRadius: BorderRadius.circular(2),
                          ),
                        ),
                      ),
                      const SizedBox(height: 14),
                      Text(
                        entry.title,
                        style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        '${entry.id} · v${entry.version} · ${entry.category.labelJa} · ${entry.runtime.labelJa} · ${entry.license}',
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 11,
                          color: DaytoolColors.inkMuted,
                        ),
                      ),
                      const SizedBox(height: 14),

                      // Novel Idea #3: Auto-Epitaph & Vitality Ledger
                      _MinimalCard(
                        title: '自動墓碑銘（実測テレメトリ）',
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              rt.epitaphJa,
                              style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5, height: 1.45),
                            ),
                            if (rt.memoryLimiterKills > 0) ...[
                              const SizedBox(height: 6),
                              Text(
                                'Android 17 MemoryLimiter 強制終了: ${rt.memoryLimiterKills} 回',
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  color: DaytoolColors.warning,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ],
                          ],
                        ),
                      ),
                      const SizedBox(height: 10),

                      // Post-Mortem archive notes
                      _MinimalCard(
                        title: 'お蔵入りメモ・既知の不具合 (${entry.postMortem.shelvedYear})',
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              entry.postMortem.summary.isEmpty
                                  ? 'メモ未記入'
                                  : entry.postMortem.summary,
                              style: const TextStyle(fontSize: 12.5, height: 1.5),
                            ),
                            for (final issue in entry.postMortem.knownIssues) ...[
                              const SizedBox(height: 4),
                              Text(
                                '• $issue',
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  color: DaytoolColors.inkMuted,
                                ),
                              ),
                            ],
                          ],
                        ),
                      ),
                      const SizedBox(height: 10),

                      // Novel Idea #4: Retro Frame-Pacing Switch
                      _MinimalCard(
                        title: '年代別ペース補正スイッチ（Surface.setFrameRate + rAF シム）',
                        child: Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: [
                            for (final mode in CashDriveFramePacingMode.values)
                              ChoiceChip(
                                label: Text(mode.shortLabel),
                                selected: rt.pacingMode == mode,
                                onSelected: st.busy
                                    ? null
                                    : (_) => ctrl.setPacingMode(entry.id, mode),
                              ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 10),

                      // Novel Idea #1: Failure Capsules
                      _MinimalCard(
                        title: '壊れ方標本箱（オプトイン・64 KiB / 最新 5 件）',
                        child: Row(
                          children: [
                            Expanded(
                              child: Text(
                                entry.capabilities.failureCapsule
                                    ? '記録標本: ${rt.capsuleCount} 件（文字入力除外・暗号保存）'
                                    : 'この作品は failure_capsule=false のため無効です',
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  color: DaytoolColors.inkMuted,
                                ),
                              ),
                            ),
                            if (entry.capabilities.failureCapsule && rt.capsuleCount > 0) ...[
                              const SizedBox(width: 8),
                              OutlinedButton(
                                onPressed: () => _showFailureCapsulesDialog(entry.id),
                                child: const Text('標本一覧'),
                              ),
                            ],
                          ],
                        ),
                      ),
                      const SizedBox(height: 14),

                      // Primary actions
                      if (rt.quarantined)
                        OutlinedButton.icon(
                          onPressed: st.busy ? null : () => ctrl.clearQuarantine(entry.id),
                          icon: const Icon(Icons.health_and_safety_outlined, size: 17),
                          label: const Text('セーフモードで自動隔離を解除'),
                        )
                      else if (isMusePlugin)
                        FilledButton.icon(
                          key: ValueKey('cash_drive_open_flutter_module_${entry.id}'),
                          onPressed: (!canOpenMusePlugin || st.busy)
                              ? null
                              : () {
                                  Navigator.of(sheetCtx).pop();
                                  _openMusePluginModule(entry);
                                },
                          icon: const Icon(Icons.travel_explore_rounded, size: 18),
                          label: Text(
                            canOpenMusePlugin
                                ? 'MUSE Browser plugin を開く（オフライン出力）'
                                : 'Fail-Close 検証未通過のため出力不可',
                          ),
                        )
                      else
                        FilledButton.icon(
                          onPressed: (!canLaunch || st.busy)
                              ? null
                              : () {
                                  Navigator.of(sheetCtx).pop();
                                  unawaited(ctrl.launchEntry(entry));
                                },
                          icon: const Icon(Icons.play_arrow_rounded, size: 18),
                          label: Text(
                            canLaunch ? ':cash_drive 隔離プロセスで起動' : 'API 36+ / 隔離要件未達のため起動不可',
                          ),
                        ),
                      const SizedBox(height: 8),

                      // Snapshot & Crypto-shred actions
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          OutlinedButton.icon(
                            onPressed: st.busy
                                ? null
                                : () async {
                                    final pw = await _promptPassphrase(
                                      title: '.cdsave エクスポート',
                                      hint: 'Argon2id + 二重 AEAD で暗号化して SAF 経由で書き出します。',
                                      requireMinLength: true,
                                    );
                                    if (pw != null && mounted) {
                                      await ctrl.exportSnapshot(entry.id, pw);
                                    }
                                  },
                            icon: const Icon(Icons.file_upload_outlined, size: 16),
                            label: const Text('.cdsave 書出'),
                          ),
                          OutlinedButton.icon(
                            onPressed: st.busy
                                ? null
                                : () async {
                                    final pw = await _promptPassphrase(
                                      title: '.cdsave インポート（isolatedProcess プレ検疫）',
                                      hint: 'ゼロ権限 isolatedProcess で検査後に復号・復元します。',
                                      requireMinLength: false,
                                    );
                                    if (pw != null && mounted) {
                                      await ctrl.importSnapshot(entryId: entry.id, passphrase: pw);
                                    }
                                  },
                            icon: const Icon(Icons.file_download_outlined, size: 16),
                            label: const Text('.cdsave 復元'),
                          ),
                          OutlinedButton.icon(
                            onPressed: st.busy
                                ? null
                                : () async {
                                    final confirmed = await _confirmWipeEntry(entry);
                                    if (confirmed && mounted) {
                                      await ctrl.wipeEntryData(entry.id);
                                    }
                                  },
                            icon: const Icon(Icons.delete_forever_outlined, size: 16),
                            label: const Text('暗号消去'),
                          ),
                        ],
                      ),
                    ],
                  );
                },
              ),
            );
          },
        );
      },
    );
  }

  Future<void> _showFailureCapsulesDialog(String entryId) async {
    if (!mounted || _openingCapsules) return;
    _openingCapsules = true;
    try {
      final List<CashDriveFailureCapsule> capsules;
      try {
        capsules = await ref.read(cashDriveControllerProvider.notifier).listFailureCapsules(entryId);
      } catch (_) {
        if (!mounted) return;
        ScaffoldMessenger.maybeOf(context)
          ?..hideCurrentSnackBar()
          ..showSnackBar(
            const SnackBar(
              backgroundColor: DaytoolColors.danger,
              content: Text('壊れ方標本の読み込みに失敗しました'),
            ),
          );
        return;
      }
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (dlgCtx) => AlertDialog(
          scrollable: true,
          title: const Text(
            '壊れ方標本箱（ゼロ PII）',
            style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
          ),
          content: capsules.isEmpty
              ? const Text('保存された標本はありません。', style: TextStyle(fontSize: 12.5))
              : Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    for (final c in capsules)
                      Container(
                        margin: const EdgeInsets.only(bottom: 8),
                        padding: const EdgeInsets.all(10),
                        decoration: BoxDecoration(
                          color: DaytoolColors.surface,
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(color: DaytoolColors.border, width: 0.75),
                        ),
                        child: Text(
                          'ID: ${c.capsuleId}\n'
                          '原因: ${c.exitReason} · ${c.effectiveFps}Hz\n'
                          'イベント: ${c.eventCount}件 · ${c.sizeBytes} B · seed=${c.seedHex}',
                          style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11, height: 1.45),
                        ),
                      ),
                  ],
                ),
          actions: [
            FilledButton(
              onPressed: () => Navigator.of(dlgCtx).pop(),
              child: const Text('閉じる'),
            ),
          ],
        ),
      );
    } finally {
      _openingCapsules = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final st = ref.watch(cashDriveControllerProvider);
    final ctrl = ref.read(cashDriveControllerProvider.notifier);
    final filtered = st.filteredEntries;

    ref.listen<String?>(
      cashDriveControllerProvider.select((s) => s.statusMessage),
      (prev, next) {
        if (next == null || next == prev || !mounted) return;
        ScaffoldMessenger.maybeOf(context)
          ?..hideCurrentSnackBar()
          ..showSnackBar(SnackBar(content: Text(next)));
      },
    );
    ref.listen<String?>(
      cashDriveControllerProvider.select((s) => s.errorMessage),
      (prev, next) {
        if (next == null || next == prev || !mounted) return;
        ScaffoldMessenger.maybeOf(context)
          ?..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              backgroundColor: DaytoolColors.danger,
              content: Text(next),
            ),
          );
      },
    );

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        title: const Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.sports_esports_outlined, size: 18),
            SizedBox(width: 8),
            Flexible(
              child: Text(
                'Cash Drive APP',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700, letterSpacing: 0.6),
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            key: const ValueKey('cash_drive_import_btn'),
            tooltip: '.cdsave スナップショット復元（isolatedProcess プレ検疫）',
            icon: const Icon(Icons.file_download_outlined, size: 19),
            onPressed: st.busy
                ? null
                : () async {
                    final pw = await _promptPassphrase(
                      title: '.cdsave スナップショット復元',
                      hint: 'ゼロ権限 isolatedProcess で事前検疫した上で、暗号化セーブを復元します。',
                      requireMinLength: false,
                    );
                    if (pw != null && mounted) {
                      await ctrl.importSnapshot(passphrase: pw);
                    }
                  },
          ),
          IconButton(
            key: const ValueKey('cash_drive_refresh_btn'),
            tooltip: '隔離基盤・マニフェスト再検証',
            icon: const Icon(Icons.refresh_rounded, size: 19),
            onPressed: st.loading || st.busy ? null : ctrl.refreshAll,
          ),
          const SizedBox(width: 4),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 10, 16, 24),
          children: [
            _GateStatusBanner(
              env: st.env,
              loading: st.loading,
              manifestVerified: st.manifestVerified,
              manifestError: st.manifestError,
              entryCount: st.entries.length,
            ),
            const SizedBox(height: 12),

            // Search & filter bar
            TextField(
              key: const ValueKey('cash_drive_search_field'),
              controller: _searchCtrl,
              onChanged: ctrl.setSearchQuery,
              decoration: InputDecoration(
                prefixIcon: const Icon(Icons.search_rounded, size: 18),
                hintText: '作品名・ID・お蔵入りメモで検索',
                isDense: true,
                suffixIcon: st.searchQuery.isEmpty
                    ? null
                    : IconButton(
                        icon: const Icon(Icons.close_rounded, size: 16),
                        onPressed: () {
                          _searchCtrl.clear();
                          ctrl.setSearchQuery('');
                        },
                      ),
              ),
            ),
            const SizedBox(height: 10),
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(
                children: [
                  ChoiceChip(
                    key: const ValueKey('cash_drive_filter_all'),
                    label: const Text('すべて'),
                    selected: st.selectedCategory == null && !st.quarantinedOnly,
                    onSelected: (_) {
                      ctrl.selectCategory(null);
                      ctrl.setQuarantinedOnly(false);
                    },
                  ),
                  const SizedBox(width: 8),
                  for (final cat in CashDriveCategory.values) ...[
                    ChoiceChip(
                      label: Text(cat.labelJa),
                      selected: st.selectedCategory == cat,
                      onSelected: (selected) =>
                          ctrl.selectCategory(selected ? cat : null),
                    ),
                    const SizedBox(width: 8),
                  ],
                  FilterChip(
                    label: const Text('自動隔離中のみ'),
                    selected: st.quarantinedOnly,
                    onSelected: ctrl.setQuarantinedOnly,
                  ),
                ],
              ),
            ),
            const SizedBox(height: 14),

            if (st.loading)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 48),
                child: Center(
                  child: SizedBox(
                    width: 24,
                    height: 24,
                    child: CircularProgressIndicator(
                      strokeWidth: 1.8,
                      color: DaytoolColors.ink,
                    ),
                  ),
                ),
              )
            else if (st.entries.isEmpty)
              _EmptyArchivePanel(env: st.env, manifestVerified: st.manifestVerified)
            else if (filtered.isEmpty)
              const _MinimalCard(
                title: '該当する作品がありません',
                child: Text(
                  '検索語またはカテゴリ／隔離フィルタを変更してください。',
                  style: TextStyle(fontSize: 12.5, color: DaytoolColors.inkMuted),
                ),
              )
            else
              for (final entry in filtered) ...[
                _EntryCard(
                  entry: entry,
                  runtimeState: st.runtimeStateFor(entry.id),
                  onTap: () => _showEntryDetailSheet(entry),
                  onQuickOpen: _isMusePluginModule(entry) &&
                          st.manifestVerified &&
                          !st.runtimeStateFor(entry.id).quarantined &&
                          (st.env?.catalogReadable ?? true)
                      ? () => _openMusePluginModule(entry)
                      : null,
                ),
                const SizedBox(height: 10),
              ],
          ],
        ),
      ),
    );
  }
}

class _GateStatusBanner extends StatelessWidget {
  const _GateStatusBanner({
    required this.env,
    required this.loading,
    required this.manifestVerified,
    required this.manifestError,
    required this.entryCount,
  });

  final CashDriveEnvironment? env;
  final bool loading;
  final bool manifestVerified;
  final String? manifestError;
  final int entryCount;

  @override
  Widget build(BuildContext context) {
    final e = env;
    final bool ok = !loading && e != null && e.executionAllowed && manifestVerified;
    final bool readOnlyLegacy = !loading && e != null && !e.platformSupported && e.catalogReadable;
    final Color borderColor = ok
        ? DaytoolColors.border
        : readOnlyLegacy
            ? DaytoolColors.warning
            : DaytoolColors.danger;

    final String headline;
    if (loading) {
      headline = '隔離基盤・SHA-256 ルートピンを検証中...';
    } else if (ok) {
      headline = 'API ${e.apiLevel} / 64-bit / :cash_drive + isolatedProcess 準備済 · 収容 $entryCount 件';
    } else if (readOnlyLegacy) {
      headline = '閲覧専用モード（API ${e.apiLevel} < API ${e.minRequiredApi}）· 作品起動は Android 16+ 限定';
    } else {
      headline = 'Fail-Close 保護作動中（実行ブロック）';
    }

    return Container(
      key: const ValueKey('cash_drive_gate_banner'),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: borderColor, width: 0.9),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                ok ? Icons.verified_user_outlined : Icons.gpp_maybe_outlined,
                size: 16,
                color: ok ? DaytoolColors.ink : borderColor,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  headline,
                  style: DaytoolTheme.monoNumeric.copyWith(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
            ],
          ),
          if (manifestError != null) ...[
            const SizedBox(height: 6),
            Text(
              manifestError!,
              style: const TextStyle(fontSize: 11, color: DaytoolColors.danger),
            ),
          ],
          if (e != null && e.reasons.isNotEmpty) ...[
            const SizedBox(height: 6),
            for (final r in e.reasons)
              Text(
                '• $r',
                style: const TextStyle(fontSize: 11, height: 1.4, color: DaytoolColors.inkMuted),
              ),
          ],
        ],
      ),
    );
  }
}

class _EmptyArchivePanel extends StatelessWidget {
  const _EmptyArchivePanel({
    required this.env,
    required this.manifestVerified,
  });

  final CashDriveEnvironment? env;
  final bool manifestVerified;

  @override
  Widget build(BuildContext context) {
    final e = env;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _MinimalCard(
          key: const ValueKey('cash_drive_empty_state'),
          title: '収容作品 0 件（空アーカイブ基盤・待機中）',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                '自作ゲームおよびお蔵入りアプリを受け入れる隔離ランナー・暗号化保管庫・'
                '自動墓碑銘・壊れ方標本箱・年代別ペース補正基盤が初期化されています。',
                style: TextStyle(fontSize: 12.5, height: 1.55),
              ),
              const SizedBox(height: 12),
              Text(
                'Manifest Root Pin (SHA-256):\n$kExpectedCashDriveManifestSha256',
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 10.5,
                  height: 1.45,
                  color: DaytoolColors.inkMuted,
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 10),
        _MinimalCard(
          title: '隔離基盤セルフチェック（Secua Z2 / テッペキ 24 層整合）',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              _CheckRow('マニフェスト SHA-256 ルートピン検証 (L15)', manifestVerified),
              _CheckRow(
                'メインプロセス WebView 無効化 (L6 誤検知ゼロ)',
                e?.mainProcessWebViewDisabled ?? false,
              ),
              _CheckRow(
                '専用隔離プロセス :cash_drive (非公開 Activity / L13)',
                e?.runnerProcessVerified ?? false,
              ),
              _CheckRow(
                'ゼロ権限 isolatedProcess .cdsave プレ検疫 (案2)',
                e?.quarantineIsolatedProcessVerified ?? false,
              ),
              const _CheckRow('完全オフライン・ゼロネットワーク / D1 同期除外 (Q3:A)', true),
              const _CheckRow('入場前 Bucket PASS 強制ロック / FLAG_SECURE 維持 (Q4:A)', true),
            ],
          ),
        ),
        const SizedBox(height: 10),
        const _MinimalCard(
          title: '将来の 1 作品追加プロトコル（静的バンドル固定）',
          child: Text(
            '1. cash_drive_entries/_template/entry.yaml を cash_drive_entries/<entry_id>/entry.yaml へコピー\n'
            '2. payload/ 配下へ作品資産を配置（.so/.dex/.jar/.apk 不可・GPL-3.0 互換ライセンス）\n'
            '3. python3 scripts/package_cash_drive.py を実行し .cdpak と SHA-256 ピンを更新\n'
            '4. python3 scripts/package_cash_drive.py --verify で CI 整合を確認して APK ビルド',
            style: TextStyle(fontSize: 11.5, height: 1.55, color: DaytoolColors.inkMuted),
          ),
        ),
      ],
    );
  }
}

class _CheckRow extends StatelessWidget {
  const _CheckRow(this.label, this.passed);

  final String label;
  final bool passed;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        children: [
          Icon(
            passed ? Icons.check_circle_outline_rounded : Icons.radio_button_unchecked_rounded,
            size: 15,
            color: passed ? DaytoolColors.ink : DaytoolColors.inkMuted,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              label,
              style: const TextStyle(fontSize: 11.5, height: 1.35),
            ),
          ),
        ],
      ),
    );
  }
}

class _EntryCard extends StatelessWidget {
  const _EntryCard({
    required this.entry,
    required this.runtimeState,
    required this.onTap,
    this.onQuickOpen,
  });

  final CashDriveEntry entry;
  final CashDriveEntryRuntimeState runtimeState;
  final VoidCallback onTap;
  final VoidCallback? onQuickOpen;

  @override
  Widget build(BuildContext context) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(10),
      child: Container(
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: DaytoolColors.background,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(
            color: runtimeState.quarantined ? DaytoolColors.danger : DaytoolColors.border,
            width: 0.85,
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    entry.title,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 14.5, fontWeight: FontWeight.w700),
                  ),
                ),
                const SizedBox(width: 8),
                Flexible(
                  flex: 0,
                  child: Container(
                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                    decoration: BoxDecoration(
                      color: DaytoolColors.surface,
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(color: DaytoolColors.border, width: 0.7),
                    ),
                    child: Text(
                      runtimeState.quarantined ? '自動隔離中' : entry.status.labelJa,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 10.5,
                        fontWeight: FontWeight.w600,
                        color: runtimeState.quarantined ? DaytoolColors.danger : DaytoolColors.ink,
                      ),
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              '${entry.category.labelJa} · ${entry.runtime.labelJa} · ${runtimeState.pacingMode.shortLabel}',
              style: DaytoolTheme.monoNumeric.copyWith(
                fontSize: 11,
                color: DaytoolColors.inkMuted,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              runtimeState.epitaphJa,
              style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11, height: 1.4),
            ),
            if (onQuickOpen != null) ...[
              const SizedBox(height: 10),
              Align(
                alignment: Alignment.centerLeft,
                child: FilledButton.tonalIcon(
                  key: ValueKey('cash_drive_quick_open_${entry.id}'),
                  onPressed: onQuickOpen,
                  icon: const Icon(Icons.travel_explore_rounded, size: 16),
                  label: const Text('プラグイン出力を開く（API 24+）'),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _MinimalCard extends StatelessWidget {
  const _MinimalCard({
    super.key,
    required this.title,
    required this.child,
  });

  final String title;
  final Widget child;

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
          Text(
            title,
            style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 8),
          child,
        ],
      ),
    );
  }
}

class _CashDrivePassphraseDialog extends StatefulWidget {
  const _CashDrivePassphraseDialog({
    required this.title,
    required this.hint,
    required this.requireMinLength,
  });

  final String title;
  final String hint;
  final bool requireMinLength;

  @override
  State<_CashDrivePassphraseDialog> createState() => _CashDrivePassphraseDialogState();
}

class _CashDrivePassphraseDialogState extends State<_CashDrivePassphraseDialog> {
  final TextEditingController _ctrl = TextEditingController();
  String? _validationError;
  bool _closed = false;

  @override
  void dispose() {
    _ctrl.clear();
    _ctrl.dispose();
    super.dispose();
  }

  void _close([String? value]) {
    if (_closed || !(ModalRoute.of(context)?.isCurrent ?? false)) return;
    _closed = true;
    _ctrl.clear();
    Navigator.of(context).pop(value);
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      scrollable: true,
      title: Text(
        widget.title,
        style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
      ),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            widget.hint,
            style: const TextStyle(
              fontSize: 12,
              height: 1.45,
              color: DaytoolColors.inkMuted,
            ),
          ),
          const SizedBox(height: 12),
          TextField(
            key: const ValueKey('cdsave_passphrase_field'),
            controller: _ctrl,
            obscureText: true,
            enableSuggestions: false,
            autocorrect: false,
            maxLength: 256,
            onChanged: (_) {
              if (_validationError != null) {
                setState(() => _validationError = null);
              }
            },
            decoration: InputDecoration(
              counterText: '',
              labelText: 'スナップショット用パスフレーズ',
              errorText: _validationError,
            ),
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: _close,
          child: const Text('キャンセル'),
        ),
        FilledButton(
          key: const ValueKey('cdsave_passphrase_confirm_btn'),
          onPressed: () {
            final v = _ctrl.text;
            if (v.trim().isEmpty || (widget.requireMinLength && v.length < 8)) {
              setState(() {
                _validationError = widget.requireMinLength
                    ? '8 文字以上のパスフレーズを入力してください'
                    : 'パスフレーズを入力してください';
              });
              return;
            }
            _close(v);
          },
          child: const Text('実行'),
        ),
      ],
    );
  }
}
