import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/theme/daytool_theme.dart';
import '../data/simbench_channel.dart';
import '../data/simbench_models.dart';
import '../state/simbench_controller.dart';

/// Main setup, 4-tier quality selector, 30-preset commercial catalog, Idea A/B/C control,
/// and biometric-gated `:sim_worker` launch shell for **SimBench v1.0** (Tool #9).
class SimBenchShellScreen extends ConsumerStatefulWidget {
  const SimBenchShellScreen({super.key});

  static const routeName = '/simbench';

  @override
  ConsumerState<SimBenchShellScreen> createState() => _SimBenchShellScreenState();
}

class _SimBenchShellScreenState extends ConsumerState<SimBenchShellScreen> {
  late final SimBenchChannel _channel;
  bool _dialogOpen = false;

  @override
  void initState() {
    super.initState();
    _channel = ref.read(simBenchChannelProvider);
  }

  @override
  void dispose() {
    unawaited(_channel.leaveShell().catchError((_) => false));
    super.dispose();
  }

  Future<void> _showImportBlueprintDialog() async {
    if (_dialogOpen) return;
    _dialogOpen = true;
    String? submitted;
    try {
      submitted = await showDialog<String>(
        context: context,
        builder: (_) => const _SimBenchImportBlueprintDialog(),
      );
    } finally {
      _dialogOpen = false;
    }
    if (submitted != null && submitted.trim().isNotEmpty && mounted) {
      await ref.read(simBenchControllerProvider.notifier).importQuarantinedJson(submitted);
    }
  }

  Future<void> _confirmWipeAll() async {
    if (_dialogOpen) return;
    _dialogOpen = true;
    bool? ok;
    try {
      ok = await showDialog<bool>(
        context: context,
        builder: (dlgCtx) => AlertDialog(
          scrollable: true,
          title: const Text(
            'SimBench データを完全消去しますか？',
            style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
          ),
          content: const Text(
            '稼働中の :sim_worker を終了し、暗号鍵・保存設定・検疫済みシーン・VkPipelineCache HMAC キャッシュをすべて消去します。',
            style: TextStyle(fontSize: 12.5, height: 1.45),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(dlgCtx).pop(false),
              child: const Text('キャンセル'),
            ),
            FilledButton(
              key: const ValueKey('simbench_confirm_wipe_btn'),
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
    if (ok == true && mounted) {
      await ref.read(simBenchControllerProvider.notifier).wipeAllData();
    }
  }

  @override
  Widget build(BuildContext context) {
    final st = ref.watch(simBenchControllerProvider);
    final notifier = ref.read(simBenchControllerProvider.notifier);
    final cfg = st.config;
    final env = st.env;
    final envAllowed = env == null || env.allowed;
    final canLaunch = !st.busy && envAllowed;
    final canExport = canLaunch && st.exportProgressPercent == null;

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        title: const Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.science_outlined, size: 18),
            SizedBox(width: 8),
            Flexible(
              child: Text(
                'SimBench v1.0',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            key: const ValueKey('simbench_import_json_btn'),
            tooltip: '外部 JSON 検疫取込',
            icon: const Icon(Icons.upload_file_outlined, size: 20),
            onPressed: canLaunch ? _showImportBlueprintDialog : null,
          ),
          IconButton(
            key: const ValueKey('simbench_refresh_btn'),
            tooltip: '再確認',
            icon: const Icon(Icons.refresh_rounded, size: 20),
            onPressed: st.busy ? null : () => notifier.refresh(),
          ),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 28),
          children: [
            // Status / Error banners
            if (st.errorMessage != null) ...[
              _NoticeBox(
                text: st.errorMessage!,
                borderColor: DaytoolColors.danger,
                textColor: DaytoolColors.danger,
                icon: Icons.error_outline_rounded,
                onDismiss: notifier.clearMessages,
              ),
              const SizedBox(height: 10),
            ],
            if (st.statusMessage != null) ...[
              _NoticeBox(
                text: st.statusMessage!,
                borderColor: DaytoolColors.ink,
                textColor: DaytoolColors.ink,
                icon: Icons.check_circle_outline_rounded,
                onDismiss: notifier.clearMessages,
              ),
              const SizedBox(height: 10),
            ],

            // Hero Launch & Security Summary Card
            _SectionCard(
              title: '2D 物理・流体・光学 GI サンドボックス（完全オフライン）',
              subtitle:
                  '通信 0 B / 新規危険権限 0 / 512 MiB 上限 / 3プロセス隔離 (:sim_worker + isolatedProcess)',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: [
                      _StatusChip(
                        label: env == null
                            ? 'オフライン待機'
                            : (env.allowed ? '実行環境 OK (API ${env.sdkInt})' : 'ゲート制限中'),
                        positive: env?.allowed ?? true,
                      ),
                      _StatusChip(
                        label: '現在の設定: ${cfg.qualityTier.shortLabel}',
                        positive: true,
                      ),
                      _StatusChip(label: 'プリセット ${st.presets.length} 種', positive: true),
                    ],
                  ),
                  if (env != null && !env.allowed && env.reasons.isNotEmpty) ...[
                    const SizedBox(height: 10),
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: DaytoolColors.background,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: DaytoolColors.warning, width: 0.8),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          for (final reason in env.reasons)
                            Text(
                              '• $reason',
                              style: const TextStyle(
                                fontSize: 11.5,
                                height: 1.4,
                                color: DaytoolColors.warning,
                              ),
                            ),
                        ],
                      ),
                    ),
                  ],
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 10,
                    runSpacing: 8,
                    children: [
                      FilledButton.icon(
                        key: const ValueKey('simbench_launch_btn'),
                        onPressed: canLaunch
                            ? () => notifier.launchPreset(cfg.lastPresetId)
                            : null,
                        icon: const Icon(Icons.play_arrow_rounded, size: 18),
                        label: const Text('サンドボックスを起動'),
                      ),
                      OutlinedButton.icon(
                        key: const ValueKey('simbench_dual_gear_export_btn'),
                        onPressed: canExport
                            ? () => notifier.startDualGearExport(
                                  presetId: cfg.lastPresetId,
                                  format: 'png',
                                )
                            : null,
                        icon: const Icon(Icons.movie_filter_outlined, size: 17),
                        label: const Text('案C: 24Hz 最高画質書き出し'),
                      ),
                      OutlinedButton.icon(
                        key: const ValueKey('simbench_csv_export_btn'),
                        onPressed: canExport
                            ? () => notifier.startDualGearExport(
                                  presetId: cfg.lastPresetId,
                                  format: 'csv',
                                )
                            : null,
                        icon: const Icon(Icons.table_chart_outlined, size: 17),
                        label: const Text('CSV 計測出力'),
                      ),
                    ],
                  ),
                  if (st.exportProgressPercent != null) ...[
                    const SizedBox(height: 12),
                    Builder(
                      builder: (_) {
                        final safePct = st.exportProgressPercent!.clamp(0, 100);
                        return Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            LinearProgressIndicator(
                              value: (safePct / 100.0).clamp(0.0, 1.0),
                            ),
                            const SizedBox(height: 4),
                            Text(
                              '${st.exportStage ?? '書き出し中'} ($safePct%)',
                              style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkMuted),
                            ),
                          ],
                        );
                      },
                    ),
                  ],
                ],
              ),
            ),
            const SizedBox(height: 14),

            // 4-tier Quality / Refresh-Rate Switcher (24 Hz Ultra -> 30 Hz High -> 60 Hz FPS -> 120 Hz Max FPS)
            _SectionCard(
              title: '画質・フレームレート 4 段階切替（設定）',
              subtitle:
                  '24 Hz が最高画質、30 Hz が次点、60 Hz がフレームレート優先、120 Hz が最優先。Thermal Headroom 自動縮退対応。',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  for (final tier in SimBenchQualityTier.values) ...[
                    _TierOptionTile(
                      key: ValueKey('simbench_tier_${tier.id}'),
                      tier: tier,
                      selected: cfg.qualityTier == tier,
                      onTap: st.busy
                          ? null
                          : () => notifier.updateConfig(cfg.copyWith(qualityTier: tier)),
                    ),
                    if (tier != SimBenchQualityTier.values.last) const SizedBox(height: 8),
                  ],
                ],
              ),
            ),
            const SizedBox(height: 14),

            // 3 Adopted Advanced Extensions (Idea A / Idea B / Idea C)
            _SectionCard(
              title: '3 大拡張機能（案A・案B・案C）',
              subtitle: '光熱連成・ゼロサンプルモーダル音響・Dual-Gear 24 Hz 昇格書き出し',
              child: Column(
                children: [
                  SwitchListTile(
                    key: const ValueKey('simbench_toggle_idea_a'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text(
                      '案A：光→熱→相変化 連成 (Opto-Thermal)',
                      style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                    ),
                    subtitle: const Text(
                      'レーザー集光・2D GI 放射輝度を流体熱場へ注入（温度暴走クランプ付）',
                      style: TextStyle(fontSize: 11.5),
                    ),
                    value: cfg.optoThermalEnabled,
                    onChanged: st.busy
                        ? null
                        : (v) => notifier.updateConfig(cfg.copyWith(optoThermalEnabled: v)),
                  ),
                  const Divider(height: 1),
                  SwitchListTile(
                    key: const ValueKey('simbench_toggle_idea_b'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text(
                      '案B：モーダル物理音響シンセ (Oboe)',
                      style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                    ),
                    subtitle: const Text(
                      '録音サンプル 0 B・マイク権限ゼロ・衝突嵐集約＋-0.5 dBFS リミッタ',
                      style: TextStyle(fontSize: 11.5),
                    ),
                    value: cfg.modalAudioEnabled,
                    onChanged: st.busy
                        ? null
                        : (v) => notifier.updateConfig(cfg.copyWith(modalAudioEnabled: v)),
                  ),
                  const Divider(height: 1),
                  SwitchListTile(
                    key: const ValueKey('simbench_toggle_lock_physics'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text(
                      '案C / Q24：作成時物理密度ロック (軌道一致モード)',
                      style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                    ),
                    subtitle: const Text(
                      'ON にすると 24 Hz 書き出し時も編集時の物理密度を固定し描画のみ昇格',
                      style: TextStyle(fontSize: 11.5),
                    ),
                    value: cfg.lockAuthoredPhysics,
                    onChanged: st.busy
                        ? null
                        : (v) => notifier.updateConfig(cfg.copyWith(lockAuthoredPhysics: v)),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 14),

            // 30 Built-in Commercial Presets Catalog
            _SectionCard(
              title: '内蔵商用プリセット（全 ${st.presets.length} 種）',
              subtitle: 'カテゴリで絞り込み、タップで隔離プロセス (:sim_worker) 上に即起動',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final cat in SimBenchCategory.values)
                        ChoiceChip(
                          key: ValueKey('simbench_cat_${cat.id}'),
                          label: Text(cat.labelJa, style: const TextStyle(fontSize: 12)),
                          selected: st.selectedCategory == cat,
                          onSelected: (_) => notifier.selectCategory(cat),
                        ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  if (st.filteredPresets.isEmpty)
                    const Padding(
                      padding: EdgeInsets.symmetric(vertical: 12),
                      child: Text(
                        'このカテゴリに該当するプリセットはありません',
                        style: TextStyle(fontSize: 12, color: DaytoolColors.inkMuted),
                      ),
                    )
                  else
                    for (final preset in st.filteredPresets) ...[
                      _PresetRow(
                        key: ValueKey('simbench_preset_${preset.id}'),
                        preset: preset,
                        isActive: cfg.lastPresetId == preset.id,
                        onLaunch: canLaunch ? () => notifier.launchPreset(preset.id) : null,
                      ),
                      const SizedBox(height: 8),
                    ],
                ],
              ),
            ),
            const SizedBox(height: 14),

            // Security Posture, Zero-PII Diagnostics, and Wipe Card
            _SectionCard(
              title: 'セキュリティ隔離・診断・完全消去',
              subtitle: '3プロセス隔離 / VkPipelineCache HMAC / ゼロ PII リングログ',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (env != null) ...[
                    Text(
                      'Main WebView無効: ${env.isolation.mainWebViewDisabled ? "OK" : "要確認"}  ·  '
                      ':sim_worker隔離: ${env.isolation.workerProcessIsolated ? "OK" : "要確認"}  ·  '
                      'isolatedProcess検疫: ${env.isolation.quarantineIsolatedProcess ? "OK" : "要確認"}  ·  '
                      '新規危険権限0: ${env.isolation.zeroDangerousPermissionsAdded ? "OK" : "要確認"}',
                      style: const TextStyle(fontSize: 11.5, height: 1.5, color: DaytoolColors.inkMuted),
                    ),
                    const SizedBox(height: 10),
                  ],
                  if (st.diagnostics.isNotEmpty) ...[
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: DaytoolColors.background,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: DaytoolColors.border),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          for (final d in st.diagnostics.reversed.take(6))
                            Text(
                              '${d.code}${d.detail.isEmpty ? '' : ' · ${d.detail}'}',
                              style: DaytoolTheme.monoNumeric.copyWith(fontSize: 10.5, height: 1.45),
                            ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 10),
                  ],
                  Align(
                    alignment: Alignment.centerLeft,
                    child: OutlinedButton.icon(
                      key: const ValueKey('simbench_wipe_btn'),
                      style: OutlinedButton.styleFrom(
                        foregroundColor: DaytoolColors.danger,
                        side: const BorderSide(color: DaytoolColors.danger),
                      ),
                      onPressed: st.busy ? null : _confirmWipeAll,
                      icon: const Icon(Icons.delete_forever_outlined, size: 17),
                      label: const Text('暗号鍵・保存データを完全消去'),
                    ),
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

class _SimBenchImportBlueprintDialog extends StatefulWidget {
  const _SimBenchImportBlueprintDialog();

  @override
  State<_SimBenchImportBlueprintDialog> createState() =>
      _SimBenchImportBlueprintDialogState();
}

class _SimBenchImportBlueprintDialogState
    extends State<_SimBenchImportBlueprintDialog> {
  final TextEditingController _ctrl = TextEditingController();
  bool _popped = false;
  String? _inlineError;

  @override
  void dispose() {
    _ctrl.clear();
    _ctrl.dispose();
    super.dispose();
  }

  void _popOnce(String? value) {
    if (_popped || !mounted) return;
    if (ModalRoute.of(context)?.isCurrent == false) return;
    _popped = true;
    Navigator.of(context).pop(value);
  }

  void _handleSubmit() {
    final trimmed = _ctrl.text.trim();
    if (trimmed.isEmpty) {
      setState(() => _inlineError = 'ブループリント JSON を入力してください');
      return;
    }
    _popOnce(trimmed);
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      scrollable: true,
      title: const Text(
        '外部ブループリント JSON 検疫取込',
        style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
      ),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const Text(
            '権限ゼロの isolatedProcess で 2 MiB 上限・ネスト深さ 24・NaN 排除・任意 ML-DSA-65 署名を検証します（未署名は安全枠 50% 適用）。',
            style: TextStyle(fontSize: 12, height: 1.45, color: DaytoolColors.inkMuted),
          ),
          const SizedBox(height: 10),
          TextField(
            key: const ValueKey('simbench_import_json_field'),
            controller: _ctrl,
            maxLines: 6,
            onChanged: (_) {
              if (_inlineError != null) {
                setState(() => _inlineError = null);
              }
            },
            decoration: InputDecoration(
              hintText: '{"schema_version":1,"preset_id":"custom",...}',
              border: const OutlineInputBorder(),
              errorText: _inlineError,
            ),
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => _popOnce(null),
          child: const Text('キャンセル'),
        ),
        FilledButton(
          key: const ValueKey('simbench_import_submit_btn'),
          onPressed: _handleSubmit,
          child: const Text('検疫して起動'),
        ),
      ],
    );
  }
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({
    required this.title,
    required this.subtitle,
    required this.child,
  });

  final String title;
  final String subtitle;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: DaytoolColors.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: const BorderSide(color: DaytoolColors.border, width: 0.9),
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
                fontSize: 14,
                fontWeight: FontWeight.w700,
                color: DaytoolColors.ink,
              ),
            ),
            const SizedBox(height: 3),
            Text(
              subtitle,
              style: const TextStyle(
                fontSize: 11.5,
                height: 1.4,
                color: DaytoolColors.inkMuted,
              ),
            ),
            const SizedBox(height: 12),
            child,
          ],
        ),
      ),
    );
  }
}

class _TierOptionTile extends StatelessWidget {
  const _TierOptionTile({
    super.key,
    required this.tier,
    required this.selected,
    required this.onTap,
  });

  final SimBenchQualityTier tier;
  final bool selected;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: selected ? DaytoolColors.ink : DaytoolColors.background,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(
          color: selected ? DaytoolColors.ink : DaytoolColors.border,
          width: selected ? 1.4 : 0.9,
        ),
      ),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Wrap(
                spacing: 8,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    tier.shortLabel,
                    style: TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w700,
                      color: selected ? Colors.white : DaytoolColors.ink,
                    ),
                  ),
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                    decoration: BoxDecoration(
                      color: selected
                          ? Colors.white.withValues(alpha: 0.16)
                          : DaytoolColors.surface,
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(
                        color: selected ? Colors.white38 : DaytoolColors.border,
                      ),
                    ),
                    child: Text(
                      tier.badgeLabel,
                      style: TextStyle(
                        fontSize: 10.5,
                        fontWeight: FontWeight.w600,
                        color: selected ? Colors.white : DaytoolColors.inkMuted,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 4),
              Text(
                tier.specSummary,
                style: TextStyle(
                  fontSize: 11.5,
                  height: 1.35,
                  color: selected ? Colors.white70 : DaytoolColors.inkMuted,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _PresetRow extends StatelessWidget {
  const _PresetRow({
    super.key,
    required this.preset,
    required this.isActive,
    required this.onLaunch,
  });

  final SimBenchPreset preset;
  final bool isActive;
  final VoidCallback? onLaunch;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: DaytoolColors.background,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(9),
        side: BorderSide(
          color: isActive ? DaytoolColors.ink : DaytoolColors.border,
          width: isActive ? 1.2 : 0.8,
        ),
      ),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onLaunch,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
          child: Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      preset.titleJa,
                      style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w600,
                        color: DaytoolColors.ink,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '${preset.subtitleJa} · 推奨 ${preset.defaultTier.targetFps} Hz',
                      style: const TextStyle(
                        fontSize: 11.5,
                        color: DaytoolColors.inkMuted,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Icon(
                Icons.play_circle_outline_rounded,
                size: 22,
                color: onLaunch != null ? DaytoolColors.ink : DaytoolColors.inkMuted,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _StatusChip extends StatelessWidget {
  const _StatusChip({required this.label, required this.positive});

  final String label;
  final bool positive;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: DaytoolColors.background,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(
          color: positive ? DaytoolColors.border : DaytoolColors.warning,
        ),
      ),
      child: Text(
        label,
        style: TextStyle(
          fontSize: 11,
          fontWeight: FontWeight.w600,
          color: positive ? DaytoolColors.ink : DaytoolColors.warning,
        ),
      ),
    );
  }
}

class _NoticeBox extends StatelessWidget {
  const _NoticeBox({
    required this.text,
    required this.borderColor,
    required this.textColor,
    required this.icon,
    this.onDismiss,
  });

  final String text;
  final Color borderColor;
  final Color textColor;
  final IconData icon;
  final VoidCallback? onDismiss;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(11),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: borderColor, width: 0.9),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, size: 17, color: textColor),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              text,
              style: TextStyle(fontSize: 12, height: 1.4, color: textColor),
            ),
          ),
          if (onDismiss != null)
            IconButton(
              icon: Icon(Icons.close_rounded, size: 16, color: textColor),
              padding: EdgeInsets.zero,
              constraints: const BoxConstraints(minWidth: 24, minHeight: 24),
              visualDensity: VisualDensity.compact,
              tooltip: '閉じる',
              onPressed: onDismiss,
            ),
        ],
      ),
    );
  }
}
