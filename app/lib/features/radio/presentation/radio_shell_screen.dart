import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/motion/daytool_motion.dart';
import '../../../core/theme/daytool_theme.dart';
import '../data/radio_models.dart';
import '../state/radio_controller.dart';

/// Main entry screen for **DAYTOOL Radio**.
///
/// Design invariants:
/// - Strictly non-rewindable / ephemeral broadcast: zero seek slider, zero rewind button,
///   zero playback history timeline.
/// - Forward-only 24-bit lossless FLAC aircheck recording (from tap Record until Stop).
/// - Two transparent quality tiers: Standard (5–7%/h) and Ultra (10–16%/h, up to 3.5 GB RAM).
/// - Pure DAYTOOL monochrome minimalist palette (`DaytoolColors`, `DaytoolTheme.monoNumeric`).
class RadioShellScreen extends ConsumerStatefulWidget {
  const RadioShellScreen({super.key});

  static const routeName = '/radio';

  @override
  ConsumerState<RadioShellScreen> createState() => _RadioShellScreenState();
}

class _RadioShellScreenState extends ConsumerState<RadioShellScreen> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      unawaited(
        ref.read(radioControllerProvider.notifier).ensureInitialized().catchError((_) {}),
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    final st = ref.watch(radioControllerProvider);
    final ctrl = ref.read(radioControllerProvider.notifier);

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        title: const Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.radio_rounded, size: 18),
            SizedBox(width: 8),
            Flexible(
              child: Text(
                'Radio',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 15,
                  fontWeight: FontWeight.w700,
                  letterSpacing: 1.0,
                ),
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: '環境・状態を再確認',
            icon: const Icon(Icons.refresh_rounded, size: 19),
            onPressed: st.busy ? null : ctrl.refreshEnvironment,
          ),
          const SizedBox(width: 4),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            // 1. Android 16/17+ 64-bit platform & native gate banner
            if (st.env != null && !st.env!.allowed) ...[
              _PlatformGateCard(env: st.env!),
              const SizedBox(height: 12),
            ],

            // 2. POCO F7 / HyperOS battery optimization warning banner
            if (st.env != null &&
                st.env!.isHyperOsDevice &&
                !st.env!.ignoringBatteryOptimizations) ...[
              _HyperOsBatteryBanner(onOpenSettings: ctrl.openBatterySettings),
              const SizedBox(height: 12),
            ],

            // 3. Transient error or saved aircheck notice
            if (st.error != null) ...[
              _MessageBanner(
                text: st.error!,
                isError: true,
                onDismiss: ctrl.clearBannerMessages,
              ),
              const SizedBox(height: 12),
            ] else if (st.notice != null) ...[
              _MessageBanner(
                text: st.notice!,
                isError: false,
                onDismiss: ctrl.clearBannerMessages,
              ),
              const SizedBox(height: 12),
            ],

            // 4. Non-Rewindable Live Broadcast Deck (ZERO seek/rewind controls)
            _LiveBroadcastDeck(
              state: st,
              onTogglePlay: ctrl.togglePlayback,
              onToggleAircheck: ctrl.toggleAircheckRecording,
            ),
            const SizedBox(height: 14),

            // 5. Two-Tier Quality Selector (Standard 5-7%/h vs Ultra 10-16%/h)
            _QualityTierCard(
              selected: st.qualityTier,
              recommendedUltraAllowed: st.env?.recommendedUltraAllowed ?? true,
              onSelect: ctrl.setQualityTier,
            ),
            const SizedBox(height: 14),

            // 6. Station Selector (5 curated ensemble stations)
            _StationSelectorSection(
              selectedStationId: st.stationId,
              onSelectStation: ctrl.selectStation,
            ),
            const SizedBox(height: 14),

            // 7. Real-Time Engine & Memory Telemetry Card (:radio_engine isolated process)
            _TelemetryCard(
              state: st,
            ),
            const SizedBox(height: 14),

            // 8. Saved 24-bit Lossless FLAC Airchecks
            _SavedAirchecksSection(airchecks: st.airchecks),
            const SizedBox(height: 14),

            // 9. Studio Instrument Packs (.rdpk, GitHub Releases SHA-256 verified)
            _StudioPacksCard(
              manifest: st.manifest,
              installedPacks: st.installedPacks,
              onDownload: ctrl.scheduleStudioPackDownload,
            ),
            const SizedBox(height: 14),

            // 10. CC-BY 3.0 & CC0 1.0 Audio Sample Credits
            _SampleCreditsCard(credits: st.manifest.credits),
          ],
        ),
      ),
    );
  }
}

class _PlatformGateCard extends StatelessWidget {
  const _PlatformGateCard({required this.env});

  final RadioEnvironment env;

  @override
  Widget build(BuildContext context) {
    return Container(
      key: const ValueKey('radio_gate_blocked_card'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: DaytoolColors.danger, width: 0.9),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Row(
            children: [
              Icon(Icons.error_outline_rounded, size: 17, color: DaytoolColors.danger),
              SizedBox(width: 8),
              Expanded(
                child: Text(
                  '動作要件を満たしていません',
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: DaytoolColors.danger,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          for (final reason in env.reasons)
            Padding(
              padding: const EdgeInsets.only(bottom: 4),
              child: Text(
                '• $reason',
                style: const TextStyle(
                  fontSize: 12,
                  color: DaytoolColors.inkSecondary,
                  height: 1.4,
                ),
              ),
            ),
        ],
      ),
    );
  }
}

class _HyperOsBatteryBanner extends StatelessWidget {
  const _HyperOsBatteryBanner({required this.onOpenSettings});

  final VoidCallback onOpenSettings;

  @override
  Widget build(BuildContext context) {
    return Container(
      key: const ValueKey('radio_hyperos_battery_banner'),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: DaytoolColors.warning, width: 0.8),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.battery_alert_rounded, size: 17, color: DaytoolColors.warning),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'HyperOS / POCO 端末の長時間バックグラウンド再生設定',
                  style: TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w600,
                    color: DaytoolColors.ink,
                  ),
                ),
                const SizedBox(height: 3),
                const Text(
                  '画面消灯時の停止を防ぐため、バッテリー設定を「制限なし」にすることを推奨します。',
                  style: TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary, height: 1.4),
                ),
                const SizedBox(height: 8),
                OutlinedButton(
                  onPressed: onOpenSettings,
                  child: const Text('バッテリー設定を開く'),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _MessageBanner extends StatelessWidget {
  const _MessageBanner({
    required this.text,
    required this.isError,
    required this.onDismiss,
  });

  final String text;
  final bool isError;
  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) {
    final color = isError ? DaytoolColors.danger : DaytoolColors.success;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: color, width: 0.8),
      ),
      child: Row(
        children: [
          Icon(
            isError ? Icons.warning_amber_rounded : Icons.check_circle_outline_rounded,
            size: 16,
            color: color,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              text,
              style: TextStyle(fontSize: 12, color: color, fontWeight: FontWeight.w500),
            ),
          ),
          IconButton(
            visualDensity: VisualDensity.compact,
            icon: const Icon(Icons.close_rounded, size: 16),
            onPressed: onDismiss,
          ),
        ],
      ),
    );
  }
}

class _LiveBroadcastDeck extends StatelessWidget {
  const _LiveBroadcastDeck({
    required this.state,
    required this.onTogglePlay,
    required this.onToggleAircheck,
  });

  final RadioState state;
  final VoidCallback onTogglePlay;
  final VoidCallback onToggleAircheck;

  @override
  Widget build(BuildContext context) {
    final tel = state.telemetry;
    final allowed = state.env?.allowed ?? true;
    final activeNames = tel.activeInstrumentIds
        .map(instrumentNameForId)
        .toList(growable: false);

    return Container(
      key: const ValueKey('radio_live_deck'),
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: state.playing ? DaytoolColors.ink : DaytoolColors.border,
          width: state.playing ? 1.1 : 0.75,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: state.playing ? DaytoolColors.ink : DaytoolColors.surfaceElevated,
                  borderRadius: BorderRadius.circular(4),
                ),
                child: Text(
                  state.playing ? 'ON AIR · LIVE' : 'STANDBY',
                  style: DaytoolTheme.monoNumeric.copyWith(
                    fontSize: 10.5,
                    fontWeight: FontWeight.w700,
                    color: state.playing ? DaytoolColors.background : DaytoolColors.inkSecondary,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              const Expanded(
                child: Text(
                  '巻き戻し不可・一度きりのリアルタイム生成',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            state.currentStation.name,
            style: const TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.w700,
              color: DaytoolColors.ink,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            state.playing
                ? '${formSectionLabel(tel.formSection)}  ·  ${keyLabelFromCode(tel.keyPc)}  ·  ${tel.bpm.toStringAsFixed(1)} BPM'
                : state.statusMessage,
            style: DaytoolTheme.monoNumeric.copyWith(
              fontSize: 12.5,
              color: DaytoolColors.inkSecondary,
            ),
          ),
          if (state.playing && activeNames.isNotEmpty) ...[
            const SizedBox(height: 10),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                for (final name in activeNames.take(6))
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                    decoration: BoxDecoration(
                      color: DaytoolColors.background,
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(color: DaytoolColors.border, width: 0.75),
                    ),
                    child: Text(
                      name,
                      style: const TextStyle(
                        fontSize: 11,
                        color: DaytoolColors.ink,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  ),
              ],
            ),
          ],
          const SizedBox(height: 14),
          Wrap(
            spacing: 10,
            runSpacing: 10,
            children: [
              FilledButton.icon(
                key: const ValueKey('radio_play_stop_btn'),
                onPressed: (!allowed || state.busy || state.loadingEnv) ? null : onTogglePlay,
                icon: Icon(
                  state.playing ? Icons.stop_rounded : Icons.play_arrow_rounded,
                  size: 19,
                ),
                label: Text(state.playing ? '停止して破棄' : 'ライブ受信を開始'),
              ),
              OutlinedButton.icon(
                key: const ValueKey('radio_aircheck_btn'),
                onPressed: (!state.playing || state.busy) ? null : onToggleAircheck,
                style: state.recording
                    ? OutlinedButton.styleFrom(
                        foregroundColor: DaytoolColors.danger,
                        side: const BorderSide(color: DaytoolColors.danger, width: 1.0),
                      )
                    : null,
                icon: Icon(
                  state.recording ? Icons.stop_circle_outlined : Icons.fiber_manual_record_rounded,
                  size: 17,
                  color: state.recording ? DaytoolColors.danger : DaytoolColors.ink,
                ),
                label: Text(
                  state.recording
                      ? '録音停止 (${_formatSec(tel.recordedSeconds)} · ${tel.recordedChapters}ch)'
                      : '24-bit FLAC 録音',
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          const Text(
            'エアチェック録音は押した瞬間から停止まで前方のみ 48kHz/24-bit FLAC で保存します（過去の遡り不可・チャプター自動刻印）。',
            style: TextStyle(fontSize: 11, color: DaytoolColors.inkMuted, height: 1.4),
          ),
        ],
      ),
    );
  }

  static String _formatSec(int seconds) {
    final safe = seconds < 0 ? 0 : seconds;
    final m = (safe ~/ 60).toString().padLeft(2, '0');
    final s = (safe % 60).toString().padLeft(2, '0');
    return '$m:$s';
  }
}

class _QualityTierCard extends StatelessWidget {
  const _QualityTierCard({
    required this.selected,
    required this.recommendedUltraAllowed,
    required this.onSelect,
  });

  final RadioQualityTier selected;
  final bool recommendedUltraAllowed;
  final ValueChanged<RadioQualityTier> onSelect;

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
          const Text(
            '音質・電力プロファイル',
            style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: DaytoolColors.ink),
          ),
          const SizedBox(height: 10),
          SegmentedButton<RadioQualityTier>(
            key: const ValueKey('radio_quality_selector'),
            segments: const [
              ButtonSegment<RadioQualityTier>(
                value: RadioQualityTier.standard,
                label: Text(
                  'Standard (5-7%/h)',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              ButtonSegment<RadioQualityTier>(
                value: RadioQualityTier.ultra,
                label: Text(
                  'Ultra (10-16%/h)',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ],
            selected: {selected},
            onSelectionChanged: (set) {
              if (set.isNotEmpty) onSelect(set.first);
            },
          ),
          const SizedBox(height: 8),
          Text(
            selected.specSummary,
            style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary),
          ),
          if (!recommendedUltraAllowed && selected == RadioQualityTier.ultra)
            const Padding(
              padding: EdgeInsets.only(top: 4),
              child: Text(
                '端末 RAM 容量に応じてメモリ上限は自動スケーリングされます。',
                style: TextStyle(fontSize: 11, color: DaytoolColors.warning),
              ),
            ),
        ],
      ),
    );
  }
}

class _StationSelectorSection extends StatelessWidget {
  const _StationSelectorSection({
    required this.selectedStationId,
    required this.onSelectStation,
  });

  final int selectedStationId;
  final ValueChanged<int> onSelectStation;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          '放送ステーション',
          style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: DaytoolColors.ink),
        ),
        const SizedBox(height: 8),
        for (final st in kRadioStations) ...[
          DaytoolPressable(
            onTap: () => onSelectStation(st.id),
            borderRadius: BorderRadius.circular(10),
            child: Container(
              key: ValueKey('radio_station_${st.id}'),
              margin: const EdgeInsets.only(bottom: 8),
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
              decoration: BoxDecoration(
                color: st.id == selectedStationId
                    ? DaytoolColors.background
                    : DaytoolColors.surface,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(
                  color: st.id == selectedStationId
                      ? DaytoolColors.ink
                      : DaytoolColors.border,
                  width: st.id == selectedStationId ? 1.1 : 0.75,
                ),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Wrap(
                          spacing: 8,
                          runSpacing: 2,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Text(
                              st.name,
                              style: const TextStyle(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w600,
                                color: DaytoolColors.ink,
                              ),
                            ),
                            Text(
                              st.genre,
                              style: const TextStyle(
                                fontSize: 11,
                                color: DaytoolColors.inkMuted,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 3),
                        Text(
                          st.description,
                          style: const TextStyle(
                            fontSize: 11.5,
                            color: DaytoolColors.inkSecondary,
                          ),
                        ),
                      ],
                    ),
                  ),
                  if (st.id == selectedStationId)
                    const Icon(Icons.graphic_eq_rounded, size: 18, color: DaytoolColors.ink),
                ],
              ),
            ),
          ),
        ],
      ],
    );
  }
}

class _TelemetryCard extends StatelessWidget {
  const _TelemetryCard({required this.state});

  final RadioState state;

  @override
  Widget build(BuildContext context) {
    final t = state.telemetry;
    final env = state.env;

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
          const Text(
            'システム・音響テレメトリ (:radio_engine)',
            style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: DaytoolColors.ink),
          ),
          const SizedBox(height: 10),
          _kv('出力パス', outputModeLabel(t.outputMode)),
          _kv('熱制御ティア', thermalTierLabel(t.thermalTier)),
          _kv('同時発音 / 先読み', '${t.activeVoices} voices  ·  ${t.bufferedScoreMs} ms'),
          _kv('音量 / True Peak', '${t.shortTermLufs.toStringAsFixed(1)} LUFS  ·  ${t.peakDbfs.toStringAsFixed(1)} dBFS'),
          _kv('Anon / mmap RAM', '${t.anonPoolMb.toStringAsFixed(1)} MB  ·  ${t.mmapActiveMb.toStringAsFixed(1)} MB (上限 3.5 GB)'),
          _kv('Ensemble Pit / XRuns', '${t.pitReadyCount} 楽器待機  ·  XRun ${t.xrunCount}'),
          _kv(
            'AI バックエンド',
            t.onnxActive
                ? 'ONNX Runtime INT4/INT8 (${t.lastInferMs} ms)'
                : 'Built-in Symbolic Scorer (${t.lastInferMs} ms)',
          ),
          if (env != null)
            _kv('導入済み .rdpk パック', '${env.installedPackCount} パック（未導入時は内蔵40楽器バンク使用）'),
        ],
      ),
    );
  }

  Widget _kv(String k, String v) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 5),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Expanded(
            flex: 4,
            child: Text(
              k,
              style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkMuted),
            ),
          ),
          const SizedBox(width: 8),
          Expanded(
            flex: 6,
            child: Text(
              v,
              style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5),
            ),
          ),
        ],
      ),
    );
  }
}

class _SavedAirchecksSection extends StatelessWidget {
  const _SavedAirchecksSection({required this.airchecks});

  final List<SavedAircheck> airchecks;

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
          const Text(
            '保存済み FLAC エアチェック (Music/DAYTOOL Radio)',
            style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: DaytoolColors.ink),
          ),
          const SizedBox(height: 8),
          if (airchecks.isEmpty)
            const Text(
              '録音されたエアチェックはまだありません。ライブ再生中に「24-bit FLAC 録音」を押すとチャプター付きで保存されます。',
              style: TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary, height: 1.4),
            )
          else ...[
            for (final item in airchecks.take(10))
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 5),
                child: Row(
                  children: [
                    const Icon(Icons.audio_file_outlined, size: 16, color: DaytoolColors.inkSecondary),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        item.displayName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 12, color: DaytoolColors.ink),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Text(
                      '${((item.sizeBytes < 0 ? 0 : item.sizeBytes) / (1024 * 1024)).toStringAsFixed(1)} MB',
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 11,
                        color: DaytoolColors.inkMuted,
                      ),
                    ),
                  ],
                ),
              ),
            if (airchecks.length > 10)
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text(
                  '他 ${airchecks.length - 10} 件（計 ${airchecks.length} 件）',
                  style: const TextStyle(fontSize: 11, color: DaytoolColors.inkMuted),
                ),
              ),
          ],
        ],
      ),
    );
  }
}

class _StudioPacksCard extends StatelessWidget {
  const _StudioPacksCard({
    required this.manifest,
    required this.installedPacks,
    required this.onDownload,
  });

  final RadioPackManifest manifest;
  final List<InstalledRadioPack> installedPacks;
  final ValueChanged<RadioPackCatalogEntry> onDownload;

  @override
  Widget build(BuildContext context) {
    final installedNames = installedPacks.map((e) => e.name).toSet();

    return Container(
      key: const ValueKey('radio_studio_packs_card'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: DaytoolColors.border, width: 0.75),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'スタジオ実録 40 楽器パック (.rdpk / SHA-256 検証)',
            style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: DaytoolColors.ink),
          ),
          const SizedBox(height: 6),
          const Text(
            '同梱の軽量40楽器スターターに加え、高精細マルチベロシティ版（Standard 16-bit / Ultra 24-bit）を GitHub Releases から取得できます。',
            style: TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary, height: 1.4),
          ),
          const SizedBox(height: 10),
          if (manifest.packs.isEmpty)
            const Text(
              'パックカタログ読込中または未同梱（内蔵40楽器バンク使用）',
              style: TextStyle(fontSize: 11.5, color: DaytoolColors.inkMuted),
            )
          else
            for (final pack in manifest.packs) ...[
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Text(
                      '${pack.tier.toUpperCase()} (${pack.format.toUpperCase()} · ${pack.instruments}楽器 · ${((pack.totalBytes < 0 ? 0 : pack.totalBytes) / (1024 * 1024)).toStringAsFixed(1)} MB)',
                      style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5),
                    ),
                    if (pack.bundled || installedNames.contains(pack.file))
                      const Text(
                        '導入済',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                          color: DaytoolColors.inkSecondary,
                        ),
                      )
                    else
                      OutlinedButton(
                        onPressed: () => onDownload(pack),
                        style: OutlinedButton.styleFrom(
                          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                          minimumSize: const Size(0, 30),
                        ),
                        child: const Text('取得 (UIDT)', style: TextStyle(fontSize: 11)),
                      ),
                  ],
                ),
              ),
            ],
        ],
      ),
    );
  }
}

class _SampleCreditsCard extends StatelessWidget {
  const _SampleCreditsCard({required this.credits});

  final List<RadioSampleCredit> credits;

  @override
  Widget build(BuildContext context) {
    final ccBy = credits.where((c) => c.license.toUpperCase().contains('CC-BY')).toList();
    final cc0Count = credits.where((c) => c.license.toUpperCase().contains('CC0')).length;

    return Container(
      key: const ValueKey('radio_sample_credits_card'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: DaytoolColors.border, width: 0.75),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            '音源ライセンス・クレジット (CC-BY 3.0 / CC0 1.0)',
            style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: DaytoolColors.ink),
          ),
          const SizedBox(height: 6),
          if (ccBy.isEmpty)
            const Text(
              'Salamander Grand Piano V3 — Alexander Holm (CC-BY 3.0) / Wurlitzer EP200 — Greg Sullivan (CC-BY 3.0) / VSCO 2 CE, VCSL, Virtuosity Drums, Karoryfer Samples, FreePats (CC0 1.0)',
              style: TextStyle(fontSize: 11, color: DaytoolColors.inkSecondary, height: 1.4),
            )
          else ...[
            for (final c in ccBy)
              Padding(
                padding: const EdgeInsets.only(bottom: 4),
                child: Text(
                  '• ${c.title} — ${c.author} (${c.license})',
                  style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary, height: 1.35),
                ),
              ),
            if (cc0Count > 0)
              Text(
                '• その他 $cc0Count 件の実録オーケストラ・民族・打楽器ライブラリ（CC0 1.0 Public Domain: VSCO 2 CE / VCSL / Virtuosity Drums / Karoryfer / FreePats）',
                style: const TextStyle(fontSize: 11, color: DaytoolColors.inkMuted, height: 1.35),
              ),
          ],
        ],
      ),
    );
  }
}
