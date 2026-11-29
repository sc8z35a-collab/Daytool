import 'dart:math' as math;

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/platform/device_spec_channel.dart';
import '../../../../core/theme/daytool_theme.dart';
import '../../../device_info/device_info_screen.dart';
import '../../../export_logs/export_logs_screen.dart';
import '../../domain/export_preset.dart';
import '../../state/export_settings_controller.dart';

class ExportSettingsPanel extends ConsumerStatefulWidget {
  const ExportSettingsPanel({super.key});

  @override
  ConsumerState<ExportSettingsPanel> createState() => _ExportSettingsPanelState();
}

class _ExportSettingsPanelState extends ConsumerState<ExportSettingsPanel> {
  final TextEditingController _customW = TextEditingController();
  final TextEditingController _customH = TextEditingController();

  @override
  void dispose() {
    _customW.dispose();
    _customH.dispose();
    super.dispose();
  }

  String _formatBitrate(int bps) {
    if (bps >= 1000000) {
      return '${(bps / 1000000).toStringAsFixed(bps >= 10000000 ? 1 : 2)} Mbps';
    }
    return '${(bps / 1000).round()} kbps';
  }

  double _bpsToLogSlider(int bps, int minBps, int maxBps) {
    final safeMin = math.max(100000, minBps).toDouble();
    final safeMax = math.max(safeMin + 100000, maxBps.toDouble());
    final clamped = bps.toDouble().clamp(safeMin, safeMax);
    final ratio = (math.log(clamped) - math.log(safeMin)) /
        (math.log(safeMax) - math.log(safeMin));
    return ratio.clamp(0.0, 1.0);
  }

  int _logSliderToBps(double t, int minBps, int maxBps) {
    final safeMin = math.max(100000, minBps).toDouble();
    final safeMax = math.max(safeMin + 100000, maxBps.toDouble());
    final raw = math.exp(
      math.log(safeMin) + t.clamp(0.0, 1.0) * (math.log(safeMax) - math.log(safeMin)),
    );
    // Round cleanly to 50 kbps (< 1 Mbps) or 100 kbps (>= 1 Mbps)
    final step = raw < 1000000 ? 50000 : 100000;
    return ((raw / step).round() * step).clamp(minBps, maxBps);
  }

  @override
  Widget build(BuildContext context) {
    final settings = ref.watch(exportSettingsControllerProvider);
    final ctrl = ref.read(exportSettingsControllerProvider.notifier);
    final dims = ref.watch(resolvedOutputDimensionsProvider);
    final predicted = ref.watch(predictedFileSizeProvider);
    final spec = ref.watch(deviceSpecProvider).asData?.value;
    final CodecCapability? cap = spec?.capabilityFor(settings.format.videoCodec);

    final hwSupported = settings.preferHardwareEncoder &&
        !settings.format.isProRes &&
        cap != null &&
        cap.supportsConfig(
          width: dims.width,
          height: dims.height,
          fps: settings.fps,
          bitrateBps: settings.effectiveVideoBitrateBps(dims),
        );

    final maxBitrateSliderBps = () {
      if (cap != null && cap.hardwareAccelerated && cap.maxBitrateBps > 0) {
        return math.max(cap.maxBitrateBps, settings.format.maxSwBitrateBps);
      }
      return settings.format.maxSwBitrateBps;
    }();

    return ListView(
      padding: const EdgeInsets.fromLTRB(14, 10, 14, 24),
      children: [
        // Real-time predicted file size & HW/SW encoder indicator card
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: DaytoolColors.surface,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: DaytoolColors.border, width: 0.75),
          ),
          child: Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      '予測ファイル容量',
                      style: TextStyle(fontSize: 11, color: DaytoolColors.inkMuted),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      formatBytesCompact(predicted.totalBytes),
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 18,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '映像 ${_formatBitrate(predicted.effectiveVideoBitrateBps)} / 音声 ${settings.format.audioCodec.label} ${_formatBitrate(predicted.effectiveAudioBitrateBps)}',
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 10,
                        color: DaytoolColors.inkSecondary,
                      ),
                    ),
                  ],
                ),
              ),
              Column(
                crossAxisAlignment: CrossAxisAlignment.end,
                children: [
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                    decoration: BoxDecoration(
                      color: hwSupported ? DaytoolColors.ink : DaytoolColors.background,
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(color: DaytoolColors.ink, width: 0.75),
                    ),
                    child: Text(
                      hwSupported ? 'HW MediaCodec' : 'SW Full GPL',
                      style: TextStyle(
                        fontSize: 10,
                        fontWeight: FontWeight.w600,
                        color: hwSupported
                            ? DaytoolColors.background
                            : DaytoolColors.ink,
                      ),
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    '${dims.width}×${dims.height} • ${settings.fps}fps',
                    style: DaytoolTheme.monoNumeric.copyWith(
                      fontSize: 10,
                      color: DaytoolColors.inkSecondary,
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),

        // 1. Export Format (8 formats with 20-30 char Japanese descriptions)
        const _SettingHeader('フォーマット'),
        const SizedBox(height: 6),
        ...ExportFormat.values.map((fmt) {
          final selected = settings.format == fmt;
          return Padding(
            padding: const EdgeInsets.only(bottom: 6),
            child: InkWell(
              onTap: () => ctrl.setFormat(fmt),
              borderRadius: BorderRadius.circular(8),
              child: Container(
                padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 9),
                decoration: BoxDecoration(
                  color: selected ? DaytoolColors.ink : DaytoolColors.surface,
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(
                    color: selected ? DaytoolColors.ink : DaytoolColors.border,
                    width: 0.75,
                  ),
                ),
                child: Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            fmt.label,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                              color: selected
                                  ? DaytoolColors.background
                                  : DaytoolColors.ink,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            fmt.descriptionJa,
                            style: TextStyle(
                              fontSize: 11,
                              color: selected
                                  ? DaytoolColors.background.withValues(alpha: 0.8)
                                  : DaytoolColors.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    Text(
                      fmt.audioCodec.label,
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 10,
                        color: selected
                            ? DaytoolColors.background.withValues(alpha: 0.8)
                            : DaytoolColors.inkMuted,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          );
        }),

        const SizedBox(height: 12),

        // 2. Fit Mode
        const _SettingHeader('収め方'),
        const SizedBox(height: 6),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: FitMode.values
              .map(
                (m) => ChoiceChip(
                  label: Text(m.labelJa),
                  selected: settings.fitMode == m,
                  onSelected: (_) => ctrl.setFitMode(m),
                ),
              )
              .toList(),
        ),
        const SizedBox(height: 14),

        // 3. Aspect Ratio + Custom W:H
        const _SettingHeader('アスペクト比'),
        const SizedBox(height: 6),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: AspectRatioPreset.values
              .map(
                (ar) => ChoiceChip(
                  label: Text(ar.label),
                  selected: settings.aspectRatioPreset == ar,
                  onSelected: (_) => ctrl.setAspectRatio(ar),
                ),
              )
              .toList(),
        ),
        if (settings.aspectRatioPreset == AspectRatioPreset.custom) ...[
          const SizedBox(height: 8),
          Row(
            children: [
              SizedBox(
                width: 72,
                child: TextField(
                  controller: _customW..text = settings.customAspectW.toString(),
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(labelText: '横 W'),
                ),
              ),
              const Padding(
                padding: EdgeInsets.symmetric(horizontal: 8),
                child: Text(':'),
              ),
              SizedBox(
                width: 72,
                child: TextField(
                  controller: _customH..text = settings.customAspectH.toString(),
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(labelText: '縦 H'),
                ),
              ),
              const SizedBox(width: 8),
              OutlinedButton(
                onPressed: () {
                  final w = int.tryParse(_customW.text.trim()) ?? settings.customAspectW;
                  final h = int.tryParse(_customH.text.trim()) ?? settings.customAspectH;
                  ctrl.setCustomAspectRatio(w, h);
                },
                child: const Text('適用'),
              ),
            ],
          ),
        ],
        const SizedBox(height: 14),

        // 4. Resolution
        _SettingHeader('解像度  (${dims.width}×${dims.height})'),
        const SizedBox(height: 6),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: ResolutionPreset.values
              .map(
                (r) => ChoiceChip(
                  label: Text(r.label),
                  selected: settings.resolutionPreset == r,
                  onSelected: (_) => ctrl.setResolution(r),
                ),
              )
              .toList(),
        ),
        const SizedBox(height: 14),

        // 5. FPS
        const _SettingHeader('フレームレート (FPS)'),
        const SizedBox(height: 6),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: kSupportedFpsOptions
              .map(
                (f) => ChoiceChip(
                  label: Text('$f fps'),
                  selected: settings.fps == f,
                  onSelected: (_) => ctrl.setFps(f),
                ),
              )
              .toList(),
        ),
        const SizedBox(height: 14),

        // 6. Bitrate Slider (Log scale) OR ProRes 4-profile snapped slider
        if (settings.format.isProRes) ...[
          _SettingHeader(
            'ProRes プロファイル: ${settings.proResProfile.label} (${_formatBitrate(settings.effectiveVideoBitrateBps(dims))})',
          ),
          const SizedBox(height: 4),
          Slider(
            min: 0,
            max: 3,
            divisions: 3,
            value: settings.proResProfile.profileId.toDouble(),
            label: settings.proResProfile.label,
            onChanged: (v) {
              final p = ProResProfile.values[v.round().clamp(0, 3)];
              ctrl.setProResProfile(p);
            },
          ),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: ProResProfile.values
                .map(
                  (p) => Text(
                    p.label,
                    style: DaytoolTheme.monoNumeric.copyWith(
                      fontSize: 10,
                      color: settings.proResProfile == p
                          ? DaytoolColors.ink
                          : DaytoolColors.inkMuted,
                    ),
                  ),
                )
                .toList(),
          ),
        ] else ...[
          _SettingHeader(
            '映像ビットレート: ${_formatBitrate(settings.effectiveVideoBitrateBps(dims))}',
          ),
          const SizedBox(height: 4),
          Slider(
            min: 0.0,
            max: 1.0,
            value: _bpsToLogSlider(
              settings.videoBitrateBps,
              ExportSettings.minBitrateBps,
              maxBitrateSliderBps,
            ),
            onChanged: (v) {
              ctrl.setVideoBitrateBps(
                _logSliderToBps(
                  v,
                  ExportSettings.minBitrateBps,
                  maxBitrateSliderBps,
                ),
              );
            },
          ),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                '100 kbps',
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 10,
                  color: DaytoolColors.inkMuted,
                ),
              ),
              if (cap != null && cap.hardwareAccelerated && cap.maxBitrateBps > 0)
                Flexible(
                  child: Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 6),
                    child: Text(
                      '端末HW上限 ${_formatBitrate(cap.maxBitrateBps)}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 10,
                        color: DaytoolColors.inkSecondary,
                      ),
                    ),
                  ),
                ),
              Text(
                _formatBitrate(maxBitrateSliderBps),
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 10,
                  color: DaytoolColors.inkMuted,
                ),
              ),
            ],
          ),
        ],

        const SizedBox(height: 16),

        // 7. Hardware Encoder Preference (default ON; turn OFF to force SW on problematic MediaCodec drivers)
        const _SettingHeader('エンコードエンジン'),
        const SizedBox(height: 6),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
          decoration: BoxDecoration(
            color: DaytoolColors.surface,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: DaytoolColors.border, width: 0.75),
          ),
          child: Row(
            children: [
              const Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'ハードウェアエンコード優先',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: DaytoolColors.ink,
                      ),
                    ),
                    SizedBox(height: 2),
                    Text(
                      '端末相性で書き出しが不安定な場合は OFF（SW固定）',
                      style: TextStyle(
                        fontSize: 11,
                        color: DaytoolColors.inkSecondary,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Switch(
                value: settings.preferHardwareEncoder,
                onChanged: ctrl.setPreferHardwareEncoder,
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _SettingHeader extends StatelessWidget {
  const _SettingHeader(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    return Text(
      text,
      style: const TextStyle(
        fontSize: 12,
        fontWeight: FontWeight.w600,
        color: DaytoolColors.inkSecondary,
      ),
    );
  }
}
