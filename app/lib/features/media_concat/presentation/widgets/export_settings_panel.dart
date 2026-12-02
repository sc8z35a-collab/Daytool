import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/motion/daytool_motion.dart';
import '../../../../core/platform/device_spec_channel.dart';
import '../../../../core/theme/daytool_theme.dart';
import '../../../device_info/device_info_screen.dart';
import '../../../export_logs/export_logs_screen.dart';
import '../../domain/export_preset.dart';
import '../../domain/filename_pattern.dart';
import '../../state/export_settings_controller.dart';
import '../../state/timeline_controller.dart';

/// Streamlined, minimalist Export Settings Panel:
/// - Filename customization with live token preview and per-part delete buttons
/// - Format: H.264 (MP4) forced default only + "カスタマイズ" accordion for other 7 formats
/// - Aspect Ratio: Auto forced default only + "カスタマイズ" accordion for fixed/custom ratios
/// - Resolution: FHD (1080p) & QHD (1440p) primary + "カスタマイズ" accordion for 240p..8K
/// - FPS: Dynamic slider spanning the active codec's real supported min..max FPS
/// - Audio: container-compatible codec + bitrate (auto or fixed kbps)
/// - Bottom "その他" accordion: Fit Mode, Dynamic Aspect Switch (experimental), HW Encoder toggle
class ExportSettingsPanel extends ConsumerStatefulWidget {
  const ExportSettingsPanel({super.key});

  @override
  ConsumerState<ExportSettingsPanel> createState() =>
      _ExportSettingsPanelState();
}

class _ExportSettingsPanelState extends ConsumerState<ExportSettingsPanel> {
  final TextEditingController _customW = TextEditingController();
  final TextEditingController _customH = TextEditingController();
  final TextEditingController _filenameCtrl = TextEditingController();

  bool _showCustomFormat = false;
  bool _showCustomAspect = false;
  bool _showCustomResolution = false;
  bool _showOtherOptions = false;

  @override
  void initState() {
    super.initState();
    final initial = ref.read(exportSettingsControllerProvider);
    _filenameCtrl.text = initial.outputFilenamePattern;
    _customW.text = initial.customAspectW.toString();
    _customH.text = initial.customAspectH.toString();
  }

  @override
  void dispose() {
    _customW.dispose();
    _customH.dispose();
    _filenameCtrl.dispose();
    super.dispose();
  }

  String _formatBitrate(int bps) {
    final safe = bps < 0 ? 0 : bps;
    if (safe >= 1000000) {
      return '${(safe / 1000000).toStringAsFixed(safe >= 10000000 ? 1 : 2)} Mbps';
    }
    return '${(safe / 1000).round()} kbps';
  }

  double _bpsToLogSlider(int bps, int minBps, int maxBps) {
    final safeMin = math.max(100000, minBps).toDouble();
    final safeMax = math.max(safeMin + 100000, maxBps.toDouble());
    final clamped = bps.toDouble().clamp(safeMin, safeMax);
    final ratio =
        (math.log(clamped) - math.log(safeMin)) /
        (math.log(safeMax) - math.log(safeMin));
    return ratio.clamp(0.0, 1.0);
  }

  int _logSliderToBps(double t, int minBps, int maxBps) {
    final lo = math.min(minBps, maxBps);
    final hi = math.max(minBps, maxBps);
    final safeMin = math.max(100000, lo).toDouble();
    final safeMax = math.max(safeMin + 100000, hi.toDouble());
    final raw = math.exp(
      math.log(safeMin) +
          t.clamp(0.0, 1.0) * (math.log(safeMax) - math.log(safeMin)),
    );
    final step = raw < 1000000 ? 50000 : 100000;
    return ((raw / step).round() * step).clamp(lo, hi);
  }

  /// Writes [pattern] to both the text field and the settings controller.
  void _applyFilenamePattern(String pattern, {int? cursor}) {
    final clamped = ExportSettings.clampFilenamePattern(pattern);
    final offset = (cursor ?? clamped.length).clamp(0, clamped.length);
    _filenameCtrl.value = TextEditingValue(
      text: clamped,
      selection: TextSelection.collapsed(offset: offset),
    );
    ref
        .read(exportSettingsControllerProvider.notifier)
        .setOutputFilenamePattern(clamped);
  }

  /// Inserts a token at the text cursor (or at the end when the field was never focused).
  void _insertFilenameToken(String token) {
    final selection = _filenameCtrl.selection;
    final result = FilenamePatternEditor.insertToken(
      _filenameCtrl.text,
      token,
      cursor: selection.isValid ? selection.end : null,
    );
    if (result.pattern.length > ExportSettings.maxFilenamePatternLength) {
      HapticFeedback.heavyImpact();
      return;
    }
    HapticFeedback.selectionClick();
    _applyFilenamePattern(result.pattern, cursor: result.cursor);
  }

  void _removeFilenamePart(int index) {
    HapticFeedback.selectionClick();
    _applyFilenamePattern(
      FilenamePatternEditor.removePartAt(_filenameCtrl.text, index),
    );
  }

  /// Keeps the filename field in sync when the pattern changes outside this panel
  /// (draft restore, fresh-session reset, persisted pattern restore).
  void _syncFilenameField(String pattern) {
    if (_filenameCtrl.text == pattern) return;
    _filenameCtrl.value = TextEditingValue(
      text: pattern,
      selection: TextSelection.collapsed(offset: pattern.length),
    );
  }

  String _audioSummary(TargetAudioCodec codec, int audioBps) {
    if (!codec.hasAudioTrack) return '音声なし';
    if (codec == TargetAudioCodec.flac) {
      return 'FLAC 約${_formatBitrate(audioBps)}';
    }
    return '${codec.label} ${_formatBitrate(audioBps)}';
  }

  @override
  Widget build(BuildContext context) {
    ref.listen<String>(
      exportSettingsControllerProvider.select((s) => s.outputFilenamePattern),
      (_, next) => _syncFilenameField(next),
    );
    // Only when the applied custom ratio itself changes, so unapplied typing survives.
    ref.listen<(int, int)>(
      exportSettingsControllerProvider.select(
        (s) => (s.customAspectW, s.customAspectH),
      ),
      (_, next) {
        _customW.text = '${next.$1}';
        _customH.text = '${next.$2}';
      },
    );
    final settings = ref.watch(exportSettingsControllerProvider);
    final ctrl = ref.read(exportSettingsControllerProvider.notifier);
    final dims = ref.watch(resolvedOutputDimensionsProvider);
    final predicted = ref.watch(predictedFileSizeProvider);
    final fpsRange = ref.watch(codecFpsRangeProvider);
    final encoder = ref.watch(activePredictedEncoderProvider);
    final spec = ref.watch(deviceSpecProvider).asData?.value;
    final clips = ref.watch(timelineControllerProvider.select((s) => s.clips));
    final CodecCapability? cap = spec?.capabilityFor(
      settings.format.videoCodec,
    );

    final hwSupported = encoder.isHardware;
    final hasHwBitrateCap = settings.preferHardwareEncoder &&
        cap != null &&
        cap.available &&
        cap.hardwareAccelerated &&
        cap.maxBitrateBps > 0;
    final maxBitrateSliderBps = () {
      if (hasHwBitrateCap) {
        return math.min(
          math.max(ExportSettings.minBitrateBps, cap.maxBitrateBps),
          settings.format.maxSwBitrateBps,
        );
      }
      return settings.format.maxSwBitrateBps;
    }();

    final previewFilename = settings.resolveOutputFilename(
      clipCount: clips.isEmpty ? 1 : clips.length,
      firstClipName: clips.isNotEmpty ? clips.first.displayName : 'sample.mp4',
      resolvedDims: dims,
    );

    final safeMinFps = math.min(fpsRange.minFps, fpsRange.maxFps);
    final safeMaxFps = math.max(fpsRange.minFps, fpsRange.maxFps);
    final clampedFps = fpsRange.clampFps(settings.fps);
    final fpsCanSlide = safeMaxFps > safeMinFps;
    final sliderDivisions = math.max(1, safeMaxFps - safeMinFps);

    final audioCodec = settings.effectiveAudioCodec;
    final audioBps = settings.effectiveAudioBitrateBps(dims);
    final audioKbps = (audioBps / 1000).round();
    final filenameParts = FilenamePatternEditor.parse(
      settings.outputFilenamePattern,
    );

    return ListView(
      padding: const EdgeInsets.fromLTRB(14, 10, 14, 28),
      children: [
        // 0. Real-time 2-tier Predicted File Size & HW/SW Encoder Card
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: DaytoolColors.surface,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: DaytoolColors.border, width: 0.75),
          ),
          child: LayoutBuilder(
            builder: (context, constraints) => Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Wrap(
                        spacing: 6,
                        runSpacing: 3,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          const Text(
                            '予測ファイル容量',
                            style: TextStyle(
                              fontSize: 11,
                              color: DaytoolColors.inkMuted,
                            ),
                          ),
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 5,
                              vertical: 1,
                            ),
                            decoration: BoxDecoration(
                              color: DaytoolColors.background,
                              borderRadius: BorderRadius.circular(4),
                              border: Border.all(
                                color: DaytoolColors.border,
                                width: 0.6,
                              ),
                            ),
                            child: Text(
                              predicted.confidenceLabel,
                              style: const TextStyle(
                                fontSize: 9,
                                color: DaytoolColors.inkSecondary,
                                fontWeight: FontWeight.w500,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 3),
                      AnimatedMetricText(
                        formatBytesCompact(predicted.totalBytes),
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 19,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      if (predicted.totalBytes > 0 &&
                          predicted.minRangeBytes < predicted.maxRangeBytes) ...[
                        const SizedBox(height: 1),
                        Text(
                          '目安 ${formatBytesCompact(predicted.minRangeBytes)} 〜 ${formatBytesCompact(predicted.maxRangeBytes)}',
                          style: DaytoolTheme.monoNumeric.copyWith(
                            fontSize: 9.5,
                            color: DaytoolColors.inkMuted,
                          ),
                        ),
                      ],
                      const SizedBox(height: 2),
                      Text(
                        '映像 ${_formatBitrate(predicted.effectiveVideoBitrateBps)} / ${_audioSummary(audioCodec, audioBps)}',
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 10,
                          color: DaytoolColors.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                // Bounded so that, with large fonts, it wraps instead of overflowing the card
                ConstrainedBox(
                  constraints: BoxConstraints(maxWidth: constraints.maxWidth * 0.45),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.end,
                    children: [
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 3,
                        ),
                        decoration: BoxDecoration(
                          color: hwSupported
                              ? DaytoolColors.ink
                              : DaytoolColors.background,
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
                        '${dims.width}×${dims.height} • ${clampedFps}fps',
                        textAlign: TextAlign.end,
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 10,
                          color: DaytoolColors.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),

        // 1. Output Filename Customization
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 6,
          runSpacing: 4,
          children: [
            const _SettingHeader('ファイル名カスタマイズ'),
            if (settings.outputFilenamePattern !=
                ExportSettings.defaultFilenamePattern)
              _MiniActionButton(
                key: const ValueKey('filename_reset_btn'),
                icon: Icons.restart_alt_rounded,
                label: '初期値に戻す',
                onTap: () => _applyFilenamePattern(
                  ExportSettings.defaultFilenamePattern,
                ),
              ),
          ],
        ),
        const SizedBox(height: 6),
        TextField(
          key: const ValueKey('filename_pattern_field'),
          controller: _filenameCtrl,
          style: DaytoolTheme.monoNumeric.copyWith(fontSize: 12),
          inputFormatters: [
            LengthLimitingTextInputFormatter(
              ExportSettings.maxFilenamePatternLength,
            ),
          ],
          decoration: InputDecoration(
            hintText: ExportSettings.defaultFilenamePattern,
            hintStyle: const TextStyle(
              fontSize: 11.5,
              color: DaytoolColors.inkMuted,
            ),
            suffixText: '.${settings.format.container}',
            suffixStyle: DaytoolTheme.monoNumeric.copyWith(
              fontSize: 11,
              color: DaytoolColors.inkMuted,
            ),
            suffixIcon: settings.outputFilenamePattern.isEmpty
                ? null
                : IconButton(
                    key: const ValueKey('filename_clear_btn'),
                    tooltip: 'すべて消去',
                    icon: const Icon(
                      Icons.close_rounded,
                      size: 16,
                      color: DaytoolColors.inkSecondary,
                    ),
                    onPressed: () => _applyFilenamePattern(''),
                  ),
          ),
          onChanged: ctrl.setOutputFilenamePattern,
        ),
        if (filenameParts.isNotEmpty) ...[
          const SizedBox(height: 8),
          const Text(
            '現在の構成（× で削除）',
            style: TextStyle(fontSize: 10, color: DaytoolColors.inkMuted),
          ),
          const SizedBox(height: 4),
          Wrap(
            spacing: 5,
            runSpacing: 5,
            children: [
              for (var i = 0; i < filenameParts.length; i++)
                _FilenamePartChip(
                  key: ValueKey('filename_part_$i'),
                  part: filenameParts[i],
                  onDelete: () => _removeFilenamePart(i),
                ),
            ],
          ),
        ],
        const SizedBox(height: 8),
        Wrap(
          spacing: 5,
          runSpacing: 5,
          children: [
            for (final token in kFilenameTokens)
              InkWell(
                key: ValueKey('filename_token_${token.token}'),
                onTap: () => _insertFilenameToken(token.token),
                borderRadius: BorderRadius.circular(5),
                child: Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 7,
                    vertical: 3,
                  ),
                  decoration: BoxDecoration(
                    color: DaytoolColors.surface,
                    borderRadius: BorderRadius.circular(5),
                    border: Border.all(color: DaytoolColors.border, width: 0.7),
                  ),
                  child: Text(
                    '+${token.labelJa}',
                    style: const TextStyle(
                      fontSize: 10,
                      color: DaytoolColors.inkSecondary,
                      fontWeight: FontWeight.w500,
                    ),
                  ),
                ),
              ),
          ],
        ),
        const SizedBox(height: 4),
        Text(
          '保存名: $previewFilename',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: DaytoolTheme.monoNumeric.copyWith(
            fontSize: 10.5,
            color: DaytoolColors.inkMuted,
          ),
        ),
        const SizedBox(height: 16),

        // 2. Format: H.264 (MP4) primary forced default ONLY + "カスタマイズ" below
        const _SettingHeader('フォーマット'),
        const SizedBox(height: 6),
        _FormatCard(
          format: ExportFormat.h264Mp4,
          selected: settings.format == ExportFormat.h264Mp4,
          audioLabel: settings.format == ExportFormat.h264Mp4
              ? audioCodec.label
              : null,
          onTap: () => ctrl.setFormat(ExportFormat.h264Mp4),
        ),
        if (settings.format != ExportFormat.h264Mp4 && !_showCustomFormat) ...[
          const SizedBox(height: 6),
          _FormatCard(
            format: settings.format,
            selected: true,
            audioLabel: audioCodec.label,
            onTap: () => setState(() => _showCustomFormat = true),
          ),
        ],
        const SizedBox(height: 6),
        _CustomizeToggleButton(
          key: const ValueKey('customize_format_btn'),
          label: 'カスタマイズ',
          activeBadge: settings.format != ExportFormat.h264Mp4
              ? settings.format.label
              : null,
          expanded: _showCustomFormat,
          onTap: () => setState(() => _showCustomFormat = !_showCustomFormat),
        ),
        AnimatedAccordion(
          expanded: _showCustomFormat,
          child: Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Column(
              children: ExportFormat.values
                  .where((f) => f != ExportFormat.h264Mp4)
                  .map(
                    (fmt) => Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: _FormatCard(
                        format: fmt,
                        selected: settings.format == fmt,
                        audioLabel: settings.format == fmt
                            ? audioCodec.label
                            : null,
                        onTap: () => ctrl.setFormat(fmt),
                      ),
                    ),
                  )
                  .toList(),
            ),
          ),
        ),
        const SizedBox(height: 16),

        // 3. Aspect Ratio: Auto primary forced default ONLY + "カスタマイズ" button
        const _SettingHeader('アスペクト比'),
        const SizedBox(height: 6),
        Wrap(
          spacing: 8,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            ChoiceChip(
              label: const Text('自動（元比率保持）'),
              selected: settings.aspectRatioPreset == AspectRatioPreset.auto,
              onSelected: (_) => ctrl.setAspectRatio(AspectRatioPreset.auto),
            ),
            _CustomizeToggleButton(
              key: const ValueKey('customize_aspect_btn'),
              label: 'カスタマイズ',
              activeBadge:
                  settings.aspectRatioPreset != AspectRatioPreset.auto
                  ? (settings.aspectRatioPreset == AspectRatioPreset.custom
                        ? '${settings.customAspectW}:${settings.customAspectH}'
                        : settings.aspectRatioPreset.label)
                  : null,
              expanded: _showCustomAspect,
              onTap: () =>
                  setState(() => _showCustomAspect = !_showCustomAspect),
            ),
          ],
        ),
        AnimatedAccordion(
          expanded: _showCustomAspect,
          child: Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: AspectRatioPreset.values
                      .where((ar) => ar != AspectRatioPreset.auto)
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
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      SizedBox(
                        width: 72,
                        child: TextField(
                          controller: _customW,
                          keyboardType: TextInputType.number,
                          inputFormatters: [
                            FilteringTextInputFormatter.digitsOnly,
                            LengthLimitingTextInputFormatter(2),
                          ],
                          decoration: const InputDecoration(labelText: '横 W'),
                        ),
                      ),
                      const Text(':'),
                      SizedBox(
                        width: 72,
                        child: TextField(
                          controller: _customH,
                          keyboardType: TextInputType.number,
                          inputFormatters: [
                            FilteringTextInputFormatter.digitsOnly,
                            LengthLimitingTextInputFormatter(2),
                          ],
                          decoration: const InputDecoration(labelText: '縦 H'),
                        ),
                      ),
                      OutlinedButton(
                        onPressed: () {
                          final rawW =
                              int.tryParse(_customW.text.trim()) ??
                              settings.customAspectW;
                          final rawH =
                              int.tryParse(_customH.text.trim()) ??
                              settings.customAspectH;
                          final clampedW = rawW.clamp(1, 99);
                          final clampedH = rawH.clamp(1, 99);
                          _customW.text = '$clampedW';
                          _customH.text = '$clampedH';
                          ctrl.setCustomAspectRatio(clampedW, clampedH);
                        },
                        child: const Text('適用'),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),

        // 4. Resolution: FHD & QHD primary + "カスタマイズ" for 240p, 360p, HD, 4K, 8K
        _SettingHeader('解像度  (${dims.width}×${dims.height})'),
        const SizedBox(height: 6),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            ChoiceChip(
              label: const Text('FHD (1080p)'),
              selected: settings.resolutionPreset == ResolutionPreset.p1080,
              onSelected: (_) => ctrl.setResolution(ResolutionPreset.p1080),
            ),
            ChoiceChip(
              label: const Text('QHD (1440p)'),
              selected: settings.resolutionPreset == ResolutionPreset.p1440,
              onSelected: (_) => ctrl.setResolution(ResolutionPreset.p1440),
            ),
          ],
        ),
        const SizedBox(height: 6),
        _CustomizeToggleButton(
          key: const ValueKey('customize_resolution_btn'),
          label: 'カスタマイズ',
          activeBadge:
              (settings.resolutionPreset != ResolutionPreset.p1080 &&
                  settings.resolutionPreset != ResolutionPreset.p1440)
              ? settings.resolutionPreset.label
              : null,
          expanded: _showCustomResolution,
          onTap: () =>
              setState(() => _showCustomResolution = !_showCustomResolution),
        ),
        AnimatedAccordion(
          expanded: _showCustomResolution,
          child: Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Wrap(
              spacing: 6,
              runSpacing: 6,
              children: ResolutionPreset.values
                  .where(
                    (r) =>
                        r != ResolutionPreset.p1080 &&
                        r != ResolutionPreset.p1440,
                  )
                  .map(
                    (r) => ChoiceChip(
                      label: Text(r.label),
                      selected: settings.resolutionPreset == r,
                      onSelected: (_) => ctrl.setResolution(r),
                    ),
                  )
                  .toList(),
            ),
          ),
        ),
        const SizedBox(height: 16),

        // 5. Dynamic Codec Min-to-Max FPS Slider
        Row(
          children: [
            const Expanded(child: _SettingHeader('フレームレート (FPS)')),
            const SizedBox(width: 8),
            AnimatedMetricText(
              '$clampedFps fps',
              style: DaytoolTheme.monoNumeric.copyWith(
                fontSize: 13,
                fontWeight: FontWeight.w700,
              ),
            ),
          ],
        ),
        const SizedBox(height: 2),
        Text(
          '${fpsRange.sourceLabel}: $safeMinFps〜$safeMaxFps fps',
          style: DaytoolTheme.monoNumeric.copyWith(
            fontSize: 10,
            color: DaytoolColors.inkMuted,
          ),
        ),
        Slider(
          key: const ValueKey('fps_slider'),
          min: safeMinFps.toDouble(),
          max: math.max(safeMinFps + 1, safeMaxFps).toDouble(),
          divisions: sliderDivisions,
          value: clampedFps.toDouble().clamp(
            safeMinFps.toDouble(),
            math.max(safeMinFps + 1, safeMaxFps).toDouble(),
          ),
          label: '$clampedFps fps',
          onChanged: fpsCanSlide
              ? (v) {
                  final rounded = v.round();
                  if (rounded != clampedFps) {
                    if (kStandardFpsMarks.contains(rounded)) {
                      HapticFeedback.selectionClick();
                    }
                    ctrl.setFps(rounded);
                  }
                }
              : null,
        ),
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(
              '$safeMinFps fps',
              style: DaytoolTheme.monoNumeric.copyWith(
                fontSize: 10,
                color: DaytoolColors.inkMuted,
              ),
            ),
            Flexible(
              child: SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: fpsRange.availableMarks.map((mark) {
                    final active = clampedFps == mark;
                    return Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 2),
                      child: InkWell(
                        onTap: () {
                          HapticFeedback.selectionClick();
                          ctrl.setFps(mark);
                        },
                        borderRadius: BorderRadius.circular(4),
                        child: Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 6,
                            vertical: 2,
                          ),
                          decoration: BoxDecoration(
                            color: active
                                ? DaytoolColors.ink
                                : DaytoolColors.surface,
                            borderRadius: BorderRadius.circular(4),
                            border: Border.all(
                              color: active
                                  ? DaytoolColors.ink
                                  : DaytoolColors.border,
                              width: 0.7,
                            ),
                          ),
                          child: Text(
                            '$mark',
                            style: DaytoolTheme.monoNumeric.copyWith(
                              fontSize: 9.5,
                              color: active
                                  ? DaytoolColors.background
                                  : DaytoolColors.inkSecondary,
                            ),
                          ),
                        ),
                      ),
                    );
                  }).toList(),
                ),
              ),
            ),
            Text(
              '$safeMaxFps fps',
              style: DaytoolTheme.monoNumeric.copyWith(
                fontSize: 10,
                color: DaytoolColors.inkMuted,
              ),
            ),
          ],
        ),
        const SizedBox(height: 16),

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
              if (hasHwBitrateCap)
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

        // 7. Audio codec (container-compatible) & audio bitrate
        Row(
          children: [
            const Expanded(child: _SettingHeader('音声コーデック')),
            const SizedBox(width: 8),
            Flexible(
              child: Text(
                _audioSummary(audioCodec, audioBps),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                textAlign: TextAlign.end,
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 6),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            for (final codec in settings.format.supportedAudioCodecs)
              ChoiceChip(
                key: ValueKey('audio_codec_${codec.id}'),
                label: Text(
                  codec == settings.format.defaultAudioCodec
                      ? '${codec.label}（推奨）'
                      : codec.label,
                ),
                selected: audioCodec == codec,
                onSelected: (_) => ctrl.setAudioCodec(codec),
              ),
          ],
        ),
        const SizedBox(height: 4),
        Text(
          audioCodec.descriptionJa,
          style: const TextStyle(
            fontSize: 10.5,
            color: DaytoolColors.inkSecondary,
          ),
        ),
        const SizedBox(height: 12),
        if (audioCodec.hasSelectableBitrate) ...[
          _SettingHeader(
            '音声ビットレート: $audioKbps kbps${settings.isAudioBitrateAuto ? '（自動）' : ''}',
          ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              ChoiceChip(
                key: const ValueKey('audio_bitrate_auto'),
                label: const Text('自動'),
                selected: settings.isAudioBitrateAuto,
                onSelected: (_) => ctrl.setAudioBitrateKbps(null),
              ),
              for (final kbps in audioCodec.bitrateOptionsKbps)
                ChoiceChip(
                  key: ValueKey('audio_bitrate_$kbps'),
                  label: Text('$kbps'),
                  selected: !settings.isAudioBitrateAuto && audioKbps == kbps,
                  onSelected: (_) => ctrl.setAudioBitrateKbps(kbps),
                ),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            settings.isAudioBitrateAuto
                ? '自動: 通常 ${audioCodec.autoHighKbps} kbps / 映像 500 kbps 未満では ${audioCodec.autoLowKbps} kbps'
                : '単位 kbps。高いほど高音質・大容量',
            style: const TextStyle(fontSize: 10, color: DaytoolColors.inkMuted),
          ),
        ] else if (audioCodec.hasAudioTrack)
          Text(
            audioCodec == TargetAudioCodec.pcmS16le
                ? '音声ビットレート: 非圧縮のため固定（1,536 kbps / 48 kHz・16-bit・ステレオ）'
                : '音声ビットレート: 可逆圧縮のため内容によって変動（目安 約 ${(audioCodec.nominalBps / 1000).round()} kbps）',
            style: const TextStyle(
              fontSize: 10.5,
              color: DaytoolColors.inkSecondary,
            ),
          ),

        const SizedBox(height: 18),

        // 8. Bottom "その他" expandable section: Fit Mode, Experimental Dynamic Aspect, HW Encoder
        _CustomizeToggleButton(
          key: const ValueKey('other_settings_btn'),
          label: 'その他',
          activeBadge: settings.fitMode.labelJa,
          expanded: _showOtherOptions,
          onTap: () => setState(() => _showOtherOptions = !_showOtherOptions),
        ),
        AnimatedAccordion(
          expanded: _showOtherOptions,
          child: Padding(
            padding: const EdgeInsets.only(top: 10),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                // Fit Mode (moved inside bottom "その他" per specification)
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
                const SizedBox(height: 12),

                // Experimental Dynamic Aspect Switch for Auto + H.264/HEVC
                if (settings.aspectRatioPreset == AspectRatioPreset.auto &&
                    settings.format.supportsDynamicAspectSwitch) ...[
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 8,
                    ),
                    decoration: BoxDecoration(
                      color: DaytoolColors.surface,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(
                        color: DaytoolColors.border,
                        width: 0.75,
                      ),
                    ),
                    child: Row(
                      children: [
                        const Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                '動的アスペクト比切替（実験的）',
                                style: TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w600,
                                  color: DaytoolColors.ink,
                                ),
                              ),
                              SizedBox(height: 2),
                              Text(
                                '縦横混在時にフレーム解像度自体を途中切替（avc3/hev1。一部ギャラリー・SNS非対応）',
                                style: TextStyle(
                                  fontSize: 10.5,
                                  color: DaytoolColors.inkSecondary,
                                ),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(width: 8),
                        Switch(
                          key: const ValueKey('dynamic_aspect_switch'),
                          value: settings.autoDynamicAspectSwitch,
                          onChanged: ctrl.setAutoDynamicAspectSwitch,
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 10),
                ],

                // Hardware Encoder Preference
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  decoration: BoxDecoration(
                    color: DaytoolColors.surface,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(
                      color: DaytoolColors.border,
                      width: 0.75,
                    ),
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
                        key: const ValueKey('hw_encoder_switch'),
                        value: settings.preferHardwareEncoder,
                        onChanged: ctrl.setPreferHardwareEncoder,
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _FormatCard extends StatelessWidget {
  const _FormatCard({
    required this.format,
    required this.selected,
    required this.onTap,
    this.audioLabel,
  });

  final ExportFormat format;
  final bool selected;
  final VoidCallback onTap;

  /// Audio codec label to show (the effective one for the selected format);
  /// defaults to the container's recommended codec.
  final String? audioLabel;

  @override
  Widget build(BuildContext context) {
    return DaytoolPressable(
      onTap: onTap,
      borderRadius: BorderRadius.circular(8),
      child: AnimatedContainer(
        duration: DaytoolMotion.fast,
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
                    format.label,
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
                    format.descriptionJa,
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
            const SizedBox(width: 8),
            Flexible(
              flex: 0,
              child: Text(
                audioLabel ?? format.defaultAudioCodec.label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 10,
                  color: selected
                      ? DaytoolColors.background.withValues(alpha: 0.8)
                      : DaytoolColors.inkMuted,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _CustomizeToggleButton extends StatelessWidget {
  const _CustomizeToggleButton({
    super.key,
    required this.label,
    required this.expanded,
    required this.onTap,
    this.activeBadge,
  });

  final String label;
  final bool expanded;
  final VoidCallback onTap;
  final String? activeBadge;

  @override
  Widget build(BuildContext context) {
    return DaytoolPressable(
      onTap: onTap,
      borderRadius: BorderRadius.circular(8),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
        decoration: BoxDecoration(
          color: DaytoolColors.background,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(
            color: expanded ? DaytoolColors.ink : DaytoolColors.borderStrong,
            width: 0.8,
          ),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Flexible(
              child: Text(
                label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: DaytoolColors.ink,
                ),
              ),
            ),
            if (activeBadge != null) ...[
              const SizedBox(width: 8),
              Flexible(
                child: Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 6,
                    vertical: 1,
                  ),
                  decoration: BoxDecoration(
                    color: DaytoolColors.surface,
                    borderRadius: BorderRadius.circular(4),
                    border: Border.all(color: DaytoolColors.border, width: 0.6),
                  ),
                  child: Text(
                    activeBadge!,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 10,
                      color: DaytoolColors.inkSecondary,
                    ),
                  ),
                ),
              ),
            ],
            const SizedBox(width: 6),
            AnimatedRotation(
              turns: expanded ? 0.5 : 0.0,
              duration: DaytoolMotion.fast,
              curve: DaytoolMotion.snappy,
              child: const Icon(
                Icons.keyboard_arrow_down_rounded,
                size: 18,
                color: DaytoolColors.inkSecondary,
              ),
            ),
          ],
        ),
      ),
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

/// One part of the filename pattern with an × delete button.
class _FilenamePartChip extends StatelessWidget {
  const _FilenamePartChip({
    super.key,
    required this.part,
    required this.onDelete,
  });

  final FilenamePart part;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final label = part.labelJa;
    return Container(
      padding: const EdgeInsets.only(left: 8),
      decoration: BoxDecoration(
        color: part.isToken ? DaytoolColors.surface : DaytoolColors.background,
        borderRadius: BorderRadius.circular(6),
        border: Border.all(
          color: part.isToken
              ? DaytoolColors.borderStrong
              : DaytoolColors.border,
          width: 0.75,
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 160),
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: part.isToken
                  ? const TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w600,
                      color: DaytoolColors.ink,
                    )
                  : DaytoolTheme.monoNumeric.copyWith(
                      fontSize: 11,
                      color: DaytoolColors.inkSecondary,
                    ),
            ),
          ),
          Semantics(
            button: true,
            label: '「$label」を削除',
            child: InkResponse(
              onTap: onDelete,
              radius: 16,
              child: const Padding(
                padding: EdgeInsets.fromLTRB(4, 5, 6, 5),
                child: Icon(
                  Icons.close_rounded,
                  size: 14,
                  color: DaytoolColors.inkSecondary,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _MiniActionButton extends StatelessWidget {
  const _MiniActionButton({
    super.key,
    required this.icon,
    required this.label,
    required this.onTap,
  });

  final IconData icon;
  final String label;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(5),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 3),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 13, color: DaytoolColors.inkSecondary),
            const SizedBox(width: 3),
            Text(
              label,
              style: const TextStyle(
                fontSize: 10.5,
                color: DaytoolColors.inkSecondary,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
