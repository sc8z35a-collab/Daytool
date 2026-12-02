import 'dart:math' as math;

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/theme/daytool_theme.dart';
import '../../domain/media_clip.dart';
import '../../domain/timeline_math.dart';
import '../../state/timeline_controller.dart';

/// Precision 0.05s (50ms tick) duration and video trim editor with batch apply actions.
class ClipTrimSheet extends ConsumerStatefulWidget {
  const ClipTrimSheet({super.key, required this.clipId});

  final String clipId;

  @override
  ConsumerState<ClipTrimSheet> createState() => _ClipTrimSheetState();
}

class _ClipTrimSheetState extends ConsumerState<ClipTrimSheet> {
  final TextEditingController _directInputCtrl = TextEditingController();
  late final TimelineController _timelineCtrl;

  @override
  void initState() {
    super.initState();
    _timelineCtrl = ref.read(timelineControllerProvider.notifier);
    Future.microtask(() {
      if (!mounted) return;
      _timelineCtrl.ensureMetadataProbed(widget.clipId);
    });
  }

  @override
  void dispose() {
    _timelineCtrl.endEditGesture();
    _directInputCtrl.dispose();
    super.dispose();
  }

  void _applyDirectSeconds(MediaClip clip) {
    final parsed = double.tryParse(_directInputCtrl.text.trim());
    if (parsed == null || !parsed.isFinite || parsed <= 0) return;
    if (!clip.isVideo) {
      final rawTicks = (parsed * 20.0).clamp(
        kMinClipTicks.toDouble(),
        kMaxImageTicks.toDouble(),
      );
      _timelineCtrl.updateImageDurationTicks(clip.id, rawTicks.round());
    } else {
      final maxT = math.max(kMinClipTicks, clip.sourceTotalTicks);
      final safeStart = clip.trimStartTicks.clamp(0, maxT - kMinClipTicks);
      final maxSpan = math.max(kMinClipTicks, maxT - safeStart);
      final rawTicks = (parsed * 20.0).clamp(
        kMinClipTicks.toDouble(),
        maxSpan.toDouble(),
      );
      final end = (safeStart + rawTicks.round()).clamp(
        safeStart + kMinClipTicks,
        maxT,
      );
      _timelineCtrl.updateVideoTrimTicks(clip.id, safeStart, end);
    }
  }

  @override
  Widget build(BuildContext context) {
    final timeline = ref.watch(timelineControllerProvider);
    final idx = timeline.clips.indexWhere((c) => c.id == widget.clipId);
    if (idx < 0) {
      return const SizedBox(height: 120, child: Center(child: Text('素材が見つかりません')));
    }
    final clip = timeline.clips[idx];
    final ctrl = ref.read(timelineControllerProvider.notifier);
    final selectedCount = timeline.selectedIds.length;

    return SafeArea(
      child: Padding(
        padding: EdgeInsets.only(
          left: 16,
          right: 16,
          top: 14,
          bottom: MediaQuery.of(context).viewInsets.bottom + 16,
        ),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      clip.displayName,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w600),
                    ),
                  ),
                  IconButton(
                    tooltip: '削除',
                    icon: const Icon(Icons.delete_outline, size: 19, color: DaytoolColors.danger),
                    onPressed: () {
                      ctrl.removeClip(clip.id);
                      if (ModalRoute.of(context)?.isCurrent ?? false) {
                        Navigator.of(context).pop();
                      }
                    },
                  ),
                ],
              ),
              const SizedBox(height: 4),
              Text(
                clip.isVideo
                    ? '動画 • 元尺 ${TimelineMath.formatTicks(clip.sourceTotalTicks)} • 出力 ${TimelineMath.formatTicks(clip.effectiveTicks)}'
                    : '画像 • 表示時間 ${TimelineMath.formatTicks(clip.effectiveTicks)}（0.05s刻み）',
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 12,
                  color: DaytoolColors.inkSecondary,
                ),
              ),
              const SizedBox(height: 14),
              if (!clip.isVideo) ...[
                _StepperRow(
                  label: '表示時間',
                  valueLabel: TimelineMath.formatTicks(clip.durationTicks),
                  onStep: (deltaTicks) => ctrl.updateImageDurationTicks(
                    clip.id,
                    clip.durationTicks + deltaTicks,
                  ),
                ),
                Slider(
                  min: kMinClipTicks.toDouble(),
                  max: 600, // 30.00s comfortable slider span (direct input goes up to 600s)
                  divisions: 599,
                  value: clip.durationTicks.clamp(kMinClipTicks, 600).toDouble(),
                  // One drag = one undo step
                  onChangeStart: (_) => ctrl.beginEditGesture(),
                  onChangeEnd: (_) => ctrl.endEditGesture(),
                  onChanged: (v) => ctrl.updateImageDurationTicks(clip.id, v.round()),
                ),
              ] else ...[
                _StepperRow(
                  label: '開始 (IN)',
                  valueLabel: TimelineMath.formatTicks(clip.trimStartTicks),
                  onStep: (delta) => ctrl.updateVideoTrimTicks(
                    clip.id,
                    clip.trimStartTicks + delta,
                    clip.trimEndTicks,
                  ),
                ),
                const SizedBox(height: 8),
                _StepperRow(
                  label: '終了 (OUT)',
                  valueLabel: TimelineMath.formatTicks(clip.trimEndTicks),
                  onStep: (delta) => ctrl.updateVideoTrimTicks(
                    clip.id,
                    clip.trimStartTicks,
                    clip.trimEndTicks + delta,
                  ),
                ),
                if (clip.sourceTotalTicks > kMinClipTicks) ...[
                  const SizedBox(height: 6),
                  Builder(
                    builder: (_) {
                      final maxD = clip.sourceTotalTicks.toDouble();
                      final startD = clip.trimStartTicks.toDouble().clamp(0.0, maxD);
                      final endD = clip.trimEndTicks.toDouble().clamp(startD, maxD);
                      return RangeSlider(
                        min: 0,
                        max: maxD,
                        divisions: clip.sourceTotalTicks.clamp(1, 2000),
                        values: RangeValues(startD, endD),
                        onChangeStart: (_) => ctrl.beginEditGesture(),
                        onChangeEnd: (_) => ctrl.endEditGesture(),
                        onChanged: (range) {
                          final s = range.start.round();
                          var e = range.end.round();
                          if (e <= s) e = s + kMinClipTicks;
                          ctrl.updateVideoTrimTicks(clip.id, s, e);
                        },
                      );
                    },
                  ),
                ],
                Align(
                  alignment: Alignment.centerRight,
                  child: TextButton(
                    onPressed: () => ctrl.updateVideoTrimTicks(
                      clip.id,
                      0,
                      clip.sourceTotalTicks,
                    ),
                    child: const Text('トリムをリセット'),
                  ),
                ),
              ],
              const SizedBox(height: 8),
              // Direct seconds input
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _directInputCtrl,
                      keyboardType: const TextInputType.numberWithOptions(decimal: true),
                      decoration: const InputDecoration(
                        hintText: '秒数を直接入力 (例: 0.25)',
                        suffixText: '秒',
                        hintStyle: TextStyle(fontSize: 12),
                      ),
                      onSubmitted: (_) => _applyDirectSeconds(clip),
                    ),
                  ),
                  const SizedBox(width: 8),
                  OutlinedButton(
                    onPressed: () => _applyDirectSeconds(clip),
                    child: const Text('反映'),
                  ),
                ],
              ),
              const SizedBox(height: 14),
              const Divider(),
              const SizedBox(height: 10),
              // Batch apply buttons
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  if (!clip.isVideo)
                    OutlinedButton.icon(
                      onPressed: () async {
                        await ctrl.applyDurationTicksToAllImages(clip.effectiveTicks);
                        if (mounted && context.mounted) {
                          ScaffoldMessenger.maybeOf(context)?.showSnackBar(
                            SnackBar(
                              content: Text(
                                'すべての画像に ${TimelineMath.formatTicks(clip.effectiveTicks)} を適用しました',
                              ),
                            ),
                          );
                        }
                      },
                      icon: const Icon(Icons.burst_mode_outlined, size: 16),
                      label: const Text('全画像に適用'),
                    ),
                  if (selectedCount > 0)
                    OutlinedButton.icon(
                      onPressed: () {
                        ctrl.applyDurationTicksToSelected(clip.effectiveTicks);
                        ScaffoldMessenger.maybeOf(context)?.showSnackBar(
                          SnackBar(
                            content: Text(
                              '選択中の $selectedCount 件に ${TimelineMath.formatTicks(clip.effectiveTicks)} を適用しました',
                            ),
                          ),
                        );
                      },
                      icon: const Icon(Icons.checklist_rounded, size: 16),
                      label: Text('選択中に適用 ($selectedCount件)'),
                    ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _StepperRow extends StatelessWidget {
  const _StepperRow({
    required this.label,
    required this.valueLabel,
    required this.onStep,
  });

  final String label;
  final String valueLabel;
  final void Function(int deltaTicks) onStep;

  static const double _labelWidth = 72;
  static const List<(String, int)> _steps = [('-1.0s', -20), ('-0.05s', -1), ('+0.05s', 1), ('+1.0s', 20)];

  /// Natural width of the four buttons and the value at the current font size.
  double _stepperWidth(BuildContext context) {
    final scaler = MediaQuery.textScalerOf(context);
    final inherited = DefaultTextStyle.of(context).style;
    double measure(String text, TextStyle style) {
      final painter = TextPainter(
        text: TextSpan(text: text, style: inherited.merge(style)),
        textDirection: TextDirection.ltr,
        textScaler: scaler,
        maxLines: 1,
      )..layout();
      final width = painter.width;
      painter.dispose();
      return width;
    }

    var width = measure(valueLabel, _StepperRow.valueStyle) + 16; // value + breathing room
    for (final (text, _) in _steps) {
      width += measure(text, _StepBtn.textStyle) + 18; // padding + border
    }
    return width + 8; // the two 4px gaps
  }

  static final TextStyle valueStyle = DaytoolTheme.monoNumeric.copyWith(fontSize: 14);

  @override
  Widget build(BuildContext context) {
    final stepperWidth = _stepperWidth(context);
    final stepper = Row(
      children: [
        _StepBtn(_steps[0].$1, () => onStep(_steps[0].$2)),
        const SizedBox(width: 4),
        _StepBtn(_steps[1].$1, () => onStep(_steps[1].$2)),
        Expanded(
          child: Text(
            valueLabel,
            textAlign: TextAlign.center,
            maxLines: 1,
            softWrap: false,
            style: valueStyle,
          ),
        ),
        _StepBtn(_steps[2].$1, () => onStep(_steps[2].$2)),
        const SizedBox(width: 4),
        _StepBtn(_steps[3].$1, () => onStep(_steps[3].$2)),
      ],
    );
    final labelText = Text(
      label,
      style: const TextStyle(fontSize: 12, color: DaytoolColors.inkSecondary),
    );

    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth >= _labelWidth + stepperWidth) {
          return Row(
            children: [
              SizedBox(width: _labelWidth, child: labelText),
              Expanded(child: stepper),
            ],
          );
        }
        // Small phones / large fonts: the label goes above, and the buttons shrink to the
        // width instead of being pushed off screen (or the value wrapping onto two lines).
        final boundedWidth = constraints.maxWidth.isFinite
            ? math.max(stepperWidth, constraints.maxWidth)
            : stepperWidth;
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            labelText,
            const SizedBox(height: 4),
            FittedBox(
              fit: BoxFit.scaleDown,
              alignment: Alignment.centerLeft,
              child: SizedBox(
                width: boundedWidth,
                child: stepper,
              ),
            ),
          ],
        );
      },
    );
  }
}

class _StepBtn extends StatelessWidget {
  const _StepBtn(this.text, this.onTap);

  final String text;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(6),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
        decoration: BoxDecoration(
          color: DaytoolColors.surface,
          borderRadius: BorderRadius.circular(6),
          border: Border.all(color: DaytoolColors.border, width: 0.75),
        ),
        child: Text(text, maxLines: 1, softWrap: false, style: textStyle),
      ),
    );
  }

  static final TextStyle textStyle = DaytoolTheme.monoNumeric.copyWith(fontSize: 11);
}
