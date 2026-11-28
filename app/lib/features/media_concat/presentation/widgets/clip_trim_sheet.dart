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

  @override
  void initState() {
    super.initState();
    Future.microtask(() {
      ref.read(timelineControllerProvider.notifier).ensureMetadataProbed(widget.clipId);
    });
  }

  @override
  void dispose() {
    _directInputCtrl.dispose();
    super.dispose();
  }

  void _applyDirectSeconds(MediaClip clip) {
    final parsed = double.tryParse(_directInputCtrl.text.trim());
    if (parsed == null || parsed <= 0) return;
    final ticks = (parsed * 20.0).round().clamp(kMinClipTicks, kMaxImageTicks);
    final ctrl = ref.read(timelineControllerProvider.notifier);
    if (!clip.isVideo) {
      ctrl.updateImageDurationTicks(clip.id, ticks);
    } else {
      final maxT = clip.sourceTotalTicks;
      final end = (clip.trimStartTicks + ticks).clamp(
        clip.trimStartTicks + kMinClipTicks,
        maxT,
      );
      ctrl.updateVideoTrimTicks(clip.id, clip.trimStartTicks, end);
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
                      Navigator.of(context).pop();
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
                  RangeSlider(
                    min: 0,
                    max: clip.sourceTotalTicks.toDouble(),
                    divisions: clip.sourceTotalTicks.clamp(1, 2000),
                    values: RangeValues(
                      clip.trimStartTicks.toDouble().clamp(0, clip.sourceTotalTicks.toDouble()),
                      clip.trimEndTicks.toDouble().clamp(0, clip.sourceTotalTicks.toDouble()),
                    ),
                    onChanged: (range) {
                      final s = range.start.round();
                      var e = range.end.round();
                      if (e <= s) e = s + kMinClipTicks;
                      ctrl.updateVideoTrimTicks(clip.id, s, e);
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
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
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
                        ScaffoldMessenger.of(context).showSnackBar(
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

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        SizedBox(
          width: 72,
          child: Text(
            label,
            style: const TextStyle(fontSize: 12, color: DaytoolColors.inkSecondary),
          ),
        ),
        _StepBtn('-1.0s', () => onStep(-20)),
        const SizedBox(width: 4),
        _StepBtn('-0.05s', () => onStep(-1)),
        Expanded(
          child: Text(
            valueLabel,
            textAlign: TextAlign.center,
            style: DaytoolTheme.monoNumeric.copyWith(fontSize: 14),
          ),
        ),
        _StepBtn('+0.05s', () => onStep(1)),
        const SizedBox(width: 4),
        _StepBtn('+1.0s', () => onStep(20)),
      ],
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
        child: Text(
          text,
          style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11),
        ),
      ),
    );
  }
}
