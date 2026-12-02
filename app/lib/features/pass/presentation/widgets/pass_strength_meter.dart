import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/theme/daytool_theme.dart';
import '../../data/pass_channel.dart';
import '../../data/pass_models.dart';
import '../../state/pass_controller.dart';
import '../../state/pass_secure_buffer.dart';

Color passLevelColor(PassJudgeLevel level) => switch (level) {
      PassJudgeLevel.danger => DaytoolColors.danger,
      PassJudgeLevel.blocked => DaytoolColors.passStrengthBlocked,
      PassJudgeLevel.ok => DaytoolColors.passStrengthOk,
      PassJudgeLevel.perfect => DaytoolColors.success,
    };

/// Re-evaluates [buffer] with the Rust judge on every keystroke and reports the result.
/// Out-of-order answers are ignored (only the latest keystroke counts).
class PassJudgeWatcher {
  PassJudgeWatcher({required this.ref, required this.buffer, required this.onResult})
      : _channel = ref.read(passChannelProvider) {
    buffer.addListener(_changed);
  }

  final WidgetRef ref;
  final PassSecureBuffer buffer;
  final void Function(PassJudgeResult? result) onResult;
  final PassChannel _channel;
  int _seq = 0;
  bool _disposed = false;

  void _changed() => unawaited(evaluate());

  Future<void> evaluate() async {
    if (_disposed) return;
    final seq = ++_seq;
    onResult(null);
    if (buffer.isEmpty) {
      return;
    }
    final copy = buffer.takeCopy();
    try {
      final r = await _channel.evaluatePassword(copy);
      if (!_disposed && seq == _seq) onResult(r);
    } catch (_) {
      if (!_disposed && seq == _seq) onResult(null);
    } finally {
      copy.fillRange(0, copy.length, 0);
    }
  }

  void dispose() {
    _disposed = true;
    _seq++;
    buffer.removeListener(_changed);
  }
}

/// Real-time 4-level gauge: red「危険」 / orange「ブロック対象」 / blue「OK」 / green「完全OK」,
/// with the concrete reasons and a one-tap green password generator.
class PassStrengthMeter extends StatelessWidget {
  const PassStrengthMeter({super.key, required this.result, this.onGenerate, this.generating = false});

  final PassJudgeResult? result;
  final VoidCallback? onGenerate;
  final bool generating;

  @override
  Widget build(BuildContext context) {
    final r = result;
    final level = r?.level;
    final filled = switch (level) {
      null => 0,
      PassJudgeLevel.danger => 1,
      PassJudgeLevel.blocked => 2,
      PassJudgeLevel.ok => 3,
      PassJudgeLevel.perfect => 4,
    };
    final color = level == null ? DaytoolColors.borderStrong : passLevelColor(level);
    final safeLog10 = r != null && r.log10Guesses.isFinite ? r.log10Guesses : 0.0;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            for (var i = 0; i < 4; i++) ...[
              Expanded(
                child: AnimatedContainer(
                  duration: const Duration(milliseconds: 180),
                  height: 6,
                  decoration: BoxDecoration(
                    color: i < filled ? color : DaytoolColors.border,
                    borderRadius: BorderRadius.circular(3),
                  ),
                ),
              ),
              if (i < 3) const SizedBox(width: 4),
            ],
          ],
        ),
        const SizedBox(height: 6),
        Wrap(
          spacing: 8,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          alignment: WrapAlignment.spaceBetween,
          children: [
            Wrap(
              spacing: 8,
              runSpacing: 2,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  level == null ? '判定待ち' : '「${level.labelJa}」',
                  key: const ValueKey('pass_strength_label'),
                  style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700, color: color),
                ),
                if (r != null)
                  Text(
                    '推測回数 約10^${safeLog10.toStringAsFixed(1)} ・ ${r.length}文字',
                    style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11, color: DaytoolColors.inkSecondary),
                  ),
              ],
            ),
            if (onGenerate != null)
              TextButton.icon(
                key: const ValueKey('pass_generate_green'),
                onPressed: generating ? null : onGenerate,
                icon: const Icon(Icons.auto_awesome_outlined, size: 15),
                label: const Text('緑パスワード生成'),
              ),
          ],
        ),
        if (r != null && r.reasons.isNotEmpty)
          for (final reason in r.reasons.take(4))
            Padding(
              padding: const EdgeInsets.only(top: 2),
              child: Text('・$reason', style: TextStyle(fontSize: 11.5, color: color, height: 1.35)),
            ),
        if (r != null && r.reasons.isEmpty && r.hints.isNotEmpty)
          for (final hint in r.hints.take(3))
            Padding(
              padding: const EdgeInsets.only(top: 2),
              child: Text('・$hint', style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary, height: 1.35)),
            ),
        if (r != null && !r.canRegister)
          const Padding(
            padding: EdgeInsets.only(top: 4),
            child: Text(
              '赤・オレンジのままでは登録できません',
              style: TextStyle(fontSize: 11, color: DaytoolColors.inkMuted),
            ),
          ),
      ],
    );
  }
}
