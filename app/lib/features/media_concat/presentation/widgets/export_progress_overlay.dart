import 'package:material_ui/material_ui.dart';

import '../../../../core/theme/daytool_theme.dart';

class ExportProgressOverlay extends StatelessWidget {
  const ExportProgressOverlay({
    super.key,
    required this.progress,
    required this.phaseLabel,
    required this.detailLabel,
    required this.elapsedSeconds,
    required this.encoderLabel,
    required this.cancelling,
    required this.onCancel,
  });

  final double progress;
  final String phaseLabel;
  final String detailLabel;
  final int elapsedSeconds;
  final String encoderLabel;
  final bool cancelling;
  final VoidCallback onCancel;

  String _formatElapsed(int sec) {
    final m = (sec ~/ 60).toString().padLeft(2, '0');
    final s = (sec % 60).toString().padLeft(2, '0');
    return '$m:$s';
  }

  @override
  Widget build(BuildContext context) {
    final pct = (progress.clamp(0.0, 1.0) * 100).round();

    return ColoredBox(
      color: DaytoolColors.ink.withValues(alpha: 0.35),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 340),
          child: Container(
            margin: const EdgeInsets.all(20),
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              color: DaytoolColors.background,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: DaytoolColors.borderStrong, width: 1),
            ),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    const Text(
                      '書き出し中',
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                    ),
                    const Spacer(),
                    Text(
                      '$pct%',
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 15,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                ClipRRect(
                  borderRadius: BorderRadius.circular(4),
                  child: LinearProgressIndicator(
                    value: cancelling ? null : progress.clamp(0.0, 1.0),
                    minHeight: 5,
                    backgroundColor: DaytoolColors.surfaceElevated,
                    valueColor: const AlwaysStoppedAnimation<Color>(DaytoolColors.ink),
                  ),
                ),
                const SizedBox(height: 12),
                Text(
                  phaseLabel,
                  style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                ),
                const SizedBox(height: 4),
                Text(
                  detailLabel,
                  style: DaytoolTheme.monoNumeric.copyWith(
                    fontSize: 11,
                    color: DaytoolColors.inkSecondary,
                  ),
                ),
                const SizedBox(height: 8),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Text(
                      '経過 ${_formatElapsed(elapsedSeconds)}',
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 11,
                        color: DaytoolColors.inkMuted,
                      ),
                    ),
                    Text(
                      encoderLabel,
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 11,
                        color: DaytoolColors.inkMuted,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 16),
                OutlinedButton(
                  onPressed: cancelling ? null : onCancel,
                  child: Text(cancelling ? 'キャンセル処理中...' : 'キャンセル'),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
