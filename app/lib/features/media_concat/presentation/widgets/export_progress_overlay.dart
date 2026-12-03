import 'dart:ui';

import 'package:material_ui/material_ui.dart';

import '../../../../core/motion/daytool_motion.dart';
import '../../../../core/theme/daytool_theme.dart';

/// Ultra-minimal kinetic Export Progress Overlay:
/// - Displays ONLY "処理中" as status copy
/// - Bespoke monochrome motion graphic + shimmer progress bar
/// - Byte-ratio percentage (`processedBytes / totalEstimatedBytes`)
/// - Estimated remaining time in minutes ("あと約○分" / "あと1分未満")
/// - Background minimize & cancel controls
class ExportProgressOverlay extends StatelessWidget {
  const ExportProgressOverlay({
    super.key,
    required this.progress,
    required this.processedBytes,
    required this.totalEstimatedBytes,
    required this.estimatedRemainingSec,
    required this.cancelling,
    required this.onCancel,
    this.onMinimizeToBackground,
  });

  final double progress;
  final int processedBytes;
  final int totalEstimatedBytes;
  final int? estimatedRemainingSec;
  final bool cancelling;
  final VoidCallback onCancel;
  final VoidCallback? onMinimizeToBackground;

  double get _safeProgress =>
      progress.isFinite ? progress.clamp(0.0, 1.0) : 0.0;

  int get _bytePercent {
    if (totalEstimatedBytes > 0) {
      final ratio = (processedBytes / totalEstimatedBytes).clamp(0.0, 1.0);
      final raw = (ratio * 100).round().clamp(0, 100);
      return _safeProgress < 1.0 && raw >= 100 ? 99 : raw;
    }
    final raw = (_safeProgress * 100).round().clamp(0, 100);
    return _safeProgress < 1.0 && raw >= 100 ? 99 : raw;
  }

  double get _barProgress {
    if (totalEstimatedBytes > 0 && processedBytes > 0) {
      final ratio = (processedBytes / totalEstimatedBytes).clamp(0.0, 1.0);
      if (_safeProgress > 0 && _safeProgress < 1.0 && ratio > _safeProgress) {
        return _safeProgress;
      }
      return _safeProgress < 1.0 ? ratio.clamp(0.0, 0.995) : ratio;
    }
    return _safeProgress;
  }

  String get _etaLabel {
    final rem = estimatedRemainingSec;
    if (rem == null) return 'あと --分';
    if (rem <= 0 || rem < 60) return 'あと1分未満';
    final mins = (rem / 60).ceil();
    return 'あと約$mins分';
  }

  @override
  Widget build(BuildContext context) {
    final pct = _bytePercent;
    final barValue = _barProgress;

    return BackdropFilter(
      filter: ImageFilter.blur(sigmaX: 6, sigmaY: 6),
      child: ColoredBox(
        color: DaytoolColors.ink.withValues(alpha: 0.34),
        child: SafeArea(
          child: Center(
            // Scrolls when taller than the screen (landscape, large fonts) so that
            // the cancel button stays reachable
            child: SingleChildScrollView(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 320),
            child: Container(
              margin: const EdgeInsets.all(24),
              padding: const EdgeInsets.fromLTRB(24, 26, 24, 20),
              decoration: BoxDecoration(
                color: DaytoolColors.background,
                borderRadius: BorderRadius.circular(16),
                border: Border.all(color: DaytoolColors.borderStrong, width: 0.9),
              ),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Center(
                    child: ExportKineticArt(
                      progress: barValue,
                      size: 94,
                    ),
                  ),
                  const SizedBox(height: 16),
                  const Center(
                    child: Text(
                      '処理中',
                      style: TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w600,
                        letterSpacing: 2.2,
                        color: DaytoolColors.ink,
                      ),
                    ),
                  ),
                  const SizedBox(height: 18),
                  ExportKineticBar(
                    progress: barValue,
                    indeterminate: cancelling,
                    height: 6,
                  ),
                  const SizedBox(height: 12),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      AnimatedMetricText(
                        '$pct%',
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 15,
                          fontWeight: FontWeight.w700,
                          color: DaytoolColors.ink,
                        ),
                      ),
                      const SizedBox(width: 8),
                      Flexible(
                        child: AnimatedMetricText(
                          _etaLabel,
                          textAlign: TextAlign.right,
                          style: DaytoolTheme.monoNumeric.copyWith(
                            fontSize: 12,
                            color: DaytoolColors.inkSecondary,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 20),
                  Row(
                    children: [
                      if (onMinimizeToBackground != null) ...[
                        Expanded(
                          child: OutlinedButton(
                            onPressed: cancelling ? null : onMinimizeToBackground,
                            style: OutlinedButton.styleFrom(
                              minimumSize: const Size(0, 38),
                              padding: const EdgeInsets.symmetric(horizontal: 10),
                            ),
                            child: const Text(
                              'バックグラウンド',
                              style: TextStyle(fontSize: 11.5),
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
                      ],
                      Expanded(
                        child: TextButton(
                          onPressed: cancelling ? null : onCancel,
                          style: TextButton.styleFrom(
                            minimumSize: const Size(0, 38),
                            foregroundColor: DaytoolColors.inkSecondary,
                          ),
                          child: Text(
                            cancelling ? '中止中...' : 'キャンセル',
                            style: const TextStyle(fontSize: 12),
                          ),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
          ),
        ),
      ),
      ),
    );
  }
}
