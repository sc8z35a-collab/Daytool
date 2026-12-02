import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/motion/daytool_motion.dart';
import '../../core/security/secua_z1.dart';
import '../../core/security/security_controller.dart';
import '../../core/theme/daytool_theme.dart';

/// Active Intrusion Lockdown screen engaged automatically when a Critical security threat
/// (debugger attach, Frida/Xposed injection, re-signed release APK, broken Keystore HMAC) is detected.
class SecurityLockdownScreen extends ConsumerStatefulWidget {
  const SecurityLockdownScreen({super.key});

  @override
  ConsumerState<SecurityLockdownScreen> createState() => _SecurityLockdownScreenState();
}

class _SecurityLockdownScreenState extends ConsumerState<SecurityLockdownScreen> {
  /// The re-check is a silent check, which does not set `auditing`: without this the
  /// button never showed its busy state and repeated taps started parallel checks.
  bool _rechecking = false;

  Future<void> _recheck() async {
    if (_rechecking) return;
    setState(() => _rechecking = true);
    try {
      await ref.read(securityControllerProvider.notifier).runSilentCheck();
    } finally {
      if (mounted) setState(() => _rechecking = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final sec = ref.watch(securityControllerProvider);
    final busy = sec.auditing || _rechecking;
    final failed = sec.lastReport?.failedSteps ?? const [];

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 420),
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(24),
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const Center(
                    child: SecurityRadarGraphic(
                      scanning: false,
                      progress: 1.0,
                      status: 'critical',
                      size: 116,
                    ),
                  ),
                  const SizedBox(height: 20),
                  const Text(
                    'セキュリティ保護ロックダウン',
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      fontSize: 18,
                      fontWeight: FontWeight.w700,
                      color: DaytoolColors.danger,
                      letterSpacing: 0.6,
                    ),
                  ),
                  const SizedBox(height: 10),
                  const Text(
                    '${SecuaZ1.systemName}（${SecuaZ1.defenseName} ${SecuaZ1.layerCount}層）が、アプリの改ざん'
                    'または実行中の侵入の兆候を検知したため、認証情報とプライバシーを守るために操作を自動で止めました。',
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      fontSize: 12.5,
                      height: 1.6,
                      color: DaytoolColors.inkSecondary,
                    ),
                  ),
                  if (failed.isNotEmpty) ...[
                    const SizedBox(height: 18),
                    Container(
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: DaytoolColors.surface,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(
                          color: DaytoolColors.danger.withValues(alpha: 0.45),
                          width: 0.8,
                        ),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text(
                            '検知した侵入・異常シグナル',
                            style: TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w700,
                              color: DaytoolColors.danger,
                            ),
                          ),
                          const SizedBox(height: 8),
                          for (final step in failed)
                            Padding(
                              padding: const EdgeInsets.only(bottom: 5),
                              child: Text(
                                step.layer.trim().isNotEmpty
                                    ? '• [${step.layer}] ${step.detail}'
                                    : (step.labelJa.trim().isNotEmpty
                                        ? '• ${step.labelJa}: ${step.detail}'
                                        : '• ${step.detail}'),
                                style: const TextStyle(
                                  fontSize: 11,
                                  height: 1.4,
                                  color: DaytoolColors.ink,
                                ),
                              ),
                            ),
                        ],
                      ),
                    ),
                  ],
                  if (sec.mitigationSummary.isNotEmpty) ...[
                    const SizedBox(height: 12),
                    Container(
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
                            '自動実行された防御対処',
                            style: TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w600,
                              color: DaytoolColors.inkSecondary,
                            ),
                          ),
                          const SizedBox(height: 6),
                          for (final m in sec.mitigationSummary)
                            Padding(
                              padding: const EdgeInsets.only(bottom: 3),
                              child: Text(
                                '✓ $m',
                                style: const TextStyle(
                                  fontSize: 11,
                                  color: DaytoolColors.inkSecondary,
                                ),
                              ),
                            ),
                        ],
                      ),
                    ),
                  ],
                  const SizedBox(height: 20),
                  FilledButton.icon(
                    onPressed: busy ? null : _recheck,
                    icon: const Icon(Icons.shield_outlined, size: 17),
                    label: Text(
                      busy ? '再検証中...' : '環境を再検証',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
