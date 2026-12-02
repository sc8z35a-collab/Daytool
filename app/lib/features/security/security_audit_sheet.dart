import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/motion/daytool_motion.dart';
import '../../core/platform/security_channel.dart';
import '../../core/security/secua_z1.dart';
import '../../core/security/security_controller.dart';
import '../../core/theme/daytool_theme.dart';

/// Launches the user-initiated forced multi-layer Security Audit modal.
Future<void> showForcedSecurityAuditModal(BuildContext context) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    builder: (_) => const SecurityAuditSheet(),
  );
}

/// Forced Security Audit UI:
/// - While checking: displays subtle muted small text showing what is currently being checked
///   and exact fraction progress (`k / N`) beneath a refined multi-layer radar scan graphic.
/// - When secure: displays ONLY "安全" with a clean monochrome confirmation motion.
/// - When warning/critical: displays detected threat layers and active countermeasures taken.
class SecurityAuditSheet extends ConsumerStatefulWidget {
  const SecurityAuditSheet({super.key, this.stepDelayMs = 45});

  final int stepDelayMs;

  @override
  ConsumerState<SecurityAuditSheet> createState() => _SecurityAuditSheetState();
}

class _SecurityAuditSheetState extends ConsumerState<SecurityAuditSheet> {
  bool _completed = false;
  bool _running = false;
  SecurityAuditReport? _report;

  @override
  void initState() {
    super.initState();
    Future.microtask(_runAudit);
  }

  static SecurityAuditReport _errorReport(Object error) => SecurityAuditReport(
        overallStatus: SecurityThreatLevel.critical,
        trustTier: 'tier_d',
        isDebugBuild: false,
        totalChecks: SecuaZ1.layerCount,
        passedChecks: 0,
        elapsedMs: 0,
        checkedAtMs: DateTime.now().millisecondsSinceEpoch,
        distributionChannel: 'owner_direct',
        installerPackage: '',
        signingFingerprintShort: '—',
        keystoreHardwareLevel: 'Unavailable',
        cleartextBlocked: true,
        playIntegrityConfigured: false,
        steps: [
          SecurityCheckStep(
            index: 1,
            total: SecuaZ1.layerCount,
            id: 'audit_sheet_error',
            layer: SecuaZ1.defenseName,
            labelJa: 'セキュリティ監査',
            passed: false,
            severity: SecurityThreatLevel.critical,
            detail: '監査の実行に失敗しました (${error.runtimeType})',
          ),
        ],
      );

  Future<void> _runAudit() async {
    if (!mounted || _running) return;
    _running = true;
    setState(() {
      _completed = false;
      _report = null;
    });
    try {
      final report = await ref
          .read(securityControllerProvider.notifier)
          .runForcedAudit(stepDelayMs: widget.stepDelayMs);
      if (!mounted) return;
      HapticFeedback.lightImpact();
      setState(() {
        _completed = true;
        _report = report;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _completed = true;
        _report = _errorReport(e);
      });
    } finally {
      _running = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final sec = ref.watch(securityControllerProvider);
    final isScanning = !_completed || sec.auditing;
    final report = _report;
    final isSafe = _completed && report != null && report.isSafe;
    final statusStr = isScanning
        ? 'scanning'
        : (report?.overallStatus.id ?? SecurityThreatLevel.critical.id);

    return SafeArea(
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(24, 18, 24, 24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.center,
          children: [
            Container(
              width: 34,
              height: 3.5,
              decoration: BoxDecoration(
                color: DaytoolColors.borderStrong,
                borderRadius: BorderRadius.circular(2),
              ),
            ),
            const SizedBox(height: 24),
            SecurityRadarGraphic(
              scanning: isScanning,
              progress: isScanning ? sec.auditProgress : 1.0,
              status: statusStr,
              size: 132,
            ),
            const SizedBox(height: 20),
            AnimatedSwitcher(
              duration: DaytoolMotion.reduceMotion(context)
                  ? Duration.zero
                  : DaytoolMotion.standard,
              switchInCurve: DaytoolMotion.snappy,
              child: isScanning
                  ? _buildScanningStatus(sec)
                  : isSafe
                      ? _buildSafeOnlyResult()
                      : _buildThreatResult(
                          report ?? _errorReport(StateError('missing_report')),
                          sec,
                        ),
            ),
            const SizedBox(height: 20),
            if (!isScanning)
              SizedBox(
                width: double.infinity,
                child: isSafe
                    ? OutlinedButton(
                        onPressed: () => Navigator.of(context).maybePop(),
                        child: const Text('閉じる', overflow: TextOverflow.ellipsis),
                      )
                    : Row(
                        children: [
                          Expanded(
                            child: OutlinedButton(
                              onPressed: _runAudit,
                              child: const Text(
                                '再チェック',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: FilledButton(
                              onPressed: () => Navigator.of(context).maybePop(),
                              child: const Text(
                                '確認',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                              ),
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

  /// Subtle, inconspicuous small muted text showing current check label & `k / N` fraction.
  Widget _buildScanningStatus(SecurityState sec) {
    final total = sec.totalSteps > 0 ? sec.totalSteps : SecuaZ1.layerCount;
    final idx = sec.currentStepIndex.clamp(0, total);
    final label = sec.currentStepLabel.isNotEmpty
        ? sec.currentStepLabel
        : '${SecuaZ1.defenseName} ${SecuaZ1.layerCount}層を検査中...';

    return Column(
      key: const ValueKey('scanning'),
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          SecuaZ1.systemName,
          style: TextStyle(
            fontSize: 10,
            color: DaytoolColors.inkMuted.withValues(alpha: 0.7),
            fontWeight: FontWeight.w600,
            letterSpacing: 1.6,
          ),
        ),
        const SizedBox(height: 3),
        Text(
          label,
          textAlign: TextAlign.center,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontSize: 10.5,
            color: DaytoolColors.inkMuted.withValues(alpha: 0.78),
            fontWeight: FontWeight.w400,
            letterSpacing: 0.2,
          ),
        ),
        const SizedBox(height: 5),
        Text(
          '$idx / $total',
          style: DaytoolTheme.monoNumeric.copyWith(
            fontSize: 10.5,
            color: DaytoolColors.inkMuted.withValues(alpha: 0.68),
            fontWeight: FontWeight.w400,
          ),
        ),
      ],
    );
  }

  /// Secure environment result: displays ONLY "安全" per user specification.
  Widget _buildSafeOnlyResult() {
    return const Padding(
      key: ValueKey('safe_only'),
      padding: EdgeInsets.symmetric(vertical: 6),
      child: Text(
        '安全',
        style: TextStyle(
          fontSize: 24,
          fontWeight: FontWeight.w700,
          color: DaytoolColors.ink,
          letterSpacing: 4.0,
        ),
      ),
    );
  }

  /// Threat detected result: clearly presents level, failed checks, and active countermeasures.
  Widget _buildThreatResult(SecurityAuditReport report, SecurityState sec) {
    final isCrit = report.isCritical;
    final color = isCrit ? DaytoolColors.danger : DaytoolColors.warning;
    final failed = report.failedSteps;

    return Column(
      key: const ValueKey('threat'),
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Center(
          child: Text(
            report.overallStatus.labelJa,
            style: TextStyle(
              fontSize: 22,
              fontWeight: FontWeight.w700,
              color: color,
              letterSpacing: 3.0,
            ),
          ),
        ),
        const SizedBox(height: 12),
        if (failed.isNotEmpty)
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: DaytoolColors.surface,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: color.withValues(alpha: 0.5), width: 0.8),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '検知された項目 (${failed.length}件)',
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    color: color,
                  ),
                ),
                const SizedBox(height: 6),
                for (final item in failed) ...[
                  Padding(
                    padding: const EdgeInsets.only(bottom: 4),
                    child: Text(
                      '• ${item.labelJa}: ${item.detail}',
                      style: const TextStyle(
                        fontSize: 11,
                        height: 1.4,
                        color: DaytoolColors.ink,
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
        if (sec.mitigationSummary.isNotEmpty) ...[
          const SizedBox(height: 10),
          Container(
            padding: const EdgeInsets.all(11),
            decoration: BoxDecoration(
              color: DaytoolColors.surface,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: DaytoolColors.border, width: 0.75),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  '自動防御対処を実行済み',
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: DaytoolColors.inkSecondary,
                  ),
                ),
                const SizedBox(height: 4),
                for (final m in sec.mitigationSummary)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 2),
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
      ],
    );
  }
}
