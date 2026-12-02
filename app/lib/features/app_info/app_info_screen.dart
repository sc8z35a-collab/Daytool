import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/config/app_config.dart';
import '../../core/motion/daytool_motion.dart';
import '../../core/platform/diagnostics_channel.dart';
import '../../core/platform/security_channel.dart';
import '../../core/providers.dart';
import '../../core/security/secua_z1.dart';
import '../../core/security/security_controller.dart';
import '../../core/theme/daytool_theme.dart';
import '../security/security_audit_sheet.dart';

/// DAYTOOL Version, Enterprise Security Guarantees & Open-Source Attribution page.
class AppInfoScreen extends ConsumerWidget {
  const AppInfoScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final postureAsync = ref.watch(securityPostureProvider);
    final posture = postureAsync.asData?.value ?? SecurityPostureSummary.fallback;
    final sec = ref.watch(securityControllerProvider);
    final version = ref.watch(appVersionProvider).asData?.value ?? AppVersionInfo.fallback;

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(title: const Text('DAYTOOL バージョンと情報')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            // Brand & Version Hero Card
            StaggeredEntrance(
              index: 0,
              child: Container(
                padding: const EdgeInsets.all(20),
                decoration: BoxDecoration(
                  color: DaytoolColors.surface,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: DaytoolColors.border, width: 0.75),
                ),
                child: Column(
                  children: [
                    const DaytoolBrandMark(size: 54),
                    const SizedBox(height: 14),
                    const Text(
                      'DAYTOOL',
                      style: TextStyle(
                        fontSize: 19,
                        fontWeight: FontWeight.w700,
                        letterSpacing: 3.0,
                        color: DaytoolColors.ink,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      version.label,
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 12,
                        color: DaytoolColors.inkSecondary,
                      ),
                    ),
                    const SizedBox(height: 14),
                    const Divider(),
                    const SizedBox(height: 10),
                    _InfoRow('パッケージ ID', posture.packageName),
                    const _InfoRow('ビルド SHA', AppConfig.buildCommitSha),
                    _InfoRow('配布チャネル', posture.distributionLabelJa),
                    _InfoRow(
                      '信頼ティア',
                      (sec.lastReport?.resolvedTrustTier ?? posture.resolvedTrustTier).shortLabelJa,
                    ),
                    _InfoRow('署名フィンガープリント', posture.signingFingerprintShort),
                    const _InfoRow('ライセンス', 'GNU GPL v3.0', isLast: true),
                  ],
                ),
              ),
            ),

            const SizedBox(height: 18),

            // Enterprise Security Guarantees Showcase (backed by real live controls)
            StaggeredEntrance(
              index: 1,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    children: [
                      // Wraps instead of pushing the badge off screen with large fonts
                      const Expanded(
                        child: Text(
                          'SECUA Z2 SECURITY',
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w700,
                            letterSpacing: 0.8,
                            color: DaytoolColors.inkSecondary,
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                        decoration: BoxDecoration(
                          color: switch (sec.level) {
                            SecurityThreatLevel.safe => DaytoolColors.ink,
                            SecurityThreatLevel.warning => DaytoolColors.warning,
                            SecurityThreatLevel.critical => DaytoolColors.danger,
                          },
                          borderRadius: BorderRadius.circular(10),
                        ),
                        child: Text(
                          sec.level == SecurityThreatLevel.safe
                              ? '保護稼働中'
                              : sec.level.labelJa,
                          style: const TextStyle(
                            fontSize: 10,
                            fontWeight: FontWeight.w600,
                            color: DaytoolColors.background,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: DaytoolColors.surface,
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(color: DaytoolColors.border, width: 0.75),
                    ),
                    child: Column(
                      children: [
                        _TeppekiLayerList(steps: sec.lastReport?.steps ?? const []),
                        const SizedBox(height: 14),
                        _SecurityGuaranteeItem(
                          icon: Icons.verified_user_outlined,
                          title:
                              '${posture.systemName}・${posture.defenseName} ${posture.totalLayers}層防御（6ドメイン）',
                          subtitle:
                              'サプライチェーン・直接 syscall 監視・ハードウェア証明・暗号化 DB・2段メディア隔離・DPoP など '
                              '${posture.totalCheckpoints} 項目を検査（${posture.masvsLevel} 準拠設計）',
                        ),
                        _SecurityGuaranteeItem(
                          icon: Icons.memory_rounded,
                          title: 'ハードウェア支援暗号 (${posture.keystoreHardwareLevel})',
                          subtitle:
                              '取り出せない Android Keystore の鍵で認証情報・SQLite DB・監査連鎖を保護し、HMAC-SHA256 封印で改ざんを検知',
                        ),
                        const _SecurityGuaranteeItem(
                          icon: Icons.lock_outline_rounded,
                          title: 'HTTPS 専用通信・DPoP・トークン盗用防御',
                          subtitle:
                              '平文 HTTP は遮断し、RFC 9449 DPoP とハードウェア鍵証明で端末を拘束。更新トークンの盗用や失効時は即時にセッションを無効化',
                        ),
                        const _SecurityGuaranteeItem(
                          icon: Icons.radar_rounded,
                          title: 'ネイティブ即時遮断・クロスアンカー監査',
                          subtitle:
                              'Frida・Xposed・デバッガ・再署名 APK などを検知すると、Kotlin/Rust ネイティブ側から PASS 即時ロック・'
                              'トークン消去・画面撮影遮断・ロックダウンを同期実行',
                        ),
                        const _SecurityGuaranteeItem(
                          icon: Icons.visibility_off_outlined,
                          title: 'オンデバイス隔離メディア処理',
                          subtitle:
                              'メディア解析はゼロ権限 isolatedProcess と専用 :media_worker に分離し、端末内の FFmpeg のみで処理。外部送信は 0 バイト',
                          isLast: true,
                        ),
                        const SizedBox(height: 12),
                        SizedBox(
                          width: double.infinity,
                          child: OutlinedButton.icon(
                            onPressed: () => showForcedSecurityAuditModal(context),
                            icon: const Icon(Icons.shield_outlined, size: 16),
                            label: const Text('${SecuaZ1.defenseName} ${SecuaZ1.layerCount}層を今すぐ検査'),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),

            const SizedBox(height: 18),

            // Open-Source Attribution & GPL Notice
            StaggeredEntrance(
              index: 2,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const Text(
                    'オープンソース・ライセンス帰属',
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: DaytoolColors.inkSecondary,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: DaytoolColors.surface,
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(color: DaytoolColors.border, width: 0.75),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'DAYTOOL は GNU General Public License v3.0 (GPL-3.0) に基づき公開されています。'
                          '同梱する FFmpegKit Full GPL (x264 / x265 / libvpx / libaom / libopus)、'
                          'Flutter SDK、Riverpod、Drift、AndroidX の各ライセンスを遵守します。',
                          style: TextStyle(
                            fontSize: 11.5,
                            height: 1.55,
                            color: DaytoolColors.inkSecondary,
                          ),
                        ),
                        const SizedBox(height: 10),
                        OutlinedButton(
                          onPressed: () => showLicensePage(
                            context: context,
                            applicationName: 'DAYTOOL',
                            applicationVersion: version.shortLabel,
                          ),
                          child: const Text('サードパーティライセンス一覧を表示'),
                        ),
                      ],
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
}

class _InfoRow extends StatelessWidget {
  const _InfoRow(this.label, this.value, {this.isLast = false});

  final String label;
  final String value;
  final bool isLast;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(vertical: 7),
      decoration: isLast
          ? null
          : const BoxDecoration(
              border: Border(
                bottom: BorderSide(color: DaytoolColors.border, width: 0.6),
              ),
            ),
      // The label may take at most 45% (it wraps beyond that) so that it can never push
      // the row past the screen edge on small phones / large fonts.
      child: LayoutBuilder(
        builder: (context, constraints) => Row(
          children: [
            ConstrainedBox(
              constraints: BoxConstraints(maxWidth: constraints.maxWidth * 0.45),
              child: Text(
                label,
                style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkMuted),
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                value,
                textAlign: TextAlign.right,
                overflow: TextOverflow.ellipsis,
                style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// TEPPEKI-24 layers grouped into 6 security domains with the latest audit result of each.
class _TeppekiLayerList extends StatelessWidget {
  const _TeppekiLayerList({required this.steps});

  final List<SecurityCheckStep> steps;

  static int _severityRank(SecurityCheckStep step) {
    if (step.severity == SecurityThreatLevel.critical) return 3;
    if (step.severity == SecurityThreatLevel.warning) return 2;
    if (!step.passed) return 1;
    return 0;
  }

  @override
  Widget build(BuildContext context) {
    final byIndex = <int, SecurityCheckStep>{};
    for (final s in steps) {
      final prev = byIndex[s.index];
      if (prev == null || _severityRank(s) >= _severityRank(prev)) {
        byIndex[s.index] = s;
      }
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Text(
          '${SecuaZ1.defenseName}（${SecuaZ1.defenseNameLatin}）${SecuaZ1.layerCount}層（${SecuaZ1.domainCount}ドメイン）',
          style: TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w700,
            color: DaytoolColors.ink,
            letterSpacing: 0.4,
          ),
        ),
        const SizedBox(height: 6),
        for (var d = 0; d < SecuaZ1.domainCount; d++) ...[
          Padding(
            padding: EdgeInsets.only(top: d == 0 ? 2 : 8, bottom: 3),
            child: Text(
              SecuaZ1.domainNames[d],
              style: const TextStyle(
                fontSize: 10.5,
                fontWeight: FontWeight.w700,
                color: DaytoolColors.inkMuted,
                letterSpacing: 0.3,
              ),
            ),
          ),
          for (var offset = 0; offset < SecuaZ1.layersPerDomain; offset++)
            Builder(
              builder: (_) {
                final i = d * SecuaZ1.layersPerDomain + offset;
                return _TeppekiLayerRow(
                  number: i + 1,
                  name: SecuaZ1.layerNames[i],
                  step: byIndex[i + 1],
                );
              },
            ),
        ],
      ],
    );
  }
}

class _TeppekiLayerRow extends StatelessWidget {
  const _TeppekiLayerRow({required this.number, required this.name, this.step});

  final int number;
  final String name;
  final SecurityCheckStep? step;

  @override
  Widget build(BuildContext context) {
    final s = step;
    final (IconData icon, Color color, String status) = switch (s) {
      null => (Icons.radio_button_unchecked, DaytoolColors.inkMuted, '未検査'),
      _ when s.severity == SecurityThreatLevel.critical =>
        (Icons.error_rounded, DaytoolColors.danger, '危険'),
      _ when s.severity == SecurityThreatLevel.warning =>
        (Icons.warning_amber_rounded, DaytoolColors.warning, '警告'),
      _ when !s.passed => (Icons.info_outline_rounded, DaytoolColors.inkSecondary, '情報'),
      _ => (Icons.check_circle_rounded, DaytoolColors.ink, '正常'),
    };
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 30),
            child: Padding(
              padding: const EdgeInsets.only(right: 6),
              child: Text(
                'L$number',
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 11,
                  color: DaytoolColors.inkMuted,
                ),
              ),
            ),
          ),
          Icon(icon, size: 14, color: color),
          const SizedBox(width: 6),
          Expanded(
            child: Text.rich(
              TextSpan(
                children: [
                  TextSpan(
                    text: name,
                    style: const TextStyle(fontWeight: FontWeight.w600, color: DaytoolColors.ink),
                  ),
                  TextSpan(
                    text: s == null || s.detail.isEmpty ? '  $status' : '  ${s.detail}',
                    style: TextStyle(color: s == null ? DaytoolColors.inkMuted : DaytoolColors.inkSecondary),
                  ),
                ],
              ),
              style: const TextStyle(fontSize: 11, height: 1.4),
            ),
          ),
        ],
      ),
    );
  }
}

class _SecurityGuaranteeItem extends StatelessWidget {
  const _SecurityGuaranteeItem({
    required this.icon,
    required this.title,
    required this.subtitle,
    this.isLast = false,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final bool isLast;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: EdgeInsets.only(bottom: isLast ? 0 : 10, top: 2),
      margin: EdgeInsets.only(bottom: isLast ? 0 : 10),
      decoration: isLast
          ? null
          : const BoxDecoration(
              border: Border(
                bottom: BorderSide(color: DaytoolColors.border, width: 0.6),
              ),
            ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 30,
            height: 30,
            decoration: BoxDecoration(
              color: DaytoolColors.background,
              borderRadius: BorderRadius.circular(7),
              border: Border.all(color: DaytoolColors.border, width: 0.75),
            ),
            child: Icon(icon, size: 15, color: DaytoolColors.ink),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: DaytoolColors.ink,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  subtitle,
                  style: const TextStyle(
                    fontSize: 11,
                    height: 1.45,
                    color: DaytoolColors.inkSecondary,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
