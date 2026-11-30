import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/config/app_config.dart';
import '../../core/motion/daytool_motion.dart';
import '../../core/platform/diagnostics_channel.dart';
import '../../core/platform/security_channel.dart';
import '../../core/providers.dart';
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
                          'ENTERPRISE SECURITY GUARANTEE',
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
                          color: sec.level == SecurityThreatLevel.safe
                              ? DaytoolColors.ink
                              : DaytoolColors.danger,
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
                        _SecurityGuaranteeItem(
                          icon: Icons.verified_user_outlined,
                          title: '${posture.masvsLevel} 準拠・5層多層防御',
                          subtitle:
                              '署名整合性・ランタイム侵入・OS保護・暗号通信・自動隔離の${posture.totalCheckpoints}項目を常時監視',
                        ),
                        _SecurityGuaranteeItem(
                          icon: Icons.memory_rounded,
                          title: 'ハードウェア支援暗号 (${posture.keystoreHardwareLevel})',
                          subtitle:
                              '非抽出 Android Keystore 鍵＋AES-256-GCM ＆ HMAC-SHA256 改ざん検知シールで認証情報を保護',
                        ),
                        const _SecurityGuaranteeItem(
                          icon: Icons.lock_outline_rounded,
                          title: 'TLS 1.3 強制・MITM 遮断・RFC 9700 盗難検知',
                          subtitle:
                              '平文HTTP全面禁止、ユーザー導入MITM証明書拒否、リフレッシュトークン不正再利用時の全セッション即時失効を実装',
                        ),
                        const _SecurityGuaranteeItem(
                          icon: Icons.radar_rounded,
                          title: '内部侵入検知 & 段階的アクティブ自動対処',
                          subtitle:
                              'Frida / Xposed / TracerPid / デバッガ / 再署名APK検知時にトークン即時消去・FLAG_SECURE・ロックダウンを自動実行',
                        ),
                        const _SecurityGuaranteeItem(
                          icon: Icons.visibility_off_outlined,
                          title: 'ゼロ知識オンデバイス・メディア処理',
                          subtitle:
                              '動画・画像ファイル本体は端末内FFmpegのみで完結処理。外部サーバへのメディア送信は0バイト',
                          isLast: true,
                        ),
                        const SizedBox(height: 12),
                        SizedBox(
                          width: double.infinity,
                          child: OutlinedButton.icon(
                            onPressed: () => showForcedSecurityAuditModal(context),
                            icon: const Icon(Icons.shield_outlined, size: 16),
                            label: const Text('強制 Security チェックを実行'),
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
