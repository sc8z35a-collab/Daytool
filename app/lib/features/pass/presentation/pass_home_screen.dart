import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/motion/daytool_motion.dart';
import '../../../core/theme/daytool_theme.dart';
import '../state/pass_controller.dart';
import 'pass_backup_screen.dart';
import 'pass_logs_screen.dart';
import 'pass_media_screen.dart';
import 'pass_secrets_screen.dart';
import 'pass_settings_screen.dart';
import 'widgets/pass_ui.dart';

/// PASS top screen. Two back presses within 1.0 s return to the hub and lock.
class PassHomeScreen extends ConsumerWidget {
  const PassHomeScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final st = ref.watch(passControllerProvider);
    final gate = st.gate;
    void open(Widget screen) => Navigator.of(context).push(DaytoolPageRoute<void>(builder: (_) => screen));
    return PassScaffold(
      title: 'PASS',
      actions: [
        IconButton(
          key: const ValueKey('pass_lock_now'),
          tooltip: '今すぐロック',
          icon: const Icon(Icons.lock_outline_rounded, size: 20),
          onPressed: () => unawaited(ref.read(passControllerProvider.notifier).lockNow('manual').catchError((_) {})),
        ),
      ],
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          PassBanner(
            icon: Icons.verified_user_outlined,
            text: '厳格ゲート通過・鍵の保護: ${st.protectionLevel}${gate != null && gate.warnings.isNotEmpty ? '\n${gate.warnings.join(' / ')}' : ''}',
          ),
          if (st.notice != null) ...[
            const SizedBox(height: 8),
            PassBanner(
              key: const ValueKey('pass_home_notice'),
              icon: Icons.cleaning_services_outlined,
              text: st.notice!,
              trailing: IconButton(
                tooltip: '閉じる',
                visualDensity: VisualDensity.compact,
                icon: const Icon(Icons.close_rounded, size: 16),
                onPressed: () => ref.read(passControllerProvider.notifier).dismissNotice(),
              ),
            ),
          ],
          const SizedBox(height: 14),
          _PassTile(
            key: const ValueKey('pass_tile_secrets'),
            icon: Icons.password_rounded,
            title: 'パスワード格納',
            subtitle: '保護文字列（100文字以内）と暗号化メタデータ・30秒で消えるコピー・TXT/JSON 取り込み',
            onTap: () => open(const PassSecretsScreen()),
          ),
          _PassTile(
            key: const ValueKey('pass_tile_media'),
            icon: Icons.perm_media_outlined,
            title: 'メディア格納',
            subtitle: '写真・動画・メモを位置情報など除去して暗号化。復号はメモリ内だけ',
            onTap: () => open(const PassMediaScreen()),
          ),
          _PassTile(
            key: const ValueKey('pass_tile_logs'),
            icon: Icons.receipt_long_outlined,
            title: '刻印ログ',
            subtitle: '改ざん不可の記録（SHA-512 連鎖・ECDSA + ML-DSA-65 二重署名・Merkle 検証）',
            onTap: () => open(const PassLogsScreen()),
          ),
          _PassTile(
            key: const ValueKey('pass_tile_backup'),
            icon: Icons.backup_outlined,
            title: 'バックアップ・復元',
            subtitle: 'マスターパスワード＋専用パスフレーズの二重認証カプセル（.bpass26）',
            onTap: () => open(const PassBackupScreen()),
          ),
          _PassTile(
            key: const ValueKey('pass_tile_settings'),
            icon: Icons.tune_rounded,
            title: '設定',
            subtitle: '未完了ジョブの自動清掃・動画の音声保護・メタデータ除去・禁止語・パスワード変更',
            onTap: () => open(const PassSettingsScreen()),
          ),
          const SizedBox(height: 18),
          const Text(
            '戻るを 1 秒以内に 2 回押すとハブへ戻り、すぐにロックします。\n'
            '画面を離れる・電源ボタン・通知を開く・着信・10 分間の無操作でも自動でロックします。',
            key: ValueKey('pass_back_hint'),
            textAlign: TextAlign.center,
            style: TextStyle(fontSize: 11, height: 1.6, color: DaytoolColors.inkMuted),
          ),
        ],
      ),
    );
  }
}

class _PassTile extends StatelessWidget {
  const _PassTile({super.key, required this.icon, required this.title, required this.subtitle, required this.onTap});

  final IconData icon;
  final String title;
  final String subtitle;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: DaytoolPressable(
        onTap: onTap,
        borderRadius: BorderRadius.circular(12),
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 13),
          decoration: BoxDecoration(
            color: DaytoolColors.surface,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: DaytoolColors.border, width: 0.75),
          ),
          child: Row(
            children: [
              Icon(icon, size: 22),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(title, style: const TextStyle(fontSize: 14.5, fontWeight: FontWeight.w600)),
                    const SizedBox(height: 2),
                    Text(subtitle, style: const TextStyle(fontSize: 11.5, height: 1.4, color: DaytoolColors.inkSecondary)),
                  ],
                ),
              ),
              const Icon(Icons.chevron_right_rounded, size: 18, color: DaytoolColors.inkMuted),
            ],
          ),
        ),
      ),
    );
  }
}
