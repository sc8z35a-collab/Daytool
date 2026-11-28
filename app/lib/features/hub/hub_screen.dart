import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/network/sync_service.dart';
import '../../core/providers.dart';
import '../../core/theme/daytool_theme.dart';
import '../auth/auth_controller.dart';
import '../export_logs/export_logs_screen.dart';

class HubScreen extends ConsumerWidget {
  const HubScreen({
    super.key,
    required this.onOpenMediaConcat,
    required this.onOpenDeviceInfo,
  });

  final VoidCallback onOpenMediaConcat;
  final VoidCallback onOpenDeviceInfo;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final auth = ref.watch(authControllerProvider);
    final syncAsync = ref.watch(syncStatusProvider);
    final sync = syncAsync.asData?.value ?? const SyncStatusState(phase: SyncPhase.idle);
    final isLandscape = MediaQuery.of(context).orientation == Orientation.landscape;

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        title: const Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.grid_view_rounded, size: 18),
            SizedBox(width: 8),
            Text(
              'DAYTOOL',
              style: TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.w700,
                letterSpacing: 1.6,
              ),
            ),
          ],
        ),
        actions: [
          _SyncStatusPill(
            sync: sync,
            onTapSync: () => ref.read(syncServiceProvider).syncIfPossible(force: true),
            onTapReauth: () =>
                ref.read(authControllerProvider.notifier).signInWithGoogle(),
          ),
          const SizedBox(width: 4),
          PopupMenuButton<String>(
            tooltip: 'アカウント',
            icon: const Icon(Icons.more_horiz_rounded, size: 20),
            onSelected: (value) async {
              if (value == 'sync') {
                await ref.read(syncServiceProvider).syncIfPossible(force: true);
              } else if (value == 'reauth') {
                await ref.read(authControllerProvider.notifier).signInWithGoogle();
              } else if (value == 'logout') {
                await ref.read(authControllerProvider.notifier).signOut();
              }
            },
            itemBuilder: (context) => [
              if (auth.session != null)
                PopupMenuItem<String>(
                  enabled: false,
                  child: Text(
                    auth.session!.user.email,
                    style: const TextStyle(
                      fontSize: 12,
                      color: DaytoolColors.inkMuted,
                    ),
                  ),
                ),
              const PopupMenuItem<String>(
                value: 'sync',
                child: Text('今すぐ同期'),
              ),
              if (sync.needsReauth || auth.reauthRequired)
                const PopupMenuItem<String>(
                  value: 'reauth',
                  child: Text('再サインイン'),
                ),
              const PopupMenuItem<String>(
                value: 'logout',
                child: Text('サインアウト'),
              ),
            ],
          ),
          const SizedBox(width: 6),
        ],
      ),
      body: SafeArea(
        child: Column(
          children: [
            // Non-intrusive re-authentication notice when Refresh Token expired offline.
            // Never blocks local tool usage or export log browsing.
            if (sync.needsReauth || auth.reauthRequired)
              _ReauthNoticeBar(
                busy: auth.busy,
                onReauth: () =>
                    ref.read(authControllerProvider.notifier).signInWithGoogle(),
              ),
            Expanded(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: GridView.count(
                  crossAxisCount: isLandscape ? 3 : 1,
                  mainAxisSpacing: 12,
                  crossAxisSpacing: 12,
                  childAspectRatio: isLandscape ? 1.55 : 3.2,
                  children: [
                    _HubToolCard(
                      icon: Icons.movie_creation_outlined,
                      title: 'メディア連結',
                      subtitle: '画像・動画の無制限連結と精密尺調整',
                      onTap: onOpenMediaConcat,
                    ),
                    _HubToolCard(
                      icon: Icons.history_rounded,
                      title: '書き出しログ',
                      subtitle: '予測容量と実測容量の履歴比較',
                      onTap: () => Navigator.of(context).push(
                        MaterialPageRoute<void>(
                          builder: (_) => const ExportLogsScreen(),
                        ),
                      ),
                    ),
                    _HubToolCard(
                      icon: Icons.memory_rounded,
                      title: '端末スペック',
                      subtitle: '実測ハードウェア・MediaCodec 上限確認',
                      onTap: onOpenDeviceInfo,
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ReauthNoticeBar extends StatelessWidget {
  const _ReauthNoticeBar({
    required this.busy,
    required this.onReauth,
  });

  final bool busy;
  final VoidCallback onReauth;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
      decoration: const BoxDecoration(
        color: DaytoolColors.surface,
        border: Border(
          bottom: BorderSide(color: DaytoolColors.border, width: 0.75),
        ),
      ),
      child: Row(
        children: [
          const Icon(
            Icons.sync_problem_rounded,
            size: 16,
            color: DaytoolColors.warning,
          ),
          const SizedBox(width: 8),
          const Expanded(
            child: Text(
              'クラウド同期に再認証が必要です（オフライン機能は利用可能）',
              style: TextStyle(fontSize: 12, color: DaytoolColors.inkSecondary),
            ),
          ),
          TextButton(
            onPressed: busy ? null : onReauth,
            style: TextButton.styleFrom(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
              minimumSize: const Size(0, 30),
              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
            ),
            child: Text(busy ? '処理中...' : '再認証'),
          ),
        ],
      ),
    );
  }
}

class _SyncStatusPill extends StatelessWidget {
  const _SyncStatusPill({
    required this.sync,
    required this.onTapSync,
    required this.onTapReauth,
  });

  final SyncStatusState sync;
  final VoidCallback onTapSync;
  final VoidCallback onTapReauth;

  @override
  Widget build(BuildContext context) {
    final (IconData icon, String label, Color color, VoidCallback onTap) =
        switch (sync.phase) {
      SyncPhase.syncing => (
          Icons.sync_rounded,
          '同期中',
          DaytoolColors.inkSecondary,
          onTapSync,
        ),
      SyncPhase.reauthRequired => (
          Icons.lock_clock_outlined,
          '要再認証',
          DaytoolColors.warning,
          onTapReauth,
        ),
      SyncPhase.offline => (
          Icons.cloud_off_rounded,
          sync.pendingCount > 0 ? 'オフライン (${sync.pendingCount})' : 'オフライン',
          DaytoolColors.inkMuted,
          onTapSync,
        ),
      SyncPhase.synced => (
          Icons.cloud_done_outlined,
          '同期済',
          DaytoolColors.inkSecondary,
          onTapSync,
        ),
      SyncPhase.error => (
          Icons.cloud_queue_rounded,
          sync.pendingCount > 0 ? '未同期 (${sync.pendingCount})' : '待機',
          DaytoolColors.inkMuted,
          onTapSync,
        ),
      SyncPhase.idle => (
          Icons.cloud_outlined,
          sync.pendingCount > 0 ? '未同期 (${sync.pendingCount})' : '待機',
          DaytoolColors.inkSecondary,
          onTapSync,
        ),
    };

    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(14),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
        decoration: BoxDecoration(
          color: DaytoolColors.surface,
          borderRadius: BorderRadius.circular(14),
          border: Border.all(color: DaytoolColors.border, width: 0.75),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 14, color: color),
            const SizedBox(width: 5),
            Text(
              label,
              style: TextStyle(fontSize: 11, color: color, fontWeight: FontWeight.w500),
            ),
          ],
        ),
      ),
    );
  }
}

class _HubToolCard extends StatelessWidget {
  const _HubToolCard({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.onTap,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(10),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
        decoration: BoxDecoration(
          color: DaytoolColors.surface,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: DaytoolColors.border, width: 0.75),
        ),
        child: Row(
          children: [
            Container(
              width: 40,
              height: 40,
              decoration: BoxDecoration(
                color: DaytoolColors.background,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: DaytoolColors.border, width: 0.75),
              ),
              child: Icon(icon, size: 20, color: DaytoolColors.ink),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: const TextStyle(
                      fontSize: 15,
                      fontWeight: FontWeight.w600,
                      color: DaytoolColors.ink,
                    ),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    subtitle,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 12,
                      color: DaytoolColors.inkSecondary,
                    ),
                  ),
                ],
              ),
            ),
            const Icon(
              Icons.chevron_right_rounded,
              size: 18,
              color: DaytoolColors.inkMuted,
            ),
          ],
        ),
      ),
    );
  }
}
