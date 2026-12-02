import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/motion/daytool_motion.dart';
import '../../core/network/sync_service.dart';
import '../../core/platform/security_channel.dart';
import '../../core/providers.dart';
import '../../core/security/secua_z1.dart';
import '../../core/security/security_controller.dart';
import '../../core/settings/local_prefs.dart';
import '../../core/theme/daytool_theme.dart';
import '../ai_plugin/ai_plugin_screen.dart';
import '../app_info/app_info_screen.dart';
import '../auth/auth_controller.dart';
import '../cash_drive/presentation/cash_drive_shell_screen.dart';
import '../country_itizu/presentation/country_itizu_shell_screen.dart';
import '../export_logs/export_logs_screen.dart';
import '../media_concat/state/export_job_controller.dart';
import '../pass/presentation/pass_shell_screen.dart';
import '../radio/presentation/radio_shell_screen.dart';
import '../radio/state/radio_controller.dart';
import '../rocintime/presentation/rocintime_shell_screen.dart';
import '../security/security_audit_sheet.dart';
import '../simbench/presentation/simbench_shell_screen.dart';
import '../ss_mangan/presentation/ss_mangan_shell_screen.dart';

class HubScreen extends ConsumerWidget {
  const HubScreen({
    super.key,
    required this.onOpenMediaConcat,
    required this.onOpenDeviceInfo,
    this.onOpenExportLogs,
    this.onOpenAppInfo,
    this.onOpenAiPlugin,
    this.onOpenPass,
    this.onOpenRocinTime,
    this.onOpenRadio,
    this.onOpenCountryItizu,
    this.onOpenCashDrive,
    this.onOpenSsMangan,
    this.onOpenSimBench,
  });

  final VoidCallback onOpenMediaConcat;
  final VoidCallback onOpenDeviceInfo;
  final VoidCallback? onOpenExportLogs;
  final VoidCallback? onOpenAppInfo;
  final VoidCallback? onOpenAiPlugin;

  /// Bucket PASS 2026 (PASS): the vault route, which runs its own strict gate.
  final VoidCallback? onOpenPass;

  /// Rocin'Time v1.0: 10-year fixed digital time capsule route (API 36+/64-bit runtime gate).
  final VoidCallback? onOpenRocinTime;

  /// DAYTOOL Radio: isolated :radio_engine ephemeral generative broadcast route (API 36+/64-bit).
  final VoidCallback? onOpenRadio;

  /// Country Itizu: rural Aichi offline GNSS cycling destination lock-in tool.
  final VoidCallback? onOpenCountryItizu;

  /// Cash Drive APP v1.0: isolated archive & launcher for homemade games & shelved apps.
  final VoidCallback? onOpenCashDrive;

  /// SS Mangan (Security Secret Mangan): ephemeral anonymous search & Airlock isolated WebView.
  final VoidCallback? onOpenSsMangan;

  /// SimBench v1.0 (Tool #9): offline integrated 2D physics, fluid/thermal, and 2D GI optics lab.
  final VoidCallback? onOpenSimBench;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    // Re-sign-in runs from here (notice bar, sync pill, menu). Its error was only shown on
    // the login screen, so a failure here looked like the button did nothing.
    ref.listen<String?>(
      authControllerProvider.select((s) => s.errorMessage),
      (previous, next) {
        if (next == null || next == previous) return;
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.hideCurrentSnackBar();
        messenger?.showSnackBar(SnackBar(content: Text(next)));
      },
    );
    final auth = ref.watch(authControllerProvider);
    final cloudSyncEnabled = ref.watch(cloudSyncEnabledProvider);
    final syncAsync = ref.watch(syncStatusProvider);
    final sync = syncAsync.asData?.value ?? const SyncStatusState(phase: SyncPhase.idle);
    final job = ref.watch(exportJobControllerProvider);
    final radio = ref.watch(radioControllerProvider);
    final sec = ref.watch(securityControllerProvider);
    final isLandscape = MediaQuery.of(context).orientation == Orientation.landscape;

    void openLogs() {
      if (onOpenExportLogs != null) {
        onOpenExportLogs!();
      } else {
        Navigator.of(context).push(
          DaytoolPageRoute<void>(builder: (_) => const ExportLogsScreen()),
        );
      }
    }

    void openAiPlugin() {
      if (onOpenAiPlugin != null) {
        onOpenAiPlugin!();
      } else {
        Navigator.of(context).push(
          DaytoolPageRoute<void>(builder: (_) => const AiPluginScreen()),
        );
      }
    }

    void openPass() {
      if (onOpenPass != null) {
        onOpenPass!();
      } else {
        Navigator.of(context).push(
          DaytoolPageRoute<void>(
            settings: const RouteSettings(name: PassShellScreen.routeName),
            builder: (_) => const PassShellScreen(),
          ),
        );
      }
    }

    void openRocinTime() {
      if (onOpenRocinTime != null) {
        onOpenRocinTime!();
      } else {
        Navigator.of(context).push(
          DaytoolPageRoute<void>(
            settings: const RouteSettings(name: RocinTimeShellScreen.routeName),
            builder: (_) => const RocinTimeShellScreen(),
          ),
        );
      }
    }

    void openRadio() {
      if (onOpenRadio != null) {
        onOpenRadio!();
      } else {
        Navigator.of(context).push(
          DaytoolPageRoute<void>(
            settings: const RouteSettings(name: RadioShellScreen.routeName),
            builder: (_) => const RadioShellScreen(),
          ),
        );
      }
    }

    void openCountryItizu() {
      if (onOpenCountryItizu != null) {
        onOpenCountryItizu!();
      } else {
        Navigator.of(context).push(
          DaytoolPageRoute<void>(
            settings: const RouteSettings(name: CountryItizuShellScreen.routeName),
            builder: (_) => const CountryItizuShellScreen(),
          ),
        );
      }
    }

    void openCashDrive() {
      if (onOpenCashDrive != null) {
        onOpenCashDrive!();
      } else {
        Navigator.of(context).push(
          DaytoolPageRoute<void>(
            settings: const RouteSettings(name: CashDriveShellScreen.routeName),
            builder: (_) => const CashDriveShellScreen(),
          ),
        );
      }
    }

    void openSsMangan() {
      if (onOpenSsMangan != null) {
        onOpenSsMangan!();
      } else {
        Navigator.of(context).push(
          DaytoolPageRoute<void>(
            settings: const RouteSettings(name: SsManganShellScreen.routeName),
            builder: (_) => const SsManganShellScreen(),
          ),
        );
      }
    }

    void openSimBench() {
      if (onOpenSimBench != null) {
        onOpenSimBench!();
      } else {
        Navigator.of(context).push(
          DaytoolPageRoute<void>(
            settings: const RouteSettings(name: SimBenchShellScreen.routeName),
            builder: (_) => const SimBenchShellScreen(),
          ),
        );
      }
    }

    void openInfo() {
      if (onOpenAppInfo != null) {
        onOpenAppInfo!();
      } else {
        Navigator.of(context).push(
          DaytoolPageRoute<void>(builder: (_) => const AppInfoScreen()),
        );
      }
    }

    final reducedMotion = DaytoolMotion.reduceMotion(context);
    final secColor = switch (sec.level) {
      SecurityThreatLevel.safe => DaytoolColors.inkMuted,
      SecurityThreatLevel.warning => DaytoolColors.warning,
      SecurityThreatLevel.critical => DaytoolColors.danger,
    };
    final secBorderColor = switch (sec.level) {
      SecurityThreatLevel.safe => DaytoolColors.border,
      SecurityThreatLevel.warning => DaytoolColors.warning,
      SecurityThreatLevel.critical => DaytoolColors.danger,
    };

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        title: const Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.grid_view_rounded, size: 18),
            SizedBox(width: 8),
            Flexible(
              child: FittedBox(
                fit: BoxFit.scaleDown,
                child: Text(
                  'DAYTOOL',
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w700,
                    letterSpacing: 1.6,
                  ),
                ),
              ),
            ),
          ],
        ),
        actions: [
          _SyncStatusPill(
            sync: sync,
            authBusy: auth.busy,
            onTapSync: () => ref.read(syncServiceProvider).syncIfPossible(force: true),
            onTapReauth: () =>
                ref.read(authControllerProvider.notifier).signInWithGoogle(),
          ),
          const SizedBox(width: 4),
          PopupMenuButton<String>(
            key: const ValueKey('hub_overflow_menu'),
            tooltip: 'メニュー',
            icon: const Icon(Icons.more_horiz_rounded, size: 20),
            onSelected: (value) async {
              switch (value) {
                case 'export_logs':
                  openLogs();
                case 'device_info':
                  onOpenDeviceInfo();
                case 'app_info':
                  openInfo();
                case 'security_check':
                  if (context.mounted) {
                    await showForcedSecurityAuditModal(context);
                  }
                case 'sync':
                  await ref.read(syncServiceProvider).syncIfPossible(force: true);
                case 'cloud_sync_toggle':
                  try {
                    final prefsNotifier = ref.read(cloudSyncEnabledProvider.notifier);
                    final syncService = ref.read(syncServiceProvider);
                    final enabled = await prefsNotifier.ensureLoaded();
                    await prefsNotifier.setEnabled(!enabled);
                    if (!enabled) {
                      await syncService.syncIfPossible(force: true);
                    } else {
                      await syncService.syncIfPossible();
                    }
                    if (context.mounted) {
                      final messenger = ScaffoldMessenger.maybeOf(context);
                      messenger?.hideCurrentSnackBar();
                      messenger?.showSnackBar(
                        SnackBar(
                          content: Text(
                            enabled
                                ? 'クラウド同期をオフにしました（データは端末内にだけ保存されます）'
                                : 'クラウド同期をオンにしました',
                          ),
                        ),
                      );
                    }
                  } catch (_) {
                    if (context.mounted) {
                      final messenger = ScaffoldMessenger.maybeOf(context);
                      messenger?.hideCurrentSnackBar();
                      messenger?.showSnackBar(
                        const SnackBar(content: Text('同期設定の変更に失敗しました。もう一度お試しください')),
                      );
                    }
                  }
                case 'reauth':
                  await ref.read(authControllerProvider.notifier).signInWithGoogle();
                case 'logout':
                  final authNotifier = ref.read(authControllerProvider.notifier);
                  final confirmed = await showDialog<bool>(
                    context: context,
                    builder: (dlgCtx) => AlertDialog(
                      scrollable: true,
                      title: const Text(
                        'ログアウトしますか？',
                        style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
                      ),
                      content: const Text(
                        '端末内の書き出し履歴と設定はそのまま残ります。'
                        '別のアカウントでログインした場合、未同期の変更はこの端末内だけに残ります。',
                        style: TextStyle(fontSize: 12.5, height: 1.5),
                      ),
                      actions: [
                        TextButton(
                          onPressed: () => Navigator.of(dlgCtx).pop(false),
                          child: const Text('キャンセル'),
                        ),
                        FilledButton(
                          key: const ValueKey('confirm_logout_btn'),
                          onPressed: () => Navigator.of(dlgCtx).pop(true),
                          child: const Text('ログアウト'),
                        ),
                      ],
                    ),
                  );
                  if (confirmed == true) {
                    await authNotifier.signOut();
                  }
              }
            },
            itemBuilder: (context) => [
              const PopupMenuItem<String>(
                value: 'export_logs',
                child: Row(
                  children: [
                    Icon(Icons.history_rounded, size: 17),
                    SizedBox(width: 10),
                    Flexible(child: Text('書き出しログ')),
                  ],
                ),
              ),
              const PopupMenuItem<String>(
                value: 'device_info',
                child: Row(
                  children: [
                    Icon(Icons.memory_rounded, size: 17),
                    SizedBox(width: 10),
                    Flexible(child: Text('端末スペック')),
                  ],
                ),
              ),
              const PopupMenuItem<String>(
                value: 'app_info',
                child: Row(
                  children: [
                    Icon(Icons.info_outline_rounded, size: 17),
                    SizedBox(width: 10),
                    Flexible(child: Text('DAYTOOL バージョンと情報')),
                  ],
                ),
              ),
              const PopupMenuItem<String>(
                value: 'security_check',
                child: Row(
                  children: [
                    Icon(Icons.shield_outlined, size: 17),
                    SizedBox(width: 10),
                    Flexible(child: Text('${SecuaZ1.systemName} チェック')),
                  ],
                ),
              ),
              const PopupMenuDivider(),
              if (auth.session != null)
                PopupMenuItem<String>(
                  enabled: false,
                  child: Text(
                    auth.session!.user.email,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 11.5,
                      color: DaytoolColors.inkMuted,
                    ),
                  ),
                ),
              const PopupMenuItem<String>(
                value: 'sync',
                child: Text('今すぐ同期'),
              ),
              PopupMenuItem<String>(
                key: const ValueKey('hub_cloud_sync_toggle'),
                value: 'cloud_sync_toggle',
                child: Text(
                  cloudSyncEnabled
                      ? 'クラウド同期をオフにする'
                      : 'クラウド同期をオンにする',
                ),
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
            if (sync.needsReauth || auth.reauthRequired)
              _ReauthNoticeBar(
                busy: auth.busy,
                onReauth: () =>
                    ref.read(authControllerProvider.notifier).signInWithGoogle(),
              ),

            // Live background export status strip when exporting in background
            AnimatedSize(
              duration: reducedMotion ? Duration.zero : DaytoolMotion.standard,
              curve: DaytoolMotion.snappy,
              child: job.running
                  ? InkWell(
                      onTap: () {
                        ref.read(exportJobControllerProvider.notifier).restoreOverlay();
                        onOpenMediaConcat();
                      },
                      child: Container(
                        width: double.infinity,
                        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
                        decoration: const BoxDecoration(
                          color: DaytoolColors.surface,
                          border: Border(
                            bottom: BorderSide(color: DaytoolColors.border, width: 0.75),
                          ),
                        ),
                        child: Row(
                          children: [
                            const SizedBox(
                              width: 14,
                              height: 14,
                              child: CircularProgressIndicator(
                                strokeWidth: 1.6,
                                color: DaytoolColors.ink,
                              ),
                            ),
                            const SizedBox(width: 10),
                            const Flexible(
                              flex: 0,
                              child: Text(
                                '処理中',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                              ),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: ExportKineticBar(progress: job.progress, height: 4),
                            ),
                            const SizedBox(width: 10),
                            AnimatedMetricText(
                              '${job.bytePercent}%',
                              style: DaytoolTheme.monoNumeric.copyWith(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                          ],
                        ),
                      ),
                    )
                  : const SizedBox.shrink(),
            ),

            // Live background Radio status strip when playing or recording in :radio_engine
            AnimatedSize(
              duration: reducedMotion ? Duration.zero : DaytoolMotion.standard,
              curve: DaytoolMotion.snappy,
              child: radio.isActiveBackgroundSession
                  ? InkWell(
                      key: const ValueKey('hub_radio_live_strip'),
                      onTap: openRadio,
                      child: Container(
                        width: double.infinity,
                        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 9),
                        decoration: const BoxDecoration(
                          color: DaytoolColors.surface,
                          border: Border(
                            bottom: BorderSide(color: DaytoolColors.border, width: 0.75),
                          ),
                        ),
                        child: Row(
                          children: [
                            Icon(
                              radio.recording
                                  ? Icons.fiber_manual_record_rounded
                                  : Icons.radio_rounded,
                              size: 14,
                              color: radio.recording
                                  ? DaytoolColors.danger
                                  : DaytoolColors.ink,
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                radio.recording
                                    ? 'Radio 録音中 · ${radio.currentStation.name}'
                                    : 'Radio 再生中 · ${radio.currentStation.name}',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w600,
                                  color: DaytoolColors.ink,
                                ),
                              ),
                            ),
                            const Icon(
                              Icons.chevron_right_rounded,
                              size: 16,
                              color: DaytoolColors.inkMuted,
                            ),
                          ],
                        ),
                      ),
                    )
                  : const SizedBox.shrink(),
            ),

            // Ultra-clean minimalist Hub body (Tools only; logs/specs/info/security live cleanly in `...`)
            Expanded(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Expanded(
                      child: LayoutBuilder(
                        builder: (context, constraints) {
                          final columns = isLandscape ? 2 : 1;
                          final safeMaxWidth =
                              constraints.maxWidth.isFinite && constraints.maxWidth > 0
                                  ? constraints.maxWidth
                                  : 0.0;
                          final rawCardWidth =
                              (safeMaxWidth - 12 * (columns - 1)) / columns;
                          final cardWidth = rawCardWidth > 0 ? rawCardWidth : 0.0;
                          // Fixed grid cells cut the card text off with large system font
                          // sizes: keep the usual proportions as a minimum and let cards grow.
                          final minCardHeight = cardWidth / (isLandscape ? 2.2 : 3.0);
                          final cards = [
                            StaggeredEntrance(
                              index: 0,
                              child: _HubToolCard(
                                icon: Icons.movie_creation_outlined,
                                title: 'メディア連結',
                                subtitle: '画像・動画の無制限連結と精密尺調整',
                                onTap: onOpenMediaConcat,
                              ),
                            ),
                            StaggeredEntrance(
                              index: 1,
                              child: _HubToolCard(
                                key: const ValueKey('hub_ai_plugin_card'),
                                icon: Icons.smart_toy_outlined,
                                title: 'AI アプリ化プラグイン',
                                subtitle: 'android-play-forge の保存・共有・起動プロンプト・説明書',
                                onTap: openAiPlugin,
                              ),
                            ),
                            StaggeredEntrance(
                              index: 2,
                              child: _HubToolCard(
                                key: const ValueKey('hub_pass_card'),
                                icon: Icons.lock_outline_rounded,
                                title: 'Bucket PASS 2026（PASS）',
                                subtitle: '完全オフラインの耐量子暗号金庫（パスワード・メディア・刻印ログ）',
                                onTap: openPass,
                              ),
                            ),
                            StaggeredEntrance(
                              index: 3,
                              child: _HubToolCard(
                                key: const ValueKey('hub_rocintime_card'),
                                icon: Icons.hourglass_top_rounded,
                                title: "Rocin'Time（ロックタイム）",
                                subtitle: '10年固定タイムカプセル（耐量子2要素・100% RS-FEC・ZIP64）',
                                onTap: openRocinTime,
                              ),
                            ),
                            StaggeredEntrance(
                              index: 4,
                              child: _HubToolCard(
                                key: const ValueKey('hub_radio_card'),
                                icon: Icons.radio_rounded,
                                title: 'Radio（リアルタイム生成ラジオ）',
                                subtitle: '巻き戻し不可の一度きり楽譜AI生成・多楽器演奏・24-bit FLAC録音',
                                onTap: openRadio,
                              ),
                            ),
                            StaggeredEntrance(
                              index: 5,
                              child: _HubToolCard(
                                key: const ValueKey('hub_country_itizu_card'),
                                icon: Icons.explore_outlined,
                                title: 'Country Itizu',
                                subtitle: '愛知の田舎一途サイクリング（オフラインGNSS 300m・非リセット）',
                                onTap: openCountryItizu,
                              ),
                            ),
                            StaggeredEntrance(
                              index: 6,
                              child: _HubToolCard(
                                key: const ValueKey('hub_cash_drive_card'),
                                icon: Icons.sports_esports_outlined,
                                title: 'Cash Drive APP',
                                subtitle: '自作ゲーム・お蔵入りアプリの隔離アーカイブ保管庫（完全オフライン）',
                                onTap: openCashDrive,
                              ),
                            ),
                            StaggeredEntrance(
                              index: 7,
                              child: _HubToolCard(
                                key: const ValueKey('hub_ss_mangan_card'),
                                icon: Icons.travel_explore_rounded,
                                title: 'SS Mangan（匿名検索）',
                                subtitle: 'セキュリティー・シークレット・マンガン（全揮発・Airlock・純フェイルクローズ）',
                                onTap: openSsMangan,
                              ),
                            ),
                            StaggeredEntrance(
                              index: 8,
                              child: _HubToolCard(
                                key: const ValueKey('hub_simbench_card'),
                                icon: Icons.science_outlined,
                                title: 'SimBench（物理・流体・光学ラボ）',
                                subtitle: '24/30/60/120 Hz 切替・光熱連成・モーダル音響・30プリセット（完全オフライン）',
                                onTap: openSimBench,
                              ),
                            ),
                          ];
                          return SingleChildScrollView(
                            child: Wrap(
                              spacing: 12,
                              runSpacing: 12,
                              children: [
                                for (final card in cards)
                                  SizedBox(
                                    width: cardWidth,
                                    child: ConstrainedBox(
                                      constraints: BoxConstraints(minHeight: minCardHeight),
                                      child: card,
                                    ),
                                  ),
                              ],
                            ),
                          );
                        },
                      ),
                    ),

                    // Subtle enterprise security posture footer pill (tappable for instant audit)
                    StaggeredEntrance(
                      index: 8,
                      child: Center(
                        child: DaytoolPressable(
                          onTap: () => showForcedSecurityAuditModal(context),
                          borderRadius: BorderRadius.circular(18),
                          child: Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 6,
                            ),
                            decoration: BoxDecoration(
                              color: DaytoolColors.surface,
                              borderRadius: BorderRadius.circular(18),
                              border: Border.all(
                                color: secBorderColor,
                                width: 0.75,
                              ),
                            ),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                Icon(
                                  Icons.verified_user_outlined,
                                  size: 13,
                                  color: sec.level == SecurityThreatLevel.safe
                                      ? DaytoolColors.inkSecondary
                                      : secColor,
                                ),
                                const SizedBox(width: 6),
                                Flexible(
                                  child: Text(
                                    switch (sec.level) {
                                      SecurityThreatLevel.safe => '${SecuaZ1.tagline} 稼働中',
                                      SecurityThreatLevel.warning => 'セキュリティ警告あり（タップして検査）',
                                      SecurityThreatLevel.critical => 'セキュリティ異常検知（タップして検査）',
                                    },
                                    textAlign: TextAlign.center,
                                    style: TextStyle(
                                      fontSize: 10.5,
                                      color: secColor,
                                      fontWeight: FontWeight.w500,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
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
          const SizedBox(width: 6),
          Flexible(
            flex: 0,
            child: TextButton(
              onPressed: busy ? null : onReauth,
              style: TextButton.styleFrom(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                minimumSize: const Size(0, 30),
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
              ),
              child: Text(
                busy ? '処理中...' : '再認証',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
            ),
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
    this.authBusy = false,
  });

  final SyncStatusState sync;
  final VoidCallback onTapSync;
  final VoidCallback onTapReauth;
  final bool authBusy;

  @override
  Widget build(BuildContext context) {
    final (IconData icon, String label, Color color, VoidCallback? onTap) =
        switch (sync.phase) {
      SyncPhase.syncing => (
          Icons.sync_rounded,
          '同期中',
          DaytoolColors.inkSecondary,
          null,
        ),
      SyncPhase.reauthRequired => (
          Icons.lock_clock_outlined,
          '要再認証',
          DaytoolColors.warning,
          authBusy ? null : onTapReauth,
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
      SyncPhase.disabled => (
          Icons.cloud_off_outlined,
          '同期オフ',
          DaytoolColors.inkMuted,
          null,
        ),
      SyncPhase.idle => (
          Icons.cloud_outlined,
          sync.pendingCount > 0 ? '未同期 (${sync.pendingCount})' : '待機',
          DaytoolColors.inkSecondary,
          onTapSync,
        ),
    };

    return ConstrainedBox(
      // With large system fonts the pill used to push the app bar past the screen edge
      constraints: BoxConstraints(maxWidth: MediaQuery.sizeOf(context).width * 0.45),
      child: InkWell(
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
              Flexible(
                child: Text(
                  label,
                  maxLines: 1,
                  softWrap: false,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontSize: 11, color: color, fontWeight: FontWeight.w500),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _HubToolCard extends StatelessWidget {
  const _HubToolCard({
    super.key,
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
    return DaytoolPressable(
      onTap: onTap,
      borderRadius: BorderRadius.circular(12),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 16),
        decoration: BoxDecoration(
          color: DaytoolColors.surface,
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: DaytoolColors.border, width: 0.75),
        ),
        child: Row(
          children: [
            Container(
              width: 44,
              height: 44,
              decoration: BoxDecoration(
                color: DaytoolColors.background,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: DaytoolColors.border, width: 0.75),
              ),
              child: Icon(icon, size: 21, color: DaytoolColors.ink),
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
