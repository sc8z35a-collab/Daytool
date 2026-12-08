import 'dart:async';
import 'dart:math' as math;

import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'core/motion/daytool_motion.dart';
import 'core/platform/diagnostics_channel.dart';
import 'core/providers.dart';
import 'core/security/security_controller.dart';
import 'core/theme/daytool_theme.dart';
import 'features/ai_plugin/ai_plugin_screen.dart';
import 'features/app_info/app_info_screen.dart';
import 'features/auth/auth_controller.dart';
import 'features/auth/login_screen.dart';
import 'features/cash_drive/presentation/cash_drive_shell_screen.dart';
import 'features/country_itizu/presentation/country_itizu_shell_screen.dart';
import 'features/country_itizu/state/itizu_controller.dart';
import 'features/device_info/device_info_screen.dart';
import 'features/export_logs/export_logs_screen.dart';
import 'features/hub/hub_screen.dart';
import 'features/media_concat/presentation/media_concat_screen.dart';
import 'features/media_concat/state/export_job_controller.dart';
import 'features/pass/presentation/pass_shell_screen.dart';
import 'features/radio/presentation/radio_shell_screen.dart';
import 'features/radio/state/radio_controller.dart';
import 'features/rocintime/presentation/rocintime_shell_screen.dart';
import 'features/security/security_lockdown_screen.dart';
import 'features/simbench/presentation/simbench_shell_screen.dart';
import 'features/ss_mangan/presentation/ss_mangan_shell_screen.dart';

class DaytoolApp extends ConsumerStatefulWidget {
  const DaytoolApp({
    super.key,
    this.mediaConcatBuilder,
    this.deviceInfoBuilder,
  });

  final WidgetBuilder? mediaConcatBuilder;
  final WidgetBuilder? deviceInfoBuilder;

  @override
  ConsumerState<DaytoolApp> createState() => _DaytoolAppState();
}

class _DaytoolAppState extends ConsumerState<DaytoolApp> {
  final GlobalKey<NavigatorState> _navigatorKey = GlobalKey<NavigatorState>();

  @override
  Widget build(BuildContext context) {
    final mediaConcatBuilder = widget.mediaConcatBuilder;
    final deviceInfoBuilder = widget.deviceInfoBuilder;
    // A critical finding wipes the stored session: drop the in-memory copy directly
    // without re-reading disk, so a failed storage delete can never re-authenticate.
    ref.listen<bool>(
      securityControllerProvider.select((s) => s.tokensQuarantined),
      (previous, next) {
        if (next && previous != true) {
          ref.read(authControllerProvider.notifier).quarantineInMemorySession();
        }
      },
    );
    // Startup fails closed (cloudSyncBlocked=true) until the initial audit completes.
    // Once cleared to safe while authenticated, resume sync automatically.
    ref.listen<bool>(
      securityControllerProvider.select((s) => s.cloudSyncBlocked),
      (previous, next) {
        if (previous == true &&
            !next &&
            ref.read(authControllerProvider).isAuthenticated) {
          unawaited(ref.read(syncServiceProvider).syncIfPossible(force: false));
        }
      },
    );
    // The lockdown only replaces the home screen. Screens, sheets and dialogs opened on
    // top of it would stay in front, so the app kept working with the lockdown hidden
    // underneath: close them all.
    ref.listen<bool>(
      securityControllerProvider.select((s) => s.lockedDown),
      (previous, next) {
        if (next && previous != true) {
          _navigatorKey.currentState?.popUntil((route) => route.isFirst);
        }
      },
    );
    ref.listen<AuthStatus>(
      authControllerProvider.select((s) => s.status),
      (previous, next) {
        if (previous == AuthStatus.authenticated && next != AuthStatus.authenticated) {
          _navigatorKey.currentState?.popUntil((route) => route.isFirst);
        }
      },
    );
    final auth = ref.watch(authControllerProvider);
    final security = ref.watch(securityControllerProvider);

    return MaterialApp(
      navigatorKey: _navigatorKey,
      title: 'DAYTOOL',
      debugShowCheckedModeBanner: false,
      theme: DaytoolTheme.build(),
      locale: const Locale('ja', 'JP'),
      supportedLocales: const [Locale('ja', 'JP'), Locale('en', 'US')],
      localizationsDelegates: const [
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      home: security.lockedDown
          ? const SecurityLockdownScreen()
          : _DaytoolLifecycleAndCrashHost(
              child: _DoubleBackExitGuard(
                child: switch (auth.status) {
                  AuthStatus.loading => const Scaffold(
                      backgroundColor: DaytoolColors.background,
                      body: Center(
                        child: SizedBox(
                          width: 24,
                          height: 24,
                          child: CircularProgressIndicator(
                            strokeWidth: 1.8,
                            color: DaytoolColors.ink,
                          ),
                        ),
                      ),
                    ),
                  AuthStatus.unauthenticated => const LoginScreen(),
                  AuthStatus.authenticated => Builder(
                      builder: (navContext) => HubScreen(
                        onOpenMediaConcat: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              builder: mediaConcatBuilder ??
                                  (_) => const MediaConcatScreen(),
                            ),
                          );
                        },
                        onOpenDeviceInfo: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              builder: deviceInfoBuilder ??
                                  (_) => const DeviceInfoScreen(),
                            ),
                          );
                        },
                        onOpenExportLogs: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              builder: (_) => const ExportLogsScreen(),
                            ),
                          );
                        },
                        onOpenAppInfo: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              builder: (_) => const AppInfoScreen(),
                            ),
                          );
                        },
                        onOpenAiPlugin: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              builder: (_) => const AiPluginScreen(),
                            ),
                          );
                        },
                        onOpenPass: () {
                          // PassShellScreen locks natively and wipes decoded images,
                          // image caches and controllers whenever it closes.
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              settings: const RouteSettings(name: PassShellScreen.routeName),
                              builder: (_) => const PassShellScreen(),
                            ),
                          );
                        },
                        onOpenRocinTime: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              settings: const RouteSettings(name: RocinTimeShellScreen.routeName),
                              builder: (_) => const RocinTimeShellScreen(),
                            ),
                          );
                        },
                        onOpenRadio: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              settings: const RouteSettings(name: RadioShellScreen.routeName),
                              builder: (_) => const RadioShellScreen(),
                            ),
                          );
                        },
                        onOpenCountryItizu: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              settings: const RouteSettings(
                                name: CountryItizuShellScreen.routeName,
                              ),
                              builder: (_) => const CountryItizuShellScreen(),
                            ),
                          );
                        },
                        onOpenCashDrive: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              settings: const RouteSettings(name: CashDriveShellScreen.routeName),
                              builder: (_) => const CashDriveShellScreen(),
                            ),
                          );
                        },
                        onOpenSsMangan: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              settings: const RouteSettings(name: SsManganShellScreen.routeName),
                              builder: (_) => const SsManganShellScreen(),
                            ),
                          );
                        },
                        onOpenSimBench: () {
                          Navigator.of(navContext).push(
                            DaytoolPageRoute<void>(
                              settings: const RouteSettings(name: SimBenchShellScreen.routeName),
                              builder: (_) => const SimBenchShellScreen(),
                            ),
                          );
                        },
                      ),
                    ),
                },
              ),
            ),
    );
  }
}

/// Requires pressing the Android Back button TWICE within 2 seconds on root screens to exit.
/// CRITICAL: If a media export or live Radio broadcast/recording is running, exiting moves the
/// task to background (`moveTaskToBack`) so the Foreground Service continues uninterrupted.
class _DoubleBackExitGuard extends ConsumerStatefulWidget {
  const _DoubleBackExitGuard({required this.child});

  final Widget child;

  @override
  ConsumerState<_DoubleBackExitGuard> createState() =>
      _DoubleBackExitGuardState();
}

class _DoubleBackExitGuardState extends ConsumerState<_DoubleBackExitGuard> {
  Stopwatch? _lastBackStopwatch;
  bool _exiting = false;

  @override
  void dispose() {
    _lastBackStopwatch?.stop();
    _lastBackStopwatch = null;
    super.dispose();
  }

  Future<void> _handleRootBack() async {
    if (_exiting || !mounted) return;
    final isExporting =
        ref.read(exportJobControllerProvider.exists) &&
        ref.read(exportJobControllerProvider).running;
    final isRadioActive =
        ref.read(radioControllerProvider.exists) &&
        ref.read(radioControllerProvider).isActiveBackgroundSession;
    final isItizuLocked =
        ref.read(itizuControllerProvider.exists) &&
        ref.read(itizuControllerProvider).isLocked;
    final keepInBackground = isExporting || isRadioActive || isItizuLocked;

    final sw = _lastBackStopwatch;
    if (sw == null || sw.elapsed > const Duration(seconds: 2)) {
      sw?.stop();
      _lastBackStopwatch = Stopwatch()..start();
      HapticFeedback.selectionClick();
      if (!mounted) return;
      final messenger = ScaffoldMessenger.maybeOf(context);
      messenger?.hideCurrentSnackBar();
      messenger?.showSnackBar(
        SnackBar(
          duration: const Duration(seconds: 2),
          content: Text(
            isExporting
                ? 'もう一度戻るを押すとバックグラウンドへ移行します（書き出しは続行されます）'
                : isRadioActive
                    ? 'もう一度戻るを押すとバックグラウンドへ移行します（Radio 再生は続行されます）'
                    : isItizuLocked
                        ? 'もう一度戻るを押すとバックグラウンドへ移行します（Country Itizu 測位は続行されます）'
                        : 'もう一度戻るを押すとアプリを終了します',
          ),
        ),
      );
      return;
    }

    sw.stop();
    _lastBackStopwatch = null;
    _exiting = true;
    try {
      final exportService = ref.read(exportServiceChannelProvider);
      if (keepInBackground) {
        // Keep Activity + Foreground Services alive in background
        await exportService.moveTaskToBack();
      } else {
        await exportService.finishActivity();
      }
    } catch (_) {
    } finally {
      _exiting = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) return;
        unawaited(_handleRootBack());
      },
      child: widget.child,
    );
  }
}

/// Monitors app lifecycle resume for continuous silent security verification,
/// and checks unread native/Dart crash logs once on app startup.
class _DaytoolLifecycleAndCrashHost extends ConsumerStatefulWidget {
  const _DaytoolLifecycleAndCrashHost({required this.child});

  final Widget child;

  @override
  ConsumerState<_DaytoolLifecycleAndCrashHost> createState() =>
      _DaytoolLifecycleAndCrashHostState();
}

class _DaytoolLifecycleAndCrashHostState
    extends ConsumerState<_DaytoolLifecycleAndCrashHost>
    with WidgetsBindingObserver {
  bool _checked = false;
  Timer? _watchdogTimer;
  final math.Random _rng = math.Random();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) => _checkUnreadCrash());
    _scheduleWatchdog();
  }

  @override
  void dispose() {
    _watchdogTimer?.cancel();
    _watchdogTimer = null;
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  /// Secua Z2 L21: jittered foreground-only watchdog (45–75s) so late-attached
  /// instrumentation (Frida/ptrace after startup) is caught without draining background battery.
  void _scheduleWatchdog() {
    _watchdogTimer?.cancel();
    final delaySec = 45 + _rng.nextInt(31);
    _watchdogTimer = Timer(Duration(seconds: delaySec), () {
      if (!mounted) return;
      unawaited(ref.read(securityControllerProvider.notifier).runSilentCheck());
      _scheduleWatchdog();
    });
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      unawaited(ref.read(securityControllerProvider.notifier).runSilentCheck());
      _scheduleWatchdog();
    } else if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.inactive ||
        state == AppLifecycleState.hidden ||
        state == AppLifecycleState.detached) {
      _watchdogTimer?.cancel();
      _watchdogTimer = null;
    }
  }

  Future<void> _checkUnreadCrash() async {
    if (_checked || !mounted) return;
    _checked = true;

    final channel = ref.read(diagnosticsChannelProvider);
    final securityChannel = ref.read(securityChannelProvider);
    final DiagnosticsReport report;
    try {
      report = await channel.getDiagnostics();
    } catch (_) {
      return;
    }
    if (!mounted || !report.hasUnreadCrash || report.lastCrashText.trim().isEmpty) {
      return;
    }

    final copyText = report.buildCopyText();
    var closing = false;
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (dlgCtx) {
        // Fits landscape phones (shorter than the old fixed 300-340 px box)
        final viewportHeight = MediaQuery.sizeOf(dlgCtx).height;
        final safeViewport =
            viewportHeight.isFinite && viewportHeight > 0 ? viewportHeight : 640.0;
        final boxHeight = math.min(
          report.looksLikeHardwareEncoderCrash ? 340.0 : 300.0,
          math.max(120.0, safeViewport * 0.5),
        );
        return AlertDialog(
        // Landscape phones are shorter than this dialog: scroll instead of overflowing
        scrollable: true,
        title: const Row(
          children: [
            Icon(Icons.bug_report_outlined, size: 19, color: DaytoolColors.danger),
            SizedBox(width: 8),
            Expanded(
              child: Text(
                '前回の強制終了ログを検出しました',
                style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
              ),
            ),
          ],
        ),
        content: SizedBox(
          width: double.maxFinite,
          height: boxHeight,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (report.looksLikeHardwareEncoderCrash) ...[
                // Bounded (scrolls beyond) so that with large fonts the hint cannot take
                // the whole box and push the log out of it
                ConstrainedBox(
                  constraints: BoxConstraints(maxHeight: boxHeight * 0.45),
                  child: SingleChildScrollView(
                    child: Container(
                  padding: const EdgeInsets.all(9),
                  margin: const EdgeInsets.only(bottom: 8),
                  decoration: BoxDecoration(
                    color: DaytoolColors.surface,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: DaytoolColors.warning, width: 0.8),
                  ),
                  child: const Text(
                    'ハードウェアエンコード（MediaCodec）中に異常終了した可能性があります。'
                    '書き出し設定の「その他」→「ハードウェアエンコード優先」を OFF（SW固定）にすると回避できる場合があります。',
                    style: TextStyle(
                      fontSize: 11,
                      height: 1.4,
                      color: DaytoolColors.warning,
                      fontWeight: FontWeight.w500,
                    ),
                  ),
                    ),
                  ),
                ),
              ],
              Expanded(
                child: Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: DaytoolColors.surface,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: DaytoolColors.border, width: 0.75),
                  ),
                  child: SingleChildScrollView(
                    child: SelectableText(
                      copyText,
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 10,
                        height: 1.4,
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
        actionsOverflowButtonSpacing: 8,
        actions: [
          OutlinedButton.icon(
            onPressed: () async {
              try {
                await securityChannel.copyDiagnosticText(copyText);
                if (dlgCtx.mounted) {
                  ScaffoldMessenger.maybeOf(dlgCtx)?.showSnackBar(
                    const SnackBar(content: Text('クラッシュログをコピーしました')),
                  );
                }
              } catch (_) {
                if (dlgCtx.mounted) {
                  ScaffoldMessenger.maybeOf(dlgCtx)?.showSnackBar(
                    const SnackBar(content: Text('クラッシュログのコピーに失敗しました')),
                  );
                }
              }
            },
            icon: const Icon(Icons.copy_rounded, size: 15),
            label: const Text('コピー', overflow: TextOverflow.ellipsis),
          ),
          FilledButton(
            onPressed: () async {
              if (closing) return;
              closing = true;
              try {
                try {
                  await channel.markCrashRead();
                } catch (_) {}
                if (mounted) {
                  ref.invalidate(diagnosticsReportProvider);
                }
                if (dlgCtx.mounted && (ModalRoute.of(dlgCtx)?.isCurrent ?? false)) {
                  Navigator.of(dlgCtx).pop();
                }
              } finally {
                closing = false;
              }
            },
            child: const Text('閉じる', overflow: TextOverflow.ellipsis),
          ),
        ],
      );
      },
    );
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
