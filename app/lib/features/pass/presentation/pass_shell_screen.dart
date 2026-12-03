import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/motion/daytool_motion.dart';
import '../../../core/security/secua_z1.dart';
import '../../../core/security/security_controller.dart';
import '../../../core/theme/daytool_theme.dart';
import '../data/pass_models.dart';
import '../state/pass_controller.dart';
import 'pass_home_screen.dart';
import 'pass_lock_screen.dart';
import 'pass_setup_screen.dart';

/// Entry of Bucket PASS 2026 (PASS).
///
/// - Opening runs the Secua Z1 / TEPPEKI audit plus the PASS strict gate; any failure
///   only shows the reasons (nothing is ever wiped automatically).
/// - Back handling: inner PASS screens go back with one press; on the PASS top screen
///   (and the sign-in screens) two presses within 1.0 s return to the hub and lock at
///   once. The first press shows a 1.0 s countdown ring. There is no on-screen back button.
/// - Any lock (pause, focus loss, screen off, 10 min idle, share sheet, permission
///   dialog, double back) wipes the native keys and every decoded value, and returns to
///   the hub.
class PassShellScreen extends ConsumerStatefulWidget {
  const PassShellScreen({super.key});

  static const routeName = '/pass';

  @override
  ConsumerState<PassShellScreen> createState() => _PassShellScreenState();
}

class _PassShellScreenState extends ConsumerState<PassShellScreen> with WidgetsBindingObserver, SingleTickerProviderStateMixin {
  final _nestedKey = GlobalKey<NavigatorState>();

  /// The countdown ring *is* the double-back window: a second press while it runs leaves
  /// PASS. `preserve` keeps the full 1.0 s even with the system "remove animations"
  /// setting (which would otherwise shrink it to 50 ms).
  late final AnimationController _ring = AnimationController(
    vsync: this,
    duration: doubleBackWindow,
    animationBehavior: AnimationBehavior.preserve,
  );
  bool _leaving = false;

  /// Read once in initState: `ref` must not be used in dispose (Riverpod 3 throws), and the
  /// lock in dispose is the one that must never be skipped.
  late final PassController _ctrl;
  bool _keepSecure = false;

  /// Window during which a second back press leaves PASS.
  static const doubleBackWindow = Duration(milliseconds: 1000);

  @override
  void initState() {
    super.initState();
    _ctrl = ref.read(passControllerProvider.notifier);
    _keepSecure = ref.read(securityControllerProvider).screenProtected;
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) unawaited(_ctrl.enter());
    });
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _ring.dispose();
    if (!_leaving) {
      // Route removed without going through _exitToHub (e.g. the app lockdown closed
      // every screen): still lock and wipe while preserving global screen protection.
      unawaited(_ctrl.leave('closed', keepSecure: _keepSecure));
    }
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) {
      // The native side locks in onPause / focus loss; wipe Dart-side data right now.
      _ctrl.onBackground();
    }
  }

  Future<void> _exitToHub(String reason) async {
    if (_leaving) return;
    _leaving = true;
    final keepSecure = ref.read(securityControllerProvider).screenProtected;
    _keepSecure = keepSecure;
    await _ctrl.leave(reason, keepSecure: keepSecure);
    if (mounted) {
      final shellRoute = ModalRoute.of(context);
      final nav = Navigator.of(context);
      if (shellRoute != null && shellRoute.isActive) {
        nav.popUntil((r) => identical(r, shellRoute));
        if (shellRoute.isCurrent && nav.canPop()) nav.pop();
      }
    }
  }

  void _handleBack() {
    final override = ref.read(passControllerProvider.notifier).backOverride;
    if (override != null) {
      override();
      return;
    }
    final st = ref.read(passControllerProvider);
    if (st.phase == PassPhase.unlocked && st.pendingRecoveryCode != null) {
      return;
    }
    final nested = _nestedKey.currentState;
    if (st.phase == PassPhase.unlocked && nested != null && nested.canPop()) {
      // maybePop: an inner screen may refuse (unsaved text, a one-time recovery code).
      unawaited(nested.maybePop());
      return;
    }
    if (_ring.isAnimating) {
      _ring.stop();
      unawaited(_exitToHub('double_back'));
      return;
    }
    _ring.forward(from: 0);
  }

  @override
  Widget build(BuildContext context) {
    _keepSecure = ref.watch(securityControllerProvider.select((s) => s.screenProtected));
    ref.listen<int>(passControllerProvider.select((s) => s.lockGeneration), (prev, next) {
      if (prev != null && next > prev && !_leaving) {
        // Locked natively (pause, focus loss, idle, screen off...): back to the hub.
        unawaited(_exitToHub(ref.read(passControllerProvider).lastLockReason ?? 'locked'));
      }
    });
    final st = ref.watch(passControllerProvider);
    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) _handleBack();
      },
      child: Listener(
        onPointerDown: (_) => unawaited(ref.read(passChannelProvider).touch().catchError((_) {})),
        child: Stack(
          children: [
            Positioned.fill(child: _body(st)),
            Positioned(
              left: 16,
              right: 16,
              bottom: 24,
              child: SafeArea(
                top: false,
                child: IgnorePointer(child: _BackCountdown(animation: _ring)),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _body(PassState st) {
    switch (st.phase) {
      case PassPhase.checking:
        return const _PassCenteredMessage(
          busy: true,
          title: 'セキュリティを確認中',
          body: '${SecuaZ1.defenseName} ${SecuaZ1.layerCount}層と PASS 厳格ゲートで、この端末の状態を検査しています…',
        );
      case PassPhase.nativeMissing:
        return _PassCenteredMessage(
          icon: Icons.memory_outlined,
          title: 'PASS の暗号コアを読み込めません',
          body: st.message ?? (st.status?.nativeError ?? 'libpass_core.so が見つかりません。'),
          action: OutlinedButton(onPressed: () => _exitToHub('native_missing'), child: const Text('ハブへ戻る')),
        );
      case PassPhase.blocked:
        return _PassBlockedView(gate: st.gate, onExit: () => _exitToHub('blocked'), onRetry: () => ref.read(passControllerProvider.notifier).refresh());
      case PassPhase.lockout:
        return PassLockoutView(remainingMs: st.lockoutRemainingMs, onExit: () => _exitToHub('lockout'));
      case PassPhase.tamperHalted:
        return const PassTamperView();
      case PassPhase.setup:
        return const PassSetupScreen();
      case PassPhase.locked:
        return const PassLockScreen();
      case PassPhase.unlocked:
        if (st.pendingRecoveryCode != null || st.viaRecovery) {
          return const PassRecoveryFollowUpView();
        }
        return HeroControllerScope.none(
          child: Navigator(
            key: _nestedKey,
            onGenerateInitialRoutes: (navigator, initialRoute) => [
              DaytoolPageRoute<void>(builder: (_) => const PassHomeScreen()),
            ],
          ),
        );
    }
  }
}

class _BackCountdown extends StatelessWidget {
  const _BackCountdown({required this.animation});

  final AnimationController animation;

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: animation,
      builder: (context, _) {
        final running = animation.isAnimating;
        return AnimatedOpacity(
          opacity: running ? 1 : 0,
          duration: const Duration(milliseconds: 120),
          child: Center(
            child: Container(
              key: const ValueKey('pass_back_countdown'),
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 9),
              decoration: BoxDecoration(color: DaytoolColors.ink, borderRadius: BorderRadius.circular(22)),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(
                      value: 1 - animation.value,
                      strokeWidth: 2.2,
                      color: DaytoolColors.background,
                      backgroundColor: DaytoolColors.inkSecondary,
                    ),
                  ),
                  const SizedBox(width: 10),
                  const Flexible(
                    child: Text(
                      'もう一度戻るとハブへ戻り、PASS をロックします',
                      style: TextStyle(color: DaytoolColors.background, fontSize: 12),
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }
}

class _PassCenteredMessage extends StatelessWidget {
  const _PassCenteredMessage({required this.title, required this.body, this.icon, this.busy = false, this.action});

  final String title;
  final String body;
  final IconData? icon;
  final bool busy;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: DaytoolColors.background,
      body: SafeArea(
        child: LayoutBuilder(
          builder: (context, constraints) => SingleChildScrollView(
            padding: const EdgeInsets.all(28),
            child: ConstrainedBox(
              constraints: BoxConstraints(
                minHeight: (constraints.maxHeight - 56).clamp(0.0, double.infinity),
              ),
              child: Center(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (busy)
                      const SizedBox(width: 26, height: 26, child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink))
                    else
                      Icon(icon ?? Icons.lock_outline_rounded, size: 34, color: DaytoolColors.ink),
                    const SizedBox(height: 16),
                    Text(title, textAlign: TextAlign.center, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
                    const SizedBox(height: 8),
                    Text(body, textAlign: TextAlign.center, style: const TextStyle(fontSize: 12.5, height: 1.5, color: DaytoolColors.inkSecondary)),
                    if (action != null) ...[const SizedBox(height: 18), action!],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _PassBlockedView extends StatelessWidget {
  const _PassBlockedView({required this.gate, required this.onExit, required this.onRetry});

  final PassGateResult? gate;
  final VoidCallback onExit;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    final reasons = gate?.reasons ?? const <String>[];
    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(automaticallyImplyLeading: false, title: const Text('PASS を開けません')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            const Text(
              'Bucket PASS 2026 は、${SecuaZ1.defenseName} ${SecuaZ1.layerCount}層の検査に加えて独自の厳格ゲートを通過した端末でだけ開きます。'
              '次の理由で起動を止めました。金庫のデータは消去していません。',
              style: TextStyle(fontSize: 12.5, height: 1.55),
            ),
            const SizedBox(height: 12),
            for (final r in reasons)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Icon(Icons.block_outlined, size: 16, color: DaytoolColors.danger),
                    const SizedBox(width: 8),
                    Expanded(child: Text(r, key: const ValueKey('pass_gate_reason'), style: const TextStyle(fontSize: 12.5, height: 1.45))),
                  ],
                ),
              ),
            const SizedBox(height: 16),
            Row(
              children: [
                Expanded(child: OutlinedButton(onPressed: onRetry, child: const Text('再検査'))),
                const SizedBox(width: 10),
                Expanded(child: FilledButton(onPressed: onExit, child: const Text('ハブへ戻る'))),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
