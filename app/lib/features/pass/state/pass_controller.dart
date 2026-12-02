import 'dart:async';

import 'package:flutter/painting.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../data/pass_channel.dart';
import '../data/pass_models.dart';
import '../presentation/widgets/pass_secure_image_provider.dart';

final passChannelProvider = Provider<PassChannel>((ref) => const PassChannel());

enum PassPhase { checking, nativeMissing, blocked, setup, locked, lockout, tamperHalted, unlocked }

class PassState {
  const PassState({
    this.phase = PassPhase.checking,
    this.status,
    this.gate,
    this.lockoutRemainingMs = 0,
    this.busy = false,
    this.message,
    this.viaRecovery = false,
    this.pendingRecoveryCode,
    this.lockGeneration = 0,
    this.lastLockReason,
    this.notice,
  });

  final PassPhase phase;
  final PassStatus? status;
  final PassGateResult? gate;
  final int lockoutRemainingMs;
  final bool busy;
  final String? message;

  /// Unlocked with the recovery code: a new master password must be set first.
  final bool viaRecovery;

  /// New single-use recovery code issued after a recovery sign-in (shown once).
  final String? pendingRecoveryCode;

  /// Incremented on every lock (native lock event or leaving PASS).
  final int lockGeneration;
  final String? lastLockReason;

  /// One-off information for the PASS top screen (e.g. expired imports cleaned up).
  final String? notice;

  String get protectionLevel => status?.protectionLevel ?? 'AndroidKeyStore';

  PassState copyWith({
    PassPhase? phase,
    PassStatus? status,
    PassGateResult? gate,
    int? lockoutRemainingMs,
    bool? busy,
    String? message,
    bool clearMessage = false,
    bool? viaRecovery,
    String? pendingRecoveryCode,
    bool clearRecoveryCode = false,
    int? lockGeneration,
    String? lastLockReason,
    String? notice,
    bool clearNotice = false,
  }) {
    return PassState(
      phase: phase ?? this.phase,
      status: status ?? this.status,
      gate: gate ?? this.gate,
      lockoutRemainingMs: lockoutRemainingMs ?? this.lockoutRemainingMs,
      busy: busy ?? this.busy,
      message: clearMessage ? null : (message ?? this.message),
      viaRecovery: viaRecovery ?? this.viaRecovery,
      pendingRecoveryCode: clearRecoveryCode ? null : (pendingRecoveryCode ?? this.pendingRecoveryCode),
      lockGeneration: lockGeneration ?? this.lockGeneration,
      lastLockReason: lastLockReason ?? this.lastLockReason,
      notice: clearNotice ? null : (notice ?? this.notice),
    );
  }
}

/// PASS life cycle: strict gate → (setup | lockout | tamper halt | locked) → unlocked →
/// instant lock. Locking always wipes what Dart holds: decoded images, Flutter's image
/// caches and (through [lockGeneration]) every PASS screen and controller.
class PassController extends Notifier<PassState> {
  StreamSubscription<Map<Object?, Object?>>? _events;
  Timer? _lockoutTicker;
  final List<void Function()> _wipers = [];
  int _opEpoch = 0;

  PassChannel get _channel => ref.read(passChannelProvider);

  @override
  PassState build() {
    _opEpoch = 0;
    _events = ref.read(passChannelProvider).events.listen(_onEvent, onError: (_) {});
    ref.onDispose(() {
      _opEpoch++;
      _events?.cancel();
      _lockoutTicker?.cancel();
      _wipers.clear();
      backOverride = null;
    });
    return const PassState();
  }

  /// Screens register what they must clear on lock (text controllers, revealed values).
  void registerWiper(void Function() wipe) => _wipers.add(wipe);

  void unregisterWiper(void Function() wipe) => _wipers.remove(wipe);

  void _onEvent(Map<Object?, Object?> e) {
    if (!ref.mounted) return;
    if (e['type'] == 'locked') {
      _opEpoch++;
      _lockoutTicker?.cancel();
      _wipeDart();
      final wasUnlocked = state.phase == PassPhase.unlocked;
      state = state.copyWith(
        phase: wasUnlocked ? PassPhase.locked : state.phase,
        busy: false,
        lockGeneration: state.lockGeneration + 1,
        lastLockReason: '${e['reason'] ?? 'lock'}',
        viaRecovery: false,
        clearRecoveryCode: true,
        clearNotice: true,
      );
    } else if (e['type'] == 'resumePruned') {
      final count = (e['count'] as num?)?.toInt() ?? 0;
      final bytes = (e['bytes'] as num?)?.toInt() ?? 0;
      if (count > 0) {
        state = state.copyWith(notice: '期限切れの未完了ジョブ $count 件（${formatBytes(bytes)}）を安全に削除しました');
      }
    }
  }

  void dismissNotice() => state = state.copyWith(clearNotice: true);

  void _wipeDart() {
    for (final w in _wipers.toList()) {
      try {
        w();
      } catch (_) {}
    }
    PassSecureImageRegistry.disposeAll();
    PaintingBinding.instance.imageCache.clear();
    PaintingBinding.instance.imageCache.clearLiveImages();
  }

  /// Opens PASS: window protection first (FLAG_SECURE etc.), then the gate.
  Future<void> enter() async {
    final epoch = _opEpoch;
    state = state.copyWith(phase: PassPhase.checking, clearMessage: true);
    try {
      await _channel.enterPass();
    } catch (_) {}
    if (ref.mounted && epoch == _opEpoch) await refresh();
  }

  Future<void> refresh() async {
    final epoch = _opEpoch;
    try {
      final gate = await _channel.runGate();
      if (!ref.mounted || epoch != _opEpoch) return;
      if (!gate.allowed) {
        state = state.copyWith(phase: PassPhase.blocked, gate: gate);
        return;
      }
      final st = await _channel.getStatus();
      if (!ref.mounted || epoch != _opEpoch) return;
      state = state.copyWith(gate: gate, status: st, lockoutRemainingMs: st.lockoutRemainingMs);
      if (!st.nativeAvailable) {
        state = state.copyWith(phase: PassPhase.nativeMissing);
      } else if (!st.vaultExists) {
        state = state.copyWith(phase: PassPhase.setup);
      } else if (st.tamperHalted) {
        state = state.copyWith(phase: PassPhase.tamperHalted);
      } else if (st.lockoutRemainingMs > 0) {
        _startLockoutTicker(st.lockoutRemainingMs);
      } else if (st.unlocked) {
        state = state.copyWith(phase: PassPhase.unlocked, viaRecovery: st.viaRecovery);
      } else {
        state = state.copyWith(phase: PassPhase.locked);
      }
    } on MissingPluginException {
      if (ref.mounted && epoch == _opEpoch) {
        state = state.copyWith(phase: PassPhase.nativeMissing, message: 'この環境では PASS を利用できません');
      }
    } catch (e) {
      if (ref.mounted && epoch == _opEpoch) {
        state = state.copyWith(phase: PassPhase.blocked, gate: PassGateResult(allowed: false, reasons: [passErrorMessage(e)]));
      }
    }
  }

  void _startLockoutTicker(int remainingMs) {
    _lockoutTicker?.cancel();
    final epoch = _opEpoch;
    state = state.copyWith(phase: PassPhase.lockout, lockoutRemainingMs: remainingMs);
    var ticks = 0;
    _lockoutTicker = Timer.periodic(const Duration(seconds: 1), (t) async {
      ticks++;
      if (!ref.mounted || epoch != _opEpoch) {
        t.cancel();
        return;
      }
      final left = state.lockoutRemainingMs - 1000;
      if (left <= 0 || ticks % 30 == 0) {
        // Re-read the sealed monotonic state (also persists the remaining time).
        t.cancel();
        await refresh();
        return;
      }
      state = state.copyWith(lockoutRemainingMs: left);
    });
  }

  /// Creates the vault. The phase stays [PassPhase.setup] so the setup screen can show the
  /// recovery code and the back-press practice; [finishSetup] opens the vault.
  Future<String> createVault(Uint8List password, PassKdfCalibration? kdf) async {
    if (state.busy) {
      password.fillRange(0, password.length, 0);
      throw StateError('pass_busy');
    }
    final epoch = _opEpoch;
    state = state.copyWith(busy: true, clearMessage: true);
    try {
      final code = await _channel.createVault(password, kdf);
      if (ref.mounted && epoch == _opEpoch) state = state.copyWith(busy: false);
      return code;
    } catch (e) {
      if (ref.mounted && epoch == _opEpoch) {
        state = state.copyWith(busy: false, message: passErrorMessage(e));
      }
      rethrow;
    } finally {
      password.fillRange(0, password.length, 0);
    }
  }

  Future<void> finishSetup() async {
    final epoch = _opEpoch;
    try {
      await _channel.markBackPracticeDone();
    } catch (_) {}
    if (ref.mounted && epoch == _opEpoch) state = state.copyWith(phase: PassPhase.unlocked);
  }

  /// When set (back-press practice), Android back presses go here instead of the shell.
  void Function()? backOverride;

  Future<PassUnlockResult> unlock(Uint8List password) =>
      _unlock(password, () => _channel.unlock(password));

  Future<PassUnlockResult> unlockWithRecovery(Uint8List code) =>
      _unlock(code, () => _channel.unlockWithRecovery(code));

  Future<PassUnlockResult> _unlock(
    Uint8List secret,
    Future<PassUnlockResult> Function() run,
  ) async {
    if (state.busy) {
      secret.fillRange(0, secret.length, 0);
      return const PassUnlockResult(ok: false, error: 'busy');
    }
    final epoch = _opEpoch;
    state = state.copyWith(busy: true, clearMessage: true);
    try {
      final r = await run();
      if (!ref.mounted || epoch != _opEpoch) {
        return const PassUnlockResult(ok: false, error: 'cancelled');
      }
      if (r.ok) {
        state = state.copyWith(
          busy: false,
          phase: PassPhase.unlocked,
          viaRecovery: r.viaRecovery,
          pendingRecoveryCode: r.newRecoveryCode,
        );
        return r;
      }
      state = state.copyWith(busy: false, message: _unlockMessage(r));
      if (r.error == 'lockout' || r.lockoutMs > 0) {
        _startLockoutTicker(r.lockoutMs > 0 ? r.lockoutMs : r.remainingMs);
      } else if (r.error == 'tamper_halted' || r.error == 'tampered') {
        await refresh();
      }
      return r;
    } catch (e) {
      if (ref.mounted && epoch == _opEpoch) {
        state = state.copyWith(busy: false, message: passErrorMessage(e));
      }
      rethrow;
    } finally {
      secret.fillRange(0, secret.length, 0);
    }
  }

  String _unlockMessage(PassUnlockResult r) => switch (r.error) {
        'wrong_password' => r.lockoutMs > 0
            ? '3回続けて間違えたため ${r.lockoutMs ~/ 60000} 分間ロックアウトします'
            : 'パスワードが違います（${r.failCount % 3}/3 回）',
        'wrong_recovery_code' => r.lockoutMs > 0
            ? '3回続けて間違えたため ${r.lockoutMs ~/ 60000} 分間ロックアウトします'
            : 'リカバリーコードが違います（${r.failCount % 3}/3 回）',
        'lockout' => 'ロックアウト中です',
        'attestation_mismatch' => 'ハードウェアが報告する起動状態が金庫作成時と異なります（OS・ブートローダーの変更）',
        'attestation_unavailable' => 'ハードウェア証明を取得できません。少し待ってから再試行してください',
        'tamper_halted' => '改ざん検知により停止中です（リカバリーコードで解除できます）',
        'cancelled' => '画面から離れたため中断しました',
        _ => r.message ?? 'サインインできませんでした',
      };

  /// After a recovery-code sign-in: the code shown once, then cleared from memory.
  void recoveryCodeShown() => state = state.copyWith(clearRecoveryCode: true);

  Future<void> changePassword(Uint8List password, {Uint8List? current}) async {
    final epoch = _opEpoch;
    try {
      await _channel.changePassword(password, current: current);
      if (ref.mounted && epoch == _opEpoch) state = state.copyWith(viaRecovery: false);
    } finally {
      password.fillRange(0, password.length, 0);
      current?.fillRange(0, current.length, 0);
    }
  }

  /// Manual / double-back lock while staying on the PASS screen.
  Future<void> lockNow(String reason) => _channel.lockNow(reason);

  /// Leaves PASS: native lock + window protection off, everything in Dart wiped.
  Future<void> leave(String reason, {bool keepSecure = false}) async {
    _opEpoch++;
    _lockoutTicker?.cancel();
    _wipeDart();
    try {
      await _channel.leavePass(reason: reason, keepSecure: keepSecure);
    } catch (_) {}
    if (ref.mounted) state = PassState(lockGeneration: state.lockGeneration + 1, lastLockReason: reason);
  }

  /// App moved to the background: wipe Dart-side data at once (the native lock follows).
  void onBackground() => _wipeDart();
}

final passControllerProvider = NotifierProvider<PassController, PassState>(PassController.new);
