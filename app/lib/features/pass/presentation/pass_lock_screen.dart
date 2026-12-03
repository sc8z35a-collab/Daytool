import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/theme/daytool_theme.dart';
import '../data/pass_channel.dart';
import '../data/pass_models.dart';
import '../state/pass_controller.dart';
import '../state/pass_secure_buffer.dart';
import 'widgets/pass_secure_keypad.dart';
import 'widgets/pass_strength_meter.dart';
import 'widgets/pass_ui.dart';

/// Sign-in with the master password typed on the PASS keypad (no system IME).
class PassLockScreen extends ConsumerStatefulWidget {
  const PassLockScreen({super.key});

  @override
  ConsumerState<PassLockScreen> createState() => _PassLockScreenState();
}

class _PassLockScreenState extends ConsumerState<PassLockScreen> {
  final _buffer = PassSecureBuffer();
  late final PassController _ctrl;
  bool _recoveryMode = false;

  @override
  void initState() {
    super.initState();
    _ctrl = ref.read(passControllerProvider.notifier);
    _ctrl.registerWiper(_buffer.clear);
  }

  @override
  void dispose() {
    _ctrl.unregisterWiper(_buffer.clear);
    _buffer.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (ref.read(passControllerProvider).busy) return;
    if (_buffer.charLength < (_recoveryMode ? 25 : 12)) return;
    final ctrl = ref.read(passControllerProvider.notifier);
    final bytes = _buffer.takeCopy();
    _buffer.clear();
    try {
      if (_recoveryMode) {
        await ctrl.unlockWithRecovery(bytes);
      } else {
        await ctrl.unlock(bytes);
      }
    } catch (_) {
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  @override
  Widget build(BuildContext context) {
    final st = ref.watch(passControllerProvider);
    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        automaticallyImplyLeading: false,
        title: const Text('Bucket PASS 2026'),
        actions: [
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 120),
                child: Text(
                  st.protectionLevel,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 11, color: DaytoolColors.inkMuted),
                ),
              ),
            ),
          ),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 18, 16, 24),
          children: [
            Text(
              _recoveryMode ? 'リカバリーコードで解除' : 'マスターパスワード',
              style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 6),
            Text(
              _recoveryMode
                  ? '金庫作成時（または前回の使用時）に控えた 25 文字のコードを入力します。使うと新しいコードに置き換わります。'
                  : 'PASS キーパッドで入力します（端末のキーボードは使いません）。3回続けて間違えると 20 分ロックされます。',
              style: const TextStyle(fontSize: 12, height: 1.5, color: DaytoolColors.inkSecondary),
            ),
            const SizedBox(height: 14),
            PassSecretDisplay(buffer: _buffer, hint: _recoveryMode ? 'XXXXX-XXXXX-XXXXX-XXXXX-XXXXX' : '12〜24文字', maxChars: _recoveryMode ? 29 : 24),
            if (st.message != null) ...[
              const SizedBox(height: 10),
              PassBanner(icon: Icons.error_outline, text: st.message!, color: DaytoolColors.danger),
            ],
            const SizedBox(height: 12),
            if (st.busy)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 28),
                child: Column(
                  children: [
                    SizedBox(width: 26, height: 26, child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink)),
                    SizedBox(height: 10),
                    Text('鍵を導出中（Argon2id + ハードウェア鍵 + ML-KEM-1024/X25519）…', style: TextStyle(fontSize: 11.5)),
                  ],
                ),
              )
            else
              ListenableBuilder(
                listenable: _buffer,
                builder: (context, _) => PassSecureKeypad(
                  key: ValueKey('pass_login_keypad_$_recoveryMode'),
                  buffer: _buffer,
                  maxChars: _recoveryMode ? 29 : 24,
                  initialMode: _recoveryMode ? PassKeypadMode.upper : PassKeypadMode.lower,
                  modes: _recoveryMode ? const [PassKeypadMode.upper, PassKeypadMode.digits, PassKeypadMode.symbols] : PassKeypadMode.values,
                  submitLabel: _recoveryMode ? '解除' : 'ロック解除',
                  submitEnabled: _buffer.charLength >= (_recoveryMode ? 25 : 12),
                  onSubmit: _submit,
                ),
              ),
            const SizedBox(height: 14),
            TextButton(
              onPressed: st.busy
                  ? null
                  : () {
                      _buffer.clear();
                      ref.read(passControllerProvider.notifier).clearMessage();
                      setState(() => _recoveryMode = !_recoveryMode);
                    },
              child: Text(_recoveryMode ? 'マスターパスワードで解除する' : 'パスワードを忘れた場合（リカバリーコード）'),
            ),
            const SizedBox(height: 6),
            const Text(
              '戻るを1秒以内に2回押すとハブへ戻ります。',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 11, color: DaytoolColors.inkMuted),
            ),
          ],
        ),
      ),
    );
  }
}

/// Monotonic-clock lockout: only the remaining time; the other DAYTOOL tools stay usable.
class PassLockoutView extends StatelessWidget {
  const PassLockoutView({super.key, required this.remainingMs, required this.onExit});

  final int remainingMs;
  final VoidCallback onExit;

  @override
  Widget build(BuildContext context) {
    final total = remainingMs <= 0 ? 0 : (remainingMs / 1000).ceil();
    final mm = (total ~/ 60).toString().padLeft(2, '0');
    final ss = (total % 60).toString().padLeft(2, '0');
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
                    const Icon(Icons.timer_outlined, size: 34),
                    const SizedBox(height: 14),
                    const Text('ロックアウト中', style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700)),
                    const SizedBox(height: 10),
                    Text('$mm:$ss', key: const ValueKey('pass_lockout_remaining'), style: DaytoolTheme.monoNumeric.copyWith(fontSize: 34)),
                    const SizedBox(height: 10),
                    const Text(
                      '3回続けて認証に失敗しました。再起動・日時の変更・アプリの強制終了では短くなりません'
                      '（端末の起動からの経過時間で数えています）。ほかの DAYTOOL ツールはそのまま使えます。',
                      textAlign: TextAlign.center,
                      style: TextStyle(fontSize: 12, height: 1.55, color: DaytoolColors.inkSecondary),
                    ),
                    const SizedBox(height: 18),
                    FilledButton(onPressed: onExit, child: const Text('ほかのツールを使う')),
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

/// Tamper halt: the vault stays closed until the recovery code is entered. The audit
/// records stay engraved forever.
class PassTamperView extends ConsumerStatefulWidget {
  const PassTamperView({super.key});

  @override
  ConsumerState<PassTamperView> createState() => _PassTamperViewState();
}

class _PassTamperViewState extends ConsumerState<PassTamperView> {
  final _buffer = PassSecureBuffer();
  late final PassController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = ref.read(passControllerProvider.notifier);
    _ctrl.registerWiper(_buffer.clear);
  }

  @override
  void dispose() {
    _ctrl.unregisterWiper(_buffer.clear);
    _buffer.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final st = ref.watch(passControllerProvider);
    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(automaticallyImplyLeading: false, title: const Text('改ざん検知により停止中')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            PassBanner(
              icon: Icons.report_gmailerrorred_outlined,
              color: DaytoolColors.danger,
              text: st.status?.tamperReason.isNotEmpty == true ? st.status!.tamperReason : '金庫・刻印ログ・封印状態のいずれかの改ざんを検知しました。',
            ),
            const SizedBox(height: 10),
            const Text(
              '安全のため金庫を停止しました（データは消去していません）。リカバリーコードで解除できます。'
              '検知と解除の記録は刻印ログに永久に残ります。',
              style: TextStyle(fontSize: 12.5, height: 1.55),
            ),
            if (st.message != null) ...[
              const SizedBox(height: 10),
              PassBanner(icon: Icons.error_outline, text: st.message!, color: DaytoolColors.danger),
            ],
            const SizedBox(height: 14),
            PassSecretDisplay(buffer: _buffer, hint: 'XXXXX-XXXXX-XXXXX-XXXXX-XXXXX', maxChars: 29),
            const SizedBox(height: 12),
            if (st.busy)
              const Center(child: Padding(padding: EdgeInsets.all(24), child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink)))
            else
              ListenableBuilder(
                listenable: _buffer,
                builder: (context, _) => PassSecureKeypad(
                  buffer: _buffer,
                  maxChars: 29,
                  initialMode: PassKeypadMode.upper,
                  modes: const [PassKeypadMode.upper, PassKeypadMode.digits, PassKeypadMode.symbols],
                  submitLabel: 'リカバリーコードで解除',
                  submitEnabled: _buffer.charLength >= 25,
                  onSubmit: () async {
                    if (ref.read(passControllerProvider).busy || _buffer.charLength < 25) return;
                    final bytes = _buffer.takeCopy();
                    _buffer.clear();
                    try {
                      await ref.read(passControllerProvider.notifier).unlockWithRecovery(bytes);
                    } catch (_) {
                    } finally {
                      bytes.fillRange(0, bytes.length, 0);
                    }
                  },
                ),
              ),
          ],
        ),
      ),
    );
  }
}

/// After a recovery-code sign-in: show the new single-use code once, then require a new
/// master password before anything else.
class PassRecoveryFollowUpView extends ConsumerStatefulWidget {
  const PassRecoveryFollowUpView({super.key});

  @override
  ConsumerState<PassRecoveryFollowUpView> createState() => _PassRecoveryFollowUpViewState();
}

class _PassRecoveryFollowUpViewState extends ConsumerState<PassRecoveryFollowUpView> {
  final _buffer = PassSecureBuffer();
  late final PassController _ctrl;
  PassJudgeWatcher? _watcher;
  PassJudgeResult? _judge;
  bool _saving = false;
  bool _generating = false;
  int _genSeq = 0;
  String? _error;

  @override
  void initState() {
    super.initState();
    _ctrl = ref.read(passControllerProvider.notifier);
    _ctrl.registerWiper(_wipe);
    _watcher = PassJudgeWatcher(ref: ref, buffer: _buffer, onResult: (r) {
      if (mounted) setState(() => _judge = r);
    });
  }

  void _wipe() {
    _genSeq++;
    _buffer.clear();
    if (mounted) {
      setState(() {
        _judge = null;
        _generating = false;
      });
    }
  }

  @override
  void dispose() {
    _ctrl.unregisterWiper(_wipe);
    _watcher?.dispose();
    _buffer.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final st = ref.watch(passControllerProvider);
    final code = st.pendingRecoveryCode;
    if (code != null) {
      return PassRecoveryCodeView(
        code: code,
        title: '新しいリカバリーコード',
        intro: 'リカバリーコードは1回使うと無効になります。次に使う新しいコードです。紙に書き写して安全な場所に保管してください（スクリーンショットは撮れません）。',
        onConfirmed: () => ref.read(passControllerProvider.notifier).recoveryCodeShown(),
      );
    }
    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(automaticallyImplyLeading: false, title: const Text('新しいマスターパスワード')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            const Text(
              'リカバリーコードで解除しました。続けて新しいマスターパスワードを設定してください（青「OK」以上）。',
              style: TextStyle(fontSize: 12.5, height: 1.5),
            ),
            const SizedBox(height: 12),
            PassSecretDisplay(buffer: _buffer, hint: '12〜24文字', maxChars: 24),
            const SizedBox(height: 8),
            PassStrengthMeter(
              result: _judge,
              generating: _generating || _saving,
              onGenerate: () async {
                if (_generating || _saving) return;
                final seq = ++_genSeq;
                setState(() {
                  _generating = true;
                  _error = null;
                });
                try {
                  final pw = await ref.read(passChannelProvider).generatePassword();
                  if (mounted && seq == _genSeq && !_saving && pw.isNotEmpty) {
                    _buffer.setText(pw);
                  }
                } catch (e) {
                  if (mounted && seq == _genSeq) setState(() => _error = passErrorMessage(e));
                } finally {
                  if (mounted && seq == _genSeq) setState(() => _generating = false);
                }
              },
            ),
            if (_error != null) ...[
              const SizedBox(height: 8),
              PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger),
            ],
            const SizedBox(height: 10),
            ListenableBuilder(
              listenable: _buffer,
              builder: (context, _) => PassSecureKeypad(
                buffer: _buffer,
                submitLabel: '設定する',
                submitEnabled: !_saving && !_generating && (_judge?.canRegister ?? false),
                onSubmit: () async {
                  if (_saving || _generating || !(_judge?.canRegister ?? false)) return;
                  _genSeq++;
                  setState(() {
                    _saving = true;
                    _error = null;
                  });
                  final copy = _buffer.takeCopy();
                  try {
                    await runWithPassProgress(context, 'マスターパスワードを再設定中…', () => ref.read(passControllerProvider.notifier).changePassword(copy));
                    if (mounted) _buffer.clear();
                  } catch (e) {
                    if (mounted) setState(() => _error = passErrorMessage(e));
                  } finally {
                    copy.fillRange(0, copy.length, 0);
                    if (mounted) setState(() => _saving = false);
                  }
                },
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Shows a recovery code once and asks the user to confirm it was written down.
class PassRecoveryCodeView extends StatefulWidget {
  const PassRecoveryCodeView({super.key, required this.code, required this.onConfirmed, required this.title, required this.intro});

  final String code;
  final String title;
  final String intro;
  final VoidCallback onConfirmed;

  @override
  State<PassRecoveryCodeView> createState() => _PassRecoveryCodeViewState();
}

class _PassRecoveryCodeViewState extends State<PassRecoveryCodeView> with WidgetsBindingObserver {
  bool _written = false;
  bool _obscured = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final hide = state != AppLifecycleState.resumed;
    if (hide != _obscured && mounted) {
      setState(() => _obscured = hide);
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(automaticallyImplyLeading: false, title: Text(widget.title)),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Text(widget.intro, style: const TextStyle(fontSize: 12.5, height: 1.55)),
            const SizedBox(height: 16),
            Container(
              padding: const EdgeInsets.symmetric(vertical: 18, horizontal: 12),
              decoration: BoxDecoration(
                color: DaytoolColors.surface,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: DaytoolColors.borderStrong),
              ),
              child: ExcludeSemantics(
                child: Text(
                  _obscured ? '•••••-•••••-•••••-•••••-•••••' : widget.code,
                  key: const ValueKey('pass_recovery_code'),
                  textAlign: TextAlign.center,
                  style: DaytoolTheme.monoNumeric.copyWith(fontSize: 19, letterSpacing: 1.2),
                ),
              ),
            ),
            const SizedBox(height: 10),
            const Text(
              '・パスワード管理アプリや写真には保存しないでください\n・マスターパスワードとは別の場所に保管してください\n・1回使うと新しいコードに置き換わります',
              style: TextStyle(fontSize: 11.5, height: 1.6, color: DaytoolColors.inkSecondary),
            ),
            const SizedBox(height: 8),
            CheckboxListTile(
              key: const ValueKey('pass_recovery_written'),
              contentPadding: EdgeInsets.zero,
              value: _written,
              onChanged: (v) => setState(() => _written = v ?? false),
              title: const Text('紙に書き写して保管しました', style: TextStyle(fontSize: 13)),
            ),
            FilledButton(
              key: const ValueKey('pass_recovery_done'),
              onPressed: _written ? widget.onConfirmed : null,
              child: const Text('次へ'),
            ),
          ],
        ),
      ),
    );
  }
}
