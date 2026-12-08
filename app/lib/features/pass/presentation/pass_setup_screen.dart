import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/theme/daytool_theme.dart';
import '../data/pass_channel.dart';
import '../data/pass_models.dart';
import '../state/pass_controller.dart';
import '../state/pass_secure_buffer.dart';
import 'pass_lock_screen.dart';
import 'widgets/pass_secure_keypad.dart';
import 'widgets/pass_secure_text_field.dart';
import 'widgets/pass_strength_meter.dart';
import 'widgets/pass_ui.dart';

enum _SetupStep { intro, calibrate, blockWords, password, confirm, creating, recoveryCode, practice }

/// First run: device calibration → personal banned words (optional) → master password
/// (4-level judge, green generator) → confirmation → vault creation → single-use
/// recovery code → interactive practice of the double-back exit.
class PassSetupScreen extends ConsumerStatefulWidget {
  const PassSetupScreen({super.key});

  @override
  ConsumerState<PassSetupScreen> createState() => _PassSetupScreenState();
}

class _PassSetupScreenState extends ConsumerState<PassSetupScreen> {
  _SetupStep _step = _SetupStep.intro;
  PassKdfCalibration? _kdf;
  bool _calibrating = false;
  bool _addingWord = false;
  bool _generating = false;
  bool _creating = false;
  int _genSeq = 0;
  final _password = PassSecureBuffer();
  final _confirm = PassSecureBuffer();
  PassJudgeWatcher? _watcher;
  PassJudgeResult? _judge;
  final _wordController = TextEditingController();
  int _blockHashes = 0;
  String? _recoveryCode;
  String? _error;
  int _practiceStage = 0; // 0 = waiting, 1 = first press seen, 2 = done
  Timer? _practiceTimer;

  late final PassController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = ref.read(passControllerProvider.notifier);
    _ctrl.registerWiper(_wipe);
    _watcher = PassJudgeWatcher(ref: ref, buffer: _password, onResult: (r) {
      if (mounted) setState(() => _judge = r);
    });
    _confirm.addListener(_rebuild);
  }

  void _wipe() {
    _genSeq++;
    _practiceTimer?.cancel();
    _password.clear();
    _confirm.clear();
    _wordController.clear();
    _recoveryCode = null;
    if (_ctrl.backOverride == _practiceBack || _ctrl.backOverride == _blockRecoveryBack) {
      _ctrl.backOverride = null;
    }
    if (mounted) {
      setState(() {
        _judge = null;
        _generating = false;
        if (_step == _SetupStep.recoveryCode) {
          _step = _SetupStep.practice;
        }
      });
    }
  }

  void _rebuild() {
    if (mounted) setState(() {});
  }

  void _blockRecoveryBack() {}

  @override
  void dispose() {
    _ctrl.unregisterWiper(_wipe);
    _watcher?.dispose();
    _confirm.removeListener(_rebuild);
    _password.dispose();
    _confirm.dispose();
    _wordController.dispose();
    _practiceTimer?.cancel();
    if (_ctrl.backOverride == _practiceBack || _ctrl.backOverride == _blockRecoveryBack) {
      _ctrl.backOverride = null;
    }
    super.dispose();
  }

  Future<void> _calibrate() async {
    if (_calibrating) return;
    setState(() {
      _calibrating = true;
      _error = null;
    });
    try {
      final k = await ref.read(passChannelProvider).calibrate();
      if (mounted) setState(() => _kdf = k);
    } catch (e) {
      if (mounted) setState(() => _error = passErrorMessage(e));
    } finally {
      if (mounted) setState(() => _calibrating = false);
    }
  }

  Future<void> _addWord() async {
    if (_addingWord) return;
    final w = _wordController.text.trim();
    if (w.runes.length < 3) {
      setState(() => _error = '禁止語は3文字以上にしてください');
      return;
    }
    setState(() {
      _addingWord = true;
      _error = null;
    });
    try {
      final n = await ref.read(passChannelProvider).setBlockWords([w]);
      if (!mounted) return;
      _wordController.clear();
      setState(() {
        _blockHashes = n;
        _error = null;
      });
    } catch (e) {
      if (mounted) setState(() => _error = passErrorMessage(e));
    } finally {
      if (mounted) setState(() => _addingWord = false);
    }
  }

  Future<void> _create() async {
    if (_creating || _password.isEmpty || !_confirm.sameAs(_password)) return;
    _creating = true;
    setState(() {
      _step = _SetupStep.creating;
      _error = null;
    });
    final pw = _password.takeCopy();
    try {
      final code = (await ref.read(passControllerProvider.notifier).createVault(pw, _kdf)).trim();
      if (!mounted) return;
      if (code.isEmpty) {
        _confirm.clear();
        setState(() {
          _error = 'リカバリーコードを取得できませんでした';
          _step = _SetupStep.password;
        });
        return;
      }
      _password.clear();
      _confirm.clear();
      _ctrl.backOverride = _blockRecoveryBack;
      setState(() {
        _recoveryCode = code;
        _step = _SetupStep.recoveryCode;
      });
    } catch (e) {
      if (!mounted) return;
      _confirm.clear();
      setState(() {
        _error = passErrorMessage(e);
        _step = _SetupStep.password;
      });
    } finally {
      _creating = false;
      pw.fillRange(0, pw.length, 0);
    }
  }

  void _startPractice() {
    _practiceTimer?.cancel();
    setState(() {
      _recoveryCode = null;
      _step = _SetupStep.practice;
      _practiceStage = 0;
    });
    _ctrl.backOverride = _practiceBack;
  }

  /// Same rule as the PASS shell: a second press while the 1.0 s window is open.
  void _practiceBack() {
    if (!mounted) return;
    if (_practiceTimer?.isActive ?? false) {
      _practiceTimer?.cancel();
      setState(() => _practiceStage = 2);
      _ctrl.backOverride = null;
      return;
    }
    setState(() => _practiceStage = 1);
    _practiceTimer?.cancel();
    _practiceTimer = Timer(const Duration(milliseconds: 1000), () {
      if (mounted && _practiceStage == 1) setState(() => _practiceStage = 0);
    });
  }

  @override
  Widget build(BuildContext context) {
    if (_step == _SetupStep.recoveryCode && _recoveryCode != null) {
      return PassRecoveryCodeView(
        code: _recoveryCode!,
        title: 'リカバリーコード',
        intro: 'マスターパスワードを忘れたときや、改ざん検知で金庫が停止したときに使う、1回きりのコードです。'
            '紙に書き写して、マスターパスワードとは別の安全な場所に保管してください（この画面は撮影できません）。',
        onConfirmed: _startPractice,
      );
    }
    final passState = ref.watch(passControllerProvider);
    final status = passState.status;
    return PassScaffold(
      title: 'PASS の初期設定',
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 14, 16, 28),
        children: [
          _StepDots(index: _step.index.clamp(0, 5), count: 6),
          const SizedBox(height: 14),
          if (_error != null) ...[
            PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger),
            const SizedBox(height: 10),
          ],
          ...switch (_step) {
            _SetupStep.intro => _intro(status),
            _SetupStep.calibrate => _calibrateStep(),
            _SetupStep.blockWords => _blockWordsStep(),
            _SetupStep.password => _passwordStep(),
            _SetupStep.confirm => _confirmStep(),
            _SetupStep.creating => _creatingStep(),
            _SetupStep.recoveryCode => [
                  const PassBanner(
                    icon: Icons.info_outline,
                    text: '画面の保護によりリカバリーコードの表示を終了しました。設定画面から再発行できます。',
                  ),
                  const SizedBox(height: 12),
                  FilledButton(
                    onPressed: _startPractice,
                    child: const Text('次へ'),
                  ),
                ],
            _SetupStep.practice => _practiceStep(passState.busy),
          },
        ],
      ),
    );
  }

  List<Widget> _intro(PassStatus? status) => [
        const Text('Bucket PASS 2026', style: TextStyle(fontSize: 20, fontWeight: FontWeight.w800)),
        const SizedBox(height: 8),
        const Text(
          '完全オフラインの金庫です。保存する内容はすべてこの端末の中で暗号化されます'
          '（Argon2id とハードウェア鍵、ML-KEM-1024 + X25519、AES-256-GCM と ChaCha20-Poly1305 の二重暗号）。'
          'クラウドには 1 バイトも送りません。',
          style: TextStyle(fontSize: 12.5, height: 1.6),
        ),
        const SizedBox(height: 12),
        PassBanner(
          icon: Icons.memory_outlined,
          text: '鍵の保護: ${status?.protectionLevel ?? '確認中'}'
              '${status?.strongBox == true ? '（専用セキュリティチップ）' : '（StrongBox 非対応のため TEE で保護）'}',
        ),
        const SizedBox(height: 10),
        const Text(
          '・パスワードを忘れると、リカバリーコードかバックアップ以外では開けません\n'
          '・アプリの「ストレージを消去」やアンインストールで金庫と刻印ログは消えます\n'
          '・画面を離れる・電源ボタン・着信などで即座にロックされます',
          style: TextStyle(fontSize: 11.5, height: 1.6, color: DaytoolColors.inkSecondary),
        ),
        const SizedBox(height: 16),
        FilledButton(
          key: const ValueKey('pass_setup_start'),
          onPressed: () {
            setState(() => _step = _SetupStep.calibrate);
            unawaited(_calibrate());
          },
          child: const Text('はじめる'),
        ),
      ];

  List<Widget> _calibrateStep() => [
        const Text('端末に合わせて鍵の強さを調整', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
        const SizedBox(height: 8),
        const Text(
          'ロック解除に 2〜3.5 秒かかるように、Argon2id のメモリと回数をこの端末で測って決めます。'
          '時間がかかるほど、総当たりで破ることが難しくなります。',
          style: TextStyle(fontSize: 12.5, height: 1.55),
        ),
        const SizedBox(height: 14),
        if (_calibrating)
          const Center(child: Padding(padding: EdgeInsets.all(16), child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink)))
        else if (_kdf != null) ...[
          PassBanner(
            icon: Icons.speed_outlined,
            text: 'メモリ ${_kdf!.mKib ~/ 1024} MiB・${_kdf!.tCost} 回・${_kdf!.pLanes} 並列（推定 ${(_kdf!.estimatedMs / 1000).toStringAsFixed(1)} 秒）',
          ),
          if (_kdf!.slowDevice) ...[
            const SizedBox(height: 8),
            const PassBanner(
              icon: Icons.warning_amber_rounded,
              color: DaytoolColors.warning,
              text: 'この端末は推奨機（POCO F7 クラス）より遅いため、ロック解除に 4 秒以上かかります。安全性は下げていません。',
            ),
          ],
          const SizedBox(height: 14),
          FilledButton(onPressed: () => setState(() => _step = _SetupStep.blockWords), child: const Text('次へ')),
        ] else
          OutlinedButton(onPressed: _calibrate, child: const Text('もう一度測る')),
      ];

  List<Widget> _blockWordsStep() => [
        const Text('個人禁止語（任意）', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
        const SizedBox(height: 8),
        const Text(
          '名前・誕生日・ペットの名前など、パスワードに入れたくない語を登録できます。'
          '登録した語はハッシュ（SHA-256）だけが保存され、元の文字は残りません。',
          style: TextStyle(fontSize: 12.5, height: 1.55),
        ),
        const SizedBox(height: 12),
        PassSecureTextField(
          controller: _wordController,
          label: '禁止語',
          fieldKey: const ValueKey('pass_block_word_field'),
          textInputAction: TextInputAction.done,
          onSubmitted: (_) => unawaited(_addWord()),
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          alignment: WrapAlignment.spaceBetween,
          children: [
            Text('登録済み: $_blockHashes ハッシュ', style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkMuted)),
            OutlinedButton(onPressed: _addingWord ? null : _addWord, child: const Text('追加')),
          ],
        ),
        const SizedBox(height: 16),
        FilledButton(onPressed: () => setState(() => _step = _SetupStep.password), child: const Text('次へ（マスターパスワード）')),
      ];

  List<Widget> _passwordStep() => [
        const Text('マスターパスワード', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
        const SizedBox(height: 6),
        const Text(
          '12〜24文字で、英大文字・英小文字・数字・記号をすべて混ぜてください。'
          '青「OK」か緑「完全OK」になると登録できます。',
          style: TextStyle(fontSize: 12, height: 1.5, color: DaytoolColors.inkSecondary),
        ),
        const SizedBox(height: 10),
        PassSecretDisplay(buffer: _password, hint: 'PASS キーパッドで入力', maxChars: 24),
        const SizedBox(height: 8),
        PassStrengthMeter(
          result: _judge,
          generating: _generating,
          onGenerate: () async {
            if (_generating) return;
            final seq = ++_genSeq;
            setState(() {
              _generating = true;
              _error = null;
            });
            try {
              final pw = await ref.read(passChannelProvider).generatePassword();
              if (mounted && seq == _genSeq && _step == _SetupStep.password && pw.isNotEmpty) {
                _password.setText(pw);
              }
            } catch (e) {
              if (mounted && seq == _genSeq) setState(() => _error = passErrorMessage(e));
            } finally {
              if (mounted && seq == _genSeq) setState(() => _generating = false);
            }
          },
        ),
        const SizedBox(height: 10),
        ListenableBuilder(
          listenable: _password,
          builder: (context, _) => PassSecureKeypad(
            key: const ValueKey('pass_setup_keypad'),
            buffer: _password,
            submitLabel: '次へ（確認入力）',
            submitEnabled: !_generating && (_judge?.canRegister ?? false),
            onSubmit: () {
              if (_generating || !(_judge?.canRegister ?? false)) return;
              _genSeq++;
              _confirm.clear();
              setState(() => _step = _SetupStep.confirm);
            },
          ),
        ),
      ];

  List<Widget> _confirmStep() {
    final same = _confirm.isNotEmpty && _confirm.sameAs(_password);
    return [
      const Text('確認のためもう一度', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
      const SizedBox(height: 10),
      PassSecretDisplay(buffer: _confirm, hint: '同じパスワードを入力', maxChars: 24),
      const SizedBox(height: 6),
      Text(
        _confirm.isEmpty ? '' : (same ? '一致しました' : '一致していません'),
        style: TextStyle(fontSize: 12, color: same ? DaytoolColors.success : DaytoolColors.inkMuted),
      ),
      const SizedBox(height: 10),
      PassSecureKeypad(
        key: const ValueKey('pass_confirm_keypad'),
        buffer: _confirm,
        submitLabel: '金庫を作成',
        submitEnabled: same && !_creating,
        onSubmit: _create,
      ),
      TextButton(
        onPressed: () {
          _confirm.clear();
          setState(() => _step = _SetupStep.password);
        },
        child: const Text('パスワードを入力し直す'),
      ),
    ];
  }

  List<Widget> _creatingStep() => const [
        SizedBox(height: 30),
        Center(child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink)),
        SizedBox(height: 14),
        Text(
          '金庫を作成しています（ハードウェア鍵の生成・耐量子鍵カプセル化・刻印ログ署名鍵の準備）…',
          textAlign: TextAlign.center,
          style: TextStyle(fontSize: 12.5),
        ),
      ];

  List<Widget> _practiceStep(bool busy) => [
        const Text('戻る操作の練習', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
        const SizedBox(height: 8),
        const Text(
          'PASS の画面には「戻る」ボタンがありません。'
          '下の階層では「戻る」1回で 1 つ前へ、PASS のトップでは「戻る」を 1 秒以内に 2 回押すとハブへ戻り、すぐにロックされます。\n'
          '端末の「戻る」（またはジェスチャー）を 1 秒以内に 2 回押してみましょう。',
          style: TextStyle(fontSize: 12.5, height: 1.6),
        ),
        const SizedBox(height: 18),
        Center(
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 200),
            width: 120,
            height: 120,
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              color: _practiceStage == 2 ? DaytoolColors.success : DaytoolColors.surface,
              border: Border.all(color: _practiceStage == 1 ? DaytoolColors.ink : DaytoolColors.border, width: 2),
            ),
            alignment: Alignment.center,
            child: FittedBox(
              fit: BoxFit.scaleDown,
              child: Text(
                switch (_practiceStage) {
                  0 => '戻る ×2',
                  1 => 'もう1回！',
                  _ => 'OK',
                },
                key: const ValueKey('pass_practice_state'),
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700, color: _practiceStage == 2 ? DaytoolColors.background : DaytoolColors.ink),
              ),
            ),
          ),
        ),
        const SizedBox(height: 20),
        FilledButton(
          key: const ValueKey('pass_practice_done'),
          onPressed: !busy && _practiceStage == 2
              ? () {
                  _practiceTimer?.cancel();
                  _ctrl.backOverride = null;
                  unawaited(_ctrl.finishSetup());
                }
              : null,
          child: const Text('PASS をはじめる'),
        ),
        TextButton(
          onPressed: busy
              ? null
              : () {
                  _practiceTimer?.cancel();
                  _ctrl.backOverride = null;
                  unawaited(_ctrl.finishSetup());
                },
          child: const Text('練習をスキップ'),
        ),
      ];
}

class _StepDots extends StatelessWidget {
  const _StepDots({required this.index, required this.count});

  final int index;
  final int count;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        for (var i = 0; i < count; i++) ...[
          Expanded(
            child: Container(
              height: 3,
              decoration: BoxDecoration(
                color: i <= index ? DaytoolColors.ink : DaytoolColors.border,
                borderRadius: BorderRadius.circular(2),
              ),
            ),
          ),
          if (i < count - 1) const SizedBox(width: 4),
        ],
      ],
    );
  }
}
