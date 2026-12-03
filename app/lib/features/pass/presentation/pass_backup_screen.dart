import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/motion/daytool_motion.dart';
import '../../../core/theme/daytool_theme.dart';
import '../data/pass_channel.dart';
import '../data/pass_models.dart';
import '../state/pass_controller.dart';
import 'pass_file_browser_screen.dart';
import 'pass_logs_screen.dart' show passFormatTime;
import 'widgets/pass_ui.dart';

/// Master password + capsule passphrase, each typed twice (dry run: a typo would make the
/// capsule impossible to open, so the core re-derives with the second entry and deletes
/// the capsule on mismatch).
class PassCapsuleSecrets {
  PassCapsuleSecrets(this.master, this.passphrase, this.masterConfirm, this.passphraseConfirm);

  final Uint8List master;
  final Uint8List passphrase;
  final Uint8List masterConfirm;
  final Uint8List passphraseConfirm;

  void wipe() {
    for (final b in [master, passphrase, masterConfirm, passphraseConfirm]) {
      b.fillRange(0, b.length, 0);
    }
  }
}

/// Master password and backup passphrase follow the same rule in the core's judge:
/// 12-24 printable ASCII characters (no spaces), all four character kinds.
const passMasterMaxChars = 24;
const passPassphraseMaxChars = 24;

/// Collects [PassCapsuleSecrets] on the PASS keypad (never the system keyboard).
Future<PassCapsuleSecrets?> collectPassCapsuleSecrets(
  BuildContext context, {
  String passphraseLabel = 'バックアップ用パスフレーズ',
  PassController? passController,
}) async {
  PassController? ctrl = passController;
  if (ctrl == null && context.mounted) {
    try {
      ctrl = ProviderScope.containerOf(context, listen: false).read(passControllerProvider.notifier);
    } catch (_) {}
  }
  final got = <Uint8List>[];
  var wiped = false;
  void wipeAll() {
    for (final b in got) {
      b.fillRange(0, b.length, 0);
    }
  }

  void onWipe() {
    wiped = true;
    wipeAll();
  }

  ctrl?.registerWiper(onWipe);
  try {
    Future<bool> ask(String title, {String? subtitle, bool passphrase = false, bool judge = false}) async {
      if (wiped || !context.mounted) return false;
      final v = await showPassKeypadPrompt(
        context,
        title: title,
        subtitle: subtitle,
        minChars: 12,
        maxChars: passphrase ? passPassphraseMaxChars : passMasterMaxChars,
        judge: judge,
      );
      if (v == null) return false;
      if (wiped) {
        v.fillRange(0, v.length, 0);
        return false;
      }
      got.add(v);
      return true;
    }

    final ok = await ask('マスターパスワード', subtitle: 'この金庫のマスターパスワード') &&
        await ask(
          passphraseLabel,
          subtitle: 'マスターパスワードとは別の、12〜24文字・青「OK」以上のパスフレーズ。カプセルを開くには両方が必要です。',
          passphrase: true,
          judge: true,
        ) &&
        await ask('確認: マスターパスワードをもう一度', subtitle: '入力ミスがないか確認します') &&
        await ask('確認: $passphraseLabelをもう一度', subtitle: '入力ミスがないか確認します', passphrase: true);
    if (!ok || wiped || !context.mounted || got.length != 4) {
      wipeAll();
      return null;
    }
    return PassCapsuleSecrets(got[0], got[1], got[2], got[3]);
  } catch (_) {
    wipeAll();
    rethrow;
  } finally {
    ctrl?.unregisterWiper(onWipe);
  }
}

/// Backup / restore of the whole vault as one `.bpass26` capsule: every password entry,
/// every media item and the engraved log, encrypted with keys derived (Argon2id) from both
/// the master password and a separate backup passphrase (double authentication).
/// Restore merges into this vault (never overwrites or deletes) and keeps the imported
/// log as a separate archive.
class PassBackupScreen extends ConsumerStatefulWidget {
  const PassBackupScreen({super.key});

  @override
  ConsumerState<PassBackupScreen> createState() => _PassBackupScreenState();
}

class _PassBackupScreenState extends ConsumerState<PassBackupScreen> {
  Map<Object?, Object?>? _created;
  PassMergeReport? _restored;
  final List<bool> _checks = List.filled(4, false);
  bool _busy = false;
  bool _disposing = false;
  int _wipeGen = 0;
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);

  static int _safeInt(Object? v) => v is num && v.isFinite ? v.toInt() : 0;

  static const _checklist = [
    'この端末の外（USB メモリ・SD カード・パソコンなど）にコピーした',
    '2か所以上に保管した',
    'パスフレーズはカプセルと別の場所に、紙に書いて保管した',
    'マスターパスワードとパスフレーズの両方がないと、誰にも（開発者にも）復元できないことを理解した',
  ];

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
  }

  void _wipe() {
    _wipeGen++;
    _created = null;
    _restored = null;
    _checks.fillRange(0, _checks.length, false);
    if (!_disposing && mounted) setState(() {});
  }

  @override
  void dispose() {
    _disposing = true;
    _ctrl.unregisterWiper(_wipe);
    super.dispose();
  }

  Future<void> _create() async {
    if (_busy) return;
    setState(() => _busy = true);
    final wipeGen = _wipeGen;
    PassCapsuleSecrets? secrets;
    try {
      final dir = await Navigator.of(context).push<String>(
        DaytoolPageRoute(builder: (_) => const PassFileBrowserScreen(mode: PassBrowseMode.pickFolder, title: 'バックアップの保存先')),
      );
      if (dir == null || !mounted || wipeGen != _wipeGen) return;
      secrets = await collectPassCapsuleSecrets(context, passController: _ctrl);
      if (secrets == null || !mounted || wipeGen != _wipeGen) return;
      final s = secrets;
      final r = await runWithPassProgress(
        context,
        'バックアップを暗号化中…（大きい金庫は数分かかります）',
        () => ref.read(passChannelProvider).backupCreate(
              destDir: dir,
              masterPassword: s.master,
              passphrase: s.passphrase,
              masterPasswordConfirm: s.masterConfirm,
              passphraseConfirm: s.passphraseConfirm,
            ),
      );
      if (mounted && wipeGen == _wipeGen) {
        setState(() {
          _created = r;
          _checks.fillRange(0, _checks.length, false);
        });
      }
    } catch (e) {
      if (mounted && wipeGen == _wipeGen) showPassSnack(context, passErrorMessage(e));
    } finally {
      secrets?.wipe();
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _restore() async {
    if (_busy) return;
    setState(() => _busy = true);
    final wipeGen = _wipeGen;
    Uint8List? master;
    Uint8List? pass;
    var wiped = false;
    void onWipe() {
      wiped = true;
      final m = master;
      if (m != null) m.fillRange(0, m.length, 0);
      final p = pass;
      if (p != null) p.fillRange(0, p.length, 0);
    }

    _ctrl.registerWiper(onWipe);
    try {
      final path = await Navigator.of(context).push<String>(
        DaytoolPageRoute(
          builder: (_) => const PassFileBrowserScreen(mode: PassBrowseMode.pickFile, kinds: {'capsule'}, title: 'カプセル（.bpass26）を選択'),
        ),
      );
      if (path == null || !mounted || wiped || wipeGen != _wipeGen) return;
      master = await showPassKeypadPrompt(context, title: 'カプセル作成時のマスターパスワード', minChars: 12, maxChars: passMasterMaxChars);
      if (master == null || !mounted || wiped || wipeGen != _wipeGen) return;
      pass = await showPassKeypadPrompt(context, title: 'カプセルのパスフレーズ', minChars: 12, maxChars: passPassphraseMaxChars);
      if (pass == null || !mounted || wiped || wipeGen != _wipeGen) return;
      final ch = ref.read(passChannelProvider);
      final masterBytes = master;
      final passBytes = pass;
      // The channel wipes what it sends: verify with copies, restore with the originals.
      final verifyMaster = Uint8List.fromList(masterBytes);
      final verifyPass = Uint8List.fromList(passBytes);
      final Map<Object?, Object?> manifest;
      try {
        manifest = await runWithPassProgress(
          context,
          'カプセルを検証中…',
          () => ch.backupVerify(path, verifyMaster, verifyPass),
        );
      } finally {
        verifyMaster.fillRange(0, verifyMaster.length, 0);
        verifyPass.fillRange(0, verifyPass.length, 0);
      }
      if (!mounted || wiped || wipeGen != _wipeGen) return;
      final kind = manifest['kind'] == 'share' ? '共有カプセル' : 'バックアップ';
      final ok = await showPassConfirm(
        context,
        title: '$kindを復元',
        body: '作成日時: ${passFormatTime(_safeInt(manifest['createdAtMs']))}\n'
            'パスワード ${_safeInt(manifest['secrets'])} 件・メディア ${_safeInt(manifest['media'])} 件'
            '${manifest['hasLog'] == true ? '・刻印ログ' : ''}\n\n'
            'この金庫に追加します（上書き・削除はしません）。まったく同じ内容はスキップし、名前が重なるものは「（復元 日付）」を付けて追加します。'
            '刻印ログはこの金庫の連鎖に混ぜず、アーカイブとして別に保管します。',
        confirm: '復元する',
      );
      if (!ok || !mounted || wiped || wipeGen != _wipeGen) return;
      final report = await runWithPassProgress(context, '復元中…', () => ch.backupRestore(path, masterBytes, passBytes));
      if (mounted && !wiped && wipeGen == _wipeGen) setState(() => _restored = report);
    } catch (e) {
      if (mounted && !wiped && wipeGen == _wipeGen) showPassSnack(context, passErrorMessage(e));
    } finally {
      _ctrl.unregisterWiper(onWipe);
      master?.fillRange(0, master.length, 0);
      pass?.fillRange(0, pass.length, 0);
      if (mounted) setState(() => _busy = false);
    }
  }

  Widget _section(String title, List<Widget> children) => Padding(
        padding: const EdgeInsets.only(bottom: 18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(title, style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700)),
            const SizedBox(height: 8),
            ...children,
          ],
        ),
      );

  @override
  Widget build(BuildContext context) {
    final created = _created;
    final restored = _restored;
    return PassScaffold(
      title: 'バックアップ・復元',
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          _section('バックアップを作成', [
            const Text(
              'パスワード・メディア・刻印ログをまとめて、1つの暗号化カプセル（.bpass26）にします。'
              '開くにはマスターパスワードと、ここで決めるバックアップ用パスフレーズの両方が必要です。'
              'PASS はオフライン専用のため、バックアップはクラウドに自動送信されません。',
              style: TextStyle(fontSize: 12.5, height: 1.55),
            ),
            const SizedBox(height: 10),
            FilledButton.icon(
              key: const ValueKey('pass_backup_create'),
              onPressed: _busy ? null : _create,
              icon: const Icon(Icons.backup_outlined, size: 18),
              label: const Text('保存先を選んで作成'),
            ),
            if (created != null) ...[
              const SizedBox(height: 10),
              PassBanner(
                key: const ValueKey('pass_backup_result'),
                icon: Icons.check_circle_outline,
                color: DaytoolColors.success,
                text: '作成しました: ${created['path'] ?? ''}\n'
                    '${formatBytes(_safeInt(created['bytes']))}・パスワード ${_safeInt(created['secrets'])} 件・メディア ${_safeInt(created['media'])} 件'
                    '${created['hasLog'] == true ? '・刻印ログ' : ''}',
              ),
              const SizedBox(height: 10),
              const Text('保管のチェックリスト', style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
              for (var i = 0; i < _checklist.length; i++)
                CheckboxListTile(
                  key: ValueKey('pass_backup_check_$i'),
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  value: _checks[i],
                  onChanged: (v) => setState(() => _checks[i] = v ?? false),
                  title: Text(_checklist[i], style: const TextStyle(fontSize: 12.5)),
                ),
              if (_checks.every((c) => c))
                const PassBanner(icon: Icons.verified_outlined, color: DaytoolColors.success, text: '保管の準備ができました'),
            ],
          ]),
          _section('バックアップから復元', [
            const Text(
              '.bpass26 カプセル（バックアップ・共有カプセル）を検証してから、この金庫に追加します。'
              '検証に失敗したカプセル（パスワード違い・破損・改ざん）は何も取り込みません。',
              style: TextStyle(fontSize: 12.5, height: 1.55),
            ),
            const SizedBox(height: 10),
            OutlinedButton.icon(
              key: const ValueKey('pass_backup_restore'),
              onPressed: _busy ? null : _restore,
              icon: const Icon(Icons.settings_backup_restore_rounded, size: 18),
              label: const Text('カプセルを選んで復元'),
            ),
            if (restored != null) ...[
              const SizedBox(height: 10),
              PassBanner(
                key: const ValueKey('pass_restore_result'),
                icon: Icons.check_circle_outline,
                color: DaytoolColors.success,
                text: '復元しました\n'
                    'パスワード: 追加 ${restored.secretsAdded} 件（名前を変えて追加 ${restored.secretsRenamed}・重複スキップ ${restored.secretsSkipped}）\n'
                    'メディア: 追加 ${restored.mediaAdded} 件（名前を変えて追加 ${restored.mediaRenamed}・重複スキップ ${restored.mediaSkipped}）'
                    '${restored.archive.isNotEmpty ? '\n刻印ログ: アーカイブ「${restored.archive['label'] ?? ''}」として保管' : ''}',
              ),
            ],
          ]),
        ],
      ),
    );
  }
}
