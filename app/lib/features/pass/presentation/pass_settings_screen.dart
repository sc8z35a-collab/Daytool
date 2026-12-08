import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/motion/daytool_motion.dart';
import '../../../core/theme/daytool_theme.dart';
import '../data/pass_channel.dart';
import '../data/pass_models.dart';
import '../state/pass_controller.dart';
import 'pass_backup_screen.dart' show passMasterMaxChars;
import 'pass_lock_screen.dart' show PassRecoveryCodeView;
import 'widgets/pass_secure_text_field.dart';
import 'widgets/pass_ui.dart';

/// Equality of two secret byte strings without an early exit.
bool passBytesEqual(Uint8List a, Uint8List b) {
  var diff = a.length ^ b.length;
  final n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

void _wipe(Iterable<Uint8List?> list) {
  for (final b in list) {
    b?.fillRange(0, b.length, 0);
  }
}

/// PASS settings: unfinished-import cleanup, video audio protection, metadata removal,
/// blocked words, master password change, recovery code re-issue. Changes that could lock
/// the owner out ask for the current master password first (except right after a
/// recovery sign-in); three wrong entries lock PASS.
class PassSettingsScreen extends ConsumerStatefulWidget {
  const PassSettingsScreen({super.key});

  @override
  ConsumerState<PassSettingsScreen> createState() => _PassSettingsScreenState();
}

class _PassSettingsScreenState extends ConsumerState<PassSettingsScreen> {
  PassVaultSettings? _s;
  String? _error;
  bool _saving = false;
  bool _confirmingStrip = false;
  bool _addingBlockWord = false;
  bool _authActionBusy = false;
  int? _blockHashes;
  final _blockWord = TextEditingController();
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipeBlockWord);
    unawaited(_load());
  }

  void _wipeBlockWord() {
    if (mounted) _blockWord.clear();
  }

  @override
  void dispose() {
    _ctrl.unregisterWiper(_wipeBlockWord);
    _blockWord.clear();
    _blockWord.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() => _error = null);
    try {
      final s = await ref.read(passChannelProvider).settingsGet();
      if (mounted) setState(() => _s = s);
    } catch (e) {
      if (mounted) setState(() => _error = passErrorMessage(e));
    }
  }

  Future<void> _set(Map<String, Object?> patch) async {
    if (_saving) return;
    setState(() => _saving = true);
    try {
      final s = await ref.read(passChannelProvider).settingsSet(patch);
      if (mounted) setState(() => _s = s);
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _setStrip(String key, bool value, String what) async {
    if (_saving || _confirmingStrip) return;
    if (!value) {
      _confirmingStrip = true;
      bool ok = false;
      try {
        ok = await showPassConfirm(
          context,
          title: '$whatを残しますか？',
          body: 'オフにすると、これから取り込むファイルの$whatが暗号化された状態でそのまま保存されます。'
              'カプセルで共有・バックアップした場合も含まれます。',
          confirm: 'オフにする',
          danger: true,
        );
      } finally {
        _confirmingStrip = false;
      }
      if (!ok || !mounted) return;
    }
    await _set({key: value});
  }

  Future<void> _addBlockWord() async {
    if (_addingBlockWord) return;
    final w = _blockWord.text.trim();
    if (w.runes.length < 3) {
      showPassSnack(context, '禁止語は3文字以上にしてください');
      return;
    }
    setState(() => _addingBlockWord = true);
    try {
      final n = await ref.read(passChannelProvider).setBlockWords([w]);
      if (!mounted) return;
      _blockWord.clear();
      setState(() => _blockHashes = n);
      showPassSnack(context, '禁止語を追加しました（ハッシュだけを保存します）');
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    } finally {
      if (mounted) setState(() => _addingBlockWord = false);
    }
  }

  Future<Uint8List?> _askCurrent() async {
    if (ref.read(passControllerProvider).viaRecovery) return Uint8List(0);
    return showPassKeypadPrompt(context, title: '本人確認: 現在のマスターパスワード', minChars: 12, maxChars: passMasterMaxChars);
  }

  Future<void> _changePassword() async {
    if (_authActionBusy) return;
    setState(() => _authActionBusy = true);
    Uint8List? current;
    Uint8List? next;
    Uint8List? again;
    var wiped = false;
    void onWipe() {
      wiped = true;
      _wipe([current, next, again]);
    }

    _ctrl.registerWiper(onWipe);
    try {
      current = await _askCurrent();
      if (current == null || !mounted || wiped) return;
      next = await showPassKeypadPrompt(
        context,
        title: '新しいマスターパスワード',
        subtitle: '12〜24文字・青「OK」以上（現在のものとは別のパスワード）',
        judge: true,
        minChars: 12,
        maxChars: passMasterMaxChars,
      );
      if (next == null || !mounted || wiped) return;
      again = await showPassKeypadPrompt(
        context,
        title: '確認: 新しいマスターパスワードをもう一度',
        minChars: 12,
        maxChars: passMasterMaxChars,
      );
      if (again == null || !mounted || wiped) return;
      final same = passBytesEqual(next, again);
      _wipe([again]);
      again = null;
      if (!same) {
        showPassSnack(context, '確認用の入力が一致しません');
        return;
      }
      final currentBytes = current;
      final nextBytes = next;
      await runWithPassProgress(
        context,
        'マスターパスワードを変更中…',
        () => _ctrl.changePassword(nextBytes, current: currentBytes.isEmpty ? null : currentBytes),
      );
      if (mounted && !wiped) showPassSnack(context, '変更しました。次回から新しいマスターパスワードで解除します');
    } catch (e) {
      if (mounted && !wiped) showPassSnack(context, passErrorMessage(e));
    } finally {
      _ctrl.unregisterWiper(onWipe);
      _wipe([current, next, again]);
      if (mounted) setState(() => _authActionBusy = false);
    }
  }

  Future<void> _rotateRecovery() async {
    if (_authActionBusy) return;
    setState(() => _authActionBusy = true);
    Uint8List? current;
    try {
      final ok = await showPassConfirm(
        context,
        title: 'リカバリーコードを再発行',
        body: '新しいリカバリーコードを発行します。今のコードはすぐに使えなくなります。新しいコードは一度だけ表示されるので、紙とペンを用意してください。',
        confirm: '次へ',
      );
      if (!ok || !mounted) return;
      current = await _askCurrent();
      if (current == null || !mounted) return;
      final currentBytes = current;
      final code = (await runWithPassProgress(
        context,
        '新しいリカバリーコードを作成中…',
        () => ref.read(passChannelProvider).rotateRecovery(current: currentBytes.isEmpty ? null : currentBytes),
      ))
          .trim();
      if (!mounted) return;
      if (code.isEmpty) {
        showPassSnack(context, 'リカバリーコードを取得できませんでした');
        return;
      }
      await Navigator.of(context).push<void>(
        DaytoolPageRoute(
          builder: (routeContext) => PopScope(
            canPop: false,
            onPopInvokedWithResult: (didPop, _) {
              if (!didPop) showPassSnack(routeContext, '書き写したらチェックを入れて「次へ」を押してください');
            },
            child: PassRecoveryCodeView(
              code: code,
              title: '新しいリカバリーコード',
              intro: '前のリカバリーコードは使えなくなりました。このコードを紙に書き写して、マスターパスワードとは別の安全な場所に保管してください（スクリーンショットは撮れません）。',
              onConfirmed: () => Navigator.of(routeContext).pop(),
            ),
          ),
        ),
      );
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    } finally {
      _wipe([current]);
      if (mounted) setState(() => _authActionBusy = false);
    }
  }

  Widget _header(String text) => Padding(
        padding: const EdgeInsets.fromLTRB(16, 18, 16, 6),
        child: Text(text, style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700)),
      );

  Widget _switch(String key, String title, String subtitle, bool value, ValueChanged<bool> onChanged) => SwitchListTile(
        key: ValueKey('pass_setting_$key'),
        dense: true,
        title: Text(title, style: const TextStyle(fontSize: 13)),
        subtitle: Text(subtitle, style: const TextStyle(fontSize: 11.5, height: 1.4)),
        value: value,
        onChanged: _saving ? null : onChanged,
      );

  @override
  Widget build(BuildContext context) {
    final st = ref.watch(passControllerProvider);
    final status = st.status;
    final s = _s;
    final safeResumeTtl = s != null && const {'24h', '7d', 'manual'}.contains(s.resumeTtl) ? s.resumeTtl : '7d';
    return PassScaffold(
      title: '設定',
      body: s == null
          ? _error != null
              ? ListView(
                  padding: const EdgeInsets.all(16),
                  children: [
                    PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger),
                    const SizedBox(height: 12),
                    OutlinedButton(onPressed: _load, child: const Text('再試行')),
                  ],
                )
              : const Center(child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink))
          : ListView(
              padding: const EdgeInsets.only(bottom: 32),
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
                  child: PassBanner(
                    icon: Icons.shield_outlined,
                    text: '鍵の保護: ${st.protectionLevel}${status?.strongBox == true ? '（専用セキュリティチップ）' : ''}\n'
                        '暗号コア: pass_core ${status?.nativeVersion ?? ''}・完全オフライン（PASS は通信しません）',
                  ),
                ),
                _header('未完了の取り込み（途中データ）'),
                const Padding(
                  padding: EdgeInsets.symmetric(horizontal: 16),
                  child: Text(
                    '取り込みが中断されると、暗号化済みの部分だけが残ります（元ファイルの内容は平文で残りません）。期限を過ぎた途中データは自動で消去します。',
                    style: TextStyle(fontSize: 11.5, height: 1.5, color: DaytoolColors.inkSecondary),
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                  child: SegmentedButton<String>(
                    key: const ValueKey('pass_setting_resumeTtl'),
                    showSelectedIcon: false,
                    segments: const [
                      ButtonSegment(value: '24h', label: FittedBox(fit: BoxFit.scaleDown, child: Text('24時間', maxLines: 1))),
                      ButtonSegment(value: '7d', label: FittedBox(fit: BoxFit.scaleDown, child: Text('7日（推奨）', maxLines: 1))),
                      ButtonSegment(value: 'manual', label: FittedBox(fit: BoxFit.scaleDown, child: Text('手動', maxLines: 1))),
                    ],
                    selected: {safeResumeTtl},
                    onSelectionChanged: _saving
                        ? null
                        : (v) {
                            if (v.isEmpty) return;
                            unawaited(_set({'resumeTtl': v.first}));
                          },
                  ),
                ),
                _header('動画の音声保護'),
                _switch('autoMute', '再生開始時は常にミュート', 'スピーカーから突然音が出ないようにします。イヤホンが外れたときは自動で一時停止・ミュートします。', s.autoMute,
                    (v) => unawaited(_set({'autoMute': v}))),
                _switch('softwareDecode', 'AOSP ソフトウェアデコード', '端末メーカーのハードウェアデコーダーを使わずに再生します（電池の消費が増え、高解像度ではコマ落ちすることがあります）。',
                    s.softwareDecode, (v) => unawaited(_set({'softwareDecode': v}))),
                _header('取り込み時のメタデータ除去（画質は劣化しません）'),
                _switch('stripJpeg', 'JPEG の EXIF・位置情報を除去', '撮影場所（GPS）・機種・撮影日時・サムネイルなどを削除します。', s.stripJpeg,
                    (v) => unawaited(_setStrip('stripJpeg', v, 'JPEG の位置情報など'))),
                _switch('stripPng', 'PNG のテキスト・EXIF を除去', 'tEXt / iTXt / zTXt / eXIf チャンクを削除します。', s.stripPng,
                    (v) => unawaited(_setStrip('stripPng', v, 'PNG のメタデータ'))),
                _switch('stripVideo', 'MP4 / MOV の位置情報・メタデータを除去', '撮影場所・機種・作成ソフトなどのメタデータを削除します（映像と音声はそのまま）。', s.stripVideo,
                    (v) => unawaited(_setStrip('stripVideo', v, '動画の位置情報など'))),
                _switch('keepOrientation', '写真の向きだけは残す', 'EXIF の Orientation（縦横の向き）は残します。オフにすると横倒しで表示されることがあります。', s.keepOrientation,
                    (v) => unawaited(_set({'keepOrientation': v}))),
                _header('禁止語'),
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      const Text(
                        '名前・誕生日・ペットの名前など、パスワードに使ってほしくない言葉を登録すると、それを含むパスワードは「ブロック対象」になります。言葉そのものは保存せず、ハッシュだけを金庫に暗号化して保存します（一覧表示はできません）。',
                        style: TextStyle(fontSize: 11.5, height: 1.5, color: DaytoolColors.inkSecondary),
                      ),
                      const SizedBox(height: 6),
                      PassSecureTextField(
                        controller: _blockWord,
                        hint: '例: 名前のローマ字',
                        fieldKey: const ValueKey('pass_block_word'),
                        maxLength: 40,
                        textInputAction: TextInputAction.done,
                        onSubmitted: (_) => unawaited(_addBlockWord()),
                      ),
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 8,
                        runSpacing: 4,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        alignment: WrapAlignment.spaceBetween,
                        children: [
                          if (_blockHashes != null)
                            Text('登録済み: $_blockHashes 件', style: const TextStyle(fontSize: 11, color: DaytoolColors.inkMuted))
                          else
                            const SizedBox.shrink(),
                          FilledButton(
                            key: const ValueKey('pass_block_word_add'),
                            onPressed: _addingBlockWord ? null : _addBlockWord,
                            child: const Text('追加'),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
                _header('マスターパスワードとリカバリーコード'),
                ListTile(
                  key: const ValueKey('pass_change_password'),
                  leading: const Icon(Icons.password_rounded),
                  title: const Text('マスターパスワードを変更', style: TextStyle(fontSize: 13.5)),
                  subtitle: const Text('現在のパスワードで本人確認してから変更します（3回間違えるとロック）', style: TextStyle(fontSize: 11.5)),
                  enabled: !_authActionBusy,
                  onTap: _authActionBusy ? null : _changePassword,
                ),
                ListTile(
                  key: const ValueKey('pass_rotate_recovery'),
                  leading: const Icon(Icons.key_rounded),
                  title: const Text('リカバリーコードを再発行', style: TextStyle(fontSize: 13.5)),
                  subtitle: const Text('紛失・盗み見の心配があるときに。今のコードは無効になります', style: TextStyle(fontSize: 11.5)),
                  enabled: !_authActionBusy,
                  onTap: _authActionBusy ? null : _rotateRecovery,
                ),
                const Padding(
                  padding: EdgeInsets.fromLTRB(16, 10, 16, 0),
                  child: Text(
                    'コピーした値は機密扱い（クリップボードのプレビューに表示されない）で、30秒後に自動で消去されます。',
                    style: TextStyle(fontSize: 11, height: 1.5, color: DaytoolColors.inkMuted),
                  ),
                ),
              ],
            ),
    );
  }
}
