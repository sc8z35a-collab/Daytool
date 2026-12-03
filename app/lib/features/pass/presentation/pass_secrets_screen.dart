import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/motion/daytool_motion.dart';
import '../../../core/theme/daytool_theme.dart';
import '../data/pass_channel.dart';
import '../data/pass_import_parser.dart';
import '../data/pass_models.dart';
import '../state/pass_controller.dart';
import '../state/pass_secure_buffer.dart';
import 'pass_file_browser_screen.dart';
import 'widgets/pass_secure_keypad.dart';
import 'widgets/pass_secure_text_field.dart';
import 'widgets/pass_ui.dart';

enum _SecretSort { updated, title }

/// Password vault: masked list, tap-to-reveal (10 s), sensitive copy cleared after 30 s,
/// add / edit / delete, in-memory search, TXT / JSON import with a dry run.
class PassSecretsScreen extends ConsumerStatefulWidget {
  const PassSecretsScreen({super.key});

  @override
  ConsumerState<PassSecretsScreen> createState() => _PassSecretsScreenState();
}

class _PassSecretsScreenState extends ConsumerState<PassSecretsScreen> {
  List<PassSecretSummary> _items = const [];
  final _search = TextEditingController();
  _SecretSort _sort = _SecretSort.updated;
  String? _revealedId;
  String? _revealed;
  Timer? _hideTimer;
  bool _loading = true;
  bool _copying = false;
  bool _importing = false;
  bool _disposing = false;
  int _reloadSeq = 0;
  int _revealSeq = 0;
  String? _error;
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
    unawaited(_reload());
    unawaited(ref.read(passChannelProvider).logEvent(PassLogType.passwordAccess, 'パスワード格納').catchError((_) {}));
  }

  void _wipe() {
    _revealSeq++;
    _reloadSeq++;
    _hideTimer?.cancel();
    _hideTimer = null;
    _revealed = null;
    _revealedId = null;
    _items = const [];
    _search.clear();
    if (!_disposing && mounted) setState(() {});
  }

  @override
  void dispose() {
    _disposing = true;
    _ctrl.unregisterWiper(_wipe);
    _wipe();
    _search.dispose();
    super.dispose();
  }

  Future<void> _reload() async {
    final seq = ++_reloadSeq;
    try {
      final list = await ref.read(passChannelProvider).secretsList();
      if (mounted && seq == _reloadSeq) {
        setState(() {
          _items = list;
          _loading = false;
          _error = null;
        });
      }
    } catch (e) {
      if (mounted && seq == _reloadSeq) {
        setState(() {
          _error = passErrorMessage(e);
          _loading = false;
        });
      }
    }
  }

  List<PassSecretSummary> get _visible {
    final q = _search.text.trim().toLowerCase();
    final list = q.isEmpty ? _items.toList() : _items.where((s) => s.searchText.contains(q)).toList();
    switch (_sort) {
      case _SecretSort.updated:
        list.sort((a, b) => b.updatedAtMs.compareTo(a.updatedAtMs));
      case _SecretSort.title:
        list.sort((a, b) => a.title.toLowerCase().compareTo(b.title.toLowerCase()));
    }
    return list;
  }

  Future<void> _reveal(PassSecretSummary s) async {
    if (_revealedId == s.id) {
      _revealSeq++;
      _hideTimer?.cancel();
      _hideTimer = null;
      setState(() {
        _revealedId = null;
        _revealed = null;
      });
      return;
    }
    final seq = ++_revealSeq;
    try {
      final v = await ref.read(passChannelProvider).secretReveal(s.id);
      if (!mounted || seq != _revealSeq) return;
      _hideTimer?.cancel();
      setState(() {
        _revealedId = s.id;
        _revealed = v;
      });
      _hideTimer = Timer(const Duration(seconds: 10), () {
        if (mounted && seq == _revealSeq) {
          setState(() {
            _revealedId = null;
            _revealed = null;
          });
        }
      });
    } catch (e) {
      if (mounted && seq == _revealSeq) showPassSnack(context, passErrorMessage(e));
    }
  }

  Future<void> _copy(PassSecretSummary s) async {
    if (_copying) return;
    _copying = true;
    final channel = ref.read(passChannelProvider);
    try {
      final settings = await channel.settingsGet();
      if (!mounted) return;
      if (!settings.clipboardWarned) {
        final ok = await showPassConfirm(
          context,
          title: 'コピーについて',
          body: 'コピーした文字列は 30 秒後に自動で消去され、Android 13 以降ではクリップボードのプレビューにも表示されません。'
              'ただし消去されるまでの 30 秒間は、ほかのアプリが読み取れる可能性があります。',
          confirm: 'コピーする',
        );
        if (!ok || !mounted) return;
        await channel.settingsSet({'clipboardWarned': true});
        if (!mounted) return;
      }
      await channel.secretCopy(s.id);
      if (mounted) showPassSnack(context, 'コピーしました（30 秒後に自動消去）');
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    } finally {
      _copying = false;
    }
  }

  void _clearRevealed() {
    _revealSeq++;
    _hideTimer?.cancel();
    _hideTimer = null;
    if (_revealed != null || _revealedId != null) {
      if (mounted) {
        setState(() {
          _revealedId = null;
          _revealed = null;
        });
      } else {
        _revealedId = null;
        _revealed = null;
      }
    }
  }

  Future<void> _edit([PassSecretSummary? existing]) async {
    _clearRevealed();
    final saved = await showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (_) => PassSecretEditorSheet(existing: existing),
    );
    if (saved == true && mounted) {
      _clearRevealed();
      await _reload();
    }
  }

  Future<void> _delete(PassSecretSummary s) async {
    final ok = await showPassConfirm(context, title: '「${s.title}」を削除しますか？', body: '削除すると元に戻せません。', confirm: '削除', danger: true);
    if (!ok || !mounted) return;
    _clearRevealed();
    try {
      await ref.read(passChannelProvider).secretDelete(s.id);
      if (mounted) await _reload();
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    }
  }

  String _safeFileName(String path) {
    final parts = path.split(RegExp(r'[/\\]')).where((p) => p.isNotEmpty).toList();
    return parts.isEmpty ? 'import.txt' : parts.last;
  }

  Future<void> _import() async {
    if (_importing) return;
    _importing = true;
    final wipeSeq = _reloadSeq;
    Uint8List? bytes;
    try {
      final path = await Navigator.of(context).push<String>(
        DaytoolPageRoute(builder: (_) => const PassFileBrowserScreen(mode: PassBrowseMode.pickFile, kinds: {'text', 'json'}, title: 'TXT / JSON を選択')),
      );
      if (path == null || !mounted || wipeSeq != _reloadSeq) return;
      bytes = await ref.read(passChannelProvider).readImportFile(path);
      if (!mounted || wipeSeq != _reloadSeq) return;
      final text = utf8.decode(bytes, allowMalformed: false);
      bytes.fillRange(0, bytes.length, 0);
      bytes = null;
      final preview = parsePassImport(path, text);
      if (!mounted || wipeSeq != _reloadSeq) return;
      final done = await Navigator.of(context).push<bool>(
        DaytoolPageRoute(builder: (_) => PassImportPreviewScreen(preview: preview, fileName: _safeFileName(path))),
      );
      if (done == true && mounted && wipeSeq == _reloadSeq) await _reload();
    } catch (e) {
      if (mounted && wipeSeq == _reloadSeq) {
        showPassSnack(context, e is FormatException ? 'ファイルを読み取れません（${e.message}）' : passErrorMessage(e));
      }
    } finally {
      bytes?.fillRange(0, bytes.length, 0);
      _importing = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final visible = _visible;
    return PassScaffold(
      title: 'パスワード格納',
      actions: [
        PopupMenuButton<String>(
          tooltip: 'メニュー',
          icon: const Icon(Icons.more_horiz_rounded, size: 20),
          onSelected: (v) {
            switch (v) {
              case 'import':
                unawaited(_import());
              case 'sort_title':
                setState(() => _sort = _SecretSort.title);
              case 'sort_updated':
                setState(() => _sort = _SecretSort.updated);
            }
          },
          itemBuilder: (_) => const [
            PopupMenuItem(value: 'import', child: Text('TXT / JSON から取り込み')),
            PopupMenuItem(value: 'sort_updated', child: Text('更新日順')),
            PopupMenuItem(value: 'sort_title', child: Text('タイトル順')),
          ],
        ),
      ],
      floatingActionButton: FloatingActionButton(
        key: const ValueKey('pass_secret_add'),
        backgroundColor: DaytoolColors.ink,
        foregroundColor: DaytoolColors.background,
        onPressed: () => _edit(),
        child: const Icon(Icons.add),
      ),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 10, 12, 4),
            child: PassSecureTextField(
              controller: _search,
              hint: 'タイトル・ユーザー名・URL・メモで検索（端末内のみ）',
              prefixIcon: const Icon(Icons.search, size: 18),
              onChanged: (_) => setState(() {}),
              fieldKey: const ValueKey('pass_secret_search'),
            ),
          ),
          if (_error != null) Padding(padding: const EdgeInsets.all(12), child: PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger)),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink))
                : visible.isEmpty
                    ? const Center(child: Text('まだありません。＋ で追加できます', style: TextStyle(fontSize: 12.5, color: DaytoolColors.inkMuted)))
                    : ListView.separated(
                        padding: const EdgeInsets.fromLTRB(12, 6, 12, 90),
                        itemCount: visible.length,
                        separatorBuilder: (_, _) => const SizedBox(height: 8),
                        itemBuilder: (context, i) {
                          final s = visible[i];
                          final shown = _revealedId == s.id ? _revealed : null;
                          return Container(
                            key: ValueKey('pass_secret_${s.id}'),
                            padding: const EdgeInsets.fromLTRB(12, 10, 4, 10),
                            decoration: BoxDecoration(
                              color: DaytoolColors.surface,
                              borderRadius: BorderRadius.circular(10),
                              border: Border.all(color: DaytoolColors.border, width: 0.75),
                            ),
                            child: Row(
                              children: [
                                Expanded(
                                  child: InkWell(
                                    onTap: () => _reveal(s),
                                    onLongPress: () => _edit(s),
                                    child: Column(
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        Text(s.title, style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w600)),
                                        if (s.username.isNotEmpty)
                                          Text(s.username, style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary)),
                                        const SizedBox(height: 4),
                                        Semantics(
                                          excludeSemantics: true,
                                          label: shown == null ? '非表示の保護文字列' : '表示中の保護文字列',
                                          child: Text(
                                            shown ?? '•' * s.valueLength.clamp(4, 16),
                                            key: ValueKey('pass_secret_value_${s.id}'),
                                            style: DaytoolTheme.monoNumeric.copyWith(fontSize: 13, letterSpacing: shown == null ? 2 : 0.3),
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                ),
                                IconButton(
                                  tooltip: 'コピー（30秒で消去）',
                                  icon: const Icon(Icons.copy_rounded, size: 18),
                                  onPressed: () => _copy(s),
                                ),
                                PopupMenuButton<String>(
                                  icon: const Icon(Icons.more_vert, size: 18),
                                  onSelected: (v) => v == 'edit' ? _edit(s) : _delete(s),
                                  itemBuilder: (_) => const [
                                    PopupMenuItem(value: 'edit', child: Text('編集')),
                                    PopupMenuItem(value: 'delete', child: Text('削除')),
                                  ],
                                ),
                              ],
                            ),
                          );
                        },
                      ),
          ),
        ],
      ),
    );
  }
}

/// Add / edit: metadata with the (pre-installed, learning-off) system keyboard, the
/// protected value on the PASS keypad by default. Japanese values can switch to the system
/// keyboard after a warning.
class PassSecretEditorSheet extends ConsumerStatefulWidget {
  const PassSecretEditorSheet({super.key, this.existing});

  final PassSecretSummary? existing;

  @override
  ConsumerState<PassSecretEditorSheet> createState() => _PassSecretEditorSheetState();
}

class _PassSecretEditorSheetState extends ConsumerState<PassSecretEditorSheet> {
  late final _title = TextEditingController(text: widget.existing?.title ?? '');
  late final _user = TextEditingController(text: widget.existing?.username ?? '');
  late final _url = TextEditingController(text: widget.existing?.url ?? '');
  late final _notes = TextEditingController(text: widget.existing?.notes ?? '');
  late final _tags = TextEditingController(text: widget.existing?.tags.join(' ') ?? '');
  final _value = PassSecureBuffer(capacity: 4 * kPassMaxSecretChars);
  final _imeValue = TextEditingController();
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);
  bool _useIme = false;
  bool _saving = false;
  bool _loadingExisting = false;
  bool _disposing = false;
  int _loadSeq = 0;
  String? _error;

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
    _value.addListener(_rebuild);
    final existing = widget.existing;
    if (existing != null) {
      _loadingExisting = true;
      final seq = ++_loadSeq;
      unawaited(ref.read(passChannelProvider).secretReveal(existing.id).then((v) {
        if (!mounted || seq != _loadSeq) return;
        if (_value.isEmpty && _imeValue.text.isEmpty) {
          if (_useIme) {
            _imeValue.text = v;
          } else {
            _value.setText(v);
          }
        }
        setState(() => _loadingExisting = false);
      }).catchError((Object e) {
        if (!mounted || seq != _loadSeq) return;
        setState(() {
          _loadingExisting = false;
          _error = passErrorMessage(e);
        });
      }));
    }
  }

  void _wipe() {
    _loadSeq++;
    for (final c in [_title, _user, _url, _notes, _tags, _imeValue]) {
      c.clear();
    }
    _value.clear(notify: false);
    if (!_disposing && mounted) setState(() => _loadingExisting = false);
  }

  void _rebuild() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _disposing = true;
    _ctrl.unregisterWiper(_wipe);
    for (final c in [_title, _user, _url, _notes, _tags, _imeValue]) {
      c.clear();
      c.dispose();
    }
    _value.removeListener(_rebuild);
    _value.dispose();
    super.dispose();
  }

  Future<void> _switchToIme() async {
    final ok = await showPassConfirm(
      context,
      title: 'システムキーボードで入力',
      body: '日本語を入れるため、端末のキーボード（プリインストール品のみ・学習オフ）に切り替えます。'
          'キーボードの種類によっては入力内容が記録される可能性があるため、英数字だけなら PASS キーパッドをおすすめします。',
      confirm: '切り替える',
    );
    if (!ok || !mounted) return;
    _imeValue.text = _value.reveal();
    setState(() => _useIme = true);
  }

  Future<void> _save() async {
    if (_saving || _loadingExisting) return;
    final value = _useIme ? _imeValue.text : _value.reveal();
    if (value.isEmpty || value.runes.length > kPassMaxSecretChars || value.contains('\n') || value.contains('\r')) {
      setState(() => _error = '保護する文字列は1〜$kPassMaxSecretChars文字・改行なしです');
      return;
    }
    if (_useIme && !_value.setText(value)) {
      setState(() => _error = '保護する文字列が上限を超えています');
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await ref.read(passChannelProvider).secretUpsert(PassSecretInput(
            id: widget.existing?.id,
            title: _title.text.trim(),
            value: value,
            username: _user.text.trim(),
            url: _url.text.trim(),
            notes: _notes.text,
            tags: _tags.text.split(RegExp(r'\s+')).where((t) => t.isNotEmpty).toList(),
          ));
      if (!mounted) return;
      _value.clear();
      _imeValue.clear();
      if (ModalRoute.of(context)?.isCurrent ?? false) {
        Navigator.of(context).pop(true);
      }
    } catch (e) {
      if (mounted) setState(() => _error = passErrorMessage(e));
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final chars = _useIme ? _imeValue.text.runes.length : _value.charLength;
    return Padding(
      padding: EdgeInsets.only(bottom: MediaQuery.viewInsetsOf(context).bottom),
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(16, 14, 16, 20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.existing == null ? 'パスワードを追加' : '編集', style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
            const SizedBox(height: 10),
            PassSecureTextField(controller: _title, label: 'タイトル', fieldKey: const ValueKey('pass_edit_title')),
            const SizedBox(height: 8),
            PassSecureTextField(controller: _user, label: 'ユーザー名・ID', showImeHeader: false),
            const SizedBox(height: 8),
            PassSecureTextField(controller: _url, label: 'URL', showImeHeader: false),
            const SizedBox(height: 8),
            PassSecureTextField(controller: _notes, label: 'メモ（文字数制限なし・暗号化）', minLines: 2, maxLines: 6, showImeHeader: false),
            const SizedBox(height: 8),
            PassSecureTextField(controller: _tags, label: 'タグ（空白区切り）', showImeHeader: false),
            const SizedBox(height: 14),
            Row(
              children: [
                const Expanded(
                  child: Text('保護する文字列', style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                ),
                const SizedBox(width: 8),
                Text('$chars/$kPassMaxSecretChars', style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11, color: chars > kPassMaxSecretChars ? DaytoolColors.danger : DaytoolColors.inkMuted)),
              ],
            ),
            const SizedBox(height: 6),
            if (_useIme)
              PassSecureTextField(
                controller: _imeValue,
                hint: '改行なし・100文字以内',
                fieldKey: const ValueKey('pass_edit_value_ime'),
                onChanged: (_) => setState(() {}),
              )
            else ...[
              PassSecretDisplay(buffer: _value, hint: _loadingExisting ? '読み込み中…' : 'PASS キーパッドで入力（端末のキーボードは使いません）', maxChars: kPassMaxSecretChars),
              const SizedBox(height: 8),
              PassSecureKeypad(buffer: _value, maxChars: kPassMaxSecretChars, allowSpace: true),
              Align(
                alignment: Alignment.centerRight,
                child: TextButton(onPressed: _switchToIme, child: const Text('日本語を入力する（システムキーボード）')),
              ),
            ],
            if (_error != null) ...[
              const SizedBox(height: 8),
              PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger),
            ],
            const SizedBox(height: 12),
            FilledButton(
              key: const ValueKey('pass_edit_save'),
              onPressed: _saving || _loadingExisting || chars == 0 ? null : _save,
              child: Text(_saving ? '保存中…' : '暗号化して保存'),
            ),
          ],
        ),
      ),
    );
  }
}

/// Dry run of a TXT / JSON import (idea C): rows over 100 characters are highlighted in
/// red with their length and can be sent to the media vault as an encrypted `.txt` in
/// one tap.
class PassImportPreviewScreen extends ConsumerStatefulWidget {
  const PassImportPreviewScreen({super.key, required this.preview, required this.fileName});

  final PassImportPreview preview;
  final String fileName;

  @override
  ConsumerState<PassImportPreviewScreen> createState() => _PassImportPreviewScreenState();
}

class _PassImportPreviewScreenState extends ConsumerState<PassImportPreviewScreen> {
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);
  bool _busy = false;
  bool _overflowSaved = false;
  bool _wiped = false;
  String? _result;
  String? _error;

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
  }

  void _wipe() {
    _wiped = true;
    if (mounted) {
      setState(() {
        _result = null;
        _error = null;
      });
    }
  }

  @override
  void dispose() {
    _ctrl.unregisterWiper(_wipe);
    super.dispose();
  }

  Future<void> _importAccepted() async {
    if (_busy || _wiped) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final (imported, skipped) = await ref.read(passChannelProvider).secretsImport([for (final r in widget.preview.accepted) r.toInput()]);
      if (mounted && !_wiped) {
        setState(() => _result = '$imported 件を取り込みました${skipped > 0 ? '（$skipped 件はスキップ）' : ''}');
      }
    } catch (e) {
      if (mounted && !_wiped) setState(() => _error = passErrorMessage(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _saveOverflow() async {
    if (_busy || _overflowSaved || _wiped) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    Uint8List? bytes;
    try {
      final now = DateTime.now();
      final stamp = '${now.year}${now.month.toString().padLeft(2, '0')}${now.day.toString().padLeft(2, '0')}';
      bytes = utf8.encode(widget.preview.tooLongAsText());
      await ref.read(passChannelProvider).mediaAddText('取り込み超過_$stamp.txt', bytes);
      if (mounted && !_wiped) setState(() => _overflowSaved = true);
    } catch (e) {
      if (mounted && !_wiped) showPassSnack(context, passErrorMessage(e));
    } finally {
      bytes?.fillRange(0, bytes.length, 0);
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_wiped) {
      return const PassScaffold(title: '取り込みの確認', body: SizedBox.shrink());
    }
    final p = widget.preview;
    final accepted = p.accepted;
    final tooLong = p.tooLong;
    final invalid = p.invalid;
    return PassScaffold(
      title: '取り込みの確認',
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text('${widget.fileName}（${p.format.toUpperCase()}）', style: const TextStyle(fontSize: 12, color: DaytoolColors.inkSecondary)),
                const SizedBox(height: 6),
                Text(
                  '取り込める ${accepted.length} 件・100文字超過 ${tooLong.length} 件・取り込めない ${invalid.length} 件',
                  key: const ValueKey('pass_import_summary'),
                  style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                ),
                if (_error != null) ...[const SizedBox(height: 8), PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger)],
                if (_result != null) ...[const SizedBox(height: 8), PassBanner(icon: Icons.check_circle_outline, text: _result!, color: DaytoolColors.success)],
              ],
            ),
          ),
          Expanded(
            child: ListView.builder(
              itemCount: p.rows.length,
              itemBuilder: (context, i) {
                final r = p.rows[i];
                final color = switch (r.status) {
                  PassImportRowStatus.ok => DaytoolColors.success,
                  PassImportRowStatus.tooLong => DaytoolColors.danger,
                  PassImportRowStatus.invalid => DaytoolColors.inkMuted,
                };
                return Container(
                  key: ValueKey('pass_import_row_${r.lineNo}'),
                  margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 3),
                  padding: const EdgeInsets.all(8),
                  decoration: BoxDecoration(
                    color: r.status == PassImportRowStatus.tooLong ? DaytoolColors.danger.withValues(alpha: 0.06) : DaytoolColors.surface,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: r.status == PassImportRowStatus.ok ? DaytoolColors.border : color, width: 0.8),
                  ),
                  child: Row(
                    children: [
                      Text('${r.lineNo}', style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11, color: DaytoolColors.inkMuted)),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(r.title, style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600)),
                            Text(
                              r.status == PassImportRowStatus.ok ? '${'•' * r.valueChars.clamp(4, 12)}（${r.valueChars}文字）' : r.reason,
                              style: TextStyle(fontSize: 11.5, color: color),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                );
              },
            ),
          ),
          SafeArea(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (tooLong.isNotEmpty)
                    OutlinedButton.icon(
                      key: const ValueKey('pass_import_overflow_to_media'),
                      onPressed: _busy || _overflowSaved ? null : _saveOverflow,
                      icon: const Icon(Icons.note_add_outlined, size: 16),
                      label: Text(_overflowSaved ? '超過行をメディア格納へ保存しました' : '超過 ${tooLong.length} 行をメディア格納へ保存（暗号化 .txt）'),
                    ),
                  const SizedBox(height: 8),
                  FilledButton(
                    key: const ValueKey('pass_import_accept'),
                    onPressed: _busy || accepted.isEmpty || _result != null ? null : _importAccepted,
                    child: Text('${accepted.length} 件を取り込む'),
                  ),
                  if (_result != null)
                    TextButton(
                      onPressed: () {
                        if (ModalRoute.of(context)?.isCurrent ?? false) {
                          Navigator.of(context).pop(true);
                        }
                      },
                      child: const Text('一覧へ'),
                    ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}
