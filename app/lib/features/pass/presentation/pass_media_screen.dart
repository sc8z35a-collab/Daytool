import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/motion/daytool_motion.dart';
import '../../../core/theme/daytool_theme.dart';
import '../data/pass_channel.dart';
import '../data/pass_models.dart';
import '../state/pass_controller.dart';
import 'pass_backup_screen.dart' show collectPassCapsuleSecrets;
import 'pass_file_browser_screen.dart';
import 'pass_media_viewer_screen.dart';
import 'widgets/pass_secure_image_provider.dart';
import 'widgets/pass_secure_text_field.dart';
import 'widgets/pass_ui.dart';

class _ImportProgress {
  const _ImportProgress({required this.name, required this.done, required this.total, required this.etaMs, required this.index, required this.count});

  final String name;
  final int done;
  final int total;
  final int etaMs;
  final int index;
  final int count;

  double get fraction => total > 0 ? (done / total).clamp(0.0, 1.0) : 0;
}

/// Media vault: encrypted thumbnails, imports with lossless metadata stripping, live
/// progress / estimates / free-space check, unfinished-job banner (resume / discard, TTL),
/// decrypted export to a chosen folder, encrypted `.bpass26` capsule sharing only.
class PassMediaScreen extends ConsumerStatefulWidget {
  const PassMediaScreen({super.key});

  @override
  ConsumerState<PassMediaScreen> createState() => _PassMediaScreenState();
}

class _PassMediaScreenState extends ConsumerState<PassMediaScreen> {
  List<PassMediaItem> _items = const [];
  List<PassResumeJob> _resume = const [];
  bool _loading = true;
  bool _startingImport = false;
  bool _disposing = false;
  int _reloadSeq = 0;
  int _batchFinishSeq = 0;
  String? _error;
  _ImportProgress? _progress;
  final List<String> _messages = [];
  StreamSubscription<Map<Object?, Object?>>? _events;
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);

  static int _safeInt(Object? v, [int fallback = 0]) =>
      v is num && v.isFinite ? v.toInt() : fallback;

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
    _events = ref.read(passChannelProvider).events.listen(_onEvent, onError: (_) {});
    unawaited(_reload(pruneNotice: true));
    unawaited(ref.read(passChannelProvider).logEvent(PassLogType.mediaAccess, 'メディア格納').catchError((_) {}));
  }

  void _wipe() {
    _reloadSeq++;
    _startingImport = false;
    _items = const [];
    _resume = const [];
    _progress = null;
    _messages.clear();
    if (!_disposing && mounted) setState(() {});
  }

  @override
  void dispose() {
    _disposing = true;
    _ctrl.unregisterWiper(_wipe);
    _events?.cancel();
    super.dispose();
  }

  void _onEvent(Map<Object?, Object?> e) {
    if (!mounted) return;
    switch (e['type']) {
      case 'jobStarted':
      case 'progress':
        setState(() => _progress = _ImportProgress(
              name: '${e['name'] ?? ''}',
              done: _safeInt(e['doneBytes']).clamp(0, 1 << 62),
              total: _safeInt(e['totalBytes']).clamp(0, 1 << 62),
              etaMs: _safeInt(e['etaMs']).clamp(0, 1 << 62),
              index: _safeInt(e['index']).clamp(0, 1 << 30),
              count: _safeInt(e['count'], 1).clamp(1, 1 << 30),
            ));
      case 'jobFinished':
        final rawRemoved = e['removed'];
        final removed = rawRemoved is List ? rawRemoved.length : 0;
        _messages.add('${e['name'] ?? ''}: 暗号化しました${removed > 0 ? '（メタデータ $removed 種を除去）' : ''}');
      case 'jobFailed':
        final detail = '${e['message'] ?? e['code'] ?? '取り込みに失敗しました'}';
        _messages.add('${e['name'] ?? ''}: $detail');
      case 'jobInterrupted':
        _messages.add('${e['name'] ?? ''}: 中断しました（暗号化済みの部分だけ保持・再開できます）');
      case 'batchFinished':
        _batchFinishSeq++;
        setState(() => _progress = null);
        if (_messages.isNotEmpty) showPassSnack(context, _messages.join('\n'));
        _messages.clear();
        unawaited(_reload());
      case 'resumePruned':
        final count = _safeInt(e['count']).clamp(0, 1 << 30);
        final bytes = _safeInt(e['bytes']).clamp(0, 1 << 62);
        if (count > 0) {
          showPassSnack(context, '期限切れの未完了ジョブ $count 件（${formatBytes(bytes)}）を削除しました');
        }
    }
  }

  Future<void> _reload({bool pruneNotice = false}) async {
    final seq = ++_reloadSeq;
    final ch = ref.read(passChannelProvider);
    try {
      final items = await ch.mediaList();
      final resume = await ch.resumeList();
      if (!mounted || seq != _reloadSeq) return;
      final sorted = List<PassMediaItem>.of(items)..sort((a, b) => b.createdAtMs.compareTo(a.createdAtMs));
      setState(() {
        _items = sorted;
        _resume = resume.jobs;
        _loading = false;
        _error = null;
      });
    } catch (e) {
      if (mounted && seq == _reloadSeq) {
        setState(() {
          _loading = false;
          _error = passErrorMessage(e);
        });
      }
    }
  }

  Future<void> _import() async {
    if (_startingImport || _progress != null) return;
    setState(() => _startingImport = true);
    try {
      final paths = await Navigator.of(context).push<List<String>>(
        DaytoolPageRoute(builder: (_) => const PassFileBrowserScreen(mode: PassBrowseMode.pickFiles, kinds: {'jpeg', 'png', 'mp4', 'mov', 'text'})),
      );
      if (paths == null || paths.isEmpty || !mounted) return;
      final ch = ref.read(passChannelProvider);
      final est = await ch.importEstimate(paths);
      final settings = await ch.settingsGet();
      if (!mounted) return;
      final strip = await showDialog<bool>(
        context: context,
        builder: (dlg) => _ImportConfirmDialog(estimate: est, count: paths.length, settings: settings),
      );
      if (strip == null || !mounted) return;
      final batchSeqBefore = _batchFinishSeq;
      await ch.importStart(paths, strip: strip);
      if (!mounted) return;
      if (_progress == null && _batchFinishSeq == batchSeqBefore) {
        setState(() => _progress = _ImportProgress(name: '', done: 0, total: est.totalBytes, etaMs: est.etaMs, index: 0, count: paths.length));
      }
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    } finally {
      if (mounted) setState(() => _startingImport = false);
    }
  }

  Future<void> _resumeJob(PassResumeJob job) async {
    if (_startingImport || _progress != null) return;
    setState(() => _startingImport = true);
    try {
      final batchSeqBefore = _batchFinishSeq;
      await ref.read(passChannelProvider).resumeJob(job.itemId);
      if (!mounted) return;
      if (_progress == null && _batchFinishSeq == batchSeqBefore) {
        setState(() => _progress = _ImportProgress(name: job.name, done: job.doneBytes, total: job.sourceSize, etaMs: 0, index: 0, count: 1));
      }
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
      if (mounted) await _reload();
    } finally {
      if (mounted) setState(() => _startingImport = false);
    }
  }

  Future<void> _discardJob(PassResumeJob job) async {
    if (_startingImport || _progress != null) return;
    setState(() => _startingImport = true);
    try {
      await ref.read(passChannelProvider).discardJob(job.itemId);
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    } finally {
      if (mounted) setState(() => _startingImport = false);
      if (mounted) await _reload();
    }
  }

  Future<void> _newNote() async {
    final n = await showDialog<String>(
      context: context,
      builder: (_) => const _PassNameInputDialog(
        title: '新しいメモ',
        label: 'ファイル名（.txt / .md）',
        initialText: 'メモ.md',
        confirmLabel: '作成',
      ),
    );
    if (n == null || n.isEmpty || !mounted) return;
    final lower = n.toLowerCase();
    final fileName = lower.endsWith('.txt') || lower.endsWith('.md') || lower.endsWith('.markdown') ? n : '$n.md';
    try {
      await ref.read(passChannelProvider).mediaAddText(fileName, Uint8List(0));
      if (mounted) await _reload();
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    }
  }

  Future<void> _itemMenu(PassMediaItem item) async {
    final action = await showModalBottomSheet<String>(
      context: context,
      builder: (sheet) => SafeArea(
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              ListTile(title: Text(item.name, maxLines: 1, overflow: TextOverflow.ellipsis), subtitle: Text('${formatBytes(item.size)}${item.stripped ? '・メタデータ除去済み' : ''}')),
              const Divider(),
              ListTile(leading: const Icon(Icons.download_outlined), title: const Text('書き出し（復号してフォルダへ保存）'), onTap: () => Navigator.of(sheet).pop('export')),
              ListTile(leading: const Icon(Icons.enhanced_encryption_outlined), title: const Text('暗号化カプセルで共有（.bpass26）'), onTap: () => Navigator.of(sheet).pop('share')),
              ListTile(leading: const Icon(Icons.drive_file_rename_outline), title: const Text('名前を変更'), onTap: () => Navigator.of(sheet).pop('rename')),
              ListTile(leading: const Icon(Icons.delete_outline, color: DaytoolColors.danger), title: const Text('削除'), onTap: () => Navigator.of(sheet).pop('delete')),
            ],
          ),
        ),
      ),
    );
    if (!mounted || action == null) return;
    final ch = ref.read(passChannelProvider);
    try {
      switch (action) {
        case 'export':
          final ok = await showPassConfirm(
            context,
            title: '復号して書き出しますか？',
            body: '書き出したファイルは暗号化されていない状態で端末のストレージに保存され、PASS の管理外になります（同じ名前があれば番号付きの新しいファイルにします）。',
            confirm: 'フォルダを選ぶ',
          );
          if (!ok || !mounted) return;
          final dir = await Navigator.of(context).push<String>(DaytoolPageRoute(builder: (_) => const PassFileBrowserScreen(mode: PassBrowseMode.pickFolder)));
          if (dir == null || !mounted) return;
          final path = await ch.mediaExport(item.id, dir);
          if (mounted) showPassSnack(context, '書き出しました: $path');
        case 'share':
          if (!mounted) return;
          await sharePassCapsule(context, ref, [item.id]);
        case 'rename':
          final name = await showDialog<String>(
            context: context,
            builder: (_) => _PassNameInputDialog(
              title: '名前を変更',
              label: '名前',
              initialText: item.name,
              confirmLabel: '変更',
            ),
          );
          if (name != null && name.isNotEmpty && mounted) {
            await ch.mediaRename(item.id, name);
          }
        case 'delete':
          if (!mounted) return;
          final ok = await showPassConfirm(context, title: '「${item.name}」を削除しますか？', body: '金庫から削除すると元に戻せません。', confirm: '削除', danger: true);
          if (ok && mounted) await ch.mediaDelete(item.id);
      }
      if (mounted) await _reload();
    } catch (e) {
      if (mounted) showPassSnack(context, passErrorMessage(e));
    }
  }

  @override
  Widget build(BuildContext context) {
    final progress = _progress;
    return PassScaffold(
      title: 'メディア格納',
      actions: [
        IconButton(tooltip: 'メモを作成', icon: const Icon(Icons.note_add_outlined, size: 20), onPressed: _newNote),
        IconButton(
          key: const ValueKey('pass_media_import'),
          tooltip: '取り込む',
          icon: const Icon(Icons.add_photo_alternate_outlined, size: 20),
          onPressed: progress == null && !_startingImport ? _import : null,
        ),
      ],
      body: Column(
        children: [
          if (_resume.isNotEmpty)
            ConstrainedBox(
              constraints: const BoxConstraints(maxHeight: 220),
              child: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    for (final job in _resume)
                      _ResumeBanner(
                        job: job,
                        busy: progress != null || _startingImport,
                        onResume: () => _resumeJob(job),
                        onDiscard: () => _discardJob(job),
                      ),
                  ],
                ),
              ),
            ),
          if (progress != null)
            _ProgressPanel(
              progress: progress,
              onCancel: () => unawaited(ref.read(passChannelProvider).importCancel().catchError((_) {})),
            ),
          if (_error != null) Padding(padding: const EdgeInsets.all(12), child: PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger)),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink))
                : _items.isEmpty
                    ? const Center(
                        child: Padding(
                          padding: EdgeInsets.all(16),
                          child: Text('写真・動画・メモを取り込むと、ここに暗号化して保存されます', textAlign: TextAlign.center, style: TextStyle(fontSize: 12.5, color: DaytoolColors.inkMuted)),
                        ),
                      )
                    : LayoutBuilder(
                        builder: (context, c) {
                          final cols = (c.maxWidth / 120).floor().clamp(2, 6);
                          final dpr = MediaQuery.devicePixelRatioOf(context);
                          final cell = c.maxWidth / cols;
                          final thumbPx = (cell * dpr).round();
                          return GridView.builder(
                            padding: const EdgeInsets.all(8),
                            gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(crossAxisCount: cols, mainAxisSpacing: 6, crossAxisSpacing: 6, childAspectRatio: 0.82),
                            itemCount: _items.length,
                            itemBuilder: (context, i) {
                              final item = _items[i];
                              return InkWell(
                                key: ValueKey('pass_media_${item.id}'),
                                onTap: () async {
                                  await Navigator.of(context).push(DaytoolPageRoute<void>(builder: (_) => PassMediaViewerScreen(item: item, siblings: _items)));
                                  if (mounted) await _reload();
                                },
                                onLongPress: () => _itemMenu(item),
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.stretch,
                                  children: [
                                    Expanded(
                                      child: ClipRRect(
                                        borderRadius: BorderRadius.circular(8),
                                        child: item.hasThumb
                                            ? PassSecureImage(
                                                key: ValueKey('pass_thumb_${item.id}'),
                                                load: () => ref.read(passChannelProvider).mediaThumb(item.id),
                                                targetWidth: thumbPx > 0 ? thumbPx : null,
                                              )
                                            : Container(
                                                color: DaytoolColors.surfaceElevated,
                                                child: Icon(
                                                  item.isVideo ? Icons.movie_outlined : (item.isText ? Icons.description_outlined : Icons.image_outlined),
                                                  color: DaytoolColors.inkSecondary,
                                                ),
                                              ),
                                      ),
                                    ),
                                    const SizedBox(height: 4),
                                    Text(item.name, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 11)),
                                    Text(
                                      '${item.isVideo ? '動画' : item.isText ? 'テキスト' : '画像'}・${formatBytes(item.size)}',
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(fontSize: 10, color: DaytoolColors.inkMuted),
                                    ),
                                  ],
                                ),
                              );
                            },
                          );
                        },
                      ),
          ),
        ],
      ),
    );
  }
}

class _PassNameInputDialog extends ConsumerStatefulWidget {
  const _PassNameInputDialog({
    required this.title,
    required this.label,
    required this.initialText,
    required this.confirmLabel,
  });

  final String title;
  final String label;
  final String initialText;
  final String confirmLabel;

  @override
  ConsumerState<_PassNameInputDialog> createState() => _PassNameInputDialogState();
}

class _PassNameInputDialogState extends ConsumerState<_PassNameInputDialog> {
  late final TextEditingController _ctrl = TextEditingController(text: widget.initialText);
  late final PassController _passCtrl = ref.read(passControllerProvider.notifier);

  @override
  void initState() {
    super.initState();
    _passCtrl.registerWiper(_ctrl.clear);
  }

  @override
  void dispose() {
    _passCtrl.unregisterWiper(_ctrl.clear);
    _ctrl.clear();
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      scrollable: true,
      title: Text(widget.title, style: const TextStyle(fontSize: 15)),
      content: PassSecureTextField(controller: _ctrl, label: widget.label),
      actions: [
        TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('キャンセル')),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(_ctrl.text.trim()),
          child: Text(widget.confirmLabel),
        ),
      ],
    );
  }
}

class _ImportConfirmDialog extends StatefulWidget {
  const _ImportConfirmDialog({required this.estimate, required this.count, required this.settings});

  final PassImportEstimate estimate;
  final int count;
  final PassVaultSettings settings;

  @override
  State<_ImportConfirmDialog> createState() => _ImportConfirmDialogState();
}

class _ImportConfirmDialogState extends State<_ImportConfirmDialog> {
  late bool _strip = widget.settings.stripJpeg || widget.settings.stripPng || widget.settings.stripVideo;

  @override
  Widget build(BuildContext context) {
    final e = widget.estimate;
    return AlertDialog(
      scrollable: true,
      title: const Text('暗号化して取り込む', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600)),
      content: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('${widget.count} ファイル・${formatBytes(e.totalBytes)}', style: const TextStyle(fontSize: 13)),
          Text('推定時間: 約${formatDuration(e.etaMs)}', key: const ValueKey('pass_import_eta'), style: const TextStyle(fontSize: 12.5)),
          Text('空き容量: ${formatBytes(e.freeBytes)}（必要: ${formatBytes(e.requiredBytes)}）', style: const TextStyle(fontSize: 12, color: DaytoolColors.inkSecondary)),
          if (!e.enoughSpace) ...[
            const SizedBox(height: 8),
            const PassBanner(icon: Icons.storage_outlined, color: DaytoolColors.danger, text: '空き容量が足りません（取り込むサイズ + 512 MiB が必要です）'),
          ],
          const SizedBox(height: 8),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            value: _strip,
            onChanged: (v) => setState(() => _strip = v),
            title: const Text('位置情報などのメタデータを除去', style: TextStyle(fontSize: 13)),
            subtitle: const Text('EXIF・GPS・機種名・XMP・コメントを画質そのままで除去（元のファイルは変更しません）', style: TextStyle(fontSize: 11)),
          ),
          const Text(
            '処理中は画面が消えないようにします。着信や画面を離れたときは即座にロックし、暗号化が終わった部分だけを残して後から再開できます。',
            style: TextStyle(fontSize: 11, height: 1.5, color: DaytoolColors.inkMuted),
          ),
        ],
      ),
      actions: [
        TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('キャンセル')),
        FilledButton(onPressed: e.enoughSpace ? () => Navigator.of(context).pop(_strip) : null, child: const Text('開始')),
      ],
    );
  }
}

class _ProgressPanel extends StatelessWidget {
  const _ProgressPanel({required this.progress, required this.onCancel});

  final _ImportProgress progress;
  final VoidCallback onCancel;

  @override
  Widget build(BuildContext context) {
    return Container(
      key: const ValueKey('pass_import_progress'),
      margin: const EdgeInsets.fromLTRB(12, 8, 12, 0),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(color: DaytoolColors.surface, borderRadius: BorderRadius.circular(10), border: Border.all(color: DaytoolColors.border)),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            '暗号化中 ${progress.index + 1}/${progress.count} ${progress.name}',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 6),
          LinearProgressIndicator(value: progress.fraction, minHeight: 4, color: DaytoolColors.ink, backgroundColor: DaytoolColors.border),
          const SizedBox(height: 4),
          Wrap(
            spacing: 8,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            alignment: WrapAlignment.spaceBetween,
            children: [
              Text('${formatBytes(progress.done)} / ${formatBytes(progress.total)}', style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11)),
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (progress.etaMs > 0)
                    Text('残り約${formatDuration(progress.etaMs)}', style: const TextStyle(fontSize: 11)),
                  TextButton(onPressed: onCancel, child: const Text('中止')),
                ],
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _ResumeBanner extends StatelessWidget {
  const _ResumeBanner({
    required this.job,
    required this.busy,
    required this.onResume,
    required this.onDiscard,
  });

  final PassResumeJob job;
  final bool busy;
  final VoidCallback onResume;
  final VoidCallback onDiscard;

  @override
  Widget build(BuildContext context) {
    final expires = job.expiresAtMs > 0 && job.expiresAtMs <= 8640000000000000
        ? DateTime.fromMillisecondsSinceEpoch(job.expiresAtMs)
        : null;
    return Container(
      key: ValueKey('pass_resume_${job.itemId}'),
      margin: const EdgeInsets.fromLTRB(12, 8, 12, 0),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: DaytoolColors.warning, width: 0.8),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text('未完了のジョブ: ${job.name}', maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600)),
          const SizedBox(height: 2),
          Text(
            '${(job.progress * 100).toStringAsFixed(0)}% 完了・保持中 ${formatBytes(job.partialBytes)}'
            '${expires != null ? '・${expires.month}/${expires.day} ${expires.hour.toString().padLeft(2, '0')}:${expires.minute.toString().padLeft(2, '0')} に自動削除' : '・手動で削除'}',
            style: const TextStyle(fontSize: 11, color: DaytoolColors.inkSecondary),
          ),
          const SizedBox(height: 4),
          Wrap(
            alignment: WrapAlignment.end,
            spacing: 8,
            runSpacing: 4,
            children: [
              TextButton(
                onPressed: busy ? null : onDiscard,
                child: const Text('今すぐ破棄'),
              ),
              FilledButton(
                onPressed: busy ? null : onResume,
                child: const Text('再開'),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

/// Builds an encrypted `.bpass26` capsule of [mediaIds] and opens the share sheet. The
/// recipient needs both the master password and the capsule passphrase (own-device
/// transfer): plaintext is never shared.
Future<void> sharePassCapsule(BuildContext context, WidgetRef ref, List<String> mediaIds) async {
  final ok = await showPassConfirm(
    context,
    title: '暗号化カプセルで共有',
    body: '選んだアイテムを、マスターパスワードと共有用パスフレーズの両方がないと開けない .bpass26 ファイルにして共有します。'
        '自分の別の端末へ移すための機能です。共有画面が開くと PASS はロックされます。',
    confirm: '次へ',
  );
  if (!ok || !context.mounted) return;
  final secrets = await collectPassCapsuleSecrets(context, passphraseLabel: '共有用パスフレーズ');
  if (secrets == null) return;
  try {
    if (!context.mounted) return;
    await runWithPassProgress(context, '暗号化カプセルを作成中…', () => ref.read(passChannelProvider).shareCapsule(
          mediaIds: mediaIds,
          masterPassword: secrets.master,
          passphrase: secrets.passphrase,
          masterPasswordConfirm: secrets.masterConfirm,
          passphraseConfirm: secrets.passphraseConfirm,
        ));
  } catch (e) {
    if (context.mounted) showPassSnack(context, passErrorMessage(e));
  } finally {
    secrets.wipe();
  }
}
