import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/theme/daytool_theme.dart';
import '../data/pass_channel.dart';
import '../data/pass_models.dart';
import '../state/pass_controller.dart';
import 'widgets/pass_ui.dart';

enum PassBrowseMode { pickFiles, pickFile, pickFolder }

/// PASS's own read-only file browser (no SAF picker: no pause → no lock, no "recent
/// files" history). Lists the mounted volumes (internal storage, SD card, USB OTG), never
/// deletes, moves or renames. Returns `List<String>` (pickFiles) or `String`.
class PassFileBrowserScreen extends ConsumerStatefulWidget {
  const PassFileBrowserScreen({super.key, required this.mode, this.kinds, this.title});

  final PassBrowseMode mode;
  final Set<String>? kinds;
  final String? title;

  @override
  ConsumerState<PassFileBrowserScreen> createState() => _PassFileBrowserScreenState();
}

class _PassFileBrowserScreenState extends ConsumerState<PassFileBrowserScreen> {
  PassVolumes? _volumes;
  PassDirListing? _listing;
  final Set<String> _selected = {};
  String? _error;
  bool _loading = true;
  bool _disposing = false;
  int _openSeq = 0;
  late final PassController _ctrl = ref.read(passControllerProvider.notifier);

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
    unawaited(_loadVolumes());
  }

  void _wipe() {
    _openSeq++;
    _volumes = null;
    _listing = null;
    _selected.clear();
    if (!_disposing && mounted) setState(() {});
  }

  @override
  void dispose() {
    _disposing = true;
    _ctrl.unregisterWiper(_wipe);
    super.dispose();
  }

  Future<void> _loadVolumes() async {
    final seq = ++_openSeq;
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final v = await ref.read(passChannelProvider).browserVolumes();
      if (!mounted || seq != _openSeq) return;
      setState(() {
        _volumes = v;
        _loading = false;
      });
    } catch (e) {
      if (!mounted || seq != _openSeq) return;
      setState(() {
        _error = passErrorMessage(e);
        _loading = false;
      });
    }
  }

  Future<void> _open(String path) async {
    final seq = ++_openSeq;
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final l = await ref.read(passChannelProvider).browserList(path, kinds: widget.mode == PassBrowseMode.pickFolder ? {'none'} : widget.kinds);
      if (!mounted || seq != _openSeq) return;
      setState(() {
        _listing = l;
        _loading = false;
      });
    } catch (e) {
      if (!mounted || seq != _openSeq) return;
      setState(() {
        _error = passErrorMessage(e);
        _loading = false;
      });
    }
  }

  IconData _iconFor(String kind) => switch (kind) {
        'dir' => Icons.folder_outlined,
        'jpeg' || 'png' => Icons.image_outlined,
        'mp4' || 'mov' => Icons.movie_outlined,
        'text' => Icons.description_outlined,
        'json' => Icons.data_object_rounded,
        'capsule' => Icons.enhanced_encryption_outlined,
        _ => Icons.insert_drive_file_outlined,
      };

  @override
  Widget build(BuildContext context) {
    final title = widget.title ??
        switch (widget.mode) {
          PassBrowseMode.pickFiles => '取り込むファイルを選択',
          PassBrowseMode.pickFile => 'ファイルを選択',
          PassBrowseMode.pickFolder => '保存先フォルダを選択',
        };
    final listing = _listing;
    Widget? bottom;
    if (widget.mode == PassBrowseMode.pickFiles && _selected.isNotEmpty) {
      bottom = SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(12),
          child: FilledButton(
            key: const ValueKey('pass_browser_confirm'),
            onPressed: () {
              if (ModalRoute.of(context)?.isCurrent ?? false) {
                Navigator.of(context).pop(_selected.toList());
              }
            },
            child: Text('${_selected.length} 件を取り込む'),
          ),
        ),
      );
    } else if (widget.mode == PassBrowseMode.pickFolder && listing != null) {
      bottom = SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(12),
          child: FilledButton(
            key: const ValueKey('pass_browser_confirm'),
            onPressed: () {
              if (ModalRoute.of(context)?.isCurrent ?? false) {
                Navigator.of(context).pop(listing.path);
              }
            },
            child: const Text('このフォルダに保存'),
          ),
        ),
      );
    }
    return PassScaffold(
      title: title,
      bottom: bottom,
      body: _loading
          ? const Center(child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink))
          : _content(),
    );
  }

  Widget _content() {
    final volumes = _volumes;
    if (_error != null && volumes == null) {
      return ListView(
        padding: const EdgeInsets.all(16),
        children: [
          PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger),
          const SizedBox(height: 12),
          OutlinedButton(onPressed: _loadVolumes, child: const Text('再試行')),
        ],
      );
    }
    if (volumes != null && !volumes.allFilesAccess) {
      return ListView(
        padding: const EdgeInsets.all(16),
        children: [
          const Text(
            'PASS は独自のファイル画面で取り込み・書き出しをします（外部のファイル選択画面を使わないため、選択中にロックされず、'
            '「最近使ったファイル」にも残りません）。そのために Android の「すべてのファイルへのアクセス」の許可が必要です。',
            style: TextStyle(fontSize: 12.5, height: 1.6),
          ),
          const SizedBox(height: 10),
          const PassBanner(
            icon: Icons.info_outline,
            text: '設定画面を開くと PASS はロックされます。許可したあと、もう一度ロックを解除してください。',
          ),
          const SizedBox(height: 14),
          FilledButton(
            onPressed: () async {
              try {
                final opened = await ref.read(passChannelProvider).browserRequestAccess();
                if (!opened && mounted) {
                  showPassSnack(context, '設定画面を開けませんでした');
                }
              } catch (e) {
                if (mounted) showPassSnack(context, passErrorMessage(e));
              }
            },
            child: const Text('設定で許可する'),
          ),
        ],
      );
    }
    final listing = _listing;
    if (listing == null) {
      final vols = volumes?.volumes ?? const <PassVolume>[];
      if (vols.isEmpty) {
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            const Padding(
              padding: EdgeInsets.all(16),
              child: Text('利用できるストレージがありません', textAlign: TextAlign.center, style: TextStyle(fontSize: 12.5, color: DaytoolColors.inkMuted)),
            ),
            OutlinedButton(onPressed: _loadVolumes, child: const Text('再読み込み')),
          ],
        );
      }
      return ListView(
        padding: const EdgeInsets.all(12),
        children: [
          if (_error != null) ...[
            PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger),
            const SizedBox(height: 8),
          ],
          for (final v in vols)
            ListTile(
              leading: Icon(v.removable ? Icons.sd_storage_outlined : Icons.smartphone_outlined),
              title: Text(v.label),
              subtitle: Text(v.path, style: const TextStyle(fontSize: 11)),
              onTap: () => unawaited(_open(v.path)),
            ),
        ],
      );
    }
    final itemCount = 1 + (listing.entries.isEmpty ? 1 : listing.entries.length);
    return Column(
      children: [
        Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
          color: DaytoolColors.surface,
          child: Text(listing.path, maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 11, color: DaytoolColors.inkSecondary)),
        ),
        if (_error != null) Padding(padding: const EdgeInsets.all(8), child: PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger)),
        Expanded(
          child: ListView.builder(
            itemCount: itemCount,
            itemBuilder: (context, index) {
              if (index == 0) {
                return ListTile(
                  dense: true,
                  leading: const Icon(Icons.arrow_upward_rounded, size: 18),
                  title: Text(listing.parent.isEmpty ? 'ストレージ一覧' : '上のフォルダ'),
                  onTap: () {
                    if (listing.parent.isEmpty) {
                      _openSeq++;
                      setState(() {
                        _listing = null;
                        _error = null;
                      });
                    } else {
                      unawaited(_open(listing.parent));
                    }
                  },
                );
              }
              if (listing.entries.isEmpty) {
                return const Padding(
                  padding: EdgeInsets.all(24),
                  child: Text('表示できる項目がありません', textAlign: TextAlign.center, style: TextStyle(fontSize: 12, color: DaytoolColors.inkMuted)),
                );
              }
              final e = listing.entries[index - 1];
              return ListTile(
                dense: true,
                leading: Icon(_iconFor(e.kind), size: 20),
                title: Text(e.name, maxLines: 1, overflow: TextOverflow.ellipsis),
                subtitle: e.isDir ? null : Text(formatBytes(e.size), style: const TextStyle(fontSize: 11)),
                trailing: widget.mode == PassBrowseMode.pickFiles && !e.isDir
                    ? Checkbox(
                        value: _selected.contains(e.path),
                        onChanged: (v) => setState(() => v == true ? _selected.add(e.path) : _selected.remove(e.path)),
                      )
                    : null,
                onTap: () {
                  if (e.isDir) {
                    unawaited(_open(e.path));
                  } else if (widget.mode == PassBrowseMode.pickFile) {
                    if (ModalRoute.of(context)?.isCurrent ?? false) {
                      Navigator.of(context).pop(e.path);
                    }
                  } else if (widget.mode == PassBrowseMode.pickFiles) {
                    setState(() => _selected.contains(e.path) ? _selected.remove(e.path) : _selected.add(e.path));
                  }
                },
              );
            },
          ),
        ),
      ],
    );
  }
}
