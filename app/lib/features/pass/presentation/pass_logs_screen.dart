import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/motion/daytool_motion.dart';
import '../../../core/theme/daytool_theme.dart';
import '../data/pass_channel.dart';
import '../data/pass_models.dart';
import '../state/pass_controller.dart';
import 'widgets/pass_secure_text_field.dart';
import 'widgets/pass_ui.dart';

String passFormatTime(int ms) {
  if (ms <= 0 || ms > 8640000000000000) return '—';
  final t = DateTime.fromMillisecondsSinceEpoch(ms);
  String two(int v) => v.toString().padLeft(2, '0');
  return '${t.year}/${two(t.month)}/${two(t.day)} ${two(t.hour)}:${two(t.minute)}:${two(t.second)}';
}

/// Engraved log viewer (read-only: no delete, no edit, no export — the log leaves the
/// device only inside an encrypted backup). Newest first, filter by type, search.
/// A quick chain check runs on open, then the full check (every signature, every Merkle
/// checkpoint) continues in the background.
class PassLogsScreen extends ConsumerStatefulWidget {
  const PassLogsScreen({super.key, this.archive});

  /// When set, shows the log imported from a restored backup (kept separately).
  final PassArchive? archive;

  @override
  ConsumerState<PassLogsScreen> createState() => _PassLogsScreenState();
}

class _PassLogsScreenState extends ConsumerState<PassLogsScreen> {
  static const _page = 100;

  final _query = TextEditingController();
  final Set<PassLogType> _types = {};
  final List<PassLogEntry> _entries = [];
  int _total = 0;
  bool _loading = true;
  bool _loadingMore = false;
  bool _noMore = false;
  bool _disposing = false;
  int _querySeq = 0;
  int _verifySeq = 0;
  int _archivesSeq = 0;
  String? _error;
  String? _loadMoreError;
  Timer? _debounce;

  PassLogVerify? _quick;
  PassLogVerify? _full;
  bool _fullRunning = false;
  String? _verifyError;

  List<PassArchive>? _archives;
  bool _archivesLoading = false;
  String? _archivesError;
  bool _showArchives = false;

  late final PassController _ctrl = ref.read(passControllerProvider.notifier);

  bool get _isArchive => widget.archive != null;

  @override
  void initState() {
    super.initState();
    _ctrl.registerWiper(_wipe);
    unawaited(_reload());
    unawaited(_verify());
  }

  void _wipe() {
    _querySeq++;
    _verifySeq++;
    _archivesSeq++;
    _debounce?.cancel();
    _query.clear();
    _entries.clear();
    _total = 0;
    _loading = false;
    _loadingMore = false;
    _noMore = false;
    _error = null;
    _loadMoreError = null;
    _archives = null;
    _quick = null;
    _full = null;
    _fullRunning = false;
    _verifyError = null;
    _archivesLoading = false;
    _archivesError = null;
    if (!_disposing && mounted) setState(() {});
  }

  @override
  void dispose() {
    _disposing = true;
    _querySeq++;
    _verifySeq++;
    _archivesSeq++;
    _ctrl.unregisterWiper(_wipe);
    _debounce?.cancel();
    _query.dispose();
    super.dispose();
  }

  Future<void> _reload() async {
    final seq = ++_querySeq;
    setState(() {
      _loading = true;
      _loadingMore = false;
      _noMore = false;
      _error = null;
      _loadMoreError = null;
    });
    try {
      final page = await ref.read(passChannelProvider).logsList(
            limit: _page,
            query: _query.text,
            types: _types.toList(),
            archiveId: widget.archive?.id,
          );
      if (!mounted || seq != _querySeq) return;
      setState(() {
        _entries
          ..clear()
          ..addAll(page.entries);
        _total = page.total;
        _noMore = page.entries.isEmpty || _entries.length >= page.total;
        _loading = false;
      });
    } catch (e) {
      if (mounted && seq == _querySeq) {
        setState(() {
          _error = passErrorMessage(e);
          _loading = false;
        });
      }
    }
  }

  Future<void> _loadMore({bool manualRetry = false}) async {
    if (_loading || _loadingMore || _noMore || _entries.length >= _total) return;
    if (!manualRetry && _loadMoreError != null) return;
    final seq = _querySeq;
    setState(() {
      _loadingMore = true;
      _loadMoreError = null;
    });
    try {
      final page = await ref.read(passChannelProvider).logsList(
            offset: _entries.length,
            limit: _page,
            query: _query.text,
            types: _types.toList(),
            archiveId: widget.archive?.id,
          );
      if (mounted && seq == _querySeq) {
        setState(() {
          _total = page.total;
          if (page.entries.isEmpty) {
            _noMore = true;
          } else {
            _entries.addAll(page.entries);
            if (_entries.length >= page.total) _noMore = true;
          }
        });
      }
    } catch (e) {
      if (mounted && seq == _querySeq) {
        final msg = passErrorMessage(e);
        setState(() => _loadMoreError = msg);
        showPassSnack(context, msg);
      }
    } finally {
      if (mounted && seq == _querySeq) setState(() => _loadingMore = false);
    }
  }

  Future<void> _verify() async {
    final seq = ++_verifySeq;
    final ch = ref.read(passChannelProvider);
    setState(() {
      _verifyError = null;
      _fullRunning = true;
    });
    try {
      if (_isArchive) {
        final r = await ch.archiveVerify(widget.archive!.id);
        if (mounted && seq == _verifySeq) setState(() => _full = r);
      } else {
        final quick = await ch.logsVerify();
        if (!mounted || seq != _verifySeq) return;
        setState(() => _quick = quick);
        final full = await ch.logsVerify(full: true);
        if (mounted && seq == _verifySeq) setState(() => _full = full);
      }
    } catch (e) {
      if (mounted && seq == _verifySeq) setState(() => _verifyError = passErrorMessage(e));
    } finally {
      if (mounted && seq == _verifySeq) setState(() => _fullRunning = false);
    }
  }

  Future<void> _loadArchives() async {
    if (_archivesLoading) return;
    final seq = ++_archivesSeq;
    setState(() {
      _archivesLoading = true;
      _archivesError = null;
    });
    try {
      final a = await ref.read(passChannelProvider).archivesList();
      if (mounted && seq == _archivesSeq) {
        setState(() {
          _archives = a;
          _archivesLoading = false;
        });
      }
    } catch (e) {
      if (mounted && seq == _archivesSeq) {
        setState(() {
          _archivesError = passErrorMessage(e);
          _archivesLoading = false;
        });
      }
    }
  }

  void _onQueryChanged(String _) {
    _debounce?.cancel();
    _debounce = Timer(const Duration(milliseconds: 300), () => unawaited(_reload()));
  }

  Widget _verifyBadge() {
    final full = _full;
    final quick = _quick;
    if (_verifyError != null) {
      return PassBanner(key: const ValueKey('pass_log_verify'), icon: Icons.error_outline, text: '検証できません: $_verifyError', color: DaytoolColors.danger);
    }
    final r = full ?? quick;
    if (r == null) {
      return const PassBanner(key: ValueKey('pass_log_verify'), icon: Icons.hourglass_top_rounded, text: '刻印ログを検証中…');
    }
    if (!r.ok) {
      return PassBanner(
        key: const ValueKey('pass_log_verify'),
        icon: Icons.gpp_bad_outlined,
        color: DaytoolColors.danger,
        text: '改ざんの疑い: 連鎖・署名の検証に失敗しました\n${r.breaks.take(5).join('\n')}',
      );
    }
    final scope = full != null
        ? '完全検証済み（全 ${r.entries} 件の ECDSA + ML-DSA-65 署名・Merkle チェックポイント ${r.checkpoints} 個）'
        : '連鎖を確認済み（${r.entries} 件）';
    return PassBanner(
      key: const ValueKey('pass_log_verify'),
      icon: Icons.verified_outlined,
      color: DaytoolColors.success,
      text: scope,
      trailing: _fullRunning
          ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 1.6, color: DaytoolColors.inkMuted))
          : null,
    );
  }

  void _showEntry(PassLogEntry e) {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (sheet) => SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(18, 16, 18, 18),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('#${e.seqNo}  ${e.type.labelJa}', style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
              const SizedBox(height: 10),
              _kv('結果', e.result),
              _kv('対象', e.vaultName),
              _kv('アイテム', e.itemId),
              _kv('時刻（端末の時計）', passFormatTime(e.wallTimeMs)),
              _kv('単調時計', '${e.monotonicMs} ms（起動 ${e.bootCount} 回目）'),
              const SizedBox(height: 10),
              const Text(
                '端末の時計は変更できるため、順序の証明には連番・単調時計・前のエントリの SHA-512 ハッシュを使います。'
                'このログは削除・編集・書き出しできません。',
                style: TextStyle(fontSize: 11, height: 1.5, color: DaytoolColors.inkMuted),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _kv(String k, String v) => Padding(
        padding: const EdgeInsets.only(bottom: 6),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SizedBox(width: 120, child: Text(k, style: const TextStyle(fontSize: 12, color: DaytoolColors.inkSecondary))),
            Expanded(child: Text(v, style: const TextStyle(fontSize: 12.5))),
          ],
        ),
      );

  Widget _entryTile(PassLogEntry e) {
    final denied = e.result.startsWith('DENIED') || e.result.startsWith('FAIL');
    final audit = e.type.isAudit;
    final color = audit || denied ? DaytoolColors.danger : DaytoolColors.ink;
    return ListTile(
      key: ValueKey('pass_log_${e.seqNo}'),
      dense: true,
      leading: Icon(
        audit
            ? Icons.gpp_maybe_outlined
            : e.type == PassLogType.authDenied
                ? Icons.block_rounded
                : e.type == PassLogType.mediaAccess
                    ? Icons.perm_media_outlined
                    : Icons.password_rounded,
        size: 20,
        color: color,
      ),
      title: Text(e.result, maxLines: 2, overflow: TextOverflow.ellipsis, style: TextStyle(fontSize: 12.5, color: color)),
      subtitle: Text('${e.type.labelJa} · ${e.vaultName} · ${passFormatTime(e.wallTimeMs)}', style: const TextStyle(fontSize: 11)),
      trailing: Text('#${e.seqNo}', style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11, color: DaytoolColors.inkMuted)),
      onTap: () => _showEntry(e),
    );
  }

  Widget _logList() {
    final hasStatusItem = _loading || _error != null || _entries.isEmpty;
    final hasFooter = !hasStatusItem && (_loadingMore || _loadMoreError != null);
    // Items: 0=verifyBadge, 1=search, 2=filters, then either 1 status item OR countHeader + entries (+ optional footer)
    final itemCount = hasStatusItem ? 4 : 4 + _entries.length + (hasFooter ? 1 : 0);
    return NotificationListener<ScrollNotification>(
      onNotification: (n) {
        if (n.metrics.axis == Axis.vertical && n.metrics.pixels > n.metrics.maxScrollExtent - 300) {
          unawaited(_loadMore());
        }
        return false;
      },
      child: ListView.builder(
        padding: const EdgeInsets.only(bottom: 24),
        itemCount: itemCount,
        itemBuilder: (context, index) {
          if (index == 0) {
            return Padding(padding: const EdgeInsets.fromLTRB(12, 10, 12, 6), child: _verifyBadge());
          }
          if (index == 1) {
            return Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12),
              child: PassSecureTextField(
                controller: _query,
                hint: '結果・対象で検索',
                fieldKey: const ValueKey('pass_log_search'),
                prefixIcon: const Icon(Icons.search_rounded, size: 18),
                showImeHeader: false,
                onChanged: _onQueryChanged,
              ),
            );
          }
          if (index == 2) {
            return SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              child: Row(
                children: [
                  for (final t in PassLogType.values)
                    Padding(
                      padding: const EdgeInsets.only(right: 6),
                      child: FilterChip(
                        key: ValueKey('pass_log_filter_${t.id}'),
                        label: Text(t.labelJa, style: const TextStyle(fontSize: 11.5)),
                        selected: _types.contains(t),
                        onSelected: (v) {
                          _debounce?.cancel();
                          setState(() => v ? _types.add(t) : _types.remove(t));
                          unawaited(_reload());
                        },
                      ),
                    ),
                ],
              ),
            );
          }
          if (hasStatusItem) {
            if (_loading) {
              return const Padding(padding: EdgeInsets.all(24), child: Center(child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink)));
            }
            if (_error != null) {
              return Padding(padding: const EdgeInsets.all(12), child: PassBanner(icon: Icons.error_outline, text: _error!, color: DaytoolColors.danger));
            }
            return const Padding(
              padding: EdgeInsets.all(28),
              child: Text('記録はまだありません', textAlign: TextAlign.center, style: TextStyle(fontSize: 12, color: DaytoolColors.inkMuted)),
            );
          }
          if (index == 3) {
            return Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 2),
              child: Text('$_total 件（新しい順）', style: const TextStyle(fontSize: 11, color: DaytoolColors.inkMuted)),
            );
          }
          final entryIdx = index - 4;
          if (entryIdx < _entries.length) {
            return _entryTile(_entries[entryIdx]);
          }
          if (_loadingMore) {
            return const Padding(padding: EdgeInsets.all(12), child: Center(child: CircularProgressIndicator(strokeWidth: 2)));
          }
          return Padding(
            padding: const EdgeInsets.fromLTRB(12, 8, 12, 12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                PassBanner(icon: Icons.error_outline, text: _loadMoreError ?? '読み込みに失敗しました', color: DaytoolColors.danger),
                const SizedBox(height: 6),
                OutlinedButton(
                  key: const ValueKey('pass_logs_retry_more'),
                  onPressed: () => unawaited(_loadMore(manualRetry: true)),
                  child: const Text('続きを再読み込み'),
                ),
              ],
            ),
          );
        },
      ),
    );
  }

  Widget _archiveList() {
    if (_archivesLoading && _archives == null) {
      return const Center(child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink));
    }
    if (_archivesError != null && _archives == null) {
      return ListView(
        padding: const EdgeInsets.all(16),
        children: [
          PassBanner(icon: Icons.error_outline, text: _archivesError!, color: DaytoolColors.danger),
          const SizedBox(height: 12),
          OutlinedButton(onPressed: _loadArchives, child: const Text('再試行')),
        ],
      );
    }
    final archives = _archives ?? const <PassArchive>[];
    return ListView(
      padding: const EdgeInsets.all(12),
      children: [
        const Text(
          'バックアップから復元したログは、この金庫の連鎖に混ぜずに別のアーカイブとして保管します（元の署名のまま検証できます）。',
          style: TextStyle(fontSize: 12, height: 1.5, color: DaytoolColors.inkSecondary),
        ),
        const SizedBox(height: 8),
        if (archives.isEmpty)
          const Padding(
            padding: EdgeInsets.all(24),
            child: Text('アーカイブはありません', textAlign: TextAlign.center, style: TextStyle(fontSize: 12, color: DaytoolColors.inkMuted)),
          ),
        for (final a in archives)
          ListTile(
            key: ValueKey('pass_archive_${a.id}'),
            leading: Icon(a.verified ? Icons.verified_outlined : Icons.gpp_maybe_outlined, color: a.verified ? DaytoolColors.success : DaytoolColors.danger),
            title: Text(a.label, style: const TextStyle(fontSize: 13)),
            subtitle: Text('${a.entries} 件 · 取り込み ${passFormatTime(a.importedAtMs)}${a.summary.isEmpty ? '' : '\n${a.summary}'}', style: const TextStyle(fontSize: 11)),
            onTap: () => Navigator.of(context).push(DaytoolPageRoute<void>(builder: (_) => PassLogsScreen(archive: a))),
          ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final title = _isArchive ? 'アーカイブ: ${widget.archive!.label}' : '刻印ログ';
    return PassScaffold(
      title: title,
      actions: [
        if (!_isArchive)
          IconButton(
            key: const ValueKey('pass_log_archives'),
            tooltip: _showArchives ? 'この金庫のログ' : '復元したログ（アーカイブ）',
            icon: Icon(_showArchives ? Icons.receipt_long_outlined : Icons.inventory_2_outlined, size: 20),
            onPressed: () {
              setState(() => _showArchives = !_showArchives);
              if (_showArchives && _archives == null && !_archivesLoading) unawaited(_loadArchives());
            },
          ),
        IconButton(
          key: const ValueKey('pass_log_reverify'),
          tooltip: '再検証',
          icon: const Icon(Icons.fact_check_outlined, size: 20),
          onPressed: _fullRunning ? null : () => unawaited(_verify()),
        ),
      ],
      body: _showArchives ? _archiveList() : _logList(),
    );
  }
}
