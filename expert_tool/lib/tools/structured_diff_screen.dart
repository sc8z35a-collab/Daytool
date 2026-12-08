import 'dart:convert';

import 'package:material_ui/material_ui.dart';

import '../core/structured_diff_engine.dart';
import '../theme/expert_theme.dart';

class StructuredDiffScreen extends StatefulWidget {
  const StructuredDiffScreen({super.key});

  @override
  State<StructuredDiffScreen> createState() => _StructuredDiffScreenState();
}

class _StructuredDiffScreenState extends State<StructuredDiffScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 2, vsync: this);

  final _jsonCtrl = TextEditingController(
    text:
        '[\n  {"id": 1, "service": "api", "latencyMs": 14.2, "ok": true},\n  {"id": 2, "service": "worker", "latencyMs": 38.7, "ok": true}\n]',
  );
  final _pathCtrl = TextEditingController(text: r'$[0].service');
  String _jsonOutput = '';
  String? _jsonError;

  final _diffLeftCtrl = TextEditingController(
    text: 'server_port=8080\nmax_workers=4\nlog_level=info\ntimeout_ms=3000',
  );
  final _diffRightCtrl = TextEditingController(
    text: 'server_port=8443\nmax_workers=8\nlog_level=info\ncache_enabled=true\ntimeout_ms=5000',
  );

  @override
  void dispose() {
    _tabs.dispose();
    _jsonCtrl.dispose();
    _pathCtrl.dispose();
    _diffLeftCtrl.dispose();
    _diffRightCtrl.dispose();
    super.dispose();
  }

  void _runJsonOp(String Function() op) {
    try {
      final out = op();
      setState(() {
        _jsonOutput = out;
        _jsonError = null;
      });
    } catch (e) {
      setState(() => _jsonError = e.toString());
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('JSON / CSV 構造化 & テキスト差分'),
        bottom: TabBar(
          controller: _tabs,
          tabs: const [
            Tab(text: 'JSON / CSV / Path'),
            Tab(text: '行単位テキスト Diff'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabs,
        children: [
          _buildJsonTab(context),
          _buildDiffTab(context),
        ],
      ),
    );
  }

  Widget _buildJsonTab(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: 'JSON / CSV 入力',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _jsonCtrl,
                maxLines: 7,
                style: ExpertTheme.mono.copyWith(fontSize: 12),
                decoration: const InputDecoration(hintText: 'JSON または CSV を貼り付け'),
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  FilledButton(
                    onPressed: () => _runJsonOp(() => StructuredDiffEngine.formatJson(_jsonCtrl.text)),
                    child: const Text('JSON 整形'),
                  ),
                  OutlinedButton(
                    onPressed: () => _runJsonOp(() => StructuredDiffEngine.minifyJson(_jsonCtrl.text)),
                    child: const Text('Minify'),
                  ),
                  OutlinedButton(
                    onPressed: () => _runJsonOp(() => StructuredDiffEngine.jsonArrayToCsv(_jsonCtrl.text)),
                    child: const Text('JSON → CSV'),
                  ),
                  OutlinedButton(
                    onPressed: () => _runJsonOp(() => StructuredDiffEngine.csvToJsonArray(_jsonCtrl.text)),
                    child: const Text('CSV → JSON'),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _pathCtrl,
                      style: ExpertTheme.mono.copyWith(fontSize: 12),
                      decoration: const InputDecoration(labelText: r'JSONPath (例: $[0].service)'),
                    ),
                  ),
                  const SizedBox(width: 8),
                  FilledButton.tonal(
                    onPressed: () => _runJsonOp(() {
                      final res = StructuredDiffEngine.queryJsonPath(_jsonCtrl.text, _pathCtrl.text);
                      return const JsonEncoder.withIndent('  ').convert(res);
                    }),
                    child: const Text('抽出'),
                  ),
                ],
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: _jsonError != null ? '構文・変換エラー' : '変換・抽出結果',
          trailing: _jsonOutput.isNotEmpty
              ? IconButton(
                  icon: const Icon(Icons.copy_rounded, size: 18),
                  onPressed: () => copyWithToast(context, _jsonOutput),
                )
              : null,
          child: SelectableText(
            _jsonError ?? (_jsonOutput.isEmpty ? '上の操作ボタンを押すと結果を表示します。' : _jsonOutput),
            style: ExpertTheme.mono.copyWith(
              fontSize: 12,
              color: _jsonError != null ? Theme.of(context).colorScheme.error : null,
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildDiffTab(BuildContext context) {
    final diff = StructuredDiffEngine.diffLines(_diffLeftCtrl.text, _diffRightCtrl.text);
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: '比較テキスト（変更前 / 変更後）',
          child: Column(
            children: [
              TextField(
                controller: _diffLeftCtrl,
                maxLines: 5,
                style: ExpertTheme.mono.copyWith(fontSize: 12),
                decoration: const InputDecoration(labelText: '変更前 (Original)'),
                onChanged: (_) => setState(() {}),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: _diffRightCtrl,
                maxLines: 5,
                style: ExpertTheme.mono.copyWith(fontSize: 12),
                decoration: const InputDecoration(labelText: '変更後 (Modified)'),
                onChanged: (_) => setState(() {}),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: '差分 (+${diff.added} / -${diff.removed} / =${diff.unchanged})',
          trailing: IconButton(
            icon: const Icon(Icons.copy_rounded, size: 18),
            onPressed: () => copyWithToast(context, diff.toUnifiedText(), label: 'Unified Diff をコピーしました'),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (final line in diff.lines)
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                  color: switch (line.op) {
                    DiffOp.insert => ExpertColors.accentEmerald.withValues(alpha: 0.16),
                    DiffOp.delete => ExpertColors.accentRose.withValues(alpha: 0.16),
                    DiffOp.equal => Colors.transparent,
                  },
                  child: Text(
                    '${switch (line.op) { DiffOp.insert => '+', DiffOp.delete => '-', DiffOp.equal => ' ' }} ${line.text}',
                    style: ExpertTheme.mono.copyWith(
                      fontSize: 12,
                      color: switch (line.op) {
                        DiffOp.insert => ExpertColors.accentEmerald,
                        DiffOp.delete => ExpertColors.accentRose,
                        DiffOp.equal => null,
                      },
                    ),
                  ),
                ),
            ],
          ),
        ),
      ],
    );
  }
}
