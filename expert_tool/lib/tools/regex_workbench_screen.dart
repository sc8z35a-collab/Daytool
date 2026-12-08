import 'package:material_ui/material_ui.dart';

import '../theme/expert_theme.dart';

class RegexWorkbenchScreen extends StatefulWidget {
  const RegexWorkbenchScreen({super.key});

  @override
  State<RegexWorkbenchScreen> createState() => _RegexWorkbenchScreenState();
}

class _RegexWorkbenchScreenState extends State<RegexWorkbenchScreen> {
  final _patternCtrl = TextEditingController(
    text: r'\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\b',
  );
  final _sampleCtrl = TextEditingController(
    text: 'upstream 10.0.4.12:8080 -> edge 192.168.1.1:443 (fallback 127.0.0.1:9000)',
  );
  final _replaceCtrl = TextEditingController(text: r'[$1 / port=$2]');

  bool _caseSensitive = true;
  bool _multiLine = true;
  bool _dotAll = false;
  bool _unicode = true;

  static const _presets = [
    ('IPv4', r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
    ('UUID', r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'),
    ('ISO-8601', r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})'),
    ('SemVer', r'\b\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\b'),
    ('Email', r'[\w.+-]+@[\w-]+\.[\w.-]+'),
    ('Hex Color', r'#[0-9a-fA-F]{6}\b'),
    ('MAC Addr', r'(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}'),
  ];

  @override
  void dispose() {
    _patternCtrl.dispose();
    _sampleCtrl.dispose();
    _replaceCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    RegExp? regex;
    String? err;
    try {
      regex = RegExp(
        _patternCtrl.text,
        caseSensitive: _caseSensitive,
        multiLine: _multiLine,
        dotAll: _dotAll,
        unicode: _unicode,
      );
    } catch (e) {
      err = e.toString();
    }

    final text = _sampleCtrl.text;
    final matches = regex != null ? regex.allMatches(text).toList(growable: false) : const <RegExpMatch>[];

    final spans = <TextSpan>[];
    if (regex != null && matches.isNotEmpty) {
      var cursor = 0;
      for (final m in matches) {
        if (m.start > cursor) {
          spans.add(TextSpan(text: text.substring(cursor, m.start)));
        }
        if (m.end > m.start) {
          spans.add(
            TextSpan(
              text: text.substring(m.start, m.end),
              style: TextStyle(
                backgroundColor: cs.primary.withValues(alpha: 0.28),
                color: cs.primary,
                fontWeight: FontWeight.w700,
              ),
            ),
          );
          cursor = m.end;
        }
      }
      if (cursor < text.length) {
        spans.add(TextSpan(text: text.substring(cursor)));
      }
    } else {
      spans.add(TextSpan(text: text));
    }

    String replaced = '';
    if (regex != null) {
      replaced = text.replaceAllMapped(regex, (m) {
        return _replaceCtrl.text.replaceAllMapped(RegExp(r'\$(\d+)'), (gm) {
          final idx = int.parse(gm.group(1)!);
          if (idx <= m.groupCount) return m.group(idx) ?? '';
          return gm.group(0)!;
        });
      });
    }

    return Scaffold(
      appBar: AppBar(title: const Text('正規表現ラボ (Regex Workbench)')),
      body: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          SectionCard(
            title: 'パターン & フラグ',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  controller: _patternCtrl,
                  style: ExpertTheme.mono.copyWith(fontSize: 13),
                  decoration: InputDecoration(
                    labelText: '正規表現パターン',
                    errorText: err,
                  ),
                  onChanged: (_) => setState(() {}),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    FilterChip(
                      label: const Text('i (大文字小文字無視)'),
                      selected: !_caseSensitive,
                      onSelected: (v) => setState(() => _caseSensitive = !v),
                    ),
                    FilterChip(
                      label: const Text('m (複数行)'),
                      selected: _multiLine,
                      onSelected: (v) => setState(() => _multiLine = v),
                    ),
                    FilterChip(
                      label: const Text('s (dotAll)'),
                      selected: _dotAll,
                      onSelected: (v) => setState(() => _dotAll = v),
                    ),
                    FilterChip(
                      label: const Text('u (Unicode)'),
                      selected: _unicode,
                      onSelected: (v) => setState(() => _unicode = v),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    for (final p in _presets)
                      ActionChip(
                        label: Text(p.$1, style: const TextStyle(fontSize: 11.5)),
                        onPressed: () {
                          _patternCtrl.text = p.$2;
                          setState(() {});
                        },
                      ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          SectionCard(
            title: 'テスト対象テキスト（マッチ: ${matches.length} 件）',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  controller: _sampleCtrl,
                  maxLines: 4,
                  style: ExpertTheme.mono.copyWith(fontSize: 12.5),
                  onChanged: (_) => setState(() {}),
                ),
                const SizedBox(height: 10),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: Theme.of(context).scaffoldBackgroundColor,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: Theme.of(context).dividerColor),
                  ),
                  child: SelectableText.rich(
                    TextSpan(
                      style: ExpertTheme.mono.copyWith(fontSize: 12.5, height: 1.5),
                      children: spans,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          SectionCard(
            title: 'キャプチャグループ一覧',
            child: matches.isEmpty
                ? const Text('一致なし', style: TextStyle(fontSize: 12))
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      for (var i = 0; i < matches.length && i < 40; i++) ...[
                        Text(
                          '#${i + 1} [${matches[i].start}..${matches[i].end}]  ${matches[i].group(0)}',
                          style: ExpertTheme.mono.copyWith(
                            fontSize: 12,
                            fontWeight: FontWeight.w700,
                            color: cs.primary,
                          ),
                        ),
                        for (var g = 1; g <= matches[i].groupCount; g++)
                          Padding(
                            padding: const EdgeInsets.only(left: 14, top: 2),
                            child: Text(
                              '\$$g = ${matches[i].group(g) ?? "(null)"}',
                              style: ExpertTheme.mono.copyWith(fontSize: 11.5),
                            ),
                          ),
                        const SizedBox(height: 6),
                      ],
                    ],
                  ),
          ),
          const SizedBox(height: 12),
          SectionCard(
            title: r'置換プレビュー（$1, $2 参照対応）',
            trailing: IconButton(
              icon: const Icon(Icons.copy_rounded, size: 18),
              onPressed: () => copyWithToast(context, replaced),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  controller: _replaceCtrl,
                  style: ExpertTheme.mono.copyWith(fontSize: 12.5),
                  decoration: const InputDecoration(labelText: '置換テンプレート'),
                  onChanged: (_) => setState(() {}),
                ),
                const SizedBox(height: 8),
                SelectableText(replaced, style: ExpertTheme.mono.copyWith(fontSize: 12.5)),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
