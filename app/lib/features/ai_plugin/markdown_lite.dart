import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../../core/theme/daytool_theme.dart';

/// Dependency-free renderer for the subset of Markdown used by the bundled manuals:
/// headings, paragraphs, bullet / numbered lists, tables, block quotes, fenced code,
/// horizontal rules, **bold** and `inline code`. Links are shown as plain text (offline viewer).
class MarkdownLite extends StatelessWidget {
  const MarkdownLite(this.source, {super.key, this.selectable = true});

  final String source;
  final bool selectable;

  @override
  Widget build(BuildContext context) {
    final blocks = parseMarkdownLite(source);
    final content = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [for (final b in blocks) _BlockView(block: b)],
    );
    return selectable ? SelectionArea(child: content) : content;
  }
}

enum MdBlockType { heading, paragraph, bullet, numbered, quote, code, table, rule }

class MdBlock {
  const MdBlock(this.type, this.lines, {this.level = 0, this.marker = ''});

  final MdBlockType type;
  final List<String> lines;
  final int level;
  final String marker;
}

/// Exposed for tests.
List<MdBlock> parseMarkdownLite(String source) {
  final normalized = (source.startsWith('\uFEFF') ? source.substring(1) : source)
      .replaceAll('\r\n', '\n')
      .replaceAll('\r', '\n');
  final lines = normalized.split('\n');
  final blocks = <MdBlock>[];
  final para = <String>[];

  void flushParagraph() {
    if (para.isNotEmpty) {
      blocks.add(MdBlock(MdBlockType.paragraph, [para.join(' ')]));
      para.clear();
    }
  }

  var i = 0;
  while (i < lines.length) {
    final line = lines[i];
    final trimmed = line.trim();

    final fenceMatch = RegExp(r'^(`{3,}|~{3,})').firstMatch(trimmed);
    if (fenceMatch != null) {
      flushParagraph();
      final fenceChar = fenceMatch.group(1)![0];
      final fenceLen = fenceMatch.group(1)!.length;
      final closePattern = RegExp('^${RegExp.escape(fenceChar)}{$fenceLen,}\\s*\$');
      final code = <String>[];
      i++;
      while (i < lines.length && !closePattern.hasMatch(lines[i].trim())) {
        code.add(lines[i]);
        i++;
      }
      blocks.add(MdBlock(MdBlockType.code, code));
      if (i < lines.length) i++;
      continue;
    }
    if (trimmed.isEmpty) {
      flushParagraph();
      i++;
      continue;
    }
    final heading = RegExp(r'^(#{1,6})\s+(.*)$').firstMatch(trimmed);
    if (heading != null) {
      flushParagraph();
      blocks.add(MdBlock(MdBlockType.heading, [heading.group(2)!], level: heading.group(1)!.length));
      i++;
      continue;
    }
    if (RegExp(r'^(-{3,}|\*{3,}|_{3,})$').hasMatch(trimmed)) {
      flushParagraph();
      blocks.add(const MdBlock(MdBlockType.rule, []));
      i++;
      continue;
    }
    if (trimmed.startsWith('|')) {
      flushParagraph();
      final rows = <String>[];
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        final row = lines[i].trim();
        final isSeparator =
            row.contains('-') && RegExp(r'^\|[\s:\-|]+\|?$').hasMatch(row);
        if (!isSeparator) rows.add(row);
        i++;
      }
      if (rows.isNotEmpty) {
        blocks.add(MdBlock(MdBlockType.table, rows));
      }
      continue;
    }
    if (trimmed.startsWith('>')) {
      flushParagraph();
      final quote = <String>[];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        quote.add(lines[i].trim().replaceFirst(RegExp(r'^>\s?'), ''));
        i++;
      }
      final joined = quote.where((q) => q.isNotEmpty).join(' ');
      if (joined.isNotEmpty) {
        blocks.add(MdBlock(MdBlockType.quote, [joined]));
      }
      continue;
    }
    final bullet = RegExp(r'^([ \t]*)[-*+]\s+(.*)$').firstMatch(line);
    if (bullet != null) {
      flushParagraph();
      final indentSpaces = bullet.group(1)!.replaceAll('\t', '  ').length;
      blocks.add(MdBlock(MdBlockType.bullet, [bullet.group(2)!], level: indentSpaces ~/ 2));
      i++;
      continue;
    }
    final numbered = RegExp(r'^([ \t]*)(\d+)\.\s+(.*)$').firstMatch(line);
    if (numbered != null) {
      flushParagraph();
      final indentSpaces = numbered.group(1)!.replaceAll('\t', '  ').length;
      blocks.add(MdBlock(MdBlockType.numbered, [numbered.group(3)!], level: indentSpaces ~/ 3, marker: '${numbered.group(2)}.'));
      i++;
      continue;
    }
    para.add(trimmed);
    i++;
  }
  flushParagraph();
  return blocks;
}

bool _hasUnescapedTrailingPipe(String text) {
  if (!text.endsWith('|')) return false;
  var backslashes = 0;
  for (var idx = text.length - 2; idx >= 0 && text.codeUnitAt(idx) == 0x5c; idx--) {
    backslashes++;
  }
  return backslashes.isEven;
}

List<String> splitTableRow(String row) {
  var r = row.trim();
  if (r.startsWith('|')) r = r.substring(1);
  if (_hasUnescapedTrailingPipe(r)) r = r.substring(0, r.length - 1);
  final cells = <String>[];
  final buf = StringBuffer();
  var backslashes = 0;
  for (var i = 0; i < r.length; i++) {
    final ch = r[i];
    if (ch == r'\') {
      backslashes++;
      buf.write(ch);
      continue;
    }
    if (ch == '|' && backslashes.isEven) {
      cells.add(buf.toString().trim().replaceAll(r'\|', '|'));
      buf.clear();
      backslashes = 0;
      continue;
    }
    backslashes = 0;
    buf.write(ch);
  }
  cells.add(buf.toString().trim().replaceAll(r'\|', '|'));
  return cells;
}

/// **bold**, `code`, [text](url) → styled spans.
TextSpan inlineSpans(String text, TextStyle base) {
  final spans = <InlineSpan>[];
  final pattern = RegExp(r'(\*\*[^*]+\*\*)|(`[^`]+`)|(\[[^\]]+\]\([^)]+\))');
  var index = 0;
  for (final m in pattern.allMatches(text)) {
    if (m.start > index) spans.add(TextSpan(text: text.substring(index, m.start)));
    final token = m.group(0)!;
    if (token.startsWith('**')) {
      spans.add(TextSpan(text: token.substring(2, token.length - 2), style: const TextStyle(fontWeight: FontWeight.w700)));
    } else if (token.startsWith('`')) {
      final baseSize = base.fontSize ?? 13.0;
      final safeCodeSize = baseSize.isFinite ? math.max(8.0, baseSize - 1.0) : 12.0;
      spans.add(TextSpan(
        text: token.substring(1, token.length - 1),
        style: DaytoolTheme.monoNumeric.copyWith(
          fontSize: safeCodeSize,
          backgroundColor: DaytoolColors.surfaceElevated,
          fontWeight: FontWeight.w500,
        ),
      ));
    } else {
      spans.add(TextSpan(text: token.substring(1, token.indexOf(']')), style: const TextStyle(decoration: TextDecoration.underline)));
    }
    index = m.end;
  }
  if (index < text.length) spans.add(TextSpan(text: text.substring(index)));
  return TextSpan(style: base, children: spans);
}

class _BlockView extends StatelessWidget {
  const _BlockView({required this.block});

  final MdBlock block;

  static const _body = TextStyle(fontSize: 13, height: 1.6, color: DaytoolColors.ink);

  String get _firstLine => block.lines.isEmpty ? '' : block.lines.first;

  @override
  Widget build(BuildContext context) {
    switch (block.type) {
      case MdBlockType.heading:
        final size = switch (block.level) { 1 => 19.0, 2 => 16.5, 3 => 14.5, _ => 13.5 };
        return Padding(
          padding: EdgeInsets.only(top: block.level <= 2 ? 18 : 12, bottom: 6),
          child: Text.rich(
            inlineSpans(_firstLine, TextStyle(fontSize: size, fontWeight: FontWeight.w700, height: 1.35, color: DaytoolColors.ink)),
          ),
        );
      case MdBlockType.paragraph:
        return Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: Text.rich(inlineSpans(_firstLine, _body)),
        );
      case MdBlockType.bullet:
      case MdBlockType.numbered:
        final indentLevel = block.level.clamp(0, 6);
        return Padding(
          padding: EdgeInsets.only(left: 4.0 + indentLevel * 14, bottom: 4),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              ConstrainedBox(
                constraints: BoxConstraints(
                  minWidth: block.type == MdBlockType.bullet ? 14 : 22,
                ),
                child: Padding(
                  padding: const EdgeInsets.only(right: 4),
                  child: Text(
                    block.type == MdBlockType.bullet ? '•' : block.marker,
                    style: _body.copyWith(color: DaytoolColors.inkSecondary),
                  ),
                ),
              ),
              Expanded(child: Text.rich(inlineSpans(_firstLine, _body))),
            ],
          ),
        );
      case MdBlockType.quote:
        return Container(
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.fromLTRB(12, 8, 10, 8),
          decoration: const BoxDecoration(
            color: DaytoolColors.surface,
            border: Border(left: BorderSide(color: DaytoolColors.borderStrong, width: 3)),
          ),
          child: Text.rich(inlineSpans(_firstLine, _body.copyWith(color: DaytoolColors.inkSecondary, fontSize: 12.5))),
        );
      case MdBlockType.code:
        return Container(
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: DaytoolColors.surface,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: DaytoolColors.border, width: 0.75),
          ),
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Text(block.lines.join('\n'), style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5, height: 1.45)),
          ),
        );
      case MdBlockType.rule:
        return const Padding(padding: EdgeInsets.symmetric(vertical: 10), child: Divider());
      case MdBlockType.table:
        final rows = block.lines.map(splitTableRow).toList();
        final columns = rows.fold<int>(0, (m, r) => r.length > m ? r.length : m);
        if (rows.isEmpty || columns == 0) {
          return const SizedBox.shrink();
        }
        return Container(
          margin: const EdgeInsets.only(bottom: 12),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: DaytoolColors.border, width: 0.75),
          ),
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Table(
              defaultColumnWidth: const IntrinsicColumnWidth(),
              border: const TableBorder(
                horizontalInside: BorderSide(color: DaytoolColors.border, width: 0.75),
                verticalInside: BorderSide(color: DaytoolColors.border, width: 0.75),
              ),
              children: [
                for (var r = 0; r < rows.length; r++)
                  TableRow(
                    decoration: BoxDecoration(color: r == 0 ? DaytoolColors.surface : DaytoolColors.background),
                    children: [
                      for (var c = 0; c < columns; c++)
                        ConstrainedBox(
                          constraints: const BoxConstraints(maxWidth: 260),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
                            child: Text.rich(
                              inlineSpans(
                                c < rows[r].length ? rows[r][c] : '',
                                _body.copyWith(fontSize: 11.5, height: 1.45, fontWeight: r == 0 ? FontWeight.w700 : FontWeight.w400),
                              ),
                            ),
                          ),
                        ),
                    ],
                  ),
              ],
            ),
          ),
        );
    }
  }
}
