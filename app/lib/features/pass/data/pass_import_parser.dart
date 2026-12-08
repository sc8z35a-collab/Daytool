import 'dart:convert';

import 'pass_models.dart';

/// Max characters of a protected value (Unicode scalar values, like the Rust check).
const int kPassMaxSecretChars = 100;

/// Maximum rows accepted in a single TXT / JSON import (guards against OOM/ANR on 8 MiB inputs).
const int kPassMaxImportRows = 10000;

enum PassImportRowStatus { ok, tooLong, invalid }

class PassImportRow {
  const PassImportRow({
    required this.lineNo,
    required this.title,
    required this.value,
    required this.status,
    this.username = '',
    this.url = '',
    this.notes = '',
    this.reason = '',
  });

  final int lineNo;
  final String title;
  final String value;
  final String username;
  final String url;
  final String notes;
  final PassImportRowStatus status;
  final String reason;

  int get valueChars => value.runes.length;

  PassSecretInput toInput() => PassSecretInput(title: title, value: value, username: username, url: url, notes: notes);
}

/// Result of the dry run shown before anything is imported (idea C).
class PassImportPreview {
  PassImportPreview({required List<PassImportRow> rows, required this.format})
      : rows = List<PassImportRow>.unmodifiable(rows),
        accepted = List<PassImportRow>.unmodifiable(rows.where((r) => r.status == PassImportRowStatus.ok)),
        tooLong = List<PassImportRow>.unmodifiable(rows.where((r) => r.status == PassImportRowStatus.tooLong)),
        invalid = List<PassImportRow>.unmodifiable(rows.where((r) => r.status == PassImportRowStatus.invalid));

  final List<PassImportRow> rows;
  final String format; // 'txt' | 'json'

  final List<PassImportRow> accepted;
  final List<PassImportRow> tooLong;
  final List<PassImportRow> invalid;

  static String _cleanField(String s) => s.replaceAll(RegExp(r'[\r\n\t]+'), ' ').trim();

  /// Over-long rows as one text file for the media vault (encrypted `.txt`), one-tap.
  String tooLongAsText() => [
        for (final r in tooLong) () {
          final safeTitle = _cleanField(r.title);
          final safeUser = _cleanField(r.username);
          final safeUrl = _cleanField(r.url);
          final safeNotes = _cleanField(r.notes);
          final hasMeta = safeUser.isNotEmpty || safeUrl.isNotEmpty || safeNotes.isNotEmpty;
          if (!hasMeta) {
            return safeTitle.isEmpty ? r.value : '$safeTitle\t${r.value}';
          }
          final cols = <String>[safeTitle, r.value, safeUser, safeUrl, safeNotes];
          while (cols.length > 2 && cols.last.isEmpty) {
            cols.removeLast();
          }
          return cols.join('\t');
        }(),
      ].join('\n');
}

PassImportRowStatus _statusOf(String value) {
  if (value.isEmpty || value.contains('\n') || value.contains('\r')) return PassImportRowStatus.invalid;
  if (value.runes.length > kPassMaxSecretChars) return PassImportRowStatus.tooLong;
  return PassImportRowStatus.ok;
}

String _reasonOf(PassImportRowStatus s, String value) => switch (s) {
      PassImportRowStatus.ok => '',
      PassImportRowStatus.tooLong => '${value.runes.length}文字（上限$kPassMaxSecretChars文字）',
      PassImportRowStatus.invalid => value.isEmpty ? '保護する文字列が空です' : '改行を含む値は取り込めません',
    };

String _stripLeadingBom(String text) =>
    text.startsWith('\uFEFF') ? text.substring(1) : text;

/// TXT: one entry per non-empty line. `title<TAB>value[<TAB>username[<TAB>url[<TAB>notes]]]`
/// or just `value` (title = "取り込み N"). `#` lines are comments.
PassImportPreview parsePassTxt(String text) {
  final rows = <PassImportRow>[];
  final lines = const LineSplitter().convert(_stripLeadingBom(text));
  var n = 0;
  for (var i = 0; i < lines.length; i++) {
    final line = lines[i];
    if (line.trim().isEmpty || line.trimLeft().startsWith('#')) continue;
    n++;
    if (n > kPassMaxImportRows) {
      throw const FormatException('取り込み行数が上限（$kPassMaxImportRows件）を超えています');
    }
    final parts = line.split('\t');
    final title = parts.length >= 2 ? parts[0].trim() : '取り込み $n';
    final value = parts.length >= 2 ? parts[1] : line;
    final status = _statusOf(value);
    rows.add(PassImportRow(
      lineNo: i + 1,
      title: title.isEmpty ? '取り込み $n' : title,
      value: value,
      username: parts.length >= 3 ? parts[2].trim() : '',
      url: parts.length >= 4 ? parts[3].trim() : '',
      notes: parts.length >= 5 ? parts.sublist(4).join('\t').trim() : '',
      status: status,
      reason: _reasonOf(status, value),
    ));
  }
  return PassImportPreview(rows: rows, format: 'txt');
}

String _pick(Map<String, Object?> m, List<String> keys, {bool trim = false}) {
  for (final k in keys) {
    final v = m[k];
    if (v is String) {
      final candidate = trim ? v.trim() : v;
      if (candidate.isNotEmpty) return candidate;
    } else if (v is num && v.isFinite) {
      return '$v';
    }
  }
  return '';
}

/// JSON: an array of objects (or `{"items": [...]}`) with `title|name`, `value|password|secret`,
/// `username|login|user`, `url|uri`, `notes|note`.
PassImportPreview parsePassJson(String text) {
  final decoded = jsonDecode(_stripLeadingBom(text));
  final List<Object?> items = switch (decoded) {
    final List<Object?> l => l,
    final Map<String, Object?> m when m['items'] is List => m['items']! as List<Object?>,
    _ => throw const FormatException('JSON の配列（または items 配列）が必要です'),
  };
  if (items.length > kPassMaxImportRows) {
    throw const FormatException('取り込み行数が上限（$kPassMaxImportRows件）を超えています');
  }
  final rows = <PassImportRow>[];
  for (var i = 0; i < items.length; i++) {
    final item = items[i];
    if (item is! Map<String, Object?>) {
      rows.add(PassImportRow(lineNo: i + 1, title: '#${i + 1}', value: '', status: PassImportRowStatus.invalid, reason: 'オブジェクトではありません'));
      continue;
    }
    final value = _pick(item, const ['value', 'password', 'secret', 'pass']);
    final status = _statusOf(value);
    final title = _pick(item, const ['title', 'name', 'label'], trim: true);
    rows.add(PassImportRow(
      lineNo: i + 1,
      title: title.isEmpty ? '取り込み ${i + 1}' : title,
      value: value,
      username: _pick(item, const ['username', 'login', 'user', 'email'], trim: true),
      url: _pick(item, const ['url', 'uri', 'website'], trim: true),
      notes: _pick(item, const ['notes', 'note', 'memo'], trim: true),
      status: status,
      reason: _reasonOf(status, value),
    ));
  }
  return PassImportPreview(rows: rows, format: 'json');
}

PassImportPreview parsePassImport(String fileName, String text) =>
    fileName.toLowerCase().endsWith('.json') ? parsePassJson(text) : parsePassTxt(text);
