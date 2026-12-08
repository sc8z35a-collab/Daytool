import 'dart:convert';

enum DiffOp { equal, insert, delete }

class DiffLine {
  const DiffLine({
    required this.op,
    required this.text,
    this.oldLineNo,
    this.newLineNo,
  });

  final DiffOp op;
  final String text;
  final int? oldLineNo;
  final int? newLineNo;
}

class DiffResult {
  const DiffResult({
    required this.lines,
    required this.added,
    required this.removed,
    required this.unchanged,
  });

  final List<DiffLine> lines;
  final int added;
  final int removed;
  final int unchanged;

  String toUnifiedText() {
    final sb = StringBuffer();
    for (final l in lines) {
      final prefix = switch (l.op) {
        DiffOp.equal => ' ',
        DiffOp.insert => '+',
        DiffOp.delete => '-',
      };
      sb.writeln('$prefix${l.text}');
    }
    return sb.toString();
  }
}

class StructuredDiffEngine {
  const StructuredDiffEngine._();

  static String formatJson(String raw, {int indent = 2}) {
    final decoded = jsonDecode(raw);
    return JsonEncoder.withIndent(' ' * indent).convert(decoded);
  }

  static String minifyJson(String raw) {
    final decoded = jsonDecode(raw);
    return jsonEncode(decoded);
  }

  /// Evaluates simple dot/bracket paths such as `users[0].name` or `$.meta.version`.
  static dynamic queryJsonPath(String rawJson, String path) {
    dynamic cur = jsonDecode(rawJson);
    var p = path.trim();
    if (p.startsWith(r'$.')) {
      p = p.substring(2);
    } else if (p.startsWith(r'$[')) {
      p = p.substring(1);
    } else if (p == r'$' || p.isEmpty) {
      return cur;
    }
    final tokenRe = RegExp(r'([^\.\[\]]+)|\[(\d+)\]');
    for (final m in tokenRe.allMatches(p)) {
      final key = m.group(1);
      final idxStr = m.group(2);
      if (key != null) {
        if (cur is Map && cur.containsKey(key)) {
          cur = cur[key];
        } else {
          throw RangeError('Key "$key" not found');
        }
      } else if (idxStr != null) {
        final idx = int.parse(idxStr);
        if (cur is List && idx >= 0 && idx < cur.length) {
          cur = cur[idx];
        } else {
          throw RangeError('Index [$idx] out of range');
        }
      }
    }
    return cur;
  }

  static String jsonArrayToCsv(String rawJson) {
    final decoded = jsonDecode(rawJson);
    if (decoded is! List || decoded.isEmpty) {
      throw const FormatException('JSON 配列（オブジェクトのリスト）を入力してください');
    }
    final headers = <String>[];
    for (final item in decoded) {
      if (item is Map) {
        for (final k in item.keys) {
          final ks = k.toString();
          if (!headers.contains(ks)) headers.add(ks);
        }
      }
    }
    if (headers.isEmpty) {
      throw const FormatException('オブジェクトキーを含む JSON 配列を入力してください');
    }
    String escapeCell(Object? v) {
      final s = v == null ? '' : (v is Map || v is List ? jsonEncode(v) : v.toString());
      if (s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r')) {
        return '"${s.replaceAll('"', '""')}"';
      }
      return s;
    }

    final sb = StringBuffer();
    sb.writeln(headers.map(escapeCell).join(','));
    for (final item in decoded) {
      final map = item is Map ? item : const <Object?, Object?>{};
      sb.writeln(headers.map((h) => escapeCell(map[h])).join(','));
    }
    return sb.toString().trimRight();
  }

  static String csvToJsonArray(String csv) {
    final rows = _parseCsvRows(csv);
    if (rows.length < 2) {
      throw const FormatException('ヘッダ行 + 1 行以上の CSV を入力してください');
    }
    final headers = rows.first;
    final out = <Map<String, dynamic>>[];
    for (var r = 1; r < rows.length; r++) {
      final row = rows[r];
      if (row.length == 1 && row[0].trim().isEmpty) continue;
      final obj = <String, dynamic>{};
      for (var c = 0; c < headers.length; c++) {
        final rawVal = c < row.length ? row[c] : '';
        obj[headers[c]] = _autoTypeCsv(rawVal);
      }
      out.add(obj);
    }
    return const JsonEncoder.withIndent('  ').convert(out);
  }

  static dynamic _autoTypeCsv(String v) {
    final t = v.trim();
    if (t == 'true') return true;
    if (t == 'false') return false;
    if (t == 'null') return null;
    final i = int.tryParse(t);
    if (i != null && t == i.toString()) return i;
    final d = double.tryParse(t);
    if (d != null && d.isFinite && t.contains('.')) return d;
    return v;
  }

  static List<List<String>> _parseCsvRows(String input) {
    final rows = <List<String>>[];
    var row = <String>[];
    final cell = StringBuffer();
    var inQuotes = false;
    var i = 0;
    while (i < input.length) {
      final ch = input[i];
      if (inQuotes) {
        if (ch == '"') {
          if (i + 1 < input.length && input[i + 1] == '"') {
            cell.write('"');
            i += 2;
            continue;
          }
          inQuotes = false;
          i++;
          continue;
        }
        cell.write(ch);
        i++;
      } else {
        if (ch == '"') {
          inQuotes = true;
          i++;
        } else if (ch == ',') {
          row.add(cell.toString());
          cell.clear();
          i++;
        } else if (ch == '\r') {
          i++;
        } else if (ch == '\n') {
          row.add(cell.toString());
          cell.clear();
          rows.add(row);
          row = <String>[];
          i++;
        } else {
          cell.write(ch);
          i++;
        }
      }
    }
    if (cell.isNotEmpty || row.isNotEmpty) {
      row.add(cell.toString());
      rows.add(row);
    }
    return rows;
  }

  /// LCS-based line-level diff (bounded to 600 lines per side for O(NM) UI responsiveness).
  static DiffResult diffLines(String left, String right) {
    final a = left.isEmpty ? const <String>[] : left.replaceAll('\r\n', '\n').split('\n');
    final b = right.isEmpty ? const <String>[] : right.replaceAll('\r\n', '\n').split('\n');
    final m = a.length > 600 ? 600 : a.length;
    final n = b.length > 600 ? 600 : b.length;

    final dp = List.generate(m + 1, (_) => List<int>.filled(n + 1, 0));
    for (var i = m - 1; i >= 0; i--) {
      for (var j = n - 1; j >= 0; j--) {
        if (a[i] == b[j]) {
          dp[i][j] = dp[i + 1][j + 1] + 1;
        } else {
          dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
        }
      }
    }

    final out = <DiffLine>[];
    var i = 0;
    var j = 0;
    var added = 0;
    var removed = 0;
    var unchanged = 0;
    while (i < m && j < n) {
      if (a[i] == b[j]) {
        out.add(DiffLine(op: DiffOp.equal, text: a[i], oldLineNo: i + 1, newLineNo: j + 1));
        unchanged++;
        i++;
        j++;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        out.add(DiffLine(op: DiffOp.delete, text: a[i], oldLineNo: i + 1));
        removed++;
        i++;
      } else {
        out.add(DiffLine(op: DiffOp.insert, text: b[j], newLineNo: j + 1));
        added++;
        j++;
      }
    }
    while (i < m) {
      out.add(DiffLine(op: DiffOp.delete, text: a[i], oldLineNo: i + 1));
      removed++;
      i++;
    }
    while (j < n) {
      out.add(DiffLine(op: DiffOp.insert, text: b[j], newLineNo: j + 1));
      added++;
      j++;
    }

    return DiffResult(
      lines: out,
      added: added,
      removed: removed,
      unchanged: unchanged,
    );
  }
}
