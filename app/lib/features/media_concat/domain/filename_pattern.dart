/// Editing helpers for the export filename pattern (e.g. `DAYTOOL_{date}_{time}`).
///
/// The pattern is split into *parts*: each `{token}` is one part, and literal text
/// between tokens is split on `_` separators. Removing a part also removes one
/// adjacent `_` so the remaining pattern stays tidy, while every other character
/// (including custom separators such as `-`) is preserved exactly.
library;

/// A filename token the UI can insert, with its Japanese label.
class FilenameToken {
  const FilenameToken(this.token, this.labelJa);

  final String token;
  final String labelJa;
}

/// Tokens understood by `ExportSettings.resolveOutputFilename`.
const List<FilenameToken> kFilenameTokens = [
  FilenameToken('{date}', '日付'),
  FilenameToken('{time}', '時刻'),
  FilenameToken('{res}', '解像度'),
  FilenameToken('{fps}', 'FPS'),
  FilenameToken('{codec}', 'コーデック'),
  FilenameToken('{count}', '件数'),
  FilenameToken('{first}', '先頭名'),
];

/// One removable piece of a filename pattern.
class FilenamePart {
  const FilenamePart({
    required this.text,
    required this.start,
    required this.end,
    required this.isToken,
  });

  /// Raw text of the part as it appears in the pattern.
  final String text;

  /// Character range `[start, end)` inside the pattern.
  final int start;
  final int end;

  /// True when [text] is a known `{token}`.
  final bool isToken;

  /// Japanese label for known tokens, the literal text otherwise.
  String get labelJa {
    if (isToken) {
      for (final t in kFilenameTokens) {
        if (t.token == text) return t.labelJa;
      }
    }
    return text;
  }

  @override
  bool operator ==(Object other) =>
      other is FilenamePart &&
      other.text == text &&
      other.start == start &&
      other.end == end &&
      other.isToken == isToken;

  @override
  int get hashCode => Object.hash(text, start, end, isToken);

  @override
  String toString() => 'FilenamePart($text, $start-$end, token=$isToken)';
}

class FilenamePatternEditor {
  const FilenamePatternEditor._();

  static final RegExp _tokenPattern = RegExp(r'\{[a-z]+\}');
  static final Set<String> _knownTokens = {
    for (final t in kFilenameTokens) t.token,
  };

  /// Splits [pattern] into removable parts (tokens and `_`-separated literals).
  static List<FilenamePart> parse(String pattern) {
    final parts = <FilenamePart>[];
    var cursor = 0;
    for (final match in _tokenPattern.allMatches(pattern)) {
      _addLiteralParts(pattern, cursor, match.start, parts);
      final text = match.group(0)!;
      parts.add(
        FilenamePart(
          text: text,
          start: match.start,
          end: match.end,
          isToken: _knownTokens.contains(text),
        ),
      );
      cursor = match.end;
    }
    _addLiteralParts(pattern, cursor, pattern.length, parts);
    return parts;
  }

  static void _addLiteralParts(
    String pattern,
    int from,
    int to,
    List<FilenamePart> out,
  ) {
    var runStart = -1;
    for (var i = from; i < to; i++) {
      final isSeparator = pattern.codeUnitAt(i) == 0x5F; // '_'
      if (isSeparator) {
        if (runStart >= 0) {
          out.add(
            FilenamePart(
              text: pattern.substring(runStart, i),
              start: runStart,
              end: i,
              isToken: false,
            ),
          );
          runStart = -1;
        }
      } else if (runStart < 0) {
        runStart = i;
      }
    }
    if (runStart >= 0) {
      out.add(
        FilenamePart(
          text: pattern.substring(runStart, to),
          start: runStart,
          end: to,
          isToken: false,
        ),
      );
    }
  }

  /// Removes the part at [index] (as returned by [parse]) together with one
  /// adjacent `_` separator. Out-of-range indexes return [pattern] unchanged.
  static String removePartAt(String pattern, int index) {
    final parts = parse(pattern);
    if (index < 0 || index >= parts.length) return pattern;
    final part = parts[index];
    var start = part.start;
    var end = part.end;
    if (end < pattern.length && pattern.codeUnitAt(end) == 0x5F) {
      end += 1;
    } else if (start > 0 && pattern.codeUnitAt(start - 1) == 0x5F) {
      start -= 1;
    }
    return pattern.substring(0, start) + pattern.substring(end);
  }

  /// Removes the last part (a "backspace" for whole tokens).
  static String removeLastPart(String pattern) {
    final parts = parse(pattern);
    if (parts.isEmpty) return '';
    return removePartAt(pattern, parts.length - 1);
  }

  /// Inserts [token] at [cursor] (or at the end when [cursor] is null or out of
  /// range), adding `_` separators where needed. Returns the new pattern and the
  /// cursor position right after the inserted token.
  static ({String pattern, int cursor}) insertToken(
    String pattern,
    String token, {
    int? cursor,
  }) {
    var pos = (cursor == null || cursor < 0 || cursor > pattern.length)
        ? pattern.length
        : cursor;
    if (pos > 0 && pos < pattern.length) {
      final prev = pattern.codeUnitAt(pos - 1);
      final curr = pattern.codeUnitAt(pos);
      if (prev >= 0xD800 && prev <= 0xDBFF && curr >= 0xDC00 && curr <= 0xDFFF) {
        pos += 1;
      }
    }
    if (token.isEmpty) {
      return (pattern: pattern, cursor: pos);
    }
    final before = pattern.substring(0, pos);
    final after = pattern.substring(pos);
    final sepBefore = before.isNotEmpty && !before.endsWith('_') ? '_' : '';
    final sepAfter = after.isNotEmpty && !after.startsWith('_') ? '_' : '';
    final next = '$before$sepBefore$token$sepAfter$after';
    return (
      pattern: next,
      cursor: before.length + sepBefore.length + token.length,
    );
  }
}
