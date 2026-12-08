import 'dart:math';

class TimeCronIdEngine {
  const TimeCronIdEngine._();

  static final Random _rng = Random.secure();
  static const _crockford = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  static const _nanoidAlphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-';

  /// Auto-detects Unix seconds / milliseconds / microseconds / nanoseconds or ISO-8601.
  static DateTime parseFlexibleTimestamp(String raw) {
    final s = raw.trim();
    if (s.isEmpty) return DateTime.now().toUtc();
    final numVal = int.tryParse(s);
    if (numVal != null) {
      final abs = numVal.abs();
      if (abs < 100000000000) {
        // Seconds
        return DateTime.fromMillisecondsSinceEpoch(numVal * 1000, isUtc: true);
      } else if (abs < 100000000000000) {
        // Milliseconds
        return DateTime.fromMillisecondsSinceEpoch(numVal, isUtc: true);
      } else if (abs < 100000000000000000) {
        // Microseconds
        return DateTime.fromMicrosecondsSinceEpoch(numVal, isUtc: true);
      } else {
        // Nanoseconds -> microseconds
        return DateTime.fromMicrosecondsSinceEpoch(numVal ~/ 1000, isUtc: true);
      }
    }
    return DateTime.parse(s).toUtc();
  }

  /// Parses a standard 5-field Cron expression (`min hour dom month dow`) and computes
  /// the next [count] matching UTC/local trigger times after [from].
  static List<DateTime> nextCronOccurrences(
    String expression, {
    required DateTime from,
    int count = 10,
  }) {
    final fields = expression.trim().split(RegExp(r'\s+'));
    if (fields.length != 5) {
      throw const FormatException('Cron 式は 5 フィールド（分 時 日 月 曜日）で入力してください');
    }
    final minutes = _parseCronField(fields[0], 0, 59);
    final hours = _parseCronField(fields[1], 0, 23);
    final doms = _parseCronField(fields[2], 1, 31);
    final months = _parseCronField(fields[3], 1, 12);
    final dows = _parseCronField(fields[4], 0, 7).map((d) => d == 7 ? 0 : d).toSet();

    final domWild = fields[2] == '*';
    final dowWild = fields[4] == '*';

    var cur = DateTime(from.year, from.month, from.day, from.hour, from.minute)
        .add(const Duration(minutes: 1));
    final limit = cur.add(const Duration(days: 366 * 4));
    final results = <DateTime>[];

    while (results.length < count && cur.isBefore(limit)) {
      if (!months.contains(cur.month)) {
        cur = DateTime(cur.year, cur.month + 1, 1, 0, 0);
        continue;
      }
      final cronDow = cur.weekday % 7; // Sunday = 0, Monday = 1..Saturday = 6
      final domMatch = doms.contains(cur.day);
      final dowMatch = dows.contains(cronDow);
      final dayOk = (domWild && dowWild)
          ? true
          : (domWild ? dowMatch : (dowWild ? domMatch : (domMatch || dowMatch)));
      if (!dayOk) {
        cur = DateTime(cur.year, cur.month, cur.day + 1, 0, 0);
        continue;
      }
      if (!hours.contains(cur.hour)) {
        cur = DateTime(cur.year, cur.month, cur.day, cur.hour + 1, 0);
        continue;
      }
      if (!minutes.contains(cur.minute)) {
        cur = cur.add(const Duration(minutes: 1));
        continue;
      }
      results.add(cur);
      cur = cur.add(const Duration(minutes: 1));
    }
    return results;
  }

  static Set<int> _parseCronField(String field, int min, int max) {
    final out = <int>{};
    for (final part in field.split(',')) {
      final p = part.trim();
      if (p.isEmpty) throw FormatException('空の Cron 要素: $field');
      var step = 1;
      var rangePart = p;
      if (p.contains('/')) {
        final s = p.split('/');
        if (s.length != 2) throw FormatException('不正なステップ: $p');
        rangePart = s[0];
        step = int.tryParse(s[1]) ?? -1;
        if (step <= 0) throw FormatException('ステップは 1 以上: $p');
      }
      int start;
      int end;
      if (rangePart == '*') {
        start = min;
        end = max;
      } else if (rangePart.contains('-')) {
        final r = rangePart.split('-');
        if (r.length != 2) throw FormatException('不正な範囲: $p');
        start = int.tryParse(r[0]) ?? -1;
        end = int.tryParse(r[1]) ?? -1;
      } else {
        final v = int.tryParse(rangePart) ?? -1;
        start = v;
        end = p.contains('/') ? max : v;
      }
      if (start < min || end > max || start > end) {
        throw FormatException('範囲外 ($min..$max): $p');
      }
      for (var v = start; v <= end; v += step) {
        out.add(v);
      }
    }
    if (out.isEmpty) throw FormatException('一致値がありません: $field');
    return out;
  }

  /// Generates RFC 4122 UUID v4.
  static String generateUuidV4() {
    final b = List<int>.generate(16, (_) => _rng.nextInt(256));
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    return _formatUuid(b);
  }

  /// Generates RFC 9562 time-ordered UUID v7.
  static String generateUuidV7({DateTime? now}) {
    final ms = (now ?? DateTime.now().toUtc()).millisecondsSinceEpoch;
    final b = List<int>.generate(16, (_) => _rng.nextInt(256));
    b[0] = (ms >> 40) & 0xFF;
    b[1] = (ms >> 32) & 0xFF;
    b[2] = (ms >> 24) & 0xFF;
    b[3] = (ms >> 16) & 0xFF;
    b[4] = (ms >> 8) & 0xFF;
    b[5] = ms & 0xFF;
    b[6] = (b[6] & 0x0F) | 0x70;
    b[8] = (b[8] & 0x3F) | 0x80;
    return _formatUuid(b);
  }

  /// Generates a 26-char lexicographically sortable ULID.
  static String generateUlid({DateTime? now}) {
    var ms = (now ?? DateTime.now().toUtc()).millisecondsSinceEpoch;
    final chars = List<String>.filled(26, '0');
    for (var i = 9; i >= 0; i--) {
      chars[i] = _crockford[ms % 32];
      ms ~/= 32;
    }
    for (var i = 10; i < 26; i++) {
      chars[i] = _crockford[_rng.nextInt(32)];
    }
    return chars.join();
  }

  static String generateNanoId({int length = 21}) {
    final sb = StringBuffer();
    for (var i = 0; i < length; i++) {
      sb.write(_nanoidAlphabet[_rng.nextInt(_nanoidAlphabet.length)]);
    }
    return sb.toString();
  }

  static String _formatUuid(List<int> b) {
    String hex(int start, int end) =>
        b.sublist(start, end).map((x) => x.toRadixString(16).padLeft(2, '0')).join();
    return '${hex(0, 4)}-${hex(4, 6)}-${hex(6, 8)}-${hex(8, 10)}-${hex(10, 16)}';
  }
}
