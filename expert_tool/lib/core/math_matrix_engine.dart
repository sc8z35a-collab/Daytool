import 'dart:math' as math;

class StatisticsSummary {
  const StatisticsSummary({
    required this.count,
    required this.sum,
    required this.mean,
    required this.median,
    required this.min,
    required this.max,
    required this.range,
    required this.q1,
    required this.q3,
    required this.iqr,
    required this.variancePop,
    required this.stdDevPop,
    required this.varianceSample,
    required this.stdDevSample,
    required this.rms,
    required this.skewness,
  });

  final int count;
  final double sum;
  final double mean;
  final double median;
  final double min;
  final double max;
  final double range;
  final double q1;
  final double q3;
  final double iqr;
  final double variancePop;
  final double stdDevPop;
  final double varianceSample;
  final double stdDevSample;
  final double rms;
  final double skewness;
}

class MathMatrixEngine {
  const MathMatrixEngine._();

  /// Evaluates a scientific math expression (`+ - * / ^ %`, parentheses, functions
  /// `sin cos tan asin acos atan sinh cosh tanh sqrt cbrt abs ln log log2 exp floor ceil round fact`,
  /// and constants `pi e phi tau`).
  static double evaluateExpression(String expression, {bool degrees = false}) {
    final parser = _ExprParser(expression, degrees: degrees);
    final result = parser.parse();
    if (!result.isFinite) {
      throw const FormatException('結果が有限数ではありません（ゼロ除算またはオーバーフロー）');
    }
    return result;
  }

  static StatisticsSummary computeStatistics(List<double> values) {
    if (values.isEmpty) {
      throw const FormatException('1 件以上の数値を入力してください');
    }
    final sorted = [...values]..sort();
    final n = sorted.length;
    final sum = sorted.fold<double>(0.0, (a, b) => a + b);
    final mean = sum / n;

    double percentile(double p) {
      if (n == 1) return sorted[0];
      final pos = p * (n - 1);
      final lo = pos.floor();
      final hi = pos.ceil();
      if (lo == hi) return sorted[lo];
      final frac = pos - lo;
      return sorted[lo] * (1 - frac) + sorted[hi] * frac;
    }

    final q1 = percentile(0.25);
    final median = percentile(0.5);
    final q3 = percentile(0.75);

    var sqDiffSum = 0.0;
    var cubeDiffSum = 0.0;
    var sqSum = 0.0;
    for (final v in sorted) {
      final d = v - mean;
      sqDiffSum += d * d;
      cubeDiffSum += d * d * d;
      sqSum += v * v;
    }
    final varPop = sqDiffSum / n;
    final stdPop = math.sqrt(varPop);
    final varSample = n > 1 ? sqDiffSum / (n - 1) : 0.0;
    final stdSample = math.sqrt(varSample);
    final rms = math.sqrt(sqSum / n);
    final skew = stdPop > 0 ? (cubeDiffSum / n) / (stdPop * stdPop * stdPop) : 0.0;

    return StatisticsSummary(
      count: n,
      sum: sum,
      mean: mean,
      median: median,
      min: sorted.first,
      max: sorted.last,
      range: sorted.last - sorted.first,
      q1: q1,
      q3: q3,
      iqr: q3 - q1,
      variancePop: varPop,
      stdDevPop: stdPop,
      varianceSample: varSample,
      stdDevSample: stdSample,
      rms: rms,
      skewness: skew,
    );
  }

  static List<double> parseNumberList(String raw) {
    final matches = RegExp(r'[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?').allMatches(raw);
    return matches.map((m) => double.parse(m.group(0)!)).toList(growable: false);
  }

  static List<List<double>> transpose(List<List<double>> m) {
    final r = m.length;
    final c = m.first.length;
    return List.generate(c, (j) => List.generate(r, (i) => m[i][j]));
  }

  static List<List<double>> add(List<List<double>> a, List<List<double>> b) {
    if (a.length != b.length || a.first.length != b.first.length) {
      throw const FormatException('行列のサイズが一致しません');
    }
    return List.generate(
      a.length,
      (i) => List.generate(a.first.length, (j) => a[i][j] + b[i][j]),
    );
  }

  static List<List<double>> multiply(List<List<double>> a, List<List<double>> b) {
    if (a.first.length != b.length) {
      throw const FormatException('A の列数と B の行数が一致する必要があります');
    }
    final rows = a.length;
    final cols = b.first.length;
    final inner = b.length;
    return List.generate(rows, (i) {
      return List.generate(cols, (j) {
        var acc = 0.0;
        for (var k = 0; k < inner; k++) {
          acc += a[i][k] * b[k][j];
        }
        return acc;
      });
    });
  }

  static double determinant(List<List<double>> m) {
    final n = m.length;
    if (n == 0 || m.any((row) => row.length != n)) {
      throw const FormatException('正方行列が必要です');
    }
    final a = List.generate(n, (i) => [...m[i]]);
    var det = 1.0;
    for (var col = 0; col < n; col++) {
      var pivot = col;
      for (var row = col + 1; row < n; row++) {
        if (a[row][col].abs() > a[pivot][col].abs()) pivot = row;
      }
      if (a[pivot][col].abs() < 1e-12) return 0.0;
      if (pivot != col) {
        final tmp = a[col];
        a[col] = a[pivot];
        a[pivot] = tmp;
        det = -det;
      }
      det *= a[col][col];
      for (var row = col + 1; row < n; row++) {
        final factor = a[row][col] / a[col][col];
        for (var k = col; k < n; k++) {
          a[row][k] -= factor * a[col][k];
        }
      }
    }
    return det;
  }

  static List<List<double>>? inverse(List<List<double>> m) {
    final n = m.length;
    if (n == 0 || m.any((row) => row.length != n)) return null;
    final aug = List.generate(
      n,
      (i) => [...m[i], ...List.generate(n, (j) => i == j ? 1.0 : 0.0)],
    );
    for (var col = 0; col < n; col++) {
      var pivot = col;
      for (var row = col + 1; row < n; row++) {
        if (aug[row][col].abs() > aug[pivot][col].abs()) pivot = row;
      }
      if (aug[pivot][col].abs() < 1e-12) return null;
      if (pivot != col) {
        final tmp = aug[col];
        aug[col] = aug[pivot];
        aug[pivot] = tmp;
      }
      final div = aug[col][col];
      for (var k = 0; k < 2 * n; k++) {
        aug[col][k] /= div;
      }
      for (var row = 0; row < n; row++) {
        if (row == col) continue;
        final factor = aug[row][col];
        for (var k = 0; k < 2 * n; k++) {
          aug[row][k] -= factor * aug[col][k];
        }
      }
    }
    return List.generate(n, (i) => aug[i].sublist(n));
  }

  /// Solves Ax = b via Gauss-Jordan elimination with partial pivoting.
  static List<double>? solveLinearSystem(List<List<double>> a, List<double> b) {
    final inv = inverse(a);
    if (inv == null || b.length != a.length) return null;
    return List.generate(a.length, (i) {
      var acc = 0.0;
      for (var j = 0; j < a.length; j++) {
        acc += inv[i][j] * b[j];
      }
      return acc;
    });
  }
}

class _ExprParser {
  _ExprParser(this.input, {required this.degrees});

  final String input;
  final bool degrees;
  int _pos = 0;

  double parse() {
    final val = _parseAddSub();
    _skipWs();
    if (_pos < input.length) {
      throw FormatException('予期しない文字: "${input.substring(_pos)}"');
    }
    return val;
  }

  void _skipWs() {
    while (_pos < input.length && input[_pos].trim().isEmpty) {
      _pos++;
    }
  }

  bool _consume(String ch) {
    _skipWs();
    if (_pos < input.length && input[_pos] == ch) {
      _pos++;
      return true;
    }
    return false;
  }

  double _parseAddSub() {
    var left = _parseMulDiv();
    while (true) {
      if (_consume('+')) {
        left += _parseMulDiv();
      } else if (_consume('-')) {
        left -= _parseMulDiv();
      } else {
        break;
      }
    }
    return left;
  }

  double _parseMulDiv() {
    var left = _parsePower();
    while (true) {
      if (_consume('*')) {
        left *= _parsePower();
      } else if (_consume('/')) {
        left /= _parsePower();
      } else if (_consume('%')) {
        left %= _parsePower();
      } else {
        break;
      }
    }
    return left;
  }

  double _parsePower() {
    final base = _parseUnary();
    if (_consume('^')) {
      final exp = _parsePower(); // right-associative
      return math.pow(base, exp).toDouble();
    }
    return base;
  }

  double _parseUnary() {
    if (_consume('+')) return _parseUnary();
    if (_consume('-')) return -_parseUnary();
    return _parsePostfix();
  }

  double _parsePostfix() {
    var v = _parsePrimary();
    while (_consume('!')) {
      v = _factorial(v);
    }
    return v;
  }

  double _parsePrimary() {
    _skipWs();
    if (_pos >= input.length) {
      throw const FormatException('式が途中で終了しています');
    }
    if (_consume('(')) {
      final v = _parseAddSub();
      if (!_consume(')')) {
        throw const FormatException('閉じ括弧 ")" が不足しています');
      }
      return v;
    }

    // Number literal
    final rem = input.substring(_pos);
    final numMatch = RegExp(r'^(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?').firstMatch(rem);
    if (numMatch != null) {
      _pos += numMatch.end;
      return double.parse(numMatch.group(0)!);
    }

    // Identifier (function or constant)
    final idMatch = RegExp(r'^[a-zA-Z_][a-zA-Z0-9_]*').firstMatch(rem);
    if (idMatch != null) {
      final name = idMatch.group(0)!.toLowerCase();
      _pos += idMatch.end;
      if (_consume('(')) {
        final args = <double>[];
        if (!_consume(')')) {
          args.add(_parseAddSub());
          while (_consume(',')) {
            args.add(_parseAddSub());
          }
          if (!_consume(')')) {
            throw FormatException('関数 $name の閉じ括弧がありません');
          }
        }
        return _evalFunction(name, args);
      }
      return _evalConstant(name);
    }

    throw FormatException('解析できないトークン: "${input[_pos]}"');
  }

  double _evalConstant(String name) => switch (name) {
        'pi' => math.pi,
        'e' => math.e,
        'phi' => (1 + math.sqrt(5)) / 2,
        'tau' => math.pi * 2,
        _ => throw FormatException('未知の定数: $name'),
      };

  double _evalFunction(String name, List<double> args) {
    if (args.isEmpty) throw FormatException('関数 $name に引数が必要です');
    final x = args[0];
    final rad = degrees ? x * math.pi / 180.0 : x;
    double fromRad(double r) => degrees ? r * 180.0 / math.pi : r;
    return switch (name) {
      'sin' => math.sin(rad),
      'cos' => math.cos(rad),
      'tan' => math.tan(rad),
      'asin' => fromRad(math.asin(x)),
      'acos' => fromRad(math.acos(x)),
      'atan' => fromRad(math.atan(x)),
      'atan2' => args.length >= 2 ? fromRad(math.atan2(x, args[1])) : throw const FormatException('atan2(y, x) は 2 引数です'),
      'sinh' => (math.exp(x) - math.exp(-x)) / 2,
      'cosh' => (math.exp(x) + math.exp(-x)) / 2,
      'tanh' => (math.exp(x) - math.exp(-x)) / (math.exp(x) + math.exp(-x)),
      'sqrt' => math.sqrt(x),
      'cbrt' => x < 0 ? -math.pow(-x, 1 / 3).toDouble() : math.pow(x, 1 / 3).toDouble(),
      'abs' => x.abs(),
      'ln' => math.log(x),
      'log' || 'log10' => math.log(x) / math.ln10,
      'log2' => math.log(x) / math.ln2,
      'exp' => math.exp(x),
      'floor' => x.floorToDouble(),
      'ceil' => x.ceilToDouble(),
      'round' => x.roundToDouble(),
      'pow' => args.length >= 2 ? math.pow(x, args[1]).toDouble() : throw const FormatException('pow(a, b) は 2 引数です'),
      'min' => args.reduce(math.min),
      'max' => args.reduce(math.max),
      'fact' => _factorial(x),
      _ => throw FormatException('未知の関数: $name'),
    };
  }

  static double _factorial(double x) {
    if (x < 0 || x != x.roundToDouble() || x > 170) {
      throw const FormatException('階乗は 0〜170 の整数で指定してください');
    }
    var acc = 1.0;
    for (var i = 2; i <= x.toInt(); i++) {
      acc *= i;
    }
    return acc;
  }
}
