import 'package:material_ui/material_ui.dart';

import '../core/math_matrix_engine.dart';
import '../theme/expert_theme.dart';

class ScientificMatrixScreen extends StatefulWidget {
  const ScientificMatrixScreen({super.key});

  @override
  State<ScientificMatrixScreen> createState() => _ScientificMatrixScreenState();
}

class _ScientificMatrixScreenState extends State<ScientificMatrixScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 3, vsync: this);

  // Tab 1: Expression evaluator
  final _exprCtrl = TextEditingController(text: 'sin(pi / 4)^2 + cos(pi / 4)^2 + log2(1024)');
  bool _degrees = false;
  final List<({String expr, String value})> _history = [];
  String? _exprError;
  String _exprResult = '';

  // Tab 2: Statistics
  final _statsCtrl = TextEditingController(
    text: '12.4, 15.1, 14.8, 13.9, 18.2, 14.2, 16.0, 15.5, 14.9, 19.1',
  );

  // Tab 3: Matrix (3x3 default)
  final _matACtrl = TextEditingController(text: '2, 1, -1\n-3, -1, 2\n-2, 1, 2');
  final _matBCtrl = TextEditingController(text: '1, 0, 2\n0, 3, -1\n4, 1, 1');
  final _vecBCtrl = TextEditingController(text: '8, -11, -3');
  String _matOutput = '';
  String? _matError;

  @override
  void initState() {
    super.initState();
    _evalExpr(recordHistory: false);
  }

  @override
  void dispose() {
    _tabs.dispose();
    _exprCtrl.dispose();
    _statsCtrl.dispose();
    _matACtrl.dispose();
    _matBCtrl.dispose();
    _vecBCtrl.dispose();
    super.dispose();
  }

  void _evalExpr({bool recordHistory = true}) {
    try {
      final v = MathMatrixEngine.evaluateExpression(_exprCtrl.text, degrees: _degrees);
      final formatted = v == v.roundToDouble() && v.abs() < 1e15
          ? v.toInt().toString()
          : v.toStringAsPrecision(12).replaceFirst(RegExp(r'\.?0+$'), '');
      setState(() {
        _exprResult = formatted;
        _exprError = null;
        if (recordHistory) {
          _history.insert(0, (expr: _exprCtrl.text.trim(), value: formatted));
          if (_history.length > 20) _history.removeLast();
        }
      });
    } catch (e) {
      setState(() => _exprError = e.toString());
    }
  }

  List<List<double>> _parseMatrix(String raw) {
    final rows = raw
        .trim()
        .split('\n')
        .where((l) => l.trim().isNotEmpty)
        .map((line) => MathMatrixEngine.parseNumberList(line))
        .toList(growable: false);
    if (rows.isEmpty || rows.any((r) => r.length != rows.first.length)) {
      throw const FormatException('各行の列数を揃えて入力してください（改行区切り、カンマ/空白区切り）');
    }
    return rows;
  }

  String _formatMatrix(List<List<double>> m) {
    return m
        .map((row) => row.map((v) => v.toStringAsFixed(4).padLeft(10)).join(' '))
        .join('\n');
  }

  void _runMatrixOp(String Function() op) {
    try {
      final out = op();
      setState(() {
        _matOutput = out;
        _matError = null;
      });
    } catch (e) {
      setState(() => _matError = e.toString());
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('関数電卓 / 統計 / 行列ラボ'),
        bottom: TabBar(
          controller: _tabs,
          tabs: const [
            Tab(text: '数式評価'),
            Tab(text: '統計解析'),
            Tab(text: '行列・連立方程式'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabs,
        children: [
          _buildCalcTab(context),
          _buildStatsTab(context),
          _buildMatrixTab(context),
        ],
      ),
    );
  }

  Widget _buildCalcTab(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: '高精度数式パーサ (sin/cos/ln/log2/sqrt/fact/pi/e/phi)',
          trailing: FilterChip(
            label: Text(_degrees ? 'DEG' : 'RAD', style: ExpertTheme.mono.copyWith(fontSize: 11)),
            selected: _degrees,
            onSelected: (v) {
              setState(() => _degrees = v);
              _evalExpr(recordHistory: false);
            },
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _exprCtrl,
                style: ExpertTheme.mono.copyWith(fontSize: 14),
                decoration: InputDecoration(
                  hintText: '例: sqrt(3^2 + 4^2) + 5!',
                  errorText: _exprError,
                ),
                onSubmitted: (_) => _evalExpr(),
              ),
              const SizedBox(height: 10),
              Row(
                children: [
                  Expanded(
                    child: FilledButton(
                      onPressed: _evalExpr,
                      child: const Text('計算実行 (=)'),
                    ),
                  ),
                  const SizedBox(width: 8),
                  OutlinedButton.icon(
                    onPressed: _exprResult.isEmpty ? null : () => copyWithToast(context, _exprResult),
                    icon: const Icon(Icons.copy_rounded, size: 16),
                    label: const Text('結果コピー'),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: Theme.of(context).scaffoldBackgroundColor,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: Theme.of(context).dividerColor),
                ),
                child: SelectableText(
                  _exprResult.isEmpty ? '—' : '= $_exprResult',
                  style: ExpertTheme.mono.copyWith(
                    fontSize: 22,
                    fontWeight: FontWeight.w700,
                    color: Theme.of(context).colorScheme.primary,
                  ),
                ),
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  for (final token in ['sin(', 'cos(', 'sqrt(', 'ln(', 'log2(', 'pi', 'e', 'phi', '^', '!'])
                    ActionChip(
                      label: Text(token, style: ExpertTheme.mono.copyWith(fontSize: 11.5)),
                      onPressed: () {
                        _exprCtrl.text += token;
                        _exprCtrl.selection = TextSelection.collapsed(offset: _exprCtrl.text.length);
                      },
                    ),
                ],
              ),
            ],
          ),
        ),
        if (_history.isNotEmpty) ...[
          const SizedBox(height: 12),
          SectionCard(
            title: '計算履歴',
            child: Column(
              children: [
                for (final h in _history)
                  ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    title: Text(h.expr, style: ExpertTheme.mono.copyWith(fontSize: 12)),
                    trailing: Text(
                      h.value,
                      style: ExpertTheme.mono.copyWith(
                        fontSize: 13,
                        fontWeight: FontWeight.w700,
                        color: Theme.of(context).colorScheme.primary,
                      ),
                    ),
                    onTap: () {
                      _exprCtrl.text = h.expr;
                      _evalExpr(recordHistory: false);
                    },
                  ),
              ],
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildStatsTab(BuildContext context) {
    final nums = MathMatrixEngine.parseNumberList(_statsCtrl.text);
    final stats = nums.isNotEmpty ? MathMatrixEngine.computeStatistics(nums) : null;

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: '標本データ（カンマ・空白・改行区切り）',
          child: TextField(
            controller: _statsCtrl,
            maxLines: 4,
            style: ExpertTheme.mono.copyWith(fontSize: 12.5),
            onChanged: (_) => setState(() {}),
          ),
        ),
        const SizedBox(height: 12),
        if (stats != null)
          SectionCard(
            title: '記述統計量 (n = ${stats.count})',
            child: Column(
              children: [
                KeyValueRow(label: '合計 (Sum)', value: stats.sum.toStringAsPrecision(8)),
                KeyValueRow(label: '算術平均 (Mean)', value: stats.mean.toStringAsPrecision(8)),
                KeyValueRow(label: '中央値 (Median)', value: stats.median.toStringAsPrecision(8)),
                KeyValueRow(label: '最小 / 最大', value: '${stats.min} / ${stats.max}'),
                KeyValueRow(label: '範囲 (Range)', value: stats.range.toStringAsPrecision(8)),
                KeyValueRow(label: 'Q1 / Q3 / IQR', value: '${stats.q1.toStringAsFixed(4)} / ${stats.q3.toStringAsFixed(4)} / ${stats.iqr.toStringAsFixed(4)}'),
                KeyValueRow(label: '母標準偏差 (σ)', value: stats.stdDevPop.toStringAsPrecision(8)),
                KeyValueRow(label: '標本標準偏差 (s)', value: stats.stdDevSample.toStringAsPrecision(8)),
                KeyValueRow(label: '不偏分散 (s²)', value: stats.varianceSample.toStringAsPrecision(8)),
                KeyValueRow(label: '実効値 (RMS)', value: stats.rms.toStringAsPrecision(8)),
                KeyValueRow(label: '歪度 (Skewness)', value: stats.skewness.toStringAsFixed(5)),
              ],
            ),
          ),
      ],
    );
  }

  Widget _buildMatrixTab(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: '行列 A / B・ベクトル b（Ax = b）',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _matACtrl,
                maxLines: 4,
                style: ExpertTheme.mono.copyWith(fontSize: 12.5),
                decoration: const InputDecoration(labelText: '行列 A'),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: _matBCtrl,
                maxLines: 4,
                style: ExpertTheme.mono.copyWith(fontSize: 12.5),
                decoration: const InputDecoration(labelText: '行列 B'),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: _vecBCtrl,
                style: ExpertTheme.mono.copyWith(fontSize: 12.5),
                decoration: const InputDecoration(labelText: '右辺ベクトル b (Ax = b)'),
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  FilledButton(
                    onPressed: () => _runMatrixOp(() {
                      final a = _parseMatrix(_matACtrl.text);
                      return 'det(A) = ${MathMatrixEngine.determinant(a).toStringAsPrecision(10)}';
                    }),
                    child: const Text('det(A)'),
                  ),
                  FilledButton.tonal(
                    onPressed: () => _runMatrixOp(() {
                      final a = _parseMatrix(_matACtrl.text);
                      final inv = MathMatrixEngine.inverse(a);
                      if (inv == null) throw const FormatException('特異行列（det = 0）のため逆行列が存在しません');
                      return 'A⁻¹ =\n${_formatMatrix(inv)}';
                    }),
                    child: const Text('逆行列 A⁻¹'),
                  ),
                  OutlinedButton(
                    onPressed: () => _runMatrixOp(() {
                      final a = _parseMatrix(_matACtrl.text);
                      final b = _parseMatrix(_matBCtrl.text);
                      return 'A × B =\n${_formatMatrix(MathMatrixEngine.multiply(a, b))}';
                    }),
                    child: const Text('A × B'),
                  ),
                  OutlinedButton(
                    onPressed: () => _runMatrixOp(() {
                      final a = _parseMatrix(_matACtrl.text);
                      return 'Aᵀ =\n${_formatMatrix(MathMatrixEngine.transpose(a))}';
                    }),
                    child: const Text('転置 Aᵀ'),
                  ),
                  OutlinedButton(
                    onPressed: () => _runMatrixOp(() {
                      final a = _parseMatrix(_matACtrl.text);
                      final b = MathMatrixEngine.parseNumberList(_vecBCtrl.text);
                      final x = MathMatrixEngine.solveLinearSystem(a, b);
                      if (x == null) throw const FormatException('一意解なし（サイズ不一致または det=0）');
                      return 'Ax = b の解:\n${[for (var i = 0; i < x.length; i++) 'x${i + 1} = ${x[i].toStringAsFixed(6)}'].join('\n')}';
                    }),
                    child: const Text('Ax = b 解く'),
                  ),
                ],
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: _matError != null ? '演算エラー' : '演算結果',
          trailing: _matOutput.isNotEmpty
              ? IconButton(
                  icon: const Icon(Icons.copy_rounded, size: 18),
                  onPressed: () => copyWithToast(context, _matOutput),
                )
              : null,
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: SelectableText(
              _matError ?? (_matOutput.isEmpty ? '演算ボタンを押すと結果を表示します。' : _matOutput),
              style: ExpertTheme.mono.copyWith(
                fontSize: 12.5,
                color: _matError != null ? Theme.of(context).colorScheme.error : null,
              ),
            ),
          ),
        ),
      ],
    );
  }
}
