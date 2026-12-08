import 'package:material_ui/material_ui.dart';

import '../core/electronics_unit_engine.dart';
import '../theme/expert_theme.dart';

class ElectronicsUnitScreen extends StatefulWidget {
  const ElectronicsUnitScreen({super.key});

  @override
  State<ElectronicsUnitScreen> createState() => _ElectronicsUnitScreenState();
}

class _ElectronicsUnitScreenState extends State<ElectronicsUnitScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 3, vsync: this);

  // Tab 1: Circuits
  final _voltageCtrl = TextEditingController(text: '5.0');
  final _currentMaCtrl = TextEditingController(text: '20');
  final _ledVfCtrl = TextEditingController(text: '2.1');
  final _rcOhmCtrl = TextEditingController(text: '10000');
  final _rcUfCtrl = TextEditingController(text: '0.1');
  final _parallelCtrl = TextEditingController(text: '1000, 2200, 4700');
  final _dbCtrl = TextEditingController(text: '6');

  // Tab 2: Resistor Color Code
  bool _fiveBand = false;
  int _b1 = 1; // Brown (1)
  int _b2 = 0; // Black (0)
  int _b3 = 0; // Black (0)
  int _mulIdx = 2; // Red (x100 -> 1k)
  int _tolIdx = 10; // Gold (±5%)

  // Tab 3: Engineering Unit Converter
  String _unitCategory = ElectronicsUnitEngine.unitCategories.keys.first;
  int _fromIdx = 0;
  int _toIdx = 4;
  final _unitValCtrl = TextEditingController(text: '1000');

  @override
  void dispose() {
    _tabs.dispose();
    _voltageCtrl.dispose();
    _currentMaCtrl.dispose();
    _ledVfCtrl.dispose();
    _rcOhmCtrl.dispose();
    _rcUfCtrl.dispose();
    _parallelCtrl.dispose();
    _dbCtrl.dispose();
    _unitValCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('電気回路 / 抵抗コード / 工学単位'),
        bottom: TabBar(
          controller: _tabs,
          tabs: const [
            Tab(text: '電気回路 / dB'),
            Tab(text: '抵抗カラーコード'),
            Tab(text: 'SI / IEC 単位変換'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabs,
        children: [
          _buildCircuitsTab(context),
          _buildResistorTab(context),
          _buildUnitsTab(context),
        ],
      ),
    );
  }

  Widget _buildCircuitsTab(BuildContext context) {
    final vs = double.tryParse(_voltageCtrl.text) ?? 0;
    final iMa = double.tryParse(_currentMaCtrl.text) ?? 0;
    final vf = double.tryParse(_ledVfCtrl.text) ?? 0;
    final iA = iMa / 1000.0;
    final ohmR = iA > 0 ? vs / iA : 0.0;
    final powerW = vs * iA;
    final led = ElectronicsUnitEngine.ledResistor(supplyV: vs, forwardV: vf, currentMa: iMa);

    final rcR = double.tryParse(_rcOhmCtrl.text) ?? 0;
    final rcC = (double.tryParse(_rcUfCtrl.text) ?? 0) * 1e-6;
    final fc = ElectronicsUnitEngine.rcCutoffHz(rcR, rcC);
    final tauMs = rcR * rcC * 1000.0;

    final parallelList = _parallelCtrl.text
        .split(RegExp(r'[\s,;]+'))
        .map((s) => double.tryParse(s))
        .whereType<double>()
        .toList();
    final rParallel = ElectronicsUnitEngine.parallelResistance(parallelList);
    final rSeries = parallelList.fold<double>(0.0, (a, b) => a + b);

    final db = double.tryParse(_dbCtrl.text) ?? 0;

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: 'オームの法則 & LED 電流制限抵抗',
          child: Column(
            children: [
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _voltageCtrl,
                      keyboardType: const TextInputType.numberWithOptions(decimal: true),
                      style: ExpertTheme.mono,
                      decoration: const InputDecoration(labelText: '電源電圧 Vs (V)'),
                      onChanged: (_) => setState(() {}),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: TextField(
                      controller: _currentMaCtrl,
                      keyboardType: const TextInputType.numberWithOptions(decimal: true),
                      style: ExpertTheme.mono,
                      decoration: const InputDecoration(labelText: '電流 I (mA)'),
                      onChanged: (_) => setState(() {}),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: TextField(
                      controller: _ledVfCtrl,
                      keyboardType: const TextInputType.numberWithOptions(decimal: true),
                      style: ExpertTheme.mono,
                      decoration: const InputDecoration(labelText: 'LED Vf (V)'),
                      onChanged: (_) => setState(() {}),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              KeyValueRow(label: '負荷抵抗 R = V/I', value: ElectronicsUnitEngine.formatSi(ohmR, 'Ω')),
              KeyValueRow(label: '消費電力 P = V·I', value: ElectronicsUnitEngine.formatSi(powerW, 'W')),
              KeyValueRow(
                label: 'LED 直列抵抗',
                value:
                    '${ElectronicsUnitEngine.formatSi(led.resistanceOhms, 'Ω')} (抵抗損失 ${ElectronicsUnitEngine.formatSi(led.resistorPowerW, 'W')})',
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'RC ローパス / ハイパス フィルタ遮断周波数',
          child: Column(
            children: [
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _rcOhmCtrl,
                      keyboardType: const TextInputType.numberWithOptions(decimal: true),
                      style: ExpertTheme.mono,
                      decoration: const InputDecoration(labelText: '抵抗 R (Ω)'),
                      onChanged: (_) => setState(() {}),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: TextField(
                      controller: _rcUfCtrl,
                      keyboardType: const TextInputType.numberWithOptions(decimal: true),
                      style: ExpertTheme.mono,
                      decoration: const InputDecoration(labelText: '容量 C (µF)'),
                      onChanged: (_) => setState(() {}),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              KeyValueRow(label: '遮断周波数 fc (-3dB)', value: ElectronicsUnitEngine.formatSi(fc, 'Hz')),
              KeyValueRow(label: '時定数 τ = R·C', value: '${tauMs.toStringAsPrecision(5)} ms'),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: '直列・並列合成抵抗 & デシベル (dB) 変換',
          child: Column(
            children: [
              TextField(
                controller: _parallelCtrl,
                style: ExpertTheme.mono,
                decoration: const InputDecoration(labelText: '抵抗値群 Ω（カンマ区切り）'),
                onChanged: (_) => setState(() {}),
              ),
              const SizedBox(height: 8),
              KeyValueRow(label: '並列合成 R∥', value: ElectronicsUnitEngine.formatSi(rParallel, 'Ω')),
              KeyValueRow(label: '直列合成 RΣ', value: ElectronicsUnitEngine.formatSi(rSeries, 'Ω')),
              const Divider(height: 16),
              TextField(
                controller: _dbCtrl,
                keyboardType: const TextInputType.numberWithOptions(decimal: true, signed: true),
                style: ExpertTheme.mono,
                decoration: const InputDecoration(labelText: 'dB 値'),
                onChanged: (_) => setState(() {}),
              ),
              const SizedBox(height: 8),
              KeyValueRow(
                label: '電力比 (10^(dB/10))',
                value: '${ElectronicsUnitEngine.dbToPowerRatio(db).toStringAsPrecision(6)} ×',
              ),
              KeyValueRow(
                label: '電圧/振幅比 (10^(dB/20))',
                value: '${ElectronicsUnitEngine.dbToVoltageRatio(db).toStringAsPrecision(6)} ×',
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildResistorTab(BuildContext context) {
    final colors = ElectronicsUnitEngine.resistorColors;
    final digits = colors.where((c) => c.digit != null).toList();
    final tolColors = colors.where((c) => c.tolerancePercent != null).toList();
    final mulColor = colors[_mulIdx];
    final tolColor = colors[_tolIdx];

    final res = ElectronicsUnitEngine.decodeResistor(
      band1Digit: _b1,
      band2Digit: _b2,
      band3Digit: _fiveBand ? _b3 : null,
      multiplier: mulColor.multiplier ?? 1.0,
      tolerancePercent: tolColor.tolerancePercent ?? 5.0,
    );

    final bandArgbs = [
      colors[_b1].argb,
      colors[_b2].argb,
      if (_fiveBand) colors[_b3].argb,
      mulColor.argb,
      tolColor.argb,
    ];

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: '抵抗器カラーコード デコーダ',
          trailing: SegmentedButton<bool>(
            segments: const [
              ButtonSegment(value: false, label: Text('4帯')),
              ButtonSegment(value: true, label: Text('5帯')),
            ],
            selected: {_fiveBand},
            onSelectionChanged: (s) => setState(() => _fiveBand = s.first),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              // Visual resistor body
              Container(
                height: 64,
                alignment: Alignment.center,
                child: Row(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    Container(width: 36, height: 4, color: Colors.grey.shade400),
                    Container(
                      width: 210,
                      height: 46,
                      decoration: BoxDecoration(
                        color: const Color(0xFFD9B98B),
                        borderRadius: BorderRadius.circular(14),
                        border: Border.all(color: Colors.black26),
                      ),
                      child: Row(
                        mainAxisAlignment: MainAxisAlignment.spaceEvenly,
                        children: [
                          for (final argb in bandArgbs)
                            Container(width: 14, height: 46, color: Color(argb)),
                        ],
                      ),
                    ),
                    Container(width: 36, height: 4, color: Colors.grey.shade400),
                  ],
                ),
              ),
              const SizedBox(height: 10),
              Center(
                child: SelectableText(
                  res.formatted,
                  style: ExpertTheme.mono.copyWith(
                    fontSize: 22,
                    fontWeight: FontWeight.w700,
                    color: Theme.of(context).colorScheme.primary,
                  ),
                ),
              ),
              const SizedBox(height: 6),
              KeyValueRow(
                label: '許容範囲',
                value:
                    '${ElectronicsUnitEngine.formatSi(res.minOhms, 'Ω')} 〜 ${ElectronicsUnitEngine.formatSi(res.maxOhms, 'Ω')}',
              ),
              const Divider(height: 16),
              _colorDropdown('第 1 帯', _b1, digits.map((c) => (colors.indexOf(c), c)).toList(), (v) => setState(() => _b1 = v)),
              _colorDropdown('第 2 帯', _b2, digits.map((c) => (colors.indexOf(c), c)).toList(), (v) => setState(() => _b2 = v)),
              if (_fiveBand)
                _colorDropdown('第 3 帯', _b3, digits.map((c) => (colors.indexOf(c), c)).toList(), (v) => setState(() => _b3 = v)),
              _colorDropdown('乗数帯', _mulIdx, [for (var i = 0; i < colors.length; i++) (i, colors[i])], (v) => setState(() => _mulIdx = v)),
              _colorDropdown('許容差帯', _tolIdx, tolColors.map((c) => (colors.indexOf(c), c)).toList(), (v) => setState(() => _tolIdx = v)),
            ],
          ),
        ),
      ],
    );
  }

  Widget _colorDropdown(
    String label,
    int currentIdx,
    List<(int, ResistorBandColor)> options,
    ValueChanged<int> onChanged,
  ) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        children: [
          SizedBox(width: 84, child: Text(label, style: const TextStyle(fontSize: 12.5))),
          Expanded(
            child: DropdownButton<int>(
              isExpanded: true,
              value: options.any((o) => o.$1 == currentIdx) ? currentIdx : options.first.$1,
              items: [
                for (final opt in options)
                  DropdownMenuItem(
                    value: opt.$1,
                    child: Row(
                      children: [
                        Container(
                          width: 14,
                          height: 14,
                          decoration: BoxDecoration(
                            color: Color(opt.$2.argb),
                            borderRadius: BorderRadius.circular(3),
                            border: Border.all(color: Colors.black26),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Text(opt.$2.nameJa, style: const TextStyle(fontSize: 12.5)),
                      ],
                    ),
                  ),
              ],
              onChanged: (v) {
                if (v != null) onChanged(v);
              },
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildUnitsTab(BuildContext context) {
    final units = ElectronicsUnitEngine.unitCategories[_unitCategory]!;
    final safeFrom = _fromIdx.clamp(0, units.length - 1);
    final safeTo = _toIdx.clamp(0, units.length - 1);
    final val = double.tryParse(_unitValCtrl.text) ?? 0.0;
    final converted = ElectronicsUnitEngine.convertUnit(val, units[safeFrom], units[safeTo]);

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: 'SI / IEC 工学単位変換',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              DropdownButton<String>(
                isExpanded: true,
                value: _unitCategory,
                items: [
                  for (final k in ElectronicsUnitEngine.unitCategories.keys)
                    DropdownMenuItem(value: k, child: Text(k)),
                ],
                onChanged: (v) {
                  if (v != null) {
                    setState(() {
                      _unitCategory = v;
                      _fromIdx = 0;
                      _toIdx = 1;
                    });
                  }
                },
              ),
              const SizedBox(height: 8),
              TextField(
                controller: _unitValCtrl,
                keyboardType: const TextInputType.numberWithOptions(decimal: true, signed: true),
                style: ExpertTheme.mono.copyWith(fontSize: 16),
                decoration: InputDecoration(labelText: '入力値 (${units[safeFrom].symbol})'),
                onChanged: (_) => setState(() {}),
              ),
              const SizedBox(height: 8),
              Row(
                children: [
                  Expanded(
                    child: DropdownButton<int>(
                      isExpanded: true,
                      value: safeFrom,
                      items: [
                        for (var i = 0; i < units.length; i++)
                          DropdownMenuItem(value: i, child: Text('${units[i].symbol} (${units[i].labelJa})', overflow: TextOverflow.ellipsis)),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _fromIdx = v);
                      },
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.swap_horiz_rounded),
                    onPressed: () => setState(() {
                      final tmp = _fromIdx;
                      _fromIdx = _toIdx;
                      _toIdx = tmp;
                    }),
                  ),
                  Expanded(
                    child: DropdownButton<int>(
                      isExpanded: true,
                      value: safeTo,
                      items: [
                        for (var i = 0; i < units.length; i++)
                          DropdownMenuItem(value: i, child: Text('${units[i].symbol} (${units[i].labelJa})', overflow: TextOverflow.ellipsis)),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _toIdx = v);
                      },
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: Theme.of(context).scaffoldBackgroundColor,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: Theme.of(context).dividerColor),
                ),
                child: SelectableText(
                  '${converted.toStringAsPrecision(10).replaceFirst(RegExp(r'\.?0+$'), '')} ${units[safeTo].symbol}',
                  style: ExpertTheme.mono.copyWith(
                    fontSize: 20,
                    fontWeight: FontWeight.w700,
                    color: Theme.of(context).colorScheme.primary,
                  ),
                ),
              ),
              const Divider(height: 20),
              for (final u in units)
                KeyValueRow(
                  label: u.symbol,
                  value: ElectronicsUnitEngine.convertUnit(val, units[safeFrom], u)
                      .toStringAsPrecision(8)
                      .replaceFirst(RegExp(r'\.?0+$'), ''),
                ),
            ],
          ),
        ),
      ],
    );
  }
}
