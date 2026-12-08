import 'package:material_ui/material_ui.dart';

import '../core/color_optics_engine.dart';
import '../theme/expert_theme.dart';

class ColorOpticsScreen extends StatefulWidget {
  const ColorOpticsScreen({super.key});

  @override
  State<ColorOpticsScreen> createState() => _ColorOpticsScreenState();
}

class _ColorOpticsScreenState extends State<ColorOpticsScreen> {
  int _r = 34;
  int _g = 211;
  int _b = 238;
  final _hexCtrl = TextEditingController(text: '#22D3EE');
  final _bgHexCtrl = TextEditingController(text: '#0D1117');

  @override
  void dispose() {
    _hexCtrl.dispose();
    _bgHexCtrl.dispose();
    super.dispose();
  }

  void _syncHexFromRgb() {
    final sp = ColorOpticsEngine.analyzeRgb(_r, _g, _b);
    _hexCtrl.text = sp.hex;
  }

  @override
  Widget build(BuildContext context) {
    final fg = ColorOpticsEngine.analyzeRgb(_r, _g, _b);
    final bgParsed = ColorOpticsEngine.parseHex(_bgHexCtrl.text) ?? (r: 13, g: 17, b: 23);
    final bg = ColorOpticsEngine.analyzeRgb(bgParsed.r, bgParsed.g, bgParsed.b);
    final ratio = ColorOpticsEngine.wcagContrastRatio(fg, bg);
    final harmonies = ColorOpticsEngine.harmonyOffsets(fg, const [0, 30, 120, 180, 240, 330]);

    return Scaffold(
      appBar: AppBar(title: const Text('色空間 (OKLCH / Lab) & WCAG 解析')),
      body: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          SectionCard(
            title: 'プライマリカラー設定',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Container(
                      width: 64,
                      height: 64,
                      decoration: BoxDecoration(
                        color: Color.fromARGB(255, fg.r, fg.g, fg.b),
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: Theme.of(context).dividerColor),
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: TextField(
                        controller: _hexCtrl,
                        style: ExpertTheme.mono.copyWith(fontSize: 16, fontWeight: FontWeight.w700),
                        decoration: const InputDecoration(labelText: 'HEX (#RRGGBB)'),
                        onChanged: (v) {
                          final p = ColorOpticsEngine.parseHex(v);
                          if (p != null) {
                            setState(() {
                              _r = p.r;
                              _g = p.g;
                              _b = p.b;
                            });
                          }
                        },
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                _channelSlider('R', _r, Colors.red, (v) {
                  setState(() => _r = v);
                  _syncHexFromRgb();
                }),
                _channelSlider('G', _g, Colors.green, (v) {
                  setState(() => _g = v);
                  _syncHexFromRgb();
                }),
                _channelSlider('B', _b, Colors.blue, (v) {
                  setState(() => _b = v);
                  _syncHexFromRgb();
                }),
              ],
            ),
          ),
          const SizedBox(height: 12),
          SectionCard(
            title: '全色空間リアルタイム変換（タップでコピー）',
            child: Column(
              children: [
                KeyValueRow(label: 'HEX', value: fg.hex),
                KeyValueRow(label: 'RGB', value: 'rgb(${fg.r}, ${fg.g}, ${fg.b})'),
                KeyValueRow(
                  label: 'HSL',
                  value: 'hsl(${fg.hsl.h.toStringAsFixed(1)}°, ${fg.hsl.s.toStringAsFixed(1)}%, ${fg.hsl.l.toStringAsFixed(1)}%)',
                ),
                KeyValueRow(
                  label: 'HSV',
                  value: 'hsv(${fg.hsv.h.toStringAsFixed(1)}°, ${fg.hsv.s.toStringAsFixed(1)}%, ${fg.hsv.v.toStringAsFixed(1)}%)',
                ),
                KeyValueRow(
                  label: 'CMYK',
                  value:
                      '${fg.cmyk.c.toStringAsFixed(1)}%, ${fg.cmyk.m.toStringAsFixed(1)}%, ${fg.cmyk.y.toStringAsFixed(1)}%, ${fg.cmyk.k.toStringAsFixed(1)}%',
                ),
                KeyValueRow(
                  label: 'CIE XYZ (D65)',
                  value: 'X:${fg.xyz.x.toStringAsFixed(2)}  Y:${fg.xyz.y.toStringAsFixed(2)}  Z:${fg.xyz.z.toStringAsFixed(2)}',
                ),
                KeyValueRow(
                  label: 'CIE Lab (D65)',
                  value: 'L*:${fg.lab.l.toStringAsFixed(2)}  a*:${fg.lab.a.toStringAsFixed(2)}  b*:${fg.lab.b.toStringAsFixed(2)}',
                ),
                KeyValueRow(
                  label: 'OKLCH',
                  value: 'oklch(${fg.oklch.l.toStringAsFixed(4)} ${fg.oklch.c.toStringAsFixed(4)} ${fg.oklch.h.toStringAsFixed(1)})',
                ),
                KeyValueRow(label: '相対輝度 (Y)', value: fg.relativeLuminance.toStringAsFixed(5)),
              ],
            ),
          ),
          const SizedBox(height: 12),
          SectionCard(
            title: 'WCAG 2.1 コントラスト比検証',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  controller: _bgHexCtrl,
                  style: ExpertTheme.mono,
                  decoration: const InputDecoration(labelText: '比較背景色 HEX'),
                  onChanged: (_) => setState(() {}),
                ),
                const SizedBox(height: 10),
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: Color.fromARGB(255, bg.r, bg.g, bg.b),
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: Theme.of(context).dividerColor),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'サンプルテキスト — Contrast ${ratio.toStringAsFixed(2)} : 1',
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w700,
                          color: Color.fromARGB(255, fg.r, fg.g, fg.b),
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        'AA 通常 (≥4.5): ${ratio >= 4.5 ? "PASS" : "FAIL"}  ·  AA 大文字 (≥3.0): ${ratio >= 3.0 ? "PASS" : "FAIL"}  ·  AAA (≥7.0): ${ratio >= 7.0 ? "PASS" : "FAIL"}',
                        style: ExpertTheme.mono.copyWith(
                          fontSize: 11,
                          color: Color.fromARGB(255, fg.r, fg.g, fg.b),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          SectionCard(
            title: '配色ハーモニー（タップで HEX コピー）',
            child: Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                for (final c in harmonies)
                  InkWell(
                    onTap: () => copyWithToast(context, c.hex),
                    borderRadius: BorderRadius.circular(8),
                    child: Column(
                      children: [
                        Container(
                          width: 48,
                          height: 48,
                          decoration: BoxDecoration(
                            color: Color.fromARGB(255, c.r, c.g, c.b),
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(color: Colors.black26),
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(c.hex, style: ExpertTheme.mono.copyWith(fontSize: 10)),
                      ],
                    ),
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _channelSlider(String label, int value, Color color, ValueChanged<int> onChanged) {
    return Row(
      children: [
        SizedBox(width: 24, child: Text(label, style: ExpertTheme.mono.copyWith(fontWeight: FontWeight.w700))),
        Expanded(
          child: Slider(
            value: value.toDouble(),
            min: 0,
            max: 255,
            activeColor: color,
            onChanged: (v) => onChanged(v.round()),
          ),
        ),
        SizedBox(width: 34, child: Text('$value', style: ExpertTheme.mono.copyWith(fontSize: 12), textAlign: TextAlign.end)),
      ],
    );
  }
}
