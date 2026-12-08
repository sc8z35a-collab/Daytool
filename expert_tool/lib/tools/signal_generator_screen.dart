import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../platform/expert_native_bridge.dart';
import '../theme/expert_theme.dart';

class SignalGeneratorScreen extends StatefulWidget {
  const SignalGeneratorScreen({super.key});

  @override
  State<SignalGeneratorScreen> createState() => _SignalGeneratorScreenState();
}

class _SignalGeneratorScreenState extends State<SignalGeneratorScreen> {
  String _waveform = 'sine';
  double _frequencyHz = 440.0;
  double _gainDb = -12.0;
  double _pan = 0.0;
  bool _invertRight = false;
  double _sweepStartHz = 100.0;
  double _sweepEndHz = 4000.0;
  double _sweepSec = 5.0;
  bool _running = false;
  String? _statusMsg;

  static const _waveforms = [
    ('sine', '正弦波 (Sine)'),
    ('square', '矩形波 (Square)'),
    ('triangle', '三角波 (Tri)'),
    ('sawtooth', 'ノコギリ波 (Saw)'),
    ('white_noise', 'ホワイトノイズ'),
    ('pink_noise', 'ピンクノイズ'),
    ('sweep', '対数スイープ'),
  ];

  static const _notePresets = [
    ('60 Hz', 60.0),
    ('100 Hz', 100.0),
    ('C4 (261.6)', 261.63),
    ('A4 (440)', 440.0),
    ('1 kHz', 1000.0),
    ('4 kHz', 4000.0),
    ('10 kHz', 10000.0),
    ('15 kHz', 15000.0),
  ];

  @override
  void dispose() {
    if (_running) {
      ExpertNativeBridge.stopSignal().catchError((_) => const <String, dynamic>{});
    }
    super.dispose();
  }

  Future<void> _toggle() async {
    try {
      if (_running) {
        await ExpertNativeBridge.stopSignal();
        if (mounted) setState(() => _running = false);
      } else {
        await ExpertNativeBridge.startSignal(
          waveform: _waveform,
          frequencyHz: _frequencyHz,
          gainDb: _gainDb,
          pan: _pan,
          invertRightPhase: _invertRight,
          sweepStartHz: _sweepStartHz,
          sweepEndHz: _sweepEndHz,
          sweepDurationSec: _sweepSec,
        );
        if (mounted) {
          setState(() {
            _running = true;
            _statusMsg = null;
          });
        }
      }
    } catch (e) {
      if (mounted) setState(() => _statusMsg = 'AudioTrack 制御エラー（Android 実機で動作）: $e');
    }
  }

  Future<void> _pushUpdate() async {
    if (!_running) return;
    try {
      await ExpertNativeBridge.updateSignal(
        waveform: _waveform,
        frequencyHz: _frequencyHz,
        gainDb: _gainDb,
        pan: _pan,
        invertRightPhase: _invertRight,
        sweepStartHz: _sweepStartHz,
        sweepEndHz: _sweepEndHz,
        sweepDurationSec: _sweepSec,
      );
    } catch (_) {}
  }

  // Log-scale slider mapping [20 Hz .. 20000 Hz]
  double get _logSlider =>
      (math.log(_frequencyHz / 20.0) / math.log(20000.0 / 20.0)).clamp(0.0, 1.0);

  void _setFromLogSlider(double t) {
    final hz = 20.0 * math.pow(20000.0 / 20.0, t.clamp(0.0, 1.0));
    setState(() => _frequencyHz = double.parse(hz.toStringAsFixed(1)));
    _pushUpdate();
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final periodMs = 1000.0 / _frequencyHz;
    final wavelengthCm = (34300.0 / _frequencyHz); // c ≈ 343 m/s

    return Scaffold(
      appBar: AppBar(title: const Text('信号発振器 & 波形オシロ (48 kHz PCM)')),
      body: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          SectionCard(
            title: 'リアルタイム波形プレビュー（48,000 Hz / 16-bit Stereo）',
            trailing: Text(
              _running ? '● OUTPUT ON' : '○ STANDBY',
              style: ExpertTheme.mono.copyWith(
                fontSize: 11,
                fontWeight: FontWeight.w700,
                color: _running ? ExpertColors.accentEmerald : cs.onSurface.withValues(alpha: 0.55),
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SizedBox(
                  height: 130,
                  child: CustomPaint(
                    painter: _WaveformPainter(
                      waveform: _waveform,
                      gainLinear: math.pow(10.0, _gainDb / 20.0).toDouble(),
                      invertRight: _invertRight,
                      color: cs.primary,
                      gridColor: Theme.of(context).dividerColor,
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Text(
                      '${_frequencyHz.toStringAsFixed(1)} Hz',
                      style: ExpertTheme.mono.copyWith(fontSize: 22, fontWeight: FontWeight.w700, color: cs.primary),
                    ),
                    Text(
                      'T = ${periodMs.toStringAsFixed(3)} ms · λ ≈ ${wavelengthCm.toStringAsFixed(1)} cm',
                      style: ExpertTheme.mono.copyWith(fontSize: 11),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                FilledButton.icon(
                  onPressed: _toggle,
                  style: FilledButton.styleFrom(
                    backgroundColor: _running ? ExpertColors.accentRose : cs.primary,
                    foregroundColor: _running ? Colors.white : cs.onPrimary,
                  ),
                  icon: Icon(_running ? Icons.stop_rounded : Icons.play_arrow_rounded),
                  label: Text(_running ? '発振停止 (STOP)' : '48 kHz PCM 発振開始 (RUN)'),
                ),
                if (_statusMsg != null) ...[
                  const SizedBox(height: 8),
                  Text(_statusMsg!, style: TextStyle(fontSize: 11.5, color: cs.error)),
                ],
              ],
            ),
          ),
          const SizedBox(height: 12),
          SectionCard(
            title: '波形選択',
            child: Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                for (final w in _waveforms)
                  ChoiceChip(
                    label: Text(w.$2, style: const TextStyle(fontSize: 12)),
                    selected: _waveform == w.$1,
                    onSelected: (_) {
                      setState(() => _waveform = w.$1);
                      _pushUpdate();
                    },
                  ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          SectionCard(
            title: '周波数・ゲイン・ステレオ位相制御',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (_waveform == 'sweep') ...[
                  Text('スイープ開始: ${_sweepStartHz.round()} Hz', style: ExpertTheme.mono.copyWith(fontSize: 12)),
                  Slider(
                    value: _sweepStartHz,
                    min: 20,
                    max: 10000,
                    onChanged: (v) {
                      setState(() => _sweepStartHz = v);
                      _pushUpdate();
                    },
                  ),
                  Text('スイープ終了: ${_sweepEndHz.round()} Hz', style: ExpertTheme.mono.copyWith(fontSize: 12)),
                  Slider(
                    value: _sweepEndHz,
                    min: 50,
                    max: 20000,
                    onChanged: (v) {
                      setState(() => _sweepEndHz = v);
                      _pushUpdate();
                    },
                  ),
                  Text('周期: ${_sweepSec.toStringAsFixed(1)} 秒', style: ExpertTheme.mono.copyWith(fontSize: 12)),
                  Slider(
                    value: _sweepSec,
                    min: 1,
                    max: 30,
                    onChanged: (v) {
                      setState(() => _sweepSec = v);
                      _pushUpdate();
                    },
                  ),
                ] else ...[
                  Text('対数周波数 (20 Hz – 20 kHz)', style: ExpertTheme.mono.copyWith(fontSize: 12)),
                  Slider(
                    value: _logSlider,
                    onChanged: _setFromLogSlider,
                  ),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final p in _notePresets)
                        ActionChip(
                          label: Text(p.$1, style: ExpertTheme.mono.copyWith(fontSize: 11)),
                          onPressed: () {
                            setState(() => _frequencyHz = p.$2);
                            _pushUpdate();
                          },
                        ),
                    ],
                  ),
                ],
                const Divider(height: 18),
                Text('出力レベル: ${_gainDb.toStringAsFixed(1)} dBFS', style: ExpertTheme.mono.copyWith(fontSize: 12)),
                Slider(
                  value: _gainDb,
                  min: -60,
                  max: 0,
                  onChanged: (v) {
                    setState(() => _gainDb = v);
                    _pushUpdate();
                  },
                ),
                Text(
                  'ステレオパン: ${_pan == 0 ? "CENTER" : (_pan < 0 ? "L ${(-_pan * 100).round()}%" : "R ${(_pan * 100).round()}%")}',
                  style: ExpertTheme.mono.copyWith(fontSize: 12),
                ),
                Slider(
                  value: _pan,
                  min: -1,
                  max: 1,
                  onChanged: (v) {
                    setState(() => _pan = v);
                    _pushUpdate();
                  },
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('右チャンネル位相反転 (180° 極性テスト)', style: TextStyle(fontSize: 13)),
                  value: _invertRight,
                  onChanged: (v) {
                    setState(() => _invertRight = v);
                    _pushUpdate();
                  },
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _WaveformPainter extends CustomPainter {
  const _WaveformPainter({
    required this.waveform,
    required this.gainLinear,
    required this.invertRight,
    required this.color,
    required this.gridColor,
  });

  final String waveform;
  final double gainLinear;
  final bool invertRight;
  final Color color;
  final Color gridColor;

  @override
  void paint(Canvas canvas, Size size) {
    final gridPaint = Paint()
      ..color = gridColor
      ..strokeWidth = 0.8;
    for (var i = 1; i < 4; i++) {
      final y = size.height * i / 4;
      canvas.drawLine(Offset(0, y), Offset(size.width, y), gridPaint);
    }
    for (var i = 1; i < 8; i++) {
      final x = size.width * i / 8;
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), gridPaint);
    }

    final midY = size.height / 2;
    final amp = (size.height * 0.42) * gainLinear.clamp(0.08, 1.0);
    final path = Path();
    const samples = 240;
    final rng = math.Random(42);
    for (var i = 0; i <= samples; i++) {
      final t = i / samples;
      final phase = (t * 3.0) % 1.0;
      final double yNorm = switch (waveform) {
        'square' => phase < 0.5 ? 1.0 : -1.0,
        'triangle' => 4.0 * (phase - 0.5).abs() - 1.0,
        'sawtooth' => 2.0 * phase - 1.0,
        'white_noise' => rng.nextDouble() * 2.0 - 1.0,
        'pink_noise' => (rng.nextDouble() + rng.nextDouble() - 1.0) * 0.8,
        'sweep' => math.sin(2 * math.pi * (t * t * 6.0 + t)),
        _ => math.sin(2 * math.pi * phase),
      };
      final x = t * size.width;
      final y = midY - yNorm * amp;
      if (i == 0) {
        path.moveTo(x, y);
      } else {
        path.lineTo(x, y);
      }
    }

    final wavePaint = Paint()
      ..color = color
      ..strokeWidth = 2.0
      ..style = PaintingStyle.stroke;
    canvas.drawPath(path, wavePaint);

    if (invertRight) {
      final invPath = Path();
      for (var i = 0; i <= samples; i++) {
        final t = i / samples;
        final phase = (t * 3.0) % 1.0;
        final double yNorm = switch (waveform) {
          'square' => phase < 0.5 ? -1.0 : 1.0,
          'triangle' => -(4.0 * (phase - 0.5).abs() - 1.0),
          'sawtooth' => -(2.0 * phase - 1.0),
          _ => -math.sin(2 * math.pi * phase),
        };
        final x = t * size.width;
        final y = midY - yNorm * amp;
        if (i == 0) {
          invPath.moveTo(x, y);
        } else {
          invPath.lineTo(x, y);
        }
      }
      canvas.drawPath(
        invPath,
        Paint()
          ..color = ExpertColors.accentAmber.withValues(alpha: 0.7)
          ..strokeWidth = 1.4
          ..style = PaintingStyle.stroke,
      );
    }
  }

  @override
  bool shouldRepaint(covariant _WaveformPainter oldDelegate) =>
      oldDelegate.waveform != waveform ||
      oldDelegate.gainLinear != gainLinear ||
      oldDelegate.invertRight != invertRight;
}
