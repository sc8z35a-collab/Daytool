import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../platform/expert_native_bridge.dart';
import '../theme/expert_theme.dart';

class SensorTelemetryScreen extends StatefulWidget {
  const SensorTelemetryScreen({super.key});

  @override
  State<SensorTelemetryScreen> createState() => _SensorTelemetryScreenState();
}

class _SensorTelemetryScreenState extends State<SensorTelemetryScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 2, vsync: this);
  StreamSubscription<Map<String, dynamic>>? _sub;
  Map<String, dynamic> _latest = const {};
  List<Map<String, dynamic>> _sensorList = const [];
  final List<double> _accelMagHistory = [];
  final List<double> _gyroMagHistory = [];
  String? _streamError;
  bool _paused = false;

  @override
  void initState() {
    super.initState();
    _loadSensors();
    _startStream();
  }

  Future<void> _loadSensors() async {
    try {
      final list = await ExpertNativeBridge.listSensors();
      if (mounted) setState(() => _sensorList = list);
    } catch (e) {
      if (mounted) setState(() => _streamError = 'センサー一覧取得エラー（Android 実機で動作）: $e');
    }
  }

  void _startStream() {
    _sub?.cancel();
    _sub = ExpertNativeBridge.sensorStream().listen(
      (data) {
        if (!mounted || _paused) return;
        setState(() {
          _latest = data;
          _streamError = null;
          final accel = data['accel'] as Map<String, dynamic>?;
          if (accel != null) {
            final mag = (accel['magnitude'] as num?)?.toDouble();
            if (mag != null) {
              _accelMagHistory.add(mag);
              if (_accelMagHistory.length > 100) _accelMagHistory.removeAt(0);
            }
          }
          final gyro = data['gyro'] as Map<String, dynamic>?;
          if (gyro != null) {
            final mag = (gyro['magnitude'] as num?)?.toDouble();
            if (mag != null) {
              _gyroMagHistory.add(mag);
              if (_gyroMagHistory.length > 100) _gyroMagHistory.removeAt(0);
            }
          }
        });
      },
      onError: (Object e) {
        if (mounted) setState(() => _streamError = 'センサーストリームエラー: $e');
      },
    );
  }

  @override
  void dispose() {
    _sub?.cancel();
    _tabs.dispose();
    super.dispose();
  }

  String _formatSnapshotCsv() {
    final sb = StringBuffer('sensor,key,value\n');
    _latest.forEach((k, v) {
      if (v is Map) {
        v.forEach((mk, mv) => sb.writeln('$k,$mk,$mv'));
      } else {
        sb.writeln('meta,$k,$v');
      }
    });
    return sb.toString();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('ライブセンサー & 計測オシロ'),
        actions: [
          IconButton(
            tooltip: _paused ? '再開' : '一時停止',
            icon: Icon(_paused ? Icons.play_arrow_rounded : Icons.pause_rounded),
            onPressed: () => setState(() => _paused = !_paused),
          ),
          IconButton(
            tooltip: '現在値を CSV コピー',
            icon: const Icon(Icons.copy_rounded),
            onPressed: () => copyWithToast(context, _formatSnapshotCsv(), label: 'センサー計測 CSV をコピーしました'),
          ),
        ],
        bottom: TabBar(
          controller: _tabs,
          tabs: [
            const Tab(text: 'リアルタイム計測'),
            Tab(text: '搭載センサー一覧 (${_sensorList.length})'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabs,
        children: [
          _buildLiveTab(context),
          _buildInventoryTab(context),
        ],
      ),
    );
  }

  Widget _buildLiveTab(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final accel = _latest['accel'] as Map<String, dynamic>?;
    final gyro = _latest['gyro'] as Map<String, dynamic>?;
    final mag = _latest['mag'] as Map<String, dynamic>?;
    final orient = _latest['orientation'] as Map<String, dynamic>?;
    final pressure = _latest['pressure'] as Map<String, dynamic>?;
    final light = _latest['light'] as Map<String, dynamic>?;
    final prox = _latest['proximity'] as Map<String, dynamic>?;

    String fmt3(Map<String, dynamic>? m, String unit) {
      if (m == null) return '待機中 / 非搭載';
      final x = (m['x'] as num?)?.toDouble() ?? 0;
      final y = (m['y'] as num?)?.toDouble() ?? 0;
      final z = (m['z'] as num?)?.toDouble() ?? 0;
      final norm = (m['magnitude'] as num?)?.toDouble();
      final normStr = norm != null ? '  |v|=${norm.toStringAsFixed(2)}' : '';
      return 'X:${x.toStringAsFixed(2)}  Y:${y.toStringAsFixed(2)}  Z:${z.toStringAsFixed(2)}$normStr $unit';
    }

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        if (_streamError != null)
          Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: SectionCard(
              title: 'センサー状態',
              child: Text(_streamError!, style: const TextStyle(fontSize: 12)),
            ),
          ),
        SectionCard(
          title: '加速度ノルム |a| (m/s²) リアルタイム波形',
          child: SizedBox(
            height: 110,
            child: CustomPaint(
              painter: _SparklinePainter(
                values: _accelMagHistory,
                minVal: 0,
                maxVal: 25,
                color: cs.primary,
                gridColor: Theme.of(context).dividerColor,
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'ジャイロ角速度ノルム |ω| (rad/s) 波形',
          child: SizedBox(
            height: 90,
            child: CustomPaint(
              painter: _SparklinePainter(
                values: _gyroMagHistory,
                minVal: 0,
                maxVal: 8,
                color: ExpertColors.accentAmber,
                gridColor: Theme.of(context).dividerColor,
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: '慣性・姿勢・環境センサー実測値',
          child: Column(
            children: [
              KeyValueRow(label: '加速度 (m/s²)', value: fmt3(accel, '')),
              KeyValueRow(label: 'ジャイロ (rad/s)', value: fmt3(gyro, '')),
              KeyValueRow(label: '磁気 (µT)', value: fmt3(mag, '')),
              KeyValueRow(
                label: '方位 / ピッチ / ロール',
                value: orient == null
                    ? '待機中'
                    : '${((orient['azimuthDeg'] as num?)?.toDouble() ?? 0).toStringAsFixed(1)}° / '
                        '${((orient['pitchDeg'] as num?)?.toDouble() ?? 0).toStringAsFixed(1)}° / '
                        '${((orient['rollDeg'] as num?)?.toDouble() ?? 0).toStringAsFixed(1)}°',
              ),
              KeyValueRow(
                label: '気圧 / 推定高度',
                value: pressure == null
                    ? '気圧センサー非搭載'
                    : '${((pressure['hPa'] as num?)?.toDouble() ?? 0).toStringAsFixed(2)} hPa · '
                        '${((pressure['altitudeM'] as num?)?.toDouble() ?? 0).toStringAsFixed(1)} m',
              ),
              KeyValueRow(
                label: '照度 (Lux)',
                value: light == null ? '待機中' : '${((light['lux'] as num?)?.toDouble() ?? 0).toStringAsFixed(1)} lx',
              ),
              KeyValueRow(
                label: '近接 (Proximity)',
                value: prox == null ? '待機中' : '${((prox['cm'] as num?)?.toDouble() ?? 0).toStringAsFixed(1)} cm',
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildInventoryTab(BuildContext context) {
    if (_sensorList.isEmpty) {
      return const Center(child: Text('センサー一覧を取得できませんでした'));
    }
    return ListView.separated(
      padding: const EdgeInsets.all(14),
      itemCount: _sensorList.length,
      separatorBuilder: (_, _) => const SizedBox(height: 8),
      itemBuilder: (context, idx) {
        final s = _sensorList[idx];
        return Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '${s['name']}',
                  style: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 2),
                Text(
                  '${s['typeLabel']} · ${s['vendor']}',
                  style: TextStyle(
                    fontSize: 11.5,
                    color: Theme.of(context).colorScheme.primary,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  'Range: ${s['maxRange']} · Res: ${s['resolution']} · Power: ${s['powerMa']} mA · MinDelay: ${s['minDelayUs']} µs',
                  style: ExpertTheme.mono.copyWith(fontSize: 11),
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}

class _SparklinePainter extends CustomPainter {
  const _SparklinePainter({
    required this.values,
    required this.minVal,
    required this.maxVal,
    required this.color,
    required this.gridColor,
  });

  final List<double> values;
  final double minVal;
  final double maxVal;
  final Color color;
  final Color gridColor;

  @override
  void paint(Canvas canvas, Size size) {
    final gp = Paint()
      ..color = gridColor
      ..strokeWidth = 0.7;
    for (var i = 1; i < 4; i++) {
      final y = size.height * i / 4;
      canvas.drawLine(Offset(0, y), Offset(size.width, y), gp);
    }
    if (values.length < 2) return;
    final path = Path();
    final span = (maxVal - minVal).clamp(1e-6, double.infinity);
    for (var i = 0; i < values.length; i++) {
      final x = size.width * i / (values.length - 1);
      final norm = ((values[i] - minVal) / span).clamp(0.0, 1.0);
      final y = size.height * (1.0 - norm);
      if (i == 0) {
        path.moveTo(x, y);
      } else {
        path.lineTo(x, y);
      }
    }
    canvas.drawPath(
      path,
      Paint()
        ..color = color
        ..strokeWidth = 2.0
        ..style = PaintingStyle.stroke,
    );
  }

  @override
  bool shouldRepaint(covariant _SparklinePainter oldDelegate) => true;
}
