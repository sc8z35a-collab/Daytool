import 'dart:convert';

import 'package:material_ui/material_ui.dart';

import '../platform/expert_native_bridge.dart';
import '../theme/expert_theme.dart';

class HardwareInspectorScreen extends StatefulWidget {
  const HardwareInspectorScreen({super.key});

  @override
  State<HardwareInspectorScreen> createState() => _HardwareInspectorScreenState();
}

class _HardwareInspectorScreenState extends State<HardwareInspectorScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 2, vsync: this);
  Map<String, dynamic>? _sys;
  List<Map<String, dynamic>> _codecs = const [];
  String _codecFilter = '';
  bool _hwOnly = false;
  bool _encodersOnly = false;
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  @override
  void dispose() {
    _tabs.dispose();
    super.dispose();
  }

  Future<void> _refresh() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final results = await Future.wait([
        ExpertNativeBridge.probeSystemInfo(),
        ExpertNativeBridge.probeMediaCodecs(),
      ]);
      if (!mounted) return;
      setState(() {
        _sys = results[0] as Map<String, dynamic>;
        _codecs = results[1] as List<Map<String, dynamic>>;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = 'ハードウェア情報取得失敗（Android 実機で動作）: $e';
        _loading = false;
      });
    }
  }

  String _fmtBytes(num? bytes) {
    if (bytes == null) return '—';
    final gb = bytes.toDouble() / (1024 * 1024 * 1024);
    if (gb >= 1) return '${gb.toStringAsFixed(2)} GiB';
    final mb = bytes.toDouble() / (1024 * 1024);
    return '${mb.toStringAsFixed(1)} MiB';
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('ハードウェア / SoC / MediaCodec 解析'),
        actions: [
          IconButton(
            tooltip: '再計測',
            icon: const Icon(Icons.refresh_rounded),
            onPressed: _refresh,
          ),
          IconButton(
            tooltip: 'JSON レポートコピー',
            icon: const Icon(Icons.copy_rounded),
            onPressed: _sys == null
                ? null
                : () => copyWithToast(
                      context,
                      const JsonEncoder.withIndent('  ').convert({
                        'system': _sys,
                        'codecsCount': _codecs.length,
                      }),
                      label: 'ハードウェア JSON をコピーしました',
                    ),
          ),
        ],
        bottom: TabBar(
          controller: _tabs,
          tabs: [
            const Tab(text: 'SoC / RAM / 電源 / 画面'),
            Tab(text: 'MediaCodec (${_codecs.length})'),
          ],
        ),
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : _error != null
              ? Center(child: Padding(padding: const EdgeInsets.all(20), child: Text(_error!)))
              : TabBarView(
                  controller: _tabs,
                  children: [
                    _buildSystemTab(context),
                    _buildCodecsTab(context),
                  ],
                ),
    );
  }

  Widget _buildSystemTab(BuildContext context) {
    final dev = (_sys?['device'] as Map<String, dynamic>?) ?? const {};
    final os = (_sys?['os'] as Map<String, dynamic>?) ?? const {};
    final cpu = (_sys?['cpu'] as Map<String, dynamic>?) ?? const {};
    final mem = (_sys?['memory'] as Map<String, dynamic>?) ?? const {};
    final storage = (_sys?['storage'] as Map<String, dynamic>?) ?? const {};
    final bat = (_sys?['battery'] as Map<String, dynamic>?) ?? const {};
    final disp = (_sys?['display'] as Map<String, dynamic>?) ?? const {};
    final freqs = (cpu['frequencies'] as List?)?.cast<Map<String, dynamic>>() ?? const [];

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: '端末・SoC・ABI',
          child: Column(
            children: [
              KeyValueRow(label: 'メーカー / モデル', value: '${dev['manufacturer']} ${dev['model']}'),
              KeyValueRow(label: 'SoC / Board', value: '${dev['socManufacturer']} ${dev['socModel']} (${dev['board']})'),
              KeyValueRow(label: '対応 ABI', value: ((dev['abis'] as List?) ?? const []).join(', ')),
              KeyValueRow(label: 'Android / SDK', value: 'Android ${os['androidRelease']} (API ${os['sdkInt']})'),
              KeyValueRow(label: 'OpenGL ES', value: '${os['glEsVersion']}'),
              KeyValueRow(label: 'セキュリティパッチ', value: '${os['securityPatch']}'),
              KeyValueRow(label: 'カーネル', value: '${os['kernel']}'),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'CPU コア周波数 (${cpu['cores'] ?? 0} Cores)',
          child: Column(
            children: [
              for (final f in freqs)
                KeyValueRow(
                  label: 'CPU #${f['core']}',
                  value:
                      'cur: ${_khz(f['curKhz'])} / max: ${_khz(f['maxKhz'])} / min: ${_khz(f['minKhz'])}',
                ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'メモリ・ストレージ・バッテリー',
          child: Column(
            children: [
              KeyValueRow(label: '総 RAM / 空き', value: '${_fmtBytes(mem['totalBytes'] as num?)} / ${_fmtBytes(mem['availBytes'] as num?)}'),
              KeyValueRow(label: '内部ストレージ', value: '使用 ${_fmtBytes(storage['usedBytes'] as num?)} / 総容量 ${_fmtBytes(storage['totalBytes'] as num?)}'),
              KeyValueRow(label: 'バッテリー残量', value: '${((bat['percent'] as num?)?.toDouble() ?? 0).toStringAsFixed(0)}% (${bat['status']})'),
              KeyValueRow(label: '電圧 / 温度', value: '${bat['voltageMv']} mV · ${((bat['temperatureC'] as num?)?.toDouble() ?? 0).toStringAsFixed(1)} °C'),
              KeyValueRow(label: '瞬時電流 / 種類', value: '${bat['currentNowUa']} µA · ${bat['technology']}'),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'ディスプレイ実測',
          child: Column(
            children: [
              KeyValueRow(label: '実解像度', value: '${disp['widthPx']} × ${disp['heightPx']} px'),
              KeyValueRow(label: '密度 (DPI)', value: '${disp['densityDpi']} dpi (×${((disp['density'] as num?)?.toDouble() ?? 0).toStringAsFixed(2)})'),
              KeyValueRow(label: '現在リフレッシュ', value: '${((disp['refreshRateHz'] as num?)?.toDouble() ?? 0).toStringAsFixed(1)} Hz'),
              KeyValueRow(label: '対応レート一覧', value: ((disp['supportedRefreshRates'] as List?) ?? const []).join(' / ')),
              KeyValueRow(
                label: 'HDR 対応',
                value: ((disp['hdrTypes'] as List?) ?? const []).isEmpty
                    ? 'SDR のみ'
                    : ((disp['hdrTypes'] as List?) ?? const []).join(', '),
              ),
            ],
          ),
        ),
      ],
    );
  }

  String _khz(Object? raw) {
    final v = (raw as num?)?.toInt() ?? -1;
    if (v <= 0) return '—';
    return '${(v / 1000.0).toStringAsFixed(0)} MHz';
  }

  Widget _buildCodecsTab(BuildContext context) {
    final q = _codecFilter.trim().toLowerCase();
    final filtered = _codecs.where((c) {
      if (_hwOnly && c['isHardware'] != true) return false;
      if (_encodersOnly && c['isEncoder'] != true) return false;
      if (q.isEmpty) return true;
      final name = (c['name'] ?? '').toString().toLowerCase();
      final types = ((c['types'] as List?) ?? const [])
          .map((t) => (t as Map)['mime'].toString().toLowerCase())
          .join(' ');
      return name.contains(q) || types.contains(q);
    }).toList(growable: false);

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(14, 12, 14, 6),
          child: Column(
            children: [
              TextField(
                decoration: const InputDecoration(
                  prefixIcon: Icon(Icons.search_rounded, size: 18),
                  hintText: 'コーデック名 / MIME で絞り込み (例: hevc, av01, aac)',
                ),
                onChanged: (v) => setState(() => _codecFilter = v),
              ),
              const SizedBox(height: 8),
              Row(
                children: [
                  FilterChip(
                    label: const Text('HW のみ'),
                    selected: _hwOnly,
                    onSelected: (v) => setState(() => _hwOnly = v),
                  ),
                  const SizedBox(width: 8),
                  FilterChip(
                    label: const Text('エンコーダのみ'),
                    selected: _encodersOnly,
                    onSelected: (v) => setState(() => _encodersOnly = v),
                  ),
                  const Spacer(),
                  Text('${filtered.length} 件', style: ExpertTheme.mono.copyWith(fontSize: 12)),
                ],
              ),
            ],
          ),
        ),
        Expanded(
          child: ListView.separated(
            padding: const EdgeInsets.all(14),
            itemCount: filtered.length,
            separatorBuilder: (_, _) => const SizedBox(height: 8),
            itemBuilder: (context, i) {
              final c = filtered[i];
              final isHw = c['isHardware'] == true;
              final isEnc = c['isEncoder'] == true;
              final types = ((c['types'] as List?) ?? const []).cast<Map<String, dynamic>>();
              return Card(
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Expanded(
                            child: Text(
                              '${c['name']}',
                              style: ExpertTheme.mono.copyWith(fontSize: 12.5, fontWeight: FontWeight.w700),
                            ),
                          ),
                          Container(
                            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                            decoration: BoxDecoration(
                              color: (isHw ? ExpertColors.accentEmerald : ExpertColors.accentAmber)
                                  .withValues(alpha: 0.2),
                              borderRadius: BorderRadius.circular(6),
                            ),
                            child: Text(
                              '${isHw ? "HW" : "SW"} · ${isEnc ? "ENC" : "DEC"}',
                              style: ExpertTheme.mono.copyWith(
                                fontSize: 10,
                                fontWeight: FontWeight.w700,
                                color: isHw ? ExpertColors.accentEmerald : ExpertColors.accentAmber,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      for (final t in types)
                        Text(
                          '${t['mime']}'
                          '${(t['maxWidth'] as num? ?? 0) > 0 ? '  (${t['maxWidth']}×${t['maxHeight']} @${t['maxFps']}fps, max ${(((t['maxBitrateBps'] as num? ?? 0)) / 1e6).toStringAsFixed(1)} Mbps)' : ''}'
                          '${(t['sampleRates']?.toString().isNotEmpty == true) ? '  [${t['sampleRates']}]' : ''}',
                          style: ExpertTheme.mono.copyWith(fontSize: 11),
                        ),
                    ],
                  ),
                ),
              );
            },
          ),
        ),
      ],
    );
  }
}
