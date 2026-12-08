import 'package:material_ui/material_ui.dart';

import '../theme/expert_theme.dart';
import '../tools/codec_hash_screen.dart';
import '../tools/color_optics_screen.dart';
import '../tools/electronics_unit_screen.dart';
import '../tools/hardware_inspector_screen.dart';
import '../tools/hex_bitwise_screen.dart';
import '../tools/http_workbench_screen.dart';
import '../tools/network_diagnostics_screen.dart';
import '../tools/regex_workbench_screen.dart';
import '../tools/scientific_matrix_screen.dart';
import '../tools/sensor_telemetry_screen.dart';
import '../tools/signal_generator_screen.dart';
import '../tools/structured_diff_screen.dart';
import '../tools/subnet_calculator_screen.dart';
import '../tools/time_cron_id_screen.dart';

enum ExpertCategory {
  all('すべて'),
  network('ネットワーク'),
  binary('バイナリ・データ'),
  science('科学・信号・回路'),
  hardware('ハードウェア'),
  dev('視覚・時刻・開発');

  const ExpertCategory(this.labelJa);
  final String labelJa;
}

class ExpertToolEntry {
  const ExpertToolEntry({
    required this.id,
    required this.title,
    required this.subtitle,
    required this.category,
    required this.icon,
    required this.accent,
    required this.keywords,
    required this.builder,
  });

  final String id;
  final String title;
  final String subtitle;
  final ExpertCategory category;
  final IconData icon;
  final Color accent;
  final List<String> keywords;
  final WidgetBuilder builder;
}

class ExpertHubScreen extends StatefulWidget {
  const ExpertHubScreen({
    super.key,
    required this.isDark,
    required this.onToggleTheme,
  });

  final bool isDark;
  final VoidCallback onToggleTheme;

  @override
  State<ExpertHubScreen> createState() => _ExpertHubScreenState();
}

class _ExpertHubScreenState extends State<ExpertHubScreen> {
  ExpertCategory _selectedCategory = ExpertCategory.all;
  String _query = '';
  final Set<String> _pinnedIds = {'subnet', 'hex_bitwise', 'hardware_inspector'};

  static final List<ExpertToolEntry> _tools = [
    // Network & Protocol
    ExpertToolEntry(
      id: 'subnet',
      title: 'CIDR / サブネット計算機',
      subtitle: 'IPv4/IPv6 CIDR・VLSM 分割・2進ビットマップ・スコープ判定',
      category: ExpertCategory.network,
      icon: Icons.hub_outlined,
      accent: ExpertColors.accentCyan,
      keywords: const ['ip', 'ipv4', 'ipv6', 'cidr', 'subnet', 'vlsm', 'mask', 'network'],
      builder: (_) => const SubnetCalculatorScreen(),
    ),
    ExpertToolEntry(
      id: 'http_workbench',
      title: 'HTTP / REST API デバッガ',
      subtitle: 'GET/POST/PUT/DELETE 送信・JSON 整形・応答時間計測・cURL 出力',
      category: ExpertCategory.network,
      icon: Icons.http_rounded,
      accent: ExpertColors.accentCyan,
      keywords: const ['http', 'https', 'rest', 'api', 'curl', 'json', 'debug'],
      builder: (_) => const HttpWorkbenchScreen(),
    ),
    ExpertToolEntry(
      id: 'net_diag',
      title: 'DNS / TCP ポート / NIC 診断',
      subtitle: 'DNS 解決・並列 TCP ポート到達性 RTT・端末 NIC/MTU 詳細',
      category: ExpertCategory.network,
      icon: Icons.radar_rounded,
      accent: ExpertColors.accentCyan,
      keywords: const ['dns', 'tcp', 'port', 'scan', 'ping', 'nic', 'wifi', 'mtu'],
      builder: (_) => const NetworkDiagnosticsScreen(),
    ),

    // Binary & Structured Data
    ExpertToolEntry(
      id: 'hex_bitwise',
      title: 'Hex / バイナリ & ビット演算',
      subtitle: '16進ダンプ・マジックバイト・LE/BE 型デコード・32-bit ALU',
      category: ExpertCategory.binary,
      icon: Icons.memory_rounded,
      accent: ExpertColors.accentViolet,
      keywords: const ['hex', 'binary', 'endian', 'float', 'bitwise', 'file', 'magic', 'dump'],
      builder: (_) => const HexBitwiseScreen(),
    ),
    ExpertToolEntry(
      id: 'codec_hash',
      title: 'ハッシュ / エンコーダ / JWT',
      subtitle: 'MD5/SHA256/512/HMAC/CRC32・Base32/64/URL/Unicode・JWT 解析',
      category: ExpertCategory.binary,
      icon: Icons.tag_rounded,
      accent: ExpertColors.accentViolet,
      keywords: const ['hash', 'sha256', 'md5', 'crc32', 'hmac', 'base64', 'base32', 'jwt'],
      builder: (_) => const CodecHashScreen(),
    ),
    ExpertToolEntry(
      id: 'structured_diff',
      title: 'JSON / CSV 構造化 & Diff',
      subtitle: 'JSON 整形・Minify・JSONPath 抽出・JSON↔CSV・行単位差分',
      category: ExpertCategory.binary,
      icon: Icons.difference_outlined,
      accent: ExpertColors.accentViolet,
      keywords: const ['json', 'csv', 'jsonpath', 'diff', 'compare', 'format'],
      builder: (_) => const StructuredDiffScreen(),
    ),
    ExpertToolEntry(
      id: 'regex',
      title: '正規表現ラボ (Regex)',
      subtitle: 'リアルタイム一致ハイライト・キャプチャ表・置換・技術プリセット',
      category: ExpertCategory.binary,
      icon: Icons.manage_search_rounded,
      accent: ExpertColors.accentViolet,
      keywords: const ['regex', 'regexp', 'pattern', 'match', 'replace', 'capture'],
      builder: (_) => const RegexWorkbenchScreen(),
    ),

    // Science, Signal & Electronics
    ExpertToolEntry(
      id: 'scientific_matrix',
      title: '関数電卓 / 統計 / 行列ラボ',
      subtitle: '高精度数式評価・記述統計(σ/IQR/RMS)・行列式/逆行列/Ax=b',
      category: ExpertCategory.science,
      icon: Icons.functions_rounded,
      accent: ExpertColors.accentAmber,
      keywords: const ['math', 'calc', 'matrix', 'determinant', 'inverse', 'stats', 'linear'],
      builder: (_) => const ScientificMatrixScreen(),
    ),
    ExpertToolEntry(
      id: 'signal_gen',
      title: '信号発振器 & 波形オシロ',
      subtitle: '48 kHz PCM 正弦/矩形/三角/ノコギリ/ノイズ/スイープ・位相反転',
      category: ExpertCategory.science,
      icon: Icons.graphic_eq_rounded,
      accent: ExpertColors.accentAmber,
      keywords: const ['audio', 'tone', 'signal', 'hz', 'sine', 'noise', 'sweep', 'pcm'],
      builder: (_) => const SignalGeneratorScreen(),
    ),
    ExpertToolEntry(
      id: 'electronics_unit',
      title: '電気回路 / 抵抗コード / 単位',
      subtitle: 'オームの法則・LED・RC遮断・並列抵抗・dB・4/5帯抵抗・SI/IEC単位',
      category: ExpertCategory.science,
      icon: Icons.electrical_services_rounded,
      accent: ExpertColors.accentAmber,
      keywords: const ['ohm', 'led', 'rc', 'resistor', 'db', 'unit', 'si', 'iec', 'circuit'],
      builder: (_) => const ElectronicsUnitScreen(),
    ),

    // Native Hardware & Sensors
    ExpertToolEntry(
      id: 'sensors',
      title: 'ライブセンサー & 計測オシロ',
      subtitle: '加速度・ジャイロ・磁気コンパス・気圧高度・照度波形・全センサー一覧',
      category: ExpertCategory.hardware,
      icon: Icons.sensors_rounded,
      accent: ExpertColors.accentEmerald,
      keywords: const ['sensor', 'accel', 'gyro', 'compass', 'barometer', 'lux', 'telemetry'],
      builder: (_) => const SensorTelemetryScreen(),
    ),
    ExpertToolEntry(
      id: 'hardware_inspector',
      title: 'SoC / 端末 / MediaCodec 解析',
      subtitle: 'CPU 各コア周波数・RAM・バッテリー電圧/電流・HDR・全 MediaCodec 一覧',
      category: ExpertCategory.hardware,
      icon: Icons.developer_board_rounded,
      accent: ExpertColors.accentEmerald,
      keywords: const ['soc', 'cpu', 'ram', 'battery', 'display', 'hdr', 'codec', 'mediacodec'],
      builder: (_) => const HardwareInspectorScreen(),
    ),

    // Color, Time & Dev
    ExpertToolEntry(
      id: 'color_optics',
      title: '色空間 (OKLCH/Lab) & WCAG',
      subtitle: 'RGB/HSL/HSV/CMYK/XYZ/Lab/OKLCH 変換・WCAG コントラスト・配色',
      category: ExpertCategory.dev,
      icon: Icons.palette_outlined,
      accent: ExpertColors.accentRose,
      keywords: const ['color', 'hex', 'rgb', 'hsl', 'oklch', 'lab', 'cmyk', 'wcag'],
      builder: (_) => const ColorOpticsScreen(),
    ),
    ExpertToolEntry(
      id: 'time_cron_id',
      title: 'Epoch / Cron / UUID・ULID',
      subtitle: 'Unix s/ms/µs/ns↔ISO 変換・Cron 実行予測 10 件・UUID v7/ULID 生成',
      category: ExpertCategory.dev,
      icon: Icons.schedule_rounded,
      accent: ExpertColors.accentRose,
      keywords: const ['time', 'epoch', 'unix', 'iso', 'cron', 'uuid', 'ulid', 'nanoid'],
      builder: (_) => const TimeCronIdScreen(),
    ),
  ];

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final q = _query.trim().toLowerCase();

    final filtered = _tools.where((t) {
      if (_selectedCategory != ExpertCategory.all && t.category != _selectedCategory) {
        return false;
      }
      if (q.isEmpty) return true;
      return t.title.toLowerCase().contains(q) ||
          t.subtitle.toLowerCase().contains(q) ||
          t.keywords.any((k) => k.contains(q));
    }).toList();

    // Pinned items float to top when viewing All without search query
    filtered.sort((a, b) {
      final ap = _pinnedIds.contains(a.id) ? 0 : 1;
      final bp = _pinnedIds.contains(b.id) ? 0 : 1;
      return ap.compareTo(bp);
    });

    final isWide = MediaQuery.sizeOf(context).width >= 680;

    return Scaffold(
      appBar: AppBar(
        title: Row(
          children: [
            Container(
              width: 28,
              height: 28,
              decoration: BoxDecoration(
                color: cs.primary.withValues(alpha: 0.16),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: cs.primary.withValues(alpha: 0.5)),
              ),
              child: Icon(Icons.precision_manufacturing_outlined, size: 17, color: cs.primary),
            ),
            const SizedBox(width: 10),
            const Text(
              'EXPERT TOOL',
              style: TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.w800,
                letterSpacing: 1.6,
              ),
            ),
          ],
        ),
        actions: [
          Center(
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
              decoration: BoxDecoration(
                color: cs.primary.withValues(alpha: 0.12),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Text(
                '${_tools.length} TOOLS',
                style: ExpertTheme.mono.copyWith(
                  fontSize: 10.5,
                  fontWeight: FontWeight.w700,
                  color: cs.primary,
                ),
              ),
            ),
          ),
          IconButton(
            tooltip: widget.isDark ? 'ライトモードへ切替' : 'ダークモードへ切替',
            icon: Icon(widget.isDark ? Icons.light_mode_outlined : Icons.dark_mode_outlined),
            onPressed: widget.onToggleTheme,
          ),
        ],
      ),
      body: SafeArea(
        child: Column(
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(14, 10, 14, 6),
              child: TextField(
                decoration: InputDecoration(
                  prefixIcon: const Icon(Icons.search_rounded, size: 19),
                  hintText: 'ツール名・キーワードで検索 (例: CIDR, Hex, Cron, PCM, OKLCH)',
                  suffixIcon: _query.isNotEmpty
                      ? IconButton(
                          icon: const Icon(Icons.clear_rounded, size: 18),
                          onPressed: () => setState(() => _query = ''),
                        )
                      : null,
                ),
                onChanged: (v) => setState(() => _query = v),
              ),
            ),
            SizedBox(
              height: 44,
              child: ListView(
                scrollDirection: Axis.horizontal,
                padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 4),
                children: [
                  for (final cat in ExpertCategory.values)
                    Padding(
                      padding: const EdgeInsets.only(right: 6),
                      child: ChoiceChip(
                        label: Text(cat.labelJa, style: const TextStyle(fontSize: 12)),
                        selected: _selectedCategory == cat,
                        onSelected: (_) => setState(() => _selectedCategory = cat),
                      ),
                    ),
                ],
              ),
            ),
            Expanded(
              child: filtered.isEmpty
                  ? const Center(child: Text('該当するツールがありません'))
                  : GridView.builder(
                      padding: const EdgeInsets.all(14),
                      gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(
                        crossAxisCount: isWide ? 2 : 1,
                        mainAxisSpacing: 10,
                        crossAxisSpacing: 10,
                        mainAxisExtent: 96,
                      ),
                      itemCount: filtered.length,
                      itemBuilder: (context, idx) {
                        final tool = filtered[idx];
                        final pinned = _pinnedIds.contains(tool.id);
                        return Card(
                          clipBehavior: Clip.antiAlias,
                          child: InkWell(
                            key: ValueKey('expert_tool_${tool.id}'),
                            onTap: () => Navigator.of(context).push(
                              MaterialPageRoute<void>(builder: tool.builder),
                            ),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
                              child: Row(
                                children: [
                                  Container(
                                    width: 44,
                                    height: 44,
                                    decoration: BoxDecoration(
                                      color: tool.accent.withValues(alpha: 0.14),
                                      borderRadius: BorderRadius.circular(10),
                                      border: Border.all(color: tool.accent.withValues(alpha: 0.45)),
                                    ),
                                    child: Icon(tool.icon, size: 22, color: tool.accent),
                                  ),
                                  const SizedBox(width: 12),
                                  Expanded(
                                    child: Column(
                                      mainAxisAlignment: MainAxisAlignment.center,
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        Text(
                                          tool.title,
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: const TextStyle(
                                            fontSize: 14.5,
                                            fontWeight: FontWeight.w700,
                                          ),
                                        ),
                                        const SizedBox(height: 3),
                                        Text(
                                          tool.subtitle,
                                          maxLines: 2,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            fontSize: 11.5,
                                            height: 1.35,
                                            color: cs.onSurface.withValues(alpha: 0.68),
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                  IconButton(
                                    tooltip: pinned ? 'ピン解除' : '上部にピン留め',
                                    icon: Icon(
                                      pinned ? Icons.push_pin_rounded : Icons.push_pin_outlined,
                                      size: 18,
                                      color: pinned ? tool.accent : cs.onSurface.withValues(alpha: 0.35),
                                    ),
                                    onPressed: () => setState(() {
                                      if (pinned) {
                                        _pinnedIds.remove(tool.id);
                                      } else {
                                        _pinnedIds.add(tool.id);
                                      }
                                    }),
                                  ),
                                ],
                              ),
                            ),
                          ),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
    );
  }
}
