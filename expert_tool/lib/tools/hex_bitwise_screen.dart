import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../core/hex_bitwise_engine.dart';
import '../platform/expert_native_bridge.dart';
import '../theme/expert_theme.dart';

class HexBitwiseScreen extends StatefulWidget {
  const HexBitwiseScreen({super.key});

  @override
  State<HexBitwiseScreen> createState() => _HexBitwiseScreenState();
}

class _HexBitwiseScreenState extends State<HexBitwiseScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 2, vsync: this);

  bool _hexInputMode = false;
  final _inputCtrl = TextEditingController(text: 'Expert Tool Binary Lab 2026');
  Uint8List? _pickedBytes;
  String? _pickedFileName;
  int _offset = 0;

  // Bitwise 32-bit state
  int _regA = 0xDEADBEEF;
  int _regB = 0x00FF00FF;
  int _shift = 4;

  @override
  void dispose() {
    _tabs.dispose();
    _inputCtrl.dispose();
    super.dispose();
  }

  Uint8List _currentBytes() {
    if (_pickedBytes != null) return _pickedBytes!;
    if (_hexInputMode) {
      return HexBitwiseEngine.parseHexBytes(_inputCtrl.text) ?? Uint8List(0);
    }
    return HexBitwiseEngine.utf8Bytes(_inputCtrl.text);
  }

  Future<void> _pickFile() async {
    try {
      final picked = await ExpertNativeBridge.pickFileBytes();
      if (picked != null && mounted) {
        setState(() {
          _pickedBytes = picked.bytes;
          _pickedFileName =
              '${picked.name} (${picked.size} B${picked.truncated ? ", 先頭 8 MiB" : ""})';
          _offset = 0;
        });
      }
    } catch (e) {
      if (!mounted) return;
      copyWithToast(context, '$e', label: 'ファイル読込失敗: $e');
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Hex / バイナリ & ビット演算ラボ'),
        bottom: TabBar(
          controller: _tabs,
          tabs: const [
            Tab(text: 'Hex ダンプ & Endian'),
            Tab(text: '32-bit ビット演算 / ALU'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabs,
        children: [
          _buildHexInspectorTab(context),
          _buildBitwiseTab(context),
        ],
      ),
    );
  }

  Widget _buildHexInspectorTab(BuildContext context) {
    final bytes = _currentBytes();
    final safeOffset = bytes.isEmpty ? 0 : _offset.clamp(0, bytes.length - 1);
    final magic = HexBitwiseEngine.detectMagicFileType(bytes);
    final decoded = HexBitwiseEngine.decodeAtOffset(bytes, safeOffset);
    final dump = HexBitwiseEngine.formatHexDump(bytes);

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: '入力ソース（UTF-8 / Hex / 任意ファイル）',
          trailing: TextButton.icon(
            onPressed: _pickFile,
            icon: const Icon(Icons.file_open_outlined, size: 16),
            label: const Text('ファイル読込'),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (_pickedFileName != null) ...[
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        'ファイル: $_pickedFileName',
                        style: ExpertTheme.mono.copyWith(fontSize: 12),
                      ),
                    ),
                    IconButton(
                      icon: const Icon(Icons.close_rounded, size: 18),
                      onPressed: () => setState(() {
                        _pickedBytes = null;
                        _pickedFileName = null;
                        _offset = 0;
                      }),
                    ),
                  ],
                ),
              ] else ...[
                SegmentedButton<bool>(
                  segments: const [
                    ButtonSegment(value: false, label: Text('UTF-8 テキスト')),
                    ButtonSegment(value: true, label: Text('Hex バイト列')),
                  ],
                  selected: {_hexInputMode},
                  onSelectionChanged: (s) => setState(() {
                    _hexInputMode = s.first;
                    _offset = 0;
                  }),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _inputCtrl,
                  maxLines: 3,
                  style: ExpertTheme.mono.copyWith(fontSize: 12),
                  decoration: InputDecoration(
                    hintText: _hexInputMode ? '例: 89 50 4E 47 0D 0A 1A 0A' : '任意の文字列を入力',
                  ),
                  onChanged: (_) => setState(() {}),
                ),
              ],
              const SizedBox(height: 8),
              KeyValueRow(label: 'サイズ / マジック', value: '${bytes.length} bytes · $magic', monospace: false),
            ],
          ),
        ),
        const SizedBox(height: 12),
        if (decoded != null)
          SectionCard(
            title: 'オフセット 0x${safeOffset.toRadixString(16).toUpperCase()} の型デコード (LE / BE)',
            child: Column(
              children: [
                if (bytes.length > 1)
                  Slider(
                    value: safeOffset.toDouble(),
                    min: 0,
                    max: (bytes.length - 1).toDouble(),
                    label: 'Offset $safeOffset',
                    onChanged: (v) => setState(() => _offset = v.round()),
                  ),
                KeyValueRow(label: 'UInt8 / Int8', value: '${decoded.uint8} / ${decoded.int8}'),
                if (decoded.uint16Le != null)
                  KeyValueRow(
                    label: 'UInt16 (LE / BE)',
                    value: '${decoded.uint16Le} / ${decoded.uint16Be}',
                  ),
                if (decoded.uint32Le != null)
                  KeyValueRow(
                    label: 'UInt32 (LE / BE)',
                    value: '${decoded.uint32Le} / ${decoded.uint32Be}',
                  ),
                if (decoded.int32Le != null)
                  KeyValueRow(
                    label: 'Int32 (LE / BE)',
                    value: '${decoded.int32Le} / ${decoded.int32Be}',
                  ),
                if (decoded.float32Le != null)
                  KeyValueRow(
                    label: 'Float32 (LE / BE)',
                    value: '${decoded.float32Le!.toStringAsPrecision(7)} / ${decoded.float32Be!.toStringAsPrecision(7)}',
                  ),
                if (decoded.uint64Le != null)
                  KeyValueRow(
                    label: 'UInt64 (LE)',
                    value: '${decoded.uint64Le}',
                  ),
                if (decoded.float64Le != null)
                  KeyValueRow(
                    label: 'Float64 (LE)',
                    value: decoded.float64Le!.toStringAsPrecision(10),
                  ),
              ],
            ),
          ),
        const SizedBox(height: 12),
        SectionCard(
          title: '16進ダンプ (Hex + ASCII)',
          trailing: IconButton(
            icon: const Icon(Icons.copy_rounded, size: 18),
            onPressed: () => copyWithToast(context, dump),
          ),
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: SelectableText(
              dump.isEmpty ? '(0 bytes)' : dump,
              style: ExpertTheme.mono.copyWith(fontSize: 11, height: 1.45),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildBitwiseTab(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final a = _regA & 0xFFFFFFFF;
    final b = _regB & 0xFFFFFFFF;
    String hex32(int v) => '0x${(v & 0xFFFFFFFF).toRadixString(16).padLeft(8, '0').toUpperCase()}';

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: 'インタラクティブ 32-bit レジスタ A（各ビットをタップで反転）',
          trailing: TextButton(
            onPressed: () => setState(() => _regA = 0),
            child: const Text('クリア'),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Wrap(
                spacing: 4,
                runSpacing: 4,
                children: [
                  for (var bit = 31; bit >= 0; bit--)
                    GestureDetector(
                      onTap: () => setState(() => _regA = (_regA ^ (1 << bit)) & 0xFFFFFFFF),
                      child: Container(
                        width: 34,
                        padding: const EdgeInsets.symmetric(vertical: 5),
                        decoration: BoxDecoration(
                          color: ((a >> bit) & 1) == 1 ? cs.primary : cs.surface,
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: Theme.of(context).dividerColor),
                        ),
                        child: Column(
                          children: [
                            Text(
                              '$bit',
                              style: ExpertTheme.mono.copyWith(
                                fontSize: 8.5,
                                color: ((a >> bit) & 1) == 1
                                    ? cs.onPrimary.withValues(alpha: 0.75)
                                    : cs.onSurface.withValues(alpha: 0.55),
                              ),
                            ),
                            Text(
                              '${(a >> bit) & 1}',
                              style: ExpertTheme.mono.copyWith(
                                fontSize: 12,
                                fontWeight: FontWeight.w700,
                                color: ((a >> bit) & 1) == 1 ? cs.onPrimary : cs.onSurface,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                ],
              ),
              const SizedBox(height: 10),
              KeyValueRow(label: 'HEX', value: hex32(a)),
              KeyValueRow(label: 'DEC (Unsigned)', value: '$a'),
              KeyValueRow(label: 'DEC (Signed 32)', value: '${HexBitwiseEngine.toSigned32(a)}'),
              KeyValueRow(label: 'OCT', value: '0o${a.toRadixString(8)}'),
              KeyValueRow(label: 'BIN', value: a.toRadixString(2).padLeft(32, '0')),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: '32-bit ビット演算 (B = ${hex32(b)}, shift = $_shift)',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Wrap(
                spacing: 6,
                children: [
                  for (final mask in [0x00FF00FF, 0xFFFF0000, 0x0000FFFF, 0x55555555, 0xFFFFFFFF])
                    ChoiceChip(
                      label: Text(hex32(mask), style: ExpertTheme.mono.copyWith(fontSize: 10.5)),
                      selected: b == mask,
                      onSelected: (_) => setState(() => _regB = mask),
                    ),
                ],
              ),
              Slider(
                value: _shift.toDouble(),
                min: 0,
                max: 31,
                divisions: 31,
                label: 'Shift $_shift',
                onChanged: (v) => setState(() => _shift = v.round()),
              ),
              KeyValueRow(label: 'A AND B', value: hex32(a & b)),
              KeyValueRow(label: 'A OR B', value: hex32(a | b)),
              KeyValueRow(label: 'A XOR B', value: hex32(a ^ b)),
              KeyValueRow(label: 'NOT A (~A)', value: hex32(~a)),
              KeyValueRow(label: 'A << $_shift', value: hex32(a << _shift)),
              KeyValueRow(label: 'A >>> $_shift', value: hex32(a >>> _shift)),
              KeyValueRow(label: 'ROL(A, $_shift)', value: hex32(HexBitwiseEngine.rotateLeft32(a, _shift))),
              KeyValueRow(label: 'ROR(A, $_shift)', value: hex32(HexBitwiseEngine.rotateRight32(a, _shift))),
            ],
          ),
        ),
      ],
    );
  }
}
