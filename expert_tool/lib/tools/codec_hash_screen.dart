import 'dart:convert';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../core/codec_hash_engine.dart';
import '../platform/expert_native_bridge.dart';
import '../theme/expert_theme.dart';

class CodecHashScreen extends StatefulWidget {
  const CodecHashScreen({super.key});

  @override
  State<CodecHashScreen> createState() => _CodecHashScreenState();
}

class _CodecHashScreenState extends State<CodecHashScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 3, vsync: this);

  // Tab 1: Hashes
  final _hashInputCtrl = TextEditingController(text: 'Expert Tool 2026');
  final _hmacKeyCtrl = TextEditingController();
  final _expectedHashCtrl = TextEditingController();
  Uint8List? _fileBytes;
  String? _fileLabel;

  // Tab 2: Codecs
  final _codecInputCtrl = TextEditingController(text: 'Hello 専門ツール 2026!');
  String _codecMode = 'base64';
  bool _decodeMode = false;

  // Tab 3: JWT decoder
  final _jwtCtrl = TextEditingController(
    text:
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJleHBlcnQtMSIsIm5hbWUiOiJFeHBlcnQgVG9vbCIsImlhdCI6MTczNTY4OTYwMCwiZXhwIjoxOTAwMDAwMDAwfQ.signature_placeholder',
  );

  @override
  void dispose() {
    _tabs.dispose();
    _hashInputCtrl.dispose();
    _hmacKeyCtrl.dispose();
    _expectedHashCtrl.dispose();
    _codecInputCtrl.dispose();
    _jwtCtrl.dispose();
    super.dispose();
  }

  Future<void> _pickFile() async {
    try {
      final picked = await ExpertNativeBridge.pickFileBytes();
      if (picked != null && mounted) {
        setState(() {
          _fileBytes = picked.bytes;
          _fileLabel = '${picked.name} (${picked.size} B${picked.truncated ? ", 先頭 8 MiB" : ""})';
        });
      }
    } catch (e) {
      if (!mounted) return;
      copyWithToast(context, '$e', label: 'ファイル読込失敗');
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('ハッシュ / エンコーダ / JWT'),
        bottom: TabBar(
          controller: _tabs,
          tabs: const [
            Tab(text: 'チェックサム / ハッシュ'),
            Tab(text: 'エンコード / デコード'),
            Tab(text: 'JWT 構造デコード'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabs,
        children: [
          _buildHashTab(context),
          _buildCodecTab(context),
          _buildJwtTab(context),
        ],
      ),
    );
  }

  Widget _buildHashTab(BuildContext context) {
    final bytes = _fileBytes ?? Uint8List.fromList(utf8.encode(_hashInputCtrl.text));
    final summary = CodecHashEngine.computeChecksums(
      bytes,
      hmacKey: _hmacKeyCtrl.text,
    );
    final expected = _expectedHashCtrl.text.trim().toLowerCase();
    final matched = expected.isNotEmpty &&
        [
          summary.crc32Hex,
          summary.adler32Hex,
          summary.md5Hex,
          summary.sha1Hex,
          summary.sha256Hex,
          summary.sha384Hex,
          summary.sha512Hex,
          if (summary.hmacSha256Hex != null) summary.hmacSha256Hex!,
        ].contains(expected);

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: '入力データ（テキストまたは任意ファイル）',
          trailing: TextButton.icon(
            onPressed: _pickFile,
            icon: const Icon(Icons.file_open_outlined, size: 16),
            label: const Text('ファイル'),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (_fileLabel != null)
                Row(
                  children: [
                    Expanded(child: Text(_fileLabel!, style: ExpertTheme.mono.copyWith(fontSize: 12))),
                    IconButton(
                      icon: const Icon(Icons.close_rounded, size: 18),
                      onPressed: () => setState(() {
                        _fileBytes = null;
                        _fileLabel = null;
                      }),
                    ),
                  ],
                )
              else
                TextField(
                  controller: _hashInputCtrl,
                  maxLines: 3,
                  style: ExpertTheme.mono.copyWith(fontSize: 12.5),
                  decoration: const InputDecoration(hintText: 'ハッシュ化するテキストを入力'),
                  onChanged: (_) => setState(() {}),
                ),
              const SizedBox(height: 8),
              TextField(
                controller: _hmacKeyCtrl,
                style: ExpertTheme.mono.copyWith(fontSize: 12),
                decoration: const InputDecoration(labelText: '任意: HMAC-SHA256 鍵'),
                onChanged: (_) => setState(() {}),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: _expectedHashCtrl,
                style: ExpertTheme.mono.copyWith(fontSize: 12),
                decoration: InputDecoration(
                  labelText: '任意: 期待ハッシュ照合（貼り付けで自動一致確認）',
                  suffixIcon: expected.isEmpty
                      ? null
                      : Icon(
                          matched ? Icons.check_circle_rounded : Icons.error_outline_rounded,
                          color: matched ? ExpertColors.accentEmerald : ExpertColors.accentRose,
                        ),
                ),
                onChanged: (_) => setState(() {}),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'ダイジェスト結果（${summary.byteLength} bytes・タップでコピー）',
          child: Column(
            children: [
              KeyValueRow(label: 'CRC-32', value: summary.crc32Hex),
              KeyValueRow(label: 'Adler-32', value: summary.adler32Hex),
              KeyValueRow(label: 'MD5', value: summary.md5Hex),
              KeyValueRow(label: 'SHA-1', value: summary.sha1Hex),
              KeyValueRow(label: 'SHA-256', value: summary.sha256Hex),
              KeyValueRow(label: 'SHA-384', value: summary.sha384Hex),
              KeyValueRow(label: 'SHA-512', value: summary.sha512Hex),
              if (summary.hmacSha256Hex != null)
                KeyValueRow(label: 'HMAC-SHA256', value: summary.hmacSha256Hex!),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildCodecTab(BuildContext context) {
    String output = '';
    String? error;
    try {
      final raw = _codecInputCtrl.text;
      if (!_decodeMode) {
        final bytes = Uint8List.fromList(utf8.encode(raw));
        output = switch (_codecMode) {
          'base64' => CodecHashEngine.toBase64(bytes),
          'base64url' => CodecHashEngine.toBase64UrlNoPad(bytes),
          'base32' => CodecHashEngine.toBase32(bytes),
          'hex' => CodecHashEngine.toHex(bytes),
          'url' => CodecHashEngine.urlEncode(raw),
          'html' => CodecHashEngine.htmlEscape(raw),
          'unicode' => CodecHashEngine.unicodeEscape(raw),
          _ => raw,
        };
      } else {
        output = switch (_codecMode) {
          'base64' || 'base64url' => utf8.decode(CodecHashEngine.fromBase64Any(raw), allowMalformed: true),
          'base32' => utf8.decode(CodecHashEngine.fromBase32(raw), allowMalformed: true),
          'hex' => utf8.decode(_decodeHex(raw), allowMalformed: true),
          'url' => CodecHashEngine.urlDecode(raw),
          'unicode' => CodecHashEngine.unicodeUnescape(raw),
          _ => raw,
        };
      }
    } catch (e) {
      error = e.toString();
    }

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: '変換方式',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SegmentedButton<bool>(
                segments: const [
                  ButtonSegment(value: false, label: Text('エンコード')),
                  ButtonSegment(value: true, label: Text('デコード')),
                ],
                selected: {_decodeMode},
                onSelectionChanged: (s) => setState(() => _decodeMode = s.first),
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  for (final entry in const [
                    ('base64', 'Base64'),
                    ('base64url', 'Base64URL'),
                    ('base32', 'Base32'),
                    ('hex', 'Hex'),
                    ('url', 'URL'),
                    ('html', 'HTML'),
                    ('unicode', r'Unicode \u'),
                  ])
                    ChoiceChip(
                      label: Text(entry.$2),
                      selected: _codecMode == entry.$1,
                      onSelected: (_) => setState(() => _codecMode = entry.$1),
                    ),
                ],
              ),
              const SizedBox(height: 10),
              TextField(
                controller: _codecInputCtrl,
                maxLines: 4,
                style: ExpertTheme.mono.copyWith(fontSize: 12.5),
                decoration: const InputDecoration(labelText: '入力'),
                onChanged: (_) => setState(() {}),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: '変換結果',
          trailing: IconButton(
            icon: const Icon(Icons.copy_rounded, size: 18),
            onPressed: error == null ? () => copyWithToast(context, output) : null,
          ),
          child: SelectableText(
            error ?? output,
            style: ExpertTheme.mono.copyWith(
              fontSize: 12.5,
              color: error != null ? Theme.of(context).colorScheme.error : null,
            ),
          ),
        ),
      ],
    );
  }

  List<int> _decodeHex(String raw) {
    final cleaned = raw.replaceAll(RegExp(r'[\s:_-]+'), '');
    if (cleaned.length.isOdd) throw const FormatException('Hex は偶数桁である必要があります');
    final out = <int>[];
    for (var i = 0; i < cleaned.length; i += 2) {
      out.add(int.parse(cleaned.substring(i, i + 2), radix: 16));
    }
    return out;
  }

  Widget _buildJwtTab(BuildContext context) {
    DecodedJwt? decoded;
    String? error;
    try {
      decoded = CodecHashEngine.decodeJwt(_jwtCtrl.text);
    } catch (e) {
      error = e.toString();
    }
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: 'JWT 文字列（純粋デコード表示・署名検証なし）',
          child: TextField(
            controller: _jwtCtrl,
            maxLines: 4,
            style: ExpertTheme.mono.copyWith(fontSize: 12),
            onChanged: (_) => setState(() {}),
          ),
        ),
        const SizedBox(height: 12),
        if (error != null)
          SectionCard(
            title: 'デコードエラー',
            child: Text(error, style: TextStyle(color: Theme.of(context).colorScheme.error)),
          )
        else if (decoded != null) ...[
          SectionCard(
            title: 'HEADER',
            trailing: IconButton(
              icon: const Icon(Icons.copy_rounded, size: 18),
              onPressed: () => copyWithToast(context, decoded!.headerJson),
            ),
            child: SelectableText(decoded.headerJson, style: ExpertTheme.mono.copyWith(fontSize: 12)),
          ),
          const SizedBox(height: 12),
          SectionCard(
            title: 'PAYLOAD',
            trailing: IconButton(
              icon: const Icon(Icons.copy_rounded, size: 18),
              onPressed: () => copyWithToast(context, decoded!.payloadJson),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SelectableText(decoded.payloadJson, style: ExpertTheme.mono.copyWith(fontSize: 12)),
                if (decoded.issuedAtIso != null || decoded.expiresAtIso != null) ...[
                  const Divider(height: 16),
                  if (decoded.issuedAtIso != null)
                    KeyValueRow(label: 'iat (UTC)', value: decoded.issuedAtIso!),
                  if (decoded.expiresAtIso != null)
                    KeyValueRow(label: 'exp (UTC)', value: decoded.expiresAtIso!),
                ],
              ],
            ),
          ),
        ],
      ],
    );
  }
}
