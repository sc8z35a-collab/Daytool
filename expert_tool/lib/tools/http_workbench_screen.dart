import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../core/structured_diff_engine.dart';
import '../theme/expert_theme.dart';

class HttpWorkbenchScreen extends StatefulWidget {
  const HttpWorkbenchScreen({super.key});

  @override
  State<HttpWorkbenchScreen> createState() => _HttpWorkbenchScreenState();
}

class _HttpWorkbenchScreenState extends State<HttpWorkbenchScreen> {
  static const _methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'];

  String _method = 'GET';
  final _urlCtrl = TextEditingController(text: 'https://httpbin.org/get');
  final _headersCtrl = TextEditingController(text: 'Accept: application/json\nUser-Agent: ExpertTool/1.0');
  final _bodyCtrl = TextEditingController(text: '{\n  "tool": "Expert Tool",\n  "mode": "debug"\n}');

  bool _sending = false;
  int? _statusCode;
  String? _reasonPhrase;
  int? _elapsedMs;
  int? _bodyBytes;
  Map<String, String> _responseHeaders = const {};
  String _responseBody = '';
  String? _error;

  @override
  void dispose() {
    _urlCtrl.dispose();
    _headersCtrl.dispose();
    _bodyCtrl.dispose();
    super.dispose();
  }

  Map<String, String> _parseHeaders() {
    final map = <String, String>{};
    for (final line in _headersCtrl.text.split('\n')) {
      final idx = line.indexOf(':');
      if (idx > 0) {
        final k = line.substring(0, idx).trim();
        final v = line.substring(idx + 1).trim();
        if (k.isNotEmpty) map[k] = v;
      }
    }
    return map;
  }

  String _buildCurlCommand() {
    final headers = _parseHeaders();
    final sb = StringBuffer("curl -X $_method '${_urlCtrl.text.trim()}'");
    headers.forEach((k, v) {
      sb.write(" -H '$k: $v'");
    });
    if (_method != 'GET' && _method != 'HEAD' && _bodyCtrl.text.trim().isNotEmpty) {
      final escaped = _bodyCtrl.text.replaceAll("'", "'\\''");
      sb.write(" -d '$escaped'");
    }
    return sb.toString();
  }

  Future<void> _send() async {
    final rawUrl = _urlCtrl.text.trim();
    final uri = Uri.tryParse(rawUrl);
    if (uri == null || (uri.scheme != 'http' && uri.scheme != 'https') || uri.host.isEmpty) {
      setState(() => _error = '有効な http:// または https:// URL を入力してください');
      return;
    }

    setState(() {
      _sending = true;
      _error = null;
      _statusCode = null;
      _responseBody = '';
      _responseHeaders = const {};
    });

    final client = HttpClient()..connectionTimeout = const Duration(seconds: 15);
    final sw = Stopwatch()..start();
    try {
      final req = await client.openUrl(_method, uri);
      final headers = _parseHeaders();
      headers.forEach((k, v) => req.headers.set(k, v));
      if (_method != 'GET' && _method != 'HEAD' && _bodyCtrl.text.isNotEmpty) {
        final bytes = utf8.encode(_bodyCtrl.text);
        if (!headers.keys.any((k) => k.toLowerCase() == 'content-type')) {
          req.headers.set('content-type', 'application/json; charset=utf-8');
        }
        req.add(bytes);
      }
      final res = await req.close().timeout(const Duration(seconds: 20));
      final chunks = <int>[];
      await for (final chunk in res) {
        chunks.addAll(chunk);
        if (chunks.length > 2 * 1024 * 1024) break;
      }
      sw.stop();

      final resHeaders = <String, String>{};
      res.headers.forEach((name, values) {
        resHeaders[name] = values.join(', ');
      });

      var bodyStr = utf8.decode(chunks, allowMalformed: true);
      try {
        bodyStr = StructuredDiffEngine.formatJson(bodyStr);
      } catch (_) {}

      if (!mounted) return;
      setState(() {
        _statusCode = res.statusCode;
        _reasonPhrase = res.reasonPhrase;
        _elapsedMs = sw.elapsedMilliseconds;
        _bodyBytes = chunks.length;
        _responseHeaders = resHeaders;
        _responseBody = bodyStr;
      });
    } catch (e) {
      sw.stop();
      if (!mounted) return;
      setState(() {
        _elapsedMs = sw.elapsedMilliseconds;
        _error = e.toString();
      });
    } finally {
      client.close(force: true);
      if (mounted) setState(() => _sending = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(
        title: const Text('HTTP / REST API デバッガ'),
        actions: [
          IconButton(
            tooltip: 'cURL をコピー',
            icon: const Icon(Icons.terminal_rounded),
            onPressed: () => copyWithToast(context, _buildCurlCommand(), label: 'cURL コマンドをコピーしました'),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          SectionCard(
            title: 'リクエスト（HTTP / HTTPS 両対応・ローカル開発サーバ可）',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    DropdownButton<String>(
                      value: _method,
                      items: [
                        for (final m in _methods)
                          DropdownMenuItem(
                            value: m,
                            child: Text(m, style: ExpertTheme.mono.copyWith(fontWeight: FontWeight.w700)),
                          ),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _method = v);
                      },
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: TextField(
                        controller: _urlCtrl,
                        style: ExpertTheme.mono.copyWith(fontSize: 12.5),
                        decoration: const InputDecoration(hintText: 'http://192.168.1.10:8080/api'),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _headersCtrl,
                  maxLines: 3,
                  style: ExpertTheme.mono.copyWith(fontSize: 12),
                  decoration: const InputDecoration(
                    labelText: 'リクエストヘッダ（1行1件: Key: Value）',
                  ),
                ),
                if (_method != 'GET' && _method != 'HEAD') ...[
                  const SizedBox(height: 10),
                  TextField(
                    controller: _bodyCtrl,
                    maxLines: 5,
                    style: ExpertTheme.mono.copyWith(fontSize: 12),
                    decoration: const InputDecoration(labelText: 'リクエストボディ (JSON / Text)'),
                  ),
                ],
                const SizedBox(height: 12),
                FilledButton.icon(
                  onPressed: _sending ? null : _send,
                  icon: _sending
                      ? const SizedBox(
                          width: 16,
                          height: 16,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.send_rounded, size: 18),
                  label: Text(_sending ? '送信中...' : 'リクエスト送信'),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          if (_error != null)
            SectionCard(
              title: '通信エラー',
              child: SelectableText(
                _error!,
                style: ExpertTheme.mono.copyWith(fontSize: 12, color: cs.error),
              ),
            ),
          if (_statusCode != null) ...[
            SectionCard(
              title: 'レスポンス概要',
              child: Wrap(
                spacing: 12,
                runSpacing: 8,
                children: [
                  Chip(
                    label: Text(
                      'HTTP $_statusCode ${_reasonPhrase ?? ''}',
                      style: ExpertTheme.mono.copyWith(
                        fontWeight: FontWeight.w700,
                        color: _statusCode! < 400 ? ExpertColors.accentEmerald : cs.error,
                      ),
                    ),
                  ),
                  Chip(label: Text('${_elapsedMs ?? 0} ms', style: ExpertTheme.mono)),
                  Chip(label: Text('${_bodyBytes ?? 0} B', style: ExpertTheme.mono)),
                ],
              ),
            ),
            const SizedBox(height: 12),
            SectionCard(
              title: 'レスポンスボディ（JSON 自動整形）',
              trailing: IconButton(
                icon: const Icon(Icons.copy_rounded, size: 18),
                onPressed: () => copyWithToast(context, _responseBody),
              ),
              child: Container(
                constraints: const BoxConstraints(maxHeight: 340),
                child: SingleChildScrollView(
                  child: SelectableText(
                    _responseBody.isEmpty ? '(empty body)' : _responseBody,
                    style: ExpertTheme.mono.copyWith(fontSize: 11.5, height: 1.4),
                  ),
                ),
              ),
            ),
            const SizedBox(height: 12),
            SectionCard(
              title: 'レスポンスヘッダ (${_responseHeaders.length})',
              child: Column(
                children: [
                  for (final e in _responseHeaders.entries)
                    KeyValueRow(label: e.key, value: e.value),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }
}
