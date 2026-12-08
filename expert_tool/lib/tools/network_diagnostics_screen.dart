import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../platform/expert_native_bridge.dart';
import '../theme/expert_theme.dart';

class _PortProbeResult {
  const _PortProbeResult({
    required this.port,
    required this.open,
    required this.rttMs,
    this.detail,
  });

  final int port;
  final bool open;
  final int rttMs;
  final String? detail;
}

class NetworkDiagnosticsScreen extends StatefulWidget {
  const NetworkDiagnosticsScreen({super.key});

  @override
  State<NetworkDiagnosticsScreen> createState() => _NetworkDiagnosticsScreenState();
}

class _NetworkDiagnosticsScreenState extends State<NetworkDiagnosticsScreen> {
  final _hostCtrl = TextEditingController(text: 'example.com');
  final _portsCtrl = TextEditingController(text: '22, 53, 80, 443, 8080, 8443');

  bool _dnsRunning = false;
  List<String> _dnsResults = const [];
  int? _dnsMs;
  String? _dnsError;

  bool _scanRunning = false;
  List<_PortProbeResult> _portResults = const [];

  Map<String, dynamic>? _nicInfo;
  String? _nicError;

  @override
  void initState() {
    super.initState();
    _loadNics();
  }

  @override
  void dispose() {
    _hostCtrl.dispose();
    _portsCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadNics() async {
    try {
      final data = await ExpertNativeBridge.probeNetworkInterfaces();
      if (!mounted) return;
      setState(() {
        _nicInfo = data;
        _nicError = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _nicError = 'NIC 取得失敗（Android 実機で有効）: $e');
    }
  }

  Future<void> _runDns() async {
    final host = _hostCtrl.text.trim();
    if (host.isEmpty) return;
    setState(() {
      _dnsRunning = true;
      _dnsError = null;
      _dnsResults = const [];
    });
    final sw = Stopwatch()..start();
    try {
      final addrs = await InternetAddress.lookup(host).timeout(const Duration(seconds: 8));
      sw.stop();
      if (!mounted) return;
      setState(() {
        _dnsMs = sw.elapsedMilliseconds;
        _dnsResults = addrs
            .map((a) => '${a.type == InternetAddressType.IPv6 ? "AAAA" : "A"}  ${a.address}')
            .toList(growable: false);
      });
    } catch (e) {
      sw.stop();
      if (!mounted) return;
      setState(() {
        _dnsMs = sw.elapsedMilliseconds;
        _dnsError = e.toString();
      });
    } finally {
      if (mounted) setState(() => _dnsRunning = false);
    }
  }

  Future<void> _runPortScan() async {
    final host = _hostCtrl.text.trim();
    if (host.isEmpty) return;
    final ports = _portsCtrl.text
        .split(RegExp(r'[\s,;]+'))
        .map((s) => int.tryParse(s.trim()))
        .whereType<int>()
        .where((p) => p >= 1 && p <= 65535)
        .toSet()
        .toList()
      ..sort();
    if (ports.isEmpty) return;

    setState(() {
      _scanRunning = true;
      _portResults = const [];
    });

    final results = await Future.wait(
      ports.take(32).map((port) async {
        final sw = Stopwatch()..start();
        try {
          final sock = await Socket.connect(host, port, timeout: const Duration(seconds: 2));
          sw.stop();
          sock.destroy();
          return _PortProbeResult(port: port, open: true, rttMs: sw.elapsedMilliseconds);
        } catch (e) {
          sw.stop();
          return _PortProbeResult(
            port: port,
            open: false,
            rttMs: sw.elapsedMilliseconds,
            detail: e is SocketException ? e.message : 'Timeout/Closed',
          );
        }
      }),
    );

    if (!mounted) return;
    setState(() {
      _portResults = results;
      _scanRunning = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    final interfaces = (_nicInfo?['interfaces'] as List?)?.cast<Map<String, dynamic>>() ?? const [];
    final transports = (_nicInfo?['activeTransports'] as List?)?.cast<String>() ?? const [];

    return Scaffold(
      appBar: AppBar(
        title: const Text('DNS / TCP ポート / NIC 診断'),
        actions: [
          IconButton(
            tooltip: 'NIC を再読込',
            icon: const Icon(Icons.refresh_rounded),
            onPressed: _loadNics,
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          SectionCard(
            title: 'ホスト指定・DNS / TCP 到達性計測',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  controller: _hostCtrl,
                  style: ExpertTheme.mono,
                  decoration: const InputDecoration(labelText: 'ホスト名または IP アドレス'),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _portsCtrl,
                  style: ExpertTheme.mono,
                  decoration: const InputDecoration(labelText: '検査ポート（カンマ区切り・最大32件）'),
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: FilledButton.icon(
                        onPressed: _dnsRunning ? null : _runDns,
                        icon: const Icon(Icons.dns_outlined, size: 17),
                        label: Text(_dnsRunning ? '解決中...' : 'DNS 解決'),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: OutlinedButton.icon(
                        onPressed: _scanRunning ? null : _runPortScan,
                        icon: const Icon(Icons.radar_rounded, size: 17),
                        label: Text(_scanRunning ? '計測中...' : 'TCP ポート診断'),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
          if (_dnsResults.isNotEmpty || _dnsError != null) ...[
            const SizedBox(height: 12),
            SectionCard(
              title: 'DNS 解決結果 (${_dnsMs ?? 0} ms)',
              child: _dnsError != null
                  ? SelectableText(_dnsError!, style: ExpertTheme.mono.copyWith(fontSize: 12))
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        for (final r in _dnsResults)
                          InkWell(
                            onTap: () => copyWithToast(context, r),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(vertical: 4),
                              child: Text(r, style: ExpertTheme.mono.copyWith(fontSize: 12.5)),
                            ),
                          ),
                      ],
                    ),
            ),
          ],
          if (_portResults.isNotEmpty) ...[
            const SizedBox(height: 12),
            SectionCard(
              title: 'TCP 接続結果（RTT 実測）',
              child: Column(
                children: [
                  for (final r in _portResults)
                    Padding(
                      padding: const EdgeInsets.symmetric(vertical: 4),
                      child: Row(
                        children: [
                          Icon(
                            r.open ? Icons.check_circle_rounded : Icons.cancel_outlined,
                            size: 16,
                            color: r.open ? ExpertColors.accentEmerald : ExpertColors.accentRose,
                          ),
                          const SizedBox(width: 8),
                          SizedBox(
                            width: 72,
                            child: Text(
                              'TCP/${r.port}',
                              style: ExpertTheme.mono.copyWith(fontWeight: FontWeight.w700, fontSize: 12),
                            ),
                          ),
                          SizedBox(
                            width: 68,
                            child: Text(
                              r.open ? 'OPEN' : 'CLOSED',
                              style: ExpertTheme.mono.copyWith(
                                fontSize: 11.5,
                                color: r.open ? ExpertColors.accentEmerald : ExpertColors.accentRose,
                              ),
                            ),
                          ),
                          Expanded(
                            child: Text(
                              '${r.rttMs} ms',
                              style: ExpertTheme.mono.copyWith(fontSize: 12),
                            ),
                          ),
                        ],
                      ),
                    ),
                ],
              ),
            ),
          ],
          const SizedBox(height: 12),
          SectionCard(
            title: '端末ネットワークインターフェース (NIC)',
            child: _nicError != null
                ? Text(_nicError!, style: const TextStyle(fontSize: 12))
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      KeyValueRow(
                        label: 'アクティブ回線',
                        value: transports.isEmpty ? 'なし / オフライン' : transports.join(', '),
                        monospace: false,
                      ),
                      KeyValueRow(
                        label: 'リンク推定帯域',
                        value:
                            '↓ ${_nicInfo?['downstreamKbps'] ?? 0} Kbps / ↑ ${_nicInfo?['upstreamKbps'] ?? 0} Kbps',
                      ),
                      const Divider(height: 16),
                      for (final nif in interfaces) ...[
                        if ((nif['addresses'] as List?)?.isNotEmpty == true) ...[
                          Text(
                            '${nif['name']}  (MTU ${nif['mtu']}, ${nif['isUp'] == true ? 'UP' : 'DOWN'})',
                            style: ExpertTheme.mono.copyWith(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              color: Theme.of(context).colorScheme.primary,
                            ),
                          ),
                          for (final a in (nif['addresses'] as List).cast<Map<String, dynamic>>())
                            KeyValueRow(
                              label: '${a['family']}',
                              value: '${a['address']}/${a['prefixLength']}',
                            ),
                          const SizedBox(height: 6),
                        ],
                      ],
                    ],
                  ),
          ),
        ],
      ),
    );
  }
}
