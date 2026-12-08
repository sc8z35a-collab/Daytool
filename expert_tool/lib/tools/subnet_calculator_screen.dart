import 'package:material_ui/material_ui.dart';

import '../core/subnet_engine.dart';
import '../theme/expert_theme.dart';

class SubnetCalculatorScreen extends StatefulWidget {
  const SubnetCalculatorScreen({super.key});

  @override
  State<SubnetCalculatorScreen> createState() => _SubnetCalculatorScreenState();
}

class _SubnetCalculatorScreenState extends State<SubnetCalculatorScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 2, vsync: this);
  final _v4Ctrl = TextEditingController(text: '192.168.10.42/24');
  final _v6Ctrl = TextEditingController(text: '2001:db8:85a3::8a2e:370:7334/64');
  int _splitPrefix = 26;

  @override
  void dispose() {
    _tabs.dispose();
    _v4Ctrl.dispose();
    _v6Ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('CIDR / サブネット計算機'),
        bottom: TabBar(
          controller: _tabs,
          tabs: const [
            Tab(text: 'IPv4 / VLSM'),
            Tab(text: 'IPv6 展開・圧縮'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabs,
        children: [
          _buildIpv4Tab(context),
          _buildIpv6Tab(context),
        ],
      ),
    );
  }

  Widget _buildIpv4Tab(BuildContext context) {
    final info = SubnetEngine.analyzeIpv4(_v4Ctrl.text);
    final effectiveSplit = info != null
        ? _splitPrefix.clamp(info.prefix, 32)
        : _splitPrefix;
    final slices = info != null && effectiveSplit > info.prefix
        ? SubnetEngine.splitSubnets('${info.network}/${info.prefix}', effectiveSplit)
        : const <SubnetSlice>[];

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: 'IPv4 / CIDR 入力',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _v4Ctrl,
                style: ExpertTheme.mono,
                decoration: const InputDecoration(
                  hintText: '例: 10.20.30.40/22 または 192.168.1.1/255.255.255.0',
                ),
                onChanged: (_) => setState(() {}),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  for (final sample in [
                    '192.168.1.1/24',
                    '10.0.0.1/16',
                    '172.16.40.12/22',
                    '100.64.0.1/28',
                    '198.51.100.5/31',
                  ])
                    ActionChip(
                      label: Text(sample, style: ExpertTheme.mono.copyWith(fontSize: 11)),
                      onPressed: () {
                        _v4Ctrl.text = sample;
                        setState(() {});
                      },
                    ),
                ],
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        if (info == null)
          const SectionCard(
            title: '解析エラー',
            child: Text('有効な IPv4 アドレスとプレフィックス (/0〜/32) またはマスクを入力してください。'),
          )
        else ...[
          SectionCard(
            title: 'サブネット解析結果（タップでコピー）',
            child: Column(
              children: [
                KeyValueRow(label: 'CIDR 表記', value: '${info.network}/${info.prefix}'),
                KeyValueRow(label: 'サブネットマスク', value: info.mask),
                KeyValueRow(label: 'ワイルドカード', value: info.wildcard),
                KeyValueRow(label: 'ネットワーク', value: info.network),
                KeyValueRow(label: 'ブロードキャスト', value: info.broadcast),
                KeyValueRow(label: 'ホスト範囲', value: '${info.firstHost} – ${info.lastHost}'),
                KeyValueRow(label: '総アドレス数', value: '${info.totalAddresses}'),
                KeyValueRow(label: '利用可能ホスト数', value: '${info.usableHosts}'),
                KeyValueRow(label: 'クラス / スコープ', value: '${info.networkClass} · ${info.scopeLabel}', monospace: false),
                KeyValueRow(label: 'IPv4 射影 IPv6', value: info.ipv4MappedIpv6),
                const Divider(height: 16),
                KeyValueRow(label: 'IP (2進数)', value: info.ipBinary),
                KeyValueRow(label: 'Mask (2進数)', value: info.maskBinary),
              ],
            ),
          ),
          const SizedBox(height: 12),
          SectionCard(
            title: 'VLSM サブネット分割 (/${info.prefix} → /$effectiveSplit)',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (info.prefix < 32)
                  Slider(
                    value: effectiveSplit.toDouble(),
                    min: info.prefix.toDouble(),
                    max: 32,
                    divisions: (32 - info.prefix).clamp(1, 32),
                    label: '/$effectiveSplit',
                    onChanged: (v) => setState(() => _splitPrefix = v.round()),
                  ),
                if (slices.isEmpty)
                  Text(
                    'スライダーを右に動かすとサブネットを等分割します（最大 64 件表示）。',
                    style: TextStyle(
                      fontSize: 12,
                      color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.65),
                    ),
                  )
                else
                  Column(
                    children: [
                      for (final s in slices)
                        Padding(
                          padding: const EdgeInsets.symmetric(vertical: 4),
                          child: InkWell(
                            onTap: () => copyWithToast(context, s.cidr),
                            child: Row(
                              children: [
                                SizedBox(
                                  width: 140,
                                  child: Text(
                                    s.cidr,
                                    style: ExpertTheme.mono.copyWith(
                                      fontSize: 12,
                                      fontWeight: FontWeight.w700,
                                    ),
                                  ),
                                ),
                                Expanded(
                                  child: Text(
                                    '${s.firstHost}..${s.lastHost} (${s.usableHosts})',
                                    style: ExpertTheme.mono.copyWith(fontSize: 11),
                                    overflow: TextOverflow.ellipsis,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                    ],
                  ),
              ],
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildIpv6Tab(BuildContext context) {
    final info = SubnetEngine.analyzeIpv6(_v6Ctrl.text);
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: 'IPv6 アドレス / プレフィックス入力',
          child: TextField(
            controller: _v6Ctrl,
            style: ExpertTheme.mono,
            decoration: const InputDecoration(
              hintText: '例: fe80::1/64 または 2001:db8::/48',
            ),
            onChanged: (_) => setState(() {}),
          ),
        ),
        const SizedBox(height: 12),
        if (info == null)
          const SectionCard(
            title: '解析エラー',
            child: Text('有効な IPv6 アドレス（省略表記 :: 可、任意で /0〜/128）を入力してください。'),
          )
        else
          SectionCard(
            title: 'IPv6 解析結果',
            child: Column(
              children: [
                KeyValueRow(label: '圧縮表記', value: '${info.compressed}/${info.prefix}'),
                KeyValueRow(label: '完全展開 (128-bit)', value: info.expanded),
                KeyValueRow(label: 'ネットワーク部', value: '${info.networkExpanded}/${info.prefix}'),
                KeyValueRow(label: 'スコープ判定', value: info.scopeLabel, monospace: false),
              ],
            ),
          ),
      ],
    );
  }
}
