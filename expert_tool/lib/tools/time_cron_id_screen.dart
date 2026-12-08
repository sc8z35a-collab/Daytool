import 'package:material_ui/material_ui.dart';

import '../core/time_cron_id_engine.dart';
import '../theme/expert_theme.dart';

class TimeCronIdScreen extends StatefulWidget {
  const TimeCronIdScreen({super.key});

  @override
  State<TimeCronIdScreen> createState() => _TimeCronIdScreenState();
}

class _TimeCronIdScreenState extends State<TimeCronIdScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 3, vsync: this);

  late final TextEditingController _tsCtrl = TextEditingController(
    text: '${DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000}',
  );
  final _cronCtrl = TextEditingController(text: '*/15 9-18 * * 1-5');
  List<String> _generatedIds = const [];
  String _idType = 'uuid_v7';
  int _idCount = 8;

  @override
  void initState() {
    super.initState();
    _regenIds();
  }

  @override
  void dispose() {
    _tabs.dispose();
    _tsCtrl.dispose();
    _cronCtrl.dispose();
    super.dispose();
  }

  void _regenIds() {
    final out = List<String>.generate(_idCount, (_) {
      return switch (_idType) {
        'uuid_v4' => TimeCronIdEngine.generateUuidV4(),
        'ulid' => TimeCronIdEngine.generateUlid(),
        'nanoid' => TimeCronIdEngine.generateNanoId(),
        _ => TimeCronIdEngine.generateUuidV7(),
      };
    });
    setState(() => _generatedIds = out);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Epoch / Cron / UUID・ULID ワークベンチ'),
        bottom: TabBar(
          controller: _tabs,
          tabs: const [
            Tab(text: 'Unix / ISO 変換'),
            Tab(text: 'Cron 実行予測'),
            Tab(text: 'UUID / ULID 生成'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabs,
        children: [
          _buildEpochTab(context),
          _buildCronTab(context),
          _buildIdTab(context),
        ],
      ),
    );
  }

  Widget _buildEpochTab(BuildContext context) {
    DateTime? dt;
    String? err;
    try {
      dt = TimeCronIdEngine.parseFlexibleTimestamp(_tsCtrl.text);
    } catch (e) {
      err = e.toString();
    }

    final jst = dt?.add(const Duration(hours: 9));
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: 'Unix 秒/ミリ秒/マイクロ秒/ナノ秒 または ISO-8601',
          trailing: TextButton(
            onPressed: () {
              _tsCtrl.text = '${DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000}';
              setState(() {});
            },
            child: const Text('現在時刻'),
          ),
          child: TextField(
            controller: _tsCtrl,
            style: ExpertTheme.mono,
            decoration: InputDecoration(
              hintText: '例: 1735689600 または 2026-12-08T12:00:00Z',
              errorText: err,
            ),
            onChanged: (_) => setState(() {}),
          ),
        ),
        const SizedBox(height: 12),
        if (dt != null)
          SectionCard(
            title: '相互変換結果（タップでコピー）',
            child: Column(
              children: [
                KeyValueRow(label: 'ISO-8601 (UTC)', value: dt.toIso8601String()),
                KeyValueRow(
                  label: 'JST (+09:00)',
                  value: '${jst!.toIso8601String().replaceFirst('Z', '')}+09:00',
                ),
                KeyValueRow(label: '端末ローカル', value: dt.toLocal().toIso8601String()),
                KeyValueRow(label: 'Unix 秒 (s)', value: '${dt.millisecondsSinceEpoch ~/ 1000}'),
                KeyValueRow(label: 'Unix ミリ秒 (ms)', value: '${dt.millisecondsSinceEpoch}'),
                KeyValueRow(label: 'Unix マイクロ秒 (µs)', value: '${dt.microsecondsSinceEpoch}'),
                KeyValueRow(label: 'Unix ナノ秒 (ns)', value: '${dt.microsecondsSinceEpoch}000'),
              ],
            ),
          ),
      ],
    );
  }

  Widget _buildCronTab(BuildContext context) {
    List<DateTime> nextRuns = const [];
    String? err;
    try {
      nextRuns = TimeCronIdEngine.nextCronOccurrences(
        _cronCtrl.text,
        from: DateTime.now(),
        count: 10,
      );
    } catch (e) {
      err = e.toString();
    }

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: '5 フィールド Cron 式 (分 時 日 月 曜日[0=日..6=土])',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _cronCtrl,
                style: ExpertTheme.mono.copyWith(fontSize: 15),
                decoration: InputDecoration(errorText: err),
                onChanged: (_) => setState(() {}),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  for (final preset in const [
                    ('毎時0分', '0 * * * *'),
                    ('平日15分毎', '*/15 9-18 * * 1-5'),
                    ('毎日03:30', '30 3 * * *'),
                    ('毎週月曜9時', '0 9 * * 1'),
                    ('毎月1日0時', '0 0 1 * *'),
                  ])
                    ActionChip(
                      label: Text('${preset.$1} (${preset.$2})', style: ExpertTheme.mono.copyWith(fontSize: 10.5)),
                      onPressed: () {
                        _cronCtrl.text = preset.$2;
                        setState(() {});
                      },
                    ),
                ],
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: '次回実行スケジュール (最大 10 件)',
          child: nextRuns.isEmpty
              ? const Text('該当する次回実行時刻がありません')
              : Column(
                  children: [
                    for (var i = 0; i < nextRuns.length; i++)
                      KeyValueRow(
                        label: '#${i + 1}',
                        value: nextRuns[i].toIso8601String().substring(0, 16).replaceFirst('T', ' '),
                      ),
                  ],
                ),
        ),
      ],
    );
  }

  Widget _buildIdTab(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: 'ID 一括生成（ローカル CSPRNG）',
          trailing: IconButton(
            tooltip: '全てコピー',
            icon: const Icon(Icons.copy_all_rounded),
            onPressed: () => copyWithToast(context, _generatedIds.join('\n'), label: '${_generatedIds.length} 件コピーしました'),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  for (final t in const [
                    ('uuid_v7', 'UUID v7 (時刻順)'),
                    ('uuid_v4', 'UUID v4'),
                    ('ulid', 'ULID (26文字)'),
                    ('nanoid', 'NanoID (21文字)'),
                  ])
                    ChoiceChip(
                      label: Text(t.$2),
                      selected: _idType == t.$1,
                      onSelected: (_) {
                        setState(() => _idType = t.$1);
                        _regenIds();
                      },
                    ),
                ],
              ),
              const SizedBox(height: 8),
              Row(
                children: [
                  Text('生成数: $_idCount', style: ExpertTheme.mono.copyWith(fontSize: 12)),
                  Expanded(
                    child: Slider(
                      value: _idCount.toDouble(),
                      min: 1,
                      max: 30,
                      divisions: 29,
                      onChanged: (v) {
                        setState(() => _idCount = v.round());
                        _regenIds();
                      },
                    ),
                  ),
                  FilledButton.icon(
                    onPressed: _regenIds,
                    icon: const Icon(Icons.refresh_rounded, size: 16),
                    label: const Text('再生成'),
                  ),
                ],
              ),
              const Divider(height: 16),
              for (final id in _generatedIds)
                InkWell(
                  onTap: () => copyWithToast(context, id),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 5),
                    child: Text(id, style: ExpertTheme.mono.copyWith(fontSize: 12.5)),
                  ),
                ),
            ],
          ),
        ),
      ],
    );
  }
}
