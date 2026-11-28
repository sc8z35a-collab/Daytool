import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/platform/device_spec_channel.dart';
import '../../core/providers.dart';
import '../../core/theme/daytool_theme.dart';
import '../export_logs/export_logs_screen.dart';

final deviceSpecProvider = FutureProvider<DeviceSpec>((ref) async {
  return ref.watch(deviceSpecChannelProvider).probeDeviceSpec();
});

class DeviceInfoScreen extends ConsumerWidget {
  const DeviceInfoScreen({super.key, this.embedded = false});

  final bool embedded;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final specAsync = ref.watch(deviceSpecProvider);

    final body = specAsync.when(
      loading: () => const Center(
        child: SizedBox(
          width: 22,
          height: 22,
          child: CircularProgressIndicator(strokeWidth: 1.6),
        ),
      ),
      error: (err, _) => Center(
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text(
                '端末スペックを取得できませんでした',
                style: TextStyle(fontSize: 13, color: DaytoolColors.danger),
              ),
              const SizedBox(height: 8),
              OutlinedButton(
                onPressed: () => ref.invalidate(deviceSpecProvider),
                child: const Text('再計測'),
              ),
            ],
          ),
        ),
      ),
      data: (spec) => ListView(
        padding: const EdgeInsets.all(14),
        children: [
          const _SectionTitle('ハードウェア実測情報'),
          const SizedBox(height: 8),
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: DaytoolColors.surface,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: DaytoolColors.border, width: 0.75),
            ),
            child: Column(
              children: [
                _SpecRow('メーカー', spec.manufacturer),
                _SpecRow('モデル', '${spec.model} (${spec.device})'),
                _SpecRow('SoC', spec.socModel),
                _SpecRow('OS', 'Android ${spec.androidVersion} (API ${spec.sdkInt})'),
                _SpecRow(
                  'メモリ',
                  spec.totalRamBytes > 0
                      ? '${formatBytesCompact(spec.totalRamBytes)}（空き ${formatBytesCompact(spec.availableRamBytes)}）'
                      : '取得不可',
                ),
                _SpecRow('CPU コア', spec.cpuCores > 0 ? '${spec.cpuCores} コア' : '取得不可'),
                _SpecRow(
                  'ABI',
                  spec.supportedAbis.isNotEmpty ? spec.supportedAbis.join(', ') : '取得不可',
                  isLast: true,
                ),
              ],
            ),
          ),
          const SizedBox(height: 18),
          const _SectionTitle('MediaCodec エンコーダ実測上限'),
          const SizedBox(height: 8),
          for (final key in const ['h264', 'hevc', 'vp9', 'av1', 'mpeg4'])
            if (spec.codecs.containsKey(key)) ...[
              _CodecCard(cap: spec.codecs[key]!),
              const SizedBox(height: 8),
            ],
        ],
      ),
    );

    if (embedded) return body;

    return Scaffold(
      appBar: AppBar(
        title: const Text('端末スペック'),
        actions: [
          IconButton(
            tooltip: '再計測',
            icon: const Icon(Icons.refresh_rounded, size: 19),
            onPressed: () => ref.invalidate(deviceSpecProvider),
          ),
        ],
      ),
      body: body,
    );
  }
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    return Text(
      text,
      style: const TextStyle(
        fontSize: 12,
        fontWeight: FontWeight.w600,
        color: DaytoolColors.inkSecondary,
        letterSpacing: 0.4,
      ),
    );
  }
}

class _SpecRow extends StatelessWidget {
  const _SpecRow(this.label, this.value, {this.isLast = false});

  final String label;
  final String value;
  final bool isLast;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(vertical: 7),
      decoration: isLast
          ? null
          : const BoxDecoration(
              border: Border(
                bottom: BorderSide(color: DaytoolColors.border, width: 0.6),
              ),
            ),
      child: Row(
        children: [
          SizedBox(
            width: 84,
            child: Text(
              label,
              style: const TextStyle(fontSize: 12, color: DaytoolColors.inkMuted),
            ),
          ),
          Expanded(
            child: Text(
              value,
              textAlign: TextAlign.right,
              style: DaytoolTheme.monoNumeric.copyWith(fontSize: 12),
            ),
          ),
        ],
      ),
    );
  }
}

class _CodecCard extends StatelessWidget {
  const _CodecCard({required this.cap});

  final CodecCapability cap;

  String _formatBitrate(int bps) {
    if (bps <= 0) return '—';
    if (bps >= 1000000) return '${(bps / 1000000).toStringAsFixed(1)} Mbps';
    return '${(bps / 1000).round()} kbps';
  }

  @override
  Widget build(BuildContext context) {
    final badgeText = cap.hardwareAccelerated
        ? 'HW 対応'
        : (cap.available ? 'SW のみ' : 'FFmpeg フォールバック');
    final badgeColor = cap.hardwareAccelerated
        ? DaytoolColors.ink
        : DaytoolColors.inkSecondary;

    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: DaytoolColors.border, width: 0.75),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Text(
                cap.codecKey.toUpperCase(),
                style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
              ),
              const SizedBox(width: 8),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                decoration: BoxDecoration(
                  color: cap.hardwareAccelerated
                      ? DaytoolColors.ink
                      : DaytoolColors.background,
                  borderRadius: BorderRadius.circular(4),
                  border: Border.all(color: badgeColor, width: 0.75),
                ),
                child: Text(
                  badgeText,
                  style: TextStyle(
                    fontSize: 10,
                    fontWeight: FontWeight.w600,
                    color: cap.hardwareAccelerated
                        ? DaytoolColors.background
                        : badgeColor,
                  ),
                ),
              ),
              const Spacer(),
              if (cap.supportsCbr)
                const Text(
                  'CBR',
                  style: TextStyle(
                    fontSize: 10,
                    fontWeight: FontWeight.w600,
                    color: DaytoolColors.inkSecondary,
                  ),
                ),
            ],
          ),
          if (cap.encoderName != null) ...[
            const SizedBox(height: 4),
            Text(
              cap.encoderName!,
              style: DaytoolTheme.monoNumeric.copyWith(
                fontSize: 10,
                color: DaytoolColors.inkMuted,
              ),
            ),
          ],
          if (cap.available) ...[
            const SizedBox(height: 8),
            Wrap(
              spacing: 12,
              runSpacing: 4,
              children: [
                Text(
                  '最大 ${cap.maxWidth}×${cap.maxHeight}',
                  style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11),
                ),
                Text(
                  '最大 ${cap.maxFrameRate} fps',
                  style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11),
                ),
                Text(
                  '上限 ${_formatBitrate(cap.maxBitrateBps)}',
                  style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}
