import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/config/app_config.dart';
import '../../core/platform/device_spec_channel.dart';
import '../../core/platform/diagnostics_channel.dart';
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
    final diagAsync = ref.watch(diagnosticsReportProvider);

    final body = specAsync.when(
      loading: () => const Center(
        child: SizedBox(
          width: 22,
          height: 22,
          child: CircularProgressIndicator(strokeWidth: 1.6),
        ),
      ),
      error: (err, _) => ListView(
        padding: const EdgeInsets.all(14),
        children: [
          Center(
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
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: DaytoolColors.surface,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: DaytoolColors.border, width: 0.75),
            ),
            child: const _SpecRow('ビルド SHA', AppConfig.buildCommitSha, isLast: true),
          ),
          const SizedBox(height: 12),
          _DiagnosticsSection(diagAsync: diagAsync),
        ],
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
                ),
                const _SpecRow('ビルド SHA', AppConfig.buildCommitSha, isLast: true),
              ],
            ),
          ),
          const SizedBox(height: 18),
          const _SectionTitle('MediaCodec エンコーダ実測上限'),
          const SizedBox(height: 8),
          if (spec.codecs.isEmpty)
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: DaytoolColors.surface,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: DaytoolColors.border, width: 0.75),
              ),
              child: const Text(
                'MediaCodec エンコーダ情報が取得できませんでした（FFmpeg ソフトウェアエンコードを使用します）',
                style: TextStyle(fontSize: 12, color: DaytoolColors.inkMuted),
              ),
            )
          else ...[
            for (final key in [
              for (final preferred in const ['h264', 'hevc', 'vp9', 'av1', 'mpeg4'])
                if (spec.codecs.containsKey(preferred)) preferred,
              for (final extra in spec.codecs.keys)
                if (!const {'h264', 'hevc', 'vp9', 'av1', 'mpeg4'}.contains(extra)) extra,
            ]) ...[
              _CodecCard(cap: spec.codecs[key]!),
              const SizedBox(height: 8),
            ],
          ],
          const SizedBox(height: 14),
          _DiagnosticsSection(diagAsync: diagAsync),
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
            onPressed: () {
              ref.invalidate(deviceSpecProvider);
              ref.invalidate(diagnosticsReportProvider);
            },
          ),
        ],
      ),
      body: SafeArea(child: body),
    );
  }
}

class _DiagnosticsSection extends ConsumerWidget {
  const _DiagnosticsSection({required this.diagAsync});

  final AsyncValue<DiagnosticsReport> diagAsync;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final report = diagAsync.asData?.value ?? DiagnosticsReport.empty;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          spacing: 6,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          alignment: WrapAlignment.spaceBetween,
          children: [
            const _SectionTitle('診断ログ（クラッシュ・書き出しステージ）'),
            if (report.hasAnyLog)
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  TextButton.icon(
                    onPressed: () async {
                      try {
                        final text = report.buildCopyText();
                        await ref.read(securityChannelProvider).copyDiagnosticText(text);
                        if (context.mounted) {
                          ScaffoldMessenger.maybeOf(context)?.showSnackBar(
                            const SnackBar(content: Text('診断ログをコピーしました')),
                          );
                        }
                      } catch (_) {
                        if (context.mounted) {
                          ScaffoldMessenger.maybeOf(context)?.showSnackBar(
                            const SnackBar(content: Text('診断ログのコピーに失敗しました')),
                          );
                        }
                      }
                    },
                    icon: const Icon(Icons.copy_rounded, size: 14),
                    label: const Text('コピー', style: TextStyle(fontSize: 12)),
                    style: TextButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                      minimumSize: Size.zero,
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    ),
                  ),
                  TextButton(
                    onPressed: () async {
                      try {
                        await ref.read(diagnosticsChannelProvider).clearDiagnostics();
                        if (context.mounted) {
                          ref.invalidate(diagnosticsReportProvider);
                        }
                      } catch (_) {
                        if (context.mounted) {
                          ScaffoldMessenger.maybeOf(context)?.showSnackBar(
                            const SnackBar(content: Text('診断ログのクリアに失敗しました')),
                          );
                        }
                      }
                    },
                    style: TextButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                      minimumSize: Size.zero,
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    ),
                    child: const Text(
                      'クリア',
                      style: TextStyle(fontSize: 12, color: DaytoolColors.inkMuted),
                    ),
                  ),
                ],
              ),
          ],
        ),
        const SizedBox(height: 8),
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: DaytoolColors.surface,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: DaytoolColors.border, width: 0.75),
          ),
          child: !report.hasAnyLog
              ? const Text(
                  'クラッシュログおよび直前の書き出しステージ記録はありません',
                  style: TextStyle(fontSize: 12, color: DaytoolColors.inkMuted),
                )
              : Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    if (report.exportStageLog.trim().isNotEmpty) ...[
                      const Text(
                        '直前の書き出し到達ステージ',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                          color: DaytoolColors.inkSecondary,
                        ),
                      ),
                      const SizedBox(height: 4),
                      SelectableText(
                        report.exportStageLog.trim(),
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 10,
                          height: 1.4,
                        ),
                      ),
                    ],
                    if (report.lastCrashText.trim().isNotEmpty) ...[
                      if (report.exportStageLog.trim().isNotEmpty)
                        const Padding(
                          padding: EdgeInsets.symmetric(vertical: 10),
                          child: Divider(),
                        ),
                      const Text(
                        '直前のクラッシュログ (last_crash.txt)',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                          color: DaytoolColors.danger,
                        ),
                      ),
                      const SizedBox(height: 4),
                      SelectableText(
                        report.lastCrashText.trim(),
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 10,
                          height: 1.4,
                        ),
                      ),
                    ],
                    if (report.nonFatalLog.trim().isNotEmpty) ...[
                      if (report.exportStageLog.trim().isNotEmpty ||
                          report.lastCrashText.trim().isNotEmpty)
                        const Padding(
                          padding: EdgeInsets.symmetric(vertical: 10),
                          child: Divider(),
                        ),
                      const Text(
                        '非致命的フォールバック記録',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                          color: DaytoolColors.warning,
                        ),
                      ),
                      const SizedBox(height: 4),
                      SelectableText(
                        report.nonFatalLog.trim(),
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 10,
                          height: 1.4,
                        ),
                      ),
                    ],
                  ],
                ),
        ),
      ],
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
      child: LayoutBuilder(
        builder: (context, constraints) {
          final maxLabelW =
              constraints.maxWidth.isFinite ? constraints.maxWidth * 0.42 : 120.0;
          return Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              ConstrainedBox(
                constraints: BoxConstraints(
                  minWidth: maxLabelW < 72 ? maxLabelW : 72,
                  maxWidth: maxLabelW,
                ),
                child: Text(
                  label,
                  style: const TextStyle(fontSize: 12, color: DaytoolColors.inkMuted),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  value,
                  textAlign: TextAlign.right,
                  style: DaytoolTheme.monoNumeric.copyWith(fontSize: 12),
                ),
              ),
            ],
          );
        },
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
          Wrap(
            spacing: 8,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(
                cap.codecKey.toUpperCase(),
                style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
              ),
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
          if (cap.encoderName != null && cap.encoderName!.isNotEmpty) ...[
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
                  cap.maxWidth > 0 && cap.maxHeight > 0
                      ? '最大 ${cap.maxWidth}×${cap.maxHeight}'
                      : '最大 —',
                  style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11),
                ),
                Text(
                  cap.maxFrameRate > 0 ? '最大 ${cap.maxFrameRate} fps' : '最大 — fps',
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
