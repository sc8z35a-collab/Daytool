import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart';

import '../../core/db/app_database.dart';
import '../../core/providers.dart';
import '../../core/theme/daytool_theme.dart';
import '../media_concat/domain/export_preset.dart';

final exportLogsStreamProvider = StreamProvider<List<ExportLogsTableData>>((ref) {
  return ref.watch(appDatabaseProvider).watchExportLogs();
});

String formatBytesCompact(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  if (bytes < 1024 * 1024 * 1024) {
    return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MB';
  }
  return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

/// "AAC 192k" / "FLAC" / "音声なし" for a logged audio codec id (null for pre-v2 logs).
String? formatLoggedAudio(String? codecId, int audioBitrateBps) {
  final codec = TargetAudioCodec.fromId(codecId);
  if (codec == null) return null;
  if (!codec.hasAudioTrack) return '音声なし';
  if (codec.isLossless) return codec.label;
  return '${codec.label} ${(audioBitrateBps / 1000).round()}k';
}

String formatDurationMs(int ms) {
  final totalSec = ms ~/ 1000;
  final mins = totalSec ~/ 60;
  final secs = totalSec % 60;
  final tenths = (ms % 1000) ~/ 100;
  if (mins >= 60) {
    final hrs = mins ~/ 60;
    final remMins = mins % 60;
    return '${hrs.toString().padLeft(2, '0')}:${remMins.toString().padLeft(2, '0')}:${secs.toString().padLeft(2, '0')}';
  }
  return '${mins.toString().padLeft(2, '0')}:${secs.toString().padLeft(2, '0')}.$tenths';
}

class ExportLogsScreen extends ConsumerWidget {
  const ExportLogsScreen({super.key, this.embedded = false});

  final bool embedded;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final logsAsync = ref.watch(exportLogsStreamProvider);
    final body = logsAsync.when(
      loading: () => const Center(child: CircularProgressIndicator(strokeWidth: 1.5)),
      error: (err, _) => Center(
        child: Text(
          '読み込みエラー: $err',
          style: const TextStyle(color: DaytoolColors.danger, fontSize: 13),
        ),
      ),
      data: (logs) {
        if (logs.isEmpty) {
          return const Center(
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Text(
                '書き出し履歴はまだありません',
                style: TextStyle(fontSize: 13, color: DaytoolColors.inkMuted),
              ),
            ),
          );
        }
        return ListView.separated(
          padding: const EdgeInsets.all(12),
          itemCount: logs.length,
          separatorBuilder: (_, _) => const SizedBox(height: 8),
          itemBuilder: (context, index) => _ExportLogTile(log: logs[index]),
        );
      },
    );

    if (embedded) return body;

    return Scaffold(
      appBar: AppBar(title: const Text('書き出しログ')),
      body: body,
    );
  }
}

class _ExportLogTile extends ConsumerWidget {
  const _ExportLogTile({required this.log});

  final ExportLogsTableData log;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final dateFmt = DateFormat('MM/dd HH:mm');
    final started = DateTime.fromMillisecondsSinceEpoch(log.startedAt);

    String? diffLabel;
    if (log.actualSizeBytes != null && log.predictedSizeBytes > 0) {
      final diffPct =
          ((log.actualSizeBytes! - log.predictedSizeBytes) / log.predictedSizeBytes) * 100;
      final sign = diffPct >= 0 ? '+' : '';
      diffLabel = '$sign${diffPct.toStringAsFixed(1)}%';
    }

    final statusIcon = switch (log.status) {
      'success' => Icons.check_circle_outline_rounded,
      'cancelled' => Icons.cancel_outlined,
      _ => Icons.error_outline_rounded,
    };
    final statusColor = switch (log.status) {
      'success' => DaytoolColors.success,
      'cancelled' => DaytoolColors.inkMuted,
      _ => DaytoolColors.danger,
    };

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
              Icon(statusIcon, size: 16, color: statusColor),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  log.outputDisplayName ?? '${log.videoCodec.toUpperCase()} (${log.container.toUpperCase()})',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                ),
              ),
              Text(
                dateFmt.format(started),
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 11,
                  color: DaytoolColors.inkMuted,
                ),
              ),
              const SizedBox(width: 4),
              InkWell(
                onTap: () async {
                  await ref.read(appDatabaseProvider).softDeleteExportLog(log.id);
                  await ref.read(syncServiceProvider).refreshPendingCount();
                  await ref.read(syncServiceProvider).syncIfPossible(force: false);
                },
                borderRadius: BorderRadius.circular(4),
                child: const Padding(
                  padding: EdgeInsets.all(4),
                  child: Icon(Icons.delete_outline, size: 16, color: DaytoolColors.inkMuted),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 10,
            runSpacing: 4,
            children: [
              _MetricChip('${log.width}×${log.height}'),
              _MetricChip('${log.fps}fps'),
              _MetricChip('${log.itemCount}件'),
              _MetricChip(formatDurationMs(log.totalDurationMs)),
              _MetricChip(log.encoderBackend == 'hw_mediacodec' ? 'HW' : 'SW'),
              if (formatLoggedAudio(log.audioCodec, log.audioBitrateBps) case final audio?)
                _MetricChip(audio),
              _MetricChip('${(log.elapsedMs / 1000).toStringAsFixed(1)}s処理'),
            ],
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Text(
                '予測 ${formatBytesCompact(log.predictedSizeBytes)}',
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 11,
                  color: DaytoolColors.inkSecondary,
                ),
              ),
              const SizedBox(width: 10),
              Text(
                '実測 ${log.actualSizeBytes != null ? formatBytesCompact(log.actualSizeBytes!) : '—'}',
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 11,
                  color: DaytoolColors.ink,
                ),
              ),
              if (diffLabel != null) ...[
                const SizedBox(width: 8),
                Text(
                  '($diffLabel)',
                  style: DaytoolTheme.monoNumeric.copyWith(
                    fontSize: 11,
                    color: DaytoolColors.inkSecondary,
                  ),
                ),
              ],
            ],
          ),
          if (log.errorMessage != null && log.errorMessage!.isNotEmpty) ...[
            const SizedBox(height: 6),
            Text(
              log.errorMessage!,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontSize: 11, color: DaytoolColors.danger),
            ),
          ],
        ],
      ),
    );
  }
}

class _MetricChip extends StatelessWidget {
  const _MetricChip(this.label);

  final String label;

  @override
  Widget build(BuildContext context) {
    return Text(
      label,
      style: DaytoolTheme.monoNumeric.copyWith(
        fontSize: 11,
        color: DaytoolColors.inkSecondary,
      ),
    );
  }
}
