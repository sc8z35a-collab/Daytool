import 'dart:async';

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
  final safe = bytes < 0 ? 0 : bytes;
  if (safe < 1024) return '$safe B';
  if (safe < 1024 * 1024) return '${(safe / 1024).toStringAsFixed(1)} KB';
  if (safe < 1024 * 1024 * 1024) {
    return '${(safe / (1024 * 1024)).toStringAsFixed(2)} MB';
  }
  return '${(safe / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

/// "AAC 192k" / "FLAC" / "音声なし" for a logged audio codec id (null for pre-v2 logs).
String? formatLoggedAudio(String? codecId, int audioBitrateBps) {
  final codec = TargetAudioCodec.fromId(codecId);
  if (codec == null) return null;
  if (!codec.hasAudioTrack) return '音声なし';
  if (codec.isLossless || audioBitrateBps <= 0) return codec.label;
  return '${codec.label} ${(audioBitrateBps / 1000).round()}k';
}

String formatDurationMs(int ms) {
  final safeMs = ms < 0 ? 0 : ms;
  final totalSec = safeMs ~/ 1000;
  final mins = totalSec ~/ 60;
  final secs = totalSec % 60;
  final tenths = (safeMs % 1000) ~/ 100;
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
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Text(
            '読み込みエラー: $err',
            style: const TextStyle(color: DaytoolColors.danger, fontSize: 13),
          ),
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
          itemBuilder: (context, index) => _ExportLogTile(key: ValueKey(logs[index].id), log: logs[index]),
        );
      },
    );

    if (embedded) return body;

    return Scaffold(
      appBar: AppBar(title: const Text('書き出しログ')),
      body: SafeArea(child: body),
    );
  }
}

class _ExportLogTile extends ConsumerWidget {
  const _ExportLogTile({super.key, required this.log});

  static const int _maxEpochMs = 8640000000000000;
  static final DateFormat _dateFmt = DateFormat('MM/dd HH:mm');

  final ExportLogsTableData log;

  static String _formatStartedAt(int epochMs) {
    if (epochMs < -_maxEpochMs || epochMs > _maxEpochMs) return '—';
    try {
      return _dateFmt.format(DateTime.fromMillisecondsSinceEpoch(epochMs));
    } catch (_) {
      return '—';
    }
  }

  /// The trash icon deleted at once (also from the other devices, via sync) with a
  /// 24 px target and no way back; a database error became a false crash report.
  Future<void> _confirmAndDelete(BuildContext context, WidgetRef ref) async {
    final db = ref.read(appDatabaseProvider);
    final sync = ref.read(syncServiceProvider);
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dlgCtx) => AlertDialog(
        scrollable: true,
        title: const Text(
          'この書き出し履歴を削除しますか？',
          style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
        ),
        content: const Text(
          '書き出した動画ファイルは消えません。履歴は、同じアカウントのほかの端末からも消えます。',
          style: TextStyle(fontSize: 12.5, height: 1.5),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dlgCtx).pop(false),
            child: const Text('キャンセル'),
          ),
          FilledButton(
            key: const ValueKey('confirm_delete_log_btn'),
            onPressed: () => Navigator.of(dlgCtx).pop(true),
            child: const Text('削除'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await db.softDeleteExportLog(log.id);
    } catch (_) {
      if (!context.mounted) return;
      ScaffoldMessenger.maybeOf(context)?.showSnackBar(
        const SnackBar(content: Text('履歴を削除できませんでした。もう一度お試しください')),
      );
      return;
    }
    try {
      await sync.refreshPendingCount();
      unawaited(sync.syncIfPossible());
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final startedLabel = _formatStartedAt(log.startedAt);
    final safeElapsedMs = log.elapsedMs < 0 ? 0 : log.elapsedMs;
    final rawName = log.outputDisplayName?.trim();
    final title = (rawName != null && rawName.isNotEmpty)
        ? rawName
        : '${log.videoCodec.toUpperCase()} (${log.container.toUpperCase()})';

    String? diffLabel;
    if (log.actualSizeBytes != null &&
        log.actualSizeBytes! >= 0 &&
        log.predictedSizeBytes > 0) {
      var diffPct =
          ((log.actualSizeBytes! - log.predictedSizeBytes) / log.predictedSizeBytes) * 100;
      if (diffPct.isFinite) {
        if (diffPct.abs() < 0.05) diffPct = 0.0;
        final sign = diffPct >= 0 ? '+' : '';
        diffLabel = '$sign${diffPct.toStringAsFixed(1)}%';
      }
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
                  title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                ),
              ),
              const SizedBox(width: 6),
              Text(
                startedLabel,
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 11,
                  color: DaytoolColors.inkMuted,
                ),
              ),
              const SizedBox(width: 4),
              IconButton(
                key: ValueKey('delete_log_${log.id}'),
                tooltip: '履歴を削除',
                onPressed: () => _confirmAndDelete(context, ref),
                visualDensity: VisualDensity.compact,
                constraints: const BoxConstraints(minWidth: 40, minHeight: 40),
                padding: EdgeInsets.zero,
                icon: const Icon(Icons.delete_outline, size: 18, color: DaytoolColors.inkMuted),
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
              _MetricChip('${(safeElapsedMs / 1000).toStringAsFixed(1)}s処理'),
            ],
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 10,
            runSpacing: 4,
            children: [
              Text(
                '予測 ${formatBytesCompact(log.predictedSizeBytes)}',
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 11,
                  color: DaytoolColors.inkSecondary,
                ),
              ),
              Text(
                '実測 ${log.actualSizeBytes != null ? formatBytesCompact(log.actualSizeBytes!) : '—'}',
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 11,
                  color: DaytoolColors.ink,
                ),
              ),
              if (diffLabel != null)
                Text(
                  '($diffLabel)',
                  style: DaytoolTheme.monoNumeric.copyWith(
                    fontSize: 11,
                    color: DaytoolColors.inkSecondary,
                  ),
                ),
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
