import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/export_logs/export_logs_screen.dart';
import 'package:drift/drift.dart' hide isNull, isNotNull;
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('deleting an export log asks first, and cancel keeps it', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);
    final now = DateTime.now().millisecondsSinceEpoch;
    await db.insertExportLog(
      ExportLogsTableCompanion.insert(
        id: 'log-1',
        deviceId: 'device-1',
        startedAt: now - 1000,
        finishedAt: now,
        elapsedMs: 1000,
        itemCount: 3,
        totalDurationMs: 9000,
        aspectRatioLabel: 'auto',
        width: 1920,
        height: 1080,
        fps: 30,
        fitMode: 'fit',
        container: 'mp4',
        videoCodec: 'h264',
        encoderBackend: 'sw_ffmpeg',
        encoderName: 'libx264',
        videoBitrateBps: 8000000,
        audioBitrateBps: 192000,
        audioCodec: const Value('aac'),
        predictedSizeBytes: 1000,
        status: 'success',
        createdAt: now,
        updatedAt: now,
      ),
    );
    final store = MemorySessionStore();
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    await tester.runAsync(() async {
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            appDatabaseProvider.overrideWithValue(db),
            sessionStoreProvider.overrideWithValue(store),
            apiClientProvider.overrideWithValue(api),
            syncServiceProvider.overrideWithValue(sync),
          ],
          child: MaterialApp(theme: DaytoolTheme.build(), home: const ExportLogsScreen()),
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 50));
    });
    await tester.pump();
    expect(find.byKey(const ValueKey('delete_log_log-1')), findsOneWidget);

    Future<int?> deletedAt() async =>
        (await (db.select(db.exportLogsTable)..where((t) => t.id.equals('log-1'))).getSingle()).deletedAt;

    Future<void> settle() async {
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
    }

    // Cancel: nothing is deleted
    await tester.tap(find.byKey(const ValueKey('delete_log_log-1')));
    await settle();
    expect(find.text('この書き出し履歴を削除しますか？'), findsOneWidget);
    await tester.tap(find.text('キャンセル'));
    await settle();
    expect(find.text('この書き出し履歴を削除しますか？'), findsNothing);
    expect(await tester.runAsync(deletedAt), isNull);

    // Confirm: the log is soft-deleted (and queued for sync)
    await tester.tap(find.byKey(const ValueKey('delete_log_log-1')));
    await settle();
    await tester.tap(find.byKey(const ValueKey('confirm_delete_log_btn')));
    await tester.pump();
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 200)));
    await settle();
    expect(find.byKey(const ValueKey('delete_log_log-1')), findsNothing);
    expect(await tester.runAsync(deletedAt), isNotNull); // tombstone, synced to other devices

    await tester.pumpWidget(const SizedBox());
    await tester.pump(const Duration(seconds: 1));
  });
}
