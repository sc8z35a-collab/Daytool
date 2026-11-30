import 'dart:async';

import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/diagnostics_channel.dart';
import 'package:daytool/core/platform/export_service_channel.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/media_concat/state/export_job_controller.dart';
import 'package:daytool/features/media_concat/state/timeline_controller.dart';
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _SlowDiagnostics extends DiagnosticsChannel {
  final Completer<void> gate = Completer<void>();

  @override
  Future<void> resetExportStageLog(String header) => gate.future;

  @override
  Future<void> recordExportStage(String stage, [String detail = '']) async {}
}

class _DenyingExportService extends ExportServiceChannel {
  int permissionChecks = 0;

  @override
  Future<bool> requestNotificationPermission() async => true;

  @override
  Future<bool> ensureLegacyWritePermission() async {
    permissionChecks++;
    return false; // ends the export right away, before any encoding
  }
}

void main() {
  test('a double tap on 書き出し starts one export, not two at once', () async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);
    final store = MemorySessionStore();
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);
    final diagnostics = _SlowDiagnostics();
    final exportService = _DenyingExportService();
    final container = ProviderContainer(
      overrides: [
        appDatabaseProvider.overrideWithValue(db),
        sessionStoreProvider.overrideWithValue(store),
        apiClientProvider.overrideWithValue(api),
        syncServiceProvider.overrideWithValue(sync),
        diagnosticsChannelProvider.overrideWithValue(diagnostics),
        exportServiceChannelProvider.overrideWithValue(exportService),
      ],
    );
    addTearDown(container.dispose);

    container.read(timelineControllerProvider.notifier).appendNativeItems(const [
      NativeMediaItem(
        uri: 'content://vid/1',
        displayName: 'clip.mp4',
        mimeType: 'video/mp4',
        isVideo: true,
        sizeBytes: 2048000,
        width: 1920,
        height: 1080,
        durationMs: 3000,
        hasAudio: true,
        rotationDegrees: 0,
        exifOrientation: 1,
        isHdr: false,
        requiresImagePredecode: false,
        metadataProbed: true,
      ),
    ]);
    final ctrl = container.read(exportJobControllerProvider.notifier);

    final first = ctrl.startExport();
    final second = ctrl.startExport(); // the button is still enabled for this frame
    expect(container.read(exportJobControllerProvider).running, isTrue);

    diagnostics.gate.complete();
    final results = await Future.wait([first, second]);
    expect(results[1], isNull); // the second tap is ignored
    expect(results[0]?.status, 'failed'); // storage permission denied in this test
    expect(exportService.permissionChecks, 1);
    expect(container.read(exportJobControllerProvider).running, isFalse);
  });
}
