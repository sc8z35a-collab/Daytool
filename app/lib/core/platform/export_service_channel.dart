import 'package:flutter/services.dart';

class SavedVideoResult {
  const SavedVideoResult({
    required this.uri,
    required this.displayName,
    required this.relativePath,
    required this.sizeBytes,
  });

  final String uri;
  final String displayName;
  final String relativePath;
  final int sizeBytes;
}

enum ExportServiceEventType {
  cancelRequested,
  fgsTimeout,
}

class ExportServiceEvent {
  const ExportServiceEvent({required this.type});

  final ExportServiceEventType type;
}

class ExportServiceChannel {
  const ExportServiceChannel();

  static const _methodChannel =
      MethodChannel('io.github.sc8z35a.daytool/export_service');
  static const _eventChannel =
      EventChannel('io.github.sc8z35a.daytool/export_events');

  static final Stream<ExportServiceEvent> _eventsStream =
      _eventChannel.receiveBroadcastStream().asyncExpand<ExportServiceEvent>(
        (dynamic raw) async* {
          if (raw is! Map<Object?, Object?>) return;
          final type = raw['type']?.toString();
          if (type == 'fgs_timeout') {
            yield const ExportServiceEvent(
              type: ExportServiceEventType.fgsTimeout,
            );
          } else if (type == 'cancel_requested') {
            yield const ExportServiceEvent(
              type: ExportServiceEventType.cancelRequested,
            );
          }
        },
      );

  Stream<ExportServiceEvent> get events => _eventsStream;

  Future<bool> requestNotificationPermission() async {
    try {
      return await _methodChannel.invokeMethod<bool>('requestNotificationPermission') ??
          true;
    } catch (_) {
      return false;
    }
  }

  /// Android 7-9 (API 24-28) only: asks for WRITE_EXTERNAL_STORAGE before an export
  /// starts, so a denial is known before minutes of encoding instead of after.
  /// Returns true when saving is possible (always on API 29+ and off-device).
  Future<bool> ensureLegacyWritePermission() async {
    try {
      return await _methodChannel.invokeMethod<bool>('ensureLegacyWritePermission') ?? true;
    } catch (_) {
      // Unknown platform state: let the save-time check decide.
      return true;
    }
  }

  /// Returns true when the Foreground Service started, or false when safely falling
  /// back to foreground-only execution due to Android 14/15 / OEM restrictions.
  Future<bool> startForegroundExport({
    required String title,
    required String subtitle,
    required int progress,
    required int elapsedSec,
  }) async {
    try {
      final started = await _methodChannel.invokeMethod<bool>('startForegroundExport', {
        'title': title,
        'subtitle': subtitle,
        'progress': progress,
        'elapsedSec': elapsedSec,
      });
      return started ?? false;
    } catch (_) {
      return false;
    }
  }

  Future<void> updateForegroundExport({
    required String title,
    required String subtitle,
    required int progress,
    required int elapsedSec,
  }) async {
    try {
      await _methodChannel.invokeMethod<void>('updateForegroundExport', {
        'title': title,
        'subtitle': subtitle,
        'progress': progress,
        'elapsedSec': elapsedSec,
      });
    } catch (_) {}
  }

  Future<void> stopForegroundExport() async {
    try {
      await _methodChannel.invokeMethod<void>('stopForegroundExport');
    } catch (_) {}
  }

  Future<void> notifyExportFinished({
    required String title,
    required String body,
  }) async {
    try {
      await _methodChannel.invokeMethod<void>('notifyExportFinished', {
        'title': title,
        'body': body,
      });
    } catch (_) {}
  }

  /// Sends the Android Activity to background without destroying the FlutterEngine or running export.
  Future<void> moveTaskToBack() async {
    try {
      await _methodChannel.invokeMethod<void>('moveTaskToBack');
    } catch (_) {}
  }

  /// Cleanly finishes the Activity when no background export is active.
  Future<void> finishActivity() async {
    try {
      await _methodChannel.invokeMethod<void>('finishActivity');
    } catch (_) {
      try {
        await SystemNavigator.pop();
      } catch (_) {}
    }
  }

  Future<SavedVideoResult> saveVideoToMediaStore({
    required String sourcePath,
    required String displayName,
    required String mimeType,
  }) async {
    final raw = await _methodChannel.invokeMethod<Map<Object?, Object?>>(
      'saveVideoToMediaStore',
      {
        'sourcePath': sourcePath,
        'displayName': displayName,
        'mimeType': mimeType,
      },
    );
    if (raw == null) {
      throw PlatformException(
        code: 'MEDIASTORE_SAVE_EMPTY',
        message: 'MediaStore への保存結果が取得できませんでした。',
      );
    }
    final rawUri = raw['uri'];
    final rawDisplay = raw['displayName'];
    final rawRelPath = raw['relativePath'];
    final rawSize = raw['sizeBytes'];
    final parsedSize = rawSize is num && rawSize.isFinite ? rawSize.toInt() : 0;
    return SavedVideoResult(
      uri: rawUri is String ? rawUri : '',
      displayName: rawDisplay is String && rawDisplay.isNotEmpty ? rawDisplay : displayName,
      relativePath:
          rawRelPath is String && rawRelPath.isNotEmpty ? rawRelPath : 'Movies/DAYTOOL/$displayName',
      sizeBytes: parsedSize < 0 ? 0 : parsedSize,
    );
  }
}
