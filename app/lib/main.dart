import 'dart:async';
import 'dart:ui';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'app.dart';
import 'core/platform/diagnostics_channel.dart';
import 'features/media_concat/engine/batch_export_pipeline.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();

  const diagnostics = DiagnosticsChannel();

  // Persist unhandled Flutter/Dart exceptions to last_crash.txt alongside native crashes.
  final previousFlutterError = FlutterError.onError;
  FlutterError.onError = (details) {
    unawaited(
      diagnostics.recordDartFatal(
        source: 'FlutterError',
        error: details.exceptionAsString(),
        stack: details.stack?.toString() ?? '',
      ),
    );
    previousFlutterError?.call(details);
  };

  PlatformDispatcher.instance.onError = (error, stack) {
    unawaited(
      diagnostics.recordDartFatal(
        source: 'PlatformDispatcher',
        error: error.toString(),
        stack: stack.toString(),
      ),
    );
    return false;
  };

  // Clean up any temp directories orphaned by an unexpected OS process kill.
  unawaited(BatchExportPipeline.cleanupOrphanedTempDirs());
  runApp(const ProviderScope(child: DaytoolApp()));
}
