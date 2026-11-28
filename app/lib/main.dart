import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'app.dart';
import 'features/media_concat/engine/batch_export_pipeline.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  // Clean up any temp directories orphaned by an unexpected OS process kill.
  unawaited(BatchExportPipeline.cleanupOrphanedTempDirs());
  runApp(const ProviderScope(child: DaytoolApp()));
}
