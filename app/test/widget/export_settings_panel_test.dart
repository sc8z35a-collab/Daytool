import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/device_info/device_info_screen.dart';
import 'package:daytool/features/export_logs/export_logs_screen.dart';
import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/presentation/widgets/export_settings_panel.dart';
import 'package:daytool/features/media_concat/state/export_settings_controller.dart';
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

Future<ProviderContainer> _pumpPanel(WidgetTester tester) async {
  final db = AppDatabase(NativeDatabase.memory());
  addTearDown(db.close);
  final store = MemorySessionStore();
  final api = ApiClient(baseUrl: '');
  final sync = SyncService(database: db, sessionStore: store, apiClient: api);
  addTearDown(sync.dispose);

  tester.view.physicalSize = const Size(420, 2400);
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);

  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        appDatabaseProvider.overrideWithValue(db),
        sessionStoreProvider.overrideWithValue(store),
        apiClientProvider.overrideWithValue(api),
        syncServiceProvider.overrideWithValue(sync),
        deviceSpecProvider.overrideWith((_) async => throw StateError('no device spec in tests')),
        exportLogsStreamProvider.overrideWith((_) => Stream.value(const [])),
      ],
      child: MaterialApp(
        theme: DaytoolTheme.build(),
        home: const Scaffold(body: ExportSettingsPanel()),
      ),
    ),
  );
  await tester.pumpAndSettle();
  return ProviderScope.containerOf(tester.element(find.byType(ExportSettingsPanel)));
}

Future<void> _tapVisible(WidgetTester tester, Finder finder) async {
  await tester.scrollUntilVisible(
    finder,
    200,
    scrollable: find.byType(Scrollable).first,
  );
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

String _pattern(ProviderContainer c) =>
    c.read(exportSettingsControllerProvider).outputFilenamePattern;

void main() {
  testWidgets('filename parts can be deleted one by one with their × buttons', (tester) async {
    final container = await _pumpPanel(tester);
    expect(_pattern(container), 'DAYTOOL_{date}_{time}');
    expect(find.byKey(const ValueKey('filename_part_0')), findsOneWidget);
    expect(find.byKey(const ValueKey('filename_part_2')), findsOneWidget);

    // Delete the 「日付」 token
    await tester.tap(
      find.descendant(
        of: find.byKey(const ValueKey('filename_part_1')),
        matching: find.byIcon(Icons.close_rounded),
      ),
    );
    await tester.pumpAndSettle();
    expect(_pattern(container), 'DAYTOOL_{time}');
    final field = tester.widget<TextField>(find.byKey(const ValueKey('filename_pattern_field')));
    expect(field.controller!.text, 'DAYTOOL_{time}');

    // Add a token, then delete it again
    await tester.tap(find.byKey(const ValueKey('filename_token_{codec}')));
    await tester.pumpAndSettle();
    expect(_pattern(container), 'DAYTOOL_{time}_{codec}');
    await tester.tap(
      find.descendant(
        of: find.byKey(const ValueKey('filename_part_2')),
        matching: find.byIcon(Icons.close_rounded),
      ),
    );
    await tester.pumpAndSettle();
    expect(_pattern(container), 'DAYTOOL_{time}');
  });

  testWidgets('clear and reset buttons empty and restore the pattern', (tester) async {
    final container = await _pumpPanel(tester);

    await tester.tap(find.byKey(const ValueKey('filename_clear_btn')));
    await tester.pumpAndSettle();
    expect(_pattern(container), '');
    expect(find.byKey(const ValueKey('filename_part_0')), findsNothing);
    // An empty pattern still previews the default name
    expect(find.textContaining('保存名: DAYTOOL_'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('filename_reset_btn')));
    await tester.pumpAndSettle();
    expect(_pattern(container), ExportSettings.defaultFilenamePattern);
    expect(find.byKey(const ValueKey('filename_reset_btn')), findsNothing);
  });

  testWidgets('audio codec and bitrate chips update the export settings', (tester) async {
    final container = await _pumpPanel(tester);
    ExportSettings read() => container.read(exportSettingsControllerProvider);

    // MP4 offers AAC (recommended) / MP3 / Opus / none, never FLAC
    expect(find.byKey(const ValueKey('audio_codec_aac')), findsOneWidget);
    expect(find.byKey(const ValueKey('audio_codec_flac')), findsNothing);
    expect(find.text('AAC（推奨）'), findsOneWidget);

    await _tapVisible(tester, find.byKey(const ValueKey('audio_codec_mp3')));
    expect(read().effectiveAudioCodec, TargetAudioCodec.mp3);

    await _tapVisible(tester, find.byKey(const ValueKey('audio_bitrate_320')));
    expect(read().audioBitrateKbps, 320);
    expect(find.text('音声ビットレート: 320 kbps'), findsOneWidget);

    await _tapVisible(tester, find.byKey(const ValueKey('audio_bitrate_auto')));
    expect(read().isAudioBitrateAuto, isTrue);
    expect(find.textContaining('（自動）'), findsOneWidget);

    // No audio track hides the bitrate chips
    await _tapVisible(tester, find.byKey(const ValueKey('audio_codec_none')));
    expect(read().effectiveAudioCodec, TargetAudioCodec.none);
    expect(find.byKey(const ValueKey('audio_bitrate_auto')), findsNothing);
    expect(find.textContaining('音声なし'), findsWidgets);
  });

  testWidgets('switching to MKV offers FLAC with a fixed-bitrate explanation', (tester) async {
    final container = await _pumpPanel(tester);
    container.read(exportSettingsControllerProvider.notifier).setFormat(ExportFormat.av1Mkv);
    await tester.pumpAndSettle();

    expect(find.text('Opus（推奨）'), findsOneWidget);
    await _tapVisible(tester, find.byKey(const ValueKey('audio_codec_flac')));
    expect(container.read(exportSettingsControllerProvider).effectiveAudioCodec, TargetAudioCodec.flac);
    expect(find.textContaining('可逆圧縮のため内容によって変動'), findsOneWidget);
    expect(find.byKey(const ValueKey('audio_bitrate_auto')), findsNothing);
  });
}
