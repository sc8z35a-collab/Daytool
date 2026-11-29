import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/plugin_exporter_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/ai_plugin/ai_plugin_screen.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/hub/hub_screen.dart';
import 'package:drift/native.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakeExporter extends PluginExporterChannel {
  _FakeExporter({this.failSave = false});

  final bool failSave;
  final saves = <(String, int)>[];
  final shares = <(String, int, String)>[];

  @override
  Future<PluginSaveResult> saveToDownloads({required Uint8List bytes, required String fileName}) async {
    if (failSave) throw const PluginExportException('PERMISSION_DENIED', '保存の許可が得られませんでした');
    saves.add((fileName, bytes.length));
    return PluginSaveResult(
      uri: 'content://media/external/downloads/1',
      displayName: fileName,
      relativePath: 'Download/DAYTOOL/$fileName',
      sizeBytes: bytes.length,
    );
  }

  @override
  Future<void> share({required Uint8List bytes, required String fileName, required String subject, String? text}) async {
    shares.add((fileName, bytes.length, subject));
  }
}

Widget _app(_FakeExporter exporter, {Widget? home}) {
  return ProviderScope(
    overrides: [pluginExporterChannelProvider.overrideWithValue(exporter)],
    child: MaterialApp(theme: DaytoolTheme.build(), home: home ?? const AiPluginScreen()),
  );
}

void main() {

  testWidgets('switches package, saves to Download/DAYTOOL and shares the verified ZIP', (tester) async {
    tester.view.physicalSize = const Size(390, 1600);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final exporter = _FakeExporter();
    await tester.pumpWidget(_app(exporter));
    await tester.pumpAndSettle();

    expect(find.text('AI アプリ化プラグイン'), findsOneWidget);
    expect(find.textContaining('android-play-forge v'), findsOneWidget);
    expect(find.text('統合版（Universal）'), findsOneWidget);
    expect(find.text('推奨'), findsOneWidget);

    // Default = recommended universal package.
    await tester.tap(find.byKey(const ValueKey('plugin_save_button')));
    await tester.pumpAndSettle();
    expect(exporter.saves.single.$1, 'android-play-forge-universal.zip');
    expect(find.textContaining('保存しました: Download/DAYTOOL/android-play-forge-universal.zip'), findsOneWidget);
    expect(find.text('SHA-256 確認済み'), findsOneWidget);

    // Switch to Codex and share.
    await tester.tap(find.byKey(const ValueKey('plugin_pkg_codex')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('plugin_share_button')));
    await tester.pumpAndSettle();
    expect(exporter.shares.single.$1, 'android-play-forge-codex.zip');
    expect(exporter.shares.single.$3, contains('OpenAI Codex 版'));
    expect(exporter.shares.single.$2, greaterThan(100000));
  });

  testWidgets('builds and copies the launch prompt for the selected AI and target', (tester) async {
    tester.view.physicalSize = const Size(390, 2000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    String? clipboard;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        clipboard = (call.arguments as Map)['text'] as String?;
      } else if (call.method == 'Clipboard.getData') {
        return <String, dynamic>{'text': clipboard};
      }
      return null;
    });
    addTearDown(() => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, null));

    await tester.pumpWidget(_app(_FakeExporter()));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const ValueKey('plugin_pkg_codex')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const ValueKey('plugin_target_field')), 'https://github.com/owner/my-game');
    await tester.ensureVisible(find.text('3D / 2D ゲーム'));
    await tester.tap(find.text('3D / 2D ゲーム'));
    await tester.pumpAndSettle();

    final promptText = tester.widget<SelectableText>(find.byKey(const ValueKey('plugin_prompt_text'))).data!;
    expect(promptText, contains(r'$android-play-forge'));
    expect(promptText, contains('対象: https://github.com/owner/my-game'));
    expect(promptText, contains('ライセンスと権利を確認'));
    expect(promptText, contains('ドメイン 1（3D/2D ゲーム）'));

    await tester.ensureVisible(find.byKey(const ValueKey('plugin_copy_prompt')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('plugin_copy_prompt')));
    await tester.pumpAndSettle();
    expect(clipboard, promptText);
    expect(find.textContaining('起動プロンプトをコピーしました'), findsOneWidget);
  });

  testWidgets('shows save errors without crashing', (tester) async {
    tester.view.physicalSize = const Size(390, 1600);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(_app(_FakeExporter(failSave: true)));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('plugin_save_button')));
    await tester.pumpAndSettle();
    expect(find.text('保存の許可が得られませんでした'), findsOneWidget);
  });

  testWidgets('opens the offline manual (SHA-256 verified)', (tester) async {
    tester.view.physicalSize = const Size(390, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(_app(_FakeExporter()));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('説明書'));
    await tester.pumpAndSettle();

    expect(find.text('android-play-forge 説明書'), findsOneWidget);
    expect(find.textContaining('android-play-forge 完全説明書'), findsOneWidget);
    expect(find.textContaining('はじめる前に知っておくこと'), findsOneWidget);
  });

  testWidgets('landscape tablet layout shows packages and prompt side by side without overflow', (tester) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(_app(_FakeExporter()));
    await tester.pumpAndSettle();
    expect(find.byType(VerticalDivider), findsOneWidget);
    expect(find.byKey(const ValueKey('plugin_save_button')), findsOneWidget);
    expect(find.byKey(const ValueKey('plugin_prompt_text')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('hub shows the AI plugin tool card next to media concat (portrait and landscape)', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);
    final store = MemorySessionStore();
    final api = ApiClient(baseUrl: '');
    final sync = SyncService(database: db, sessionStore: store, apiClient: api);
    addTearDown(sync.dispose);

    var openedPlugin = false;
    Widget hub() => ProviderScope(
          overrides: [
            appDatabaseProvider.overrideWithValue(db),
            sessionStoreProvider.overrideWithValue(store),
            apiClientProvider.overrideWithValue(api),
            syncServiceProvider.overrideWithValue(sync),
          ],
          child: MaterialApp(
            theme: DaytoolTheme.build(),
            home: HubScreen(
              onOpenMediaConcat: () {},
              onOpenDeviceInfo: () {},
              onOpenAiPlugin: () => openedPlugin = true,
            ),
          ),
        );

    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    for (final size in const [Size(390, 844), Size(844, 390)]) {
      tester.view.physicalSize = size;
      await tester.pumpWidget(hub());
      await tester.pumpAndSettle();
      expect(find.text('メディア連結'), findsOneWidget);
      expect(find.text('AI アプリ化プラグイン'), findsOneWidget);
      expect(tester.takeException(), isNull);
    }

    await tester.tap(find.byKey(const ValueKey('hub_ai_plugin_card')));
    await tester.pumpAndSettle();
    expect(openedPlugin, isTrue);
  });
}
