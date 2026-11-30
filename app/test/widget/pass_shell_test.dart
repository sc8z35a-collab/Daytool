import 'package:daytool/features/pass/data/pass_import_parser.dart';
import 'package:daytool/features/pass/data/pass_models.dart';
import 'package:daytool/features/pass/presentation/pass_logs_screen.dart';
import 'package:daytool/features/pass/presentation/pass_media_viewer_screen.dart';
import 'package:daytool/features/pass/presentation/pass_secrets_screen.dart';
import 'package:daytool/features/pass/presentation/pass_settings_screen.dart';
import 'package:daytool/features/pass/presentation/pass_shell_screen.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/pass_fakes.dart';

Widget _hub(FakePassChannel fake) => passTestApp(
      fake,
      Builder(
        builder: (context) => Scaffold(
          body: Center(
            child: TextButton(
              onPressed: () => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => const PassShellScreen())),
              child: const Text('open pass'),
            ),
          ),
        ),
      ),
    );

Future<void> _openPass(WidgetTester tester, FakePassChannel fake) async {
  await tester.pumpWidget(_hub(fake));
  await tester.tap(find.text('open pass'));
  await tester.pumpAndSettle();
}

double _countdownOpacity(WidgetTester tester) => tester
    .widget<AnimatedOpacity>(find.ancestor(of: find.byKey(const ValueKey('pass_back_countdown')), matching: find.byType(AnimatedOpacity)))
    .opacity;

Iterable<String> _leaves(FakePassChannel fake) => fake.calls.where((c) => c.startsWith('leavePass'));

void _tallView(WidgetTester tester) {
  tester.view.physicalSize = const Size(800, 2400);
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
}

void main() {
  testWidgets('two back presses within 1.0 s on the PASS top screen lock and return to the hub', (tester) async {
    final fake = FakePassChannel();
    await _openPass(tester, fake);
    expect(fake.calls.first, 'enterPass');
    expect(find.byKey(const ValueKey('pass_tile_secrets')), findsOneWidget);
    expect(find.byType(BackButton), findsNothing, reason: 'PASS has no on-screen back button');

    await tester.binding.handlePopRoute();
    await tester.pump();
    expect(_countdownOpacity(tester), 1);
    expect(_leaves(fake), isEmpty);

    await tester.pump(const Duration(milliseconds: 600));
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(_leaves(fake), ['leavePass:double_back']);
    expect(find.text('open pass'), findsOneWidget);
    expect(find.byKey(const ValueKey('pass_tile_secrets')), findsNothing);
  });

  testWidgets('a second press after the 1.0 s window only restarts the countdown', (tester) async {
    final fake = FakePassChannel();
    await _openPass(tester, fake);

    await tester.binding.handlePopRoute();
    await tester.pump(); // first frame of the countdown
    expect(_countdownOpacity(tester), 1);
    await tester.pump(const Duration(milliseconds: 1100));
    await tester.pump();
    expect(_countdownOpacity(tester), 0);
    await tester.binding.handlePopRoute();
    await tester.pump();
    expect(_leaves(fake), isEmpty);
    expect(_countdownOpacity(tester), 1);
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('pass_tile_secrets')), findsOneWidget);
  });

  testWidgets('inner PASS screens go back with a single press', (tester) async {
    final fake = FakePassChannel();
    await _openPass(tester, fake);
    await tester.tap(find.byKey(const ValueKey('pass_tile_backup')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('pass_backup_create')), findsOneWidget);

    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('pass_tile_backup')), findsOneWidget);
    expect(_leaves(fake), isEmpty);
    expect(_countdownOpacity(tester), 0, reason: 'popping an inner screen does not arm the exit');
  });

  testWidgets('a native lock (screen off, pause, idle...) closes every PASS screen and returns to the hub', (tester) async {
    final fake = FakePassChannel();
    await _openPass(tester, fake);
    await tester.tap(find.byKey(const ValueKey('pass_tile_logs')));
    await tester.pumpAndSettle();
    expect(find.text('刻印ログ'), findsOneWidget);

    fake.emitLocked('screen_off');
    await tester.pumpAndSettle();
    expect(_leaves(fake), ['leavePass:screen_off']);
    expect(find.text('open pass'), findsOneWidget);
    expect(find.text('刻印ログ'), findsNothing);
  });

  testWidgets('expired unfinished imports removed at sign-in are reported on the PASS top screen', (tester) async {
    final fake = FakePassChannel();
    await _openPass(tester, fake);
    fake.eventsController.add({'type': 'resumePruned', 'count': 2, 'bytes': 3 * 1024 * 1024});
    await tester.pumpAndSettle();
    expect(find.text('期限切れの未完了ジョブ 2 件（3.0 MB）を安全に削除しました'), findsOneWidget);
    await tester.tap(find.descendant(of: find.byKey(const ValueKey('pass_home_notice')), matching: find.byType(IconButton)));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('pass_home_notice')), findsNothing);
  });

  testWidgets('the lock button locks immediately', (tester) async {
    final fake = FakePassChannel();
    await _openPass(tester, fake);
    await tester.tap(find.byKey(const ValueKey('pass_lock_now')));
    await tester.pumpAndSettle();
    expect(fake.calls, contains('lockNow:manual'));
    expect(find.text('open pass'), findsOneWidget);
  });

  testWidgets('a failed strict gate only shows the reasons and never wipes anything', (tester) async {
    final fake = FakePassChannel()..gate = const PassGateResult(allowed: false, reasons: ['USB デバッグが有効です']);
    await _openPass(tester, fake);
    expect(find.text('PASS を開けません'), findsOneWidget);
    expect(find.text('USB デバッグが有効です'), findsOneWidget);
    await tester.tap(find.text('ハブへ戻る'));
    await tester.pumpAndSettle();
    expect(_leaves(fake), ['leavePass:blocked']);
    expect(find.text('open pass'), findsOneWidget);
  });

  testWidgets('import dry run: accepted rows are imported, over-long rows go to the media vault in one tap', (tester) async {
    final fake = FakePassChannel();
    final long = 'z' * 101;
    final preview = parsePassTxt('Mail\tpw-1\nBank\tpw-2\nLong\t$long\n');
    await tester.pumpWidget(passTestApp(fake, PassImportPreviewScreen(preview: preview, fileName: 'export.txt')));
    await tester.pumpAndSettle();
    expect(find.text('取り込める 2 件・100文字超過 1 件・取り込めない 0 件'), findsOneWidget);
    expect(find.text('101文字（上限100文字）'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('pass_import_overflow_to_media')));
    await tester.pumpAndSettle();
    expect(fake.addedTexts.keys.single, startsWith('取り込み超過_'));
    expect(fake.addedTexts.values.single, 'Long\t$long');
    expect(find.text('超過行をメディア格納へ保存しました'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('pass_import_accept')));
    await tester.pumpAndSettle();
    expect(fake.imported.map((i) => i.title), ['Mail', 'Bank']);
    expect(find.text('2 件を取り込みました'), findsOneWidget);
  });

  testWidgets('changing the master password re-authenticates with the current one first', (tester) async {
    _tallView(tester);
    final fake = FakePassChannel();
    await tester.pumpWidget(passTestApp(fake, const PassSettingsScreen()));
    await tester.pumpAndSettle();

    // Wrong current password: rejected by the vault.
    await tester.tap(find.byKey(const ValueKey('pass_change_password')));
    await tester.pumpAndSettle();
    expect(find.text('本人確認: 現在のマスターパスワード'), findsOneWidget);
    await enterOnPassKeypad(tester, 'Wrong#Pass9999');
    await enterOnPassKeypad(tester, 'Newpass#2026xyz');
    await enterOnPassKeypad(tester, 'Newpass#2026xyz');
    expect(find.text('パスワードが違います'), findsOneWidget);
    expect(fake.changedTo, isNull);

    // A mistyped confirmation never reaches the vault.
    await tester.tap(find.byKey(const ValueKey('pass_change_password')));
    await tester.pumpAndSettle();
    final callsBefore = fake.calls.where((c) => c == 'changePassword').length;
    await enterOnPassKeypad(tester, 'Current#Pass123');
    await enterOnPassKeypad(tester, 'Newpass#2026xyz');
    await enterOnPassKeypad(tester, 'Newpass#2026xyy');
    expect(find.text('確認用の入力が一致しません'), findsOneWidget);
    expect(fake.calls.where((c) => c == 'changePassword').length, callsBefore);

    // Right current password.
    await tester.tap(find.byKey(const ValueKey('pass_change_password')));
    await tester.pumpAndSettle();
    await enterOnPassKeypad(tester, 'Current#Pass123');
    await enterOnPassKeypad(tester, 'Newpass#2026xyz');
    await enterOnPassKeypad(tester, 'Newpass#2026xyz');
    expect(fake.changedTo, 'Newpass#2026xyz');
    expect(find.text('変更しました。次回から新しいマスターパスワードで解除します'), findsOneWidget);
  });

  testWidgets('re-issuing the recovery code asks for the current password and shows the code once', (tester) async {
    _tallView(tester);
    final fake = FakePassChannel();
    await tester.pumpWidget(passTestApp(fake, const PassSettingsScreen()));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('pass_rotate_recovery')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('pass_confirm_ok')));
    await tester.pumpAndSettle();
    await enterOnPassKeypad(tester, 'Current#Pass123');
    expect(find.text('ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2'), findsOneWidget);

    // Back cannot dismiss the one-time code by accident.
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(find.text('ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('pass_recovery_written')));
    await tester.pump();
    await tester.tap(find.byKey(const ValueKey('pass_recovery_done')));
    await tester.pumpAndSettle();
    expect(find.text('ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2'), findsNothing);
    expect(find.byKey(const ValueKey('pass_rotate_recovery')), findsOneWidget);
  });

  testWidgets('turning off location removal asks first; cancelling keeps it on', (tester) async {
    _tallView(tester);
    final fake = FakePassChannel();
    await tester.pumpWidget(passTestApp(fake, const PassSettingsScreen()));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('pass_setting_stripJpeg')));
    await tester.pumpAndSettle();
    expect(find.textContaining('を残しますか？'), findsOneWidget);
    await tester.tap(find.text('キャンセル'));
    await tester.pumpAndSettle();
    expect(fake.settings.stripJpeg, isTrue);
    expect(fake.calls.where((c) => c.startsWith('settingsSet')), isEmpty);

    await tester.tap(find.byKey(const ValueKey('pass_setting_autoMute')));
    await tester.pumpAndSettle();
    expect(fake.settings.autoMute, isFalse);
  });

  testWidgets('engraved log: newest first, fully verified, filterable, read-only', (tester) async {
    _tallView(tester);
    final fake = FakePassChannel();
    fake.logEntries.addAll([
      const PassLogEntry(seqNo: 1, wallTimeMs: 1700000000000, monotonicMs: 10, bootCount: 1, type: PassLogType.passwordAccess, result: 'SUCCESS: 表示', vaultName: 'パスワード格納', itemId: 's1'),
      const PassLogEntry(seqNo: 2, wallTimeMs: 1700000100000, monotonicMs: 20, bootCount: 1, type: PassLogType.authDenied, result: 'DENIED: 3回誤り', vaultName: 'PASS', itemId: 'N/A'),
      const PassLogEntry(seqNo: 3, wallTimeMs: 1700000200000, monotonicMs: 30, bootCount: 1, type: PassLogType.mediaAccess, result: 'SUCCESS: 取り込み', vaultName: 'メディア格納', itemId: 'm1'),
    ]);
    await tester.pumpWidget(passTestApp(fake, const PassLogsScreen()));
    await tester.pumpAndSettle();

    expect(find.textContaining('完全検証済み'), findsOneWidget);
    final first = tester.getTopLeft(find.byKey(const ValueKey('pass_log_3'))).dy;
    final last = tester.getTopLeft(find.byKey(const ValueKey('pass_log_1'))).dy;
    expect(first, lessThan(last), reason: 'newest first');
    expect(find.byIcon(Icons.delete_outline), findsNothing);

    await tester.tap(find.byKey(const ValueKey('pass_log_filter_AUTH_DENIED_3X')));
    await tester.pumpAndSettle();
    expect(fake.lastLogTypes, [PassLogType.authDenied]);
    expect(find.byKey(const ValueKey('pass_log_2')), findsOneWidget);
    expect(find.byKey(const ValueKey('pass_log_3')), findsNothing);
  });

  testWidgets('unsaved note edits are not lost to a stray back press', (tester) async {
    final fake = FakePassChannel()..mediaTexts['n1'] = 'old text';
    const item = PassMediaItem(id: 'n1', name: 'memo.txt', kind: 'text', category: 'text', size: 8);
    await tester.pumpWidget(passTestApp(
      fake,
      Builder(
        builder: (context) => Scaffold(
          body: TextButton(
            onPressed: () => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => const PassMediaViewerScreen(item: item))),
            child: const Text('open note'),
          ),
        ),
      ),
    ));
    await tester.tap(find.text('open note'));
    await tester.pumpAndSettle();
    expect(find.text('old text'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('pass_text_edit')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const ValueKey('pass_text_editor')), 'new text');
    await tester.pump();

    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(find.text('保存していない変更があります'), findsOneWidget);
    await tester.tap(find.text('キャンセル'));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('pass_text_editor')), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('pass_text_save')));
    await tester.pumpAndSettle();
    expect(fake.savedTexts['n1'], 'new text');
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(find.text('open note'), findsOneWidget);
  });
}
