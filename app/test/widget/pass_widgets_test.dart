import 'dart:convert';
import 'dart:math' as math;

import 'package:daytool/features/pass/data/pass_models.dart';
import 'package:daytool/features/pass/presentation/widgets/pass_secure_keypad.dart';
import 'package:daytool/features/pass/presentation/widgets/pass_secure_text_field.dart';
import 'package:daytool/features/pass/presentation/widgets/pass_strength_meter.dart';
import 'package:daytool/features/pass/presentation/widgets/pass_ui.dart';
import 'package:daytool/features/pass/state/pass_secure_buffer.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/pass_fakes.dart';

void main() {
  testWidgets('keypad types through its layers, stops at the limit and deletes', (tester) async {
    final buffer = PassSecureBuffer();
    var submitted = 0;
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: PassSecureKeypad(buffer: buffer, maxChars: 4, random: math.Random(1), onSubmit: () => submitted++, submitEnabled: false),
      ),
    ));
    await typeOnPassKeypad(tester, 'aB1#');
    expect(buffer.reveal(), 'aB1#');
    await typeOnPassKeypad(tester, '2'); // over the limit: ignored
    expect(buffer.reveal(), 'aB1#');
    await tester.tap(find.byKey(const ValueKey('pass_key_backspace')));
    await tester.pump();
    expect(buffer.reveal(), 'aB1');
    await tester.tap(find.byKey(const ValueKey('pass_key_submit')));
    await tester.pump();
    expect(submitted, 0, reason: 'disabled submit must not fire');
    expect(find.byKey(const ValueKey('pass_key_space')), findsNothing);
  });

  test('the per-instance keypad shift stays within a few millimetres', () {
    for (var seed = 0; seed < 200; seed++) {
      final s = PassKeypadShift.random(math.Random(seed));
      expect(s.dx.abs(), lessThanOrEqualTo(12));
      expect(s.dy.abs(), lessThanOrEqualTo(8));
      expect(s.gap, inInclusiveRange(3, 6));
      expect(s.widthScale, inInclusiveRange(0.94, 1.0));
    }
  });

  testWidgets('keypad prompt with the judge only submits a blue / green value', (tester) async {
    final fake = FakePassChannel();
    Uint8List? result;
    await tester.pumpWidget(passTestApp(
      fake,
      Builder(
        builder: (context) => Scaffold(
          body: TextButton(
            onPressed: () async => result = await showPassKeypadPrompt(context, title: 'パスフレーズ', judge: true, minChars: 12),
            child: const Text('open'),
          ),
        ),
      ),
    ));
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();

    await typeOnPassKeypad(tester, 'abcdefghijkl');
    await tester.pumpAndSettle();
    expect(find.text('「危険」'), findsOneWidget);
    expect(find.text('赤・オレンジのままでは登録できません'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('pass_key_submit')));
    await tester.pumpAndSettle();
    expect(result, isNull, reason: 'a red value cannot be submitted');

    await typeOnPassKeypad(tester, '7');
    await tester.pumpAndSettle();
    expect(find.text('「OK」'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('pass_key_submit')));
    await tester.pumpAndSettle();
    expect(utf8.decode(result!), 'abcdefghijkl7');
    expect(find.byKey(const ValueKey('pass_secure_keypad')), findsNothing);
  });

  testWidgets('strength meter shows the four levels', (tester) async {
    for (final level in PassJudgeLevel.values) {
      await tester.pumpWidget(MaterialApp(
        home: Scaffold(body: PassStrengthMeter(result: PassJudgeResult(level: level, log10Guesses: 10, length: 16))),
      ));
      expect(find.text('「${level.labelJa}」'), findsOneWidget);
      expect(find.text('赤・オレンジのままでは登録できません'), level.canRegister ? findsNothing : findsOneWidget);
    }
  });

  testWidgets('PASS text fields never learn, suggest, autocorrect or autofill', (tester) async {
    final fake = FakePassChannel();
    final controller = TextEditingController(text: 'secret note');
    await tester.pumpWidget(passTestApp(fake, Scaffold(body: PassSecureTextField(controller: controller, fieldKey: const ValueKey('f')))));
    await tester.pumpAndSettle();
    final field = tester.widget<TextField>(find.byKey(const ValueKey('f')));
    expect(field.enableIMEPersonalizedLearning, isFalse);
    expect(field.enableSuggestions, isFalse);
    expect(field.autocorrect, isFalse);
    expect(field.autofillHints, isNull);
    expect(field.smartDashesType, SmartDashesType.disabled);
    expect(field.smartQuotesType, SmartQuotesType.disabled);
    expect(field.readOnly, isFalse);
    expect(find.textContaining('キーボード: Gboard'), findsOneWidget);
  });

  testWidgets('a third-party keyboard makes the field read-only and offers to switch', (tester) async {
    final fake = FakePassChannel()
      ..ime = const PassImeStatus(label: 'Fancy Keys', packageName: 'com.example.keys', allowed: false, verification: 'サードパーティ製のため入力できません');
    await tester.pumpWidget(passTestApp(fake, Scaffold(body: PassSecureTextField(controller: TextEditingController(), fieldKey: const ValueKey('f')))));
    await tester.pumpAndSettle();
    expect(tester.widget<TextField>(find.byKey(const ValueKey('f'))).readOnly, isTrue);
    expect(find.textContaining('Fancy Keys'), findsOneWidget);
    await tester.tap(find.text('切り替える'));
    await tester.pump();
    expect(fake.calls, contains('showImePicker'));
  });

  testWidgets('the selection menu is PASS-only and copies through the 30 s sensitive clipboard', (tester) async {
    final fake = FakePassChannel();
    final clipboardWrites = <Object?>[];
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') clipboardWrites.add(call.arguments);
      return null;
    });
    addTearDown(() => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, null));

    final controller = TextEditingController(text: 'hello vault');
    await tester.pumpWidget(passTestApp(fake, Scaffold(body: Center(child: PassSecureTextField(controller: controller, fieldKey: const ValueKey('f'))))));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('f')));
    await tester.pumpAndSettle();
    controller.selection = const TextSelection(baseOffset: 0, extentOffset: 5);
    await tester.pump();
    final state = tester.state<EditableTextState>(find.byType(EditableText));
    expect(state.showToolbar(), isTrue);
    await tester.pumpAndSettle();

    expect(find.text('全選択'), findsOneWidget);
    expect(find.text('切り取り'), findsOneWidget);
    expect(find.text('貼り付け'), findsOneWidget);
    // No system entries (share, translate, other apps' PROCESS_TEXT actions...)
    expect(find.text('Share'), findsNothing);
    expect(find.text('Copy'), findsNothing);

    await tester.tap(find.text('コピー（30秒で消去）'));
    await tester.pumpAndSettle();
    expect(fake.copiedSensitive, ['hello']);
    expect(clipboardWrites, isEmpty, reason: 'Flutter must not write the plain clipboard itself');
  });
}
