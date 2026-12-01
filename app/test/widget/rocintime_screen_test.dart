import 'dart:async';
import 'dart:typed_data';

import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/rocintime/data/rocintime_channel.dart';
import 'package:daytool/features/rocintime/data/rocintime_models.dart';
import 'package:daytool/features/rocintime/presentation/rocintime_shell_screen.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakeRocinTimeChannel extends RocinTimeChannel {
  _FakeRocinTimeChannel({required this.env});

  final RocinTimeEnvironment env;

  bool entered = false;
  bool left = false;
  bool deleteCalled = false;
  bool scrubCalled = false;
  int sealCalls = 0;

  @override
  Stream<RocinTimeProgressEvent> progressEvents() => const Stream.empty();

  @override
  Future<RocinTimeEnvironment> checkEnvironment() async => env;

  @override
  Future<void> enterRocinTime() async {
    entered = true;
  }

  @override
  Future<void> leaveRocinTime() async {
    left = true;
  }

  @override
  Future<RocinTimeQuorum> fetchQuorumRound({String? customRelay}) async =>
      const RocinTimeQuorum(
        currentRound: 35000000,
        unlockRound: 140192000,
        unlockUtcUnix: 2113344000,
        lockRounds: 105192000,
        verifiedRelays: ['https://api.drand.sh', 'https://drand.cloudflare.com'],
      );

  @override
  Future<bool> verifyRecoveryQuiz({
    required List<String> sheet,
    required List<int> indices,
    required List<String> answers,
  }) async {
    return verifyRecoveryQuizLocal(sheet, indices, answers);
  }

  @override
  Future<RocinTimeSealResult> sealCapsule({
    String? inlineText,
    String inlineTextName = 'letter_2036.txt',
    required List<String> mediaUris,
    required int currentRound,
    required bool timelockOnly,
    required bool acknowledgeTimelockOnly,
    Uint8List? passphrase,
    bool sanitizeMedia = true,
  }) async {
    sealCalls++;
    passphrase?.fillRange(0, passphrase.length, 0);
    return const RocinTimeSealResult(
      outputZipBytes: 128000,
      capsuleIdHex: '0123456789abcdef0123456789abcdef',
      protectionMode: 'two-factor-and',
      createdRound: 35000000,
      unlockRound: 140192000,
      unlockUtcUnix: 2113344000,
      geometryTier: 'MICRO',
      recoverySheet: [
        '0123-4567-89AB-CDEF',
        'GHJK-MNPQ-RSTV-WXYZ',
        '1111-2222-3333-4444',
        '5555-6666-7777-8888',
      ],
      healthySuperblocks: 3,
      healthRatio: 1.0,
      savedRelativePath: 'Download/DAYTOOL/RocinTime/RocinTime_2036_test.zip',
      sourceMediaUris: ['content://media/external/images/media/42'],
      embeddedWasm: true,
    );
  }

  @override
  Future<bool> requestDeleteOriginals(List<String> uris) async {
    deleteCalled = true;
    return true;
  }

  @override
  Future<List<RocinTimePickedFile>> pickCapsuleZips() async => const [
        RocinTimePickedFile(
          uri: 'content://test/capsule.zip',
          name: 'capsule.zip',
          mime: 'application/zip',
          sizeBytes: 2048000,
          entryType: 1,
        ),
      ];

  @override
  Future<RocinTimeHealthSummary> inspectCapsuleHealth(String uri) async =>
      const RocinTimeHealthSummary(
        capsuleIdHex: 'deadbeef',
        protectionMode: 'two-factor-and',
        isTestOnlyDomain: false,
        createdRound: 35000000,
        unlockRound: 140192000,
        unlockUtcUnix: 2113344000,
        usedCarving: true,
        geometryTier: 'STANDARD',
        healthySuperblockCopies: 2,
        totalShards: 128,
        healthyShards: 100,
        damagedShards: 28,
        healthRatio: 100 / 128,
        worstStripeMargin: 9,
        remainingBurstToleranceBytes: 2359296,
        recoverable: true,
        needsRepair: true,
      );

  @override
  Future<RocinTimeScrubResult> scrubRepairCapsules(List<String> uris) async {
    scrubCalled = true;
    return const RocinTimeScrubResult(
      outputZipBytes: 2048000,
      repairedShards: 28,
      usedCarving: true,
      healthySuperblocks: 3,
      healthRatio: 1.0,
      savedRelativePath: 'Download/DAYTOOL/RocinTime/RocinTime_Repaired.zip',
    );
  }
}

RocinTimeEnvironment _okEnv() => const RocinTimeEnvironment(
      apiLevel: 36,
      minRequiredApi: 36,
      is64Bit: true,
      platformSupported: true,
      nativeAvailable: true,
      nativeVersion: 'rocintime_core/1.0.0',
      nativeLoadError: '',
      secuaZ1Allowed: true,
      reasons: [],
      thermalStatus: 'normal',
      thermalShouldThrottle: false,
      freeSpaceBytes: 128 * 1024 * 1024 * 1024,
    );

void main() {
  test('verifyRecoveryQuizLocal normalizes Crockford O/I/L and rejects wrong answers', () {
    const sheet = [
      '0123-4567-89AB-CDEF',
      'GHJK-MNPQ-RSTV-WXYZ',
      '1010-2222-3333-4444',
      '5555-6666-7777-8888',
    ];
    // Block 0 = 0123 (accepts oL23), Block 8 = 1010 (accepts iOlO), Block 15 = 8888
    expect(verifyRecoveryQuizLocal(sheet, [0, 8, 15], ['oL23', 'iOlO', '8888']), isTrue);
    expect(verifyRecoveryQuizLocal(sheet, [0, 8, 15], ['0123', '1010', '9999']), isFalse);
  });

  testWidgets('blocks sealing when Android 16+ / Secua Z1 gate fails', (tester) async {
    final fake = _FakeRocinTimeChannel(
      env: const RocinTimeEnvironment(
        apiLevel: 34,
        minRequiredApi: 36,
        is64Bit: true,
        platformSupported: false,
        nativeAvailable: false,
        nativeVersion: '',
        nativeLoadError: 'missing',
        secuaZ1Allowed: false,
        reasons: ['Android 16 (API 36+) かつ 64-bit 端末が必要です'],
        thermalStatus: 'normal',
        thermalShouldThrottle: false,
        freeSpaceBytes: 1024 * 1024 * 1024,
      ),
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [rocinTimeChannelProvider.overrideWithValue(fake)],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const RocinTimeShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byKey(const ValueKey('rocintime_gate_blocked_banner')), findsOneWidget);
    final quorumBtn = tester.widget<FilledButton>(
      find.byKey(const ValueKey('rocintime_fetch_quorum_btn')),
    );
    expect(quorumBtn.onPressed, isNull);
  });

  testWidgets('enforces TimelockOnly consent checkbox and recovery sheet 3-block quiz',
      (tester) async {
    final fake = _FakeRocinTimeChannel(env: _okEnv());

    await tester.pumpWidget(
      ProviderScope(
        overrides: [rocinTimeChannelProvider.overrideWithValue(fake)],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const RocinTimeShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byKey(const ValueKey('rocintime_gate_ok_banner')), findsOneWidget);
    expect(fake.entered, isTrue);

    // 1. Fetch quorum round
    await tester.ensureVisible(find.byKey(const ValueKey('rocintime_fetch_quorum_btn')));
    await tester.tap(find.byKey(const ValueKey('rocintime_fetch_quorum_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('140192000'), findsOneWidget);

    // 2. Enter inline text
    await tester.ensureVisible(find.byKey(const ValueKey('rocintime_inline_text_field')));
    await tester.enterText(
      find.byKey(const ValueKey('rocintime_inline_text_field')),
      'Hello 2036 from Flutter test',
    );

    // 3. Switch to TimelockOnly without consent -> seal blocked with error
    await tester.ensureVisible(find.byKey(const ValueKey('rocintime_timelock_only_switch')));
    await tester.tap(find.byKey(const ValueKey('rocintime_timelock_only_switch')));
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const ValueKey('rocintime_execute_seal_btn')));
    await tester.tap(find.byKey(const ValueKey('rocintime_execute_seal_btn')));
    await tester.pumpAndSettle();
    expect(fake.sealCalls, 0);
    expect(find.textContaining('リスク同意チェック'), findsOneWidget);

    // 4. Grant consent -> seal runs -> recovery sheet shown & original delete hidden until quiz passes!
    await tester.ensureVisible(find.byKey(const ValueKey('rocintime_timelock_consent_cb')));
    await tester.tap(find.byKey(const ValueKey('rocintime_timelock_consent_cb')));
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const ValueKey('rocintime_execute_seal_btn')));
    await tester.tap(find.byKey(const ValueKey('rocintime_execute_seal_btn')));
    await tester.pumpAndSettle();
    expect(fake.sealCalls, 1);
    expect(find.textContaining('2036単体WASM同梱: あり'), findsOneWidget);
    expect(find.byKey(const ValueKey('rocintime_recovery_sheet_box')), findsOneWidget);
    expect(find.byKey(const ValueKey('rocintime_delete_originals_btn')), findsNothing);

    // 5. Read requested 3 block labels and answer correctly -> sheet wiped & delete button unlocked!
    const allBlocks = [
      '0123', '4567', '89AB', 'CDEF',
      'GHJK', 'MNPQ', 'RSTV', 'WXYZ',
      '1111', '2222', '3333', '4444',
      '5555', '6666', '7777', '8888',
    ];
    for (var i = 0; i < 3; i++) {
      final tfFinder = find.byKey(ValueKey('rocintime_quiz_input_$i'));
      await tester.ensureVisible(tfFinder);
      final tf = tester.widget<TextField>(tfFinder);
      final label = tf.decoration!.labelText!; // "Block #<1-based>"
      final idx = int.parse(label.replaceAll('Block #', '')) - 1;
      await tester.enterText(tfFinder, allBlocks[idx]);
    }
    await tester.ensureVisible(find.byKey(const ValueKey('rocintime_quiz_verify_btn')));
    await tester.tap(find.byKey(const ValueKey('rocintime_quiz_verify_btn')));
    await tester.pumpAndSettle();

    // Recovery sheet must be wiped from screen and MediaStore delete button now available!
    expect(find.byKey(const ValueKey('rocintime_recovery_sheet_box')), findsNothing);
    expect(find.byKey(const ValueKey('rocintime_delete_originals_btn')), findsOneWidget);
  });

  testWidgets('Health & Scrub tab renders bit-rot gauge and triggers non-decrypting scrub',
      (tester) async {
    final fake = _FakeRocinTimeChannel(env: _okEnv());

    await tester.pumpWidget(
      ProviderScope(
        overrides: [rocinTimeChannelProvider.overrideWithValue(fake)],
        child: MaterialApp(
          theme: DaytoolTheme.build(),
          home: const RocinTimeShellScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    // Switch to Health & Scrub tab
    await tester.tap(find.text('検査・修復'));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const ValueKey('rocintime_pick_health_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const ValueKey('rocintime_health_gauge_card')), findsOneWidget);
    expect(find.textContaining('Superblock コピー: 2 / 3'), findsOneWidget);

    await tester.ensureVisible(find.byKey(const ValueKey('rocintime_scrub_repair_btn')));
    await tester.tap(find.byKey(const ValueKey('rocintime_scrub_repair_btn')));
    await tester.pumpAndSettle();

    expect(fake.scrubCalled, isTrue);
    expect(find.textContaining('修復シャード数: 28'), findsOneWidget);
  });
}
