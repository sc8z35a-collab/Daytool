import 'dart:async';
import 'dart:convert';

import 'package:daytool/core/platform/security_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/pass/data/pass_channel.dart';
import 'package:daytool/features/pass/data/pass_models.dart';
import 'package:daytool/features/pass/state/pass_controller.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

/// In-memory stand-in for the Kotlin / Rust side of PASS. Records every call; secrets
/// are decoded for assertions and zero-filled like the real channel does.
class FakePassChannel extends PassChannel {
  FakePassChannel();

  final eventsController = StreamController<Map<Object?, Object?>>.broadcast();
  final calls = <String>[];

  PassStatus status = const PassStatus(
    nativeAvailable: true,
    vaultExists: true,
    unlocked: true,
    lockoutRemainingMs: 0,
    failCount: 0,
    tamperHalted: false,
    tamperReason: '',
    protectionLevel: 'StrongBox',
    strongBox: true,
    nativeVersion: '1.0.0',
    backPracticeDone: true,
  );
  PassGateResult gate = const PassGateResult(allowed: true, reasons: []);
  PassImeStatus ime = const PassImeStatus(label: 'Gboard', packageName: 'com.google.android.inputmethod.latin', allowed: true, verification: 'プリインストール・システム署名');

  /// Judge used by [evaluatePassword]: ≥ 12 chars with a digit = OK, otherwise danger.
  PassJudgeLevel Function(String password) judge =
      (pw) => pw.length >= 12 && pw.contains(RegExp(r'\d')) ? PassJudgeLevel.ok : PassJudgeLevel.danger;

  /// The vault's current master password (checked by changePassword / rotateRecovery).
  String masterPassword = 'Current#Pass123';
  String? changedTo;
  final copiedSensitive = <String>[];
  final addedTexts = <String, String>{};
  List<PassSecretInput> imported = [];
  PassVaultSettings settings = const PassVaultSettings();
  final logEntries = <PassLogEntry>[];
  List<PassLogType> lastLogTypes = const [];
  String lastLogQuery = '';

  String _take(Uint8List b) {
    final s = utf8.decode(b);
    b.fillRange(0, b.length, 0);
    return s;
  }

  void emitLocked(String reason) => eventsController.add({'type': 'locked', 'reason': reason});

  @override
  Stream<Map<Object?, Object?>> get events => eventsController.stream;

  @override
  Future<PassStatus> getStatus() async => status;

  @override
  Future<PassGateResult> runGate() async => gate;

  @override
  Future<void> enterPass() async => calls.add('enterPass');

  @override
  Future<void> leavePass({required String reason, bool keepSecure = false}) async => calls.add('leavePass:$reason');

  @override
  Future<void> lockNow(String reason) async {
    calls.add('lockNow:$reason');
    emitLocked(reason);
  }

  @override
  Future<void> touch() async {}

  @override
  Future<void> markBackPracticeDone() async => calls.add('markBackPracticeDone');

  @override
  Future<PassJudgeResult> evaluatePassword(Uint8List password) async {
    final s = _take(password);
    final level = judge(s);
    return PassJudgeResult(level: level, log10Guesses: level.canRegister ? 14 : 3, length: s.runes.length, reasons: level.canRegister ? const [] : const ['短すぎます']);
  }

  @override
  Future<String> generatePassword({int length = 20}) async => 'Gen3rated#Green-Pass!';

  @override
  Future<int> setBlockWords(List<String> words, {bool append = true}) async {
    calls.add('setBlockWords:${words.join(',')}');
    return words.length;
  }

  @override
  Future<void> changePassword(Uint8List password, {Uint8List? current}) async {
    final cur = current == null ? null : _take(current);
    final next = _take(password);
    calls.add('changePassword');
    if (cur == null) throw PlatformException(code: 'invalid_input', message: 'current_password_required');
    if (cur != masterPassword) throw PlatformException(code: 'wrong_password');
    masterPassword = next;
    changedTo = next;
  }

  @override
  Future<String> rotateRecovery({Uint8List? current}) async {
    final cur = current == null ? null : _take(current);
    calls.add('rotateRecovery');
    if (cur == null) throw PlatformException(code: 'invalid_input', message: 'current_password_required');
    if (cur != masterPassword) throw PlatformException(code: 'wrong_password');
    return 'ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2';
  }

  @override
  Future<void> copySensitiveText(String text) async => copiedSensitive.add(text);

  @override
  Future<(int, int)> secretsImport(List<PassSecretInput> inputs) async {
    imported = inputs;
    return (inputs.length, 0);
  }

  @override
  Future<String> mediaAddText(String name, Uint8List text) async {
    addedTexts[name] = _take(text);
    return 'm1';
  }

  final mediaTexts = <String, String>{};
  final savedTexts = <String, String>{};

  @override
  Future<Uint8List> mediaRead(String id) async => Uint8List.fromList(utf8.encode(mediaTexts[id] ?? ''));

  @override
  Future<void> mediaSaveText(String id, Uint8List text) async => savedTexts[id] = _take(text);

  @override
  Future<PassImeStatus> activeIme() async => ime;

  @override
  Future<bool> showImePicker() async {
    calls.add('showImePicker');
    return true;
  }

  @override
  Future<PassVaultSettings> settingsGet() async => settings;

  @override
  Future<PassVaultSettings> settingsSet(Map<String, Object?> patch) async {
    calls.add('settingsSet:${patch.keys.join(',')}');
    settings = PassVaultSettings(
      resumeTtl: (patch['resumeTtl'] as String?) ?? settings.resumeTtl,
      autoMute: (patch['autoMute'] as bool?) ?? settings.autoMute,
      softwareDecode: (patch['softwareDecode'] as bool?) ?? settings.softwareDecode,
      stripJpeg: (patch['stripJpeg'] as bool?) ?? settings.stripJpeg,
      stripPng: (patch['stripPng'] as bool?) ?? settings.stripPng,
      stripVideo: (patch['stripVideo'] as bool?) ?? settings.stripVideo,
      keepOrientation: (patch['keepOrientation'] as bool?) ?? settings.keepOrientation,
    );
    return settings;
  }

  @override
  Future<PassLogPage> logsList({int offset = 0, int limit = 100, String query = '', List<PassLogType> types = const [], String? archiveId}) async {
    lastLogTypes = types;
    lastLogQuery = query;
    final matched = logEntries
        .where((e) => types.isEmpty || types.contains(e.type))
        .where((e) => query.isEmpty || e.result.toLowerCase().contains(query.toLowerCase()) || e.vaultName.contains(query))
        .toList()
        .reversed
        .toList();
    return PassLogPage(entries: matched.skip(offset).take(limit).toList(), total: matched.length);
  }

  @override
  Future<PassLogVerify> logsVerify({bool full = false}) async =>
      PassLogVerify(ok: true, entries: logEntries.length, checkpoints: logEntries.length ~/ 1000, signaturesChecked: full ? logEntries.length * 2 : 0, full: full);

  @override
  Future<List<PassArchive>> archivesList() async => const [];
}

/// Silent audits always report a safe device (the PASS strict gate is faked separately).
class SafeSecurityChannel extends SecurityChannel {
  @override
  Stream<SecurityAuditProgressEvent> get progressEvents => const Stream.empty();

  SecurityAuditReport _report() => const SecurityAuditReport(
        overallStatus: SecurityThreatLevel.safe,
        isDebugBuild: false,
        totalChecks: 24,
        passedChecks: 24,
        elapsedMs: 1,
        checkedAtMs: 1700000000000,
        distributionChannel: 'owner_direct',
        installerPackage: '',
        signingFingerprintShort: 'ABCD…1234',
        keystoreHardwareLevel: 'StrongBox HSM',
        cleartextBlocked: true,
        playIntegrityConfigured: false,
        steps: [],
      );

  @override
  Future<SecurityAuditReport> runQuickSilentAudit({AuditSessionFacts session = AuditSessionFacts.none}) async => _report();

  @override
  Future<SecurityAuditReport> runFullAudit({int stepDelayMs = 45, AuditSessionFacts session = AuditSessionFacts.none}) async => _report();

  @override
  Future<void> setScreenProtection(bool enabled) async {}
}

List<Override> passOverrides(FakePassChannel fake) => [
      passChannelProvider.overrideWithValue(fake),
      securityChannelProvider.overrideWithValue(SafeSecurityChannel()),
      sessionStoreProvider.overrideWithValue(MemorySessionStore()),
    ];

Widget passTestApp(FakePassChannel fake, Widget home) => ProviderScope(
      overrides: passOverrides(fake),
      child: MaterialApp(theme: DaytoolTheme.build(), home: home),
    );

/// Types [text] on the PASS keypad, switching layers (abc / ABC / 123 / #+=) as needed.
Future<void> typeOnPassKeypad(WidgetTester tester, String text) async {
  for (final ch in text.split('')) {
    if (find.byKey(ValueKey('pass_key_$ch')).evaluate().isEmpty) {
      final mode = RegExp('[a-z]').hasMatch(ch)
          ? 'lower'
          : RegExp('[A-Z]').hasMatch(ch)
              ? 'upper'
              : RegExp(r'\d').hasMatch(ch)
                  ? 'digits'
                  : 'symbols';
      await tester.tap(find.byKey(ValueKey('pass_key_mode_$mode')));
      await tester.pump();
    }
    await tester.tap(find.byKey(ValueKey('pass_key_$ch')));
    await tester.pump();
  }
}

/// Types [text] and presses the keypad's submit key.
Future<void> enterOnPassKeypad(WidgetTester tester, String text) async {
  await typeOnPassKeypad(tester, text);
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const ValueKey('pass_key_submit')));
  await tester.pumpAndSettle();
}
