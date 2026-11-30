import 'dart:convert';

import 'package:daytool/features/pass/data/pass_channel.dart';
import 'package:daytool/features/pass/data/pass_import_parser.dart';
import 'package:daytool/features/pass/data/pass_models.dart';
import 'package:daytool/features/pass/presentation/pass_settings_screen.dart';
import 'package:daytool/features/pass/state/pass_secure_buffer.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('TXT import dry run', () {
    test('tab-separated rows, bare values, comments and blank lines', () {
      final p = parsePassTxt('# exported\nGmail\tpw-123\tme@example.com\thttps://mail.example\tnote\n\nbare-secret\n');
      expect(p.format, 'txt');
      expect(p.rows, hasLength(2));
      final gmail = p.rows.first;
      expect(gmail.lineNo, 2);
      expect(gmail.title, 'Gmail');
      expect(gmail.value, 'pw-123');
      expect(gmail.username, 'me@example.com');
      expect(gmail.url, 'https://mail.example');
      expect(gmail.notes, 'note');
      expect(p.rows.last.title, '取り込み 2');
      expect(p.rows.last.value, 'bare-secret');
      expect(p.accepted, hasLength(2));
    });

    test('values over 100 characters are flagged with their length and exported for the media vault', () {
      final long = 'x' * 101;
      final p = parsePassTxt('ok\t${'y' * 100}\nLong\t$long\n');
      expect(p.accepted.single.title, 'ok');
      expect(p.tooLong.single.title, 'Long');
      expect(p.tooLong.single.reason, '101文字（上限100文字）');
      expect(p.tooLongAsText(), 'Long\t$long');
    });

    test('characters are counted as Unicode scalar values (an emoji is one character)', () {
      final p = parsePassTxt('emoji\t${'🔐' * 100}\nemoji2\t${'🔐' * 101}\n');
      expect(p.accepted.single.title, 'emoji');
      expect(p.tooLong.single.valueChars, 101);
    });

    test('a byte order mark is ignored', () {
      final p = parsePassTxt('﻿Gmail\tpw-1\n');
      expect(p.rows.single.title, 'Gmail');
    });
  });

  group('JSON import dry run', () {
    test('array or {"items": [...]} with alias keys', () {
      final a = parsePassJson(jsonEncode([
        {'name': 'Bank', 'password': 'p1', 'login': 'u1', 'website': 'https://bank.example', 'memo': 'm'},
        {'title': 'Pin', 'secret': 1234},
      ]));
      expect(a.rows.first.title, 'Bank');
      expect(a.rows.first.value, 'p1');
      expect(a.rows.first.username, 'u1');
      expect(a.rows.first.url, 'https://bank.example');
      expect(a.rows.first.notes, 'm');
      expect(a.rows.last.value, '1234');
      final b = parsePassJson(jsonEncode({
        'items': [
          {'title': 'A', 'value': 'v'},
        ],
      }));
      expect(b.accepted.single.title, 'A');
    });

    test('non-objects, empty values and multi-line values are not imported', () {
      final p = parsePassJson(jsonEncode([
        'just a string',
        {'title': 'empty', 'value': ''},
        {'title': 'multi', 'value': 'a\nb'},
      ]));
      expect(p.invalid, hasLength(3));
      expect(p.invalid.map((r) => r.reason), ['オブジェクトではありません', '保護する文字列が空です', '改行を含む値は取り込めません']);
    });

    test('anything else is rejected with a readable error', () {
      expect(() => parsePassJson('{"x": 1}'), throwsFormatException);
    });

    test('parsePassImport picks the parser by extension', () {
      expect(parsePassImport('a.JSON', '[]').format, 'json');
      expect(parsePassImport('a.txt', 'v').format, 'txt');
    });
  });

  group('PassSecureBuffer', () {
    test('counts characters, deletes whole UTF-8 sequences and hands out copies', () {
      final b = PassSecureBuffer();
      b.add('a');
      b.add('あ');
      b.add('🔐');
      expect(b.charLength, 3);
      expect(b.byteLength, 1 + 3 + 4);
      b.backspace();
      expect(b.reveal(), 'aあ');
      final copy = b.takeCopy();
      copy.fillRange(0, copy.length, 0);
      expect(b.reveal(), 'aあ', reason: 'wiping the copy must not touch the buffer');
      b.clear();
      expect(b.isEmpty, isTrue);
      expect(b.takeCopy(), isEmpty);
      b.dispose();
    });

    test('refuses input past its capacity and compares contents', () {
      final a = PassSecureBuffer(capacity: 4);
      expect(a.add('abcd'), isTrue);
      expect(a.add('e'), isFalse);
      final b = PassSecureBuffer(capacity: 4)..add('abcd');
      expect(a.sameAs(b), isTrue);
      b.backspace();
      expect(a.sameAs(b), isFalse);
    });

    test('passBytesEqual checks length and content', () {
      expect(passBytesEqual(Uint8List.fromList([1, 2, 3]), Uint8List.fromList([1, 2, 3])), isTrue);
      expect(passBytesEqual(Uint8List.fromList([1, 2, 3]), Uint8List.fromList([1, 2, 4])), isFalse);
      expect(passBytesEqual(Uint8List.fromList([1, 2]), Uint8List.fromList([1, 2, 0])), isFalse);
    });
  });

  group('models shared with the Rust core', () {
    test('log event ids are the wire names written by the core', () {
      expect(PassLogType.values.map((t) => t.id), [
        'VAULT_PASSWORD_ACCESS',
        'VAULT_MEDIA_ACCESS',
        'AUTH_DENIED_3X',
        'AUDIT_TAMPER_DETECTED',
        'AUDIT_TAMPER_UNLOCKED',
      ]);
      final e = PassLogEntry.fromMap(const {'seqNo': 7, 'eventType': 'AUTH_DENIED_3X', 'result': 'DENIED', 'vaultName': 'PASS'});
      expect(e.type, PassLogType.authDenied);
      expect(PassLogType.tamperDetected.isAudit, isTrue);
    });

    test('only blue and green passwords can be registered', () {
      expect(PassJudgeLevel.values.where((l) => l.canRegister), [PassJudgeLevel.ok, PassJudgeLevel.perfect]);
      expect(PassJudgeLevel.fromId('unknown'), PassJudgeLevel.danger);
    });

    test('verification breaks are listed by sequence number', () {
      final v = PassLogVerify.fromMap(const {
        'ok': false,
        'entries': 3,
        'breaks': [
          {'seqNo': 2, 'reason': 'hash chain'},
        ],
      });
      expect(v.ok, isFalse);
      expect(v.breaks, ['#2: hash chain']);
    });

    test('vault settings fall back to safe defaults', () {
      final s = PassVaultSettings.fromMap(const {});
      expect(s.resumeTtl, '7d');
      expect(s.autoMute, isTrue);
      expect(s.stripJpeg && s.stripPng && s.stripVideo, isTrue);
    });

    test('byte and duration formatting', () {
      expect(formatBytes(512), '512 B');
      expect(formatBytes(3 * 1024 * 1024), '3.0 MB');
      expect(formatDuration(42000), '42秒');
      expect(formatDuration(3 * 3600 * 1000 + 60000), '3時間1分');
    });
  });

  group('error messages', () {
    test('native error codes are shown in Japanese', () {
      expect(passErrorMessage(PlatformException(code: 'wrong_password')), 'パスワードが違います');
      expect(passErrorMessage(PlatformException(code: 'invalid_input', message: 'invalid input: dry_run_mismatch: x')), '再入力したパスワードまたはパスフレーズが一致しません');
      expect(passErrorMessage(PlatformException(code: 'invalid_input', message: 'invalid input: current_password_required')), '現在のマスターパスワードを入力してください');
      expect(passErrorMessage(MissingPluginException()), 'この環境では PASS を利用できません');
    });
  });
}
