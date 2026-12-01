import 'dart:io';
import 'dart:typed_data';

import 'package:daytool/features/cash_drive/cash_drive_manifest_pin.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_manifest_loader.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('CashDriveManifestLoader (L15 root pin parity)', () {
    test('committed 0-entry manifest matches build-time SHA-256 root pin', () {
      final file = File('assets/cash_drive/manifest.json');
      expect(file.existsSync(), isTrue);
      final bytes = file.readAsBytesSync();
      final res = CashDriveManifestLoader.verifyRawBytes(bytes);
      expect(res.verified, isTrue, reason: res.errorMessage);
      expect(res.actualSha256, equals(kExpectedCashDriveManifestSha256));
      expect(res.entries, isEmpty);
    });

    test('1-byte tampered manifest fails closed', () {
      final file = File('assets/cash_drive/manifest.json');
      final tampered = Uint8List.fromList(file.readAsBytesSync());
      tampered[0] ^= 0x01;
      final res = CashDriveManifestLoader.verifyRawBytes(tampered);
      expect(res.verified, isFalse);
      expect(res.entries, isEmpty);
      expect(res.errorMessage, contains('SHA-256'));
    });

    test('entry count mismatch fails closed', () {
      final file = File('assets/cash_drive/manifest.json');
      final bytes = file.readAsBytesSync();
      final res = CashDriveManifestLoader.verifyRawBytes(
        bytes,
        expectedEntryCount: 1,
      );
      expect(res.verified, isFalse);
      expect(res.errorMessage, contains('作品件数不一致'));
    });
  });
}
