import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:daytool/features/cash_drive/cash_drive_manifest_pin.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_manifest_loader.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_models.dart';
import 'package:daytool/features/cash_drive/muse_browser_plugin/muse_plugin_bundler.dart';
import 'package:daytool/features/cash_drive/muse_browser_plugin/muse_plugin_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('CashDriveManifestLoader & bundled entries integrity (L15 root pin parity)', () {
    test('committed manifest matches build-time SHA-256 root pin and packages muse_browser_plugin & harun_call', () {
      final file = File('assets/cash_drive/manifest.json');
      expect(file.existsSync(), isTrue);
      final bytes = file.readAsBytesSync();
      final res = CashDriveManifestLoader.verifyRawBytes(bytes);
      expect(res.verified, isTrue, reason: res.errorMessage);
      expect(res.actualSha256, equals(kExpectedCashDriveManifestSha256));
      expect(res.entries.length, equals(kExpectedCashDriveEntryCount));

      // Verify MUSE Browser plugin entry & bootstrapper round-trip
      final muse = res.entries.firstWhere((e) => e.id == 'muse_browser_plugin');
      expect(muse.title, equals('MUSE Browser plugin'));
      expect(muse.runtime, equals(CashDriveRuntime.flutterModule));
      expect(muse.license, equals('GPL-3.0-or-later'));

      final museCdpakFile = File(muse.packageInfo.assetPath);
      expect(museCdpakFile.existsSync(), isTrue);
      final museCdpakBytes = museCdpakFile.readAsBytesSync();
      final verified = MusePluginBundler.verifyPackageBytes(
        museCdpakBytes,
        expectedSha256: muse.packageInfo.sha256,
      );
      expect(verified.length, equals(muse.packageInfo.sizeBytes));

      final md = MusePluginBundler.buildBootstrapMarkdown(
        entry: muse,
        verifiedCdpakBytes: verified,
        preset: const MusePluginPreset(
          searchMode: MuseSearchMode.auto,
          browserMode: MuseBrowserMode.auto,
          tokenBudget: MuseTokenBudget.deep,
          persistentProfile: true,
        ),
      );
      expect(md, contains(muse.packageInfo.sha256));
      expect(md, contains('"default_budget": "deep"'));
      expect(md, contains('"persistent_profile": true'));
      final m = RegExp(
        r'<!--MUSE_CDPAK_B64_BEGIN-->\s*([A-Za-z0-9+/=\s]+?)\s*<!--MUSE_CDPAK_B64_END-->',
      ).firstMatch(md);
      expect(m, isNotNull);
      final decoded = base64Decode(m!.group(1)!.replaceAll(RegExp(r'\s+'), ''));
      expect(decoded, equals(verified));

      // Verify Harun Call (harun_call) entry & .cdpak SHA-256
      final harun = res.entries.firstWhere((e) => e.id == 'harun_call');
      expect(harun.title, equals('ハールーン・コール'));
      expect(harun.runtime, equals(CashDriveRuntime.webSandbox));
      expect(harun.license, equals('GPL-3.0-or-later'));
      expect(harun.capabilities.targetFps, equals(120));
      expect(harun.capabilities.failureCapsule, isTrue);
      expect(harun.capabilities.orientation, equals('portrait'));

      final harunPakFile = File(harun.packageInfo.assetPath);
      expect(harunPakFile.existsSync(), isTrue);
      final actualHarunSha = sha256.convert(harunPakFile.readAsBytesSync()).toString();
      expect(actualHarunSha, equals(harun.packageInfo.sha256));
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

    test('1-byte tampered .cdpak fails closed', () {
      final file = File('assets/cash_drive/manifest.json');
      final res = CashDriveManifestLoader.verifyRawBytes(file.readAsBytesSync());
      final entry = res.entries.firstWhere((e) => e.id == 'muse_browser_plugin');
      final tampered = Uint8List.fromList(File(entry.packageInfo.assetPath).readAsBytesSync());
      tampered[tampered.length ~/ 2] ^= 0xFF;
      expect(
        () => MusePluginBundler.verifyPackageBytes(
          tampered,
          expectedSha256: entry.packageInfo.sha256,
        ),
        throwsA(isA<MusePluginIntegrityException>()),
      );
    });

    test('entry count mismatch fails closed', () {
      final file = File('assets/cash_drive/manifest.json');
      final bytes = file.readAsBytesSync();
      final res = CashDriveManifestLoader.verifyRawBytes(
        bytes,
        expectedEntryCount: kExpectedCashDriveEntryCount + 1,
      );
      expect(res.verified, isFalse);
      expect(res.errorMessage, contains('作品件数不一致'));
    });
  });
}
