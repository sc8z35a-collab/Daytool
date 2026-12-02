import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';

import '../cash_drive_manifest_pin.dart';
import 'cash_drive_models.dart';

class CashDriveManifestResult {
  const CashDriveManifestResult({
    required this.verified,
    required this.actualSha256,
    required this.entries,
    this.errorMessage,
  });

  final bool verified;
  final String actualSha256;
  final List<CashDriveEntry> entries;
  final String? errorMessage;
}

/// Fail-closed loader verifying `assets/cash_drive/manifest.json` against the
/// build-time SHA-256 root pin (`kExpectedCashDriveManifestSha256`, Secua Z2 L15 parity).
class CashDriveManifestLoader {
  const CashDriveManifestLoader({AssetBundle? bundle}) : _bundle = bundle;

  static const String manifestAssetPath = 'assets/cash_drive/manifest.json';

  final AssetBundle? _bundle;

  Future<CashDriveManifestResult> loadAndVerify({
    String expectedSha256 = kExpectedCashDriveManifestSha256,
    int expectedEntryCount = kExpectedCashDriveEntryCount,
  }) async {
    try {
      final b = _bundle ?? rootBundle;
      final byteData = await b.load(manifestAssetPath);
      final bytes = byteData.buffer.asUint8List(
        byteData.offsetInBytes,
        byteData.lengthInBytes,
      );
      return verifyRawBytes(
        bytes,
        expectedSha256: expectedSha256,
        expectedEntryCount: expectedEntryCount,
      );
    } catch (e) {
      return CashDriveManifestResult(
        verified: false,
        actualSha256: '',
        entries: const [],
        errorMessage: 'マニフェスト読込エラー（Fail-Close）: $e',
      );
    }
  }

  /// Pure deterministic verifier (unit-testable without Flutter asset bundle).
  static CashDriveManifestResult verifyRawBytes(
    Uint8List bytes, {
    String expectedSha256 = kExpectedCashDriveManifestSha256,
    int expectedEntryCount = kExpectedCashDriveEntryCount,
  }) {
    final actualSha = sha256.convert(bytes).toString().toLowerCase();
    if (expectedSha256.length != 64 || actualSha != expectedSha256.toLowerCase()) {
      return CashDriveManifestResult(
        verified: false,
        actualSha256: actualSha,
        entries: const [],
        errorMessage: 'SHA-256 ルートピン不一致を検知しました（Fail-Close）',
      );
    }

    try {
      final decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is! Map<String, dynamic>) {
        return CashDriveManifestResult(
          verified: false,
          actualSha256: actualSha,
          entries: const [],
          errorMessage: 'マニフェスト JSON 形式不正',
        );
      }
      final schemaVersion = (decoded['schemaVersion'] as num?)?.toInt() ?? 0;
      if (schemaVersion != 1) {
        return CashDriveManifestResult(
          verified: false,
          actualSha256: actualSha,
          entries: const [],
          errorMessage: '未対応のマニフェスト schemaVersion=$schemaVersion',
        );
      }
      final rawEntries = decoded['entries'];
      if (rawEntries is! List) {
        return CashDriveManifestResult(
          verified: false,
          actualSha256: actualSha,
          entries: const [],
          errorMessage: 'entries 配列が欠落しています',
        );
      }
      final hex64 = RegExp(r'^[0-9a-fA-F]{64}$');
      final entries = <CashDriveEntry>[];
      for (final item in rawEntries) {
        if (item is! Map) {
          return CashDriveManifestResult(
            verified: false,
            actualSha256: actualSha,
            entries: const [],
            errorMessage: 'entries に不正な非オブジェクト要素が含まれています',
          );
        }
        final map = item.map((k, v) => MapEntry(k.toString(), v));
        final entry = CashDriveEntry.fromJson(map);
        if (entry.id.trim().isEmpty || !hex64.hasMatch(entry.packageInfo.sha256.trim())) {
          return CashDriveManifestResult(
            verified: false,
            actualSha256: actualSha,
            entries: const [],
            errorMessage: 'マニフェスト作品の ID または SHA-256 が不正です',
          );
        }
        entries.add(entry);
      }
      if (entries.length != expectedEntryCount) {
        return CashDriveManifestResult(
          verified: false,
          actualSha256: actualSha,
          entries: const [],
          errorMessage: '作品件数不一致 (actual=${entries.length}, expected=$expectedEntryCount)',
        );
      }
      return CashDriveManifestResult(
        verified: true,
        actualSha256: actualSha,
        entries: List<CashDriveEntry>.unmodifiable(entries),
      );
    } catch (e) {
      return CashDriveManifestResult(
        verified: false,
        actualSha256: actualSha,
        entries: const [],
        errorMessage: 'マニフェスト解析失敗: $e',
      );
    }
  }
}
