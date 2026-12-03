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

  static final RegExp _hex64Re = RegExp(r'^[0-9a-fA-F]{64}$');

  static bool _isSafeAssetPath(String rawPath) {
    final path = rawPath.trim();
    if (path.isEmpty || path.startsWith('/') || path.contains('\\')) {
      return false;
    }
    if (RegExp(r'[\x00-\x1F\x7F]').hasMatch(path)) return false;
    final segments = path.split('/');
    return !segments.any((s) => s.isEmpty || s == '.' || s == '..');
  }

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
    } catch (_) {
      return const CashDriveManifestResult(
        verified: false,
        actualSha256: '',
        entries: [],
        errorMessage: 'マニフェスト読込エラー（Fail-Close）',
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
    final normalizedPin = expectedSha256.trim().toLowerCase();
    if (!_hex64Re.hasMatch(normalizedPin) || actualSha != normalizedPin) {
      return CashDriveManifestResult(
        verified: false,
        actualSha256: actualSha,
        entries: const [],
        errorMessage: 'SHA-256 ルートピン不一致を検知しました（Fail-Close）',
      );
    }
    if (expectedEntryCount < 0) {
      return CashDriveManifestResult(
        verified: false,
        actualSha256: actualSha,
        entries: const [],
        errorMessage: '期待作品件数が不正です (expected=$expectedEntryCount)',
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
      final rawSchema = decoded['schemaVersion'];
      final schemaVersion = rawSchema is int
          ? rawSchema
          : (rawSchema is num && rawSchema.isFinite && rawSchema == rawSchema.truncateToDouble())
              ? rawSchema.toInt()
              : 0;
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
      final entries = <CashDriveEntry>[];
      final seenIds = <String>{};
      for (final item in rawEntries) {
        if (item is! Map) {
          return CashDriveManifestResult(
            verified: false,
            actualSha256: actualSha,
            entries: const [],
            errorMessage: 'entries に不正な非オブジェクト要素が含まれています',
          );
        }
        final map = <String, dynamic>{};
        item.forEach((k, v) {
          if (k != null) map[k.toString()] = v;
        });
        final entry = CashDriveEntry.fromJson(map);
        final cleanId = entry.id.trim();
        if (cleanId.isEmpty ||
            !seenIds.add(cleanId) ||
            !_hex64Re.hasMatch(entry.packageInfo.sha256.trim()) ||
            !_isSafeAssetPath(entry.packageInfo.assetPath)) {
          return CashDriveManifestResult(
            verified: false,
            actualSha256: actualSha,
            entries: const [],
            errorMessage: 'マニフェスト作品の ID・アセットパスまたは SHA-256 が不正です',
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
    } catch (_) {
      return CashDriveManifestResult(
        verified: false,
        actualSha256: actualSha,
        entries: const [],
        errorMessage: 'マニフェスト解析失敗（Fail-Close）',
      );
    }
  }
}
