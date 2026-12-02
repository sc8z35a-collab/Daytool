import 'dart:convert';

import 'package:flutter/services.dart';

class CodecCapability {
  const CodecCapability({
    required this.codecKey,
    required this.mimeType,
    required this.available,
    required this.hardwareAccelerated,
    this.encoderName,
    required this.maxWidth,
    required this.maxHeight,
    required this.widthAlignment,
    required this.heightAlignment,
    this.minFrameRate = 1,
    required this.maxFrameRate,
    required this.minBitrateBps,
    required this.maxBitrateBps,
    required this.supportsCbr,
    required this.supportsVbr,
    required this.supportedMatrix,
    this.fpsRangeByResolution = const {},
  });

  final String codecKey;
  final String mimeType;
  final bool available;
  final bool hardwareAccelerated;
  final String? encoderName;
  final int maxWidth;
  final int maxHeight;
  final int widthAlignment;
  final int heightAlignment;
  final int minFrameRate;
  final int maxFrameRate;
  final int minBitrateBps;
  final int maxBitrateBps;
  final bool supportsCbr;
  final bool supportsVbr;
  final Map<String, List<int>> supportedMatrix;
  final Map<String, List<int>> fpsRangeByResolution;

  /// Returns real probed `[minFps, maxFps]` for the given resolution preset id (e.g. '1080p')
  /// falling back to the codec's overall supported frame-rate range.
  ({int minFps, int maxFps})? fpsRangeForResolutionId(String resolutionId) {
    if (!available) return null;
    final perRes = fpsRangeByResolution[resolutionId];
    if (perRes != null && perRes.length >= 2 && perRes[1] >= perRes[0] && perRes[1] > 0) {
      return (minFps: perRes[0].clamp(1, 480), maxFps: perRes[1].clamp(1, 480));
    }
    if (maxFrameRate > 0) {
      final safeMax = maxFrameRate.clamp(1, 480);
      final safeMin = minFrameRate > 0 ? minFrameRate.clamp(1, safeMax) : 1;
      return (minFps: safeMin, maxFps: safeMax);
    }
    return null;
  }

  bool supportsConfig({
    required int width,
    required int height,
    required int fps,
    required int bitrateBps,
  }) {
    if (!available || !hardwareAccelerated) return false;
    if (width <= 0 || height <= 0 || fps <= 0 || bitrateBps < 0) return false;
    final longSide = width >= height ? width : height;
    final shortSide = width >= height ? height : width;
    final capLong = maxWidth >= maxHeight ? maxWidth : maxHeight;
    final capShort = maxWidth >= maxHeight ? maxHeight : maxWidth;
    if (longSide > capLong || shortSide > capShort) return false;
    if (fps > maxFrameRate && maxFrameRate > 0) return false;
    if (minFrameRate > 0 && fps < minFrameRate) return false;
    if (maxBitrateBps > 0 && bitrateBps > maxBitrateBps) return false;
    if (minBitrateBps > 0 && bitrateBps < minBitrateBps) return false;
    return true;
  }

  static int _safeInt(Object? raw, int fallback, {int min = 0}) {
    final int? parsed;
    if (raw is int) {
      parsed = raw;
    } else if (raw is double && raw.isFinite) {
      parsed = raw.toInt();
    } else {
      parsed = null;
    }
    if (parsed == null) return fallback;
    return parsed < min ? min : parsed;
  }

  static String _safeString(Object? raw, String fallback) =>
      raw is String ? raw : fallback;

  factory CodecCapability.fromMap(Map<Object?, Object?> raw) {
    final rawMatrixObj = raw['supportedMatrix'];
    final rawMatrix = rawMatrixObj is Map<Object?, Object?> ? rawMatrixObj : const {};
    final matrix = <String, List<int>>{};
    for (final entry in rawMatrix.entries) {
      final key = entry.key?.toString() ?? '';
      final rawList = entry.value;
      if (rawList is! List<Object?>) continue;
      final list = rawList
          .where((e) => e is num && e.isFinite)
          .map((e) => (e as num).toInt())
          .toList();
      matrix[key] = list;
    }

    final rawRangesObj = raw['fpsRangeByResolution'];
    final rawRanges = rawRangesObj is Map<Object?, Object?> ? rawRangesObj : const {};
    final fpsRanges = <String, List<int>>{};
    for (final entry in rawRanges.entries) {
      final key = entry.key?.toString() ?? '';
      final rawList = entry.value;
      if (rawList is! List<Object?>) continue;
      final list = rawList
          .where((e) => e is num && e.isFinite)
          .map((e) => (e as num).toInt())
          .toList();
      if (list.length >= 2) {
        fpsRanges[key] = list;
      }
    }

    final rawWidthAlign = _safeInt(raw['widthAlignment'], 2, min: 0);
    final rawHeightAlign = _safeInt(raw['heightAlignment'], 2, min: 0);

    return CodecCapability(
      codecKey: _safeString(raw['codecKey'], ''),
      mimeType: _safeString(raw['mimeType'], ''),
      available: raw['available'] == true,
      hardwareAccelerated: raw['hardwareAccelerated'] == true,
      encoderName: raw['encoderName'] is String ? raw['encoderName'] as String : null,
      maxWidth: _safeInt(raw['maxWidth'], 0),
      maxHeight: _safeInt(raw['maxHeight'], 0),
      widthAlignment: rawWidthAlign >= 1 ? rawWidthAlign : 2,
      heightAlignment: rawHeightAlign >= 1 ? rawHeightAlign : 2,
      minFrameRate: _safeInt(raw['minFrameRate'], 1, min: 1),
      maxFrameRate: _safeInt(raw['maxFrameRate'], 0),
      minBitrateBps: _safeInt(raw['minBitrateBps'], 0),
      maxBitrateBps: _safeInt(raw['maxBitrateBps'], 0),
      supportsCbr: raw['supportsCbr'] == true,
      supportsVbr: raw['supportsVbr'] == true,
      supportedMatrix: matrix,
      fpsRangeByResolution: fpsRanges,
    );
  }

  Map<String, dynamic> toJson() => {
        'codecKey': codecKey,
        'mimeType': mimeType,
        'available': available,
        'hardwareAccelerated': hardwareAccelerated,
        'encoderName': encoderName,
        'maxWidth': maxWidth,
        'maxHeight': maxHeight,
        'widthAlignment': widthAlignment,
        'heightAlignment': heightAlignment,
        'minFrameRate': minFrameRate,
        'maxFrameRate': maxFrameRate,
        'minBitrateBps': minBitrateBps,
        'maxBitrateBps': maxBitrateBps,
        'supportsCbr': supportsCbr,
        'supportsVbr': supportsVbr,
        'supportedMatrix': supportedMatrix,
        'fpsRangeByResolution': fpsRangeByResolution,
      };
}

class DeviceSpec {
  const DeviceSpec({
    required this.manufacturer,
    required this.model,
    required this.device,
    required this.socModel,
    required this.androidVersion,
    required this.sdkInt,
    required this.totalRamBytes,
    required this.availableRamBytes,
    required this.cpuCores,
    required this.supportedAbis,
    required this.codecs,
    required this.specHash,
    required this.probedAtMs,
  });

  final String manufacturer;
  final String model;
  final String device;
  final String socModel;
  final String androidVersion;
  final int sdkInt;
  final int totalRamBytes;
  final int availableRamBytes;
  final int cpuCores;
  final List<String> supportedAbis;
  final Map<String, CodecCapability> codecs;
  final String specHash;
  final int probedAtMs;

  CodecCapability? capabilityFor(String videoCodecKey) => codecs[videoCodecKey];

  /// Converts probed device spec into the payload format accepted by `POST /v1/sync`.
  Map<String, dynamic> toSyncDeviceProfile(String deviceId) {
    return {
      'deviceId': deviceId,
      'manufacturer': manufacturer,
      'model': model,
      'socModel': socModel,
      'androidVersion': androidVersion,
      'sdkInt': sdkInt,
      'totalRamBytes': totalRamBytes,
      'codecCapabilitiesJson': jsonEncode(
        codecs.map((k, v) => MapEntry(k, v.toJson())),
      ),
      'specHash': specHash,
      'updatedAt': probedAtMs,
    };
  }

  factory DeviceSpec.fromMap(Map<Object?, Object?> raw) {
    final rawCodecsObj = raw['codecs'];
    final rawCodecs = rawCodecsObj is Map<Object?, Object?> ? rawCodecsObj : const {};
    final codecs = <String, CodecCapability>{};
    for (final entry in rawCodecs.entries) {
      final k = entry.key?.toString() ?? '';
      if (k.isNotEmpty && entry.value is Map<Object?, Object?>) {
        codecs[k] = CodecCapability.fromMap(entry.value as Map<Object?, Object?>);
      }
    }

    final rawAbisObj = raw['supportedAbis'];
    final abis = rawAbisObj is List<Object?>
        ? rawAbisObj.whereType<String>().where((s) => s.isNotEmpty).toList()
        : <String>[];

    return DeviceSpec(
      manufacturer: CodecCapability._safeString(raw['manufacturer'], '取得不可'),
      model: CodecCapability._safeString(raw['model'], '取得不可'),
      device: CodecCapability._safeString(raw['device'], '取得不可'),
      socModel: CodecCapability._safeString(raw['socModel'], '取得不可'),
      androidVersion: CodecCapability._safeString(raw['androidVersion'], '取得不可'),
      sdkInt: CodecCapability._safeInt(raw['sdkInt'], 0),
      totalRamBytes: CodecCapability._safeInt(raw['totalRamBytes'], 0),
      availableRamBytes: CodecCapability._safeInt(raw['availableRamBytes'], 0),
      cpuCores: CodecCapability._safeInt(raw['cpuCores'], 0),
      supportedAbis: abis,
      codecs: codecs,
      specHash: CodecCapability._safeString(raw['specHash'], ''),
      probedAtMs: CodecCapability._safeInt(
        raw['probedAtMs'],
        DateTime.now().millisecondsSinceEpoch,
      ),
    );
  }
}

class DeviceSpecChannel {
  const DeviceSpecChannel();

  static const _channel = MethodChannel('io.github.sc8z35a.daytool/device_spec');

  Future<DeviceSpec> probeDeviceSpec() async {
    final raw = await _channel.invokeMethod<Map<Object?, Object?>>('probeDeviceSpec');
    if (raw == null) {
      throw PlatformException(
        code: 'EMPTY_SPEC',
        message: '端末スペックの取得結果が空です。',
      );
    }
    return DeviceSpec.fromMap(raw);
  }
}
