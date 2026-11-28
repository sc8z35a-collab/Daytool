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
    required this.maxFrameRate,
    required this.minBitrateBps,
    required this.maxBitrateBps,
    required this.supportsCbr,
    required this.supportsVbr,
    required this.supportedMatrix,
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
  final int maxFrameRate;
  final int minBitrateBps;
  final int maxBitrateBps;
  final bool supportsCbr;
  final bool supportsVbr;
  final Map<String, List<int>> supportedMatrix;

  bool supportsConfig({
    required int width,
    required int height,
    required int fps,
    required int bitrateBps,
  }) {
    if (!available || !hardwareAccelerated) return false;
    final longSide = width >= height ? width : height;
    final shortSide = width >= height ? height : width;
    final capLong = maxWidth >= maxHeight ? maxWidth : maxHeight;
    final capShort = maxWidth >= maxHeight ? maxHeight : maxWidth;
    if (longSide > capLong || shortSide > capShort) return false;
    if (fps > maxFrameRate && maxFrameRate > 0) return false;
    if (maxBitrateBps > 0 && bitrateBps > maxBitrateBps) return false;
    if (minBitrateBps > 0 && bitrateBps < minBitrateBps) return false;
    return true;
  }

  factory CodecCapability.fromMap(Map<Object?, Object?> raw) {
    final rawMatrix = (raw['supportedMatrix'] as Map<Object?, Object?>?) ?? const {};
    final matrix = <String, List<int>>{};
    for (final entry in rawMatrix.entries) {
      final key = entry.key?.toString() ?? '';
      final list = (entry.value as List<Object?>? ?? const [])
          .map((e) => (e as num).toInt())
          .toList();
      matrix[key] = list;
    }

    return CodecCapability(
      codecKey: (raw['codecKey'] as String?) ?? '',
      mimeType: (raw['mimeType'] as String?) ?? '',
      available: (raw['available'] as bool?) ?? false,
      hardwareAccelerated: (raw['hardwareAccelerated'] as bool?) ?? false,
      encoderName: raw['encoderName'] as String?,
      maxWidth: (raw['maxWidth'] as num?)?.toInt() ?? 0,
      maxHeight: (raw['maxHeight'] as num?)?.toInt() ?? 0,
      widthAlignment: (raw['widthAlignment'] as num?)?.toInt() ?? 2,
      heightAlignment: (raw['heightAlignment'] as num?)?.toInt() ?? 2,
      maxFrameRate: (raw['maxFrameRate'] as num?)?.toInt() ?? 0,
      minBitrateBps: (raw['minBitrateBps'] as num?)?.toInt() ?? 0,
      maxBitrateBps: (raw['maxBitrateBps'] as num?)?.toInt() ?? 0,
      supportsCbr: (raw['supportsCbr'] as bool?) ?? false,
      supportsVbr: (raw['supportsVbr'] as bool?) ?? false,
      supportedMatrix: matrix,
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
        'maxFrameRate': maxFrameRate,
        'minBitrateBps': minBitrateBps,
        'maxBitrateBps': maxBitrateBps,
        'supportsCbr': supportsCbr,
        'supportsVbr': supportsVbr,
        'supportedMatrix': supportedMatrix,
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
    final rawCodecs = (raw['codecs'] as Map<Object?, Object?>?) ?? const {};
    final codecs = <String, CodecCapability>{};
    for (final entry in rawCodecs.entries) {
      final k = entry.key?.toString() ?? '';
      if (entry.value is Map<Object?, Object?>) {
        codecs[k] = CodecCapability.fromMap(entry.value as Map<Object?, Object?>);
      }
    }

    return DeviceSpec(
      manufacturer: (raw['manufacturer'] as String?) ?? '取得不可',
      model: (raw['model'] as String?) ?? '取得不可',
      device: (raw['device'] as String?) ?? '取得不可',
      socModel: (raw['socModel'] as String?) ?? '取得不可',
      androidVersion: (raw['androidVersion'] as String?) ?? '取得不可',
      sdkInt: (raw['sdkInt'] as num?)?.toInt() ?? 0,
      totalRamBytes: (raw['totalRamBytes'] as num?)?.toInt() ?? 0,
      availableRamBytes: (raw['availableRamBytes'] as num?)?.toInt() ?? 0,
      cpuCores: (raw['cpuCores'] as num?)?.toInt() ?? 0,
      supportedAbis: (raw['supportedAbis'] as List<Object?>? ?? const [])
          .map((e) => e.toString())
          .toList(),
      codecs: codecs,
      specHash: (raw['specHash'] as String?) ?? '',
      probedAtMs: (raw['probedAtMs'] as num?)?.toInt() ??
          DateTime.now().millisecondsSinceEpoch,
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
