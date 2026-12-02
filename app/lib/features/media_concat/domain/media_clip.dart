import 'dart:convert';

import 'package:uuid/uuid.dart';

import '../../../core/platform/media_picker_channel.dart';

/// Base unit for all DAYTOOL timeline durations and trims: 1 tick = 50 ms = 0.05 s.
const int kTickDurationMs = 50;
const int kDefaultImageTicks = 60; // 3.00s
const int kMinClipTicks = 1; // 0.05s
const int kMaxImageTicks = 12000; // 600.00s (10 min)

class MediaClip {
  const MediaClip({
    required this.id,
    required this.uri,
    required this.displayName,
    required this.mimeType,
    required this.isVideo,
    required this.width,
    required this.height,
    this.sizeBytes = 0,
    required this.sourceDurationMs,
    required this.durationTicks,
    required this.trimStartTicks,
    required this.trimEndTicks,
    required this.hasAudio,
    required this.rotationDegrees,
    required this.exifOrientation,
    required this.isHdr,
    required this.requiresImagePredecode,
    required this.metadataProbed,
  });

  final String id;
  final String uri;
  final String displayName;
  final String mimeType;
  final bool isVideo;

  /// Display width/height already normalized for EXIF orientation / video rotation.
  final int width;
  final int height;

  /// Original source file size in bytes (0 if unavailable).
  final int sizeBytes;

  /// Source media length in ms (0 for still images).
  final int sourceDurationMs;

  /// Effective duration in 50ms ticks for still images.
  final int durationTicks;

  /// Video trim in/out points in 50ms ticks.
  final int trimStartTicks;
  final int trimEndTicks;

  final bool hasAudio;
  final int rotationDegrees;
  final int exifOrientation;
  final bool isHdr;
  final bool requiresImagePredecode;
  final bool metadataProbed;

  double? get aspectRatio =>
      (width > 0 && height > 0) ? (width / height) : null;

  int get sourceTotalTicks {
    if (!isVideo) return kMaxImageTicks;
    if (sourceDurationMs <= 0) return kDefaultImageTicks;
    return ((sourceDurationMs + kTickDurationMs ~/ 2) ~/ kTickDurationMs)
        .clamp(kMinClipTicks, 720000);
  }

  int get effectiveTicks {
    if (!isVideo) {
      return durationTicks.clamp(kMinClipTicks, kMaxImageTicks);
    }
    final delta = trimEndTicks - trimStartTicks;
    return delta >= kMinClipTicks ? delta : kMinClipTicks;
  }

  int get effectiveDurationMs => effectiveTicks * kTickDurationMs;
  double get effectiveDurationSec => effectiveDurationMs / 1000.0;
  double get trimStartSec =>
      ((trimStartTicks < 0 ? 0 : trimStartTicks) * kTickDurationMs) / 1000.0;
  double get trimEndSec =>
      ((trimEndTicks < 0 ? 0 : trimEndTicks) * kTickDurationMs) / 1000.0;

  MediaClip copyWith({
    String? id,
    String? uri,
    String? displayName,
    String? mimeType,
    bool? isVideo,
    int? width,
    int? height,
    int? sizeBytes,
    int? sourceDurationMs,
    int? durationTicks,
    int? trimStartTicks,
    int? trimEndTicks,
    bool? hasAudio,
    int? rotationDegrees,
    int? exifOrientation,
    bool? isHdr,
    bool? requiresImagePredecode,
    bool? metadataProbed,
  }) {
    return MediaClip(
      id: id ?? this.id,
      uri: uri ?? this.uri,
      displayName: displayName ?? this.displayName,
      mimeType: mimeType ?? this.mimeType,
      isVideo: isVideo ?? this.isVideo,
      width: width ?? this.width,
      height: height ?? this.height,
      sizeBytes: sizeBytes ?? this.sizeBytes,
      sourceDurationMs: sourceDurationMs ?? this.sourceDurationMs,
      durationTicks: durationTicks ?? this.durationTicks,
      trimStartTicks: trimStartTicks ?? this.trimStartTicks,
      trimEndTicks: trimEndTicks ?? this.trimEndTicks,
      hasAudio: hasAudio ?? this.hasAudio,
      rotationDegrees: rotationDegrees ?? this.rotationDegrees,
      exifOrientation: exifOrientation ?? this.exifOrientation,
      isHdr: isHdr ?? this.isHdr,
      requiresImagePredecode: requiresImagePredecode ?? this.requiresImagePredecode,
      metadataProbed: metadataProbed ?? this.metadataProbed,
    );
  }

  /// Merges freshly probed native metadata while preserving any user trims.
  MediaClip applyProbedMetadata(NativeMediaItem probed) {
    final nextSourceMs = probed.durationMs;
    var nextTrimStart = trimStartTicks < 0 ? 0 : trimStartTicks;
    var nextTrimEnd = trimEndTicks;

    if (isVideo && nextSourceMs > 0) {
      final totalTicks =
          ((nextSourceMs + kTickDurationMs ~/ 2) ~/ kTickDurationMs)
              .clamp(kMinClipTicks, 720000);
      final wasUntrimmed = (sourceDurationMs <= 0 &&
              nextTrimStart == 0 &&
              nextTrimEnd == durationTicks) ||
          (nextTrimStart == 0 && nextTrimEnd == sourceTotalTicks);
      if (wasUntrimmed) {
        nextTrimStart = 0;
        nextTrimEnd = totalTicks;
      } else {
        final maxStart =
            totalTicks > kMinClipTicks ? totalTicks - kMinClipTicks : 0;
        nextTrimStart = nextTrimStart.clamp(0, maxStart);
        final minEnd = nextTrimStart + kMinClipTicks <= totalTicks
            ? nextTrimStart + kMinClipTicks
            : totalTicks;
        nextTrimEnd = nextTrimEnd.clamp(minEnd, totalTicks);
      }
    }

    return copyWith(
      displayName: probed.displayName.isNotEmpty ? probed.displayName : displayName,
      mimeType: probed.mimeType.isNotEmpty ? probed.mimeType : mimeType,
      width: probed.width > 0 ? probed.width : width,
      height: probed.height > 0 ? probed.height : height,
      sizeBytes: probed.sizeBytes > 0 ? probed.sizeBytes : sizeBytes,
      sourceDurationMs: nextSourceMs > 0 ? nextSourceMs : sourceDurationMs,
      trimStartTicks: nextTrimStart,
      trimEndTicks: nextTrimEnd,
      hasAudio: isVideo ? probed.hasAudio : false,
      rotationDegrees: probed.rotationDegrees,
      exifOrientation: probed.exifOrientation,
      isHdr: probed.isHdr,
      requiresImagePredecode: probed.requiresImagePredecode,
      metadataProbed: true,
    );
  }

  factory MediaClip.fromNative(
    NativeMediaItem item, {
    int defaultImageTicks = kDefaultImageTicks,
    String? id,
  }) {
    final safeDefaultTicks = defaultImageTicks.clamp(kMinClipTicks, kMaxImageTicks);
    final safeDurationMs = item.durationMs > 0 ? item.durationMs : 0;
    final totalVideoTicks = item.isVideo && safeDurationMs > 0
        ? ((safeDurationMs + kTickDurationMs ~/ 2) ~/ kTickDurationMs)
            .clamp(kMinClipTicks, 720000)
        : safeDefaultTicks;

    return MediaClip(
      id: id ?? const Uuid().v4(),
      uri: item.uri,
      displayName: item.displayName,
      mimeType: item.mimeType,
      isVideo: item.isVideo,
      width: item.width > 0 ? item.width : 0,
      height: item.height > 0 ? item.height : 0,
      sizeBytes: item.sizeBytes > 0 ? item.sizeBytes : 0,
      sourceDurationMs: safeDurationMs,
      durationTicks: item.isVideo ? totalVideoTicks : safeDefaultTicks,
      trimStartTicks: 0,
      trimEndTicks: totalVideoTicks,
      hasAudio: item.isVideo && item.hasAudio,
      rotationDegrees: item.rotationDegrees,
      exifOrientation: item.exifOrientation,
      isHdr: item.isHdr,
      requiresImagePredecode: item.requiresImagePredecode,
      metadataProbed: item.metadataProbed,
    );
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'uri': uri,
        'displayName': displayName,
        'mimeType': mimeType,
        'isVideo': isVideo,
        'width': width,
        'height': height,
        'sizeBytes': sizeBytes,
        'sourceDurationMs': sourceDurationMs,
        'durationTicks': durationTicks,
        'trimStartTicks': trimStartTicks,
        'trimEndTicks': trimEndTicks,
        'hasAudio': hasAudio,
        'rotationDegrees': rotationDegrees,
        'exifOrientation': exifOrientation,
        'isHdr': isHdr,
        'requiresImagePredecode': requiresImagePredecode,
        'metadataProbed': metadataProbed,
      };

  static int _safeInt(Object? raw, int fallback, {int? min, int? max}) {
    final int? parsed;
    if (raw is int) {
      parsed = raw;
    } else if (raw is double && raw.isFinite) {
      parsed = raw.toInt();
    } else {
      parsed = null;
    }
    var out = parsed ?? fallback;
    if (min != null && out < min) out = min;
    if (max != null && out > max) out = max;
    return out;
  }

  factory MediaClip.fromJson(Map<String, dynamic> json) {
    final rawId = json['id'];
    final rawUri = json['uri'];
    if (rawId is! String || rawId.trim().isEmpty || rawUri is! String || rawUri.trim().isEmpty) {
      throw const FormatException('MediaClip requires non-empty id and uri');
    }
    final isVideo = json['isVideo'] == true;
    final durationTicks = _safeInt(
      json['durationTicks'],
      kDefaultImageTicks,
      min: kMinClipTicks,
      max: isVideo ? 720000 : kMaxImageTicks,
    );
    final trimStart = _safeInt(json['trimStartTicks'], 0, min: 0, max: 720000 - kMinClipTicks);
    final rawTrimEnd = _safeInt(
      json['trimEndTicks'],
      isVideo ? durationTicks : kDefaultImageTicks,
      min: kMinClipTicks,
      max: 720000,
    );
    final trimEnd = rawTrimEnd >= trimStart + kMinClipTicks
        ? rawTrimEnd
        : (trimStart + kMinClipTicks).clamp(kMinClipTicks, 720000);
    final rawName = json['displayName'];
    final rawMime = json['mimeType'];
    return MediaClip(
      id: rawId,
      uri: rawUri,
      displayName: rawName is String && rawName.isNotEmpty ? rawName : 'media',
      mimeType: rawMime is String && rawMime.isNotEmpty
          ? rawMime
          : 'application/octet-stream',
      isVideo: isVideo,
      width: _safeInt(json['width'], 0, min: 0),
      height: _safeInt(json['height'], 0, min: 0),
      sizeBytes: _safeInt(json['sizeBytes'], 0, min: 0),
      sourceDurationMs: _safeInt(json['sourceDurationMs'], 0, min: 0),
      durationTicks: durationTicks,
      trimStartTicks: trimStart,
      trimEndTicks: trimEnd,
      hasAudio: isVideo && json['hasAudio'] == true,
      rotationDegrees: _safeInt(json['rotationDegrees'], 0),
      exifOrientation: _safeInt(json['exifOrientation'], 1, min: 0, max: 8),
      isHdr: json['isHdr'] == true,
      requiresImagePredecode: json['requiresImagePredecode'] == true,
      metadataProbed: json['metadataProbed'] == true,
    );
  }

  String encode() => jsonEncode(toJson());
}
