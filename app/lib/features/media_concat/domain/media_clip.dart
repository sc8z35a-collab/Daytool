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
  double get trimStartSec => (trimStartTicks * kTickDurationMs) / 1000.0;
  double get trimEndSec => (trimEndTicks * kTickDurationMs) / 1000.0;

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
    var nextTrimStart = trimStartTicks;
    var nextTrimEnd = trimEndTicks;

    if (isVideo && nextSourceMs > 0) {
      final totalTicks =
          ((nextSourceMs + kTickDurationMs ~/ 2) ~/ kTickDurationMs)
              .clamp(kMinClipTicks, 720000);
      final wasUntrimmed = sourceDurationMs <= 0 ||
          (trimStartTicks == 0 && trimEndTicks == sourceTotalTicks);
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
    final totalVideoTicks = item.isVideo && item.durationMs > 0
        ? ((item.durationMs + kTickDurationMs ~/ 2) ~/ kTickDurationMs)
            .clamp(kMinClipTicks, 720000)
        : defaultImageTicks;

    return MediaClip(
      id: id ?? const Uuid().v4(),
      uri: item.uri,
      displayName: item.displayName,
      mimeType: item.mimeType,
      isVideo: item.isVideo,
      width: item.width,
      height: item.height,
      sizeBytes: item.sizeBytes,
      sourceDurationMs: item.durationMs,
      durationTicks: item.isVideo ? totalVideoTicks : defaultImageTicks,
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

  factory MediaClip.fromJson(Map<String, dynamic> json) {
    return MediaClip(
      id: json['id'] as String,
      uri: json['uri'] as String,
      displayName: (json['displayName'] as String?) ?? 'media',
      mimeType: (json['mimeType'] as String?) ?? 'application/octet-stream',
      isVideo: (json['isVideo'] as bool?) ?? false,
      width: (json['width'] as num?)?.toInt() ?? 0,
      height: (json['height'] as num?)?.toInt() ?? 0,
      sizeBytes: (json['sizeBytes'] as num?)?.toInt() ?? 0,
      sourceDurationMs: (json['sourceDurationMs'] as num?)?.toInt() ?? 0,
      durationTicks: (json['durationTicks'] as num?)?.toInt() ?? kDefaultImageTicks,
      trimStartTicks: (json['trimStartTicks'] as num?)?.toInt() ?? 0,
      trimEndTicks: (json['trimEndTicks'] as num?)?.toInt() ?? kDefaultImageTicks,
      hasAudio: (json['hasAudio'] as bool?) ?? false,
      rotationDegrees: (json['rotationDegrees'] as num?)?.toInt() ?? 0,
      exifOrientation: (json['exifOrientation'] as num?)?.toInt() ?? 1,
      isHdr: (json['isHdr'] as bool?) ?? false,
      requiresImagePredecode: (json['requiresImagePredecode'] as bool?) ?? false,
      metadataProbed: (json['metadataProbed'] as bool?) ?? false,
    );
  }

  String encode() => jsonEncode(toJson());
}
