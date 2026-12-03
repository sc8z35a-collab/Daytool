import 'package:flutter/services.dart';

class NativeMediaItem {
  const NativeMediaItem({
    required this.uri,
    required this.displayName,
    required this.mimeType,
    required this.isVideo,
    required this.sizeBytes,
    required this.width,
    required this.height,
    required this.durationMs,
    required this.hasAudio,
    required this.rotationDegrees,
    required this.exifOrientation,
    required this.isHdr,
    required this.requiresImagePredecode,
    required this.metadataProbed,
  });

  final String uri;
  final String displayName;
  final String mimeType;
  final bool isVideo;
  final int sizeBytes;
  final int width;
  final int height;
  final int durationMs;
  final bool hasAudio;
  final int rotationDegrees;
  final int exifOrientation;
  final bool isHdr;
  final bool requiresImagePredecode;
  final bool metadataProbed;

  static int _safeInt(Object? raw, int fallback, {int? min}) {
    final int? parsed;
    if (raw is int) {
      parsed = raw;
    } else if (raw is double && raw.isFinite) {
      parsed = raw.toInt();
    } else {
      parsed = null;
    }
    if (parsed == null) return fallback;
    if (min != null && parsed < min) return min;
    return parsed;
  }

  static String _safeString(Object? raw, String fallback) =>
      raw is String ? raw : fallback;

  factory NativeMediaItem.fromMap(Map<Object?, Object?> raw) {
    final mediaType = _safeString(raw['mediaType'], 'image');
    final rawHasAudio = raw['hasAudio'];
    return NativeMediaItem(
      uri: _safeString(raw['uri'], ''),
      displayName: _safeString(raw['displayName'], 'media'),
      mimeType: _safeString(raw['mimeType'], 'application/octet-stream'),
      isVideo: mediaType == 'video',
      sizeBytes: _safeInt(raw['sizeBytes'], 0, min: 0),
      width: _safeInt(raw['width'], 0, min: 0),
      height: _safeInt(raw['height'], 0, min: 0),
      durationMs: _safeInt(raw['durationMs'], 0, min: 0),
      hasAudio: rawHasAudio is bool ? rawHasAudio : (mediaType == 'video'),
      rotationDegrees: _safeInt(raw['rotationDegrees'], 0),
      exifOrientation: _safeInt(raw['exifOrientation'], 1, min: 1),
      isHdr: raw['isHdr'] == true,
      requiresImagePredecode: raw['requiresImagePredecode'] == true,
      metadataProbed: raw['metadataProbed'] == true,
    );
  }
}

class MediaBucket {
  const MediaBucket({
    required this.bucketId,
    required this.name,
    required this.count,
  });

  final String bucketId;
  final String name;
  final int count;

  factory MediaBucket.fromMap(Map<Object?, Object?> raw) {
    return MediaBucket(
      bucketId: NativeMediaItem._safeString(raw['bucketId'], '__ALL__'),
      name: NativeMediaItem._safeString(raw['name'], 'すべて'),
      count: NativeMediaItem._safeInt(raw['count'], 0, min: 0),
    );
  }
}

class MediaImportSession {
  const MediaImportSession({
    required this.sessionId,
    required this.totalCount,
  });

  final String sessionId;
  final int totalCount;
}

class MediaPageResult {
  const MediaPageResult({
    required this.items,
    required this.totalCount,
    required this.hasMore,
  });

  final List<NativeMediaItem> items;
  final int totalCount;
  final bool hasMore;
}

class PredecodedImageInfo {
  const PredecodedImageInfo({
    required this.path,
    required this.width,
    required this.height,
  });

  final String path;
  final int width;
  final int height;
}

class PreparedExportInput {
  const PreparedExportInput({
    required this.path,
    required this.isTempCopy,
    required this.sizeBytes,
  });

  final String path;
  final bool isTempCopy;
  final int sizeBytes;
}

class MediaPickerChannel {
  const MediaPickerChannel();

  static const _channel = MethodChannel('io.github.sc8z35a.daytool/media_picker');
  static const int _maxDrainPages = 2000;

  Future<MediaImportSession?> pickDocuments() async {
    final raw = await _channel.invokeMethod<Map<Object?, Object?>>('pickDocuments');
    if (raw == null) return null;
    return MediaImportSession(
      sessionId: NativeMediaItem._safeString(raw['sessionId'], ''),
      totalCount: NativeMediaItem._safeInt(raw['totalCount'], 0, min: 0),
    );
  }

  Future<MediaImportSession?> pickFolderTree() async {
    final raw = await _channel.invokeMethod<Map<Object?, Object?>>('pickFolderTree');
    if (raw == null) return null;
    return MediaImportSession(
      sessionId: NativeMediaItem._safeString(raw['sessionId'], ''),
      totalCount: NativeMediaItem._safeInt(raw['totalCount'], 0, min: 0),
    );
  }

  Future<MediaPageResult> readImportSessionPage({
    required String sessionId,
    required int offset,
    int limit = 200,
  }) async {
    final safeOffset = offset < 0 ? 0 : offset;
    final safeLimit = limit < 1 ? 1 : limit;
    final raw = await _channel.invokeMethod<Map<Object?, Object?>>(
      'readImportSessionPage',
      {'sessionId': sessionId, 'offset': safeOffset, 'limit': safeLimit},
    );
    return _parsePage(raw);
  }

  Future<void> closeImportSession(String sessionId) async {
    await _channel.invokeMethod<void>('closeImportSession', {'sessionId': sessionId});
  }

  /// Drains all items from an import session page-by-page without exceeding Binder limits.
  Future<List<NativeMediaItem>> drainImportSession(
    MediaImportSession session, {
    int pageSize = 200,
  }) async {
    if (session.sessionId.isEmpty) return const [];
    final safePageSize = pageSize < 1 ? 200 : pageSize;
    final collected = <NativeMediaItem>[];
    var offset = 0;
    try {
      for (var pageIdx = 0; pageIdx < _maxDrainPages; pageIdx++) {
        final page = await readImportSessionPage(
          sessionId: session.sessionId,
          offset: offset,
          limit: safePageSize,
        );
        collected.addAll(page.items);
        if (!page.hasMore || page.items.isEmpty) break;
        offset += page.items.length;
      }
    } finally {
      try {
        await closeImportSession(session.sessionId);
      } catch (_) {}
    }
    return collected;
  }

  Future<bool> requestMediaPermissions() async {
    final granted = await _channel.invokeMethod<bool>('requestMediaPermissions');
    return granted ?? false;
  }

  Future<List<MediaBucket>> listMediaBuckets() async {
    final raw = await _channel.invokeMethod<List<Object?>>('listMediaBuckets');
    if (raw == null) return const [];
    return raw
        .whereType<Map<Object?, Object?>>()
        .map(MediaBucket.fromMap)
        .toList();
  }

  Future<MediaPageResult> queryMediaStorePage({
    String? bucketId,
    String mediaFilter = 'all',
    required int offset,
    int limit = 120,
  }) async {
    final safeOffset = offset < 0 ? 0 : offset;
    final safeLimit = limit < 1 ? 1 : limit;
    final raw = await _channel.invokeMethod<Map<Object?, Object?>>(
      'queryMediaStorePage',
      {
        'bucketId': bucketId,
        'mediaFilter': mediaFilter,
        'offset': safeOffset,
        'limit': safeLimit,
      },
    );
    return _parsePage(raw);
  }

  Future<NativeMediaItem> probeClipMetadata(
    String uri, {
    String? mediaTypeHint,
  }) async {
    final raw = await _channel.invokeMethod<Map<Object?, Object?>>(
      'probeClipMetadata',
      {'uri': uri, 'mediaType': mediaTypeHint},
    );
    if (raw == null) {
      throw PlatformException(
        code: 'PROBE_EMPTY',
        message: 'メタデータ取得に失敗しました。',
      );
    }
    return NativeMediaItem.fromMap(raw);
  }

  /// Decodes HEIC/HEIF/AVIF/RAW/EXIF-rotated images using Android ImageDecoder to sRGB PNG.
  Future<PredecodedImageInfo> predecodeImage({
    required String uri,
    required String targetPath,
    int? maxDimension,
  }) async {
    final safeMaxDim =
        maxDimension == null ? null : (maxDimension < 1 ? 1 : maxDimension);
    final raw = await _channel.invokeMethod<Map<Object?, Object?>>(
      'predecodeImage',
      {
        'uri': uri,
        'targetPath': targetPath,
        'maxDimension': safeMaxDim,
      },
    );
    if (raw == null) {
      throw PlatformException(
        code: 'PREDECODE_EMPTY',
        message: '画像デコードに失敗しました。',
      );
    }
    final rawPath = raw['path'];
    final resolvedPath = rawPath is String && rawPath.isNotEmpty ? rawPath : targetPath;
    return PredecodedImageInfo(
      path: resolvedPath,
      width: NativeMediaItem._safeInt(raw['width'], 0, min: 0),
      height: NativeMediaItem._safeInt(raw['height'], 0, min: 0),
    );
  }

  /// Resolves a media URI into a real local POSIX file path readable by FFmpeg
  /// without FFmpegKit's unsafe `saf:` protocol.
  ///
  /// Returns `isTempCopy: false` for direct zero-copy local/MediaStore paths and
  /// `isTempCopy: true` when streamed into `targetDirPath/<baseName>.<ext>`.
  Future<PreparedExportInput> prepareInputForExport({
    required String uri,
    required String targetDirPath,
    required String baseName,
    required bool isVideo,
    String? displayName,
    String? mimeType,
  }) async {
    final raw = await _channel.invokeMethod<Map<Object?, Object?>>(
      'prepareInputForExport',
      {
        'uri': uri,
        'targetDirPath': targetDirPath,
        'baseName': baseName,
        'isVideo': isVideo,
        'displayName': displayName,
        'mimeType': mimeType,
      },
    );
    if (raw == null) {
      throw PlatformException(
        code: 'PREPARE_INPUT_EMPTY',
        message: '入力ファイルの準備に失敗しました。',
      );
    }
    final resolvedPath = NativeMediaItem._safeString(raw['path'], '');
    if (resolvedPath.isEmpty) {
      throw PlatformException(
        code: 'PREPARE_INPUT_PATH_EMPTY',
        message: '解決後の入力パスが空です。',
      );
    }
    return PreparedExportInput(
      path: resolvedPath,
      isTempCopy: raw['isTempCopy'] == true,
      sizeBytes: NativeMediaItem._safeInt(raw['sizeBytes'], 0, min: 0),
    );
  }

  Future<Uint8List?> loadThumbnail({
    required String uri,
    required bool isVideo,
    int sizePx = 160,
  }) async {
    final safeSizePx = sizePx.clamp(16, 2048);
    return _channel.invokeMethod<Uint8List>(
      'loadThumbnail',
      {'uri': uri, 'isVideo': isVideo, 'sizePx': safeSizePx},
    );
  }

  Future<void> clearThumbnailCache() async {
    await _channel.invokeMethod<void>('clearThumbnailCache');
  }

  MediaPageResult _parsePage(Map<Object?, Object?>? raw) {
    if (raw == null) {
      return const MediaPageResult(items: [], totalCount: 0, hasMore: false);
    }
    final rawItems = raw['items'];
    final items = rawItems is List<Object?>
        ? rawItems
            .whereType<Map<Object?, Object?>>()
            .map(NativeMediaItem.fromMap)
            .toList()
        : <NativeMediaItem>[];
    return MediaPageResult(
      items: items,
      totalCount: NativeMediaItem._safeInt(raw['totalCount'], items.length, min: 0),
      hasMore: raw['hasMore'] == true,
    );
  }
}
