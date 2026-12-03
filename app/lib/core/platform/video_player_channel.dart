import 'package:flutter/services.dart';

class NativeVideoSession {
  const NativeVideoSession({
    required this.textureId,
    required this.width,
    required this.height,
    required this.durationMs,
  });

  final int textureId;
  final int width;
  final int height;
  final int durationMs;

  double get aspectRatio {
    if (width <= 0 || height <= 0) return 16.0 / 9.0;
    return width / height;
  }
}

class NativeVideoStatus {
  const NativeVideoStatus({
    required this.positionMs,
    required this.durationMs,
    required this.isPlaying,
  });

  final int positionMs;
  final int durationMs;
  final bool isPlaying;
}

class VideoPlayerChannel {
  const VideoPlayerChannel();

  static const _channel = MethodChannel('io.github.sc8z35a.daytool/video_player');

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

  Future<NativeVideoSession> open(String uri) async {
    final raw = await _channel.invokeMethod<Map<Object?, Object?>>(
      'open',
      {'uri': uri},
    );
    if (raw == null) {
      throw PlatformException(
        code: 'VIDEO_OPEN_EMPTY',
        message: '動画プレイヤーを初期化できませんでした。',
      );
    }
    final textureId = _safeInt(raw['textureId'], -1);
    if (textureId < 0) {
      throw PlatformException(
        code: 'VIDEO_OPEN_INVALID_TEXTURE',
        message: '有効な動画テクスチャ ID を取得できませんでした。',
      );
    }
    return NativeVideoSession(
      textureId: textureId,
      width: _safeInt(raw['width'], 0, min: 0),
      height: _safeInt(raw['height'], 0, min: 0),
      durationMs: _safeInt(raw['durationMs'], 0, min: 0),
    );
  }

  Future<void> play(int textureId) async {
    await _channel.invokeMethod<void>('play', {'textureId': textureId});
  }

  Future<void> pause(int textureId) async {
    await _channel.invokeMethod<void>('pause', {'textureId': textureId});
  }

  Future<void> seekTo(int textureId, int positionMs) async {
    final safePositionMs = positionMs < 0 ? 0 : positionMs;
    await _channel.invokeMethod<void>('seekTo', {
      'textureId': textureId,
      'positionMs': safePositionMs,
    });
  }

  Future<void> setVolume(int textureId, double volume) async {
    final safeVolume = volume.isFinite ? volume.clamp(0.0, 1.0) : 0.0;
    await _channel.invokeMethod<void>('setVolume', {
      'textureId': textureId,
      'volume': safeVolume,
    });
  }

  Future<void> setLooping(int textureId, bool looping) async {
    await _channel.invokeMethod<void>('setLooping', {
      'textureId': textureId,
      'looping': looping,
    });
  }

  Future<NativeVideoStatus> getStatus(int textureId) async {
    final raw = await _channel.invokeMethod<Map<Object?, Object?>>(
      'getStatus',
      {'textureId': textureId},
    );
    return NativeVideoStatus(
      positionMs: _safeInt(raw?['positionMs'], 0, min: 0),
      durationMs: _safeInt(raw?['durationMs'], 0, min: 0),
      isPlaying: raw?['isPlaying'] == true,
    );
  }

  Future<void> dispose(int textureId) async {
    try {
      await _channel.invokeMethod<void>('dispose', {'textureId': textureId});
    } catch (_) {}
  }
}
