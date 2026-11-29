import 'package:flutter/services.dart';

/// Result of saving an android-play-forge ZIP into Download/DAYTOOL/.
class PluginSaveResult {
  const PluginSaveResult({
    required this.uri,
    required this.displayName,
    required this.relativePath,
    required this.sizeBytes,
  });

  final String uri;
  final String displayName;
  final String relativePath;
  final int sizeBytes;

  factory PluginSaveResult.fromMap(Map<Object?, Object?> raw) {
    return PluginSaveResult(
      uri: (raw['uri'] as String?) ?? '',
      displayName: (raw['displayName'] as String?) ?? '',
      relativePath: (raw['relativePath'] as String?) ?? '',
      sizeBytes: (raw['sizeBytes'] as num?)?.toInt() ?? 0,
    );
  }
}

class PluginExportException implements Exception {
  const PluginExportException(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => 'PluginExportException($code): $message';
}

/// Platform channel to the Kotlin `PluginPackageExporter`
/// (MediaStore.Downloads / FileProvider share sheet).
class PluginExporterChannel {
  const PluginExporterChannel();

  static const _channel = MethodChannel('io.github.sc8z35a.daytool/plugin_exporter');

  Future<PluginSaveResult> saveToDownloads({
    required Uint8List bytes,
    required String fileName,
  }) async {
    try {
      final raw = await _channel.invokeMethod<Map<Object?, Object?>>(
        'savePluginZipToDownloads',
        {'bytes': bytes, 'fileName': fileName},
      );
      if (raw == null) {
        throw const PluginExportException('EMPTY_RESULT', '保存結果を取得できませんでした');
      }
      return PluginSaveResult.fromMap(raw);
    } on PlatformException catch (e) {
      throw PluginExportException(e.code, e.message ?? '保存に失敗しました');
    } on MissingPluginException {
      throw const PluginExportException('UNSUPPORTED', 'この環境では保存できません');
    }
  }

  Future<void> share({
    required Uint8List bytes,
    required String fileName,
    required String subject,
    String? text,
  }) async {
    try {
      await _channel.invokeMethod<bool>('sharePluginZip', {
        'bytes': bytes,
        'fileName': fileName,
        'subject': subject,
        'text': text,
      });
    } on PlatformException catch (e) {
      throw PluginExportException(e.code, e.message ?? '共有に失敗しました');
    } on MissingPluginException {
      throw const PluginExportException('UNSUPPORTED', 'この環境では共有できません');
    }
  }
}
