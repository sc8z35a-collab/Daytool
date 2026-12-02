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
    final rawSize = raw['sizeBytes'];
    final parsedSize = rawSize is num && rawSize.isFinite ? rawSize.toInt() : 0;
    return PluginSaveResult(
      uri: raw['uri'] is String ? raw['uri'] as String : '',
      displayName: raw['displayName'] is String ? raw['displayName'] as String : '',
      relativePath: raw['relativePath'] is String ? raw['relativePath'] as String : '',
      sizeBytes: parsedSize < 0 ? 0 : parsedSize,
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
  static final RegExp _controlChars = RegExp(r'[\u0000-\u001F\u007F]');

  static void _validateExportArgs(Uint8List bytes, String fileName) {
    if (bytes.isEmpty) {
      throw const PluginExportException('INVALID_ARGUMENT', '保存・共有するデータが空です');
    }
    if (fileName.isEmpty ||
        fileName.trim() != fileName ||
        fileName == '.' ||
        fileName == '..' ||
        fileName.contains('/') ||
        fileName.contains('\\') ||
        fileName.contains('..') ||
        _controlChars.hasMatch(fileName)) {
      throw const PluginExportException('INVALID_ARGUMENT', 'ファイル名が不正です');
    }
  }

  Future<PluginSaveResult> saveToDownloads({
    required Uint8List bytes,
    required String fileName,
  }) async {
    _validateExportArgs(bytes, fileName);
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
    _validateExportArgs(bytes, fileName);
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
