import 'package:flutter/services.dart';

import '../config/app_config.dart';

class DiagnosticsReport {
  const DiagnosticsReport({
    required this.hasUnreadCrash,
    required this.lastCrashText,
    required this.exportStageLog,
    required this.nonFatalLog,
  });

  static const empty = DiagnosticsReport(
    hasUnreadCrash: false,
    lastCrashText: '',
    exportStageLog: '',
    nonFatalLog: '',
  );

  final bool hasUnreadCrash;
  final String lastCrashText;
  final String exportStageLog;
  final String nonFatalLog;

  bool get hasAnyLog =>
      lastCrashText.trim().isNotEmpty ||
      exportStageLog.trim().isNotEmpty ||
      nonFatalLog.trim().isNotEmpty;

  /// True when the last crash looks like a native signal crash that occurred while
  /// encoding with Android HW MediaCodec, so the UI can guide the user to try SW mode.
  bool get looksLikeHardwareEncoderCrash {
    final combined = '$lastCrashText\n$exportStageLog';
    final isNativeCrash = combined.contains('REASON_CRASH_NATIVE') ||
        combined.contains('SIGSEGV') ||
        combined.contains('SIGABRT') ||
        combined.contains('SIGBUS') ||
        combined.contains('SIGILL');
    final usedMediaCodec = exportStageLog.contains('_mediacodec') ||
        exportStageLog.contains('hw_mediacodec') ||
        lastCrashText.contains('_mediacodec') ||
        lastCrashText.contains('hw_mediacodec');
    return isNativeCrash && usedMediaCodec;
  }

  String buildCopyText() {
    final buf = StringBuffer();
    buf.writeln('Build SHA: ${AppConfig.buildCommitSha}');
    buf.writeln();
    if (lastCrashText.trim().isNotEmpty) {
      buf.writeln(lastCrashText.trim());
      buf.writeln();
    }
    if (exportStageLog.trim().isNotEmpty) {
      buf.writeln('=== Export Stage Trace ===');
      buf.writeln(exportStageLog.trim());
      buf.writeln();
    }
    if (nonFatalLog.trim().isNotEmpty) {
      buf.writeln('=== Non-Fatal Native Warnings ===');
      buf.writeln(nonFatalLog.trim());
    }
    return buf.toString().trim();
  }

  factory DiagnosticsReport.fromMap(Map<Object?, Object?>? raw) {
    if (raw == null) return empty;
    return DiagnosticsReport(
      hasUnreadCrash: raw['hasUnreadCrash'] == true,
      lastCrashText: raw['lastCrashText'] is String ? raw['lastCrashText'] as String : '',
      exportStageLog: raw['exportStageLog'] is String ? raw['exportStageLog'] as String : '',
      nonFatalLog: raw['nonFatalLog'] is String ? raw['nonFatalLog'] as String : '',
    );
  }
}

/// Installed app version as reported by Android (pubspec `version` -> versionName/Code).
class AppVersionInfo {
  const AppVersionInfo({required this.name, required this.buildNumber});

  /// Compile-time fallback used off-device (tests) or if the platform call fails.
  static const fallback = AppVersionInfo(
    name: AppConfig.appVersion,
    buildNumber: AppConfig.appBuildNumber,
  );

  final String name;
  final int buildNumber;

  String get label => 'Version $name (Build $buildNumber)';
  String get shortLabel => '$name+$buildNumber';
}

class DiagnosticsChannel {
  const DiagnosticsChannel();

  static const _channel = MethodChannel('io.github.sc8z35a.daytool/diagnostics');

  Future<AppVersionInfo> getAppVersion() async {
    try {
      final raw = await _channel.invokeMethod<Map<Object?, Object?>>('getAppVersion');
      final rawName = raw?['versionName'];
      final rawCode = raw?['versionCode'];
      final name = rawName is String ? rawName.trim() : '';
      final code = rawCode is num && rawCode.isFinite ? rawCode.toInt() : 0;
      if (name.isEmpty || code <= 0) return AppVersionInfo.fallback;
      return AppVersionInfo(name: name, buildNumber: code);
    } catch (_) {
      return AppVersionInfo.fallback;
    }
  }

  Future<DiagnosticsReport> getDiagnostics() async {
    try {
      final raw =
          await _channel.invokeMethod<Map<Object?, Object?>>('getDiagnostics');
      return DiagnosticsReport.fromMap(raw);
    } catch (_) {
      return DiagnosticsReport.empty;
    }
  }

  Future<void> markCrashRead() async {
    try {
      await _channel.invokeMethod<void>('markCrashRead');
    } catch (_) {}
  }

  Future<void> clearDiagnostics() async {
    try {
      await _channel.invokeMethod<void>('clearDiagnostics');
    } catch (_) {}
  }

  static const int _maxSourceChars = 128;
  static const int _maxStageChars = 128;
  static const int _maxStageDetailChars = 2048;
  static const int _maxDartErrorChars = 32 * 1024;
  static const int _maxStackTraceChars = 64 * 1024;

  static String _safeTruncate(String text, int maxChars) {
    if (maxChars <= 0 || text.isEmpty) return '';
    if (text.length <= maxChars) return text;
    var cut = maxChars;
    final lastUnit = text.codeUnitAt(cut - 1);
    // Avoid splitting a UTF-16 surrogate pair across the truncation boundary.
    if (lastUnit >= 0xD800 && lastUnit <= 0xDBFF) {
      cut--;
    }
    return text.substring(0, cut);
  }

  Future<void> resetExportStageLog(String header) async {
    try {
      await _channel.invokeMethod<void>('resetExportStageLog', {
        'header': _safeTruncate(header, _maxStageDetailChars),
      });
    } catch (_) {}
  }

  Future<void> recordExportStage(String stage, [String detail = '']) async {
    try {
      await _channel.invokeMethod<void>('recordExportStage', {
        'stage': _safeTruncate(stage, _maxStageChars),
        'detail': _safeTruncate(detail, _maxStageDetailChars),
      });
    } catch (_) {}
  }

  Future<void> recordDartFatal({
    required String source,
    required String error,
    required String stack,
  }) async {
    try {
      await _channel.invokeMethod<void>('recordDartFatal', {
        'source': _safeTruncate(source, _maxSourceChars),
        'error': _safeTruncate(error, _maxDartErrorChars),
        'stack': _safeTruncate(stack, _maxStackTraceChars),
      });
    } catch (_) {}
  }
}
