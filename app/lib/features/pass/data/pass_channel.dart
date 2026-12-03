import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';

import 'pass_models.dart';

/// Type-safe bridge to the Kotlin side of Bucket PASS 2026
/// (`io.github.sc8z35a.daytool/pass_vault`, events on `.../pass_events`).
///
/// Secrets (master password, passphrases, recovery codes, protected values) are sent as
/// [Uint8List]s and wiped right after the call; Kotlin and Rust wipe their copies too.
class PassChannel {
  const PassChannel();

  static const _m = MethodChannel('io.github.sc8z35a.daytool/pass_vault');
  static const _e = EventChannel('io.github.sc8z35a.daytool/pass_events');

  static StreamController<Map<Object?, Object?>>? _eventsController;
  static StreamSubscription<dynamic>? _eventsSub;

  /// Lock / progress / audio / verification events (broadcast).
  Stream<Map<Object?, Object?>> get events {
    final existing = _eventsController;
    if (existing != null && !existing.isClosed) return existing.stream;
    late final StreamController<Map<Object?, Object?>> controller;
    controller = StreamController<Map<Object?, Object?>>.broadcast(
      onListen: () {
        final prev = _eventsSub;
        _eventsSub = null;
        if (prev != null) unawaited(prev.cancel());
        _eventsSub = _e.receiveBroadcastStream().listen(
          (e) => controller.add(e is Map<Object?, Object?> ? e : const <Object?, Object?>{}),
          onError: controller.addError,
        );
      },
      onCancel: () {
        final sub = _eventsSub;
        _eventsSub = null;
        if (sub != null) unawaited(sub.cancel());
      },
    );
    _eventsController = controller;
    return controller.stream;
  }

  Future<Object?> _callRaw(String method, [Map<String, Object?>? args]) => _m.invokeMethod<Object?>(method, args);

  Future<Map<Object?, Object?>> _map(String method, [Map<String, Object?>? args]) async {
    final raw = await _callRaw(method, args);
    return raw is Map<Object?, Object?> ? raw : const {};
  }

  Future<List<Object?>> _list(String method, [Map<String, Object?>? args]) async {
    final raw = await _callRaw(method, args);
    return raw is List<Object?> ? raw : const [];
  }

  Future<String> _string(String method, [Map<String, Object?>? args]) async {
    final raw = await _callRaw(method, args);
    return raw is String ? raw : '';
  }

  Future<Uint8List> _bytes(String method, [Map<String, Object?>? args]) async {
    final raw = await _callRaw(method, args);
    return raw is Uint8List ? raw : Uint8List(0);
  }

  Future<bool> _bool(String method, [Map<String, Object?>? args]) async {
    final raw = await _callRaw(method, args);
    return raw is bool ? raw : false;
  }

  static int _safeInt(Object? v) => v is num && v.isFinite ? v.toInt() : 0;

  static String _safeString(Object? v) => v is String ? v : '';

  /// Calls [method] with secret byte arguments and zero-fills them afterwards.
  Future<Object?> _withSecrets(String method, Map<String, Object?> args) async {
    try {
      return await _callRaw(method, args);
    } finally {
      for (final v in args.values) {
        if (v is Uint8List) v.fillRange(0, v.length, 0);
      }
    }
  }

  Future<Map<Object?, Object?>> _withSecretsMap(String method, Map<String, Object?> args) async {
    final raw = await _withSecrets(method, args);
    return raw is Map<Object?, Object?> ? raw : const {};
  }

  // --- entrance -----------------------------------------------------------------------

  Future<PassStatus> getStatus() async => PassStatus.fromMap(await _map('getStatus'));

  Future<PassGateResult> runGate() async => PassGateResult.fromMap(await _map('runGate'));

  Future<void> enterPass() async => _callRaw('enterPass');

  Future<void> leavePass({required String reason, bool keepSecure = false}) async =>
      _callRaw('leavePass', {'reason': reason, 'keepSecure': keepSecure});

  Future<void> lockNow(String reason) async => _callRaw('lockNow', {'reason': reason});

  Future<void> touch() async => _callRaw('touch');

  Future<void> markBackPracticeDone() async => _callRaw('markBackPracticeDone');

  // --- setup / sign-in ----------------------------------------------------------------

  Future<PassKdfCalibration> calibrate() async => PassKdfCalibration.fromMap(await _map('calibrate'));

  Future<PassJudgeResult> evaluatePassword(Uint8List password) async {
    final raw = await _withSecretsMap('evaluatePassword', {'password': password});
    return PassJudgeResult.fromMap(raw);
  }

  Future<String> generatePassword({int length = 20}) async =>
      _string('generatePassword', {'length': length});

  Future<int> setBlockWords(List<String> words, {bool append = true}) async {
    final r = await _map('setBlockWords', {'words': words, 'append': append});
    return _safeInt(r['hashes']);
  }

  /// Creates the vault; returns the single-use recovery code (shown once).
  Future<String> createVault(Uint8List password, PassKdfCalibration? kdf) async {
    final r = await _withSecretsMap('createVault', {'password': password, 'kdf': kdf?.toMap()});
    return _safeString(r['recoveryCode']);
  }

  Future<PassUnlockResult> unlock(Uint8List password) async =>
      PassUnlockResult.fromMap(await _withSecretsMap('unlock', {'password': password}));

  Future<PassUnlockResult> unlockWithRecovery(Uint8List code) async =>
      PassUnlockResult.fromMap(await _withSecretsMap('unlockWithRecovery', {'code': code}));

  /// New single-use recovery code (settings); the previous one stops working. [current]
  /// is the current master password (required unless signed in with the recovery code).
  Future<String> rotateRecovery({Uint8List? current}) async =>
      _safeString((await _withSecretsMap('rotateRecovery', {'current': ?current}))['recoveryCode']);

  /// [current] is required unless the vault was opened with the recovery code. Three wrong
  /// current passwords lock PASS.
  Future<void> changePassword(Uint8List password, {Uint8List? current}) async =>
      _withSecrets('changePassword', {'password': password, 'current': ?current});

  // --- password entries ---------------------------------------------------------------

  Future<List<PassSecretSummary>> secretsList() async =>
      (await _list('secretsList')).whereType<Map<Object?, Object?>>().map(PassSecretSummary.fromMap).toList();

  Future<String> secretReveal(String id) async => _string('secretReveal', {'id': id});

  /// Copies the protected value natively (it never reaches Dart): sensitive flag + 30 s clear.
  Future<void> secretCopy(String id) async => _callRaw('secretCopy', {'id': id});

  Future<void> copySensitiveText(String text) async => _callRaw('copySensitiveText', {'text': text});

  Future<String> secretUpsert(PassSecretInput input) async {
    final bytes = utf8.encode(jsonEncode(input.toJson()));
    final r = await _withSecretsMap('secretUpsert', {'record': bytes});
    return _safeString(r['id']);
  }

  Future<void> secretDelete(String id) async => _callRaw('secretDelete', {'id': id});

  Future<(int, int)> secretsImport(List<PassSecretInput> inputs) async {
    final bytes = utf8.encode(jsonEncode([for (final i in inputs) i.toJson()]));
    final r = await _withSecretsMap('secretsImport', {'records': bytes});
    return (_safeInt(r['imported']), _safeInt(r['skipped']));
  }

  Future<Uint8List> readImportFile(String path) async => _bytes('readImportFile', {'path': path});

  // --- media --------------------------------------------------------------------------

  Future<List<PassMediaItem>> mediaList() async =>
      (await _list('mediaList')).whereType<Map<Object?, Object?>>().map(PassMediaItem.fromMap).toList();

  Future<Uint8List> mediaThumb(String id) async => _bytes('mediaThumb', {'id': id});

  Future<Uint8List> mediaRead(String id) async => _bytes('mediaRead', {'id': id});

  Future<String> mediaAddText(String name, Uint8List text) async {
    final r = await _withSecretsMap('mediaAddText', {'name': name, 'text': text});
    return _safeString(r['id']);
  }

  Future<void> mediaSaveText(String id, Uint8List text) async => _withSecrets('mediaSaveText', {'id': id, 'text': text});

  Future<void> mediaRename(String id, String name) async => _callRaw('mediaRename', {'id': id, 'name': name});

  Future<void> mediaDelete(String id) async => _callRaw('mediaDelete', {'id': id});

  Future<String> mediaExport(String id, String destDir) async =>
      _string('mediaExport', {'id': id, 'destDir': destDir});

  Future<PassImportEstimate> importEstimate(List<String> paths) async =>
      PassImportEstimate.fromMap(await _map('importEstimate', {'paths': paths}));

  Future<void> importStart(List<String> paths, {bool? strip}) async =>
      _callRaw('importStart', {'paths': paths, 'strip': ?strip});

  Future<void> importCancel() async => _callRaw('importCancel');

  Future<PassResumeListing> resumeList() async => PassResumeListing.fromMap(await _map('resumeList'));

  Future<void> resumeJob(String itemId) async => _callRaw('resumeJob', {'itemId': itemId});

  Future<void> discardJob(String itemId) async => _callRaw('discardJob', {'itemId': itemId});

  // --- video --------------------------------------------------------------------------

  Future<Map<Object?, Object?>> videoOpen(String id) => _map('videoOpen', {'id': id});

  Future<void> videoPlay(int textureId) async => _callRaw('videoPlay', {'textureId': textureId});

  Future<void> videoPause(int textureId) async => _callRaw('videoPause', {'textureId': textureId});

  Future<void> videoSeek(int textureId, int positionMs) async =>
      _callRaw('videoSeek', {'textureId': textureId, 'positionMs': positionMs});

  Future<void> videoSetMuted(int textureId, bool muted) async =>
      _callRaw('videoSetMuted', {'textureId': textureId, 'muted': muted});

  Future<Map<Object?, Object?>> videoStatus(int textureId) => _map('videoStatus', {'textureId': textureId});

  Future<void> videoDispose(int textureId) async => _callRaw('videoDispose', {'textureId': textureId});

  Future<Map<Object?, Object?>> audioOutputs() => _map('audioOutputs');

  // --- file browser / IME -------------------------------------------------------------

  Future<PassVolumes> browserVolumes() async => PassVolumes.fromMap(await _map('browserVolumes'));

  Future<PassDirListing> browserList(String path, {Set<String>? kinds}) async =>
      PassDirListing.fromMap(await _map('browserList', {'path': path, if (kinds != null) 'kinds': kinds.toList()}));

  Future<bool> browserRequestAccess() async => _bool('browserRequestAccess');

  Future<PassImeStatus> activeIme() async => PassImeStatus.fromMap(await _map('activeIme'));

  Future<bool> showImePicker() async => _bool('showImePicker');

  // --- engraved log -------------------------------------------------------------------

  Future<void> logEvent(PassLogType type, String vaultName, {String result = 'SUCCESS'}) async =>
      _callRaw('logEvent', {'eventType': type.id, 'vaultName': vaultName, 'result': result});

  Future<PassLogPage> logsList({int offset = 0, int limit = 100, String query = '', List<PassLogType> types = const [], String? archiveId}) async =>
      PassLogPage.fromMap(await _map('logsList', {
        'offset': offset,
        'limit': limit,
        'query': query,
        'types': [for (final t in types) t.id],
        'archiveId': ?archiveId,
      }));

  Future<PassLogVerify> logsVerify({bool full = false}) async => PassLogVerify.fromMap(await _map('logsVerify', {'full': full}));

  Future<List<PassArchive>> archivesList() async =>
      (await _list('archivesList')).whereType<Map<Object?, Object?>>().map(PassArchive.fromMap).toList();

  Future<PassLogVerify> archiveVerify(String id) async => PassLogVerify.fromMap(await _map('archiveVerify', {'id': id}));

  // --- backup / share -----------------------------------------------------------------

  Future<Map<Object?, Object?>> backupCreate({
    required String destDir,
    required Uint8List masterPassword,
    required Uint8List passphrase,
    required Uint8List masterPasswordConfirm,
    required Uint8List passphraseConfirm,
  }) async =>
      _withSecretsMap('backupCreate', {
        'destDir': destDir,
        'masterPassword': masterPassword,
        'passphrase': passphrase,
        'masterPasswordConfirm': masterPasswordConfirm,
        'passphraseConfirm': passphraseConfirm,
      });

  Future<Map<Object?, Object?>> shareCapsule({
    required List<String> mediaIds,
    required Uint8List masterPassword,
    required Uint8List passphrase,
    required Uint8List masterPasswordConfirm,
    required Uint8List passphraseConfirm,
  }) async =>
      _withSecretsMap('shareCapsule', {
        'mediaIds': mediaIds,
        'masterPassword': masterPassword,
        'passphrase': passphrase,
        'masterPasswordConfirm': masterPasswordConfirm,
        'passphraseConfirm': passphraseConfirm,
      });

  Future<Map<Object?, Object?>> backupVerify(String path, Uint8List masterPassword, Uint8List passphrase) async =>
      _withSecretsMap('backupVerify', {
        'path': path,
        'masterPassword': masterPassword,
        'passphrase': passphrase,
      });

  Future<PassMergeReport> backupRestore(String path, Uint8List masterPassword, Uint8List passphrase) async =>
      PassMergeReport(await _withSecretsMap('backupRestore', {
        'path': path,
        'masterPassword': masterPassword,
        'passphrase': passphrase,
      }));

  // --- settings -----------------------------------------------------------------------

  Future<PassVaultSettings> settingsGet() async => PassVaultSettings.fromMap(await _map('settingsGet'));

  Future<PassVaultSettings> settingsSet(Map<String, Object?> patch) async =>
      PassVaultSettings.fromMap(await _map('settingsSet', patch));
}

/// Japanese message for a native error code.
String passErrorMessage(Object error) {
  if (error is PlatformException) {
    final detail = (error.message ?? '').trim();
    switch (error.code) {
      case 'locked':
        return 'PASS はロックされています';
      case 'wrong_password':
        return 'パスワードが違います';
      case 'wrong_recovery_code':
        return 'リカバリーコードが違います';
      case 'tampered':
        return detail.isEmpty ? '改ざんを検知しました' : '改ざんを検知しました（$detail）';
      case 'no_space':
        return '空き容量が不足しています';
      case 'unsupported':
        return '対応していないファイル形式です';
      case 'malformed_media':
        return detail.isEmpty ? 'ファイルの構造が壊れているか細工されています' : 'ファイルの構造が壊れているか細工されています（$detail）';
      case 'forbidden':
        return '許可されていない場所です';
      case 'native_unavailable':
        return 'PASS の暗号コアを読み込めません';
      case 'invalid_input':
        if (detail.contains('dry_run_mismatch')) return '再入力したパスワードまたはパスフレーズが一致しません';
        if (detail.contains('current_password_required')) return '現在のマスターパスワードを入力してください';
        return detail.isEmpty ? '入力内容が正しくありません' : detail;
      default:
        if (detail.isNotEmpty) return detail;
        final code = error.code.trim();
        return code.isNotEmpty ? code : '予期しないエラーが発生しました';
    }
  }
  if (error is MissingPluginException) return 'この環境では PASS を利用できません';
  if (error is FormatException) {
    final msg = error.message.trim();
    return msg.isNotEmpty ? msg : 'データの形式が正しくありません';
  }
  return '$error';
}
