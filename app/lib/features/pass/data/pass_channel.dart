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

  static Stream<Map<Object?, Object?>>? _events;

  /// Lock / progress / audio / verification events (broadcast).
  Stream<Map<Object?, Object?>> get events =>
      _events ??= _e.receiveBroadcastStream().map((e) => e is Map<Object?, Object?> ? e : const <Object?, Object?>{}).asBroadcastStream();

  Future<T?> _call<T>(String method, [Map<String, Object?>? args]) => _m.invokeMethod<T>(method, args);

  Future<Map<Object?, Object?>> _map(String method, [Map<String, Object?>? args]) async =>
      (await _call<Map<Object?, Object?>>(method, args)) ?? const {};

  Future<List<Object?>> _list(String method, [Map<String, Object?>? args]) async =>
      (await _call<List<Object?>>(method, args)) ?? const [];

  /// Calls [method] with secret byte arguments and zero-fills them afterwards.
  Future<T?> _withSecrets<T>(String method, Map<String, Object?> args) async {
    try {
      return await _call<T>(method, args);
    } finally {
      for (final v in args.values) {
        if (v is Uint8List) v.fillRange(0, v.length, 0);
      }
    }
  }

  // --- entrance -----------------------------------------------------------------------

  Future<PassStatus> getStatus() async => PassStatus.fromMap(await _map('getStatus'));

  Future<PassGateResult> runGate() async => PassGateResult.fromMap(await _map('runGate'));

  Future<void> enterPass() async => _call<bool>('enterPass');

  Future<void> leavePass({required String reason, bool keepSecure = false}) async =>
      _call<bool>('leavePass', {'reason': reason, 'keepSecure': keepSecure});

  Future<void> lockNow(String reason) async => _call<bool>('lockNow', {'reason': reason});

  Future<void> touch() async => _call<bool>('touch');

  Future<void> markBackPracticeDone() async => _call<bool>('markBackPracticeDone');

  // --- setup / sign-in ----------------------------------------------------------------

  Future<PassKdfCalibration> calibrate() async => PassKdfCalibration.fromMap(await _map('calibrate'));

  Future<PassJudgeResult> evaluatePassword(Uint8List password) async {
    try {
      final copy = Uint8List.fromList(password);
      final raw = await _withSecrets<Map<Object?, Object?>>('evaluatePassword', {'password': copy});
      return PassJudgeResult.fromMap(raw ?? const {});
    } finally {
      password.fillRange(0, password.length, 0);
    }
  }

  Future<String> generatePassword({int length = 20}) async =>
      (await _call<String>('generatePassword', {'length': length})) ?? '';

  Future<int> setBlockWords(List<String> words, {bool append = true}) async {
    final r = await _map('setBlockWords', {'words': words, 'append': append});
    return (r['hashes'] as num?)?.toInt() ?? 0;
  }

  /// Creates the vault; returns the single-use recovery code (shown once).
  Future<String> createVault(Uint8List password, PassKdfCalibration? kdf) async {
    final r = await _withSecrets<Map<Object?, Object?>>('createVault', {'password': password, 'kdf': kdf?.toMap()});
    return (r?['recoveryCode'] as String?) ?? '';
  }

  Future<PassUnlockResult> unlock(Uint8List password) async =>
      PassUnlockResult.fromMap((await _withSecrets<Map<Object?, Object?>>('unlock', {'password': password})) ?? const {});

  Future<PassUnlockResult> unlockWithRecovery(Uint8List code) async =>
      PassUnlockResult.fromMap((await _withSecrets<Map<Object?, Object?>>('unlockWithRecovery', {'code': code})) ?? const {});

  /// New single-use recovery code (settings); the previous one stops working. [current]
  /// is the current master password (required unless signed in with the recovery code).
  Future<String> rotateRecovery({Uint8List? current}) async =>
      ((await _withSecrets<Map<Object?, Object?>>('rotateRecovery', {'current': ?current}))?['recoveryCode'] as String?) ?? '';

  /// [current] is required unless the vault was opened with the recovery code. Three wrong
  /// current passwords lock PASS.
  Future<void> changePassword(Uint8List password, {Uint8List? current}) async =>
      _withSecrets<Map<Object?, Object?>>('changePassword', {'password': password, 'current': ?current});

  // --- password entries ---------------------------------------------------------------

  Future<List<PassSecretSummary>> secretsList() async =>
      (await _list('secretsList')).whereType<Map<Object?, Object?>>().map(PassSecretSummary.fromMap).toList();

  Future<String> secretReveal(String id) async => (await _call<String>('secretReveal', {'id': id})) ?? '';

  /// Copies the protected value natively (it never reaches Dart): sensitive flag + 30 s clear.
  Future<void> secretCopy(String id) async => _call<bool>('secretCopy', {'id': id});

  Future<void> copySensitiveText(String text) async => _call<bool>('copySensitiveText', {'text': text});

  Future<String> secretUpsert(PassSecretInput input) async {
    final bytes = Uint8List.fromList(utf8.encode(jsonEncode(input.toJson())));
    final r = await _withSecrets<Map<Object?, Object?>>('secretUpsert', {'record': bytes});
    return (r?['id'] as String?) ?? '';
  }

  Future<void> secretDelete(String id) async => _call<Object?>('secretDelete', {'id': id});

  Future<(int, int)> secretsImport(List<PassSecretInput> inputs) async {
    final bytes = Uint8List.fromList(utf8.encode(jsonEncode([for (final i in inputs) i.toJson()])));
    final r = await _withSecrets<Map<Object?, Object?>>('secretsImport', {'records': bytes});
    return (((r?['imported'] as num?) ?? 0).toInt(), ((r?['skipped'] as num?) ?? 0).toInt());
  }

  Future<Uint8List> readImportFile(String path) async =>
      (await _call<Uint8List>('readImportFile', {'path': path})) ?? Uint8List(0);

  // --- media --------------------------------------------------------------------------

  Future<List<PassMediaItem>> mediaList() async =>
      (await _list('mediaList')).whereType<Map<Object?, Object?>>().map(PassMediaItem.fromMap).toList();

  Future<Uint8List> mediaThumb(String id) async => (await _call<Uint8List>('mediaThumb', {'id': id})) ?? Uint8List(0);

  Future<Uint8List> mediaRead(String id) async => (await _call<Uint8List>('mediaRead', {'id': id})) ?? Uint8List(0);

  Future<String> mediaAddText(String name, Uint8List text) async {
    final r = await _withSecrets<Map<Object?, Object?>>('mediaAddText', {'name': name, 'text': text});
    return (r?['id'] as String?) ?? '';
  }

  Future<void> mediaSaveText(String id, Uint8List text) async => _withSecrets<Object?>('mediaSaveText', {'id': id, 'text': text});

  Future<void> mediaRename(String id, String name) async => _call<Object?>('mediaRename', {'id': id, 'name': name});

  Future<void> mediaDelete(String id) async => _call<Object?>('mediaDelete', {'id': id});

  Future<String> mediaExport(String id, String destDir) async =>
      (await _call<String>('mediaExport', {'id': id, 'destDir': destDir})) ?? '';

  Future<PassImportEstimate> importEstimate(List<String> paths) async =>
      PassImportEstimate.fromMap(await _map('importEstimate', {'paths': paths}));

  Future<void> importStart(List<String> paths, {bool? strip}) async =>
      _call<bool>('importStart', {'paths': paths, 'strip': ?strip});

  Future<void> importCancel() async => _call<bool>('importCancel');

  Future<PassResumeListing> resumeList() async => PassResumeListing.fromMap(await _map('resumeList'));

  Future<void> resumeJob(String itemId) async => _call<bool>('resumeJob', {'itemId': itemId});

  Future<void> discardJob(String itemId) async => _call<Object?>('discardJob', {'itemId': itemId});

  // --- video --------------------------------------------------------------------------

  Future<Map<Object?, Object?>> videoOpen(String id) => _map('videoOpen', {'id': id});

  Future<void> videoPlay(int textureId) async => _call<bool>('videoPlay', {'textureId': textureId});

  Future<void> videoPause(int textureId) async => _call<bool>('videoPause', {'textureId': textureId});

  Future<void> videoSeek(int textureId, int positionMs) async =>
      _call<bool>('videoSeek', {'textureId': textureId, 'positionMs': positionMs});

  Future<void> videoSetMuted(int textureId, bool muted) async =>
      _call<bool>('videoSetMuted', {'textureId': textureId, 'muted': muted});

  Future<Map<Object?, Object?>> videoStatus(int textureId) => _map('videoStatus', {'textureId': textureId});

  Future<void> videoDispose(int textureId) async => _call<bool>('videoDispose', {'textureId': textureId});

  Future<Map<Object?, Object?>> audioOutputs() => _map('audioOutputs');

  // --- file browser / IME -------------------------------------------------------------

  Future<PassVolumes> browserVolumes() async => PassVolumes.fromMap(await _map('browserVolumes'));

  Future<PassDirListing> browserList(String path, {Set<String>? kinds}) async =>
      PassDirListing.fromMap(await _map('browserList', {'path': path, if (kinds != null) 'kinds': kinds.toList()}));

  Future<bool> browserRequestAccess() async => (await _call<bool>('browserRequestAccess')) ?? false;

  Future<PassImeStatus> activeIme() async => PassImeStatus.fromMap(await _map('activeIme'));

  Future<bool> showImePicker() async => (await _call<bool>('showImePicker')) ?? false;

  // --- engraved log -------------------------------------------------------------------

  Future<void> logEvent(PassLogType type, String vaultName, {String result = 'SUCCESS'}) async =>
      _call<bool>('logEvent', {'eventType': type.id, 'vaultName': vaultName, 'result': result});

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
      (await _withSecrets<Map<Object?, Object?>>('backupCreate', {
        'destDir': destDir,
        'masterPassword': masterPassword,
        'passphrase': passphrase,
        'masterPasswordConfirm': masterPasswordConfirm,
        'passphraseConfirm': passphraseConfirm,
      })) ??
      const {};

  Future<Map<Object?, Object?>> shareCapsule({
    required List<String> mediaIds,
    required Uint8List masterPassword,
    required Uint8List passphrase,
    required Uint8List masterPasswordConfirm,
    required Uint8List passphraseConfirm,
  }) async =>
      (await _withSecrets<Map<Object?, Object?>>('shareCapsule', {
        'mediaIds': mediaIds,
        'masterPassword': masterPassword,
        'passphrase': passphrase,
        'masterPasswordConfirm': masterPasswordConfirm,
        'passphraseConfirm': passphraseConfirm,
      })) ??
      const {};

  Future<Map<Object?, Object?>> backupVerify(String path, Uint8List masterPassword, Uint8List passphrase) async =>
      (await _withSecrets<Map<Object?, Object?>>('backupVerify', {
        'path': path,
        'masterPassword': masterPassword,
        'passphrase': passphrase,
      })) ??
      const {};

  Future<PassMergeReport> backupRestore(String path, Uint8List masterPassword, Uint8List passphrase) async =>
      PassMergeReport((await _withSecrets<Map<Object?, Object?>>('backupRestore', {
            'path': path,
            'masterPassword': masterPassword,
            'passphrase': passphrase,
          })) ??
          const {});

  // --- settings -----------------------------------------------------------------------

  Future<PassVaultSettings> settingsGet() async => PassVaultSettings.fromMap(await _map('settingsGet'));

  Future<PassVaultSettings> settingsSet(Map<String, Object?> patch) async =>
      PassVaultSettings.fromMap(await _map('settingsSet', patch));
}

/// Japanese message for a native error code.
String passErrorMessage(Object error) {
  if (error is PlatformException) {
    switch (error.code) {
      case 'locked':
        return 'PASS はロックされています';
      case 'wrong_password':
        return 'パスワードが違います';
      case 'wrong_recovery_code':
        return 'リカバリーコードが違います';
      case 'tampered':
        return '改ざんを検知しました（${error.message ?? ''}）';
      case 'no_space':
        return '空き容量が不足しています';
      case 'unsupported':
        return '対応していないファイル形式です';
      case 'malformed_media':
        return 'ファイルの構造が壊れているか細工されています（${error.message ?? ''}）';
      case 'forbidden':
        return '許可されていない場所です';
      case 'native_unavailable':
        return 'PASS の暗号コアを読み込めません';
      case 'invalid_input':
        final m = error.message ?? '';
        if (m.contains('dry_run_mismatch')) return '再入力したパスワードまたはパスフレーズが一致しません';
        if (m.contains('current_password_required')) return '現在のマスターパスワードを入力してください';
        return m;
      default:
        return error.message ?? error.code;
    }
  }
  if (error is MissingPluginException) return 'この環境では PASS を利用できません';
  return '$error';
}
