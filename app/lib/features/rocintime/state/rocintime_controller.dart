import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../data/rocintime_channel.dart';
import '../data/rocintime_models.dart';

enum RocinTimeTab { seal, health, unlock }

class RocinTimeState {
  const RocinTimeState({
    this.tab = RocinTimeTab.seal,
    this.env,
    this.loadingEnv = true,
    this.busy = false,
    this.busyLabel = '',
    this.error,
    this.notice,
    this.progress,
    // Seal tab
    this.pickedMedia = const [],
    this.quorum,
    this.timelockOnly = false,
    this.ackTimelockOnlyRisk = false,
    this.sanitizeMedia = true,
    this.sealResult,
    this.quizIndices = const [0, 5, 11],
    this.quizConfirmed = false,
    this.originalsDeleted = false,
    // Health & Scrub tab
    this.healthFiles = const [],
    this.healthSummary,
    this.scrubResult,
    // Unlock & Rescue tab
    this.unlockFiles = const [],
    this.unlockSummary,
    this.unlockSigHex = '',
    this.unlockResult,
  });

  final RocinTimeTab tab;
  final RocinTimeEnvironment? env;
  final bool loadingEnv;
  final bool busy;
  final String busyLabel;
  final String? error;
  final String? notice;
  final RocinTimeProgressEvent? progress;

  final List<RocinTimePickedFile> pickedMedia;
  final RocinTimeQuorum? quorum;
  final bool timelockOnly;
  final bool ackTimelockOnlyRisk;
  final bool sanitizeMedia;
  final RocinTimeSealResult? sealResult;
  final List<int> quizIndices;
  final bool quizConfirmed;
  final bool originalsDeleted;

  final List<RocinTimePickedFile> healthFiles;
  final RocinTimeHealthSummary? healthSummary;
  final RocinTimeScrubResult? scrubResult;

  final List<RocinTimePickedFile> unlockFiles;
  final RocinTimeHealthSummary? unlockSummary;
  final String unlockSigHex;
  final RocinTimeUnlockResult? unlockResult;

  bool get needsRecoveryQuiz =>
      sealResult != null &&
      sealResult!.recoverySheet != null &&
      !quizConfirmed;

  RocinTimeState copyWith({
    RocinTimeTab? tab,
    RocinTimeEnvironment? env,
    bool? loadingEnv,
    bool? busy,
    String? busyLabel,
    String? error,
    bool clearError = false,
    String? notice,
    bool clearNotice = false,
    RocinTimeProgressEvent? progress,
    bool clearProgress = false,
    List<RocinTimePickedFile>? pickedMedia,
    RocinTimeQuorum? quorum,
    bool? timelockOnly,
    bool? ackTimelockOnlyRisk,
    bool? sanitizeMedia,
    RocinTimeSealResult? sealResult,
    bool clearSealResult = false,
    List<int>? quizIndices,
    bool? quizConfirmed,
    bool? originalsDeleted,
    List<RocinTimePickedFile>? healthFiles,
    RocinTimeHealthSummary? healthSummary,
    bool clearHealthSummary = false,
    RocinTimeScrubResult? scrubResult,
    bool clearScrubResult = false,
    List<RocinTimePickedFile>? unlockFiles,
    RocinTimeHealthSummary? unlockSummary,
    bool clearUnlockSummary = false,
    String? unlockSigHex,
    RocinTimeUnlockResult? unlockResult,
    bool clearUnlockResult = false,
  }) {
    return RocinTimeState(
      tab: tab ?? this.tab,
      env: env ?? this.env,
      loadingEnv: loadingEnv ?? this.loadingEnv,
      busy: busy ?? this.busy,
      busyLabel: busyLabel ?? this.busyLabel,
      error: clearError ? null : (error ?? this.error),
      notice: clearNotice ? null : (notice ?? this.notice),
      progress: clearProgress ? null : (progress ?? this.progress),
      pickedMedia: pickedMedia ?? this.pickedMedia,
      quorum: quorum ?? this.quorum,
      timelockOnly: timelockOnly ?? this.timelockOnly,
      ackTimelockOnlyRisk: ackTimelockOnlyRisk ?? this.ackTimelockOnlyRisk,
      sanitizeMedia: sanitizeMedia ?? this.sanitizeMedia,
      sealResult: clearSealResult ? null : (sealResult ?? this.sealResult),
      quizIndices: quizIndices ?? this.quizIndices,
      quizConfirmed: quizConfirmed ?? this.quizConfirmed,
      originalsDeleted: originalsDeleted ?? this.originalsDeleted,
      healthFiles: healthFiles ?? this.healthFiles,
      healthSummary: clearHealthSummary ? null : (healthSummary ?? this.healthSummary),
      scrubResult: clearScrubResult ? null : (scrubResult ?? this.scrubResult),
      unlockFiles: unlockFiles ?? this.unlockFiles,
      unlockSummary: clearUnlockSummary ? null : (unlockSummary ?? this.unlockSummary),
      unlockSigHex: unlockSigHex ?? this.unlockSigHex,
      unlockResult: clearUnlockResult ? null : (unlockResult ?? this.unlockResult),
    );
  }
}

final rocinTimeControllerProvider =
    NotifierProvider.autoDispose<RocinTimeController, RocinTimeState>(
  RocinTimeController.new,
);

class RocinTimeController extends Notifier<RocinTimeState> {
  static final RegExp _sigHex96Re = RegExp(r'^[0-9a-fA-F]{96}$');
  static final RegExp _ctrlOrSpaceRe = RegExp(r'[\x00-\x1F\x7F\s]');
  static final RegExp _ctrlRe = RegExp(r'[\x00-\x1F\x7F]');
  static final RegExp _ipv4Re = RegExp(r'^\d{1,3}(?:\.\d{1,3}){3}$');

  StreamSubscription<RocinTimeProgressEvent>? _sub;
  bool _initStarted = false;
  int _envSeq = 0;
  bool _picking = false;
  bool _verifyingQuiz = false;

  RocinTimeChannel get _ch => ref.read(rocinTimeChannelProvider);

  @override
  RocinTimeState build() {
    final ch = ref.read(rocinTimeChannelProvider);
    ref.onDispose(() {
      unawaited(_sub?.cancel());
      _sub = null;
      unawaited(ch.leaveRocinTime().catchError((_) {}));
    });
    _sub = ch.progressEvents().listen(
      (evt) {
        if (!ref.mounted || !state.busy) return;
        state = state.copyWith(progress: evt);
      },
      onError: (_) {},
    );
    unawaited(_init());
    return const RocinTimeState();
  }

  Future<void> _init() async {
    if (_initStarted) return;
    _initStarted = true;
    final ch = _ch;
    try {
      await ch.enterRocinTime();
    } catch (_) {}
    if (!ref.mounted) return;
    await refreshEnvironment();
  }

  Future<void> refreshEnvironment() async {
    if (!ref.mounted) return;
    final seq = ++_envSeq;
    final ch = _ch;
    state = state.copyWith(loadingEnv: true, clearError: true);
    try {
      final env = await ch.checkEnvironment();
      if (!ref.mounted || seq != _envSeq) return;
      state = state.copyWith(env: env, loadingEnv: false);
    } catch (e) {
      if (!ref.mounted || seq != _envSeq) return;
      state = state.copyWith(
        loadingEnv: false,
        error: _friendlyError(e),
      );
    }
  }

  void setTab(RocinTimeTab tab) {
    if (!ref.mounted || state.busy || _picking) return;
    state = state.copyWith(tab: tab, clearError: true, clearNotice: true);
  }

  void setTimelockOnly(bool value) {
    if (!ref.mounted || state.busy) return;
    state = state.copyWith(
      timelockOnly: value,
      ackTimelockOnlyRisk: value ? state.ackTimelockOnlyRisk : false,
      clearError: true,
    );
  }

  void setAckTimelockOnlyRisk(bool value) {
    if (!ref.mounted || state.busy) return;
    state = state.copyWith(ackTimelockOnlyRisk: value, clearError: true);
  }

  void setSanitizeMedia(bool value) {
    if (!ref.mounted || state.busy) return;
    state = state.copyWith(sanitizeMedia: value);
  }

  void removePickedMedia(int index) {
    if (!ref.mounted || state.busy || _picking) return;
    if (index < 0 || index >= state.pickedMedia.length) return;
    final list = [...state.pickedMedia]..removeAt(index);
    state = state.copyWith(pickedMedia: list);
  }

  Future<void> pickMediaForSeal() async {
    if (!ref.mounted || state.busy || _picking) return;
    _picking = true;
    final ch = _ch;
    state = state.copyWith(clearError: true, clearNotice: true);
    try {
      final picked = await ch.pickMediaFiles();
      if (!ref.mounted || picked.isEmpty) return;
      final existingUris = state.pickedMedia.map((e) => e.uri).toSet();
      final diagnosed = <RocinTimePickedFile>[];
      for (final f in picked) {
        if (!ref.mounted) return;
        if (f.uri.isEmpty || !existingUris.add(f.uri)) continue;
        try {
          final rep = await ch.diagnoseMediaCompat(f.uri, f.entryType);
          if (!ref.mounted) return;
          diagnosed.add(
            f.copyWith(
              compatScore: rep.score,
              compatSummary: rep.codecSummary,
              compatWarnings: rep.warnings,
            ),
          );
        } catch (_) {
          diagnosed.add(f);
        }
      }
      if (!ref.mounted || state.busy || diagnosed.isEmpty) return;
      state = state.copyWith(pickedMedia: [...state.pickedMedia, ...diagnosed]);
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(error: _friendlyError(e));
    } finally {
      _picking = false;
    }
  }

  Future<void> fetchQuorum({String? customRelay}) async {
    if (!ref.mounted || state.busy || _picking) return;
    if (state.env != null && !state.env!.secuaZ1Allowed) {
      state = state.copyWith(error: '保護ゲートにより現在この操作は制限されています');
      return;
    }
    final (relayOk, normalizedRelay) = _validateOptionalPublicHttpsRelay(customRelay);
    if (!relayOk) {
      state = state.copyWith(error: 'カスタムリレーは公開 https:// ホストURLを指定してください');
      return;
    }
    final ch = _ch;
    state = state.copyWith(
      busy: true,
      busyLabel: 'drand quicknet の独立2系統以上から現在ラウンドを検証中...',
      clearError: true,
      clearNotice: true,
    );
    try {
      final q = await ch.fetchQuorumRound(customRelay: normalizedRelay);
      if (!ref.mounted) return;
      if (q.currentRound <= 0 || q.unlockRound <= q.currentRound) {
        state = state.copyWith(
          busy: false,
          error: '取得した drand ラウンド情報が不正です',
        );
        return;
      }
      state = state.copyWith(
        busy: false,
        quorum: q,
        notice: '検証済クォーラム取得完了（${q.verifiedRelays.length}系統一致）',
      );
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(busy: false, error: _friendlyError(e));
    }
  }

  Future<bool> sealCapsule({
    String? inlineText,
    String inlineTextName = 'letter_2036.txt',
    Uint8List? passphrase,
  }) async {
    try {
      if (!ref.mounted || state.busy || _picking) return false;
      if (state.env != null && !state.env!.secuaZ1Allowed) {
        state = state.copyWith(error: '保護ゲートにより封印はブロックされています');
        return false;
      }
      final q = state.quorum;
      if (q == null || q.currentRound <= 0) {
        state = state.copyWith(error: '先に drand quicknet の現在ラウンド検証を実行してください');
        return false;
      }
      if ((inlineText == null || inlineText.isEmpty) && state.pickedMedia.isEmpty) {
        state = state.copyWith(error: '封印するテキストまたはメディアを追加してください');
        return false;
      }
      if (state.timelockOnly && !state.ackTimelockOnlyRisk) {
        state = state.copyWith(error: 'タイムロック単独モードのリスク同意チェックが必要です');
        return false;
      }
      if (!state.timelockOnly && (passphrase == null || passphrase.isEmpty)) {
        state = state.copyWith(error: '2要素保護モードではパスフレーズ入力が必須です');
        return false;
      }

      final ch = _ch;
      final safeName = sanitizeInlineTextName(inlineTextName);
      final mediaUris = state.pickedMedia.map((e) => e.uri).toList(growable: false);
      final timelockOnly = state.timelockOnly;
      final ackRisk = state.ackTimelockOnlyRisk;
      final sanitize = state.sanitizeMedia;

      state = state.copyWith(
        busy: true,
        busyLabel: '10年固定カプセルを封印・リードバック検証中...',
        clearError: true,
        clearNotice: true,
        clearProgress: true,
        clearSealResult: true,
        quizConfirmed: false,
        originalsDeleted: false,
      );
      try {
        final res = await ch.sealCapsule(
          inlineText: inlineText,
          inlineTextName: safeName,
          mediaUris: mediaUris,
          currentRound: q.currentRound,
          timelockOnly: timelockOnly,
          acknowledgeTimelockOnly: ackRisk,
          passphrase: passphrase,
          sanitizeMedia: sanitize,
        );
        if (!ref.mounted) return false;
        final indices = _pickThreeDistinctBlockIndices();
        state = state.copyWith(
          busy: false,
          clearProgress: true,
          sealResult: res,
          quizIndices: indices,
          quizConfirmed: res.recoverySheet == null,
          notice: '封印と全Superblock・シャードのリードバック検証に成功しました',
        );
        return true;
      } catch (e) {
        if (!ref.mounted) return false;
        state = state.copyWith(
          busy: false,
          clearProgress: true,
          error: _friendlyError(e),
        );
        return false;
      }
    } finally {
      passphrase?.fillRange(0, passphrase.length, 0);
    }
  }

  Future<bool> submitRecoveryQuiz(List<String> answers) async {
    if (!ref.mounted || _verifyingQuiz) return false;
    final res = state.sealResult;
    final sheet = res?.recoverySheet;
    if (res == null || sheet == null) return false;
    _verifyingQuiz = true;
    final ch = _ch;
    final indices = state.quizIndices;
    try {
      final ok = await ch.verifyRecoveryQuiz(
        sheet: sheet,
        indices: indices,
        answers: answers,
      );
      if (!ref.mounted) return false;
      if (ok) {
        // Wipe recovery sheet from Flutter state immediately after successful confirmation!
        state = state.copyWith(
          sealResult: res.clearRecoverySheet(),
          quizConfirmed: true,
          clearError: true,
          notice: 'リカバリーシートの確認が完了しました（画面・メモリからシートを消去済）',
        );
      } else {
        state = state.copyWith(error: 'ブロック文字列が一致しません。紙の控えを再確認してください。');
      }
      return ok;
    } catch (e) {
      if (!ref.mounted) return false;
      state = state.copyWith(error: _friendlyError(e));
      return false;
    } finally {
      _verifyingQuiz = false;
    }
  }

  Future<void> requestDeleteOriginals() async {
    if (!ref.mounted || state.busy || !state.quizConfirmed) return;
    final uris = state.sealResult?.sourceMediaUris ?? const [];
    if (uris.isEmpty) return;
    final ch = _ch;
    state = state.copyWith(
      busy: true,
      busyLabel: '元メディアのシステム承認削除を実行中...',
      clearError: true,
    );
    try {
      final deleted = await ch.requestDeleteOriginals(uris);
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        originalsDeleted: deleted,
        notice: deleted
            ? '元メディアのシステム承認削除が完了しました'
            : '元メディアの削除はキャンセルされました（または対象がSAF非MediaStoreファイルです）',
      );
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(busy: false, error: _friendlyError(e));
    }
  }

  Future<void> pickCapsulesForHealth() async {
    if (!ref.mounted || state.busy || _picking) return;
    _picking = true;
    final ch = _ch;
    state = state.copyWith(clearError: true, clearNotice: true, clearScrubResult: true);
    try {
      final files = await ch.pickCapsuleZips();
      if (!ref.mounted || files.isEmpty) return;
      state = state.copyWith(
        healthFiles: files,
        busy: true,
        busyLabel: '並列ビット腐敗ヘルス検査を実行中...',
        clearHealthSummary: true,
      );
      final summary = await ch.inspectCapsuleHealth(files.first.uri);
      if (!ref.mounted) return;
      state = state.copyWith(busy: false, healthSummary: summary);
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        healthFiles: const [],
        clearHealthSummary: true,
        error: _friendlyError(e),
      );
    } finally {
      _picking = false;
    }
  }

  Future<void> scrubRepairSelected() async {
    if (!ref.mounted || state.busy || _picking || state.healthFiles.isEmpty) return;
    if (state.env != null && !state.env!.secuaZ1Allowed) {
      state = state.copyWith(error: '保護ゲートにより修復はブロックされています');
      return;
    }
    final ch = _ch;
    final uris = state.healthFiles.map((e) => e.uri).toList(growable: false);
    state = state.copyWith(
      busy: true,
      busyLabel: '非復号 RS-FEC スクラブ修復を実行中...',
      clearError: true,
      clearNotice: true,
      clearProgress: true,
      clearScrubResult: true,
    );
    try {
      final res = await ch.scrubRepairCapsules(uris);
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        clearProgress: true,
        scrubResult: res,
        notice: '修復済カプセルを ${res.savedRelativePath} に書き出しました',
      );
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(busy: false, clearProgress: true, error: _friendlyError(e));
    }
  }

  Future<void> pickCapsulesForUnlock() async {
    if (!ref.mounted || state.busy || _picking) return;
    _picking = true;
    final ch = _ch;
    state = state.copyWith(clearError: true, clearNotice: true, clearUnlockResult: true);
    try {
      final files = await ch.pickCapsuleZips();
      if (!ref.mounted || files.isEmpty) return;
      state = state.copyWith(
        unlockFiles: files,
        busy: true,
        busyLabel: 'カプセルヘッダ・カービング検査中...',
        clearUnlockSummary: true,
      );
      final summary = await ch.inspectCapsuleHealth(files.first.uri);
      if (!ref.mounted) return;
      state = state.copyWith(busy: false, unlockSummary: summary);
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        unlockFiles: const [],
        clearUnlockSummary: true,
        error: _friendlyError(e),
      );
    } finally {
      _picking = false;
    }
  }

  void setUnlockSigHex(String hex) {
    if (!ref.mounted) return;
    state = state.copyWith(unlockSigHex: hex.trim());
  }

  Future<void> fetchSignatureForUnlock({String? customRelay}) async {
    if (!ref.mounted || state.busy || _picking) return;
    if (state.env != null && !state.env!.secuaZ1Allowed) {
      state = state.copyWith(error: '保護ゲートにより署名取得はブロックされています');
      return;
    }
    final round = state.unlockSummary?.unlockRound;
    if (round == null || round <= 0) {
      state = state.copyWith(error: '先に解錠対象のカプセルZIPを選択してください');
      return;
    }
    final (relayOk, normalizedRelay) = _validateOptionalPublicHttpsRelay(customRelay);
    if (!relayOk) {
      state = state.copyWith(error: 'カスタムリレーは公開 https:// ホストURLを指定してください');
      return;
    }
    final ch = _ch;
    state = state.copyWith(
      busy: true,
      busyLabel: 'round $round の drand quicknet 署名を取得中...',
      clearError: true,
    );
    try {
      final sigHex = (await ch.fetchBeaconSignature(round, customRelay: normalizedRelay)).trim();
      if (!ref.mounted) return;
      if (!_sigHex96Re.hasMatch(sigHex)) {
        state = state.copyWith(
          busy: false,
          error: '取得したビーコン署名の形式が不正です（96桁HEXが必要です）',
        );
        return;
      }
      state = state.copyWith(
        busy: false,
        unlockSigHex: sigHex,
        notice: 'round $round の48バイト署名を取得しました',
      );
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(busy: false, error: _friendlyError(e));
    }
  }

  Future<bool> unlockSelected({
    Uint8List? passphrase,
    List<String>? recoveryLines,
  }) async {
    try {
      if (!ref.mounted || state.busy || _picking) return false;
      if (state.env != null && !state.env!.secuaZ1Allowed) {
        state = state.copyWith(error: '保護ゲートにより解錠はブロックされています');
        return false;
      }
      if (state.unlockFiles.isEmpty) {
        state = state.copyWith(error: '解錠対象のカプセルZIPを選択してください');
        return false;
      }
      final sig = state.unlockSigHex.trim();
      if (!_sigHex96Re.hasMatch(sig)) {
        state = state.copyWith(error: '48バイト（96桁HEX）の drand quicknet 署名を入力または取得してください');
        return false;
      }
      final needsSecret = state.unlockSummary?.isTwoFactor == true;
      final normalizedLines = recoveryLines?.map((l) => l.trim()).toList(growable: false);
      if (needsSecret) {
        final hasPassphrase = passphrase != null && passphrase.isNotEmpty;
        final hasFourLines = normalizedLines != null &&
            normalizedLines.length == 4 &&
            normalizedLines.every((l) => l.isNotEmpty);
        if (!hasPassphrase && !hasFourLines) {
          state = state.copyWith(error: '2要素保護カプセルの解錠にはパスフレーズまたは4行リカバリーシートが必要です');
          return false;
        }
      }
      final ch = _ch;
      final uris = state.unlockFiles.map((e) => e.uri).toList(growable: false);
      state = state.copyWith(
        busy: true,
        busyLabel: 'タイムロック検証および復号を実行中...',
        clearError: true,
        clearNotice: true,
        clearProgress: true,
        clearUnlockResult: true,
      );
      try {
        final res = await ch.unlockCapsules(
          uris: uris,
          sigHex: sig,
          passphrase: passphrase,
          recoveryLines: normalizedLines,
        );
        if (!ref.mounted) return false;
        state = state.copyWith(
          busy: false,
          clearProgress: true,
          unlockResult: res,
          notice: '${res.extractedFiles.length} 件のファイルを復元・保存しました',
        );
        return true;
      } catch (e) {
        if (!ref.mounted) return false;
        state = state.copyWith(busy: false, clearProgress: true, error: _friendlyError(e));
        return false;
      }
    } finally {
      passphrase?.fillRange(0, passphrase.length, 0);
    }
  }

  Future<void> cancelCurrent() async {
    if (!ref.mounted || !state.busy) return;
    try {
      await _ch.cancelOperation();
      if (!ref.mounted) return;
      state = state.copyWith(notice: '処理の中止を要求しました');
    } on PlatformException catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(error: _friendlyError(e));
    } catch (_) {}
  }

  static String sanitizeInlineTextName(String raw) {
    final cleaned = raw
        .trim()
        .replaceAll(_ctrlRe, '')
        .replaceAll('/', '_')
        .replaceAll('\\', '_')
        .replaceAll('..', '_');
    if (cleaned.isEmpty || cleaned == '.' || cleaned == '..') {
      return 'letter_2036.txt';
    }
    return cleaned.length > 128 ? cleaned.substring(0, 128) : cleaned;
  }

  static bool isValidCustomRelayUrl(String raw) {
    final (ok, _) = _validateOptionalPublicHttpsRelay(raw);
    return ok;
  }

  static (bool, String?) _validateOptionalPublicHttpsRelay(String? raw) {
    if (raw == null) return (true, null);
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return (true, null);
    if (_ctrlOrSpaceRe.hasMatch(trimmed)) return (false, null);
    final uri = Uri.tryParse(trimmed);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.hasFragment ||
        (uri.hasPort && (uri.port <= 0 || uri.port > 65535))) {
      return (false, null);
    }
    final host = uri.host.toLowerCase();
    if (host == 'localhost' ||
        host.endsWith('.localhost') ||
        host.endsWith('.local') ||
        host.endsWith('.internal') ||
        host.contains(':') ||
        _ipv4Re.hasMatch(host) ||
        host.startsWith('.') ||
        host.endsWith('.') ||
        host.contains('..')) {
      return (false, null);
    }
    return (true, trimmed);
  }

  List<int> _pickThreeDistinctBlockIndices() {
    final rng = math.Random.secure();
    final set = <int>{};
    while (set.length < 3) {
      set.add(rng.nextInt(16));
    }
    return set.toList()..sort();
  }

  String _friendlyError(Object e) {
    if (e is PlatformException) {
      return e.message?.isNotEmpty == true ? '${e.code}: ${e.message}' : e.code;
    }
    if (e is TimeoutException) {
      return '処理がタイムアウトしました';
    }
    if (e is FormatException) {
      return 'データ形式が不正です';
    }
    return '処理中にエラーが発生しました';
  }
}
