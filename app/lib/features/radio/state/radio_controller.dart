import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../data/radio_channel.dart';
import '../data/radio_models.dart';

class RadioState {
  const RadioState({
    this.env,
    this.loadingEnv = true,
    this.busy = false,
    this.playing = false,
    this.recording = false,
    this.stationId = 0,
    this.qualityTier = RadioQualityTier.standard,
    this.statusMessage = '待機中',
    this.error,
    this.notice,
    this.telemetry = const RadioTelemetry(),
    this.airchecks = const [],
    this.installedPacks = const [],
    this.manifest = const RadioPackManifest(),
  });

  final RadioEnvironment? env;
  final bool loadingEnv;
  final bool busy;
  final bool playing;
  final bool recording;
  final int stationId;
  final RadioQualityTier qualityTier;
  final String statusMessage;
  final String? error;
  final String? notice;
  final RadioTelemetry telemetry;
  final List<SavedAircheck> airchecks;
  final List<InstalledRadioPack> installedPacks;
  final RadioPackManifest manifest;

  RadioStation get currentStation =>
      kRadioStations[stationId.clamp(0, kRadioStations.length - 1)];

  bool get isActiveBackgroundSession => playing || recording;

  RadioState copyWith({
    RadioEnvironment? env,
    bool? loadingEnv,
    bool? busy,
    bool? playing,
    bool? recording,
    int? stationId,
    RadioQualityTier? qualityTier,
    String? statusMessage,
    String? error,
    bool clearError = false,
    String? notice,
    bool clearNotice = false,
    RadioTelemetry? telemetry,
    List<SavedAircheck>? airchecks,
    List<InstalledRadioPack>? installedPacks,
    RadioPackManifest? manifest,
  }) {
    return RadioState(
      env: env ?? this.env,
      loadingEnv: loadingEnv ?? this.loadingEnv,
      busy: busy ?? this.busy,
      playing: playing ?? this.playing,
      recording: recording ?? this.recording,
      stationId: stationId ?? this.stationId,
      qualityTier: qualityTier ?? this.qualityTier,
      statusMessage: statusMessage ?? this.statusMessage,
      error: clearError ? null : (error ?? this.error),
      notice: clearNotice ? null : (notice ?? this.notice),
      telemetry: telemetry ?? this.telemetry,
      airchecks: airchecks ?? this.airchecks,
      installedPacks: installedPacks ?? this.installedPacks,
      manifest: manifest ?? this.manifest,
    );
  }
}

final radioControllerProvider =
    NotifierProvider<RadioController, RadioState>(RadioController.new);

class RadioController extends Notifier<RadioState> {
  static final RegExp _sha256HexRe = RegExp(r'^[0-9a-fA-F]{64}$');
  static final RegExp _controlOrSpaceRe = RegExp(r'[\s\x00-\x1F\x7F]');

  StreamSubscription<RadioEngineEvent>? _sub;
  bool _initialized = false;
  Future<void>? _initFuture;
  int _refreshSeq = 0;
  int _packsSeq = 0;
  int _airchecksSeq = 0;
  int _stationSeq = 0;
  int _tierSeq = 0;
  final Set<String> _downloadingPacks = <String>{};

  RadioChannel get _ch => ref.read(radioChannelProvider);

  @override
  RadioState build() {
    ref.onDispose(() {
      unawaited(_sub?.cancel());
      _sub = null;
      _initialized = false;
      _initFuture = null;
      _downloadingPacks.clear();
    });
    return const RadioState(loadingEnv: false);
  }

  /// Lazily binds to `:radio_engine` only once the user enters RadioShellScreen.
  Future<void> ensureInitialized() async {
    if (_initialized) {
      final inFlight = _initFuture;
      if (inFlight != null) await inFlight;
      return;
    }
    _initialized = true;
    final completer = Completer<void>();
    _initFuture = completer.future;
    try {
      _sub = _ch.events().listen(
        _onEngineEvent,
        onError: (_) {},
      );
      await refreshEnvironment();
    } catch (_) {
      _initialized = false;
      rethrow;
    } finally {
      if (!completer.isCompleted) {
        completer.complete();
      }
      if (identical(_initFuture, completer.future)) {
        _initFuture = null;
      }
    }
  }

  void _onEngineEvent(RadioEngineEvent evt) {
    if (!ref.mounted) return;
    switch (evt.type) {
      case 'telemetry':
        if (evt.telemetry != null && state.playing) {
          state = state.copyWith(
            telemetry: evt.telemetry,
            recording: evt.telemetry!.recordingActive,
          );
        }
      case 'state':
        final nextPlaying = evt.playing ?? state.playing;
        state = state.copyWith(
          playing: nextPlaying,
          recording: nextPlaying ? (evt.recording ?? state.recording) : false,
          statusMessage: (evt.statusMessage?.isNotEmpty ?? false)
              ? evt.statusMessage
              : state.statusMessage,
          clearError: true,
        );
      case 'aircheck_saved':
        final name = evt.displayName ?? 'aircheck.flac';
        final chapters = evt.chapterCount ?? 0;
        final dur = evt.durationSec ?? 0;
        state = state.copyWith(
          recording: false,
          notice: 'FLAC 保存完了: $name（$dur秒・$chaptersチャプター）',
        );
        unawaited(refreshAirchecks());
      case 'engine_connected':
        state = state.copyWith(
          playing: evt.playing ?? state.playing,
          recording: evt.recording ?? state.recording,
        );
      case 'engine_disconnected':
        state = state.copyWith(
          playing: false,
          recording: false,
          statusMessage: 'エンジン再接続待機中',
        );
      case 'error':
        state = state.copyWith(
          error: evt.errorMessage ?? 'Radio エンジンエラーが発生しました',
        );
    }
  }

  Future<void> refreshEnvironment() async {
    if (!ref.mounted) return;
    final seq = ++_refreshSeq;
    final ch = _ch;
    state = state.copyWith(loadingEnv: true, clearError: true);
    try {
      final env = await ch.checkEnvironment();
      if (!ref.mounted || seq != _refreshSeq) return;
      state = state.copyWith(
        env: env,
        loadingEnv: false,
        playing: env.isPlaying,
        recording: env.isPlaying && env.isRecording,
      );
      await refreshAirchecks();
      if (!ref.mounted || seq != _refreshSeq) return;
      await refreshPacks();
    } catch (e) {
      if (!ref.mounted || seq != _refreshSeq) return;
      state = state.copyWith(
        loadingEnv: false,
        error: '環境確認に失敗しました: $e',
      );
    }
  }

  Future<void> refreshPacks() async {
    if (!ref.mounted) return;
    final seq = ++_packsSeq;
    final ch = _ch;
    try {
      final manifest = await ch.loadPackManifest();
      if (!ref.mounted || seq != _packsSeq) return;
      final installed = await ch.listPacks();
      if (!ref.mounted || seq != _packsSeq) return;
      state = state.copyWith(manifest: manifest, installedPacks: installed);
    } catch (_) {}
  }

  static bool _isPrivateOrLocalHost(String rawHost) {
    final host = rawHost.toLowerCase();
    if (host.isEmpty ||
        host.endsWith('.') ||
        host.startsWith('.') ||
        host.contains('..')) {
      return true;
    }
    final unbracketed = (host.startsWith('[') && host.endsWith(']'))
        ? host.substring(1, host.length - 1)
        : host;
    if (unbracketed.contains(':')) {
      return true; // Disallow raw IPv6 literals for GitHub Releases pack URLs
    }
    if (!host.contains('.') ||
        host == 'localhost' ||
        host.endsWith('.localhost') ||
        host.endsWith('.local') ||
        host.endsWith('.internal') ||
        host.endsWith('.home.arpa')) {
      return true;
    }
    final parts = host.split('.');
    if (parts.every((p) => RegExp(r'^(0x[0-9a-f]+|[0-9]+)$').hasMatch(p))) {
      return true; // Disallow raw numeric/IPv4 literals for studio packs
    }
    return false;
  }

  static bool isValidPackCatalogEntry(RadioPackCatalogEntry pack) {
    final file = pack.file.trim();
    if (file.isEmpty ||
        file == '.' ||
        file == '..' ||
        file.contains('/') ||
        file.contains('\\') ||
        file.contains('..') ||
        _controlOrSpaceRe.hasMatch(file)) {
      return false;
    }
    final url = pack.url.trim();
    if (!url.startsWith('https://') ||
        url.contains('@') ||
        url.contains('\\') ||
        _controlOrSpaceRe.hasMatch(url)) {
      return false;
    }
    final uri = Uri.tryParse(url);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.hasFragment ||
        (uri.hasPort && (uri.port < 1 || uri.port > 65535)) ||
        _isPrivateOrLocalHost(uri.host)) {
      return false;
    }
    if (!_sha256HexRe.hasMatch(pack.sha256.trim())) {
      return false;
    }
    if (pack.totalBytes < 0) {
      return false;
    }
    return true;
  }

  Future<void> scheduleStudioPackDownload(RadioPackCatalogEntry pack) async {
    if (!ref.mounted) return;
    if (!isValidPackCatalogEntry(pack)) {
      state = state.copyWith(
        error: 'パック定義（URL / ファイル名 / SHA-256）が不正なため取得を中止しました',
        clearNotice: true,
      );
      return;
    }
    final packKey = pack.file.trim();
    if (!_downloadingPacks.add(packKey)) {
      return;
    }
    final ch = _ch;
    state = state.copyWith(clearError: true, clearNotice: true);
    try {
      final ok = await ch.schedulePackDownload(
        url: pack.url.trim(),
        fileName: packKey,
        sha256: pack.sha256.trim(),
        estimatedBytes: pack.totalBytes,
      );
      if (!ref.mounted) return;
      if (ok) {
        state = state.copyWith(
          notice: 'UIDT バックグラウンド取得を開始しました: $packKey（SHA-256 検証付き）',
        );
      } else {
        state = state.copyWith(
          error: 'パック取得ジョブの登録に失敗しました: $packKey',
        );
      }
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(error: 'パック取得エラー: $e');
    } finally {
      _downloadingPacks.remove(packKey);
    }
  }

  Future<void> refreshAirchecks() async {
    if (!ref.mounted) return;
    final seq = ++_airchecksSeq;
    final ch = _ch;
    try {
      final list = await ch.listAirchecks();
      if (!ref.mounted || seq != _airchecksSeq) return;
      state = state.copyWith(airchecks: list);
    } catch (_) {}
  }

  Future<void> togglePlayback() async {
    if (state.busy) return;
    if (state.playing) {
      await stopRadio();
    } else {
      await startRadio();
    }
  }

  Future<void> startRadio() async {
    if (!ref.mounted || state.busy) return;
    final env = state.env;
    if (env != null && !env.allowed) {
      state = state.copyWith(
        error: env.reasons.isNotEmpty
            ? env.reasons.first
            : 'この端末環境では Radio を起動できません',
      );
      return;
    }

    final ch = _ch;
    final requestedStation = state.stationId;
    final requestedTier = state.qualityTier;
    state = state.copyWith(busy: true, clearError: true, clearNotice: true);
    try {
      final rc = await ch.startRadio(
        stationId: requestedStation,
        qualityTier: requestedTier,
      );
      if (!ref.mounted) return;
      if (rc == 0) {
        state = state.copyWith(
          playing: true,
          statusMessage: 'ライブ再生中（巻き戻し不可）',
        );
        // Reconcile station/quality changes made while startRadio was in flight while keeping busy lock.
        if (state.stationId != requestedStation) {
          try {
            final stationRc = await ch.selectStation(state.stationId);
            if (!ref.mounted) return;
            if (stationRc != 0) {
              state = state.copyWith(
                error: 'ステーション切替に失敗しました（コード: $stationRc）',
              );
            }
          } catch (e) {
            if (!ref.mounted) return;
            state = state.copyWith(error: 'ステーション切替に失敗しました: $e');
          }
        }
        if (state.qualityTier != requestedTier) {
          try {
            final tierRc = await ch.setQualityTier(state.qualityTier);
            if (!ref.mounted) return;
            if (tierRc != 0) {
              state = state.copyWith(
                error: '音質ティア切替に失敗しました（コード: $tierRc）',
              );
            }
          } catch (e) {
            if (!ref.mounted) return;
            state = state.copyWith(error: '音質ティア切替に失敗しました: $e');
          }
        }
        if (ref.mounted) {
          state = state.copyWith(busy: false);
        }
      } else {
        state = state.copyWith(
          busy: false,
          playing: false,
          error: 'ライブ再生の開始に失敗しました（コード: $rc）',
        );
      }
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        playing: false,
        error: '再生開始エラー: $e',
      );
    }
  }

  Future<void> stopRadio() async {
    if (!ref.mounted || state.busy) return;
    final ch = _ch;
    state = state.copyWith(busy: true, clearError: true);
    try {
      final rc = await ch.stopRadio();
      if (!ref.mounted) return;
      if (rc == 0) {
        state = state.copyWith(
          busy: false,
          playing: false,
          recording: false,
          statusMessage: '停止・バッファ破棄済み',
          telemetry: const RadioTelemetry(),
        );
      } else {
        state = state.copyWith(
          busy: false,
          error: '停止処理に失敗しました（コード: $rc）',
        );
      }
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        error: '停止処理エラー: $e',
      );
    }
  }

  Future<void> selectStation(int stationId) async {
    if (!ref.mounted) return;
    final safeId = stationId.clamp(0, kRadioStations.length - 1);
    final seq = ++_stationSeq;
    state = state.copyWith(stationId: safeId, clearError: true);
    if (state.playing) {
      final ch = _ch;
      try {
        final rc = await ch.selectStation(safeId);
        if (!ref.mounted || seq != _stationSeq) return;
        if (rc != 0) {
          state = state.copyWith(error: 'ステーション切替に失敗しました（コード: $rc）');
        }
      } catch (e) {
        if (!ref.mounted || seq != _stationSeq) return;
        state = state.copyWith(error: 'ステーション切替に失敗しました: $e');
      }
    }
  }

  Future<void> setQualityTier(RadioQualityTier tier) async {
    if (!ref.mounted) return;
    final seq = ++_tierSeq;
    state = state.copyWith(qualityTier: tier, clearError: true);
    if (state.playing) {
      final ch = _ch;
      try {
        final rc = await ch.setQualityTier(tier);
        if (!ref.mounted || seq != _tierSeq) return;
        if (rc != 0) {
          state = state.copyWith(error: '音質ティア切替に失敗しました（コード: $rc）');
        }
      } catch (e) {
        if (!ref.mounted || seq != _tierSeq) return;
        state = state.copyWith(error: '音質ティア切替に失敗しました: $e');
      }
    }
  }

  Future<void> toggleAircheckRecording() async {
    if (!ref.mounted || state.busy) return;
    if (!state.playing) {
      state = state.copyWith(error: '再生中のみ FLAC エアチェック録音を開始できます');
      return;
    }
    final ch = _ch;
    final wasRecording = state.recording;
    final stationName = state.currentStation.name;
    state = state.copyWith(busy: true, clearError: true, clearNotice: true);
    try {
      if (wasRecording) {
        final rc = await ch.stopAircheck();
        if (!ref.mounted) return;
        if (rc == 0) {
          state = state.copyWith(
            busy: false,
            recording: false,
            notice: 'FLAC 録音を終了して保存しました',
          );
          await refreshAirchecks();
        } else {
          state = state.copyWith(
            busy: false,
            error: '録音終了に失敗しました（コード: $rc）',
          );
        }
      } else {
        final rc = await ch.startAircheck(stationName);
        if (!ref.mounted) return;
        if (rc == 0 && state.playing) {
          state = state.copyWith(
            busy: false,
            recording: true,
            statusMessage: '24-bit FLAC エアチェック録音中',
          );
        } else if (rc == 0) {
          state = state.copyWith(busy: false, recording: false);
        } else {
          state = state.copyWith(
            busy: false,
            recording: false,
            error: 'FLAC 録音を開始できませんでした（コード: $rc）',
          );
        }
      }
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        error: '録音操作エラー: $e',
      );
    }
  }

  Future<void> openBatterySettings() async {
    if (!ref.mounted) return;
    try {
      await _ch.openBatterySettings();
    } catch (_) {}
  }

  void clearBannerMessages() {
    if (!ref.mounted) return;
    state = state.copyWith(clearError: true, clearNotice: true);
  }
}
