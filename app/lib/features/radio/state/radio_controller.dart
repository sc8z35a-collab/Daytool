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
  StreamSubscription<RadioEngineEvent>? _sub;
  bool _initialized = false;

  RadioChannel get _ch => ref.read(radioChannelProvider);

  @override
  RadioState build() {
    ref.onDispose(() {
      unawaited(_sub?.cancel());
      _sub = null;
      _initialized = false;
    });
    return const RadioState(loadingEnv: false);
  }

  /// Lazily binds to `:radio_engine` only once the user enters RadioShellScreen.
  Future<void> ensureInitialized() async {
    if (_initialized) return;
    _initialized = true;
    _sub = _ch.events().listen(
      _onEngineEvent,
      onError: (_) {},
    );
    await refreshEnvironment();
  }

  void _onEngineEvent(RadioEngineEvent evt) {
    switch (evt.type) {
      case 'telemetry':
        if (evt.telemetry != null) {
          state = state.copyWith(
            telemetry: evt.telemetry,
            recording: evt.telemetry!.recordingActive,
          );
        }
      case 'state':
        state = state.copyWith(
          playing: evt.playing ?? state.playing,
          recording: evt.recording ?? state.recording,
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
    state = state.copyWith(loadingEnv: true, clearError: true);
    try {
      final env = await _ch.checkEnvironment();
      state = state.copyWith(
        env: env,
        loadingEnv: false,
        playing: env.isPlaying,
        recording: env.isRecording,
      );
      await refreshAirchecks();
      await refreshPacks();
    } catch (e) {
      state = state.copyWith(
        loadingEnv: false,
        error: '環境確認に失敗しました: $e',
      );
    }
  }

  Future<void> refreshPacks() async {
    try {
      final manifest = await _ch.loadPackManifest();
      final installed = await _ch.listPacks();
      state = state.copyWith(manifest: manifest, installedPacks: installed);
    } catch (_) {}
  }

  Future<void> scheduleStudioPackDownload(RadioPackCatalogEntry pack) async {
    state = state.copyWith(clearError: true, clearNotice: true);
    try {
      final ok = await _ch.schedulePackDownload(
        url: pack.url,
        fileName: pack.file,
        sha256: pack.sha256,
        estimatedBytes: pack.totalBytes,
      );
      if (ok) {
        state = state.copyWith(
          notice: 'UIDT バックグラウンド取得を開始しました: ${pack.file}（SHA-256 検証付き）',
        );
      } else {
        state = state.copyWith(
          error: 'パック取得ジョブの登録に失敗しました: ${pack.file}',
        );
      }
    } catch (e) {
      state = state.copyWith(error: 'パック取得エラー: $e');
    }
  }

  Future<void> refreshAirchecks() async {
    try {
      final list = await _ch.listAirchecks();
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
    if (state.busy) return;
    final env = state.env;
    if (env != null && !env.allowed) {
      state = state.copyWith(
        error: env.reasons.isNotEmpty
            ? env.reasons.first
            : 'この端末環境では Radio を起動できません',
      );
      return;
    }

    state = state.copyWith(busy: true, clearError: true, clearNotice: true);
    try {
      final rc = await _ch.startRadio(
        stationId: state.stationId,
        qualityTier: state.qualityTier,
      );
      if (rc == 0) {
        state = state.copyWith(
          busy: false,
          playing: true,
          statusMessage: 'ライブ再生中（巻き戻し不可）',
        );
      } else {
        state = state.copyWith(
          busy: false,
          playing: false,
          error: 'ライブ再生の開始に失敗しました（コード: $rc）',
        );
      }
    } catch (e) {
      state = state.copyWith(
        busy: false,
        playing: false,
        error: '再生開始エラー: $e',
      );
    }
  }

  Future<void> stopRadio() async {
    if (state.busy) return;
    state = state.copyWith(busy: true, clearError: true);
    try {
      await _ch.stopRadio();
      state = state.copyWith(
        busy: false,
        playing: false,
        recording: false,
        statusMessage: '停止・バッファ破棄済み',
        telemetry: const RadioTelemetry(),
      );
    } catch (e) {
      state = state.copyWith(
        busy: false,
        error: '停止処理エラー: $e',
      );
    }
  }

  Future<void> selectStation(int stationId) async {
    final safeId = stationId.clamp(0, kRadioStations.length - 1);
    state = state.copyWith(stationId: safeId, clearError: true);
    if (state.playing) {
      try {
        await _ch.selectStation(safeId);
      } catch (e) {
        state = state.copyWith(error: 'ステーション切替に失敗しました: $e');
      }
    }
  }

  Future<void> setQualityTier(RadioQualityTier tier) async {
    state = state.copyWith(qualityTier: tier, clearError: true);
    if (state.playing) {
      try {
        await _ch.setQualityTier(tier);
      } catch (e) {
        state = state.copyWith(error: '音質ティア切替に失敗しました: $e');
      }
    }
  }

  Future<void> toggleAircheckRecording() async {
    if (state.busy) return;
    if (!state.playing) {
      state = state.copyWith(error: '再生中のみ FLAC エアチェック録音を開始できます');
      return;
    }
    state = state.copyWith(busy: true, clearError: true, clearNotice: true);
    try {
      if (state.recording) {
        final rc = await _ch.stopAircheck();
        state = state.copyWith(
          busy: false,
          recording: false,
          notice: rc == 0 ? 'FLAC 録音を終了して保存しました' : null,
          error: rc != 0 ? '録音終了に失敗しました（コード: $rc）' : null,
        );
        await refreshAirchecks();
      } else {
        final rc = await _ch.startAircheck(state.currentStation.name);
        if (rc == 0) {
          state = state.copyWith(
            busy: false,
            recording: true,
            statusMessage: '24-bit FLAC エアチェック録音中',
          );
        } else {
          state = state.copyWith(
            busy: false,
            recording: false,
            error: 'FLAC 録音を開始できませんでした（コード: $rc）',
          );
        }
      }
    } catch (e) {
      state = state.copyWith(
        busy: false,
        error: '録音操作エラー: $e',
      );
    }
  }

  Future<void> openBatterySettings() async {
    try {
      await _ch.openBatterySettings();
    } catch (_) {}
  }

  void clearBannerMessages() {
    state = state.copyWith(clearError: true, clearNotice: true);
  }
}
