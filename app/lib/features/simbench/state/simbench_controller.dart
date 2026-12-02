import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/platform/security_channel.dart';
import '../../../core/security/security_controller.dart';
import '../data/simbench_channel.dart';
import '../data/simbench_models.dart';

final simBenchChannelProvider = Provider<SimBenchChannel>((ref) {
  return const SimBenchChannel();
});

@immutable
class SimBenchState {
  const SimBenchState({
    this.loading = true,
    this.busy = false,
    this.env,
    this.config = const SimBenchConfig(),
    this.presets = kSimBenchBuiltinPresets,
    this.selectedCategory = SimBenchCategory.all,
    this.diagnostics = const [],
    this.exportProgressPercent,
    this.exportStage,
    this.statusMessage,
    this.errorMessage,
  });

  final bool loading;
  final bool busy;
  final SimBenchEnvironment? env;
  final SimBenchConfig config;
  final List<SimBenchPreset> presets;
  final SimBenchCategory selectedCategory;
  final List<SimBenchDiagEntry> diagnostics;
  final int? exportProgressPercent;
  final String? exportStage;
  final String? statusMessage;
  final String? errorMessage;

  List<SimBenchPreset> get filteredPresets {
    if (selectedCategory == SimBenchCategory.all) return presets;
    return presets.where((p) => p.category == selectedCategory.id).toList(growable: false);
  }

  SimBenchState copyWith({
    bool? loading,
    bool? busy,
    SimBenchEnvironment? env,
    SimBenchConfig? config,
    List<SimBenchPreset>? presets,
    SimBenchCategory? selectedCategory,
    List<SimBenchDiagEntry>? diagnostics,
    int? exportProgressPercent,
    bool clearExportProgress = false,
    String? exportStage,
    String? statusMessage,
    bool clearStatus = false,
    String? errorMessage,
    bool clearError = false,
  }) {
    return SimBenchState(
      loading: loading ?? this.loading,
      busy: busy ?? this.busy,
      env: env ?? this.env,
      config: config ?? this.config,
      presets: presets ?? this.presets,
      selectedCategory: selectedCategory ?? this.selectedCategory,
      diagnostics: diagnostics ?? this.diagnostics,
      exportProgressPercent:
          clearExportProgress ? null : (exportProgressPercent ?? this.exportProgressPercent),
      exportStage: clearExportProgress ? null : (exportStage ?? this.exportStage),
      statusMessage: clearStatus ? null : (statusMessage ?? this.statusMessage),
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
    );
  }
}

class SimBenchController extends Notifier<SimBenchState> {
  StreamSubscription<Map<String, dynamic>>? _eventSub;

  @override
  SimBenchState build() {
    ref.onDispose(() {
      _eventSub?.cancel();
      _eventSub = null;
    });
    Future.microtask(initialize);
    return const SimBenchState();
  }

  String _resolveTrustTier() {
    final sec = ref.read(securityControllerProvider);
    if (sec.lockedDown || sec.level == SecurityThreatLevel.critical) {
      return 'tier_d';
    }
    if (sec.level == SecurityThreatLevel.warning) {
      return 'tier_c';
    }
    return 'tier_b';
  }

  Future<void> initialize() async {
    final channel = ref.read(simBenchChannelProvider);
    _eventSub?.cancel();
    _eventSub = channel.events().listen((ev) {
      final type = ev['type']?.toString() ?? '';
      if (type == 'export_progress') {
        state = state.copyWith(
          exportProgressPercent: (ev['percent'] as num?)?.toInt() ?? 0,
          exportStage: ev['stage']?.toString() ?? '',
        );
      } else if (type == 'export_completed') {
        final path = ev['displayPath']?.toString() ?? '';
        state = state.copyWith(
          clearExportProgress: true,
          statusMessage: '24 Hz Cinema Ultra 書き出し完了: $path',
          clearError: true,
        );
        unawaited(refresh(silent: true));
      } else if (type == 'export_failed' || type == 'export_timeout') {
        state = state.copyWith(
          clearExportProgress: true,
          errorMessage: ev['error']?.toString() ?? ev['message']?.toString() ?? '書き出しが中断されました',
        );
      } else {
        unawaited(refresh(silent: true));
      }
    });

    try {
      await channel.enterShell();
    } catch (_) {
      // Safe fallback in unit/widget tests without native plugin registration.
    }
    await refresh();
  }

  Future<void> refresh({bool silent = false}) async {
    if (!silent) {
      state = state.copyWith(loading: true, clearError: true);
    }
    final channel = ref.read(simBenchChannelProvider);
    try {
      final env = await channel.probeEnvironment(trustTier: _resolveTrustTier());
      final presets = await channel.listPresets();
      final diag = await channel.getZeroPiiDiagnostics();
      state = state.copyWith(
        loading: false,
        env: env,
        config: env.config,
        presets: presets,
        diagnostics: diag,
      );
    } on MissingPluginException {
      state = state.copyWith(
        loading: false,
        presets: kSimBenchBuiltinPresets,
      );
    } catch (e) {
      state = state.copyWith(
        loading: false,
        errorMessage: '環境確認に失敗しました: $e',
      );
    }
  }

  void selectCategory(SimBenchCategory category) {
    state = state.copyWith(selectedCategory: category);
  }

  Future<void> updateConfig(SimBenchConfig next) async {
    state = state.copyWith(config: next, clearError: true);
    final channel = ref.read(simBenchChannelProvider);
    try {
      final saved = await channel.saveConfig(next);
      state = state.copyWith(
        config: saved,
        statusMessage: '設定を保存しました (${saved.qualityTier.shortLabel})',
      );
    } on MissingPluginException {
      state = state.copyWith(
        config: next,
        statusMessage: '設定を更新しました (${next.qualityTier.shortLabel})',
      );
    } catch (e) {
      state = state.copyWith(errorMessage: '設定保存に失敗しました: $e');
    }
  }

  Future<bool> launchPreset(String presetId) async {
    final nextCfg = state.config.copyWith(lastPresetId: presetId);
    state = state.copyWith(busy: true, config: nextCfg, clearError: true, clearStatus: true);
    final channel = ref.read(simBenchChannelProvider);
    try {
      final ok = await channel.launchSandbox(
        trustTier: _resolveTrustTier(),
        presetId: presetId,
        tier: nextCfg.qualityTier,
      );
      state = state.copyWith(
        busy: false,
        statusMessage: ok ? '隔離プロセス (:sim_worker) を起動しました' : null,
      );
      return ok;
    } on PlatformException catch (e) {
      state = state.copyWith(
        busy: false,
        errorMessage: '起動拒否 (${e.code}): ${e.message ?? ''}',
      );
      return false;
    } catch (e) {
      state = state.copyWith(busy: false, errorMessage: '起動エラー: $e');
      return false;
    }
  }

  Future<bool> importQuarantinedJson(String rawJson) async {
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    final channel = ref.read(simBenchChannelProvider);
    try {
      final ok = await channel.quarantineAndLaunchJson(
        trustTier: _resolveTrustTier(),
        rawJson: rawJson,
        tier: state.config.qualityTier,
      );
      state = state.copyWith(
        busy: false,
        statusMessage: ok ? 'isolatedProcess 検疫を通過し起動しました' : null,
      );
      return ok;
    } on PlatformException catch (e) {
      state = state.copyWith(
        busy: false,
        errorMessage: '検疫拒否 (${e.code}): ${e.message ?? ''}',
      );
      return false;
    } catch (e) {
      state = state.copyWith(busy: false, errorMessage: '検疫エラー: $e');
      return false;
    }
  }

  Future<bool> startDualGearExport({String? presetId, String format = 'png'}) async {
    final targetPreset = presetId ?? state.config.lastPresetId;
    state = state.copyWith(
      busy: true,
      exportProgressPercent: 5,
      exportStage: '24 Hz Cinema Ultra FGS を起動中...',
      clearError: true,
    );
    final channel = ref.read(simBenchChannelProvider);
    try {
      final ok = await channel.startDualGearExport(
        presetId: targetPreset,
        format: format,
        fps: 24,
        lockAuthoredPhysics: state.config.lockAuthoredPhysics,
      );
      state = state.copyWith(
        busy: false,
        statusMessage: ok ? 'Dual-Gear 24 Hz 書き出しを開始しました ($targetPreset)' : null,
      );
      return ok;
    } catch (e) {
      state = state.copyWith(
        busy: false,
        clearExportProgress: true,
        errorMessage: '書き出し開始に失敗しました: $e',
      );
      return false;
    }
  }

  Future<void> wipeAllData() async {
    state = state.copyWith(busy: true, clearError: true);
    final channel = ref.read(simBenchChannelProvider);
    try {
      await channel.wipeAllData();
      state = state.copyWith(
        busy: false,
        config: const SimBenchConfig(),
        diagnostics: const [],
        statusMessage: 'SimBench の暗号鍵・設定・キャッシュを完全消去しました',
      );
      await refresh(silent: true);
    } catch (e) {
      state = state.copyWith(busy: false, errorMessage: '消去エラー: $e');
    }
  }
}

final simBenchControllerProvider =
    NotifierProvider<SimBenchController, SimBenchState>(SimBenchController.new);
