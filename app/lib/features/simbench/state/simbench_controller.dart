import 'dart:async';
import 'dart:convert';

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
  static const int _maxBlueprintJsonBytes = 2 * 1024 * 1024;
  static const Set<String> _refreshEventTypes = {
    'session_exited',
    'state_changed',
    'wipe_completed',
    'env_changed',
  };

  StreamSubscription<Map<String, dynamic>>? _eventSub;
  bool _initialized = false;
  int _refreshSeq = 0;
  int _configSeq = 0;
  bool _eventRefreshInFlight = false;

  @override
  SimBenchState build() {
    ref.onDispose(() {
      unawaited(_eventSub?.cancel());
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
    if (!ref.mounted || _initialized) return;
    _initialized = true;
    final channel = ref.read(simBenchChannelProvider);
    unawaited(_eventSub?.cancel());
    _eventSub = channel.events().listen(
      (ev) {
        if (!ref.mounted) return;
        final type = ev['type']?.toString() ?? '';
        if (type == 'export_progress') {
          final rawPct = ev['percent'];
          final parsed = rawPct is num && rawPct.toDouble().isFinite ? rawPct.toInt() : 0;
          final pct = parsed.clamp(0, 100);
          state = state.copyWith(
            exportProgressPercent: pct,
            exportStage: ev['stage']?.toString() ?? '',
          );
        } else if (type == 'export_completed') {
          final path = ev['displayPath']?.toString() ?? '';
          state = state.copyWith(
            clearExportProgress: true,
            statusMessage: '24 Hz Cinema Ultra 書き出し完了: $path',
            clearError: true,
          );
          _scheduleCoalescedRefresh();
        } else if (type == 'export_failed' || type == 'export_timeout') {
          state = state.copyWith(
            clearExportProgress: true,
            errorMessage: ev['error']?.toString() ?? ev['message']?.toString() ?? '書き出しが中断されました',
          );
        } else if (_refreshEventTypes.contains(type)) {
          _scheduleCoalescedRefresh();
        }
      },
      onError: (_) {},
    );

    try {
      await channel.enterShell();
    } catch (_) {
      // Safe fallback in unit/widget tests without native plugin registration.
    }
    if (!ref.mounted) return;
    await refresh();
  }

  void _scheduleCoalescedRefresh() {
    if (_eventRefreshInFlight || !ref.mounted) return;
    _eventRefreshInFlight = true;
    unawaited(
      refresh(silent: true).whenComplete(() {
        _eventRefreshInFlight = false;
      }),
    );
  }

  Future<void> refresh({bool silent = false}) async {
    if (!ref.mounted) return;
    final seq = ++_refreshSeq;
    if (!silent) {
      state = state.copyWith(loading: true, clearError: true);
    }
    final channel = ref.read(simBenchChannelProvider);
    final trustTier = _resolveTrustTier();
    try {
      final env = await channel.probeEnvironment(trustTier: trustTier);
      if (!ref.mounted || seq != _refreshSeq) return;
      final presets = await channel.listPresets();
      if (!ref.mounted || seq != _refreshSeq) return;
      final diag = await channel.getZeroPiiDiagnostics();
      if (!ref.mounted || seq != _refreshSeq) return;
      state = state.copyWith(
        loading: false,
        env: env,
        config: env.config,
        presets: presets.isEmpty ? kSimBenchBuiltinPresets : presets,
        diagnostics: diag,
      );
    } on MissingPluginException {
      if (!ref.mounted || seq != _refreshSeq) return;
      state = state.copyWith(
        loading: false,
        presets: kSimBenchBuiltinPresets,
      );
    } on PlatformException catch (e) {
      if (!ref.mounted || seq != _refreshSeq) return;
      state = state.copyWith(
        loading: false,
        errorMessage: '環境確認に失敗しました (${e.code}): ${e.message ?? ''}',
      );
    } catch (_) {
      if (!ref.mounted || seq != _refreshSeq) return;
      state = state.copyWith(
        loading: false,
        errorMessage: '環境確認に失敗しました',
      );
    }
  }

  void selectCategory(SimBenchCategory category) {
    if (!ref.mounted) return;
    state = state.copyWith(selectedCategory: category);
  }

  void clearMessages() {
    if (!ref.mounted) return;
    state = state.copyWith(clearError: true, clearStatus: true);
  }

  Future<void> updateConfig(SimBenchConfig next) async {
    if (!ref.mounted || state.busy) return;
    final previous = state.config;
    final seq = ++_configSeq;
    state = state.copyWith(config: next, clearError: true);
    final channel = ref.read(simBenchChannelProvider);
    try {
      final saved = await channel.saveConfig(next);
      if (!ref.mounted || seq != _configSeq) return;
      state = state.copyWith(
        config: saved,
        statusMessage: '設定を保存しました (${saved.qualityTier.shortLabel})',
      );
    } on MissingPluginException {
      if (!ref.mounted || seq != _configSeq) return;
      state = state.copyWith(
        config: next,
        statusMessage: '設定を更新しました (${next.qualityTier.shortLabel})',
      );
    } on PlatformException catch (e) {
      if (!ref.mounted || seq != _configSeq) return;
      state = state.copyWith(
        config: previous,
        errorMessage: '設定保存に失敗しました (${e.code}): ${e.message ?? ''}',
      );
    } catch (_) {
      if (!ref.mounted || seq != _configSeq) return;
      state = state.copyWith(
        config: previous,
        errorMessage: '設定保存に失敗しました',
      );
    }
  }

  Future<bool> launchPreset(String presetId) async {
    if (!ref.mounted || state.busy) return false;
    final cleanId = presetId.trim();
    if (cleanId.isEmpty) {
      state = state.copyWith(errorMessage: 'プリセットIDが指定されていません');
      return false;
    }
    if (state.env != null && !state.env!.allowed) {
      state = state.copyWith(errorMessage: '保護ゲートにより現在サンドボックス起動は制限されています');
      return false;
    }
    final nextCfg = state.config.copyWith(lastPresetId: cleanId);
    final channel = ref.read(simBenchChannelProvider);
    final trustTier = _resolveTrustTier();
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      final ok = await channel.launchSandbox(
        trustTier: trustTier,
        presetId: cleanId,
        tier: nextCfg.qualityTier,
      );
      if (!ref.mounted) return false;
      state = state.copyWith(
        busy: false,
        config: ok ? nextCfg : state.config,
        statusMessage: ok ? '隔離プロセス (:sim_worker) を起動しました' : null,
        errorMessage: ok ? null : '隔離プロセス (:sim_worker) を起動できませんでした',
      );
      return ok;
    } on PlatformException catch (e) {
      if (!ref.mounted) return false;
      state = state.copyWith(
        busy: false,
        errorMessage: '起動拒否 (${e.code}): ${e.message ?? ''}',
      );
      return false;
    } catch (_) {
      if (!ref.mounted) return false;
      state = state.copyWith(busy: false, errorMessage: '起動エラーが発生しました');
      return false;
    }
  }

  Future<bool> importQuarantinedJson(String rawJson) async {
    if (!ref.mounted || state.busy) return false;
    final trimmed = rawJson.trim();
    if (trimmed.isEmpty) {
      state = state.copyWith(errorMessage: '検疫する JSON を入力してください');
      return false;
    }
    if (utf8.encode(trimmed).length > _maxBlueprintJsonBytes) {
      state = state.copyWith(errorMessage: 'ブループリント JSON が上限（2 MiB）を超過しています');
      return false;
    }
    if (state.env != null && !state.env!.allowed) {
      state = state.copyWith(errorMessage: '保護ゲートにより検疫取込は制限されています');
      return false;
    }
    final channel = ref.read(simBenchChannelProvider);
    final trustTier = _resolveTrustTier();
    final tier = state.config.qualityTier;
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      final ok = await channel.quarantineAndLaunchJson(
        trustTier: trustTier,
        rawJson: trimmed,
        tier: tier,
      );
      if (!ref.mounted) return false;
      state = state.copyWith(
        busy: false,
        statusMessage: ok ? 'isolatedProcess 検疫を通過し起動しました' : null,
        errorMessage: ok ? null : 'isolatedProcess 検疫に失敗しました',
      );
      return ok;
    } on PlatformException catch (e) {
      if (!ref.mounted) return false;
      state = state.copyWith(
        busy: false,
        errorMessage: '検疫拒否 (${e.code}): ${e.message ?? ''}',
      );
      return false;
    } catch (_) {
      if (!ref.mounted) return false;
      state = state.copyWith(busy: false, errorMessage: '検疫エラーが発生しました');
      return false;
    }
  }

  Future<bool> startDualGearExport({String? presetId, String format = 'png'}) async {
    if (!ref.mounted || state.busy) return false;
    if (state.exportProgressPercent != null) {
      state = state.copyWith(errorMessage: '現在別の書き出しジョブが進行中です');
      return false;
    }
    if (state.env != null && !state.env!.allowed) {
      state = state.copyWith(errorMessage: '保護ゲートにより書き出しは制限されています');
      return false;
    }
    final targetPreset = (presetId ?? state.config.lastPresetId).trim();
    if (targetPreset.isEmpty) {
      state = state.copyWith(errorMessage: '書き出し対象のプリセットが指定されていません');
      return false;
    }
    final normalizedFormat = format.trim().toLowerCase();
    if (normalizedFormat != 'png' && normalizedFormat != 'csv') {
      state = state.copyWith(errorMessage: '未対応の書き出し形式です');
      return false;
    }
    final channel = ref.read(simBenchChannelProvider);
    final lockPhysics = state.config.lockAuthoredPhysics;
    state = state.copyWith(
      busy: true,
      exportProgressPercent: 5,
      exportStage: '24 Hz Cinema Ultra FGS を起動中...',
      clearError: true,
    );
    try {
      final ok = await channel.startDualGearExport(
        presetId: targetPreset,
        format: normalizedFormat,
        fps: 24,
        lockAuthoredPhysics: lockPhysics,
      );
      if (!ref.mounted) return false;
      state = state.copyWith(
        busy: false,
        clearExportProgress: !ok,
        statusMessage: ok ? 'Dual-Gear 24 Hz 書き出しを開始しました ($targetPreset)' : null,
        errorMessage: ok ? null : '書き出しジョブを開始できませんでした ($targetPreset)',
      );
      return ok;
    } on PlatformException catch (e) {
      if (!ref.mounted) return false;
      state = state.copyWith(
        busy: false,
        clearExportProgress: true,
        errorMessage: '書き出し開始に失敗しました (${e.code}): ${e.message ?? ''}',
      );
      return false;
    } catch (_) {
      if (!ref.mounted) return false;
      state = state.copyWith(
        busy: false,
        clearExportProgress: true,
        errorMessage: '書き出し開始に失敗しました',
      );
      return false;
    }
  }

  Future<void> wipeAllData() async {
    if (!ref.mounted || state.busy) return;
    final channel = ref.read(simBenchChannelProvider);
    _configSeq++;
    state = state.copyWith(busy: true, clearError: true);
    try {
      final ok = await channel.wipeAllData();
      if (!ref.mounted) return;
      if (!ok) {
        state = state.copyWith(
          busy: false,
          errorMessage: 'SimBench の完全消去が完了できませんでした',
        );
        return;
      }
      state = state.copyWith(
        busy: false,
        clearExportProgress: true,
        config: const SimBenchConfig(),
        diagnostics: const [],
        statusMessage: 'SimBench の暗号鍵・設定・キャッシュを完全消去しました',
      );
      try {
        await refresh(silent: true);
      } catch (_) {}
    } on PlatformException catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        errorMessage: '消去エラー (${e.code}): ${e.message ?? ''}',
      );
    } catch (_) {
      if (!ref.mounted) return;
      state = state.copyWith(busy: false, errorMessage: '消去エラーが発生しました');
    }
  }
}

final simBenchControllerProvider =
    NotifierProvider<SimBenchController, SimBenchState>(SimBenchController.new);
