import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/platform/security_channel.dart';
import '../../../core/security/security_controller.dart';
import '../cash_drive_manifest_pin.dart';
import '../data/cash_drive_channel.dart';
import '../data/cash_drive_manifest_loader.dart';
import '../data/cash_drive_models.dart';

final cashDriveChannelProvider = Provider<CashDriveChannel>((ref) {
  return const CashDriveChannel();
});

final cashDriveManifestLoaderProvider = Provider<CashDriveManifestLoader>((ref) {
  return const CashDriveManifestLoader();
});

@immutable
class CashDriveState {
  const CashDriveState({
    this.loading = true,
    this.busy = false,
    this.env,
    this.manifestVerified = false,
    this.manifestError,
    this.entries = const [],
    this.runtimeStates = const {},
    this.searchQuery = '',
    this.selectedCategory,
    this.quarantinedOnly = false,
    this.statusMessage,
    this.errorMessage,
  });

  final bool loading;
  final bool busy;
  final CashDriveEnvironment? env;
  final bool manifestVerified;
  final String? manifestError;
  final List<CashDriveEntry> entries;
  final Map<String, CashDriveEntryRuntimeState> runtimeStates;
  final String searchQuery;
  final CashDriveCategory? selectedCategory;
  final bool quarantinedOnly;
  final String? statusMessage;
  final String? errorMessage;

  List<CashDriveEntry> get filteredEntries {
    final q = searchQuery.trim().toLowerCase();
    return entries.where((entry) {
      if (selectedCategory != null && entry.category != selectedCategory) {
        return false;
      }
      if (quarantinedOnly) {
        final st = runtimeStates[entry.id];
        if (st == null || !st.quarantined) return false;
      }
      if (q.isNotEmpty) {
        final hay = '${entry.id} ${entry.title} ${entry.postMortem.summary}'.toLowerCase();
        if (!hay.contains(q)) return false;
      }
      return true;
    }).toList(growable: false);
  }

  CashDriveEntryRuntimeState runtimeStateFor(String entryId) =>
      runtimeStates[entryId] ?? CashDriveEntryRuntimeState(entryId: entryId);

  CashDriveState copyWith({
    bool? loading,
    bool? busy,
    CashDriveEnvironment? env,
    bool? manifestVerified,
    String? manifestError,
    bool clearManifestError = false,
    List<CashDriveEntry>? entries,
    Map<String, CashDriveEntryRuntimeState>? runtimeStates,
    String? searchQuery,
    CashDriveCategory? selectedCategory,
    bool clearCategory = false,
    bool? quarantinedOnly,
    String? statusMessage,
    bool clearStatus = false,
    String? errorMessage,
    bool clearError = false,
  }) {
    return CashDriveState(
      loading: loading ?? this.loading,
      busy: busy ?? this.busy,
      env: env ?? this.env,
      manifestVerified: manifestVerified ?? this.manifestVerified,
      manifestError: clearManifestError ? null : (manifestError ?? this.manifestError),
      entries: entries ?? this.entries,
      runtimeStates: runtimeStates ?? this.runtimeStates,
      searchQuery: searchQuery ?? this.searchQuery,
      selectedCategory: clearCategory ? null : (selectedCategory ?? this.selectedCategory),
      quarantinedOnly: quarantinedOnly ?? this.quarantinedOnly,
      statusMessage: clearStatus ? null : (statusMessage ?? this.statusMessage),
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
    );
  }
}

class CashDriveController extends Notifier<CashDriveState> {
  StreamSubscription<Map<String, dynamic>>? _eventSub;
  CashDriveChannel? _cachedChannel;
  bool _initialized = false;
  int _refreshSeq = 0;
  int _runtimeSeq = 0;

  @override
  CashDriveState build() {
    _cachedChannel = ref.read(cashDriveChannelProvider);
    ref.onDispose(() {
      unawaited(_eventSub?.cancel());
      _eventSub = null;
      _initialized = false;
    });
    Future.microtask(initialize);
    return const CashDriveState();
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
    final channel = ref.read(cashDriveChannelProvider);
    _cachedChannel = channel;
    unawaited(_eventSub?.cancel());
    _eventSub = channel.runtimeEvents().listen(
      (_) {
        if (ref.mounted) unawaited(refreshRuntimeStates());
      },
      onError: (_) {},
    );
    try {
      await channel.enterCashDrive();
    } catch (_) {
      // Safe fallback in unit tests without platform channel handler
    }
    if (!ref.mounted) return;
    await refreshAll();
  }

  Future<void> leave() async {
    final channel = ref.mounted ? ref.read(cashDriveChannelProvider) : _cachedChannel;
    if (channel == null) return;
    try {
      await channel.leaveCashDrive();
    } catch (_) {}
  }

  Future<void> refreshAll() async {
    if (!ref.mounted) return;
    final seq = ++_refreshSeq;
    final rtSeq = ++_runtimeSeq;
    state = state.copyWith(loading: true, clearError: true);
    final loader = ref.read(cashDriveManifestLoaderProvider);
    final channel = ref.read(cashDriveChannelProvider);

    CashDriveManifestResult manifest;
    try {
      manifest = await loader.loadAndVerify();
    } catch (e) {
      manifest = CashDriveManifestResult(
        verified: false,
        actualSha256: '',
        entries: const [],
        errorMessage: 'マニフェスト読込失敗: $e',
      );
    }
    if (!ref.mounted || seq != _refreshSeq) return;

    CashDriveEnvironment? env;
    Map<String, CashDriveEntryRuntimeState> rtStates = const {};
    String? err;

    try {
      env = await channel.probeEnvironment(
        expectedManifestSha256: kExpectedCashDriveManifestSha256,
        trustTier: _resolveTrustTier(),
      );
      if (!ref.mounted || seq != _refreshSeq) return;
      rtStates = await channel.getRuntimeStates();
    } catch (e) {
      err = 'Cash Drive 環境プローブ失敗: $e';
    }
    if (!ref.mounted || seq != _refreshSeq) return;

    state = state.copyWith(
      loading: false,
      env: env,
      manifestVerified: manifest.verified,
      manifestError: manifest.errorMessage,
      clearManifestError: manifest.verified,
      entries: manifest.verified ? manifest.entries : const [],
      runtimeStates: rtSeq == _runtimeSeq ? rtStates : state.runtimeStates,
      errorMessage: err,
    );
  }

  Future<void> refreshRuntimeStates() async {
    if (!ref.mounted) return;
    final seq = ++_runtimeSeq;
    try {
      final rt = await ref.read(cashDriveChannelProvider).getRuntimeStates();
      if (!ref.mounted || seq != _runtimeSeq) return;
      state = state.copyWith(runtimeStates: rt);
    } catch (_) {}
  }

  void setSearchQuery(String query) {
    if (!ref.mounted) return;
    state = state.copyWith(searchQuery: query);
  }

  void selectCategory(CashDriveCategory? category) {
    if (!ref.mounted) return;
    state = state.copyWith(
      selectedCategory: category,
      clearCategory: category == null,
    );
  }

  void setQuarantinedOnly(bool value) {
    if (!ref.mounted) return;
    state = state.copyWith(quarantinedOnly: value);
  }

  Future<void> setPacingMode(String entryId, CashDriveFramePacingMode mode) async {
    if (!ref.mounted || state.busy) return;
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await ref.read(cashDriveChannelProvider).setPacingMode(entryId, mode);
      if (!ref.mounted) return;
      await refreshRuntimeStates();
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        statusMessage: '年代別ペース補正を ${mode.shortLabel} へ更新しました',
      );
    } catch (e) {
      if (ref.mounted) state = state.copyWith(busy: false, errorMessage: 'ペース設定エラー: $e');
    }
  }

  Future<void> clearQuarantine(String entryId) async {
    if (!ref.mounted || state.busy) return;
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await ref.read(cashDriveChannelProvider).clearQuarantine(entryId);
      if (!ref.mounted) return;
      await refreshRuntimeStates();
      if (!ref.mounted) return;
      state = state.copyWith(busy: false, statusMessage: 'セーフモードで自動隔離を解除しました');
    } catch (e) {
      if (ref.mounted) state = state.copyWith(busy: false, errorMessage: '隔離解除エラー: $e');
    }
  }

  Future<void> wipeEntryData(String entryId) async {
    if (!ref.mounted || state.busy) return;
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await ref.read(cashDriveChannelProvider).wipeEntryData(entryId);
      if (!ref.mounted) return;
      await refreshRuntimeStates();
      if (!ref.mounted) return;
      state = state.copyWith(busy: false, statusMessage: '作品データを暗号消去（ソルト更新＋削除）しました');
    } catch (e) {
      if (ref.mounted) state = state.copyWith(busy: false, errorMessage: 'データ消去エラー: $e');
    }
  }

  Future<List<CashDriveFailureCapsule>> listFailureCapsules(String entryId) {
    return ref.read(cashDriveChannelProvider).listFailureCapsules(entryId);
  }

  Future<void> launchEntry(CashDriveEntry entry) async {
    if (!ref.mounted || state.busy) return;
    if (!state.manifestVerified) {
      state = state.copyWith(
        errorMessage: 'マニフェスト検証未通過のため起動をブロックしました（Fail-Close）',
        clearStatus: true,
      );
      return;
    }
    if (state.env?.executionAllowed != true) {
      state = state.copyWith(
        errorMessage: 'API 36+ / 隔離要件を満たしていないため起動をブロックしました',
        clearStatus: true,
      );
      return;
    }
    if (state.runtimeStateFor(entry.id).quarantined) {
      state = state.copyWith(
        errorMessage: '自動隔離中の作品はセーフモード解除後に起動してください',
        clearStatus: true,
      );
      return;
    }
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await ref.read(cashDriveChannelProvider).launchEntry(
            entry: entry,
            expectedManifestSha256: kExpectedCashDriveManifestSha256,
            trustTier: _resolveTrustTier(),
          );
      if (!ref.mounted) return;
      state = state.copyWith(busy: false, statusMessage: '${entry.title} を :cash_drive で起動しました');
    } catch (e) {
      if (ref.mounted) state = state.copyWith(busy: false, errorMessage: '起動ブロック: $e');
    }
  }

  Future<void> exportSnapshot(String entryId, String passphrase) async {
    if (!ref.mounted || state.busy) return;
    if (passphrase.trim().isEmpty) {
      state = state.copyWith(errorMessage: 'パスフレーズを入力してください', clearStatus: true);
      return;
    }
    final bytes = utf8.encode(passphrase);
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      final res = await ref.read(cashDriveChannelProvider).exportSnapshotSaf(
            entryId: entryId,
            passphraseBytes: bytes,
          );
      if (!ref.mounted) return;
      if (res['cancelled'] == true) {
        state = state.copyWith(busy: false);
      } else {
        final rawBytes = res['bytes'];
        final writtenBytes = rawBytes is num && rawBytes.isFinite && rawBytes >= 0
            ? rawBytes.toInt()
            : 0;
        state = state.copyWith(
          busy: false,
          statusMessage: '.cdsave スナップショットを書き出しました ($writtenBytes B)',
        );
      }
    } catch (e) {
      if (ref.mounted) state = state.copyWith(busy: false, errorMessage: 'スナップショット書出失敗: $e');
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Future<void> importSnapshot({String entryId = '', required String passphrase}) async {
    if (!ref.mounted || state.busy) return;
    if (passphrase.trim().isEmpty) {
      state = state.copyWith(errorMessage: 'パスフレーズを入力してください', clearStatus: true);
      return;
    }
    final bytes = utf8.encode(passphrase);
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      final res = await ref.read(cashDriveChannelProvider).importSnapshotSaf(
            entryId: entryId,
            passphraseBytes: bytes,
          );
      if (!ref.mounted) return;
      if (res['cancelled'] == true) {
        state = state.copyWith(busy: false);
      } else {
        await refreshRuntimeStates();
        if (!ref.mounted) return;
        final restoredId = res['entryId']?.toString().trim();
        final idLabel = (restoredId != null && restoredId.isNotEmpty)
            ? restoredId
            : (entryId.isNotEmpty ? entryId : 'unknown');
        final rawKeys = res['restoredKeys'];
        final keyCount = rawKeys is num && rawKeys.isFinite && rawKeys >= 0
            ? rawKeys.toInt()
            : 0;
        state = state.copyWith(
          busy: false,
          statusMessage:
              'isolatedProcess プレ検疫通過・復元完了 ($idLabel / $keyCount 件)',
        );
      }
    } catch (e) {
      if (ref.mounted) state = state.copyWith(busy: false, errorMessage: 'スナップショット復元拒否: $e');
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }
}

final cashDriveControllerProvider =
    NotifierProvider<CashDriveController, CashDriveState>(CashDriveController.new);
