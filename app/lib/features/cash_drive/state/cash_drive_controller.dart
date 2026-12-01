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

  @override
  CashDriveState build() {
    ref.onDispose(() {
      _eventSub?.cancel();
      _eventSub = null;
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
    final channel = ref.read(cashDriveChannelProvider);
    _eventSub?.cancel();
    _eventSub = channel.runtimeEvents().listen((_) {
      unawaited(refreshRuntimeStates());
    });
    try {
      await channel.enterCashDrive();
    } catch (_) {
      // Safe fallback in unit tests without platform channel handler
    }
    await refreshAll();
  }

  Future<void> leave() async {
    try {
      await ref.read(cashDriveChannelProvider).leaveCashDrive();
    } catch (_) {}
  }

  Future<void> refreshAll() async {
    state = state.copyWith(loading: true, clearError: true);
    final loader = ref.read(cashDriveManifestLoaderProvider);
    final channel = ref.read(cashDriveChannelProvider);

    final manifest = await loader.loadAndVerify();
    CashDriveEnvironment? env;
    Map<String, CashDriveEntryRuntimeState> rtStates = const {};
    String? err;

    try {
      env = await channel.probeEnvironment(
        expectedManifestSha256: kExpectedCashDriveManifestSha256,
        trustTier: _resolveTrustTier(),
      );
      rtStates = await channel.getRuntimeStates();
    } catch (e) {
      err = 'Cash Drive 環境プローブ失敗: $e';
    }

    state = state.copyWith(
      loading: false,
      env: env,
      manifestVerified: manifest.verified,
      manifestError: manifest.errorMessage,
      clearManifestError: manifest.verified,
      entries: manifest.entries,
      runtimeStates: rtStates,
      errorMessage: err,
    );
  }

  Future<void> refreshRuntimeStates() async {
    try {
      final rt = await ref.read(cashDriveChannelProvider).getRuntimeStates();
      state = state.copyWith(runtimeStates: rt);
    } catch (_) {}
  }

  void setSearchQuery(String query) {
    state = state.copyWith(searchQuery: query);
  }

  void selectCategory(CashDriveCategory? category) {
    state = state.copyWith(
      selectedCategory: category,
      clearCategory: category == null,
    );
  }

  void setQuarantinedOnly(bool value) {
    state = state.copyWith(quarantinedOnly: value);
  }

  Future<void> setPacingMode(String entryId, CashDriveFramePacingMode mode) async {
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await ref.read(cashDriveChannelProvider).setPacingMode(entryId, mode);
      await refreshRuntimeStates();
      state = state.copyWith(
        busy: false,
        statusMessage: '年代別ペース補正を ${mode.shortLabel} へ更新しました',
      );
    } catch (e) {
      state = state.copyWith(busy: false, errorMessage: 'ペース設定エラー: $e');
    }
  }

  Future<void> clearQuarantine(String entryId) async {
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await ref.read(cashDriveChannelProvider).clearQuarantine(entryId);
      await refreshRuntimeStates();
      state = state.copyWith(busy: false, statusMessage: 'セーフモードで自動隔離を解除しました');
    } catch (e) {
      state = state.copyWith(busy: false, errorMessage: '隔離解除エラー: $e');
    }
  }

  Future<void> wipeEntryData(String entryId) async {
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await ref.read(cashDriveChannelProvider).wipeEntryData(entryId);
      await refreshRuntimeStates();
      state = state.copyWith(busy: false, statusMessage: '作品データを暗号消去（ソルト更新＋削除）しました');
    } catch (e) {
      state = state.copyWith(busy: false, errorMessage: 'データ消去エラー: $e');
    }
  }

  Future<List<CashDriveFailureCapsule>> listFailureCapsules(String entryId) {
    return ref.read(cashDriveChannelProvider).listFailureCapsules(entryId);
  }

  Future<void> launchEntry(CashDriveEntry entry) async {
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await ref.read(cashDriveChannelProvider).launchEntry(
            entry: entry,
            expectedManifestSha256: kExpectedCashDriveManifestSha256,
            trustTier: _resolveTrustTier(),
          );
      state = state.copyWith(busy: false, statusMessage: '${entry.title} を :cash_drive で起動しました');
    } catch (e) {
      state = state.copyWith(busy: false, errorMessage: '起動ブロック: $e');
    }
  }

  Future<void> exportSnapshot(String entryId, String passphrase) async {
    final bytes = Uint8List.fromList(utf8.encode(passphrase));
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      final res = await ref.read(cashDriveChannelProvider).exportSnapshotSaf(
            entryId: entryId,
            passphraseBytes: bytes,
          );
      if (res['cancelled'] == true) {
        state = state.copyWith(busy: false);
      } else {
        state = state.copyWith(
          busy: false,
          statusMessage: '.cdsave スナップショットを書き出しました (${res['bytes'] ?? 0} B)',
        );
      }
    } catch (e) {
      state = state.copyWith(busy: false, errorMessage: 'スナップショット書出失敗: $e');
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Future<void> importSnapshot({String entryId = '', required String passphrase}) async {
    final bytes = Uint8List.fromList(utf8.encode(passphrase));
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      final res = await ref.read(cashDriveChannelProvider).importSnapshotSaf(
            entryId: entryId,
            passphraseBytes: bytes,
          );
      if (res['cancelled'] == true) {
        state = state.copyWith(busy: false);
      } else {
        await refreshRuntimeStates();
        state = state.copyWith(
          busy: false,
          statusMessage:
              'isolatedProcess プレ検疫通過・復元完了 (${res['entryId']} / ${res['restoredKeys']} 件)',
        );
      }
    } catch (e) {
      state = state.copyWith(busy: false, errorMessage: 'スナップショット復元拒否: $e');
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }
}

final cashDriveControllerProvider =
    NotifierProvider<CashDriveController, CashDriveState>(CashDriveController.new);
