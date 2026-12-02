import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/platform/security_channel.dart';
import '../../../core/security/security_controller.dart';
import '../data/ss_mangan_channel.dart';
import '../data/ss_mangan_models.dart';

final ssManganChannelProvider = Provider<SsManganChannel>((ref) {
  return const SsManganChannel();
});

@immutable
class SsManganState {
  const SsManganState({
    this.loading = true,
    this.busy = false,
    this.env,
    this.diagnostics = const [],
    this.statusMessage,
    this.errorMessage,
  });

  final bool loading;
  final bool busy;
  final SsManganEnvironment? env;
  final List<SsManganDiagEntry> diagnostics;
  final String? statusMessage;
  final String? errorMessage;

  SsManganConfig get config => env?.config ?? const SsManganConfig();

  SsManganState copyWith({
    bool? loading,
    bool? busy,
    SsManganEnvironment? env,
    List<SsManganDiagEntry>? diagnostics,
    String? statusMessage,
    bool clearStatus = false,
    String? errorMessage,
    bool clearError = false,
  }) {
    return SsManganState(
      loading: loading ?? this.loading,
      busy: busy ?? this.busy,
      env: env ?? this.env,
      diagnostics: diagnostics ?? this.diagnostics,
      statusMessage: clearStatus ? null : (statusMessage ?? this.statusMessage),
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
    );
  }
}

class SsManganController extends Notifier<SsManganState> {
  StreamSubscription<Map<String, dynamic>>? _eventSub;

  @override
  SsManganState build() {
    ref.onDispose(() {
      _eventSub?.cancel();
      _eventSub = null;
    });
    Future.microtask(initialize);
    return const SsManganState();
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
    if (!ref.mounted) return;
    final channel = ref.read(ssManganChannelProvider);
    unawaited(_eventSub?.cancel());
    _eventSub = channel.stateEvents().listen(
      (_) {
        if (!ref.mounted) return;
        unawaited(refresh(silent: true));
      },
      onError: (_) {},
    );
    try {
      await channel.enterShell();
    } catch (_) {
      // Safe fallback in unit/widget tests without native plugin registration.
    }
    if (!ref.mounted) return;
    await refresh(silent: false);
  }

  Future<void> refresh({bool silent = false}) async {
    if (!ref.mounted) return;
    final channel = ref.read(ssManganChannelProvider);
    final trustTier = _resolveTrustTier();
    if (!silent) {
      state = state.copyWith(loading: true, clearError: true);
    }
    try {
      final env = await channel.probeEnvironment(trustTier: trustTier);
      if (!ref.mounted) return;
      final diags = await channel.getZeroPiiDiagnostics();
      if (!ref.mounted) return;
      state = state.copyWith(
        loading: false,
        env: env,
        diagnostics: diags,
      );
    } on PlatformException catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        loading: false,
        errorMessage: e.message ?? 'SS Mangan の状態確認に失敗しました',
      );
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        loading: false,
        errorMessage: 'SS Mangan の状態確認に失敗しました: $e',
      );
    }
  }

  Future<bool> saveConfig({
    required SsManganWebPreset webSearchPreset,
    required SsManganDohPreset dohResolver,
    String? braveApiKey,
    bool clearBraveApiKey = false,
    required String customSearxngUrl,
    required SsManganProxyType externalProxyType,
    required String externalProxyHost,
    required int externalProxyPort,
    required bool airlockDefaultEnabled,
    required bool fingerprintObserverEnabled,
    required String uBlacklistRules,
  }) async {
    if (!ref.mounted || state.busy) return false;
    if (!SsManganConfig.isValidCustomSearxngUrl(customSearxngUrl)) {
      state = state.copyWith(
        errorMessage: 'SearXNG URL はパブリック HTTPS URL のみ設定できます',
        clearStatus: true,
      );
      return false;
    }
    if (!SsManganConfig.isValidExternalProxy(
      externalProxyType,
      externalProxyHost,
      externalProxyPort,
    )) {
      state = state.copyWith(
        errorMessage: '外部プロキシのホスト名またはポート（1〜65535）が不正です',
        clearStatus: true,
      );
      return false;
    }

    final channel = ref.read(ssManganChannelProvider);
    final trustTier = _resolveTrustTier();
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await channel.saveConfig(
        webSearchPreset: webSearchPreset,
        dohResolver: dohResolver,
        braveApiKey: braveApiKey,
        clearBraveApiKey: clearBraveApiKey,
        customSearxngUrl: customSearxngUrl,
        externalProxyType: externalProxyType,
        externalProxyHost: externalProxyHost,
        externalProxyPort: externalProxyPort,
        airlockDefaultEnabled: airlockDefaultEnabled,
        fingerprintObserverEnabled: fingerprintObserverEnabled,
        uBlacklistRules: uBlacklistRules,
      );
      if (!ref.mounted) return false;
      final env = await channel.probeEnvironment(trustTier: trustTier);
      if (!ref.mounted) return false;
      final diags = await channel.getZeroPiiDiagnostics();
      if (!ref.mounted) return false;
      state = state.copyWith(
        busy: false,
        env: env,
        diagnostics: diags,
        statusMessage: '設定を暗号化保存しました（検索履歴・閲覧履歴は一切保存されません）',
      );
      return true;
    } on PlatformException catch (e) {
      if (!ref.mounted) return false;
      state = state.copyWith(
        busy: false,
        errorMessage: e.message ?? '設定の保存に失敗しました',
      );
      return false;
    } catch (e) {
      if (!ref.mounted) return false;
      state = state.copyWith(
        busy: false,
        errorMessage: '設定の保存に失敗しました: $e',
      );
      return false;
    }
  }

  Future<void> launchSession() async {
    if (!ref.mounted || state.busy) return;
    final channel = ref.read(ssManganChannelProvider);
    final trustTier = _resolveTrustTier();
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await channel.launchSession(trustTier: trustTier);
      if (!ref.mounted) return;
      final diags = await channel.getZeroPiiDiagnostics();
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        diagnostics: diags,
        statusMessage: '隔離セッション（:ss_mangan）を起動しました',
      );
    } on PlatformException catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        errorMessage: e.message ?? '隔離セッションの起動が中断されました',
      );
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        errorMessage: '隔離セッションの起動に失敗しました: $e',
      );
    }
  }

  Future<void> wipeAllData() async {
    if (!ref.mounted || state.busy) return;
    final channel = ref.read(ssManganChannelProvider);
    final trustTier = _resolveTrustTier();
    state = state.copyWith(busy: true, clearError: true, clearStatus: true);
    try {
      await channel.wipeAllData();
      if (!ref.mounted) return;
      final env = await channel.probeEnvironment(trustTier: trustTier);
      if (!ref.mounted) return;
      final diags = await channel.getZeroPiiDiagnostics();
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        env: env,
        diagnostics: diags,
        statusMessage: 'SS Mangan の設定鍵・BYOKキー・WebView 残留ディレクトリを完全消去しました',
      );
    } on PlatformException catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        errorMessage: e.message ?? '完全消去に失敗しました',
      );
    } catch (e) {
      if (!ref.mounted) return;
      state = state.copyWith(
        busy: false,
        errorMessage: '完全消去に失敗しました: $e',
      );
    }
  }

  void clearMessages() {
    if (!ref.mounted) return;
    state = state.copyWith(clearError: true, clearStatus: true);
  }
}

final ssManganControllerProvider =
    NotifierProvider<SsManganController, SsManganState>(SsManganController.new);
