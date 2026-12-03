import 'package:flutter/foundation.dart';

/// Search backend mode for MUSE Browser plugin inside Meta Muse Secure VM (Q7:B, Q8:A).
enum MuseSearchMode {
  auto('auto', '自動統合（推奨）', 'SearXNG + 内蔵マルチエンジン RRF + 任意 BYOK'),
  searxng('searxng', 'SearXNG 主体', 'ローカル SearXNG (127.0.0.1:18888, AGPL-3.0) のみ'),
  builtin('builtin', '内蔵ゼロ依存のみ', 'DuckDuckGo / Wikipedia / GitHub / arXiv / HN のみ'),
  byok('byok', 'BYOK API 優先', 'Brave / Google CSE / Kagi 環境変数キー優先');

  const MuseSearchMode(this.id, this.labelJa, this.descriptionJa);
  final String id;
  final String labelJa;
  final String descriptionJa;
}

/// Page retrieval tier policy for 2 vCPU / 8 GiB no-swap Muse Secure VM (Q9:A, Q10:A).
enum MuseBrowserMode {
  auto('auto', 'ハイブリッド自動（推奨）', '高速 HTTP 抽出 → SPA/動的ページのみ Chromium へ自動昇格'),
  httpOnly('http', 'HTTP 抽出優先', '最小 RAM・最小通信（2 vCPU / 8 GiB 節約優先）'),
  browser('browser', '常時 Chromium', '同梱 /opt/meta-chromium/chrome で毎ページ完全 JS 描画');

  const MuseBrowserMode(this.id, this.labelJa, this.descriptionJa);
  final String id;
  final String labelJa;
  final String descriptionJa;
}

/// Lossless cursor pagination slice size tuned to Muse context budgets (Q11:A).
enum MuseTokenBudget {
  compact('compact', '省トークン (4K)', 4000),
  standard('standard', '標準 (12K・推奨)', 12000),
  deep('deep', '詳細 (32K)', 32000);

  const MuseTokenBudget(this.id, this.labelJa, this.charLimit);
  final String id;
  final String labelJa;
  final int charLimit;
}

/// Immutable user-selected preset serialized into Muse VM `config.json`.
@immutable
class MusePluginPreset {
  const MusePluginPreset({
    this.searchMode = MuseSearchMode.auto,
    this.browserMode = MuseBrowserMode.auto,
    this.tokenBudget = MuseTokenBudget.standard,
    this.maxConcurrentTabs = 2,
    this.persistentProfile = true, // Q4:B default (isolated 0700 profile)
    this.installExternalStack = true, // Q7:B default (SearXNG + Playwright 1.65.2)
    this.redactQueriesInLogs = false, // Q12:A toggleable query redaction
    this.blockTrackersAndMedia = true,
  });

  final MuseSearchMode searchMode;
  final MuseBrowserMode browserMode;
  final MuseTokenBudget tokenBudget;
  final int maxConcurrentTabs;
  final bool persistentProfile;
  final bool installExternalStack;
  final bool redactQueriesInLogs;
  final bool blockTrackersAndMedia;

  MusePluginPreset copyWith({
    MuseSearchMode? searchMode,
    MuseBrowserMode? browserMode,
    MuseTokenBudget? tokenBudget,
    int? maxConcurrentTabs,
    bool? persistentProfile,
    bool? installExternalStack,
    bool? redactQueriesInLogs,
    bool? blockTrackersAndMedia,
  }) {
    final safeTabs = (maxConcurrentTabs ?? this.maxConcurrentTabs).clamp(1, 3);
    return MusePluginPreset(
      searchMode: searchMode ?? this.searchMode,
      browserMode: browserMode ?? this.browserMode,
      tokenBudget: tokenBudget ?? this.tokenBudget,
      maxConcurrentTabs: safeTabs,
      persistentProfile: persistentProfile ?? this.persistentProfile,
      installExternalStack: installExternalStack ?? this.installExternalStack,
      redactQueriesInLogs: redactQueriesInLogs ?? this.redactQueriesInLogs,
      blockTrackersAndMedia: blockTrackersAndMedia ?? this.blockTrackersAndMedia,
    );
  }

  /// Deterministic JSON map matching `muse_browser_plugin/config.py`.
  Map<String, Object> toConfigMap() {
    final tabs = maxConcurrentTabs.clamp(1, 3);
    return {
      'search_mode': searchMode.id,
      'browser_mode': browserMode.id,
      'default_budget': tokenBudget.id,
      'default_lang': 'ja-JP',
      'max_concurrent_tabs': tabs,
      'http_timeout_sec': 15,
      'browser_timeout_sec': 30,
      'max_response_bytes': 10 * 1024 * 1024,
      'max_cache_mb': 512,
      'min_available_ram_mb_for_browser': 1024,
      'idle_shutdown_sec': 180,
      'searxng_port': 18888,
      'searxng_auto_start': installExternalStack,
      'persistent_profile': persistentProfile,
      'redact_queries_in_logs': redactQueriesInLogs,
      'block_trackers_and_media': blockTrackersAndMedia,
      'circuit_breaker_threshold': 3,
      'circuit_breaker_cooldown_sec': 60,
      'max_redirects': 5,
    };
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is MusePluginPreset &&
          other.searchMode == searchMode &&
          other.browserMode == browserMode &&
          other.tokenBudget == tokenBudget &&
          other.maxConcurrentTabs.clamp(1, 3) == maxConcurrentTabs.clamp(1, 3) &&
          other.persistentProfile == persistentProfile &&
          other.installExternalStack == installExternalStack &&
          other.redactQueriesInLogs == redactQueriesInLogs &&
          other.blockTrackersAndMedia == blockTrackersAndMedia;

  @override
  int get hashCode => Object.hash(
        searchMode,
        browserMode,
        tokenBudget,
        maxConcurrentTabs.clamp(1, 3),
        persistentProfile,
        installExternalStack,
        redactQueriesInLogs,
        blockTrackersAndMedia,
      );
}
