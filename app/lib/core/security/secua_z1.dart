/// Names, domains, trust tiers, and sizes of DAYTOOL's security system, shared by the UI and models.
///
/// Secua Z2 is DAYTOOL's security system; TEPPEKI (テッペキ) is its 24-layer defense organized
/// across 6 security domains (64 real native/client/server checks).
///
/// The class name [SecuaZ1] is preserved for import compatibility alongside the [SecuaZ2] alias.
typedef SecuaZ2 = SecuaZ1;

/// Secua Z2 trust tier (L24) capturing distribution, attestation, and runtime integrity posture.
enum SecurityTrustTier {
  tierA(
    'tier_a',
    'Tier-A (Play 正規)',
    'Google Play 配信 + 署名一致 + ランタイム正常',
  ),
  tierB(
    'tier_b',
    'Tier-B (公式直接配布)',
    '公式署名ピン一致の直接配布 APK + ランタイム正常',
  ),
  tierC(
    'tier_c',
    'Tier-C (オフライン/検証モード)',
    'オフラインまたは一部警告を含む制限運用',
  ),
  tierD(
    'tier_d',
    'Tier-D (縮退/遮断)',
    '重大異常・改ざんまたはチャネル失敗による保護遮断状態',
  );

  const SecurityTrustTier(this.id, this.shortLabelJa, this.descriptionJa);

  final String id;
  final String shortLabelJa;
  final String descriptionJa;

  /// Fail-Close: unknown or missing trust tier identifiers default to [tierD].
  static SecurityTrustTier fromId(String? id) => SecurityTrustTier.values
      .firstWhere((e) => e.id == id, orElse: () => SecurityTrustTier.tierD);
}

class SecuaZ1 {
  const SecuaZ1._();

  static const String systemName = 'Secua Z2';
  static const String defenseName = 'テッペキ';
  static const String defenseNameLatin = 'TEPPEKI';

  /// Layers of TEPPEKI-24 (one audit step per layer: 6 domains × 4 layers).
  static const int layerCount = 24;

  /// Security domains grouping the 24 layers (4 layers per domain).
  static const int domainCount = 6;
  static const int layersPerDomain = 4;

  /// Individual real checks across the 24 layers (SecurityEngine.CHECKPOINT_COUNT).
  static const int checkpointCount = 64;

  /// Short label used on the hub and in the app info screen.
  static const String tagline = '$systemName · $defenseName $layerCount層';

  /// Domain headers in order (D1..D6, each covering 4 consecutive layers).
  static const List<String> domainNames = [
    'D1 サプライチェーン・配布完全性',
    'D2 ランタイム改ざん・OS・HW 証明',
    'D3 HW 信頼起点・暗号・保存データ保護',
    'D4 プロセス隔離・入出力・画面保護',
    'D5 認証・DPoP・通信・API 境界',
    'D6 能動制御・改ざん不可監査・総合ゲート',
  ];

  /// Layer names in order (L1..L24), matching SecurityEngine.kt exactly.
  static const List<String> layerNames = [
    // D1 (L1-L4)
    'ビルド来歴・サプライチェーン',
    '署名ピン・配布元検証',
    '全バイナリ・.so 完全性',
    '解析耐性・非ダンプ化',
    // D2 (L5-L8)
    '直接 Syscall デバッガ遮断',
    'メモリ・フック注入検知',
    '現代型 Root・OS 保護',
    'ハードウェア鍵構成証明',
    // D3 (L9-L12)
    'ハードウェア信頼起点',
    '保存データ暗号・封印',
    '耐量子ハイブリッド暗号基盤',
    '端末ロック・認証保護',
    // D4 (L13-L16)
    'メディア処理プロセス隔離',
    'ストレージ境界・入出力検証',
    'プラグイン資産ルート検証',
    '画面・入力・漏えい保護',
    // D5 (L17-L20)
    'DPoP・端末バインド',
    'サーバ証明・Play Integrity',
    '通信暗号・ピン・リプレイ防御',
    'バックエンド API 防御境界',
    // D6 (L21-L24)
    'ネイティブ強制ゲート・即時遮断',
    '改ざん不可監査・機密非出力',
    'ゼロ知識・バックアップ除外',
    '信頼ティア・総合検証ゲート',
  ];
}
