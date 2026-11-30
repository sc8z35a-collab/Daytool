/// Names and sizes of DAYTOOL's security system, shared by the UI and the models.
///
/// Secua Z1 is the security system; TEPPEKI (テッペキ) is its 16-layer defense. Each
/// layer is run by the native SecurityEngine (Kotlin) and backed by real checks.
class SecuaZ1 {
  const SecuaZ1._();

  static const String systemName = 'Secua Z1';
  static const String defenseName = 'テッペキ';
  static const String defenseNameLatin = 'TEPPEKI';

  /// Layers of TEPPEKI (one audit step per layer).
  static const int layerCount = 16;

  /// Individual checks across the 16 layers (SecurityEngine.CHECKPOINT_COUNT).
  static const int checkpointCount = 43;

  /// Short label used on the hub and in the app info screen.
  static const String tagline = '$systemName · $defenseName $layerCount層';

  /// Layer names in order (L1..L16), for when no audit has run yet.
  static const List<String> layerNames = [
    '署名ピン',
    'パッケージ・配布元',
    'APK 構造',
    'デバッガ遮断',
    'フック・注入検知',
    'Root 検知',
    'OS・ブート保護',
    '端末ロック',
    '通信保護',
    'ハードウェア鍵',
    '改ざん封印',
    '画面・入力保護',
    '解析耐性',
    'ハードウェア証明',
    '端末バインド',
    '漏えい防止',
  ];
}
