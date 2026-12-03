import 'package:flutter/foundation.dart';

/// 4-tier Quality / Refresh-Rate settings for SimBench v1.0:
/// - 24 Hz: Highest quality (画質最優先)
/// - 30 Hz: 2nd highest quality (画質優先)
/// - 60 Hz: Frame-rate priority (フレームレート優先)
/// - 120 Hz: Max frame-rate priority (フレームレート最優先)
enum SimBenchQualityTier {
  cinemaUltra24(
    id: 'cinema_ultra_24',
    targetFps: 24,
    shortLabel: '24 Hz 最高画質',
    badgeLabel: '画質最優先',
    specSummary: '1.5× SSAA + 4× MSAA / 6段 Radiance Cascades / RGB分光 / 65,536粒子 / 8サブステップ',
    renderScale: 1.50,
    maxParticles: 65536,
    rcCascades: 6,
  ),
  studioHigh30(
    id: 'studio_high_30',
    targetFps: 30,
    shortLabel: '30 Hz 高画質',
    badgeLabel: '画質優先',
    specSummary: '1.0× + 4× MSAA / 5段 Radiance Cascades / スネル屈折 / 40,960粒子 / 6サブステップ',
    renderScale: 1.00,
    maxParticles: 40960,
    rcCascades: 5,
  ),
  balanced60(
    id: 'balanced_60',
    targetFps: 60,
    shortLabel: '60 Hz FPS優先',
    badgeLabel: 'FPS優先',
    specSummary: '0.85× / 4段 Radiance Cascades / 16,384粒子 / 4サブステップ / 滑らか編集',
    renderScale: 0.85,
    maxParticles: 16384,
    rcCascades: 4,
  ),
  fluid120(
    id: 'fluid_120',
    targetFps: 120,
    shortLabel: '120 Hz 最優先',
    badgeLabel: 'FPS最優先',
    specSummary: '0.75× / GI OFF (軽量SDF影) / 8,192粒子 / 2サブステップ / 低遅延480Hzタッチ',
    renderScale: 0.75,
    maxParticles: 8192,
    rcCascades: 0,
  );

  const SimBenchQualityTier({
    required this.id,
    required this.targetFps,
    required this.shortLabel,
    required this.badgeLabel,
    required this.specSummary,
    required this.renderScale,
    required this.maxParticles,
    required this.rcCascades,
  });

  final String id;
  final int targetFps;
  final String shortLabel;
  final String badgeLabel;
  final String specSummary;
  final double renderScale;
  final int maxParticles;
  final int rcCascades;

  static SimBenchQualityTier fromId(String? id) {
    for (final t in values) {
      if (t.id == id) return t;
    }
    return SimBenchQualityTier.balanced60;
  }
}

enum SimBenchCategory {
  all('all', 'すべて'),
  mechanics('mechanics', '機械・破壊'),
  fluid('fluid', '流体・相変化'),
  optics('optics', '光学・2D GI'),
  coupled('coupled', '連成 (案A)'),
  stem('stem', '定量STEM');

  const SimBenchCategory(this.id, this.labelJa);

  final String id;
  final String labelJa;
}

String _sbStr(Object? raw, [String fallback = '']) => raw is String ? raw : fallback;

bool _sbBool(Object? raw, [bool fallback = false]) => raw is bool ? raw : fallback;

int _sbNonNegInt(Object? raw, [int fallback = 0]) {
  if (raw is int) return raw < 0 ? fallback : raw;
  if (raw is double) {
    if (!raw.isFinite || raw < 0) return fallback;
    return raw.toInt();
  }
  return fallback;
}

double _sbFiniteDouble(Object? raw, double fallback) {
  if (raw is num) {
    final v = raw.toDouble();
    return v.isFinite ? v : fallback;
  }
  return fallback;
}

String _sbExportFormat(Object? raw, [String fallback = 'png']) {
  final v = raw is String ? raw.trim().toLowerCase() : '';
  return (v == 'png' || v == 'csv' || v == 'mp4') ? v : fallback;
}

@immutable
class SimBenchPreset {
  const SimBenchPreset({
    required this.id,
    required this.category,
    required this.titleJa,
    required this.subtitleJa,
    required this.defaultTier,
    required this.optoThermal,
    required this.modalAudio,
  });

  final String id;
  final String category;
  final String titleJa;
  final String subtitleJa;
  final SimBenchQualityTier defaultTier;
  final bool optoThermal;
  final bool modalAudio;

  factory SimBenchPreset.fromMap(Map<Object?, Object?> raw) {
    return SimBenchPreset(
      id: _sbStr(raw['id']).trim(),
      category: _sbStr(raw['category'], 'coupled'),
      titleJa: _sbStr(raw['titleJa']),
      subtitleJa: _sbStr(raw['subtitleJa']),
      defaultTier: SimBenchQualityTier.fromId(_sbStr(raw['defaultTierId'])),
      optoThermal: _sbBool(raw['optoThermal'], false),
      modalAudio: _sbBool(raw['modalAudio'], true),
    );
  }
}

/// Complete 30-preset fallback catalog mirroring Kotlin & C++20/Rust cores.
const List<SimBenchPreset> kSimBenchBuiltinPresets = [
  SimBenchPreset(id: 'mech_planetary_gears', category: 'mechanics', titleJa: '遊星歯車機構', subtitleJa: 'モータ駆動の噛み合い剛体ギア', defaultTier: SimBenchQualityTier.balanced60, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'mech_trebuchet_castle', category: 'mechanics', titleJa: '投石機と城壁破壊', subtitleJa: '破断インパルス付き石積みの破壊実験', defaultTier: SimBenchQualityTier.studioHigh30, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'mech_newtons_cradle', category: 'mechanics', titleJa: 'ニュートンのゆりかご', subtitleJa: '120 Hz 高反発弾性衝突とモーダル金属音', defaultTier: SimBenchQualityTier.fluid120, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'mech_suspension_bridge', category: 'mechanics', titleJa: '懸垂橋の荷重破断', subtitleJa: '可破断ジョイントの張力破壊テスト', defaultTier: SimBenchQualityTier.studioHigh30, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'mech_piston_engine', category: 'mechanics', titleJa: 'ピストン内燃機関', subtitleJa: '直動ピストン＋熱膨張連成クランク', defaultTier: SimBenchQualityTier.balanced60, optoThermal: true, modalAudio: true),
  SimBenchPreset(id: 'mech_rube_goldberg', category: 'mechanics', titleJa: '連鎖ピタゴラ装置', subtitleJa: '複数剛体・ジョイントの連鎖機構', defaultTier: SimBenchQualityTier.balanced60, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'fluid_dam_turbine', category: 'fluid', titleJa: 'ダム決壊と水車', subtitleJa: '大量流体と回転水車の双方向連成', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'fluid_density_layers', category: 'fluid', titleJa: '油・水・水銀の密度層', subtitleJa: '比重差による3相多層流体分離', defaultTier: SimBenchQualityTier.studioHigh30, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'fluid_lava_geyser', category: 'fluid', titleJa: '溶岩冷却と蒸気間欠泉', subtitleJa: '高温溶岩＋水接触による蒸気爆発と固化', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: true, modalAudio: true),
  SimBenchPreset(id: 'fluid_hydraulic_press', category: 'fluid', titleJa: 'パスカルの油圧プレス', subtitleJa: '密閉流体圧と剛体ピストン圧縮', defaultTier: SimBenchQualityTier.balanced60, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'fluid_tsunami_breakwater', category: 'fluid', titleJa: '津波防波堤試験', subtitleJa: '高エネルギー波浪と堤防荷重評価', defaultTier: SimBenchQualityTier.studioHigh30, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'fluid_viscosity_drop', category: 'fluid', titleJa: '高粘性液 vs 水の落下', subtitleJa: '粘性係数差の視覚・速度比較', defaultTier: SimBenchQualityTier.balanced60, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'opt_prism_dispersion', category: 'optics', titleJa: 'プリズム白色光分光', subtitleJa: 'コーシーRGB 3波長分光＋6段 Radiance Cascades', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: false, modalAudio: false),
  SimBenchPreset(id: 'opt_convex_lens_focus', category: 'optics', titleJa: '凸レンズ焦点と結像', subtitleJa: 'スネルの法則屈折と集光熱スポット', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: true, modalAudio: false),
  SimBenchPreset(id: 'opt_fiber_waveguide', category: 'optics', titleJa: '光ファイバー全反射', subtitleJa: '臨界角を超える全反射導波路', defaultTier: SimBenchQualityTier.studioHigh30, optoThermal: false, modalAudio: false),
  SimBenchPreset(id: 'opt_mirror_maze_gi', category: 'optics', titleJa: '鏡面迷路と 2D GI', subtitleJa: '多段反射レーザー＋間接照明 GI', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: false, modalAudio: false),
  SimBenchPreset(id: 'opt_underwater_caustics', category: 'optics', titleJa: '水中レンズ屈折と集光', subtitleJa: '水面・ガラス屈折によるコースティクス', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: true, modalAudio: true),
  SimBenchPreset(id: 'opt_neon_volumetric_cave', category: 'optics', titleJa: 'ネオン洞窟ボリューム光', subtitleJa: 'HDR ACES トーンマップ＋多色 GI 散乱', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: false, modalAudio: false),
  SimBenchPreset(id: 'cpl_solar_steam_turbine', category: 'coupled', titleJa: '案A：集光炉＋蒸気タービン', subtitleJa: 'レーザー集光→沸騰蒸気→タービン回転の閉ループ', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: true, modalAudio: true),
  SimBenchPreset(id: 'cpl_melting_ice_lens', category: 'coupled', titleJa: '案A：氷レンズの自己融解', subtitleJa: '光エネルギー吸収で氷レンズが融け焦点が変化', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: true, modalAudio: true),
  SimBenchPreset(id: 'cpl_steam_locomotive', category: 'coupled', titleJa: '蒸気ボイラーとピストン', subtitleJa: '熱源沸騰による蒸気圧シリンダ駆動', defaultTier: SimBenchQualityTier.studioHigh30, optoThermal: true, modalAudio: true),
  SimBenchPreset(id: 'cpl_fluid_jet_rocket', category: 'coupled', titleJa: '流体ジェット推進', subtitleJa: '高圧噴射反力と剛体推進ロケット', defaultTier: SimBenchQualityTier.balanced60, optoThermal: true, modalAudio: true),
  SimBenchPreset(id: 'cpl_glass_tank_shatter', category: 'coupled', titleJa: '破壊ガラス水槽と光屈折', subtitleJa: '水槽破壊・流出・レーザー屈折変化の同時発生', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: true, modalAudio: true),
  SimBenchPreset(id: 'cpl_volcano_chain', category: 'coupled', titleJa: '火山噴火と落石・溶岩連鎖', subtitleJa: '溶岩発光 GI＋落石モーダル音響＋熱伝導', defaultTier: SimBenchQualityTier.cinemaUltra24, optoThermal: true, modalAudio: true),
  SimBenchPreset(id: 'stem_friction_slope', category: 'stem', titleJa: '斜面摩擦とエネルギー保存', subtitleJa: '位置・運動エネルギー定量計測', defaultTier: SimBenchQualityTier.fluid120, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'stem_double_pendulum', category: 'stem', titleJa: '単振り子 vs 二重振り子カオス', subtitleJa: '初期値鋭敏性とエネルギー軌跡比較', defaultTier: SimBenchQualityTier.fluid120, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'stem_drag_trajectory', category: 'stem', titleJa: '空気抗力と放物運動', subtitleJa: '抗力あり／なし放物線の比較検証', defaultTier: SimBenchQualityTier.fluid120, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'stem_coupled_springs', category: 'stem', titleJa: '連成ばね共振', subtitleJa: 'ばね定数・減衰と固有振動数観察', defaultTier: SimBenchQualityTier.fluid120, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'stem_momentum_elastic', category: 'stem', titleJa: '運動量保存と反発係数', subtitleJa: '完全弾性衝突の運動量保存検証', defaultTier: SimBenchQualityTier.fluid120, optoThermal: false, modalAudio: true),
  SimBenchPreset(id: 'stem_thermal_conduction', category: 'stem', titleJa: '材質別熱伝導比較バー', subtitleJa: '光学加熱による熱拡散速度の比較', defaultTier: SimBenchQualityTier.balanced60, optoThermal: true, modalAudio: false),
];

@immutable
class SimBenchConfig {
  const SimBenchConfig({
    this.qualityTier = SimBenchQualityTier.balanced60,
    this.optoThermalEnabled = true,
    this.modalAudioEnabled = true,
    this.lockAuthoredPhysics = false,
    this.slowMotionScale = 1.0,
    this.lastPresetId = 'cpl_solar_steam_turbine',
    this.exportFormat = 'png',
    this.exportFps = 24,
  });

  final SimBenchQualityTier qualityTier;
  final bool optoThermalEnabled;
  final bool modalAudioEnabled;
  final bool lockAuthoredPhysics;
  final double slowMotionScale;
  final String lastPresetId;
  final String exportFormat;
  final int exportFps;

  factory SimBenchConfig.fromMap(Map<Object?, Object?> raw) {
    final safeScale = _sbFiniteDouble(raw['slowMotionScale'], 1.0).clamp(0.1, 2.0);
    final rawLastPreset = _sbStr(raw['lastPresetId']).trim();
    final safeFps = _sbNonNegInt(raw['exportFps'], 24);
    return SimBenchConfig(
      qualityTier: SimBenchQualityTier.fromId(_sbStr(raw['qualityTierId'])),
      optoThermalEnabled: _sbBool(raw['optoThermalEnabled'], true),
      modalAudioEnabled: _sbBool(raw['modalAudioEnabled'], true),
      lockAuthoredPhysics: _sbBool(raw['lockAuthoredPhysics'], false),
      slowMotionScale: safeScale,
      lastPresetId: rawLastPreset.isNotEmpty ? rawLastPreset : 'cpl_solar_steam_turbine',
      exportFormat: _sbExportFormat(raw['exportFormat'], 'png'),
      exportFps: safeFps == 0 ? 24 : safeFps.clamp(1, 120),
    );
  }

  SimBenchConfig copyWith({
    SimBenchQualityTier? qualityTier,
    bool? optoThermalEnabled,
    bool? modalAudioEnabled,
    bool? lockAuthoredPhysics,
    double? slowMotionScale,
    String? lastPresetId,
    String? exportFormat,
    int? exportFps,
  }) {
    final nextScale = slowMotionScale == null
        ? this.slowMotionScale
        : (slowMotionScale.isFinite ? slowMotionScale.clamp(0.1, 2.0) : this.slowMotionScale);
    final nextPreset = lastPresetId != null && lastPresetId.trim().isNotEmpty
        ? lastPresetId.trim()
        : this.lastPresetId;
    final nextFormat = exportFormat != null
        ? _sbExportFormat(exportFormat, this.exportFormat)
        : this.exportFormat;
    final nextFps = exportFps != null ? exportFps.clamp(1, 120) : this.exportFps;
    return SimBenchConfig(
      qualityTier: qualityTier ?? this.qualityTier,
      optoThermalEnabled: optoThermalEnabled ?? this.optoThermalEnabled,
      modalAudioEnabled: modalAudioEnabled ?? this.modalAudioEnabled,
      lockAuthoredPhysics: lockAuthoredPhysics ?? this.lockAuthoredPhysics,
      slowMotionScale: nextScale,
      lastPresetId: nextPreset,
      exportFormat: nextFormat,
      exportFps: nextFps,
    );
  }
}

@immutable
class SimBenchIsolationPosture {
  const SimBenchIsolationPosture({
    this.allGreen = false,
    this.mainWebViewDisabled = false,
    this.workerProcessIsolated = false,
    this.workerNotExported = false,
    this.quarantineIsolatedProcess = false,
    this.brokerNotExported = false,
    this.exportServiceNotExported = false,
    this.zeroDangerousPermissionsAdded = false,
  });

  final bool allGreen;
  final bool mainWebViewDisabled;
  final bool workerProcessIsolated;
  final bool workerNotExported;
  final bool quarantineIsolatedProcess;
  final bool brokerNotExported;
  final bool exportServiceNotExported;
  final bool zeroDangerousPermissionsAdded;

  factory SimBenchIsolationPosture.fromMap(Map<Object?, Object?> raw) {
    return SimBenchIsolationPosture(
      allGreen: _sbBool(raw['allGreen']),
      mainWebViewDisabled: _sbBool(raw['mainWebViewDisabled']),
      workerProcessIsolated: _sbBool(raw['workerProcessIsolated']),
      workerNotExported: _sbBool(raw['workerNotExported']),
      quarantineIsolatedProcess: _sbBool(raw['quarantineIsolatedProcess']),
      brokerNotExported: _sbBool(raw['brokerNotExported']),
      exportServiceNotExported: _sbBool(raw['exportServiceNotExported']),
      zeroDangerousPermissionsAdded: _sbBool(raw['zeroDangerousPermissionsAdded']),
    );
  }
}

@immutable
class SimBenchEnvironment {
  const SimBenchEnvironment({
    this.allowed = false,
    this.reasons = const [],
    this.sdkInt = 0,
    this.is64Bit = false,
    this.deviceSecure = false,
    this.offlineOnly = true,
    this.memoryCapMb = 512,
    this.presetCount = 30,
    this.isolation = const SimBenchIsolationPosture(),
    this.config = const SimBenchConfig(),
  });

  final bool allowed;
  final List<String> reasons;
  final int sdkInt;
  final bool is64Bit;
  final bool deviceSecure;
  final bool offlineOnly;
  final int memoryCapMb;
  final int presetCount;
  final SimBenchIsolationPosture isolation;
  final SimBenchConfig config;

  factory SimBenchEnvironment.fromMap(Map<Object?, Object?> raw) {
    final reasonsRaw = raw['reasons'] is List ? raw['reasons'] as List<Object?> : const <Object?>[];
    final isoRaw = raw['isolation'] is Map
        ? raw['isolation'] as Map<Object?, Object?>
        : const <Object?, Object?>{};
    final cfgRaw = raw['config'] is Map
        ? raw['config'] as Map<Object?, Object?>
        : const <Object?, Object?>{};
    return SimBenchEnvironment(
      allowed: _sbBool(raw['allowed']),
      reasons: reasonsRaw
          .where((e) => e != null)
          .map((e) => e.toString())
          .where((s) => s.isNotEmpty)
          .toList(growable: false),
      sdkInt: _sbNonNegInt(raw['sdkInt'], 0),
      is64Bit: _sbBool(raw['is64Bit']),
      deviceSecure: _sbBool(raw['deviceSecure']),
      offlineOnly: _sbBool(raw['offlineOnly'], true),
      memoryCapMb: _sbNonNegInt(raw['memoryCapMb'], 512),
      presetCount: _sbNonNegInt(raw['presetCount'], 30),
      isolation: SimBenchIsolationPosture.fromMap(isoRaw),
      config: SimBenchConfig.fromMap(cfgRaw),
    );
  }
}

@immutable
class SimBenchDiagEntry {
  const SimBenchDiagEntry({
    required this.timestampMs,
    required this.code,
    required this.detail,
  });

  final int timestampMs;
  final String code;
  final String detail;

  factory SimBenchDiagEntry.fromMap(Map<Object?, Object?> raw) {
    return SimBenchDiagEntry(
      timestampMs: _sbNonNegInt(raw['timestampMs'], 0),
      code: _sbStr(raw['code']),
      detail: _sbStr(raw['detail']),
    );
  }
}
