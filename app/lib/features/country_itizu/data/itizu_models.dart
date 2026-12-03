import 'dart:convert';
import 'dart:math' as math;

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter/services.dart' show rootBundle;

import 'itizu_spot_pin.dart';

/// All 7 meanings woven into the name "Country Itizu", shown from the top-right `...` menu.
class ItizuNameMeaning {
  const ItizuNameMeaning({
    required this.index,
    required this.keyword,
    required this.reading,
    required this.description,
  });

  final int index;
  final String keyword;
  final String reading;
  final String description;
}

const List<ItizuNameMeaning> kCountryItizuNameMeanings = [
  ItizuNameMeaning(
    index: 1,
    keyword: 'Country',
    reading: '田舎',
    description: '都会の喧騒を離れ、愛知県に広がる山間・農村・半島の「田舎」を自転車で巡る旅。',
  ),
  ItizuNameMeaning(
    index: 2,
    keyword: 'Count',
    reading: 'カウントする',
    description: '半径300mへ到達した場所を1つずつ確実に刻み、自分の足跡を数え積み上げる。',
  ),
  ItizuNameMeaning(
    index: 3,
    keyword: 'Aichi（Iti）',
    reading: '愛知',
    description: '奥三河から渥美半島・知多半島・尾張周縁まで、舞台となる「愛知」そのもの。',
  ),
  ItizuNameMeaning(
    index: 4,
    keyword: '愛知の地図',
    reading: 'Aichi + Tizu',
    description: '愛知の田舎を1地点ずつ線で結び、走った軌跡で描き出す愛知の地図。',
  ),
  ItizuNameMeaning(
    index: 5,
    keyword: 'I TIZU',
    reading: '私の地図',
    description: '他人の観光ルートではなく、自分だけの到達記録で完成させる「私の地図」。',
  ),
  ItizuNameMeaning(
    index: 6,
    keyword: "aichi's",
    reading: '愛知たち',
    description: '渓谷・高原・漁港・棚田・干拓地――表情の異なる多彩な「愛知たち」との出会い。',
  ),
  ItizuNameMeaning(
    index: 7,
    keyword: '一途（ITIZU）',
    reading: 'いちず',
    description: '日本全国へ広げず、愛知だけをコースに選び続ける揺るがない「一途さ」と、決まった1地点へやり直しなしで向かう覚悟。',
  ),
];

/// Japanese labels for each rural Aichi area group.
const Map<String, String> kItizuAreaGroupLabels = {
  'okumikawa': '奥三河（設楽・東栄・豊根・新城）',
  'toyota_mountain': '豊田山間（稲武・足助・旭・小原・下山）',
  'okazaki_nukata': '岡崎山間・幸田（額田エリア）',
  'nishio_gamagori': '西尾・蒲郡・豊川周縁',
  'atsumi_toyohashi': '渥美半島・豊橋沿岸山間',
  'chita_south': '知多半島南部',
  'owari_rural': '尾張北部・東部・西部農村',
};

/// Compile-time Ed25519 public key pin for official Aichi offline packs
/// (injectable via `--dart-define=ITIZU_PACK_ED25519_PUBKEY_HEX=...`; private key is never in git).
const String kItizuPackEd25519PubKeyHex = String.fromEnvironment(
  'ITIZU_PACK_ED25519_PUBKEY_HEX',
  defaultValue: '0000000000000000000000000000000000000000000000000000000000000000',
);

const String kItizuGenesisHashSha512 =
    '0000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000';

const int _kItizuMaxDateTimeMs = 8640000000000000;
final RegExp _kItizuHex64Re = RegExp(r'^[0-9a-fA-F]{64}$');
final RegExp _kItizuXmlInvalidCtrlRe = RegExp(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]');

String _itizuStr(Object? raw, [String fallback = '']) =>
    raw is String ? raw : fallback;

bool _itizuBool(Object? raw, [bool fallback = false]) =>
    raw is bool ? raw : fallback;

int _itizuInt(Object? raw, [int fallback = 0]) {
  if (raw is! num || !raw.isFinite) return fallback;
  return raw.toInt();
}

int _itizuNonNegInt(Object? raw, [int fallback = 0]) {
  if (raw is! num || !raw.isFinite) return fallback;
  final v = raw.toInt();
  return v < 0 ? 0 : v;
}

double _itizuDouble(Object? raw, [double fallback = 0.0]) {
  if (raw is! num) return fallback;
  final d = raw.toDouble();
  return d.isFinite ? d : fallback;
}

double _itizuNonNegDouble(Object? raw, [double fallback = 0.0]) {
  final d = _itizuDouble(raw, fallback);
  return d < 0.0 ? 0.0 : d;
}

DateTime _itizuSafeUtcFromMs(int ms) {
  final clamped = ms.clamp(-_kItizuMaxDateTimeMs, _kItizuMaxDateTimeMs);
  return DateTime.fromMillisecondsSinceEpoch(clamped, isUtc: true);
}

class ItizuSpot {
  const ItizuSpot({
    required this.id,
    required this.name,
    required this.municipality,
    required this.areaGroup,
    required this.lat,
    required this.lon,
    required this.elevationM,
    required this.surfaceHint,
    required this.note,
    required this.horizonProfileDeg,
  });

  final String id;
  final String name;
  final String municipality;
  final String areaGroup;
  final double lat;
  final double lon;
  final double elevationM;
  final String surfaceHint;
  final String note;
  final List<double> horizonProfileDeg;

  factory ItizuSpot.fromJson(Map<String, dynamic> j) {
    final id = _itizuStr(j['id']).trim();
    final name = _itizuStr(j['name']).trim();
    final municipality = _itizuStr(j['municipality']).trim();
    final areaGroup = _itizuStr(j['areaGroup']).trim();
    final rawLat = j['lat'];
    final rawLon = j['lon'];
    if (id.isEmpty ||
        name.isEmpty ||
        rawLat is! num ||
        rawLon is! num ||
        !rawLat.isFinite ||
        !rawLon.isFinite) {
      throw const ItizuSpotCatalogIntegrityException('スポット項目に必須フィールド欠落または不正座標があります');
    }
    final lat = rawLat.toDouble();
    final lon = rawLon.toDouble();
    if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) {
      throw const ItizuSpotCatalogIntegrityException('スポット座標が緯度・経度範囲外です');
    }
    final rawHList = j['horizonProfileDeg'];
    final List<double> horizon;
    if (rawHList is List && rawHList.length == 36) {
      horizon = rawHList
          .map((e) => _itizuDouble(e, 10.0).clamp(0.0, 89.0))
          .toList(growable: false);
    } else {
      horizon = List<double>.filled(36, 10.0);
    }
    return ItizuSpot(
      id: id,
      name: name,
      municipality: municipality,
      areaGroup: areaGroup,
      lat: lat,
      lon: lon,
      elevationM: _itizuDouble(j['elevationM'], 0.0),
      surfaceHint: _itizuStr(j['surfaceHint'], 'paved'),
      note: _itizuStr(j['note']),
      horizonProfileDeg: horizon,
    );
  }
}

class ItizuSpotCatalogIntegrityException implements Exception {
  const ItizuSpotCatalogIntegrityException(this.message);
  final String message;

  @override
  String toString() => 'ItizuSpotCatalogIntegrityException: $message';
}

class ItizuSpotCatalog {
  const ItizuSpotCatalog({
    required this.datasetVersion,
    required this.sha256Hex,
    required this.spots,
  });

  final String datasetVersion;
  final String sha256Hex;
  final List<ItizuSpot> spots;

  ItizuSpot? byId(String id) {
    for (final s in spots) {
      if (s.id == id) return s;
    }
    return null;
  }

  /// Secua Z2 / TEPPEKI L15 Fail-Close verification against compile-time SHA-256 root pin.
  static Future<ItizuSpotCatalog> loadVerifiedAsset({
    String assetPath = 'assets/itizu/aichi_spots_v1.json',
  }) async {
    final byteData = await rootBundle.load(assetPath);
    final bytes = byteData.buffer.asUint8List(
      byteData.offsetInBytes,
      byteData.lengthInBytes,
    );
    return parseAndVerifyBytes(bytes);
  }

  static ItizuSpotCatalog parseAndVerifyBytes(
    List<int> bytes, {
    bool enforcePin = true,
  }) {
    final digest = crypto.sha256.convert(bytes).toString().toLowerCase();
    final expectedPin = kExpectedItizuSpotDbSha256.trim().toLowerCase();
    if (enforcePin && (!_kItizuHex64Re.hasMatch(expectedPin) || digest != expectedPin)) {
      throw ItizuSpotCatalogIntegrityException(
        'スポットDB整合性検証エラー（期待ハッシュ不一致: $digest）',
      );
    }
    final Object? decoded;
    try {
      decoded = jsonDecode(utf8.decode(bytes));
    } catch (_) {
      throw const ItizuSpotCatalogIntegrityException('スポットDB JSON 解析エラー');
    }
    if (decoded is! Map<String, dynamic>) {
      throw const ItizuSpotCatalogIntegrityException('スポットDB ルートJSON形式不正');
    }
    final rawSpots = decoded['spots'];
    if (rawSpots is! List) {
      throw const ItizuSpotCatalogIntegrityException('スポット配列が欠落しています');
    }
    final spots = <ItizuSpot>[];
    final seenIds = <String>{};
    for (final item in rawSpots) {
      if (item is! Map) {
        if (enforcePin) {
          throw const ItizuSpotCatalogIntegrityException('スポット配列に不正な非オブジェクト要素が含まれています');
        }
        continue;
      }
      final map = <String, dynamic>{};
      item.forEach((k, v) {
        if (k != null) map[k.toString()] = v;
      });
      final spot = ItizuSpot.fromJson(map);
      if (!seenIds.add(spot.id)) {
        throw ItizuSpotCatalogIntegrityException('重複スポットIDを検知しました: ${spot.id}');
      }
      spots.add(spot);
    }
    if (enforcePin && spots.length != kExpectedItizuSpotCount) {
      throw ItizuSpotCatalogIntegrityException(
        'スポット件数不一致（${spots.length} != $kExpectedItizuSpotCount）',
      );
    }
    final datasetVer = _itizuStr(decoded['datasetVersion']).trim();
    return ItizuSpotCatalog(
      datasetVersion: datasetVer.isEmpty ? kExpectedItizuSpotDatasetVersion : datasetVer,
      sha256Hex: digest,
      spots: List<ItizuSpot>.unmodifiable(spots),
    );
  }
}

class ItizuInstalledPack {
  const ItizuInstalledPack({
    required this.packId,
    required this.packVersion,
    required this.osmSnapshotDate,
    required this.attribution,
    required this.pmtilesPath,
    required this.hasGraph,
    required this.hasHorizonTable,
    required this.totalBytes,
  });

  final String packId;
  final String packVersion;
  final String osmSnapshotDate;
  final String attribution;
  final String? pmtilesPath;
  final bool hasGraph;
  final bool hasHorizonTable;
  final int totalBytes;

  factory ItizuInstalledPack.fromMap(Map<String, dynamic> m) {
    final pmtiles = _itizuStr(m['pmtilesPath']).trim();
    final packId = _itizuStr(m['packId']).trim();
    final attr = _itizuStr(m['attribution']).trim();
    return ItizuInstalledPack(
      packId: packId.isEmpty ? 'aichi_offline_pack' : packId,
      packVersion: _itizuStr(m['packVersion']),
      osmSnapshotDate: _itizuStr(m['osmSnapshotDate']),
      attribution: attr.isEmpty ? '© OpenStreetMap contributors' : attr,
      pmtilesPath: pmtiles.isEmpty ? null : pmtiles,
      hasGraph: _itizuBool(m['hasGraph']),
      hasHorizonTable: _itizuBool(m['hasHorizonTable']),
      totalBytes: _itizuNonNegInt(m['totalBytes']),
    );
  }
}

class ItizuEnvironment {
  const ItizuEnvironment({
    this.apiLevel = 36,
    this.is64Bit = true,
    this.manufacturer = '',
    this.model = '',
    this.isXiaomiHyperOs = false,
    this.hasFineLocation = false,
    this.gpsProviderEnabled = true,
    this.hasBarometer = false,
    this.hasGnssMeasurements = true,
    this.isOfflineNetwork = false,
    this.isIgnoringBatteryOptimizations = false,
    this.locationPowerSaverMode = -1,
    this.thermalStatus = 0,
    this.thermalHeadroom = 0.0,
    this.keystoreProtection = 'AndroidKeyStore',
    this.publicKeySpkiBase64 = '',
    this.gnssHardwareModel = '',
    this.installedPack,
  });

  final int apiLevel;
  final bool is64Bit;
  final String manufacturer;
  final String model;
  final bool isXiaomiHyperOs;
  final bool hasFineLocation;
  final bool gpsProviderEnabled;
  final bool hasBarometer;
  final bool hasGnssMeasurements;
  final bool isOfflineNetwork;
  final bool isIgnoringBatteryOptimizations;
  final int locationPowerSaverMode;
  final int thermalStatus;
  final double thermalHeadroom;
  final String keystoreProtection;
  final String publicKeySpkiBase64;
  final String gnssHardwareModel;
  final ItizuInstalledPack? installedPack;

  factory ItizuEnvironment.fromMap(Map<String, dynamic> m) {
    final rawPack = m['installedPack'];
    ItizuInstalledPack? pack;
    if (rawPack is Map) {
      final packMap = <String, dynamic>{};
      rawPack.forEach((k, v) {
        if (k != null) packMap[k.toString()] = v;
      });
      pack = ItizuInstalledPack.fromMap(packMap);
    }
    final ks = _itizuStr(m['keystoreProtection']).trim();
    return ItizuEnvironment(
      apiLevel: _itizuNonNegInt(m['apiLevel'], 36),
      is64Bit: _itizuBool(m['is64Bit'], true),
      manufacturer: _itizuStr(m['manufacturer']),
      model: _itizuStr(m['model']),
      isXiaomiHyperOs: _itizuBool(m['isXiaomiHyperOs']),
      hasFineLocation: _itizuBool(m['hasFineLocation']),
      gpsProviderEnabled: _itizuBool(m['gpsProviderEnabled']),
      hasBarometer: _itizuBool(m['hasBarometer']),
      hasGnssMeasurements: _itizuBool(m['hasGnssMeasurements']),
      isOfflineNetwork: _itizuBool(m['isOfflineNetwork']),
      isIgnoringBatteryOptimizations: _itizuBool(m['isIgnoringBatteryOptimizations']),
      locationPowerSaverMode: _itizuInt(m['locationPowerSaverMode'], -1),
      thermalStatus: _itizuNonNegInt(m['thermalStatus']),
      thermalHeadroom: _itizuNonNegDouble(m['thermalHeadroom']),
      keystoreProtection: ks.isEmpty ? 'AndroidKeyStore' : ks,
      publicKeySpkiBase64: _itizuStr(m['publicKeySpkiBase64']),
      gnssHardwareModel: _itizuStr(m['gnssHardwareModel']),
      installedPack: pack,
    );
  }
}

class ItizuSatellitePoint {
  const ItizuSatellitePoint({
    required this.constellation,
    required this.svid,
    required this.azimuthDeg,
    required this.elevationDeg,
    required this.cn0DbHz,
    required this.isL5,
    required this.usedInFix,
    required this.adrValid,
  });

  final int constellation;
  final int svid;
  final double azimuthDeg;
  final double elevationDeg;
  final double cn0DbHz;
  final bool isL5;
  final bool usedInFix;
  final bool adrValid;

  bool get isQzss => constellation == 4;

  static double _round1(double v) =>
      v.isFinite ? double.parse(v.toStringAsFixed(1)) : 0.0;

  Map<String, dynamic> toJson() => {
        'c': constellation,
        's': svid,
        'az': _round1(azimuthDeg),
        'el': _round1(elevationDeg),
        'cn0': _round1(cn0DbHz),
        'l5': isL5,
        'u': usedInFix,
        'adr': adrValid,
      };

  factory ItizuSatellitePoint.fromMap(Map<String, dynamic> m) {
    final az = _itizuDouble(m['az'] ?? m['azimuthDeg'], 0.0);
    final el = _itizuDouble(m['el'] ?? m['elevationDeg'], 0.0).clamp(0.0, 90.0);
    final cn0 = _itizuNonNegDouble(m['cn0'] ?? m['cn0DbHz'], 0.0);
    return ItizuSatellitePoint(
      constellation: _itizuNonNegInt(m['constellation'] ?? m['c'], 1),
      svid: _itizuNonNegInt(m['svid'] ?? m['s'], 0),
      azimuthDeg: az,
      elevationDeg: el,
      cn0DbHz: cn0,
      isL5: _itizuBool(m['l5'] ?? m['hasL5'] ?? m['isL5']),
      usedInFix: _itizuBool(m['used'] ?? m['u'] ?? m['usedInFix']),
      adrValid: _itizuBool(m['adr'] ?? m['adrValid']),
    );
  }
}

class ItizuGnssSnapshot {
  const ItizuGnssSnapshot({
    this.accepted = false,
    this.rejectionReason = 'NONE',
    this.unlocked = false,
    this.consecutiveInsideCount = 0,
    this.geodesicDistanceM = 0.0,
    this.weightedAccuracyM = 999.0,
    this.rawLat = 0.0,
    this.rawLon = 0.0,
    this.displayLat = 0.0,
    this.displayLon = 0.0,
    this.isOffRoute = false,
    this.isDeadReckoning = false,
    this.isOfflineGnss = true,
    this.speedKmh = 0.0,
    this.maxSpeedKmh = 0.0,
    this.cumulativeDistanceM = 0.0,
    this.elevationM = 0.0,
    this.elevationGainM = 0.0,
    this.elevationMode = 'DEM_GNSS',
    this.altitudeAnomaly = false,
    this.satellitesUsed = 0,
    this.l5LockCount = 0,
    this.qzssLockCount = 0,
    this.nlosRejectedCount = 0,
    this.meanBasebandCn0DbHz = 0.0,
    this.spoofCheckScore = 1.0,
    this.adaptiveTier = 'CRUISING_1HZ',
    this.fullTrackingActive = false,
    this.thermalStatus = 0,
    this.thermalHeadroom = 0.0,
    this.thermalThrottled = false,
    this.thermalSevere = false,
    this.stallRecoveries = 0,
    this.stallRecovering = false,
    this.skyplot = const <ItizuSatellitePoint>[],
    this.utcTimeMs = 0,
    this.elapsedMs = 0,
  });

  final bool accepted;
  final String rejectionReason;
  final bool unlocked;
  final int consecutiveInsideCount;
  final double geodesicDistanceM;
  final double weightedAccuracyM;
  final double rawLat;
  final double rawLon;
  final double displayLat;
  final double displayLon;
  final bool isOffRoute;
  final bool isDeadReckoning;
  final bool isOfflineGnss;
  final double speedKmh;
  final double maxSpeedKmh;
  final double cumulativeDistanceM;
  final double elevationM;
  final double elevationGainM;
  final String elevationMode;
  final bool altitudeAnomaly;
  final int satellitesUsed;
  final int l5LockCount;
  final int qzssLockCount;
  final int nlosRejectedCount;
  final double meanBasebandCn0DbHz;
  final double spoofCheckScore;
  final String adaptiveTier;
  final bool fullTrackingActive;
  final int thermalStatus;
  final double thermalHeadroom;
  final bool thermalThrottled;
  final bool thermalSevere;
  final int stallRecoveries;
  final bool stallRecovering;
  final List<ItizuSatellitePoint> skyplot;
  final int utcTimeMs;
  final int elapsedMs;

  ItizuGnssSnapshot copyWith({
    bool? accepted,
    String? rejectionReason,
    bool? unlocked,
    int? consecutiveInsideCount,
    double? geodesicDistanceM,
    double? weightedAccuracyM,
    double? rawLat,
    double? rawLon,
    double? displayLat,
    double? displayLon,
    bool? isOffRoute,
    bool? isDeadReckoning,
    bool? isOfflineGnss,
    double? speedKmh,
    double? maxSpeedKmh,
    double? cumulativeDistanceM,
    double? elevationM,
    double? elevationGainM,
    String? elevationMode,
    bool? altitudeAnomaly,
    int? satellitesUsed,
    int? l5LockCount,
    int? qzssLockCount,
    int? nlosRejectedCount,
    double? meanBasebandCn0DbHz,
    double? spoofCheckScore,
    String? adaptiveTier,
    bool? fullTrackingActive,
    int? thermalStatus,
    double? thermalHeadroom,
    bool? thermalThrottled,
    bool? thermalSevere,
    int? stallRecoveries,
    bool? stallRecovering,
    List<ItizuSatellitePoint>? skyplot,
    int? utcTimeMs,
    int? elapsedMs,
  }) {
    return ItizuGnssSnapshot(
      accepted: accepted ?? this.accepted,
      rejectionReason: rejectionReason ?? this.rejectionReason,
      unlocked: unlocked ?? this.unlocked,
      consecutiveInsideCount: consecutiveInsideCount ?? this.consecutiveInsideCount,
      geodesicDistanceM: geodesicDistanceM ?? this.geodesicDistanceM,
      weightedAccuracyM: weightedAccuracyM ?? this.weightedAccuracyM,
      rawLat: rawLat ?? this.rawLat,
      rawLon: rawLon ?? this.rawLon,
      displayLat: displayLat ?? this.displayLat,
      displayLon: displayLon ?? this.displayLon,
      isOffRoute: isOffRoute ?? this.isOffRoute,
      isDeadReckoning: isDeadReckoning ?? this.isDeadReckoning,
      isOfflineGnss: isOfflineGnss ?? this.isOfflineGnss,
      speedKmh: speedKmh ?? this.speedKmh,
      maxSpeedKmh: maxSpeedKmh ?? this.maxSpeedKmh,
      cumulativeDistanceM: cumulativeDistanceM ?? this.cumulativeDistanceM,
      elevationM: elevationM ?? this.elevationM,
      elevationGainM: elevationGainM ?? this.elevationGainM,
      elevationMode: elevationMode ?? this.elevationMode,
      altitudeAnomaly: altitudeAnomaly ?? this.altitudeAnomaly,
      satellitesUsed: satellitesUsed ?? this.satellitesUsed,
      l5LockCount: l5LockCount ?? this.l5LockCount,
      qzssLockCount: qzssLockCount ?? this.qzssLockCount,
      nlosRejectedCount: nlosRejectedCount ?? this.nlosRejectedCount,
      meanBasebandCn0DbHz: meanBasebandCn0DbHz ?? this.meanBasebandCn0DbHz,
      spoofCheckScore: spoofCheckScore ?? this.spoofCheckScore,
      adaptiveTier: adaptiveTier ?? this.adaptiveTier,
      fullTrackingActive: fullTrackingActive ?? this.fullTrackingActive,
      thermalStatus: thermalStatus ?? this.thermalStatus,
      thermalHeadroom: thermalHeadroom ?? this.thermalHeadroom,
      thermalThrottled: thermalThrottled ?? this.thermalThrottled,
      thermalSevere: thermalSevere ?? this.thermalSevere,
      stallRecoveries: stallRecoveries ?? this.stallRecoveries,
      stallRecovering: stallRecovering ?? this.stallRecovering,
      skyplot: skyplot ?? this.skyplot,
      utcTimeMs: utcTimeMs ?? this.utcTimeMs,
      elapsedMs: elapsedMs ?? this.elapsedMs,
    );
  }

  factory ItizuGnssSnapshot.fromEventMap(Map<String, dynamic> m) {
    final rawSky = m['skyplot'];
    final sky = rawSky is List
        ? rawSky
            .whereType<Map<dynamic, dynamic>>()
            .map((e) {
              final map = <String, dynamic>{};
              e.forEach((k, v) {
                if (k != null) map[k.toString()] = v;
              });
              return ItizuSatellitePoint.fromMap(map);
            })
            .toList(growable: false)
        : const <ItizuSatellitePoint>[];
    final rej = _itizuStr(m['rejectionReason']).trim();
    final elevMode = _itizuStr(m['elevationMode']).trim();
    final tier = _itizuStr(m['adaptiveTier']).trim();
    return ItizuGnssSnapshot(
      accepted: _itizuBool(m['accepted']),
      rejectionReason: rej.isEmpty ? 'NONE' : rej,
      unlocked: _itizuBool(m['unlocked']),
      consecutiveInsideCount: _itizuNonNegInt(m['consecutiveInsideCount']),
      geodesicDistanceM: _itizuNonNegDouble(m['geodesicDistanceM']),
      weightedAccuracyM: _itizuNonNegDouble(m['weightedAccuracyM'], 999.0),
      rawLat: _itizuDouble(m['rawLat']).clamp(-90.0, 90.0),
      rawLon: _itizuDouble(m['rawLon']).clamp(-180.0, 180.0),
      displayLat: _itizuDouble(m['displayLat']).clamp(-90.0, 90.0),
      displayLon: _itizuDouble(m['displayLon']).clamp(-180.0, 180.0),
      isOffRoute: _itizuBool(m['isOffRoute']),
      isDeadReckoning: _itizuBool(m['isDeadReckoning']),
      isOfflineGnss: _itizuBool(m['isOfflineGnss'], true),
      speedKmh: _itizuNonNegDouble(m['speedKmh']),
      maxSpeedKmh: _itizuNonNegDouble(m['maxSpeedKmh']),
      cumulativeDistanceM: _itizuNonNegDouble(m['cumulativeDistanceM']),
      elevationM: _itizuDouble(m['elevationM']),
      elevationGainM: _itizuNonNegDouble(m['elevationGainM']),
      elevationMode: elevMode.isEmpty ? 'DEM_GNSS' : elevMode,
      altitudeAnomaly: _itizuBool(m['altitudeAnomaly']),
      satellitesUsed: _itizuNonNegInt(m['satellitesUsed']),
      l5LockCount: _itizuNonNegInt(m['l5LockCount']),
      qzssLockCount: _itizuNonNegInt(m['qzssLockCount']),
      nlosRejectedCount: _itizuNonNegInt(m['nlosRejectedCount']),
      meanBasebandCn0DbHz: _itizuNonNegDouble(m['meanBasebandCn0DbHz']),
      spoofCheckScore: _itizuDouble(m['spoofCheckScore'], 1.0).clamp(0.0, 1.0),
      adaptiveTier: tier.isEmpty ? 'CRUISING_1HZ' : tier,
      fullTrackingActive: _itizuBool(m['fullTrackingActive']),
      thermalStatus: _itizuNonNegInt(m['thermalStatus']),
      thermalHeadroom: _itizuNonNegDouble(m['thermalHeadroom']),
      thermalThrottled: _itizuBool(m['thermalThrottled']),
      thermalSevere: _itizuBool(m['thermalSevere']),
      stallRecoveries: _itizuNonNegInt(m['stallRecoveries']),
      stallRecovering: _itizuBool(m['stallRecovering']),
      skyplot: sky,
      utcTimeMs: _itizuNonNegInt(m['utcTimeMs']),
      elapsedMs: _itizuNonNegInt(m['elapsedMs']),
    );
  }
}

/// Pure-Dart builders for privacy-trimmed GPX 1.1 / JSON / CSV and Zero-Coordinate Proof JSON.
class ItizuExportFormatter {
  const ItizuExportFormatter._();

  static const double defaultPrivacyTrimMeters = 500.0;

  static String buildZeroCoordinateProofJson({
    required String spotId,
    required String spotName,
    required String municipality,
    required String areaGroup,
    required int season,
    required int completionNumber,
    required int arrivedAtUtcMs,
    required bool offlineGnssUnlock,
    required bool l5Verified,
    required bool qzssVerified,
    required String seasonCommitRoot,
    required String merkleProofJson,
    required String prevEntrySha512,
    required String entrySha512,
    required String signatureBase64,
    required String publicKeySpkiBase64,
  }) {
    final dt = _itizuSafeUtcFromMs(arrivedAtUtcMs);
    final ym = '${dt.year.toString().padLeft(4, '0')}-${dt.month.toString().padLeft(2, '0')}';
    List<dynamic> proofList = const <dynamic>[];
    try {
      final parsed = jsonDecode(merkleProofJson);
      if (parsed is List) proofList = parsed;
    } catch (_) {}
    final map = <String, dynamic>{
      'schema': 'country_itizu_zero_coord_proof_v1',
      'prefecture': 'Aichi',
      'spotId': spotId,
      'spotName': spotName,
      'municipality': municipality,
      'areaGroup': areaGroup,
      'season': season,
      'completionNumber': completionNumber,
      'arrivedYearMonth': ym,
      'offlineGnssUnlock': offlineGnssUnlock,
      'dualFrequencyL5Verified': l5Verified,
      'qzssVerified': qzssVerified,
      'seasonCommitRoot': seasonCommitRoot,
      'merkleProof': proofList,
      'prevEntrySha512': prevEntrySha512,
      'entrySha512': entrySha512,
      'signatureAlgorithm': 'ECDSA-P256-SHA256',
      'signatureBase64': signatureBase64,
      'publicKeySpkiBase64': publicKeySpkiBase64,
    };
    return const JsonEncoder.withIndent('  ').convert(map);
  }

  static String buildGpx11({
    required String trackName,
    required List<({int timestampUtcMs, double lat, double lon, double elevationM, double cumulativeDistanceM})> points,
    bool applyPrivacyTrim = true,
    double trimMeters = defaultPrivacyTrimMeters,
  }) {
    final safeTrim = trimMeters.isFinite && trimMeters >= 0 ? trimMeters : defaultPrivacyTrimMeters;
    final kept = applyPrivacyTrim
        ? points.where((p) => p.cumulativeDistanceM.isFinite && p.cumulativeDistanceM >= safeTrim).toList()
        : points;
    final escaped = trackName
        .replaceAll(_kItizuXmlInvalidCtrlRe, '')
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&apos;');
    final buf = StringBuffer()
      ..writeln('<?xml version="1.0" encoding="UTF-8"?>')
      ..writeln('<gpx version="1.1" creator="DAYTOOL Country Itizu" xmlns="http://www.topografix.com/GPX/1/1">')
      ..writeln('  <metadata>')
      ..writeln('    <name>$escaped</name>');
    if (applyPrivacyTrim) {
      buf.writeln('    <desc>Start privacy mask applied (${safeTrim.round()}m trimmed)</desc>');
    }
    buf
      ..writeln('  </metadata>')
      ..writeln('  <trk>')
      ..writeln('    <name>$escaped</name>')
      ..writeln('    <trkseg>');
    for (final p in kept) {
      if (!p.lat.isFinite || !p.lon.isFinite) continue;
      if (p.lat < -90.0 || p.lat > 90.0 || p.lon < -180.0 || p.lon > 180.0) continue;
      final ele = p.elevationM.isFinite ? p.elevationM : 0.0;
      final iso = _itizuSafeUtcFromMs(p.timestampUtcMs).toIso8601String();
      buf
        ..writeln('      <trkpt lat="${p.lat.toStringAsFixed(6)}" lon="${p.lon.toStringAsFixed(6)}">')
        ..writeln('        <ele>${ele.toStringAsFixed(1)}</ele>')
        ..writeln('        <time>$iso</time>')
        ..writeln('      </trkpt>');
    }
    buf
      ..writeln('    </trkseg>')
      ..writeln('  </trk>')
      ..writeln('</gpx>');
    return buf.toString();
  }

  /// Generates a 64-vertex WGS84 circle polygon around `(centerLat, centerLon)` of radius `radiusMeters`.
  static List<List<double>> circleRingLonLat({
    required double centerLat,
    required double centerLon,
    double radiusMeters = 300.0,
    int segments = 64,
  }) {
    const earthR = 6371008.8;
    final safeSegments = segments.clamp(3, 512);
    final safeRadius = radiusMeters.isFinite && radiusMeters >= 0
        ? radiusMeters.clamp(0.0, 2000000.0)
        : 300.0;
    final safeLat = centerLat.isFinite ? centerLat.clamp(-89.9, 89.9) : 35.1709;
    final safeLon = centerLon.isFinite ? centerLon.clamp(-180.0, 180.0) : 136.8815;
    final latRad = safeLat * math.pi / 180.0;
    final cosLat = math.max(0.1, math.cos(latRad));
    final ring = <List<double>>[];
    for (var i = 0; i <= safeSegments; i++) {
      final theta = (2.0 * math.pi * i) / safeSegments;
      final dNorth = safeRadius * math.cos(theta);
      final dEast = safeRadius * math.sin(theta);
      final lat = (safeLat + (dNorth / earthR) * (180.0 / math.pi)).clamp(-90.0, 90.0);
      var lon = safeLon + (dEast / (earthR * cosLat)) * (180.0 / math.pi);
      if (lon > 180.0) lon -= 360.0;
      if (lon < -180.0) lon += 360.0;
      ring.add([lon.clamp(-180.0, 180.0), lat]);
    }
    return ring;
  }
}
