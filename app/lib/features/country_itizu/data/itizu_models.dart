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
    final rawH = (j['horizonProfileDeg'] as List<dynamic>? ?? const <dynamic>[])
        .map((e) => (e as num).toDouble())
        .toList();
    return ItizuSpot(
      id: j['id'] as String,
      name: j['name'] as String,
      municipality: j['municipality'] as String,
      areaGroup: j['areaGroup'] as String,
      lat: (j['lat'] as num).toDouble(),
      lon: (j['lon'] as num).toDouble(),
      elevationM: (j['elevationM'] as num).toDouble(),
      surfaceHint: j['surfaceHint'] as String? ?? 'paved',
      note: j['note'] as String? ?? '',
      horizonProfileDeg: rawH.length == 36 ? rawH : List<double>.filled(36, 10.0),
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
    if (enforcePin && digest != kExpectedItizuSpotDbSha256.toLowerCase()) {
      throw ItizuSpotCatalogIntegrityException(
        'スポットDB整合性検証エラー（期待ハッシュ不一致: $digest）',
      );
    }
    final decoded = jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
    final rawSpots = decoded['spots'] as List<dynamic>? ?? const <dynamic>[];
    final spots = rawSpots
        .whereType<Map<String, dynamic>>()
        .map(ItizuSpot.fromJson)
        .toList(growable: false);
    if (enforcePin && spots.length != kExpectedItizuSpotCount) {
      throw ItizuSpotCatalogIntegrityException(
        'スポット件数不一致（${spots.length} != $kExpectedItizuSpotCount）',
      );
    }
    return ItizuSpotCatalog(
      datasetVersion: decoded['datasetVersion'] as String? ?? kExpectedItizuSpotDatasetVersion,
      sha256Hex: digest,
      spots: spots,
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
    return ItizuInstalledPack(
      packId: m['packId'] as String? ?? 'aichi_offline_pack',
      packVersion: m['packVersion'] as String? ?? '',
      osmSnapshotDate: m['osmSnapshotDate'] as String? ?? '',
      attribution: m['attribution'] as String? ?? '© OpenStreetMap contributors',
      pmtilesPath: m['pmtilesPath'] as String?,
      hasGraph: m['hasGraph'] as bool? ?? false,
      hasHorizonTable: m['hasHorizonTable'] as bool? ?? false,
      totalBytes: (m['totalBytes'] as num?)?.toInt() ?? 0,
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
      pack = ItizuInstalledPack.fromMap(
        rawPack.map((k, v) => MapEntry(k.toString(), v)),
      );
    }
    return ItizuEnvironment(
      apiLevel: (m['apiLevel'] as num?)?.toInt() ?? 36,
      is64Bit: m['is64Bit'] as bool? ?? true,
      manufacturer: m['manufacturer'] as String? ?? '',
      model: m['model'] as String? ?? '',
      isXiaomiHyperOs: m['isXiaomiHyperOs'] as bool? ?? false,
      hasFineLocation: m['hasFineLocation'] as bool? ?? false,
      gpsProviderEnabled: m['gpsProviderEnabled'] as bool? ?? false,
      hasBarometer: m['hasBarometer'] as bool? ?? false,
      hasGnssMeasurements: m['hasGnssMeasurements'] as bool? ?? false,
      isOfflineNetwork: m['isOfflineNetwork'] as bool? ?? false,
      isIgnoringBatteryOptimizations: m['isIgnoringBatteryOptimizations'] as bool? ?? false,
      locationPowerSaverMode: (m['locationPowerSaverMode'] as num?)?.toInt() ?? -1,
      thermalStatus: (m['thermalStatus'] as num?)?.toInt() ?? 0,
      thermalHeadroom: (m['thermalHeadroom'] as num?)?.toDouble() ?? 0.0,
      keystoreProtection: m['keystoreProtection'] as String? ?? 'AndroidKeyStore',
      publicKeySpkiBase64: m['publicKeySpkiBase64'] as String? ?? '',
      gnssHardwareModel: m['gnssHardwareModel'] as String? ?? '',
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
    return ItizuSatellitePoint(
      constellation: ((m['constellation'] ?? m['c']) as num?)?.toInt() ?? 1,
      svid: ((m['svid'] ?? m['s']) as num?)?.toInt() ?? 0,
      azimuthDeg: (m['az'] as num?)?.toDouble() ?? 0.0,
      elevationDeg: (m['el'] as num?)?.toDouble() ?? 0.0,
      cn0DbHz: (m['cn0'] as num?)?.toDouble() ?? 0.0,
      isL5: (m['l5'] as bool?) ?? false,
      usedInFix: ((m['used'] ?? m['u']) as bool?) ?? false,
      adrValid: (m['adr'] as bool?) ?? false,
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

  factory ItizuGnssSnapshot.fromEventMap(Map<String, dynamic> m) {
    final rawSky = m['skyplot'] as List<dynamic>? ?? const <dynamic>[];
    final sky = rawSky
        .whereType<Map<dynamic, dynamic>>()
        .map((e) => ItizuSatellitePoint.fromMap(e.map((k, v) => MapEntry(k.toString(), v))))
        .toList(growable: false);
    return ItizuGnssSnapshot(
      accepted: m['accepted'] as bool? ?? false,
      rejectionReason: m['rejectionReason'] as String? ?? 'NONE',
      unlocked: m['unlocked'] as bool? ?? false,
      consecutiveInsideCount: (m['consecutiveInsideCount'] as num?)?.toInt() ?? 0,
      geodesicDistanceM: (m['geodesicDistanceM'] as num?)?.toDouble() ?? 0.0,
      weightedAccuracyM: (m['weightedAccuracyM'] as num?)?.toDouble() ?? 999.0,
      rawLat: (m['rawLat'] as num?)?.toDouble() ?? 0.0,
      rawLon: (m['rawLon'] as num?)?.toDouble() ?? 0.0,
      displayLat: (m['displayLat'] as num?)?.toDouble() ?? 0.0,
      displayLon: (m['displayLon'] as num?)?.toDouble() ?? 0.0,
      isOffRoute: m['isOffRoute'] as bool? ?? false,
      isDeadReckoning: m['isDeadReckoning'] as bool? ?? false,
      isOfflineGnss: m['isOfflineGnss'] as bool? ?? true,
      speedKmh: (m['speedKmh'] as num?)?.toDouble() ?? 0.0,
      maxSpeedKmh: (m['maxSpeedKmh'] as num?)?.toDouble() ?? 0.0,
      cumulativeDistanceM: (m['cumulativeDistanceM'] as num?)?.toDouble() ?? 0.0,
      elevationM: (m['elevationM'] as num?)?.toDouble() ?? 0.0,
      elevationGainM: (m['elevationGainM'] as num?)?.toDouble() ?? 0.0,
      elevationMode: m['elevationMode'] as String? ?? 'DEM_GNSS',
      altitudeAnomaly: m['altitudeAnomaly'] as bool? ?? false,
      satellitesUsed: (m['satellitesUsed'] as num?)?.toInt() ?? 0,
      l5LockCount: (m['l5LockCount'] as num?)?.toInt() ?? 0,
      qzssLockCount: (m['qzssLockCount'] as num?)?.toInt() ?? 0,
      nlosRejectedCount: (m['nlosRejectedCount'] as num?)?.toInt() ?? 0,
      meanBasebandCn0DbHz: (m['meanBasebandCn0DbHz'] as num?)?.toDouble() ?? 0.0,
      spoofCheckScore: (m['spoofCheckScore'] as num?)?.toDouble() ?? 1.0,
      adaptiveTier: m['adaptiveTier'] as String? ?? 'CRUISING_1HZ',
      fullTrackingActive: m['fullTrackingActive'] as bool? ?? false,
      thermalStatus: (m['thermalStatus'] as num?)?.toInt() ?? 0,
      thermalHeadroom: (m['thermalHeadroom'] as num?)?.toDouble() ?? 0.0,
      thermalThrottled: m['thermalThrottled'] as bool? ?? false,
      thermalSevere: m['thermalSevere'] as bool? ?? false,
      stallRecoveries: (m['stallRecoveries'] as num?)?.toInt() ?? 0,
      stallRecovering: false,
      skyplot: sky,
      utcTimeMs: (m['utcTimeMs'] as num?)?.toInt() ?? 0,
      elapsedMs: (m['elapsedMs'] as num?)?.toInt() ?? 0,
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
    final dt = DateTime.fromMillisecondsSinceEpoch(arrivedAtUtcMs, isUtc: true);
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
      final ele = p.elevationM.isFinite ? p.elevationM : 0.0;
      final iso = DateTime.fromMillisecondsSinceEpoch(p.timestampUtcMs, isUtc: true).toIso8601String();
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
    final safeSegments = segments < 3 ? 3 : segments;
    final safeRadius = radiusMeters.isFinite && radiusMeters >= 0 ? radiusMeters : 300.0;
    final safeLat = centerLat.isFinite ? centerLat.clamp(-89.9, 89.9) : 35.1709;
    final safeLon = centerLon.isFinite ? centerLon.clamp(-180.0, 180.0) : 136.8815;
    final latRad = safeLat * math.pi / 180.0;
    final cosLat = math.max(0.1, math.cos(latRad));
    final ring = <List<double>>[];
    for (var i = 0; i <= safeSegments; i++) {
      final theta = (2.0 * math.pi * i) / safeSegments;
      final dNorth = safeRadius * math.cos(theta);
      final dEast = safeRadius * math.sin(theta);
      final lat = safeLat + (dNorth / earthR) * (180.0 / math.pi);
      final lon = safeLon + (dEast / (earthR * cosLat)) * (180.0 / math.pi);
      ring.add([lon, lat]);
    }
    return ring;
  }
}
