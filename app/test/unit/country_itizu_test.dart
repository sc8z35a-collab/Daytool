import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/platform/itizu_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/features/country_itizu/data/itizu_models.dart';
import 'package:daytool/features/country_itizu/state/itizu_controller.dart';
import 'package:drift/drift.dart' hide isNotNull, isNull;
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeItizuChannel extends ItizuChannel {
  _FakeItizuChannel({
    this.hasPack = true,
    this.hasFineLocation = true,
    this.reconcileOverride,
  });

  final bool hasPack;
  final bool hasFineLocation;
  Map<String, dynamic>? reconcileOverride;

  final StreamController<Map<String, dynamic>> eventController =
      StreamController<Map<String, dynamic>>.broadcast();

  Map<String, dynamic>? lastSealedAnchor;
  bool trackingStarted = false;
  bool trackingStopped = false;
  int commitAnchorCount = 0;

  @override
  Stream<Map<String, dynamic>> events() => eventController.stream;

  @override
  Future<Map<String, dynamic>> checkEnvironment() async => <String, dynamic>{
        'apiLevel': 36,
        'is64Bit': true,
        'manufacturer': 'Xiaomi',
        'model': 'POCO F7',
        'isXiaomiHyperOs': true,
        'hasFineLocation': hasFineLocation,
        'gpsProviderEnabled': true,
        'hasBarometer': false,
        'hasGnssMeasurements': true,
        'isOfflineNetwork': true,
        'isIgnoringBatteryOptimizations': true,
        'locationPowerSaverMode': 0,
        'thermalStatus': 0,
        'thermalHeadroom': 0.25,
        'keystoreProtection': 'StrongBox',
        'publicKeySpkiBase64': 'TEST_SPKI_BASE64',
        if (hasPack)
          'installedPack': <String, dynamic>{
            'packId': 'aichi_offline_pack_v1',
            'packVersion': '2026.12.01',
            'osmSnapshotDate': '2026-11-30',
            'attribution': '© OpenStreetMap contributors (ODbL 1.0)',
            'pmtilesPath': '/data/user/0/io.github.sc8z35a.daytool/files/itizu_pack/aichi.pmtiles',
            'hasGraph': true,
            'hasHorizonTable': true,
            'totalBytes': 120000000,
          },
      };

  @override
  Future<bool> requestLocationPermissions() async => hasFineLocation;

  @override
  Future<Map<String, dynamic>> reconcileDualAnchor({
    required String dbStatus,
    Map<String, dynamic>? dbSnapshot,
  }) async {
    if (reconcileOverride != null) {
      return reconcileOverride!;
    }
    if (dbStatus == 'MISSING' && lastSealedAnchor != null) {
      return <String, dynamic>{
        'action': 'HEAL_DB_FROM_SEAL',
        'snapshot': lastSealedAnchor,
        'sealMacHex': 'abc123mac',
        'sealEcdsaSigBase64': 'abc123sig',
      };
    }
    if (dbSnapshot != null) {
      return <String, dynamic>{
        'action': 'OK',
        'snapshot': dbSnapshot,
        'sealMacHex': 'abc123mac',
        'sealEcdsaSigBase64': 'abc123sig',
      };
    }
    return <String, dynamic>{'action': 'FRESH_INITIAL'};
  }

  @override
  Future<Map<String, dynamic>> commitAnchorState(Map<String, dynamic> snapshot) async {
    commitAnchorCount++;
    lastSealedAnchor = Map<String, dynamic>.from(snapshot);
    return <String, dynamic>{
      'sealMacHex': 'sealed_mac_$commitAnchorCount',
      'sealEcdsaSigBase64': 'sealed_sig_$commitAnchorCount',
      'bootCount': 7,
      'elapsedRealtimeMs': 123456,
    };
  }

  @override
  Future<Map<String, dynamic>> generateSeasonCommitment({
    required int season,
    required List<String> spotIds,
  }) async {
    final items = <Map<String, dynamic>>[];
    for (var i = 0; i < spotIds.length; i++) {
      items.add(<String, dynamic>{
        'index': i,
        'spotId': spotIds[i],
        'saltHex': '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
        'leafHashHex': 'leaf_${season}_$i',
      });
    }
    return <String, dynamic>{
      'merkleRootHex': 'root_season_$season',
      'items': items,
    };
  }

  @override
  Future<List<Map<String, dynamic>>> generateMerkleProof({
    required int season,
    required int targetIndex,
    required List<Map<String, dynamic>> items,
  }) async {
    return <Map<String, dynamic>>[
      <String, dynamic>{'position': 'right', 'hashHex': 'sibling_hash_$targetIndex'},
    ];
  }

  @override
  Future<Map<String, dynamic>> signArrivalRecord({
    required String prevEntrySha512,
    required String canonicalPayloadJson,
  }) async {
    return <String, dynamic>{
      'entrySha512': 'sha512_${canonicalPayloadJson.length}_$prevEntrySha512'.substring(0, 32),
      'signatureBase64': 'ECDSA_ARRIVAL_SIG_B64',
      'publicKeySpkiBase64': 'TEST_SPKI_BASE64',
    };
  }

  @override
  Future<Map<String, dynamic>> computeGeodesicInverse({
    required double lat1,
    required double lon1,
    required double lat2,
    required double lon2,
  }) async =>
      <String, dynamic>{
        'distanceM': 42000.0,
        'azimuthDeg': 65.0,
      };

  @override
  Future<Map<String, dynamic>> computeBicycleRoute({
    required double startLat,
    required double startLon,
    required double targetLat,
    required double targetLon,
    required double targetElevationM,
    required String profile,
  }) async {
    return <String, dynamic>{
      'engineMode': 'OFFLINE_ASTAR_GRAPH',
      'distanceM': 42500.0,
      'ascentM': 620.0,
      'estimatedMinutes': 165,
      'points': <List<double>>[
        <double>[startLon, startLat],
        <double>[(startLon + targetLon) / 2.0, (startLat + targetLat) / 2.0],
        <double>[targetLon, targetLat],
      ],
    };
  }

  @override
  Future<bool> startTrackingMission({
    required String spotName,
    required double targetLat,
    required double targetLon,
    required double targetElevationM,
    required List<double> horizonProfileDeg,
    required List<List<double>> routePoints,
    bool useForegroundService = true,
  }) async {
    trackingStarted = true;
    return true;
  }

  @override
  Future<bool> stopTrackingMission() async {
    trackingStopped = true;
    return true;
  }

  void dispose() {
    eventController.close();
  }
}

void main() {
  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });

  test('aichi_spots_v1.json passes compile-time SHA-256 pin and fails closed on 1-byte tamper', () {
    final file = File('assets/itizu/aichi_spots_v1.json');
    expect(file.existsSync(), isTrue);
    final raw = file.readAsBytesSync();

    final catalog = ItizuSpotCatalog.parseAndVerifyBytes(raw);
    expect(catalog.spots.length, 120);
    expect(catalog.spots.every((s) => s.horizonProfileDeg.length == 36), isTrue);

    final tampered = List<int>.from(raw);
    tampered[tampered.length - 2] = tampered[tampered.length - 2] ^ 0x01;
    expect(
      () => ItizuSpotCatalog.parseAndVerifyBytes(tampered),
      throwsA(isA<ItizuSpotCatalogIntegrityException>()),
    );
  });

  test('Country Itizu Drift v3 tables stay strictly local and never queue D1 sync items', () async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);

    final nowMs = DateTime.now().millisecondsSinceEpoch;
    await db.upsertItizuLockState(
      ItizuLockStateTableCompanion.insert(
        id: 'primary',
        stateSeq: const Value(1),
        isLocked: const Value(true),
        spotId: const Value('aichi_okumikawa_001'),
        spotName: const Value('茶臼山高原道路 折元峠付近'),
        targetLat: const Value(35.2281),
        targetLon: const Value(137.6542),
        updatedAtMs: nowMs,
      ),
    );
    await db.recordItizuArrivalAndUpdateState(
      arrival: ItizuArrivalRecordsTableCompanion.insert(
        missionId: 'arr-1',
        season: 1,
        completionNumber: 1,
        spotId: 'aichi_okumikawa_001',
        spotName: '茶臼山高原道路 折元峠付近',
        municipality: '豊根村',
        areaGroup: 'okumikawa',
        targetLat: 35.2281,
        targetLon: 137.6542,
        drawnAtUtcMs: nowMs - 3600000,
        arrivedAtUtcMs: nowMs,
        monotonicDurationMs: 3600000,
        startGeodesicDistanceM: 42000.0,
        plannedRouteDistanceM: 48000.0,
        plannedElevationGainM: 650.0,
        actualEkfDistanceM: 48200.0,
        actualElevationGainM: 660.0,
        avgSpeedKmh: 18.2,
        maxSpeedKmh: 36.5,
        bicycleProfile: 'paved',
        arrivalNetworkMode: 'OFFLINE_GNSS',
        finalGeodesicDistanceM: 120.5,
        finalWeightedAccuracyM: 6.4,
        satellitesUsed: 16,
        l5LockCount: 5,
        qzssLockCount: 3,
        meanBasebandCn0DbHz: 35.2,
        spoofCheckScore: 1.0,
        gnssStallRecoveries: 0,
        prevEntrySha512: kItizuGenesisHashSha512,
        entrySha512: 'deadbeef',
        keystoreEcdsaSigBase64: 'sig',
      ),
      progress: ItizuSpotProgressTableCompanion.insert(
        season: 1,
        spotId: 'aichi_okumikawa_001',
        missionId: 'arr-1',
        completedAtUtcMs: nowMs,
      ),
      nextLockState: ItizuLockStateTableCompanion.insert(
        id: 'primary',
        stateSeq: const Value(2),
        isLocked: const Value(false),
        updatedAtMs: nowMs,
      ),
    );
    await db.setItizuPref('bicycle_profile', 'gravel', nowMs: nowMs);

    // CRITICAL Q4:A invariant: zero items queued for Cloudflare D1 sync.
    expect(await db.countPendingSyncItems(), 0);
    expect((await db.getItizuLockState())?.isLocked, isFalse);
    expect((await db.getItizuArrivalRecords()).length, 1);
    expect(await db.getItizuPref('bicycle_profile'), 'gravel');
  });

  test('ItizuExportFormatter trims first 500m on GPX 1.1 and emits coordinate-free proof JSON', () {
    final t0 = DateTime.utc(2026, 12, 1, 8, 0).millisecondsSinceEpoch;
    final points = [
      (timestampUtcMs: t0, lat: 35.1000, lon: 137.1000, elevationM: 50.0, cumulativeDistanceM: 0.0),
      (timestampUtcMs: t0 + 60000, lat: 35.1030, lon: 137.1020, elevationM: 55.0, cumulativeDistanceM: 350.0),
      (timestampUtcMs: t0 + 120000, lat: 35.1060, lon: 137.1040, elevationM: 65.0, cumulativeDistanceM: 520.0),
      (timestampUtcMs: t0 + 180000, lat: 35.1090, lon: 137.1060, elevationM: 80.0, cumulativeDistanceM: 920.0),
    ];

    final trimmedGpx = ItizuExportFormatter.buildGpx11(
      trackName: 'Test Ride',
      points: points,
      applyPrivacyTrim: true,
    );
    expect(trimmedGpx, contains('Start privacy mask applied (500m trimmed)'));
    expect(trimmedGpx, isNot(contains('lat="35.100000"')));
    expect(trimmedGpx, isNot(contains('lat="35.103000"')));
    expect(trimmedGpx, contains('lat="35.106000"'));
    expect(trimmedGpx, contains('lat="35.109000"'));

    final rawGpx = ItizuExportFormatter.buildGpx11(
      trackName: 'Test Ride',
      points: points,
      applyPrivacyTrim: false,
    );
    expect(rawGpx, contains('lat="35.100000"'));

    final proofJson = ItizuExportFormatter.buildZeroCoordinateProofJson(
      spotId: 'aichi_okumikawa_001',
      spotName: '茶臼山高原道路',
      municipality: '豊根村',
      areaGroup: 'okumikawa',
      season: 1,
      completionNumber: 1,
      arrivedAtUtcMs: t0,
      offlineGnssUnlock: true,
      l5Verified: true,
      qzssVerified: true,
      seasonCommitRoot: 'root_abc',
      merkleProofJson: '[{"position":"right","hashHex":"h1"}]',
      prevEntrySha512: kItizuGenesisHashSha512,
      entrySha512: 'entry_sha512_value',
      signatureBase64: 'sig_b64',
      publicKeySpkiBase64: 'spki_b64',
    );
    final decoded = jsonDecode(proofJson) as Map<String, dynamic>;
    expect(decoded['schema'], 'country_itizu_zero_coord_proof_v1');
    expect(decoded['arrivedYearMonth'], '2026-12');
    expect(decoded.containsKey('lat'), isFalse);
    expect(decoded.containsKey('lon'), isFalse);
    expect(decoded.containsKey('targetLat'), isFalse);
    expect(decoded.containsKey('startLat'), isFalse);
    expect(decoded['entrySha512'], 'entry_sha512_value');
  });

  test('ItizuController full lock -> DB wipe self-heal -> offline GNSS 300m unlock -> TAMPER_HALT', () async {
    final catalog = ItizuSpotCatalog.parseAndVerifyBytes(
      File('assets/itizu/aichi_spots_v1.json').readAsBytesSync(),
    );

    final db1 = AppDatabase(NativeDatabase.memory());
    addTearDown(db1.close);
    final fakeChannel = _FakeItizuChannel(hasPack: true, hasFineLocation: true);
    addTearDown(fakeChannel.dispose);

    final container1 = ProviderContainer(
      overrides: [
        appDatabaseProvider.overrideWithValue(db1),
        itizuChannelProvider.overrideWithValue(fakeChannel),
      ],
    );
    addTearDown(container1.dispose);

    final ctrl1 = container1.read(itizuControllerProvider.notifier);
    await ctrl1.initialize(overrideCatalog: catalog);
    expect(container1.read(itizuControllerProvider).isLocked, isFalse);
    expect(container1.read(itizuControllerProvider).canPressGo, isTrue);

    // 1. Press GO -> locks destination and seals anchor
    final locked = await ctrl1.pressGo(originLatOverride: 35.17, originLonOverride: 136.90);
    expect(locked, isTrue);
    final lockedState = container1.read(itizuControllerProvider);
    expect(lockedState.isLocked, isTrue);
    expect(lockedState.activeSpot, isNotNull);
    expect(fakeChannel.trackingStarted, isTrue);
    expect(fakeChannel.lastSealedAnchor, isNotNull);

    // 2. Simulate single-side DB wipe (fresh empty DB) while independent hardware seal remains intact
    final db2 = AppDatabase(NativeDatabase.memory());
    addTearDown(db2.close);
    final container2 = ProviderContainer(
      overrides: [
        appDatabaseProvider.overrideWithValue(db2),
        itizuChannelProvider.overrideWithValue(fakeChannel),
      ],
    );
    addTearDown(container2.dispose);
    await container2.read(itizuControllerProvider.notifier).initialize(overrideCatalog: catalog);
    final healedState = container2.read(itizuControllerProvider);
    expect(healedState.isLocked, isTrue);
    expect(healedState.lockState?.spotId, lockedState.lockState?.spotId);
    expect(healedState.statusBanner, contains('自動復元'));

    // 3. Emit native offline GNSS 300m unlock event -> records arrival & unlocks next GO
    final targetSpot = healedState.activeSpot!;
    fakeChannel.eventController.add(<String, dynamic>{
      'type': 'gnss_update',
      'accepted': true,
      'rejectionReason': 'NONE',
      'unlocked': true,
      'consecutiveInsideCount': 3,
      'geodesicDistanceM': 148.2,
      'weightedAccuracyM': 7.5,
      'rawLat': targetSpot.lat,
      'rawLon': targetSpot.lon,
      'displayLat': targetSpot.lat,
      'displayLon': targetSpot.lon,
      'isOfflineGnss': true,
      'speedKmh': 18.4,
      'maxSpeedKmh': 34.2,
      'cumulativeDistanceM': 43100.0,
      'elevationM': targetSpot.elevationM,
      'elevationGainM': 640.0,
      'elevationMode': 'DEM_GNSS',
      'satellitesUsed': 16,
      'l5LockCount': 6,
      'qzssLockCount': 3,
      'nlosRejectedCount': 2,
      'meanBasebandCn0DbHz': 36.4,
      'spoofCheckScore': 1.0,
      'skyplot': <Map<String, dynamic>>[
        <String, dynamic>{
          'svid': 193,
          'constellation': 4,
          'azimuthDeg': 170.0,
          'elevationDeg': 76.0,
          'cn0DbHz': 41.0,
          'hasL5': true,
          'usedInFix': true,
          'nlosRejected': false,
        },
      ],
      'utcTimeMs': DateTime.utc(2026, 12, 1, 12, 0).millisecondsSinceEpoch,
      'elapsedMs': 450000,
    });
    await Future<void>.delayed(const Duration(milliseconds: 80));

    final afterUnlock = container2.read(itizuControllerProvider);
    expect(afterUnlock.isLocked, isFalse);
    expect(afterUnlock.arrivals.length, 1);
    expect(afterUnlock.arrivals.first.spotId, targetSpot.id);
    expect(afterUnlock.arrivals.first.arrivalNetworkMode, 'OFFLINE_GNSS');
    expect(afterUnlock.canPressGo, isTrue);
    expect(fakeChannel.trackingStopped, isTrue);

    // 4. Simulate dual-anchor TAMPER_HALT -> Fail-Close disables GO
    final db3 = AppDatabase(NativeDatabase.memory());
    addTearDown(db3.close);
    final tamperChannel = _FakeItizuChannel(
      hasPack: true,
      reconcileOverride: <String, dynamic>{
        'action': 'TAMPER_HALT',
        'snapshot': <String, dynamic>{
          'stateSeq': 99,
          'isLocked': true,
          'tamperHalted': true,
          'tamperReason': 'BOTH_ANCHORS_CORRUPTED',
        },
      },
    );
    addTearDown(tamperChannel.dispose);
    final container3 = ProviderContainer(
      overrides: [
        appDatabaseProvider.overrideWithValue(db3),
        itizuChannelProvider.overrideWithValue(tamperChannel),
      ],
    );
    addTearDown(container3.dispose);
    await container3.read(itizuControllerProvider.notifier).initialize(overrideCatalog: catalog);
    final halted = container3.read(itizuControllerProvider);
    expect(halted.tamperHalted, isTrue);
    expect(halted.canPressGo, isFalse);
  });
}
