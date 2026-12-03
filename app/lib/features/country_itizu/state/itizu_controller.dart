import 'dart:async';
import 'dart:convert';

import 'package:drift/drift.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:uuid/uuid.dart';

import '../../../core/db/app_database.dart';
import '../../../core/platform/itizu_channel.dart';
import '../../../core/providers.dart';
import '../data/itizu_models.dart';

final itizuChannelProvider = Provider<ItizuChannel>((ref) => const ItizuChannel());

class ItizuState {
  const ItizuState({
    this.loading = true,
    this.busy = false,
    this.errorMessage,
    this.statusBanner,
    this.catalog,
    this.environment = const ItizuEnvironment(),
    this.lockState,
    this.arrivals = const <ItizuArrivalRecordsTableData>[],
    this.visitedSpotIdsCurrentSeason = const <String>{},
    this.routePoints = const <List<double>>[],
    this.routeEngineMode = 'AICHI_CORRIDOR_FALLBACK',
    this.gnss = const ItizuGnssSnapshot(),
    this.bicycleProfile = 'paved',
    this.gpxRecordingEnabled = false,
    this.exportPrivacyTrimEnabled = true,
    this.flagSecureEnabled = false,
    this.packVerifiedBypassForTest = false,
    this.justCompletedArrival,
  });

  final bool loading;
  final bool busy;
  final String? errorMessage;
  final String? statusBanner;
  final ItizuSpotCatalog? catalog;
  final ItizuEnvironment environment;
  final ItizuLockStateTableData? lockState;
  final List<ItizuArrivalRecordsTableData> arrivals;
  final Set<String> visitedSpotIdsCurrentSeason;
  final List<List<double>> routePoints;
  final String routeEngineMode;
  final ItizuGnssSnapshot gnss;
  final String bicycleProfile;
  final bool gpxRecordingEnabled;
  final bool exportPrivacyTrimEnabled;
  final bool flagSecureEnabled;
  final bool packVerifiedBypassForTest;
  final ItizuArrivalRecordsTableData? justCompletedArrival;

  bool get isLocked => lockState?.isLocked == true;
  bool get tamperHalted => lockState?.tamperHalted == true;
  String get tamperReason => lockState?.tamperReason ?? '';
  int get currentSeason => lockState?.season ?? 1;
  int get totalCompletionCount => arrivals.length;
  int get totalSpotsCount => catalog?.spots.length ?? 120;
  bool get hasVerifiedOfflinePack =>
      environment.installedPack != null || packVerifiedBypassForTest;
  bool get canPressGo =>
      !loading && !busy && !tamperHalted && !isLocked && hasVerifiedOfflinePack && catalog != null;

  double get seasonCoverageRatio =>
      totalSpotsCount == 0 ? 0.0 : (visitedSpotIdsCurrentSeason.length / totalSpotsCount).clamp(0.0, 1.0);

  ItizuSpot? get activeSpot {
    final id = lockState?.spotId;
    if (id == null || id.isEmpty) return null;
    return catalog?.byId(id);
  }

  ItizuState copyWith({
    bool? loading,
    bool? busy,
    String? errorMessage,
    bool clearError = false,
    String? statusBanner,
    bool clearBanner = false,
    ItizuSpotCatalog? catalog,
    ItizuEnvironment? environment,
    ItizuLockStateTableData? lockState,
    List<ItizuArrivalRecordsTableData>? arrivals,
    Set<String>? visitedSpotIdsCurrentSeason,
    List<List<double>>? routePoints,
    String? routeEngineMode,
    ItizuGnssSnapshot? gnss,
    String? bicycleProfile,
    bool? gpxRecordingEnabled,
    bool? exportPrivacyTrimEnabled,
    bool? flagSecureEnabled,
    bool? packVerifiedBypassForTest,
    ItizuArrivalRecordsTableData? justCompletedArrival,
    bool clearJustCompleted = false,
  }) {
    return ItizuState(
      loading: loading ?? this.loading,
      busy: busy ?? this.busy,
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
      statusBanner: clearBanner ? null : (statusBanner ?? this.statusBanner),
      catalog: catalog ?? this.catalog,
      environment: environment ?? this.environment,
      lockState: lockState ?? this.lockState,
      arrivals: arrivals ?? this.arrivals,
      visitedSpotIdsCurrentSeason:
          visitedSpotIdsCurrentSeason ?? this.visitedSpotIdsCurrentSeason,
      routePoints: routePoints ?? this.routePoints,
      routeEngineMode: routeEngineMode ?? this.routeEngineMode,
      gnss: gnss ?? this.gnss,
      bicycleProfile: bicycleProfile ?? this.bicycleProfile,
      gpxRecordingEnabled: gpxRecordingEnabled ?? this.gpxRecordingEnabled,
      exportPrivacyTrimEnabled:
          exportPrivacyTrimEnabled ?? this.exportPrivacyTrimEnabled,
      flagSecureEnabled: flagSecureEnabled ?? this.flagSecureEnabled,
      packVerifiedBypassForTest:
          packVerifiedBypassForTest ?? this.packVerifiedBypassForTest,
      justCompletedArrival: clearJustCompleted
          ? null
          : (justCompletedArrival ?? this.justCompletedArrival),
    );
  }
}

final itizuControllerProvider =
    NotifierProvider<ItizuController, ItizuState>(ItizuController.new);

/// Core state machine for Country Itizu.
///
/// INVARIANTS:
/// - Zero cancel / zero reroll / zero manual reset methods exist once a destination is locked.
/// - All state & records live exclusively in encrypted local Drift + hardware-sealed `.seal`
///   and are NEVER uploaded to Cloudflare D1.
/// - Unlock transitions occur ONLY upon verified native raw-GNSS 300m confirmation.
class ItizuController extends Notifier<ItizuState> {
  static const _prefProfile = 'bicycle_profile';
  static const _prefGpx = 'gpx_recording_enabled';
  static const _prefPrivacyTrim = 'export_privacy_trim_enabled';
  static const _prefFlagSecure = 'flag_secure_enabled';

  StreamSubscription<Map<String, dynamic>>? _eventSub;
  int _trackSeq = 0;
  int _routeSeq = 0;
  bool _unlockInFlight = false;
  bool _initialized = false;

  AppDatabase get _db => ref.read(appDatabaseProvider);
  ItizuChannel get _channel => ref.read(itizuChannelProvider);

  static String _str(Object? v, [String fallback = '']) => v is String ? v : fallback;
  static bool _bool(Object? v, [bool fallback = false]) => v is bool ? v : fallback;
  static int _int(Object? v, [int fallback = 0]) =>
      (v is num && v.isFinite) ? v.toInt() : fallback;
  static int? _intOrNull(Object? v) => (v is num && v.isFinite) ? v.toInt() : null;
  static double _nonNegDouble(Object? v, [double fallback = 0.0]) {
    if (v is! num) return fallback;
    final d = v.toDouble();
    return d.isFinite && d >= 0.0 ? d : fallback;
  }
  static double? _finiteDoubleOrNull(Object? v) {
    if (v is! num) return null;
    final d = v.toDouble();
    return d.isFinite ? d : null;
  }
  static double _finiteNum(double v, [double fallback = 0.0]) => v.isFinite ? v : fallback;

  @override
  ItizuState build() {
    ref.onDispose(() {
      unawaited(_eventSub?.cancel());
      _eventSub = null;
      _initialized = false;
    });
    return const ItizuState();
  }

  Future<void> initialize({
    ItizuSpotCatalog? overrideCatalog,
    bool allowTestPackBypass = false,
  }) async {
    if (_initialized || !ref.mounted) return;
    _initialized = true;
    state = state.copyWith(
      loading: true,
      clearError: true,
      packVerifiedBypassForTest: allowTestPackBypass,
    );
    try {
      final catalog = overrideCatalog ?? await ItizuSpotCatalog.loadVerifiedAsset();
      if (!ref.mounted) return;
      final envMap = await _channel.checkEnvironment();
      if (!ref.mounted) return;
      final env = ItizuEnvironment.fromMap(envMap);

      final rawProfile = await _db.getItizuPref(_prefProfile) ?? 'paved';
      final profile = rawProfile == 'gravel' ? 'gravel' : 'paved';
      final gpxOn = (await _db.getItizuPref(_prefGpx)) == 'true';
      final trimOn = (await _db.getItizuPref(_prefPrivacyTrim)) != 'false';
      final secureOn = (await _db.getItizuPref(_prefFlagSecure)) == 'true';
      if (!ref.mounted) return;
      if (secureOn) {
        try {
          await ref.read(securityChannelProvider).setScreenProtection(true);
        } catch (_) {}
        if (!ref.mounted) return;
      }

      // Dual-anchor reconciliation (Drift encrypted DB <-> hardware StrongBox/TEE `.seal`)
      final dbLock = await _db.getItizuLockState();
      if (!ref.mounted) return;
      final rec = await _channel.reconcileDualAnchor(
        dbStatus: dbLock == null ? 'MISSING' : 'OK',
        dbSnapshot: dbLock == null ? null : _lockRowToAnchorMap(dbLock),
      );
      if (!ref.mounted) return;
      final action = _str(rec['action'], 'FRESH_INITIAL');
      final rawAuth = rec['snapshot'];
      final authMap = <String, dynamic>{};
      if (rawAuth is Map) {
        rawAuth.forEach((k, v) {
          if (k != null) authMap[k.toString()] = v;
        });
      }

      var resolvedLock = dbLock;
      String? banner;

      if (action == 'HEAL_DB_FROM_SEAL' || action == 'TAMPER_HALT') {
        final nowMs = DateTime.now().millisecondsSinceEpoch;
        final chainHeadStr = _str(authMap['chainHeadSha512']);
        final repaired = ItizuLockStateTableCompanion.insert(
          id: 'primary',
          stateSeq: Value(_int(authMap['stateSeq']).clamp(0, 1 << 30)),
          isLocked: Value(_bool(authMap['isLocked'])),
          tamperHalted: Value(_bool(authMap['tamperHalted'], action == 'TAMPER_HALT')),
          tamperReason: Value(_str(authMap['tamperReason'])),
          missionId: Value(_nonEmptyOrNull(_str(authMap['missionId']))),
          season: Value(_int(authMap['season'], 1).clamp(1, 1 << 20)),
          seasonCommitRoot: Value(_str(authMap['seasonCommitRoot'])),
          seasonScheduleJson: Value(dbLock?.seasonScheduleJson ?? '[]'),
          spotIndex: Value(_int(authMap['spotIndex']).clamp(0, 1 << 20)),
          spotId: Value(_nonEmptyOrNull(_str(authMap['spotId']))),
          spotName: Value(_nonEmptyOrNull(_str(authMap['spotName']))),
          municipality: Value(_nonEmptyOrNull(_str(authMap['municipality']))),
          areaGroup: Value(_nonEmptyOrNull(_str(authMap['areaGroup']))),
          targetLat: Value(_finiteDoubleOrNull(authMap['targetLat'])),
          targetLon: Value(_finiteDoubleOrNull(authMap['targetLon'])),
          drawnAtUtcMs: Value(_intOrNull(authMap['drawnAtUtcMs'])),
          drawnElapsedMs: Value(_intOrNull(authMap['drawnElapsedMs'])),
          drawnBootCount: Value(_int(authMap['drawnBootCount'], -1)),
          plannedRoutePolylineJson: Value(dbLock?.plannedRoutePolylineJson ?? '[]'),
          bicycleProfile: Value(profile),
          chainHeadSeq: Value(_int(authMap['chainHeadSeq']).clamp(0, 1 << 30)),
          chainHeadSha512: Value(
            chainHeadStr.isNotEmpty ? chainHeadStr : kItizuGenesisHashSha512,
          ),
          sealHmacHex: Value(_str(rec['sealMacHex'], dbLock?.sealHmacHex ?? '')),
          sealEcdsaSigBase64: Value(
            _str(rec['sealEcdsaSigBase64'], dbLock?.sealEcdsaSigBase64 ?? ''),
          ),
          updatedAtMs: nowMs,
        );
        await _db.upsertItizuLockState(repaired);
        resolvedLock = await _db.getItizuLockState();
        if (!ref.mounted) return;
        if (action == 'HEAL_DB_FROM_SEAL') {
          banner = '独立ハードウェアアンカーからロック状態を自動復元しました（Secua Z2 記録済）';
        }
      } else if (action == 'HEAL_SEAL_FROM_DB') {
        banner = '独立アンカーファイルを暗号化DBから自己修復しました（Secua Z2 記録済）';
      }

      final arrivals = await _db.getItizuArrivalRecords();
      final season = resolvedLock?.season ?? 1;
      final visited = (await _db.getItizuVisitedSpotsForSeason(season))
          .map((e) => e.spotId)
          .toSet();
      if (!ref.mounted) return;
      final savedPolyline = _decodePolyline(resolvedLock?.plannedRoutePolylineJson);

      if (resolvedLock != null && resolvedLock.isLocked && resolvedLock.missionId != null) {
        final existingTracks = await _db.getItizuTrackPoints(resolvedLock.missionId!);
        if (!ref.mounted) return;
        _trackSeq = existingTracks.isEmpty
            ? 0
            : existingTracks.map((t) => t.seq).reduce((a, b) => a > b ? a : b);
      } else {
        _trackSeq = 0;
      }

      state = state.copyWith(
        loading: false,
        catalog: catalog,
        environment: env,
        lockState: resolvedLock,
        arrivals: arrivals,
        visitedSpotIdsCurrentSeason: visited,
        routePoints: savedPolyline,
        bicycleProfile: profile,
        gpxRecordingEnabled: gpxOn,
        exportPrivacyTrimEnabled: trimOn,
        flagSecureEnabled: secureOn,
        statusBanner: banner,
      );

      _subscribeGnssEvents();

      // If a locked destination exists after task kill / reboot, resume GNSS tracking automatically.
      if (resolvedLock != null && resolvedLock.isLocked && !resolvedLock.tamperHalted) {
        await _resumeTrackingForLockedState(resolvedLock, savedPolyline);
      }
    } catch (e) {
      _initialized = false;
      if (ref.mounted) {
        state = state.copyWith(
          loading: false,
          errorMessage: 'Country Itizu の初期化に失敗しました: $e',
        );
      }
    }
  }

  /// Pressed the single blue GO button: draws the next committed rural Aichi spot,
  /// computes the offline bicycle route, seals BOTH Drift DB and hardware `.seal`, and locks screen.
  Future<bool> pressGo({
    double? originLatOverride,
    double? originLonOverride,
  }) async {
    if (!ref.mounted || !state.canPressGo) return false;
    final catalog = state.catalog!;
    if (catalog.spots.isEmpty) {
      state = state.copyWith(errorMessage: 'スポットカタログが空のため抽選できません');
      return false;
    }
    state = state.copyWith(busy: true, clearError: true, clearJustCompleted: true);

    try {
      final permOk = state.environment.hasFineLocation ||
          await _channel.requestLocationPermissions();
      if (!ref.mounted) return false;
      if (!permOk) {
        state = state.copyWith(
          busy: false,
          errorMessage: '正確な位置情報権限が必要です（オフラインGNSS 300m判定のため）',
        );
        return false;
      }

      final curLock = state.lockState;
      var season = curLock?.season ?? 1;
      var schedule = _decodeSchedule(curLock?.seasonScheduleJson);
      var commitRoot = curLock?.seasonCommitRoot ?? '';
      var spotIndex = curLock?.spotIndex ?? 0;

      // Start Season 1 or auto-rollover to Season N+1 upon completing all spots
      if (schedule.isEmpty || spotIndex < 0 || spotIndex >= schedule.length) {
        if (schedule.isNotEmpty && spotIndex >= schedule.length) {
          season += 1;
        }
        final commitRes = await _channel.generateSeasonCommitment(
          season: season,
          spotIds: catalog.spots.map((s) => s.id).toList(growable: false),
        );
        if (!ref.mounted) return false;
        commitRoot = _str(commitRes['merkleRootHex']);
        final rawItems = commitRes['items'];
        schedule = rawItems is List
            ? rawItems
                .whereType<Map<dynamic, dynamic>>()
                .map((m) {
                  final map = <String, dynamic>{};
                  m.forEach((k, v) {
                    if (k != null) map[k.toString()] = v;
                  });
                  return map;
                })
                .toList(growable: false)
            : const <Map<String, dynamic>>[];
        spotIndex = 0;
      }

      if (schedule.isEmpty || spotIndex < 0 || spotIndex >= schedule.length) {
        throw StateError('シーズンスケジュールが空のため目的地を確定できません');
      }
      final revealItem = schedule[spotIndex];
      final revealedSpotId = _str(revealItem['spotId']);
      final spot = catalog.byId(revealedSpotId) ??
          catalog.spots.firstWhere(
            (s) => !state.visitedSpotIdsCurrentSeason.contains(s.id),
            orElse: () => catalog.spots.first,
          );
      final merkleProof = await _channel.generateMerkleProof(
        season: season,
        targetIndex: spotIndex,
        items: schedule,
      );
      if (!ref.mounted) return false;

      // Origin defaults to last known GNSS or central Aichi (Nagoya) until live GNSS updates route.
      final validOverrideLat = originLatOverride != null &&
          originLatOverride.isFinite &&
          originLatOverride >= -90.0 &&
          originLatOverride <= 90.0;
      final validOverrideLon = originLonOverride != null &&
          originLonOverride.isFinite &&
          originLonOverride >= -180.0 &&
          originLonOverride <= 180.0;
      final hasLiveGnss = state.gnss.rawLat.isFinite &&
          state.gnss.rawLon.isFinite &&
          (state.gnss.rawLat != 0.0 || state.gnss.rawLon != 0.0);
      final startLat = validOverrideLat
          ? originLatOverride
          : (hasLiveGnss ? state.gnss.rawLat : 35.1709);
      final startLon = validOverrideLon
          ? originLonOverride
          : (hasLiveGnss ? state.gnss.rawLon : 136.8815);

      final geoRes = await _channel.computeGeodesicInverse(
        lat1: startLat,
        lon1: startLon,
        lat2: spot.lat,
        lon2: spot.lon,
      );
      if (!ref.mounted) return false;
      final startGeodesicM = _nonNegDouble(geoRes['distanceM'], 0.0);

      final routeRes = await _channel.computeBicycleRoute(
        startLat: startLat,
        startLon: startLon,
        targetLat: spot.lat,
        targetLon: spot.lon,
        targetElevationM: spot.elevationM,
        profile: state.bicycleProfile,
      );
      if (!ref.mounted) return false;
      final pts = _extractRoutePoints(routeRes['points']);
      final plannedDistM = _nonNegDouble(
        routeRes['totalDistanceM'] ?? routeRes['distanceM'],
        startGeodesicM,
      );
      final plannedGainM = _nonNegDouble(
        routeRes['elevationGainM'] ?? routeRes['ascentM'],
        spot.elevationM > 0 ? spot.elevationM : 0.0,
      );
      final engineMode = _str(routeRes['engineMode'], 'AICHI_CORRIDOR_FALLBACK');

      final missionId = const Uuid().v4();
      final nowMs = DateTime.now().millisecondsSinceEpoch;
      final nextSeq = (curLock?.stateSeq ?? 0) + 1;
      final chainHeadSeq = curLock?.chainHeadSeq ?? 0;
      final chainHeadSha = curLock?.chainHeadSha512.isNotEmpty == true
          ? curLock!.chainHeadSha512
          : kItizuGenesisHashSha512;

      // 1. Seal independent hardware anchor FIRST (under bounded WakeLock + fd.sync)
      final anchorRes = await _channel.commitAnchorState({
        'stateSeq': nextSeq,
        'isLocked': true,
        'tamperHalted': false,
        'tamperReason': '',
        'missionId': missionId,
        'season': season,
        'seasonCommitRoot': commitRoot,
        'spotIndex': spotIndex,
        'spotId': spot.id,
        'spotName': spot.name,
        'municipality': spot.municipality,
        'areaGroup': spot.areaGroup,
        'targetLat': spot.lat,
        'targetLon': spot.lon,
        'drawnAtUtcMs': nowMs,
        'drawnElapsedMs': 0,
        'drawnBootCount': -1,
        'chainHeadSeq': chainHeadSeq,
        'chainHeadSha512': chainHeadSha,
      });
      if (!ref.mounted) return false;

      final sealMac = _str(anchorRes['sealMacHex']);
      final sealSig = _str(anchorRes['sealEcdsaSigBase64']);
      final elapsedMs = _int(anchorRes['clockElapsedMs'] ?? anchorRes['elapsedRealtimeMs'], 0);
      final bootCount = _int(anchorRes['clockBootCount'] ?? anchorRes['bootCount'], -1);

      // 2. Commit encrypted Drift DB mirror atomically
      await _db.upsertItizuLockState(
        ItizuLockStateTableCompanion.insert(
          id: 'primary',
          stateSeq: Value(nextSeq),
          isLocked: const Value(true),
          tamperHalted: const Value(false),
          tamperReason: const Value(''),
          missionId: Value(missionId),
          season: Value(season),
          seasonCommitRoot: Value(commitRoot),
          seasonScheduleJson: Value(jsonEncode(schedule)),
          spotIndex: Value(spotIndex),
          spotId: Value(spot.id),
          spotName: Value(spot.name),
          municipality: Value(spot.municipality),
          areaGroup: Value(spot.areaGroup),
          targetLat: Value(spot.lat),
          targetLon: Value(spot.lon),
          drawnAtUtcMs: Value(nowMs),
          drawnElapsedMs: Value(elapsedMs),
          drawnBootCount: Value(bootCount),
          startLat: Value(startLat),
          startLon: Value(startLon),
          startGeodesicDistanceM: Value(startGeodesicM),
          plannedRouteDistanceM: Value(plannedDistM),
          plannedElevationGainM: Value(plannedGainM),
          plannedRoutePolylineJson: Value(jsonEncode(pts)),
          bicycleProfile: Value(state.bicycleProfile),
          merkleProofJson: Value(jsonEncode(merkleProof)),
          chainHeadSeq: Value(chainHeadSeq),
          chainHeadSha512: Value(chainHeadSha),
          sealHmacHex: Value(sealMac),
          sealEcdsaSigBase64: Value(sealSig),
          updatedAtMs: nowMs,
        ),
      );

      final persisted = await _db.getItizuLockState();
      if (!ref.mounted) return false;
      _trackSeq = 0;

      state = state.copyWith(
        busy: false,
        lockState: persisted,
        routePoints: pts,
        routeEngineMode: engineMode,
        gnss: ItizuGnssSnapshot(
          geodesicDistanceM: startGeodesicM,
          isOfflineGnss: state.environment.isOfflineNetwork,
        ),
      );

      if (persisted != null) {
        await _resumeTrackingForLockedState(persisted, pts);
      }
      return true;
    } catch (e) {
      if (ref.mounted) {
        state = state.copyWith(
          busy: false,
          errorMessage: '目的地の抽選・ロック確定に失敗しました: $e',
        );
      }
      return false;
    }
  }

  Future<void> _resumeTrackingForLockedState(
    ItizuLockStateTableData lock,
    List<List<double>> routePts,
  ) async {
    if (!ref.mounted) return;
    final spot = state.catalog?.byId(lock.spotId ?? '');
    if (lock.targetLat == null || lock.targetLon == null) return;
    try {
      await _channel.startTrackingMission(
        spotName: lock.spotName ?? spot?.name ?? '愛知の田舎',
        targetLat: lock.targetLat!,
        targetLon: lock.targetLon!,
        targetElevationM: spot?.elevationM ?? 100.0,
        horizonProfileDeg: spot?.horizonProfileDeg ?? List<double>.filled(36, 10.0),
        routePoints: routePts,
        useForegroundService: true,
      );
    } catch (e) {
      if (ref.mounted) {
        state = state.copyWith(errorMessage: 'GNSS測位の開始に失敗しました: $e');
      }
    }
  }

  void _subscribeGnssEvents() {
    unawaited(_eventSub?.cancel());
    _eventSub = _channel.events().listen(
      (event) {
        if (!ref.mounted) return;
        final type = _str(event['type']);
        if (type == 'gnss_update') {
          final snap = ItizuGnssSnapshot.fromEventMap(event);
          state = state.copyWith(gnss: snap);
          if (snap.accepted &&
              state.gpxRecordingEnabled &&
              state.isLocked &&
              snap.rawLat.isFinite &&
              snap.rawLon.isFinite) {
            final mId = state.lockState?.missionId;
            if (mId != null) {
              _trackSeq++;
              unawaited(
                _db.insertItizuTrackPoint(
                  ItizuTrackPointsTableCompanion.insert(
                    missionId: mId,
                    seq: _trackSeq,
                    timestampUtcMs: snap.utcTimeMs,
                    elapsedMs: snap.elapsedMs,
                    lat: snap.rawLat,
                    lon: snap.rawLon,
                    elevationM: _finiteNum(snap.elevationM),
                    speedMps: _finiteNum(snap.speedKmh) / 3.6,
                    accuracyM: _finiteNum(snap.weightedAccuracyM, 999.0),
                    isOfflineGnss: snap.isOfflineGnss,
                    cumulativeDistanceM: _finiteNum(snap.cumulativeDistanceM),
                  ),
                ).catchError((_) {}),
              );
            }
          }
          if (snap.unlocked && state.isLocked && !_unlockInFlight) {
            unawaited(_finalizeArrivalUnlock(snap));
          }
        } else if (type == 'gnss_stall_recovering') {
          state = state.copyWith(
            gnss: state.gnss.copyWith(
              stallRecoveries: _int(event['stallRecoveries'], state.gnss.stallRecoveries)
                  .clamp(0, 1 << 30),
              stallRecovering: true,
            ),
          );
        } else if (type == 'security_critical') {
          final reason = _str(event['reason'], 'UNKNOWN');
          state = state.copyWith(
            errorMessage: 'Secua Z2 クリティカル異常検知のため測位と解除を停止しました ($reason)',
          );
        }
      },
      onError: (_) {},
    );
  }

  Future<void> _finalizeArrivalUnlock(ItizuGnssSnapshot snap) async {
    if (!ref.mounted) return;
    final lock = state.lockState;
    if (lock == null || !lock.isLocked || lock.missionId == null) return;
    _unlockInFlight = true;
    try {
      final arrivedMs = snap.utcTimeMs > 0 ? snap.utcTimeMs : DateTime.now().millisecondsSinceEpoch;
      final drawnMs = lock.drawnAtUtcMs ?? arrivedMs;
      final durationMs = (arrivedMs - drawnMs).clamp(1000, 1000 * 60 * 60 * 24 * 365);
      final safeCumulativeM = snap.cumulativeDistanceM.isFinite && snap.cumulativeDistanceM > 0
          ? snap.cumulativeDistanceM
          : 0.0;
      final safeDistM = snap.geodesicDistanceM.isFinite && snap.geodesicDistanceM >= 0
          ? snap.geodesicDistanceM
          : 0.0;
      final avgSpeedKmh = safeCumulativeM > 0
          ? (safeCumulativeM / (durationMs / 1000.0)) * 3.6
          : 0.0;
      final maxExistingCompletion = state.arrivals.fold<int>(
        0,
        (acc, r) => r.completionNumber > acc ? r.completionNumber : acc,
      );
      final completionNum = (maxExistingCompletion > state.arrivals.length
              ? maxExistingCompletion
              : state.arrivals.length) +
          1;
      final skyJson = jsonEncode(snap.skyplot.map((s) => s.toJson()).toList());
      final prevSha = lock.chainHeadSha512.isNotEmpty
          ? lock.chainHeadSha512
          : kItizuGenesisHashSha512;

      final canonicalPayload = jsonEncode({
        'missionId': lock.missionId,
        'season': lock.season,
        'completionNumber': completionNum,
        'spotId': lock.spotId,
        'arrivedAtUtcMs': arrivedMs,
        'finalGeodesicDistanceM': double.parse(safeDistM.toStringAsFixed(2)),
        'arrivalNetworkMode': snap.isOfflineGnss ? 'OFFLINE_GNSS' : 'ONLINE_GNSS',
        'satellitesUsed': snap.satellitesUsed,
        'l5LockCount': snap.l5LockCount,
        'qzssLockCount': snap.qzssLockCount,
        'seasonCommitRoot': lock.seasonCommitRoot,
      });

      final sigRes = await _channel.signArrivalRecord(
        prevEntrySha512: prevSha,
        canonicalPayloadJson: canonicalPayload,
      );
      if (!ref.mounted) return;
      final entrySha = _str(sigRes['entrySha512']);
      final ecdsaSig = _str(sigRes['signatureBase64']);

      final nextSeq = lock.stateSeq + 1;
      final nextSpotIdx = lock.spotIndex + 1;
      final nextChainSeq = lock.chainHeadSeq + 1;

      final anchorRes = await _channel.commitAnchorState({
        'stateSeq': nextSeq,
        'isLocked': false,
        'tamperHalted': false,
        'tamperReason': '',
        'missionId': '',
        'season': lock.season,
        'seasonCommitRoot': lock.seasonCommitRoot,
        'spotIndex': nextSpotIdx,
        'spotId': '',
        'spotName': '',
        'municipality': '',
        'areaGroup': '',
        'targetLat': 0.0,
        'targetLon': 0.0,
        'drawnAtUtcMs': 0,
        'drawnElapsedMs': 0,
        'drawnBootCount': -1,
        'chainHeadSeq': nextChainSeq,
        'chainHeadSha512': entrySha,
      });
      if (!ref.mounted) return;

      final arrivalCompanion = ItizuArrivalRecordsTableCompanion.insert(
        missionId: lock.missionId!,
        season: lock.season,
        completionNumber: completionNum,
        spotId: lock.spotId ?? '',
        spotName: lock.spotName ?? '',
        municipality: lock.municipality ?? '',
        areaGroup: lock.areaGroup ?? '',
        targetLat: lock.targetLat ?? 0.0,
        targetLon: lock.targetLon ?? 0.0,
        drawnAtUtcMs: drawnMs,
        arrivedAtUtcMs: arrivedMs,
        monotonicDurationMs: durationMs,
        startLat: Value(lock.startLat),
        startLon: Value(lock.startLon),
        startGeodesicDistanceM: lock.startGeodesicDistanceM ?? 0.0,
        plannedRouteDistanceM: lock.plannedRouteDistanceM ?? 0.0,
        plannedElevationGainM: lock.plannedElevationGainM ?? 0.0,
        actualEkfDistanceM: safeCumulativeM,
        actualElevationGainM: snap.elevationGainM.isFinite ? snap.elevationGainM : 0.0,
        avgSpeedKmh: avgSpeedKmh,
        maxSpeedKmh: snap.maxSpeedKmh.isFinite ? snap.maxSpeedKmh : 0.0,
        bicycleProfile: lock.bicycleProfile,
        arrivalNetworkMode: snap.isOfflineGnss ? 'OFFLINE_GNSS' : 'ONLINE_GNSS',
        finalGeodesicDistanceM: safeDistM,
        finalWeightedAccuracyM: snap.weightedAccuracyM.isFinite ? snap.weightedAccuracyM : 999.0,
        satellitesUsed: snap.satellitesUsed,
        l5LockCount: snap.l5LockCount,
        qzssLockCount: snap.qzssLockCount,
        meanBasebandCn0DbHz: snap.meanBasebandCn0DbHz.isFinite ? snap.meanBasebandCn0DbHz : 0.0,
        spoofCheckScore: snap.spoofCheckScore.isFinite ? snap.spoofCheckScore : 1.0,
        gnssStallRecoveries: snap.stallRecoveries,
        hasGpxTrack: Value(state.gpxRecordingEnabled && _trackSeq > 0),
        skyplotJson: Value(skyJson),
        seasonCommitRoot: Value(lock.seasonCommitRoot),
        merkleProofJson: Value(lock.merkleProofJson),
        prevEntrySha512: prevSha,
        entrySha512: entrySha,
        keystoreEcdsaSigBase64: ecdsaSig,
      );

      final progressCompanion = ItizuSpotProgressTableCompanion.insert(
        season: lock.season,
        spotId: lock.spotId ?? '',
        missionId: lock.missionId!,
        completedAtUtcMs: arrivedMs,
      );

      final nextLockCompanion = ItizuLockStateTableCompanion.insert(
        id: 'primary',
        stateSeq: Value(nextSeq),
        isLocked: const Value(false),
        tamperHalted: const Value(false),
        tamperReason: const Value(''),
        missionId: const Value(null),
        season: Value(lock.season),
        seasonCommitRoot: Value(lock.seasonCommitRoot),
        seasonScheduleJson: Value(lock.seasonScheduleJson),
        spotIndex: Value(nextSpotIdx),
        spotId: const Value(null),
        spotName: const Value(null),
        municipality: const Value(null),
        areaGroup: const Value(null),
        targetLat: const Value(null),
        targetLon: const Value(null),
        drawnAtUtcMs: const Value(null),
        drawnElapsedMs: const Value(null),
        drawnBootCount: const Value(-1),
        plannedRoutePolylineJson: const Value('[]'),
        bicycleProfile: Value(state.bicycleProfile),
        merkleProofJson: const Value('[]'),
        chainHeadSeq: Value(nextChainSeq),
        chainHeadSha512: Value(entrySha),
        sealHmacHex: Value(_str(anchorRes['sealMacHex'])),
        sealEcdsaSigBase64: Value(_str(anchorRes['sealEcdsaSigBase64'])),
        updatedAtMs: arrivedMs,
      );

      await _db.recordItizuArrivalAndUpdateState(
        arrival: arrivalCompanion,
        progress: progressCompanion,
        nextLockState: nextLockCompanion,
      );

      try {
        await _channel.stopTrackingMission();
      } catch (_) {
        // Arrival is already durably committed; don't abort UI unlock transition.
      }
      if (!ref.mounted) return;
      final updatedLock = await _db.getItizuLockState();
      if (!ref.mounted) return;
      final updatedArrivals = await _db.getItizuArrivalRecords();
      if (!ref.mounted) return;
      final visited = (await _db.getItizuVisitedSpotsForSeason(lock.season))
          .map((e) => e.spotId)
          .toSet();
      if (!ref.mounted) return;
      final completed = updatedArrivals.isNotEmpty ? updatedArrivals.first : null;
      _trackSeq = 0;

      state = state.copyWith(
        lockState: updatedLock,
        arrivals: updatedArrivals,
        visitedSpotIdsCurrentSeason: visited,
        routePoints: const <List<double>>[],
        justCompletedArrival: completed,
        statusBanner: '到達記録 #$completionNum を刻印しました（次の GO が解放されました）',
      );
    } catch (e) {
      if (ref.mounted) {
        state = state.copyWith(
          errorMessage: '到達記録の刻印に失敗しました: $e',
        );
      }
    } finally {
      _unlockInFlight = false;
    }
  }

  Future<void> setBicycleProfile(String profile) async {
    if (!ref.mounted) return;
    final normalized = profile == 'gravel' ? 'gravel' : 'paved';
    final seq = ++_routeSeq;
    try {
      await _db.setItizuPref(_prefProfile, normalized);
      if (!ref.mounted || seq != _routeSeq) return;
      state = state.copyWith(bicycleProfile: normalized, clearError: true);
      final lock = state.lockState;
      if (lock != null && lock.isLocked && lock.targetLat != null && lock.targetLon != null) {
        final hasLiveGnss = state.gnss.rawLat.isFinite &&
            state.gnss.rawLon.isFinite &&
            (state.gnss.rawLat != 0.0 || state.gnss.rawLon != 0.0);
        final startLat = hasLiveGnss ? state.gnss.rawLat : (lock.startLat ?? 35.1709);
        final startLon = hasLiveGnss ? state.gnss.rawLon : (lock.startLon ?? 136.8815);
        final spot = state.activeSpot;
        final res = await _channel.computeBicycleRoute(
          startLat: startLat,
          startLon: startLon,
          targetLat: lock.targetLat!,
          targetLon: lock.targetLon!,
          targetElevationM: spot?.elevationM ?? 100.0,
          profile: normalized,
        );
        if (!ref.mounted || seq != _routeSeq) return;
        state = state.copyWith(
          routePoints: _extractRoutePoints(res['points']),
          routeEngineMode: _str(res['engineMode'], state.routeEngineMode),
        );
      }
    } catch (e) {
      if (ref.mounted) {
        state = state.copyWith(errorMessage: '自転車ルート設定の更新に失敗しました: $e');
      }
    }
  }

  Future<void> setGpxRecordingEnabled(bool enabled) async {
    if (!ref.mounted) return;
    try {
      await _db.setItizuPref(_prefGpx, enabled ? 'true' : 'false');
      if (ref.mounted) state = state.copyWith(gpxRecordingEnabled: enabled);
    } catch (e) {
      if (ref.mounted) state = state.copyWith(errorMessage: 'GPX記録設定の保存に失敗しました: $e');
    }
  }

  Future<void> setExportPrivacyTrimEnabled(bool enabled) async {
    if (!ref.mounted) return;
    try {
      await _db.setItizuPref(_prefPrivacyTrim, enabled ? 'true' : 'false');
      if (ref.mounted) state = state.copyWith(exportPrivacyTrimEnabled: enabled);
    } catch (e) {
      if (ref.mounted) state = state.copyWith(errorMessage: 'プライバシーマスク設定の保存に失敗しました: $e');
    }
  }

  Future<void> setFlagSecureEnabled(bool enabled) async {
    if (!ref.mounted) return;
    try {
      await _db.setItizuPref(_prefFlagSecure, enabled ? 'true' : 'false');
      if (!ref.mounted) return;
      await ref.read(securityChannelProvider).setScreenProtection(enabled);
      if (ref.mounted) state = state.copyWith(flagSecureEnabled: enabled);
    } catch (e) {
      if (ref.mounted) state = state.copyWith(errorMessage: '画面保護設定の切替に失敗しました: $e');
    }
  }

  Future<bool> importOfflinePack({String? overridePubKeyHex}) async {
    if (!ref.mounted || state.busy) return false;
    state = state.copyWith(busy: true, clearError: true);
    try {
      final res = await _channel.importOfflinePackFromSaf(
        pinnedPubKeyHex: overridePubKeyHex ?? kItizuPackEd25519PubKeyHex,
      );
      if (!ref.mounted) return false;
      if (res == null) {
        state = state.copyWith(busy: false);
        return false;
      }
      final env = ItizuEnvironment.fromMap(await _channel.checkEnvironment());
      if (!ref.mounted) return false;
      final version = _str(res['packVersion']).trim();
      final verLabel = version.isNotEmpty ? 'v$version' : '最新';
      state = state.copyWith(
        busy: false,
        environment: env,
        statusBanner: '愛知県オフラインパック $verLabel を署名検証・展開しました',
      );
      return true;
    } catch (e) {
      if (ref.mounted) {
        state = state.copyWith(
          busy: false,
          errorMessage: 'オフラインパック検証失敗（Fail-Close拒否）: $e',
        );
      }
      return false;
    }
  }

  Future<void> triggerAgnssPrewarm() async {
    if (!ref.mounted) return;
    try {
      final res = await _channel.triggerAgnssPrewarm();
      if (!ref.mounted) return;
      final requested = res['xtraRequested'] == true;
      state = state.copyWith(
        statusBanner: 'A-GNSS 衛星軌道更新要求を送信しました (XTRA=$requested)',
      );
    } catch (e) {
      if (ref.mounted) {
        state = state.copyWith(errorMessage: 'A-GNSS プリウォーム送信に失敗しました: $e');
      }
    }
  }

  Future<bool> openExternalGoogleMaps() async {
    final lock = state.lockState;
    if (lock == null || lock.targetLat == null || lock.targetLon == null) return false;
    try {
      return await _channel.launchExternalGoogleMaps(
        lat: lock.targetLat!,
        lon: lock.targetLon!,
      );
    } catch (e) {
      if (ref.mounted) {
        state = state.copyWith(errorMessage: '外部 Google マップの起動に失敗しました: $e');
      }
      return false;
    }
  }

  Future<void> refreshEnvironment() async {
    if (!ref.mounted) return;
    try {
      final env = ItizuEnvironment.fromMap(await _channel.checkEnvironment());
      if (ref.mounted) state = state.copyWith(environment: env);
    } catch (e) {
      if (ref.mounted) {
        state = state.copyWith(errorMessage: 'GNSS環境診断の更新に失敗しました: $e');
      }
    }
  }

  static String escapeCsvCell(String raw) {
    final cleaned = raw.replaceAll('\r', ' ').replaceAll('\n', ' ');
    final trimmedLeft = cleaned.trimLeft();
    final isFormula = trimmedLeft.isNotEmpty &&
        (trimmedLeft.startsWith('=') ||
            trimmedLeft.startsWith('+') ||
            trimmedLeft.startsWith('-') ||
            trimmedLeft.startsWith('@') ||
            cleaned.startsWith('\t'));
    final neutralized = isFormula ? "'$cleaned" : cleaned;
    return '"${neutralized.replaceAll('"', '""')}"';
  }

  Future<bool> exportArrival({
    required ItizuArrivalRecordsTableData record,
    required String format, // 'json' | 'csv' | 'gpx' | 'zero_proof'
    required bool shareInsteadOfSave,
  }) async {
    if (!ref.mounted || state.busy) return false;
    try {
      late final String content;
      late final String ext;
      late final String mime;

      switch (format) {
        case 'zero_proof':
          content = ItizuExportFormatter.buildZeroCoordinateProofJson(
            spotId: record.spotId,
            spotName: record.spotName,
            municipality: record.municipality,
            areaGroup: record.areaGroup,
            season: record.season,
            completionNumber: record.completionNumber,
            arrivedAtUtcMs: record.arrivedAtUtcMs,
            offlineGnssUnlock: record.arrivalNetworkMode == 'OFFLINE_GNSS',
            l5Verified: record.l5LockCount > 0,
            qzssVerified: record.qzssLockCount > 0,
            seasonCommitRoot: record.seasonCommitRoot,
            merkleProofJson: record.merkleProofJson,
            prevEntrySha512: record.prevEntrySha512,
            entrySha512: record.entrySha512,
            signatureBase64: record.keystoreEcdsaSigBase64,
            publicKeySpkiBase64: state.environment.publicKeySpkiBase64,
          );
          ext = 'proof.json';
          mime = 'application/json';
        case 'gpx':
          final trackRows = await _db.getItizuTrackPoints(record.missionId);
          if (!ref.mounted) return false;
          content = ItizuExportFormatter.buildGpx11(
            trackName: 'Country Itizu #${record.completionNumber} ${record.spotName}',
            points: trackRows
                .map(
                  (p) => (
                    timestampUtcMs: p.timestampUtcMs,
                    lat: p.lat,
                    lon: p.lon,
                    elevationM: p.elevationM,
                    cumulativeDistanceM: p.cumulativeDistanceM,
                  ),
                )
                .toList(),
            applyPrivacyTrim: state.exportPrivacyTrimEnabled,
          );
          ext = 'gpx';
          mime = 'application/gpx+xml';
        case 'csv':
          final buf = StringBuffer()
            ..writeln(
              'completionNumber,season,spotId,spotName,municipality,areaGroup,'
              'drawnAtUtcMs,arrivedAtUtcMs,durationSec,plannedDistM,actualDistM,'
              'actualElevGainM,avgSpeedKmh,maxSpeedKmh,networkMode,finalDistM,'
              'weightedAccM,satellitesUsed,l5LockCount,qzssLockCount,entrySha512',
            )
            ..writeln(
              '${record.completionNumber},${record.season},${escapeCsvCell(record.spotId)},'
              '${escapeCsvCell(record.spotName)},${escapeCsvCell(record.municipality)},'
              '${escapeCsvCell(record.areaGroup)},'
              '${record.drawnAtUtcMs},${record.arrivedAtUtcMs},'
              '${(record.monotonicDurationMs / 1000).round()},'
              '${_finiteNum(record.plannedRouteDistanceM).toStringAsFixed(1)},'
              '${_finiteNum(record.actualEkfDistanceM).toStringAsFixed(1)},'
              '${_finiteNum(record.actualElevationGainM).toStringAsFixed(1)},'
              '${_finiteNum(record.avgSpeedKmh).toStringAsFixed(2)},'
              '${_finiteNum(record.maxSpeedKmh).toStringAsFixed(2)},'
              '${escapeCsvCell(record.arrivalNetworkMode)},'
              '${_finiteNum(record.finalGeodesicDistanceM).toStringAsFixed(1)},'
              '${_finiteNum(record.finalWeightedAccuracyM, 999.0).toStringAsFixed(1)},'
              '${record.satellitesUsed},${record.l5LockCount},${record.qzssLockCount},'
              '${escapeCsvCell(record.entrySha512)}',
            );
          content = buf.toString();
          ext = 'csv';
          mime = 'text/csv';
        default:
          final map = <String, dynamic>{
            'schema': 'country_itizu_arrival_v1',
            'completionNumber': record.completionNumber,
            'season': record.season,
            'spotId': record.spotId,
            'spotName': record.spotName,
            'municipality': record.municipality,
            'areaGroup': record.areaGroup,
            'targetLat': _finiteNum(record.targetLat),
            'targetLon': _finiteNum(record.targetLon),
            'drawnAtUtcMs': record.drawnAtUtcMs,
            'arrivedAtUtcMs': record.arrivedAtUtcMs,
            'monotonicDurationMs': record.monotonicDurationMs,
            // Respect 500m privacy trim by omitting raw home start coords when enabled
            if (!state.exportPrivacyTrimEnabled) ...{
              'startLat': record.startLat != null && record.startLat!.isFinite
                  ? record.startLat
                  : null,
              'startLon': record.startLon != null && record.startLon!.isFinite
                  ? record.startLon
                  : null,
            },
            'privacyStartMasked': state.exportPrivacyTrimEnabled,
            'startGeodesicDistanceM': _finiteNum(record.startGeodesicDistanceM),
            'plannedRouteDistanceM': _finiteNum(record.plannedRouteDistanceM),
            'plannedElevationGainM': _finiteNum(record.plannedElevationGainM),
            'actualEkfDistanceM': _finiteNum(record.actualEkfDistanceM),
            'actualElevationGainM': _finiteNum(record.actualElevationGainM),
            'avgSpeedKmh': _finiteNum(record.avgSpeedKmh),
            'maxSpeedKmh': _finiteNum(record.maxSpeedKmh),
            'bicycleProfile': record.bicycleProfile,
            'arrivalNetworkMode': record.arrivalNetworkMode,
            'finalGeodesicDistanceM': _finiteNum(record.finalGeodesicDistanceM),
            'finalWeightedAccuracyM': _finiteNum(record.finalWeightedAccuracyM, 999.0),
            'satellitesUsed': record.satellitesUsed,
            'l5LockCount': record.l5LockCount,
            'qzssLockCount': record.qzssLockCount,
            'meanBasebandCn0DbHz': _finiteNum(record.meanBasebandCn0DbHz),
            'spoofCheckScore': _finiteNum(record.spoofCheckScore, 1.0),
            'gnssStallRecoveries': record.gnssStallRecoveries,
            'seasonCommitRoot': record.seasonCommitRoot,
            'prevEntrySha512': record.prevEntrySha512,
            'entrySha512': record.entrySha512,
            'keystoreEcdsaSigBase64': record.keystoreEcdsaSigBase64,
          };
          content = const JsonEncoder.withIndent('  ').convert(map);
          ext = 'json';
          mime = 'application/json';
      }

      final cleanedSpot = record.spotId.replaceAll(RegExp(r'[^A-Za-z0-9_-]'), '_');
      final safeSpotId = cleanedSpot.isEmpty ? 'spot' : cleanedSpot;
      final fileName = 'country_itizu_${record.completionNumber}_$safeSpotId.$ext';
      return shareInsteadOfSave
          ? await _channel.shareTemporaryExport(
              fileName: fileName,
              mimeType: mime,
              content: content,
            )
          : await _channel.exportTextToSaf(
              fileName: fileName,
              mimeType: mime,
              content: content,
            );
    } catch (e) {
      if (ref.mounted) {
        state = state.copyWith(errorMessage: '到達記録のエクスポートに失敗しました: $e');
      }
      return false;
    }
  }

  void dismissJustCompletedBanner() {
    if (!ref.mounted) return;
    state = state.copyWith(clearJustCompleted: true, clearBanner: true);
  }

  static Map<String, dynamic> _lockRowToAnchorMap(ItizuLockStateTableData row) => {
        'stateSeq': row.stateSeq,
        'isLocked': row.isLocked,
        'tamperHalted': row.tamperHalted,
        'tamperReason': row.tamperReason,
        'missionId': row.missionId ?? '',
        'season': row.season,
        'seasonCommitRoot': row.seasonCommitRoot,
        'spotIndex': row.spotIndex,
        'spotId': row.spotId ?? '',
        'spotName': row.spotName ?? '',
        'municipality': row.municipality ?? '',
        'areaGroup': row.areaGroup ?? '',
        'targetLat': row.targetLat ?? 0.0,
        'targetLon': row.targetLon ?? 0.0,
        'drawnAtUtcMs': row.drawnAtUtcMs ?? 0,
        'drawnElapsedMs': row.drawnElapsedMs ?? 0,
        'drawnBootCount': row.drawnBootCount,
        'chainHeadSeq': row.chainHeadSeq,
        'chainHeadSha512': row.chainHeadSha512,
      };

  static String? _nonEmptyOrNull(String? v) => (v == null || v.isEmpty) ? null : v;

  static List<Map<String, dynamic>> _decodeSchedule(String? raw) {
    if (raw == null || raw.isEmpty) return const <Map<String, dynamic>>[];
    try {
      final decoded = jsonDecode(raw);
      if (decoded is List) {
        return decoded
            .whereType<Map<dynamic, dynamic>>()
            .map((m) {
              final map = <String, dynamic>{};
              m.forEach((k, v) {
                if (k != null) map[k.toString()] = v;
              });
              return map;
            })
            .toList(growable: false);
      }
    } catch (_) {}
    return const <Map<String, dynamic>>[];
  }

  static List<List<double>> _decodePolyline(String? raw) {
    if (raw == null || raw.isEmpty) return const <List<double>>[];
    try {
      return _extractRoutePoints(jsonDecode(raw));
    } catch (_) {
      return const <List<double>>[];
    }
  }

  static List<List<double>> _extractRoutePoints(dynamic raw) {
    if (raw is! List) return const <List<double>>[];
    final out = <List<double>>[];
    for (final item in raw) {
      if (item is List && item.length >= 2 && item[0] is num && item[1] is num) {
        final lat = (item[0] as num).toDouble();
        final lon = (item[1] as num).toDouble();
        if (lat.isFinite &&
            lon.isFinite &&
            lat >= -90.0 &&
            lat <= 90.0 &&
            lon >= -180.0 &&
            lon <= 180.0) {
          out.add([lat, lon]);
        }
      }
    }
    return out;
  }
}
