import 'package:flutter/services.dart';

/// Platform Channel bridge for Country Itizu (`io.github.sc8z35a.daytool/itizu`).
class ItizuChannel {
  const ItizuChannel();

  static const MethodChannel _methods = MethodChannel('io.github.sc8z35a.daytool/itizu');
  static const EventChannel _events = EventChannel('io.github.sc8z35a.daytool/itizu_events');

  static final Stream<Map<String, dynamic>> _eventsStream =
      _events.receiveBroadcastStream().map((dynamic raw) {
        if (raw is Map) {
          return raw.map((k, v) => MapEntry(k.toString(), v));
        }
        return <String, dynamic>{};
      });

  Stream<Map<String, dynamic>> events() => _eventsStream;

  Future<Map<String, dynamic>> checkEnvironment() async {
    final res = await _methods.invokeMapMethod<String, dynamic>('checkEnvironment');
    return res ?? <String, dynamic>{};
  }

  Future<bool> requestLocationPermissions() async {
    return (await _methods.invokeMethod<bool>('requestLocationPermissions')) ?? false;
  }

  Future<bool> openHyperOsSettings(String target) async {
    return (await _methods.invokeMethod<bool>(
          'openHyperOsSettings',
          {'target': target},
        )) ??
        false;
  }

  Future<Map<String, dynamic>> reconcileDualAnchor({
    required String dbStatus,
    Map<String, dynamic>? dbSnapshot,
  }) async {
    final res = await _methods.invokeMapMethod<String, dynamic>(
      'reconcileDualAnchor',
      {
        'dbStatus': dbStatus,
        'dbSnapshot': dbSnapshot,
      },
    );
    return res ?? <String, dynamic>{};
  }

  Future<Map<String, dynamic>> commitAnchorState(Map<String, dynamic> snapshot) async {
    final res = await _methods.invokeMapMethod<String, dynamic>(
      'commitAnchorState',
      {'snapshot': snapshot},
    );
    return res ?? <String, dynamic>{};
  }

  Future<Map<String, dynamic>> generateSeasonCommitment({
    required int season,
    required List<String> spotIds,
  }) async {
    final res = await _methods.invokeMapMethod<String, dynamic>(
      'generateSeasonCommitment',
      {'season': season, 'spotIds': spotIds},
    );
    return res ?? <String, dynamic>{};
  }

  Future<List<Map<String, dynamic>>> generateMerkleProof({
    required int season,
    required int targetIndex,
    required List<Map<String, dynamic>> items,
  }) async {
    final res = await _methods.invokeListMethod<dynamic>(
      'generateMerkleProof',
      {'season': season, 'targetIndex': targetIndex, 'items': items},
    );
    return (res ?? const <dynamic>[])
        .whereType<Map<dynamic, dynamic>>()
        .map((m) => m.map((k, v) => MapEntry(k.toString(), v)))
        .toList();
  }

  Future<Map<String, dynamic>> signArrivalRecord({
    required String prevEntrySha512,
    required String canonicalPayloadJson,
  }) async {
    final res = await _methods.invokeMapMethod<String, dynamic>(
      'signArrivalRecord',
      {
        'prevEntrySha512': prevEntrySha512,
        'canonicalPayloadJson': canonicalPayloadJson,
      },
    );
    return res ?? <String, dynamic>{};
  }

  Future<Map<String, dynamic>> computeGeodesicInverse({
    required double lat1,
    required double lon1,
    required double lat2,
    required double lon2,
  }) async {
    final res = await _methods.invokeMapMethod<String, dynamic>(
      'computeGeodesicInverse',
      {'lat1': lat1, 'lon1': lon1, 'lat2': lat2, 'lon2': lon2},
    );
    return res ?? <String, dynamic>{};
  }

  Future<Map<String, dynamic>> computeBicycleRoute({
    required double startLat,
    required double startLon,
    required double targetLat,
    required double targetLon,
    required double targetElevationM,
    required String profile,
  }) async {
    final res = await _methods.invokeMapMethod<String, dynamic>(
      'computeBicycleRoute',
      {
        'startLat': startLat,
        'startLon': startLon,
        'targetLat': targetLat,
        'targetLon': targetLon,
        'targetElevationM': targetElevationM,
        'profile': profile,
      },
    );
    return res ?? <String, dynamic>{};
  }

  Future<bool> startTrackingMission({
    required String spotName,
    required double targetLat,
    required double targetLon,
    required double targetElevationM,
    required List<double> horizonProfileDeg,
    required List<List<double>> routePoints,
    bool useForegroundService = true,
  }) async {
    return (await _methods.invokeMethod<bool>(
          'startTrackingMission',
          {
            'spotName': spotName,
            'targetLat': targetLat,
            'targetLon': targetLon,
            'targetElevationM': targetElevationM,
            'horizonProfileDeg': horizonProfileDeg,
            'routePoints': routePoints,
            'useForegroundService': useForegroundService,
          },
        )) ??
        false;
  }

  Future<bool> stopTrackingMission() async {
    return (await _methods.invokeMethod<bool>('stopTrackingMission')) ?? false;
  }

  Future<Map<String, dynamic>> triggerAgnssPrewarm() async {
    final res = await _methods.invokeMapMethod<String, dynamic>('triggerAgnssPrewarm');
    return res ?? <String, dynamic>{};
  }

  Future<Map<String, dynamic>?> importOfflinePackFromSaf({
    required String pinnedPubKeyHex,
  }) async {
    return _methods.invokeMapMethod<String, dynamic>(
      'importOfflinePackFromSaf',
      {'pinnedPubKeyHex': pinnedPubKeyHex},
    );
  }

  Future<bool> exportTextToSaf({
    required String fileName,
    required String mimeType,
    required String content,
  }) async {
    return (await _methods.invokeMethod<bool>(
          'exportTextToSaf',
          {'fileName': fileName, 'mimeType': mimeType, 'content': content},
        )) ??
        false;
  }

  Future<bool> shareTemporaryExport({
    required String fileName,
    required String mimeType,
    required String content,
  }) async {
    return (await _methods.invokeMethod<bool>(
          'shareTemporaryExport',
          {'fileName': fileName, 'mimeType': mimeType, 'content': content},
        )) ??
        false;
  }

  Future<bool> launchExternalGoogleMaps({
    required double lat,
    required double lon,
  }) async {
    return (await _methods.invokeMethod<bool>(
          'launchExternalGoogleMaps',
          {'lat': lat, 'lon': lon},
        )) ??
        false;
  }
}
