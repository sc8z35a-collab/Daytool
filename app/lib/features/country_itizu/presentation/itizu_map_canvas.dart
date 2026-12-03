import 'dart:convert';

import 'package:maplibre/maplibre.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/theme/daytool_theme.dart';
import '../data/itizu_models.dart';

/// Injectable map canvas signature so headless widget tests can substitute a lightweight stub
/// while Android builds render the full MapLibre Native GPU Texture (`maplibre ^0.4.0`).
typedef ItizuMapCanvasBuilder = Widget Function(
  BuildContext context, {
  required double targetLat,
  required double targetLon,
  required List<List<double>> routePoints,
  required double? riderDisplayLat,
  required double? riderDisplayLon,
  required String? localPmtilesPath,
  required bool thermalPaused,
});

/// Production MapLibre Native Texture map canvas (BSD-3-Clause, GPL v3 compatible, offline PMTiles).
class ItizuMapLibreCanvas extends StatelessWidget {
  const ItizuMapLibreCanvas({
    super.key,
    required this.targetLat,
    required this.targetLon,
    required this.routePoints,
    required this.riderDisplayLat,
    required this.riderDisplayLon,
    required this.localPmtilesPath,
    required this.thermalPaused,
  });

  final double targetLat;
  final double targetLon;
  final List<List<double>> routePoints;
  final double? riderDisplayLat;
  final double? riderDisplayLon;
  final String? localPmtilesPath;
  final bool thermalPaused;

  static bool _isSafeLocalPmtilesPath(String rawPath) {
    final trimmed = rawPath.trim();
    if (trimmed.isEmpty ||
        trimmed.contains('://') ||
        trimmed.contains('\\') ||
        RegExp(r'[\x00-\x1F\x7F]').hasMatch(trimmed)) {
      return false;
    }
    final segments = trimmed.split('/');
    if (segments.any((s) => s == '..')) return false;
    return trimmed.toLowerCase().endsWith('.pmtiles');
  }

  /// Builds an offline-first minimalist MapLibre style JSON pointing to the verified local
  /// `aichi_vector.pmtiles` archive when installed (zero external tile network calls!).
  static String buildOfflineMinimalStyleJson(String? pmtilesPath) {
    final sources = <String, dynamic>{};
    final layers = <Map<String, dynamic>>[
      {
        'id': 'background',
        'type': 'background',
        'paint': {'background-color': '#F8F9FA'},
      },
    ];

    if (pmtilesPath != null && _isSafeLocalPmtilesPath(pmtilesPath)) {
      final fileUri = Uri.file(pmtilesPath.trim()).toString();
      sources['aichi_osm'] = {
        'type': 'vector',
        'url': 'pmtiles://$fileUri',
        'attribution': '© OpenStreetMap contributors',
      };
      layers.addAll([
        {
          'id': 'water',
          'type': 'fill',
          'source': 'aichi_osm',
          'source-layer': 'water',
          'paint': {'fill-color': '#DCE8F5'},
        },
        {
          'id': 'landuse_forest',
          'type': 'fill',
          'source': 'aichi_osm',
          'source-layer': 'landcover',
          'paint': {'fill-color': '#EEF3EC', 'fill-opacity': 0.75},
        },
        {
          'id': 'roads_minor',
          'type': 'line',
          'source': 'aichi_osm',
          'source-layer': 'roads',
          'paint': {'line-color': '#D8DDE2', 'line-width': 1.2},
        },
        {
          'id': 'roads_major',
          'type': 'line',
          'source': 'aichi_osm',
          'source-layer': 'roads',
          'filter': [
            'in',
            'kind',
            'major_road',
            'medium_road',
          ],
          'paint': {'line-color': '#B8C2CC', 'line-width': 2.0},
        },
        {
          'id': 'place_labels',
          'type': 'symbol',
          'source': 'aichi_osm',
          'source-layer': 'places',
          'layout': {
            'text-field': ['coalesce', ['get', 'name:ja'], ['get', 'name']],
            'text-size': 11,
          },
          'paint': {
            'text-color': '#333333',
            'text-halo-color': '#FFFFFF',
            'text-halo-width': 1.2,
          },
        },
      ]);
    }

    return jsonEncode({
      'version': 8,
      'name': 'Country Itizu Aichi Minimal',
      'sources': sources,
      'layers': layers,
    });
  }

  @override
  Widget build(BuildContext context) {
    final safeTargetLat = targetLat.isFinite ? targetLat.clamp(-90.0, 90.0) : 35.1709;
    final safeTargetLon = targetLon.isFinite ? targetLon.clamp(-180.0, 180.0) : 136.8815;
    final ringCoords = ItizuExportFormatter.circleRingLonLat(
      centerLat: safeTargetLat,
      centerLon: safeTargetLon,
      radiusMeters: 300.0,
    );
    final ringPositions = ringCoords
        .map((c) => Geographic(lon: c[0], lat: c[1]))
        .toList(growable: false);

    final routePositions = routePoints
        .where(
          (p) =>
              p.length >= 2 &&
              p[0].isFinite &&
              p[1].isFinite &&
              p[0] >= -90.0 &&
              p[0] <= 90.0 &&
              p[1] >= -180.0 &&
              p[1] <= 180.0,
        )
        .map((p) => Geographic(lon: p[1], lat: p[0]))
        .toList(growable: false);

    final validRider = riderDisplayLat != null &&
        riderDisplayLon != null &&
        riderDisplayLat!.isFinite &&
        riderDisplayLon!.isFinite &&
        riderDisplayLat! >= -90.0 &&
        riderDisplayLat! <= 90.0 &&
        riderDisplayLon! >= -180.0 &&
        riderDisplayLon! <= 180.0 &&
        (riderDisplayLat != 0.0 || riderDisplayLon != 0.0);

    final layers = <Layer<Feature<Geometry>>>[
      // 300m unlock zone ring
      PolygonLayer(
        id: 'itizu_300m_ring',
        polygons: [
          Feature<Polygon>(
            geometry: Polygon([PositionSeries.from(ringPositions)]),
          ),
        ],
        color: const Expression.literal(Color(0xFF1565C0)),
        opacity: const Expression.literal(0.14),
        outlineColor: const Expression.literal(Color(0xFF1565C0)),
      ),
      // Bicycle route polyline
      if (routePositions.length >= 2)
        PolylineLayer(
          id: 'itizu_bicycle_route',
          polylines: [
            Feature<LineString>(
              geometry: LineString.from(routePositions),
            ),
          ],
          color: const Expression.literal(Color(0xFF1565C0)),
          width: const Expression.literal(4.2),
          opacity: const Expression.literal(0.92),
        ),
      // Target rural Aichi spot pin
      CircleLayer(
        id: 'itizu_target_pin',
        points: [
          Feature<Point>(
            geometry: Point(Geographic(lon: safeTargetLon, lat: safeTargetLat)),
          ),
        ],
        radius: const Expression.literal(8.5),
        color: const Expression.literal(Color(0xFF1565C0)),
        strokeWidth: const Expression.literal(2.5),
        strokeColor: const Expression.literal(DaytoolColors.background),
      ),
      // HMM-snapped display rider position (strictly separate from raw unlock coordinates)
      if (validRider)
        CircleLayer(
          id: 'itizu_rider_dot',
          points: [
            Feature<Point>(
              geometry: Point(
                Geographic(
                  lon: riderDisplayLon!.clamp(-180.0, 180.0),
                  lat: riderDisplayLat!.clamp(-90.0, 90.0),
                ),
              ),
            ),
          ],
          radius: const Expression.literal(6.5),
          color: const Expression.literal(DaytoolColors.ink),
          strokeWidth: const Expression.literal(2.2),
          strokeColor: const Expression.literal(DaytoolColors.background),
        ),
    ];

    return MapLibreMap(
      paused: thermalPaused,
      options: MapOptions(
        style: MapStyle.json(buildOfflineMinimalStyleJson(localPmtilesPath)),
        initCamera: CameraUpdate.position(
          center: Geographic(lon: safeTargetLon, lat: safeTargetLat),
          zoom: 12.2,
        ),
        minZoom: 7,
        maxZoom: 18,
        localIdeographFontFamily: 'sans-serif',
      ),
      layers: layers,
    );
  }
}
