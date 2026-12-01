import 'dart:async';
import 'dart:io';

import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/platform/itizu_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/country_itizu/data/itizu_models.dart';
import 'package:daytool/features/country_itizu/presentation/country_itizu_shell_screen.dart';
import 'package:daytool/features/country_itizu/state/itizu_controller.dart';
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _WidgetFakeItizuChannel extends ItizuChannel {
  _WidgetFakeItizuChannel({
    required this.hasPack,
    this.tamperHalt = false,
  });

  final bool hasPack;
  final bool tamperHalt;
  final StreamController<Map<String, dynamic>> _events =
      StreamController<Map<String, dynamic>>.broadcast();

  @override
  Stream<Map<String, dynamic>> events() => _events.stream;

  @override
  Future<Map<String, dynamic>> checkEnvironment() async => <String, dynamic>{
        'apiLevel': 36,
        'is64Bit': true,
        'manufacturer': 'Xiaomi',
        'model': 'POCO F7',
        'isXiaomiHyperOs': true,
        'hasFineLocation': true,
        'gpsProviderEnabled': true,
        'hasBarometer': false,
        'hasGnssMeasurements': true,
        'isOfflineNetwork': true,
        'isIgnoringBatteryOptimizations': true,
        'locationPowerSaverMode': 0,
        'thermalStatus': 0,
        'thermalHeadroom': 0.2,
        'keystoreProtection': 'StrongBox',
        'publicKeySpkiBase64': 'WIDGET_SPKI',
        if (hasPack)
          'installedPack': <String, dynamic>{
            'packId': 'aichi_offline_pack_v1',
            'packVersion': '2026.12.01',
            'osmSnapshotDate': '2026-11-30',
            'attribution': '© OpenStreetMap contributors (ODbL 1.0)',
            'pmtilesPath': '/tmp/aichi.pmtiles',
            'hasGraph': true,
            'hasHorizonTable': true,
            'totalBytes': 95000000,
          },
      };

  @override
  Future<bool> requestLocationPermissions() async => true;

  @override
  Future<Map<String, dynamic>> reconcileDualAnchor({
    required String dbStatus,
    Map<String, dynamic>? dbSnapshot,
  }) async {
    if (tamperHalt) {
      return <String, dynamic>{
        'action': 'TAMPER_HALT',
        'snapshot': <String, dynamic>{
          'stateSeq': 5,
          'isLocked': true,
          'tamperHalted': true,
          'tamperReason': 'SEAL_SIGNATURE_INVALID',
        },
      };
    }
    return <String, dynamic>{'action': 'FRESH_INITIAL'};
  }

  @override
  Future<Map<String, dynamic>> commitAnchorState(Map<String, dynamic> snapshot) async =>
      <String, dynamic>{
        'sealMacHex': 'mac_widget',
        'sealEcdsaSigBase64': 'sig_widget',
        'bootCount': 3,
        'elapsedRealtimeMs': 10000,
      };

  @override
  Future<Map<String, dynamic>> generateSeasonCommitment({
    required int season,
    required List<String> spotIds,
  }) async =>
      <String, dynamic>{
        'merkleRootHex': 'root_widget_$season',
        'items': <Map<String, dynamic>>[
          for (var i = 0; i < spotIds.length; i++)
            <String, dynamic>{
              'index': i,
              'spotId': spotIds[i],
              'saltHex': 'aa' * 32,
              'leafHashHex': 'leaf_$i',
            },
        ],
      };

  @override
  Future<List<Map<String, dynamic>>> generateMerkleProof({
    required int season,
    required int targetIndex,
    required List<Map<String, dynamic>> items,
  }) async =>
      <Map<String, dynamic>>[
        <String, dynamic>{'position': 'right', 'hashHex': 'sibling_$targetIndex'},
      ];

  @override
  Future<Map<String, dynamic>> computeGeodesicInverse({
    required double lat1,
    required double lon1,
    required double lat2,
    required double lon2,
  }) async =>
      <String, dynamic>{
        'distanceM': 30000.0,
        'azimuthDeg': 80.0,
      };

  @override
  Future<Map<String, dynamic>> computeBicycleRoute({
    required double startLat,
    required double startLon,
    required double targetLat,
    required double targetLon,
    required double targetElevationM,
    required String profile,
  }) async =>
      <String, dynamic>{
        'engineMode': 'OFFLINE_ASTAR_GRAPH',
        'totalDistanceM': 31200.0,
        'elevationGainM': 410.0,
        'estimatedMinutes': 125,
        'points': <List<double>>[
          <double>[startLon, startLat],
          <double>[targetLon, targetLat],
        ],
      };

  @override
  Future<bool> startTrackingMission({
    required String spotName,
    required double targetLat,
    required double targetLon,
    required double targetElevationM,
    required List<double> horizonProfileDeg,
    required List<List<double>> routePoints,
    bool useForegroundService = true,
  }) async =>
      true;

  @override
  Future<bool> stopTrackingMission() async => true;

  void dispose() => _events.close();
}

ItizuSpotCatalog _loadCatalog() => ItizuSpotCatalog.parseAndVerifyBytes(
      File('assets/itizu/aichi_spots_v1.json').readAsBytesSync(),
    );

Widget _buildHost({
  required AppDatabase db,
  required ItizuChannel channel,
  required ItizuSpotCatalog catalog,
}) {
  return ProviderScope(
    overrides: [
      appDatabaseProvider.overrideWithValue(db),
      itizuChannelProvider.overrideWithValue(channel),
    ],
    child: MaterialApp(
      theme: DaytoolTheme.build(),
      home: CountryItizuShellScreen(
        overrideCatalog: catalog,
        mapCanvasBuilder: (
          context, {
          required targetLat,
          required targetLon,
          required routePoints,
          required riderDisplayLat,
          required riderDisplayLon,
          required localPmtilesPath,
          required thermalPaused,
        }) =>
            Container(
          key: const ValueKey('test_map_stub'),
          color: DaytoolColors.surface,
          alignment: Alignment.center,
          child: Text('MAP_STUB:${targetLat.toStringAsFixed(3)}'),
        ),
      ),
    ),
  );
}

void main() {
  testWidgets('Idle minimalism shows single Blue GO button and top-right ... menu reveals all 7 name meanings',
      (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);
    final ch = _WidgetFakeItizuChannel(hasPack: true);
    addTearDown(ch.dispose);

    await tester.pumpWidget(_buildHost(db: db, channel: ch, catalog: _loadCatalog()));
    await tester.pumpAndSettle();

    expect(find.byKey(const ValueKey('itizu_blue_go_button')), findsOneWidget);
    expect(find.text('GO'), findsOneWidget);
    expect(find.byKey(const ValueKey('itizu_overflow_menu')), findsOneWidget);

    // Open top-right tiny `...` menu -> 名称「Country Itizu」の由来（7つの意味）
    await tester.tap(find.byKey(const ValueKey('itizu_overflow_menu')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('itizu_menu_meanings')));
    await tester.pumpAndSettle();

    // Verify all 7 meanings including 一途（ITIZU） (scroll inside DraggableScrollableSheet)
    expect(find.textContaining('Country  —  田舎'), findsOneWidget);
    expect(find.textContaining('Count  —  カウントする'), findsOneWidget);
    expect(find.textContaining('Aichi（Iti）  —  愛知'), findsOneWidget);
    await tester.drag(find.byType(ListView), const Offset(0, -400));
    await tester.pumpAndSettle();
    expect(find.textContaining('愛知の地図  —  Aichi + Tizu'), findsOneWidget);
    expect(find.textContaining('I TIZU  —  私の地図'), findsOneWidget);
    expect(find.textContaining("aichi's  —  愛知たち"), findsOneWidget);
    expect(find.textContaining('一途（ITIZU）  —  いちず'), findsOneWidget);
  });

  testWidgets('GO stays locked when offline pack is missing (Q21:A)', (tester) async {
    final dbNoPack = AppDatabase(NativeDatabase.memory());
    addTearDown(dbNoPack.close);
    final chNoPack = _WidgetFakeItizuChannel(hasPack: false);
    addTearDown(chNoPack.dispose);

    await tester.pumpWidget(_buildHost(db: dbNoPack, channel: chNoPack, catalog: _loadCatalog()));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('itizu_initial_pack_setup_btn')), findsOneWidget);
    // Tapping disabled GO must NOT lock
    await tester.tap(find.byKey(const ValueKey('itizu_blue_go_button')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('test_map_stub')), findsNothing);
  });

  testWidgets('Tapping GO when offline pack is verified locks fixed map with zero cancel/reroll UI',
      (tester) async {
    final dbReady = AppDatabase(NativeDatabase.memory());
    addTearDown(dbReady.close);
    final chReady = _WidgetFakeItizuChannel(hasPack: true);
    addTearDown(chReady.dispose);

    await tester.pumpWidget(_buildHost(db: dbReady, channel: chReady, catalog: _loadCatalog()));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const ValueKey('itizu_blue_go_button')));
    await tester.pumpAndSettle();

    expect(find.byKey(const ValueKey('test_map_stub')), findsOneWidget);
    expect(find.byKey(const ValueKey('itizu_gnss_chip')), findsOneWidget);
    // Strict anti-reset UX: zero cancel/reroll/skip buttons exist
    expect(find.text('キャンセル'), findsNothing);
    expect(find.text('引き直す'), findsNothing);
    expect(find.text('スキップ'), findsNothing);
    expect(find.text('リセット'), findsNothing);

    // Tapping minimal GNSS chip opens RF/satellite inspector sheet
    await tester.tap(find.byKey(const ValueKey('itizu_gnss_chip')));
    await tester.pumpAndSettle();
    expect(find.text('GNSS RF / 衛星品質・HyperOS 3 測位持続診断'), findsOneWidget);
  });

  testWidgets('TAMPER_HALT renders strict Fail-Close screen', (tester) async {
    final db = AppDatabase(NativeDatabase.memory());
    addTearDown(db.close);
    final ch = _WidgetFakeItizuChannel(hasPack: true, tamperHalt: true);
    addTearDown(ch.dispose);

    await tester.pumpWidget(_buildHost(db: db, channel: ch, catalog: _loadCatalog()));
    await tester.pumpAndSettle();

    expect(find.text('整合性異常によりフェイルクローズ停止中'), findsOneWidget);
    expect(find.byKey(const ValueKey('itizu_blue_go_button')), findsNothing);
  });
}
