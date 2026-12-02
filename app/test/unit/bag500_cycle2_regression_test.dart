import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_manifest_loader.dart';
import 'package:daytool/features/cash_drive/muse_browser_plugin/muse_plugin_bundler.dart';
import 'package:daytool/features/country_itizu/data/itizu_models.dart';
import 'package:daytool/features/country_itizu/state/itizu_controller.dart';
import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/pass/data/pass_import_parser.dart';
import 'package:daytool/features/pass/data/pass_models.dart';
import 'package:daytool/features/pass/state/pass_secure_buffer.dart';
import 'package:daytool/features/radio/data/radio_channel.dart';
import 'package:daytool/features/radio/data/radio_models.dart';
import 'package:daytool/features/radio/state/radio_controller.dart';
import 'package:daytool/features/rocintime/data/rocintime_channel.dart';
import 'package:daytool/features/rocintime/data/rocintime_models.dart';
import 'package:daytool/features/rocintime/state/rocintime_controller.dart';
import 'package:daytool/features/simbench/data/simbench_channel.dart';
import 'package:daytool/features/simbench/data/simbench_models.dart';
import 'package:daytool/features/simbench/state/simbench_controller.dart';
import 'package:daytool/features/ss_mangan/data/ss_mangan_models.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeRadioChannel extends RadioChannel {
  final Completer<int> startCompleter = Completer<int>();
  int? lastSelectedStation;
  RadioQualityTier? lastTier;
  int selectStationRc = 0;

  @override
  Stream<RadioEngineEvent> events() => const Stream.empty();

  @override
  Future<int> startRadio({
    required int stationId,
    required RadioQualityTier qualityTier,
  }) =>
      startCompleter.future;

  @override
  Future<int> selectStation(int stationId) async {
    lastSelectedStation = stationId;
    return selectStationRc;
  }

  @override
  Future<int> setQualityTier(RadioQualityTier tier) async {
    lastTier = tier;
    return 0;
  }
}

class _FakeRocinTimeChannel extends RocinTimeChannel {
  @override
  Stream<RocinTimeProgressEvent> progressEvents() => const Stream.empty();

  @override
  Future<void> enterRocinTime() async {}

  @override
  Future<void> leaveRocinTime() async {}

  @override
  Future<RocinTimeEnvironment> checkEnvironment() async =>
      const RocinTimeEnvironment(
        apiLevel: 36,
        minRequiredApi: 36,
        is64Bit: true,
        platformSupported: true,
        nativeAvailable: true,
        nativeVersion: '1.0',
        nativeLoadError: '',
        secuaZ1Allowed: true,
        reasons: [],
        thermalStatus: 'normal',
        thermalShouldThrottle: false,
        freeSpaceBytes: 1024 * 1024 * 1024,
      );
}

class _FakeSimBenchChannel extends SimBenchChannel {
  const _FakeSimBenchChannel({this.exportStarts = false});
  final bool exportStarts;

  @override
  Stream<Map<String, dynamic>> events() => const Stream.empty();

  @override
  Future<bool> enterShell() async => true;

  @override
  Future<SimBenchEnvironment> probeEnvironment({required String trustTier}) async =>
      const SimBenchEnvironment(allowed: true, sdkInt: 36, is64Bit: true);

  @override
  Future<List<SimBenchPreset>> listPresets() async => kSimBenchBuiltinPresets;

  @override
  Future<List<SimBenchDiagEntry>> getZeroPiiDiagnostics() async => const [];

  @override
  Future<bool> startDualGearExport({
    required String presetId,
    required String format,
    required int fps,
    required bool lockAuthoredPhysics,
  }) async =>
      exportStarts;
}

MediaClip _testImageClip(String id, int width, int height) => MediaClip(
      id: id,
      uri: 'content://test/$id',
      displayName: '$id.jpg',
      mimeType: 'image/jpeg',
      isVideo: false,
      width: width,
      height: height,
      sourceDurationMs: 0,
      durationTicks: kDefaultImageTicks,
      trimStartTicks: 0,
      trimEndTicks: kDefaultImageTicks,
      hasAudio: false,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: false,
      requiresImagePredecode: false,
      metadataProbed: true,
    );

RadioPackCatalogEntry _packEntry({
  required String file,
  required String url,
  required String sha256,
  int totalBytes = 100,
}) =>
    RadioPackCatalogEntry(
      tier: 'ultra',
      file: file,
      format: 'pcm24',
      instruments: 40,
      regions: 100,
      totalBytes: totalBytes,
      sha256: sha256,
      url: url,
      bundled: false,
    );

void main() {
  group('BAG 500 FIX Cycle 2 regressions', () {
    test('[B-066] resolveClipDimensions handles partial zero width/height without NaN or zero output', () {
      const settings = ExportSettings(resolutionPreset: ResolutionPreset.p1080);
      final d1 = settings.resolveClipDimensions(_testImageClip('1', 0, 1080));
      final d2 = settings.resolveClipDimensions(_testImageClip('2', 1920, 0));
      expect(d1.width, greaterThan(0));
      expect(d1.height, greaterThan(0));
      expect(d2.width, greaterThan(0));
      expect(d2.height, greaterThan(0));
    });

    test('[B-069] PassSecureBuffer safely ignores post-dispose ops and handles overflow', () {
      final buf = PassSecureBuffer(capacity: 4);
      var notifications = 0;
      buf.addListener(() => notifications++);
      buf.setText('ab');
      expect(buf.byteLength, 2);
      final beforeOverflow = notifications;
      // Overflow clears prior content and notifies listeners
      buf.setText('abcdef');
      expect(buf.isEmpty, isTrue);
      expect(notifications, greaterThan(beforeOverflow));
      expect(buf.add('12345'), isFalse);

      buf.dispose();
      // Operations after dispose must not throw RangeError
      expect(buf.add('x'), isFalse);
      expect(() => buf.setText('y'), returnsNormally);
      expect(() => buf.backspace(), returnsNormally);
      expect(() => buf.clear(), returnsNormally);
      expect(buf.takeCopy(), isEmpty);
      expect(buf.reveal(), isEmpty);
    });

    test('[B-072] PassImportParser strips only leading BOM and skips empty fallback values', () {
      const txt = '\uFEFFSiteA\tpw\uFEFFmid\talice\thttps://example.com\n';
      final parsed = parsePassTxt(txt);
      expect(parsed.rows, hasLength(1));
      expect(parsed.rows.first.title, 'SiteA');
      expect(parsed.rows.first.value, 'pw\uFEFFmid');

      const jsonStr =
          '\uFEFF{"items":[{"title":"","name":"FallbackTitle","value":"","password":"p\uFEFF2"}]}';
      final parsedJson = parsePassJson(jsonStr);
      expect(parsedJson.rows, hasLength(1));
      expect(parsedJson.rows.first.title, 'FallbackTitle');
      expect(parsedJson.rows.first.value, 'p\uFEFF2');
    });

    test('[B-083] pass_models clamps negative byte/duration formatting', () {
      expect(formatBytes(-500), '0 B');
      expect(formatDuration(-1200), '0秒');
    });

    test('[B-088] CashDriveManifestLoader fails closed on non-Map entries and malformed pins', () {
      final payload = Uint8List.fromList(utf8.encode(jsonEncode({
        'schemaVersion': 1,
        'entries': ['not_a_map'],
      })));
      final digest = sha256.convert(payload).toString();
      final res = CashDriveManifestLoader.verifyRawBytes(
        payload,
        expectedSha256: digest,
        expectedEntryCount: 1,
      );
      expect(res.verified, isFalse);

      final badEntryPayload = Uint8List.fromList(utf8.encode(jsonEncode({
        'schemaVersion': 1,
        'entries': [
          {
            'id': 'demo',
            'name': 'Demo',
            'package': {'sha256': 'not_64_hex'},
          },
        ],
      })));
      final badDigest = sha256.convert(badEntryPayload).toString();
      final badRes = CashDriveManifestLoader.verifyRawBytes(
        badEntryPayload,
        expectedSha256: badDigest,
        expectedEntryCount: 1,
      );
      expect(badRes.verified, isFalse);
    });

    test('[B-089] MusePluginBundler handles short expectedSha256 without RangeError', () {
      expect(
        () => MusePluginBundler.verifyPackageBytes(
          Uint8List.fromList([1, 2, 3]),
          expectedSha256: 'abc',
        ),
        throwsA(isA<MusePluginIntegrityException>()),
      );
    });

    test('[B-093] ItizuExportFormatter guards non-finite values, segment count, and XML quotes', () {
      final ring = ItizuExportFormatter.circleRingLonLat(
        centerLat: 35.0,
        centerLon: 139.0,
        radiusMeters: 100.0,
        segments: 1,
      );
      expect(ring.length, greaterThanOrEqualTo(4)); // >= 3 segments + closure

      final nanRing = ItizuExportFormatter.circleRingLonLat(
        centerLat: double.nan,
        centerLon: 139.0,
        radiusMeters: 100.0,
      );
      expect(nanRing, isNotEmpty);
      expect(nanRing.every((p) => p[0].isFinite && p[1].isFinite), isTrue);

      final gpx = ItizuExportFormatter.buildGpx11(
        trackName: 'A&B "quoted" <tag>',
        applyPrivacyTrim: false,
        points: const [
          (
            timestampUtcMs: 1700000000000,
            lat: 35.68,
            lon: 139.76,
            elevationM: double.nan,
            cumulativeDistanceM: 500.0,
          ),
        ],
      );
      expect(gpx, contains('&quot;quoted&quot;'));
      expect(gpx, isNot(contains('NaN')));
    });

    test('[B-098] ItizuController.escapeCsvCell neutralizes CSV formula injection and escapes quotes', () {
      expect(ItizuController.escapeCsvCell('=CMD|a'), '"\'=CMD|a"');
      expect(ItizuController.escapeCsvCell('+1+2'), '"\'+1+2"');
      expect(ItizuController.escapeCsvCell('-SUM(A1)'), '"\'-SUM(A1)"');
      expect(ItizuController.escapeCsvCell('@evil'), '"\'@evil"');
      expect(ItizuController.escapeCsvCell('a,"b"\nc'), '"a,""b"" c"');
    });

    test('[B-102][B-103] RadioController validates pack entries and reconciles in-flight station changes', () async {
      const validSha = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
      expect(
        RadioController.isValidPackCatalogEntry(
          _packEntry(file: '../evil.pak', url: 'https://example.com/a.pak', sha256: validSha),
        ),
        isFalse,
      );
      expect(
        RadioController.isValidPackCatalogEntry(
          _packEntry(file: 'ok.pak', url: 'http://example.com/ok.pak', sha256: validSha),
        ),
        isFalse,
      );
      expect(
        RadioController.isValidPackCatalogEntry(
          _packEntry(file: 'ok.pak', url: 'https://example.com/ok.pak', sha256: 'short'),
        ),
        isFalse,
      );
      expect(
        RadioController.isValidPackCatalogEntry(
          _packEntry(file: 'ok.pak', url: 'https://example.com/ok.pak', sha256: validSha),
        ),
        isTrue,
      );

      final fake = _FakeRadioChannel();
      final container = ProviderContainer(
        overrides: [radioChannelProvider.overrideWithValue(fake)],
      );
      addTearDown(container.dispose);

      final ctrl = container.read(radioControllerProvider.notifier);
      final startFuture = ctrl.startRadio();
      // User changes station & tier while startRadio is still awaiting native start.
      await ctrl.selectStation(2);
      await ctrl.setQualityTier(RadioQualityTier.ultra);
      fake.startCompleter.complete(0);
      await startFuture;

      expect(fake.lastSelectedStation, 2);
      expect(fake.lastTier, RadioQualityTier.ultra);
    });

    test('[B-104] RadioTelemetry and SavedAircheck sanitize negative ints and malformed inputs', () {
      final t = RadioTelemetry.fromJsonString(jsonEncode({
        'xrunCount': -3,
        'recordedSeconds': -10,
        'activeVoices': -1,
        'peakDbfs': -12.5,
      }));
      expect(t.xrunCount, 0);
      expect(t.recordedSeconds, 0);
      expect(t.activeVoices, 0);
      expect(t.peakDbfs, -12.5);

      final a = SavedAircheck.fromMap({
        'sizeBytes': -42,
        'dateAddedSec': -5,
      });
      expect(a.sizeBytes, 0);
      expect(a.dateAddedSec, 0);
    });

    test('[B-107] rocintime_models rejects duplicate quiz indices and guards overflow/negatives', () {
      const sheet = [
        '0123-4567-89AB-CDEF',
        'GHJK-MNPQ-RSTV-WXYZ',
        '1010-2222-3333-4444',
        '5555-6666-7777-8888',
      ];
      expect(verifyRecoveryQuizLocal(sheet, [0, 0, 0], ['0123', '0123', '0123']), isFalse);
      expect(verifyRecoveryQuizLocal(sheet, [0, 8, 8], ['0123', '1010', '1010']), isFalse);
      expect(formatBytesHuman(-100), '0 B');
      expect(formatUtcTimestamp(999999999999999), '—');
      final health = RocinTimeHealthSummary.fromMap({
        'health_ratio': double.nan,
        'unlock_utc_unix': 999999999999999,
      });
      expect(health.healthRatio, 0.0);
      expect(() => health.unlockUtcDateTime, returnsNormally);
    });

    test('[B-109][B-110] RocinTimeController wipes passphrase on early returns and guards removePickedMedia bounds', () async {
      final container = ProviderContainer(
        overrides: [rocinTimeChannelProvider.overrideWithValue(_FakeRocinTimeChannel())],
      );
      addTearDown(container.dispose);

      final ctrl = container.read(rocinTimeControllerProvider.notifier);
      expect(() => ctrl.removePickedMedia(-1), returnsNormally);
      expect(() => ctrl.removePickedMedia(99), returnsNormally);

      final pw1 = Uint8List.fromList([1, 2, 3, 4]);
      final sealed = await ctrl.sealCapsule(inlineText: 'hi', passphrase: pw1);
      expect(sealed, isFalse);
      expect(pw1.every((b) => b == 0), isTrue);

      final pw2 = Uint8List.fromList([5, 6, 7, 8]);
      await ctrl.unlockSelected(passphrase: pw2);
      expect(pw2.every((b) => b == 0), isTrue);
    });

    test('[B-113] SimBench models guard NaN slowMotionScale and double-typed ints', () {
      final cfg = SimBenchConfig.fromMap({
        'slowMotionScale': double.nan,
        'exportFps': 24.0,
      });
      expect(cfg.slowMotionScale, 1.0);
      expect(cfg.exportFps, 24);

      final env = SimBenchEnvironment.fromMap({
        'sdkInt': 36.0,
        'memoryCapMb': 512.0,
        'presetCount': 30.0,
      });
      expect(env.sdkInt, 36);
      expect(env.memoryCapMb, 512);
      expect(env.presetCount, 30);

      final diag = SimBenchDiagEntry.fromMap({'timestampMs': 1700000000000.0, 'code': 'OK'});
      expect(diag.timestampMs, 1700000000000);
    });

    test('[B-115] SimBenchController clears stuck exportProgressPercent when export fails to start', () async {
      final container = ProviderContainer(
        overrides: [
          simBenchChannelProvider.overrideWithValue(
            const _FakeSimBenchChannel(exportStarts: false),
          ),
        ],
      );
      addTearDown(container.dispose);

      final ctrl = container.read(simBenchControllerProvider.notifier);
      final ok = await ctrl.startDualGearExport(presetId: 'mech_planetary_gears');
      expect(ok, isFalse);
      final st = container.read(simBenchControllerProvider);
      expect(st.exportProgressPercent, isNull);
      expect(st.exportStage, isNull);
      expect(st.errorMessage, isNotNull);
    });

    test('[B-118] SsManganConfig blocks RFC1918/CGNAT/IPv6/query SSRF bypasses and malformed proxy hosts', () {
      expect(SsManganConfig.isValidCustomSearxngUrl('https://172.16.0.1'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://172.31.255.254'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://100.64.0.1'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://0.0.0.0'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://[::1]/'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://[fc00::1]/'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://[fe80::1]/'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://[::ffff:127.0.0.1]/'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://localhost?.com'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://sub.localhost'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://0177.0.0.1'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://search.example.org/searxng'), isTrue);

      expect(
        SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, 'http://127.0.0.1', 9050),
        isFalse,
      );
      expect(
        SsManganConfig.isValidExternalProxy(SsManganProxyType.http, 'user@127.0.0.1', 8118),
        isFalse,
      );
    });
  });
}
