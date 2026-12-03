import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:daytool/core/security/security_controller.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_channel.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_manifest_loader.dart';
import 'package:daytool/features/cash_drive/data/cash_drive_models.dart';
import 'package:daytool/features/cash_drive/muse_browser_plugin/muse_plugin_bundler.dart';
import 'package:daytool/features/cash_drive/muse_browser_plugin/muse_plugin_models.dart';
import 'package:daytool/features/cash_drive/state/cash_drive_controller.dart';
import 'package:daytool/features/country_itizu/data/itizu_models.dart';
import 'package:daytool/features/country_itizu/presentation/itizu_skyplot_painter.dart';
import 'package:daytool/features/country_itizu/state/itizu_controller.dart';
import 'package:daytool/features/radio/data/radio_channel.dart';
import 'package:daytool/features/radio/data/radio_models.dart';
import 'package:daytool/features/radio/state/radio_controller.dart';
import 'package:daytool/features/rocintime/data/rocintime_channel.dart';
import 'package:daytool/features/rocintime/data/rocintime_models.dart';
import 'package:daytool/features/rocintime/state/rocintime_controller.dart';
import 'package:daytool/features/simbench/data/simbench_channel.dart';
import 'package:daytool/features/simbench/data/simbench_models.dart';
import 'package:daytool/features/simbench/state/simbench_controller.dart';
import 'package:daytool/features/ss_mangan/data/ss_mangan_channel.dart';
import 'package:daytool/features/ss_mangan/data/ss_mangan_models.dart';
import 'package:daytool/features/ss_mangan/presentation/ss_mangan_shell_screen.dart';
import 'package:daytool/features/ss_mangan/state/ss_mangan_controller.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _SafeSecController extends SecurityController {
  @override
  SecurityState build() => const SecurityState();
}

class _FakeCashDriveChannel extends CashDriveChannel {
  _FakeCashDriveChannel({required this.env});

  final CashDriveEnvironment env;
  int launchCalls = 0;
  int exportCalls = 0;
  Map<String, CashDriveEntryRuntimeState> runtime = const {};

  @override
  Stream<Map<String, dynamic>> runtimeEvents() => const Stream.empty();

  @override
  Future<void> enterCashDrive() async {}

  @override
  Future<void> leaveCashDrive() async {}

  @override
  Future<CashDriveEnvironment> probeEnvironment({
    required String expectedManifestSha256,
    required String trustTier,
  }) async =>
      env;

  @override
  Future<Map<String, CashDriveEntryRuntimeState>> getRuntimeStates() async => runtime;

  @override
  Future<void> launchEntry({
    required CashDriveEntry entry,
    required String expectedManifestSha256,
    required String trustTier,
  }) async {
    launchCalls++;
  }

  @override
  Future<Map<String, dynamic>> exportSnapshotSaf({
    required String entryId,
    required Uint8List passphraseBytes,
  }) async {
    exportCalls++;
    passphraseBytes.fillRange(0, passphraseBytes.length, 0);
    return const {'bytes': 128};
  }
}

class _FakeCashDriveManifestLoader extends CashDriveManifestLoader {
  const _FakeCashDriveManifestLoader(this.result);
  final CashDriveManifestResult result;

  @override
  Future<CashDriveManifestResult> loadAndVerify({
    String expectedSha256 = '',
    int expectedEntryCount = 0,
  }) async =>
      result;
}

class _FakeRadioChannelCycle3 extends RadioChannel {
  final StreamController<RadioEngineEvent> eventCtrl =
      StreamController<RadioEngineEvent>.broadcast();
  int stopRc = 0;
  int startAircheckRc = 0;
  int stopAircheckRc = 0;

  @override
  Stream<RadioEngineEvent> events() => eventCtrl.stream;

  @override
  Future<RadioEnvironment> checkEnvironment() async => const RadioEnvironment(
        apiLevel: 36,
        is64Bit: true,
        nativeAvailable: true,
        platformSupported: true,
        allowed: true,
        reasons: [],
        recommendedUltraAllowed: true,
        deviceTotalRamMb: 8192,
        deviceModel: 'Pixel 10',
        ignoringBatteryOptimizations: true,
        isHyperOsDevice: false,
        installedPackCount: 1,
      );

  @override
  Future<RadioPackManifest> loadPackManifest() async => const RadioPackManifest();

  @override
  Future<List<InstalledRadioPack>> listPacks() async => const [];

  @override
  Future<List<SavedAircheck>> listAirchecks() async => const [];

  @override
  Future<int> startRadio({
    required int stationId,
    required RadioQualityTier qualityTier,
  }) async =>
      0;

  @override
  Future<int> stopRadio() async => stopRc;

  @override
  Future<int> startAircheck(String stationName) async => startAircheckRc;

  @override
  Future<int> stopAircheck() async => stopAircheckRc;
}

class _FakeRocinTimeChannelCycle3 extends RocinTimeChannel {
  _FakeRocinTimeChannelCycle3({
    this.inspectThrows = false,
  });

  final bool inspectThrows;
  String returnedSigHex = 'not-a-valid-96-hex';
  int deleteCalls = 0;
  int unlockCalls = 0;
  int quorumCalls = 0;
  String? lastSealedInlineName;

  @override
  Stream<RocinTimeProgressEvent> progressEvents() => const Stream.empty();

  @override
  Future<void> enterRocinTime() async {}

  @override
  Future<void> leaveRocinTime() async {}

  @override
  Future<RocinTimeEnvironment> checkEnvironment() async => const RocinTimeEnvironment(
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

  @override
  Future<RocinTimeQuorum> fetchQuorumRound({String? customRelay}) async {
    quorumCalls++;
    return const RocinTimeQuorum(
      currentRound: 35000000,
      unlockRound: 140192000,
      unlockUtcUnix: 2113344000,
      lockRounds: 105192000,
      verifiedRelays: ['https://api.drand.sh', 'https://drand.cloudflare.com'],
    );
  }

  @override
  Future<RocinTimeSealResult> sealCapsule({
    String? inlineText,
    String inlineTextName = 'letter_2036.txt',
    required List<String> mediaUris,
    required int currentRound,
    required bool timelockOnly,
    required bool acknowledgeTimelockOnly,
    Uint8List? passphrase,
    bool sanitizeMedia = true,
  }) async {
    lastSealedInlineName = inlineTextName;
    passphrase?.fillRange(0, passphrase.length, 0);
    return const RocinTimeSealResult(
      outputZipBytes: 1024,
      capsuleIdHex: 'abcd',
      protectionMode: 'two-factor-and',
      createdRound: 35000000,
      unlockRound: 140192000,
      unlockUtcUnix: 2113344000,
      geometryTier: 'MICRO',
      recoverySheet: [
        '0123-4567-89AB-CDEF',
        'GHJK-MNPQ-RSTV-WXYZ',
        '1111-2222-3333-4444',
        '5555-6666-7777-8888',
      ],
      healthySuperblocks: 3,
      healthRatio: 1.0,
      savedRelativePath: 'Download/DAYTOOL/RocinTime/test.zip',
      sourceMediaUris: ['content://media/external/images/media/1'],
      embeddedWasm: true,
    );
  }

  @override
  Future<bool> requestDeleteOriginals(List<String> uris) async {
    deleteCalls++;
    return true;
  }

  @override
  Future<List<RocinTimePickedFile>> pickCapsuleZips() async => const [
        RocinTimePickedFile(
          uri: 'content://test/capsule.zip',
          name: 'capsule.zip',
          mime: 'application/zip',
          sizeBytes: 2048,
          entryType: 1,
        ),
      ];

  @override
  Future<RocinTimeHealthSummary> inspectCapsuleHealth(String uri) async {
    if (inspectThrows) {
      throw PlatformException(code: 'CORRUPT', message: 'broken zip');
    }
    return const RocinTimeHealthSummary(
      capsuleIdHex: 'deadbeef',
      protectionMode: 'two-factor-and',
      isTestOnlyDomain: false,
      createdRound: 35000000,
      unlockRound: 140192000,
      unlockUtcUnix: 2113344000,
      usedCarving: false,
      geometryTier: 'STANDARD',
      healthySuperblockCopies: 3,
      totalShards: 128,
      healthyShards: 128,
      damagedShards: 0,
      healthRatio: 1.0,
      worstStripeMargin: 16,
      remainingBurstToleranceBytes: 4096,
      recoverable: true,
      needsRepair: false,
    );
  }

  @override
  Future<String> fetchBeaconSignature(int round, {String? customRelay}) async =>
      returnedSigHex;

  @override
  Future<RocinTimeUnlockResult> unlockCapsules({
    required List<String> uris,
    required String sigHex,
    Uint8List? passphrase,
    List<String>? recoveryLines,
  }) async {
    unlockCalls++;
    passphrase?.fillRange(0, passphrase.length, 0);
    return const RocinTimeUnlockResult(
      extractedFiles: ['letter_2036.txt'],
      exportedRelativePaths: ['Download/DAYTOOL/RocinTime/letter_2036.txt'],
      repairedShards: 0,
      usedCarving: false,
      unlockRound: 140192000,
      unlockUtcUnix: 2113344000,
    );
  }
}

class _FakeSimBenchChannelCycle3 extends SimBenchChannel {
  _FakeSimBenchChannelCycle3({
    this.saveThrows = false,
    this.launchResult = true,
    this.wipeResult = true,
  });

  final bool saveThrows;
  final bool launchResult;
  final bool wipeResult;

  int launchCalls = 0;
  int importCalls = 0;
  int exportCalls = 0;

  @override
  Stream<Map<String, dynamic>> events() => const Stream.empty();

  @override
  Future<bool> enterShell() async => true;

  @override
  Future<bool> leaveShell() async => true;

  @override
  Future<SimBenchEnvironment> probeEnvironment({required String trustTier}) async =>
      const SimBenchEnvironment(allowed: true, sdkInt: 36, is64Bit: true);

  @override
  Future<List<SimBenchPreset>> listPresets() async => kSimBenchBuiltinPresets;

  @override
  Future<List<SimBenchDiagEntry>> getZeroPiiDiagnostics() async => const [];

  @override
  Future<SimBenchConfig> saveConfig(SimBenchConfig config) async {
    if (saveThrows) throw PlatformException(code: 'IO_ERR', message: 'disk full');
    return config;
  }

  @override
  Future<bool> launchSandbox({
    required String trustTier,
    required String presetId,
    required SimBenchQualityTier tier,
  }) async {
    launchCalls++;
    return launchResult;
  }

  @override
  Future<bool> quarantineAndLaunchJson({
    required String trustTier,
    required String rawJson,
    required SimBenchQualityTier tier,
  }) async {
    importCalls++;
    return true;
  }

  @override
  Future<bool> startDualGearExport({
    required String presetId,
    required String format,
    required int fps,
    required bool lockAuthoredPhysics,
  }) async {
    exportCalls++;
    return true;
  }

  @override
  Future<bool> wipeAllData() async => wipeResult;
}

class _FakeSsManganChannelCycle3 extends SsManganChannel {
  _FakeSsManganChannelCycle3({
    required this.env,
    this.diagThrows = false,
    this.wipeThrows = false,
    this.probeThrowsOnSecond = false,
  });

  final SsManganEnvironment env;
  final bool diagThrows;
  final bool wipeThrows;
  final bool probeThrowsOnSecond;

  int probeCount = 0;
  int launchCalls = 0;
  bool? lastClearBraveApiKey;
  String? lastBraveApiKey;

  @override
  Stream<Map<String, dynamic>> stateEvents() => const Stream.empty();

  @override
  Future<void> enterShell() async {}

  @override
  Future<void> leaveShell() async {}

  @override
  Future<SsManganEnvironment> probeEnvironment({required String trustTier}) async {
    probeCount++;
    if (probeThrowsOnSecond && probeCount > 1) {
      throw StateError('transient probe failure');
    }
    return env;
  }

  @override
  Future<List<SsManganDiagEntry>> getZeroPiiDiagnostics() async {
    if (diagThrows) throw StateError('diag unavailable');
    return const [];
  }

  @override
  Future<SsManganConfig> saveConfig({
    required SsManganWebPreset webSearchPreset,
    required SsManganDohPreset dohResolver,
    String? braveApiKey,
    bool clearBraveApiKey = false,
    required String customSearxngUrl,
    required SsManganProxyType externalProxyType,
    required String externalProxyHost,
    required int externalProxyPort,
    required bool airlockDefaultEnabled,
    required bool fingerprintObserverEnabled,
    required String uBlacklistRules,
  }) async {
    lastBraveApiKey = braveApiKey;
    lastClearBraveApiKey = clearBraveApiKey;
    return env.config;
  }

  @override
  Future<void> launchSession({required String trustTier}) async {
    launchCalls++;
  }

  @override
  Future<void> wipeAllData() async {
    if (wipeThrows) throw PlatformException(code: 'WIPE_FAIL', message: 'wipe denied');
  }
}

void main() {
  group('Cash Drive regressions ([B-201]..[B-218])', () {
    test('[B-203] CashDriveManifestLoader rejects malformed pin, duplicate ids, and traversal assetPath', () {
      final badPathPayload = utf8.encode(jsonEncode({
        'schemaVersion': 1,
        'entries': [
          {
            'id': 'dup_id',
            'title': 'Test',
            'package': {
              'assetPath': '../secret/evil.cdpak',
              'sha256': 'a' * 64,
            },
          },
        ],
      }));
      final badPathSha = sha256.convert(badPathPayload).toString();
      final resBadPath = CashDriveManifestLoader.verifyRawBytes(
        Uint8List.fromList(badPathPayload),
        expectedSha256: badPathSha,
        expectedEntryCount: 1,
      );
      expect(resBadPath.verified, isFalse);

      final dupPayload = utf8.encode(jsonEncode({
        'schemaVersion': 1,
        'entries': [
          {
            'id': 'same',
            'title': 'One',
            'package': {'assetPath': 'assets/cash_drive/a.cdpak', 'sha256': 'a' * 64},
          },
          {
            'id': 'same',
            'title': 'Two',
            'package': {'assetPath': 'assets/cash_drive/b.cdpak', 'sha256': 'b' * 64},
          },
        ],
      }));
      final dupSha = sha256.convert(dupPayload).toString();
      final resDup = CashDriveManifestLoader.verifyRawBytes(
        Uint8List.fromList(dupPayload),
        expectedSha256: dupSha,
        expectedEntryCount: 2,
      );
      expect(resDup.verified, isFalse);

      final resBadPin = CashDriveManifestLoader.verifyRawBytes(
        Uint8List.fromList(dupPayload),
        expectedSha256: 'not-hex',
        expectedEntryCount: 2,
      );
      expect(resBadPin.verified, isFalse);

      final resNegCount = CashDriveManifestLoader.verifyRawBytes(
        Uint8List.fromList(dupPayload),
        expectedSha256: dupSha,
        expectedEntryCount: -1,
      );
      expect(resNegCount.verified, isFalse);
    });

    test('[B-204][B-205][B-206] CashDrive models survive NaN/Infinity/negative/wrong-type payloads', () {
      final entry = CashDriveEntry.fromJson({
        'id': 123,
        'title': 'Safe',
        'postMortem': {
          'summary': 'ok',
          'knownIssues': [null, '  issue1  ', ''],
          'shelvedYear': double.nan,
        },
        'capabilities': {
          'targetFps': double.infinity,
          'maxMemoryMb': -50,
          'maxSaveMb': 99999,
        },
        'package': {
          'assetPath': 'assets/cash_drive/a.cdpak',
          'sizeBytes': -10,
          'fileCount': double.nan,
        },
      });
      expect(entry.id, '');
      expect(entry.postMortem.knownIssues, ['issue1']);
      expect(entry.postMortem.shelvedYear, 2026);
      expect(entry.capabilities.targetFps, 60);
      expect(entry.capabilities.maxMemoryMb, 256);
      expect(entry.capabilities.maxSaveMb, 1024);
      expect(entry.packageInfo.sizeBytes, 0);
      expect(entry.packageInfo.fileCount, 0);

      final env = CashDriveEnvironment.fromMap({
        'apiLevel': double.nan,
        'minRequiredApi': -1,
        'reasons': [null, 'blocked'],
      });
      expect(env.apiLevel, 0);
      expect(env.minRequiredApi, 36);
      expect(env.reasons, ['blocked']);

      final rt = CashDriveEntryRuntimeState.fromMap({
        'entryId': 'e1',
        'launchCount': -5,
        'peakRssKb': double.infinity,
      });
      expect(rt.launchCount, 0);
      expect(rt.peakRssKb, 0);

      final cap = CashDriveFailureCapsule.fromMap({
        'capsuleId': 'c1',
        'entryId': 'e1',
        'effectiveFps': double.nan,
        'sizeBytes': -1,
      });
      expect(cap.effectiveFps, 60);
      expect(cap.sizeBytes, 0);
    });

    test('[B-208][B-209] CashDriveController fail-closes unverified launch and rejects empty passphrase', () async {
      final fakeCh = _FakeCashDriveChannel(
        env: const CashDriveEnvironment(
          apiLevel: 36,
          minRequiredApi: 36,
          is64Bit: true,
          trustTier: 'tier_b',
          platformSupported: true,
          catalogReadable: true,
          executionAllowed: true,
          reasons: [],
          manifestPinVerified: true,
          manifestSha256: '',
          mainProcessWebViewDisabled: true,
          runnerProcessVerified: true,
          brokerServiceVerified: true,
          quarantineIsolatedProcessVerified: true,
          isolationDetailJa: '',
        ),
      );
      final container = ProviderContainer(
        overrides: [
          securityControllerProvider.overrideWith(_SafeSecController.new),
          cashDriveChannelProvider.overrideWithValue(fakeCh),
          cashDriveManifestLoaderProvider.overrideWithValue(
            const _FakeCashDriveManifestLoader(
              CashDriveManifestResult(
                verified: false,
                actualSha256: '',
                entries: [],
                errorMessage: 'mismatch',
              ),
            ),
          ),
        ],
      );
      addTearDown(container.dispose);

      final ctrl = container.read(cashDriveControllerProvider.notifier);
      await ctrl.initialize();

      final sampleEntry = CashDriveEntry.fromJson({
        'id': 'some_entry',
        'title': 'Sample',
        'package': {'assetPath': 'assets/cash_drive/a.cdpak', 'sha256': 'a' * 64},
      });
      await ctrl.launchEntry(sampleEntry);
      expect(fakeCh.launchCalls, 0);
      expect(container.read(cashDriveControllerProvider).errorMessage, isNotNull);

      await ctrl.exportSnapshot('some_entry', '   ');
      expect(fakeCh.exportCalls, 0);
      expect(container.read(cashDriveControllerProvider).errorMessage, isNotNull);
    });

    test('[B-211][B-212] MusePluginPreset clamps tabs/equality and bundler sanitizes version', () {
      const p1 = MusePluginPreset();
      final clamped = p1.copyWith(maxConcurrentTabs: 99);
      expect(clamped.maxConcurrentTabs, 3);
      expect(p1.copyWith(maxConcurrentTabs: 2), equals(p1));

      final bytes = Uint8List.fromList(utf8.encode('hello-muse'));
      final entry = CashDriveEntry.fromJson({
        'id': 'muse',
        'title': 'Muse',
        'version': '1.0.0\n## INJECTED `cmd`',
        'package': {
          'assetPath': 'assets/cash_drive/muse.cdpak',
          'sha256': sha256.convert(bytes).toString(),
        },
      });
      final md = MusePluginBundler.buildBootstrapMarkdown(
        entry: entry,
        verifiedCdpakBytes: bytes,
        preset: p1,
      );
      expect(md.contains('INJECTED'), isTrue);
      expect(md.contains('\n## INJECTED'), isFalse);
      expect(md.contains('`cmd`'), isFalse);
    });
  });

  group('Country Itizu regressions ([B-219]..[B-235])', () {
    test('[B-219][B-220] ItizuSpotCatalog rejects duplicate IDs and snapshot parses both key schemas', () {
      final dupJson = utf8.encode(jsonEncode({
        'datasetVersion': 'v1',
        'spots': [
          {
            'id': 'a1',
            'name': 'Spot A',
            'municipality': '設楽町',
            'areaGroup': 'okumikawa',
            'lat': 35.1,
            'lon': 137.5,
          },
          {
            'id': 'a1',
            'name': 'Spot B',
            'municipality': '設楽町',
            'areaGroup': 'okumikawa',
            'lat': 35.2,
            'lon': 137.6,
          },
        ],
      }));
      expect(
        () => ItizuSpotCatalog.parseAndVerifyBytes(dupJson, enforcePin: false),
        throwsA(isA<ItizuSpotCatalogIntegrityException>()),
      );

      final snap = ItizuGnssSnapshot.fromEventMap({
        'geodesicDistanceM': double.nan,
        'stallRecovering': true,
        'skyplot': [
          {'constellation': 4, 'svid': 193, 'azimuthDeg': 120.0, 'elevationDeg': 55.0, 'cn0DbHz': 41.2, 'hasL5': true, 'usedInFix': true},
          {'c': 1, 's': 7, 'az': 45.0, 'el': 30.0, 'cn0': 35.0, 'l5': false, 'u': true, 'adr': true},
        ],
      });
      expect(snap.geodesicDistanceM, 0.0);
      expect(snap.stallRecovering, isTrue);
      expect(snap.skyplot.length, 2);
      expect(snap.skyplot[0].isQzss, isTrue);
      expect(snap.skyplot[0].isL5, isTrue);
      expect(snap.skyplot[1].adrValid, isTrue);
      expect(snap.copyWith(stallRecovering: false).skyplot.length, 2);
    });

    test('[B-221][B-222][B-229] ExportFormatter sanitizes XML/coords/timestamps, circleRing & CSV safe', () {
      final gpx = ItizuExportFormatter.buildGpx11(
        trackName: 'Ride\x00<test>&1',
        applyPrivacyTrim: false,
        points: const [
          (timestampUtcMs: 99999999999999999, lat: 35.17, lon: 136.88, elevationM: 12.0, cumulativeDistanceM: 100.0),
          (timestampUtcMs: 1700000000000, lat: 95.0, lon: 136.88, elevationM: 12.0, cumulativeDistanceM: 200.0),
          (timestampUtcMs: 1700000000000, lat: double.nan, lon: 136.88, elevationM: 12.0, cumulativeDistanceM: 300.0),
        ],
      );
      expect(gpx.contains('\x00'), isFalse);
      expect(gpx.contains('&lt;test&gt;&amp;1'), isTrue);
      expect('<trkpt '.allMatches(gpx).length, 1);

      final ring = ItizuExportFormatter.circleRingLonLat(
        centerLat: double.nan,
        centerLon: 136.88,
        radiusMeters: -10.0,
        segments: 0,
      );
      expect(ring.length, 4); // clamped to min 3 segments (+1 closing vertex)

      expect(ItizuController.escapeCsvCell('  =CMD()'), '"\'  =CMD()"');
      expect(ItizuController.escapeCsvCell('\t+1+1'), '"\'\t+1+1"');
    });

    testWidgets('[B-231] ItizuSkyplotArt handles non-positive/NaN size without throwing', (tester) async {
      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(
            body: Column(
              children: [
                ItizuSkyplotArt(satellites: [], size: double.nan),
                SizedBox(
                  width: 0,
                  height: 0,
                  child: ItizuSkyplotArt(satellites: [], size: 0),
                ),
              ],
            ),
          ),
        ),
      );
      expect(tester.takeException(), isNull);
    });
  });

  group('Radio regressions ([B-236]..[B-251])', () {
    test('[B-238][B-239][B-240] Radio models clamp bpmX10, non-neg counters, and active instruments', () {
      final tel = RadioTelemetry.fromJsonString(jsonEncode({
        'bpmX10': 0,
        'activeInstrumentIds': [-1, 0, 1, 2, ...List.generate(80, (i) => i)],
        'totalFrames': -10,
      }));
      expect(tel.bpmX10, 800);
      expect(tel.activeInstrumentIds.length, 64);
      expect(tel.activeInstrumentIds.every((id) => id >= 0), isTrue);
      expect(tel.totalFrames, 0);

      final pack = InstalledRadioPack.fromMap({
        'name': 'grand.pak',
        'sizeBytes': double.nan,
      });
      expect(pack.sizeBytes, 0);
    });

    test('[B-243][B-245][B-247] RadioController ignores idle telemetry, checks stopRadio rc, and hardens catalog URLs', () async {
      final fakeCh = _FakeRadioChannelCycle3()..stopRc = -7;
      final container = ProviderContainer(
        overrides: [radioChannelProvider.overrideWithValue(fakeCh)],
      );
      addTearDown(() async {
        await fakeCh.eventCtrl.close();
        container.dispose();
      });

      final ctrl = container.read(radioControllerProvider.notifier);
      await ctrl.ensureInitialized();

      // Telemetry event while not playing should be ignored.
      fakeCh.eventCtrl.add(
        RadioEngineEvent.fromMap({
          'type': 'telemetry',
          'json': jsonEncode({'bpmX10': 1400, 'totalFrames': 999}),
        }),
      );
      await Future<void>.delayed(const Duration(milliseconds: 10));
      expect(container.read(radioControllerProvider).telemetry.totalFrames, 0);

      await ctrl.startRadio();
      expect(container.read(radioControllerProvider).playing, isTrue);
      await ctrl.stopRadio();
      expect(container.read(radioControllerProvider).error, contains('-7'));

      RadioPackCatalogEntry makeEntry({required String url, required String file}) =>
          RadioPackCatalogEntry(
            tier: 'standard',
            file: file,
            format: 'pcm16',
            instruments: 40,
            regions: 120,
            totalBytes: 1024,
            sha256: 'a' * 64,
            url: url,
            bundled: false,
          );

      expect(
        RadioController.isValidPackCatalogEntry(
          makeEntry(url: 'https://cdn.example.org/packs/grand.pak', file: 'grand.pak'),
        ),
        isTrue,
      );
      expect(
        RadioController.isValidPackCatalogEntry(
          makeEntry(url: 'https://127.0.0.1/packs/grand.pak', file: 'grand.pak'),
        ),
        isFalse,
      );
      expect(
        RadioController.isValidPackCatalogEntry(
          makeEntry(url: 'https://cdn.example.org/packs/grand.pak#frag', file: 'grand.pak'),
        ),
        isFalse,
      );
      expect(
        RadioController.isValidPackCatalogEntry(
          makeEntry(url: 'https://cdn.example.org/packs/grand.pak', file: '..'),
        ),
        isFalse,
      );
    });
  });

  group('RocinTime regressions ([B-252]..[B-268])', () {
    test('[B-254][B-256][B-257] RocinTime models clamp ratio, strict quiz lines, and formatBytesHuman boundary', () {
      final h = RocinTimeHealthSummary.fromMap({
        'healthRatio': double.nan,
        'totalShards': -4,
      });
      expect(h.healthRatio, 0.0);
      expect(h.totalShards, 0);

      expect(
        verifyRecoveryQuizLocal(
          const ['0123-4567', '89AB-CDEF-GHJK-MNPQ', '1111-2222-3333-4444', '5555-6666-7777-8888'],
          const [0, 1, 2],
          const ['0123', '4567', '89AB'],
        ),
        isFalse,
      );

      expect(formatBytesHuman(-5), '0 B');
      expect(formatBytesHuman(1024 * 1024 - 1), '1.00 MiB');
      expect(formatBytesHuman(1024 * 1024 * 1024 * 1024), '1.00 TiB');
      expect(formatUtcTimestamp(0), '—');
      expect(formatUtcTimestamp(1), '1970-01-01 00:00:01 UTC');
    });

    test('[B-260][B-261][B-262][B-263][B-264] RocinTimeController relay/name/quiz/2FA/cleanup guards', () async {
      expect(RocinTimeController.isValidCustomRelayUrl(''), isTrue);
      expect(RocinTimeController.isValidCustomRelayUrl('https://api.drand.sh'), isTrue);
      expect(RocinTimeController.isValidCustomRelayUrl('http://api.drand.sh'), isFalse);
      expect(RocinTimeController.isValidCustomRelayUrl('https://127.0.0.1/relay'), isFalse);
      expect(RocinTimeController.isValidCustomRelayUrl('https://user@api.drand.sh'), isFalse);
      expect(RocinTimeController.sanitizeInlineTextName('../../evil/a\\b.txt'), isNot(contains('..')));
      expect(RocinTimeController.sanitizeInlineTextName('   '), 'letter_2036.txt');

      // [B-264] inspect error clears healthFiles
      final brokenCh = _FakeRocinTimeChannelCycle3(inspectThrows: true);
      final c1 = ProviderContainer(
        overrides: [rocinTimeChannelProvider.overrideWithValue(brokenCh)],
      );
      addTearDown(c1.dispose);
      final sub1 = c1.listen(rocinTimeControllerProvider, (_, _) {});
      addTearDown(sub1.close);
      final ctrl1 = c1.read(rocinTimeControllerProvider.notifier);
      await Future<void>.delayed(const Duration(milliseconds: 10));
      await ctrl1.pickCapsulesForHealth();
      expect(c1.read(rocinTimeControllerProvider).healthFiles, isEmpty);

      // [B-260][B-261][B-262][B-263] normal channel checks
      final okCh = _FakeRocinTimeChannelCycle3();
      final c2 = ProviderContainer(
        overrides: [rocinTimeChannelProvider.overrideWithValue(okCh)],
      );
      addTearDown(c2.dispose);
      final sub2 = c2.listen(rocinTimeControllerProvider, (_, _) {});
      addTearDown(sub2.close);
      final ctrl2 = c2.read(rocinTimeControllerProvider.notifier);
      await Future<void>.delayed(const Duration(milliseconds: 10));

      // Bad custom relay rejected without invoking native
      await ctrl2.fetchQuorum(customRelay: 'https://192.168.1.1');
      expect(okCh.quorumCalls, 0);

      await ctrl2.fetchQuorum();
      expect(okCh.quorumCalls, 1);

      final pw = Uint8List.fromList(utf8.encode('secret'));
      final sealed = await ctrl2.sealCapsule(
        inlineText: 'hello 2036',
        inlineTextName: '../nested/note.txt',
        passphrase: pw,
      );
      expect(sealed, isTrue);
      expect(pw.every((b) => b == 0), isTrue);
      expect(okCh.lastSealedInlineName, isNot(contains('/')));

      // [B-263] Delete originals blocked until quiz is confirmed
      await ctrl2.requestDeleteOriginals();
      expect(okCh.deleteCalls, 0);

      // [B-262] Bad fetched signature rejected, 2FA secret required on unlock
      await ctrl2.pickCapsulesForUnlock();
      await ctrl2.fetchSignatureForUnlock();
      expect(c2.read(rocinTimeControllerProvider).unlockSigHex, isEmpty);
      ctrl2.setUnlockSigHex('a' * 96);
      final unlockedNoSecret = await ctrl2.unlockSelected();
      expect(unlockedNoSecret, isFalse);
      expect(okCh.unlockCalls, 0);
    });
  });

  group('SimBench regressions ([B-269]..[B-284])', () {
    test('[B-271][B-272] SimBenchConfig sanitizes fromMap & copyWith values', () {
      final cfg = SimBenchConfig.fromMap({
        'slowMotionScale': double.nan,
        'exportFormat': 'exe',
        'exportFps': 999,
        'lastPresetId': '   ',
      });
      expect(cfg.slowMotionScale, 1.0);
      expect(cfg.exportFormat, 'png');
      expect(cfg.exportFps, 120);
      expect(cfg.lastPresetId, 'cpl_solar_steam_turbine');

      final updated = cfg.copyWith(slowMotionScale: 9.0, exportFps: 0, exportFormat: 'bad');
      expect(updated.slowMotionScale, 2.0);
      expect(updated.exportFps, 1);
      expect(updated.exportFormat, 'png');
    });

    test('[B-275][B-276][B-277][B-278][B-279] SimBenchController rollback, gates, validation, wipe check', () async {
      final failingSaveCh = _FakeSimBenchChannelCycle3(
        saveThrows: true,
        launchResult: false,
        wipeResult: false,
      );
      final c1 = ProviderContainer(
        overrides: [
          securityControllerProvider.overrideWith(_SafeSecController.new),
          simBenchChannelProvider.overrideWithValue(failingSaveCh),
        ],
      );
      addTearDown(c1.dispose);
      final ctrl = c1.read(simBenchControllerProvider.notifier);
      await Future<void>.delayed(const Duration(milliseconds: 20));

      // [B-275] Optimistic config rolls back on save failure
      final initialTier = c1.read(simBenchControllerProvider).config.qualityTier;
      await ctrl.updateConfig(
        c1.read(simBenchControllerProvider).config.copyWith(
              qualityTier: SimBenchQualityTier.cinemaUltra24,
            ),
      );
      expect(c1.read(simBenchControllerProvider).config.qualityTier, initialTier);

      // [B-276] launchPreset rejects empty id and preserves lastPresetId when launch fails
      expect(await ctrl.launchPreset('  '), isFalse);
      expect(failingSaveCh.launchCalls, 0);
      final prevPreset = c1.read(simBenchControllerProvider).config.lastPresetId;
      expect(await ctrl.launchPreset('mech_planetary_gears'), isFalse);
      expect(c1.read(simBenchControllerProvider).config.lastPresetId, prevPreset);

      // [B-277] importQuarantinedJson rejects empty & >2 MiB
      expect(await ctrl.importQuarantinedJson('   '), isFalse);
      expect(await ctrl.importQuarantinedJson('a' * (2 * 1024 * 1024 + 10)), isFalse);
      expect(failingSaveCh.importCalls, 0);

      // [B-278] startDualGearExport rejects invalid format & concurrent export
      expect(await ctrl.startDualGearExport(format: 'mp4'), isFalse);
      expect(failingSaveCh.exportCalls, 0);
      expect(await ctrl.startDualGearExport(format: 'png'), isTrue);
      expect(await ctrl.startDualGearExport(format: 'csv'), isFalse);
      expect(failingSaveCh.exportCalls, 1);

      // [B-279] wipeAllData checks boolean result
      await ctrl.wipeAllData();
      expect(c1.read(simBenchControllerProvider).errorMessage, isNotNull);
    });
  });

  group('SS Mangan regressions ([B-285]..[B-300])', () {
    test('[B-287][B-288][B-289] SsManganConfig blocks NAT64/6to4/Teredo/doc/discard & malformed proxy hosts', () {
      final cfg = SsManganConfig.fromMap({
        'externalProxyPort': 99999,
      });
      expect(cfg.externalProxyPort, 65535);

      expect(SsManganConfig.isValidCustomSearxngUrl('https://search.example.org/searxng'), isTrue);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://[64:ff9b::1]/'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://[2002:0a00:0001::1]/'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://[2001::1]/'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://[2001:db8::1]/'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://[100::1]/'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://.example.org/'), isFalse);
      expect(SsManganConfig.isValidCustomSearxngUrl('https://a..example.org/'), isFalse);

      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, '127.0.0.1', 9050), isTrue);
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, '[::1]', 9050), isTrue);
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, '127.0.0.1:9050', 9050), isFalse);
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, '999.0.0.1', 9050), isFalse);
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, '..proxy', 9050), isFalse);
      expect(SsManganConfig.isValidExternalProxy(SsManganProxyType.socks5, '[not-ipv6]', 9050), isFalse);
    });

    test('[B-291][B-292][B-293] SsManganController validates BYOK/uBlacklist, fail-closes launch, isolates post-op errors', () async {
      const blockedEnv = SsManganEnvironment(
        apiLevel: 36,
        minRequiredApi: 36,
        is64Bit: true,
        trustTier: 'tier_b',
        platformSupported: true,
        isolationVerified: true,
        egressVerified: false,
        vpnActive: false,
        deviceLockSecure: true,
        launchAllowed: false,
        reasons: ['no egress'],
        isolationDetailJa: '',
        config: SsManganConfig(),
      );
      final blockedCh = _FakeSsManganChannelCycle3(env: blockedEnv, wipeThrows: true);
      final c1 = ProviderContainer(
        overrides: [
          securityControllerProvider.overrideWith(_SafeSecController.new),
          ssManganChannelProvider.overrideWithValue(blockedCh),
        ],
      );
      addTearDown(c1.dispose);
      final ctrl1 = c1.read(ssManganControllerProvider.notifier);
      await Future<void>.delayed(const Duration(milliseconds: 20));

      // Fail-close launch gate
      await ctrl1.launchSession();
      expect(blockedCh.launchCalls, 0);

      // Invalid Brave key with whitespace rejected
      expect(
        await ctrl1.saveConfig(
          webSearchPreset: SsManganWebPreset.startpage,
          dohResolver: SsManganDohPreset.cloudflareOdoh,
          braveApiKey: 'bad key with spaces',
          customSearxngUrl: '',
          externalProxyType: SsManganProxyType.none,
          externalProxyHost: '',
          externalProxyPort: 0,
          airlockDefaultEnabled: true,
          fingerprintObserverEnabled: true,
          uBlacklistRules: '',
        ),
        isFalse,
      );

      // Oversized uBlacklist rejected
      expect(
        await ctrl1.saveConfig(
          webSearchPreset: SsManganWebPreset.startpage,
          dohResolver: SsManganDohPreset.cloudflareOdoh,
          customSearxngUrl: '',
          externalProxyType: SsManganProxyType.none,
          externalProxyHost: '',
          externalProxyPort: 0,
          airlockDefaultEnabled: true,
          fingerprintObserverEnabled: true,
          uBlacklistRules: 'a' * (64 * 1024 + 5),
        ),
        isFalse,
      );

      // Conflicting clearBraveApiKey resolved when new key provided
      expect(
        await ctrl1.saveConfig(
          webSearchPreset: SsManganWebPreset.startpage,
          dohResolver: SsManganDohPreset.cloudflareOdoh,
          braveApiKey: 'valid_brave_key_123',
          clearBraveApiKey: true,
          customSearxngUrl: '',
          externalProxyType: SsManganProxyType.none,
          externalProxyHost: '',
          externalProxyPort: 0,
          airlockDefaultEnabled: true,
          fingerprintObserverEnabled: true,
          uBlacklistRules: '',
        ),
        isTrue,
      );
      expect(blockedCh.lastClearBraveApiKey, isFalse);
      expect(blockedCh.lastBraveApiKey, 'valid_brave_key_123');

      // wipeAllData returns false on failure
      expect(await ctrl1.wipeAllData(), isFalse);

      // Ready env with transient post-launch/post-wipe failures still succeeds
      const readyEnv = SsManganEnvironment(
        apiLevel: 36,
        minRequiredApi: 36,
        is64Bit: true,
        trustTier: 'tier_b',
        platformSupported: true,
        isolationVerified: true,
        egressVerified: true,
        vpnActive: true,
        deviceLockSecure: true,
        launchAllowed: true,
        reasons: [],
        isolationDetailJa: '',
        config: SsManganConfig(),
      );
      final readyCh = _FakeSsManganChannelCycle3(
        env: readyEnv,
        diagThrows: true,
        probeThrowsOnSecond: true,
      );
      final c2 = ProviderContainer(
        overrides: [
          securityControllerProvider.overrideWith(_SafeSecController.new),
          ssManganChannelProvider.overrideWithValue(readyCh),
        ],
      );
      addTearDown(c2.dispose);
      final ctrl2 = c2.read(ssManganControllerProvider.notifier);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      await ctrl2.launchSession();
      expect(readyCh.launchCalls, 1);
      expect(c2.read(ssManganControllerProvider).errorMessage, isNull);
      expect(await ctrl2.wipeAllData(), isTrue);
    });

    testWidgets('[B-295][B-299] SsManganShellScreen renders without overflow at 2.0x text scale on 320px width',
        (tester) async {
      const env = SsManganEnvironment(
        apiLevel: 36,
        minRequiredApi: 36,
        is64Bit: true,
        trustTier: 'tier_b',
        platformSupported: true,
        isolationVerified: true,
        egressVerified: true,
        vpnActive: false,
        deviceLockSecure: true,
        launchAllowed: true,
        reasons: [],
        isolationDetailJa: 'OK',
        config: SsManganConfig(
          externalProxyType: SsManganProxyType.socks5,
          externalProxyHost: '127.0.0.1',
          externalProxyPort: 9050,
          hasExternalProxy: true,
        ),
      );
      final fakeCh = _FakeSsManganChannelCycle3(env: env);
      tester.view.physicalSize = const Size(320, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            securityControllerProvider.overrideWith(_SafeSecController.new),
            ssManganChannelProvider.overrideWithValue(fakeCh),
          ],
          child: MaterialApp(
            theme: DaytoolTheme.build(),
            builder: (context, child) => MediaQuery(
              data: MediaQuery.of(context).copyWith(textScaler: const TextScaler.linear(2.0)),
              child: child!,
            ),
            home: const SsManganShellScreen(),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    });
  });
}
