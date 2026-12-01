import 'dart:async';

import 'package:daytool/features/radio/data/radio_channel.dart';
import 'package:daytool/features/radio/data/radio_models.dart';
import 'package:daytool/features/radio/state/radio_controller.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeRadioChannel extends RadioChannel {
  _FakeRadioChannel({required this.env});

  final RadioEnvironment env;
  final StreamController<RadioEngineEvent> eventCtrl =
      StreamController<RadioEngineEvent>.broadcast();

  int startCalls = 0;
  int stopCalls = 0;
  int lastStation = -1;
  RadioQualityTier? lastQuality;
  int aircheckStartCalls = 0;
  int aircheckStopCalls = 0;

  @override
  Stream<RadioEngineEvent> events() => eventCtrl.stream;

  @override
  Future<RadioEnvironment> checkEnvironment() async => env;

  @override
  Future<int> startRadio({
    required int stationId,
    required RadioQualityTier qualityTier,
  }) async {
    startCalls++;
    lastStation = stationId;
    lastQuality = qualityTier;
    return 0;
  }

  @override
  Future<int> stopRadio() async {
    stopCalls++;
    return 0;
  }

  @override
  Future<int> selectStation(int stationId) async {
    lastStation = stationId;
    return 0;
  }

  @override
  Future<int> setQualityTier(RadioQualityTier tier) async {
    lastQuality = tier;
    return 0;
  }

  @override
  Future<int> startAircheck(String stationLabel) async {
    aircheckStartCalls++;
    return 0;
  }

  @override
  Future<int> stopAircheck() async {
    aircheckStopCalls++;
    return 0;
  }

  @override
  Future<List<SavedAircheck>> listAirchecks() async => const [
        SavedAircheck(
          displayName: 'DAYTOOL_Radio_Midnight_Jazz_20261201.flac',
          uri: 'content://media/external/audio/media/42',
          sizeBytes: 18 * 1024 * 1024,
          dateAddedSec: 1796112000,
        ),
      ];

  @override
  Future<List<InstalledRadioPack>> listPacks() async => const [];

  @override
  Future<RadioPackManifest> loadPackManifest() async => const RadioPackManifest();

  @override
  Future<bool> schedulePackDownload({
    required String url,
    required String fileName,
    required String sha256,
    required int estimatedBytes,
  }) async =>
      true;
}

void main() {
  const allowedEnv = RadioEnvironment(
    apiLevel: 36,
    is64Bit: true,
    nativeAvailable: true,
    platformSupported: true,
    allowed: true,
    reasons: [],
    recommendedUltraAllowed: true,
    deviceTotalRamMb: 12288,
    deviceModel: 'POCO F7',
    ignoringBatteryOptimizations: true,
    isHyperOsDevice: true,
    installedPackCount: 1,
  );

  test('starts, switches station/quality, records FLAC aircheck, and stops cleanly', () async {
    final fake = _FakeRadioChannel(env: allowedEnv);
    final container = ProviderContainer(
      overrides: [radioChannelProvider.overrideWithValue(fake)],
    );
    addTearDown(() async {
      await fake.eventCtrl.close();
      container.dispose();
    });

    // Trigger lazy init & environment check
    final ctrl = container.read(radioControllerProvider.notifier);
    await ctrl.ensureInitialized();
    await ctrl.selectStation(2);
    await ctrl.setQualityTier(RadioQualityTier.ultra);
    await ctrl.startRadio();

    var st = container.read(radioControllerProvider);
    expect(st.playing, isTrue);
    expect(st.stationId, 2);
    expect(st.qualityTier, RadioQualityTier.ultra);
    expect(fake.startCalls, 1);
    expect(fake.lastStation, 2);
    expect(fake.lastQuality, RadioQualityTier.ultra);

    // Emit telemetry event from :radio_engine
    fake.eventCtrl.add(
      RadioEngineEvent.fromMap({
        'type': 'telemetry',
        'json': '{"activeVoices":74,"bufferedScoreMs":12400,"anonPoolKb":65536,'
            '"mmapActiveKb":524288,"pitReadyCount":40,"recordedSeconds":42,'
            '"recordedChapters":3,"peakDbfs":-1.15,"shortTermLufs":-15.8,'
            '"outputMode":2,"recordingActive":true,"thermalTier":0,"qualityTier":1,'
            '"onnxActive":false,"stationId":2,"bpmX10":985,"keyPc":18,"formSection":2,'
            '"activeInstrumentIds":[19,0,25,34]}',
      }),
    );
    await Future<void>.delayed(Duration.zero);
    st = container.read(radioControllerProvider);
    expect(st.telemetry.activeVoices, 74);
    expect(st.telemetry.bpm, closeTo(98.5, 0.01));
    expect(st.telemetry.activeInstrumentIds, [19, 0, 25, 34]);

    await ctrl.toggleAircheckRecording(); // was recording=true via telemetry -> stops
    expect(fake.aircheckStopCalls, 1);

    await ctrl.toggleAircheckRecording(); // starts new aircheck
    expect(fake.aircheckStartCalls, 1);

    await ctrl.stopRadio();
    st = container.read(radioControllerProvider);
    expect(st.playing, isFalse);
    expect(st.recording, isFalse);
    expect(fake.stopCalls, 1);
  });

  test('blocks startRadio when platform gate fails (API < 36)', () async {
    const blockedEnv = RadioEnvironment(
      apiLevel: 35,
      is64Bit: true,
      nativeAvailable: false,
      platformSupported: false,
      allowed: false,
      reasons: ['Radio は Android 16 (API 36+) かつ 64-bit 端末専用です'],
      recommendedUltraAllowed: false,
      deviceTotalRamMb: 8192,
      deviceModel: 'Legacy Phone',
      ignoringBatteryOptimizations: true,
      isHyperOsDevice: false,
      installedPackCount: 0,
    );
    final fake = _FakeRadioChannel(env: blockedEnv);
    final container = ProviderContainer(
      overrides: [radioChannelProvider.overrideWithValue(fake)],
    );
    addTearDown(() async {
      await fake.eventCtrl.close();
      container.dispose();
    });

    await container.read(radioControllerProvider.notifier).ensureInitialized();

    await container.read(radioControllerProvider.notifier).startRadio();
    final st = container.read(radioControllerProvider);
    expect(st.playing, isFalse);
    expect(st.error, contains('API 36+'));
    expect(fake.startCalls, 0);
  });

  test('RadioTelemetry and label helpers handle malformed JSON and all canonical IDs safely', () {
    final fallback = RadioTelemetry.fromJsonString('{corrupted json');
    expect(fallback.activeVoices, 0);
    expect(fallback.peakDbfs, -96.0);

    expect(kCanonicalInstrumentNames.length, 40);
    expect(instrumentNameForId(0), 'Concert Grand Piano');
    expect(instrumentNameForId(39), 'Ambient Tape Drone');
    expect(instrumentNameForId(99), 'Instrument #99');
    expect(keyLabelFromCode(0x19), 'A Minor');
    expect(keyLabelFromCode(0x00), 'C Major');
    expect(formSectionLabel(3), 'Development');
  });
}
