import 'dart:convert';

enum RadioQualityTier {
  standard(0, 'Standard', '5〜7%/時目安・48–64音・16-bit・省電力Offload'),
  ultra(1, 'Ultra', '10〜16%/時目安・96–128音・24-bit・最高音質ミキサー');

  const RadioQualityTier(this.nativeCode, this.label, this.specSummary);

  final int nativeCode;
  final String label;
  final String specSummary;

  static RadioQualityTier fromCode(int code) =>
      code == 1 ? RadioQualityTier.ultra : RadioQualityTier.standard;
}

class RadioStation {
  const RadioStation({
    required this.id,
    required this.name,
    required this.genre,
    required this.description,
  });

  final int id;
  final String name;
  final String genre;
  final String description;
}

const List<RadioStation> kRadioStations = [
  RadioStation(
    id: 0,
    name: 'Nocturne Piano & Strings',
    genre: 'Neoclassical',
    description: 'コンサートグランド・ソロ弦・ハープの静謐な室内楽',
  ),
  RadioStation(
    id: 1,
    name: 'Chamber Orchestra',
    genre: 'Classical',
    description: '木管・弦楽アンサンブル・ホルンの王道クラシック編成',
  ),
  RadioStation(
    id: 2,
    name: 'Midnight Jazz Lounge',
    genre: 'Jazz',
    description: 'テナーサックス・ミュートトランペット・ウッドベースの夜曲',
  ),
  RadioStation(
    id: 3,
    name: 'Acoustic World & Winds',
    genre: 'World / Folk',
    description: 'アルトフルート・クラシックギター・箏・マリンバの有機的響き',
  ),
  RadioStation(
    id: 4,
    name: 'Cinematic Horizon',
    genre: 'Orchestral Ambient',
    description: 'フレンチホルン・チェロ群・合唱・大編成サウンドスケープ',
  ),
];

/// Canonical 40-instrument names mirroring `cpp/radio_core/src/composer/music_types.hpp`.
const List<String> kCanonicalInstrumentNames = [
  'Concert Grand Piano',
  'Felt Upright Piano',
  'Warm Electric Piano',
  'Concert Vibraphone',
  'Celesta',
  'Chamber Pipe Organ',
  'Solo Violin',
  'Violins I Section',
  'Violins II Section',
  'Viola Section',
  'Solo Cello',
  'Celli Ensemble',
  'Pizzicato Strings',
  'Concert Flute',
  'Alto Flute',
  'Orchestral Oboe',
  'English Horn',
  'Bb Clarinet',
  'Bassoon',
  'Tenor Saxophone',
  'French Horn',
  'Muted Trumpet',
  'Tenor Trombone',
  'Flugelhorn',
  'Concert Tuba',
  'Acoustic Upright Bass',
  'Contrabass Arco',
  'Warm Fingered Bass',
  'Sub Analog Bass',
  'Nylon Classical Guitar',
  'Hollowbody Jazz Guitar',
  'Concert Harp',
  'Koto Ensemble',
  'Rosewood Marimba',
  'Jazz Brush Drum Kit',
  'Orchestral Timpani',
  'World Hand Percussion',
  'Warm Glass Pad',
  'Ethereal Choir Aah',
  'Ambient Tape Drone',
];

String instrumentNameForId(int id) {
  if (id >= 0 && id < kCanonicalInstrumentNames.length) {
    return kCanonicalInstrumentNames[id];
  }
  return 'Instrument #$id';
}

String formSectionLabel(int sectionCode) {
  return switch (sectionCode) {
    0 => 'Intro',
    1 => 'Theme A',
    2 => 'Bridge B',
    3 => 'Development',
    4 => 'Coda',
    _ => 'Theme A',
  };
}

String keyLabelFromCode(int keyPc) {
  const names = ['C', 'Db', 'D', 'Eb', 'E', 'F', 'Gb', 'G', 'Ab', 'A', 'Bb', 'B'];
  final pc = (keyPc & 0x0F) % 12;
  final minor = (keyPc & 0x10) != 0;
  return '${names[pc]} ${minor ? 'Minor' : 'Major'}';
}

String outputModeLabel(int modeCode) {
  return switch (modeCode) {
    1 => 'PCM Offload（省電力バースト）',
    2 => 'Direct 24-bit 録音同期',
    3 => 'Direct PCM',
    _ => '待機中',
  };
}

String thermalTierLabel(int tierCode) {
  return switch (tierCode) {
    1 => 'Light（軽度抑制）',
    2 => 'Moderate（中度抑制）',
    3 => 'Severe（連続フォールバック）',
    _ => 'Normal（通常）',
  };
}

class RadioEnvironment {
  const RadioEnvironment({
    required this.apiLevel,
    required this.is64Bit,
    required this.nativeAvailable,
    required this.platformSupported,
    required this.allowed,
    required this.reasons,
    required this.recommendedUltraAllowed,
    required this.deviceTotalRamMb,
    required this.deviceModel,
    required this.ignoringBatteryOptimizations,
    required this.isHyperOsDevice,
    required this.installedPackCount,
    this.isPlaying = false,
    this.isRecording = false,
  });

  final int apiLevel;
  final bool is64Bit;
  final bool nativeAvailable;
  final bool platformSupported;
  final bool allowed;
  final List<String> reasons;
  final bool recommendedUltraAllowed;
  final int deviceTotalRamMb;
  final String deviceModel;
  final bool ignoringBatteryOptimizations;
  final bool isHyperOsDevice;
  final int installedPackCount;
  final bool isPlaying;
  final bool isRecording;

  factory RadioEnvironment.fromMap(Map<Object?, Object?> map) {
    final rawReasons = (map['reasons'] as List?) ?? const [];
    return RadioEnvironment(
      apiLevel: (map['apiLevel'] as num?)?.toInt() ?? 0,
      is64Bit: map['is64Bit'] == true,
      nativeAvailable: map['nativeAvailable'] == true,
      platformSupported: map['platformSupported'] == true,
      allowed: map['allowed'] == true,
      reasons: rawReasons.map((e) => e.toString()).toList(growable: false),
      recommendedUltraAllowed: map['recommendedUltraAllowed'] == true,
      deviceTotalRamMb: (map['deviceTotalRamMb'] as num?)?.toInt() ?? 0,
      deviceModel: map['deviceModel']?.toString() ?? '',
      ignoringBatteryOptimizations: map['ignoringBatteryOptimizations'] == true,
      isHyperOsDevice: map['isHyperOsDevice'] == true,
      installedPackCount: (map['installedPackCount'] as num?)?.toInt() ?? 0,
      isPlaying: map['isPlaying'] == true,
      isRecording: map['isRecording'] == true,
    );
  }
}

class RadioTelemetry {
  const RadioTelemetry({
    this.xrunCount = 0,
    this.totalFrames = 0,
    this.activeVoices = 0,
    this.bufferedScoreMs = 0,
    this.lastInferMs = 0,
    this.anonPoolKb = 0,
    this.mmapActiveKb = 0,
    this.pitReadyCount = 0,
    this.recordedSeconds = 0,
    this.recordedChapters = 0,
    this.peakDbfs = -96.0,
    this.shortTermLufs = -24.0,
    this.outputMode = 0,
    this.recordingActive = false,
    this.fallbackActive = false,
    this.thermalTier = 0,
    this.qualityTier = 0,
    this.onnxActive = false,
    this.stationId = 0,
    this.bpmX10 = 800,
    this.keyPc = 9,
    this.formSection = 0,
    this.activeInstrumentIds = const [],
  });

  final int xrunCount;
  final int totalFrames;
  final int activeVoices;
  final int bufferedScoreMs;
  final int lastInferMs;
  final int anonPoolKb;
  final int mmapActiveKb;
  final int pitReadyCount;
  final int recordedSeconds;
  final int recordedChapters;
  final double peakDbfs;
  final double shortTermLufs;
  final int outputMode;
  final bool recordingActive;
  final bool fallbackActive;
  final int thermalTier;
  final int qualityTier;
  final bool onnxActive;
  final int stationId;
  final int bpmX10;
  final int keyPc;
  final int formSection;
  final List<int> activeInstrumentIds;

  double get bpm => bpmX10 / 10.0;
  double get anonPoolMb => anonPoolKb / 1024.0;
  double get mmapActiveMb => mmapActiveKb / 1024.0;

  static int _nonNegInt(Object? v, [int fallback = 0]) {
    if (v is! num || !v.isFinite) return fallback;
    final i = v.toInt();
    return i < 0 ? 0 : i;
  }

  static double _finiteDouble(Object? v, double fallback) {
    if (v is! num) return fallback;
    final d = v.toDouble();
    return d.isFinite ? d : fallback;
  }

  factory RadioTelemetry.fromJsonString(String rawJson) {
    if (rawJson.trim().isEmpty || rawJson.trim() == '{}') {
      return const RadioTelemetry();
    }
    try {
      final decoded = jsonDecode(rawJson);
      if (decoded is! Map<String, dynamic>) {
        return const RadioTelemetry();
      }
      final rawInst = (decoded['activeInstrumentIds'] as List?) ?? const [];
      return RadioTelemetry(
        xrunCount: _nonNegInt(decoded['xrunCount']),
        totalFrames: _nonNegInt(decoded['totalFrames']),
        activeVoices: _nonNegInt(decoded['activeVoices']),
        bufferedScoreMs: _nonNegInt(decoded['bufferedScoreMs']),
        lastInferMs: _nonNegInt(decoded['lastInferMs']),
        anonPoolKb: _nonNegInt(decoded['anonPoolKb']),
        mmapActiveKb: _nonNegInt(decoded['mmapActiveKb']),
        pitReadyCount: _nonNegInt(decoded['pitReadyCount']),
        recordedSeconds: _nonNegInt(decoded['recordedSeconds']),
        recordedChapters: _nonNegInt(decoded['recordedChapters']),
        peakDbfs: _finiteDouble(decoded['peakDbfs'], -96.0),
        shortTermLufs: _finiteDouble(decoded['shortTermLufs'], -24.0),
        outputMode: _nonNegInt(decoded['outputMode']),
        recordingActive: decoded['recordingActive'] == true,
        fallbackActive: decoded['fallbackActive'] == true,
        thermalTier: _nonNegInt(decoded['thermalTier']),
        qualityTier: _nonNegInt(decoded['qualityTier']),
        onnxActive: decoded['onnxActive'] == true,
        stationId: _nonNegInt(decoded['stationId']),
        bpmX10: _nonNegInt(decoded['bpmX10'], 800),
        keyPc: (decoded['keyPc'] as num?)?.toInt() ?? 9,
        formSection: _nonNegInt(decoded['formSection']),
        activeInstrumentIds: rawInst
            .whereType<num>()
            .where((e) => e.isFinite)
            .map((e) => e.toInt())
            .toList(growable: false),
      );
    } catch (_) {
      return const RadioTelemetry();
    }
  }
}

class SavedAircheck {
  const SavedAircheck({
    required this.displayName,
    required this.uri,
    required this.sizeBytes,
    required this.dateAddedSec,
  });

  final String displayName;
  final String uri;
  final int sizeBytes;
  final int dateAddedSec;

  factory SavedAircheck.fromMap(Map<Object?, Object?> map) {
    final rawSize = map['sizeBytes'];
    final safeSize = rawSize is num && rawSize.isFinite && rawSize >= 0 ? rawSize.toInt() : 0;
    final rawDate = map['dateAddedSec'];
    final safeDate = rawDate is num && rawDate.isFinite && rawDate >= 0 ? rawDate.toInt() : 0;
    return SavedAircheck(
      displayName: map['displayName']?.toString() ?? 'aircheck.flac',
      uri: map['uri']?.toString() ?? '',
      sizeBytes: safeSize,
      dateAddedSec: safeDate,
    );
  }
}

class RadioEngineEvent {
  const RadioEngineEvent({
    required this.type,
    this.telemetry,
    this.playing,
    this.recording,
    this.statusMessage,
    this.displayName,
    this.contentUri,
    this.durationSec,
    this.chapterCount,
    this.errorCode,
    this.errorMessage,
  });

  final String type;
  final RadioTelemetry? telemetry;
  final bool? playing;
  final bool? recording;
  final String? statusMessage;
  final String? displayName;
  final String? contentUri;
  final int? durationSec;
  final int? chapterCount;
  final String? errorCode;
  final String? errorMessage;

  factory RadioEngineEvent.fromMap(Map<Object?, Object?> map) {
    final type = map['type']?.toString() ?? '';
    return RadioEngineEvent(
      type: type,
      telemetry: type == 'telemetry'
          ? RadioTelemetry.fromJsonString(map['json']?.toString() ?? '{}')
          : null,
      playing: map['playing'] is bool ? map['playing'] as bool : null,
      recording: map['recording'] is bool ? map['recording'] as bool : null,
      statusMessage: map['statusMessage']?.toString(),
      displayName: map['displayName']?.toString(),
      contentUri: map['contentUri']?.toString(),
      durationSec: (map['durationSec'] as num?)?.toInt(),
      chapterCount: (map['chapterCount'] as num?)?.toInt(),
      errorCode: map['code']?.toString(),
      errorMessage: map['message']?.toString(),
    );
  }
}

class InstalledRadioPack {
  const InstalledRadioPack({
    required this.name,
    required this.sizeBytes,
  });

  final String name;
  final int sizeBytes;

  factory InstalledRadioPack.fromMap(Map<Object?, Object?> map) {
    return InstalledRadioPack(
      name: map['name']?.toString() ?? '',
      sizeBytes: (map['sizeBytes'] as num?)?.toInt() ?? 0,
    );
  }
}

class RadioPackCatalogEntry {
  const RadioPackCatalogEntry({
    required this.tier,
    required this.file,
    required this.format,
    required this.instruments,
    required this.regions,
    required this.totalBytes,
    required this.sha256,
    required this.url,
    required this.bundled,
  });

  final String tier;
  final String file;
  final String format;
  final int instruments;
  final int regions;
  final int totalBytes;
  final String sha256;
  final String url;
  final bool bundled;

  factory RadioPackCatalogEntry.fromJson(Map<String, dynamic> map) {
    return RadioPackCatalogEntry(
      tier: map['tier']?.toString() ?? 'standard',
      file: map['file']?.toString() ?? '',
      format: map['format']?.toString() ?? 'pcm16',
      instruments: (map['instruments'] as num?)?.toInt() ?? 40,
      regions: (map['regions'] as num?)?.toInt() ?? 0,
      totalBytes: (map['total_bytes'] as num?)?.toInt() ?? 0,
      sha256: map['sha256']?.toString() ?? '',
      url: map['url']?.toString() ?? '',
      bundled: map['bundled'] == true,
    );
  }
}

class RadioSampleCredit {
  const RadioSampleCredit({
    required this.title,
    required this.author,
    required this.license,
    required this.url,
  });

  final String title;
  final String author;
  final String license;
  final String url;

  factory RadioSampleCredit.fromJson(Map<String, dynamic> map) {
    return RadioSampleCredit(
      title: map['title']?.toString() ?? '',
      author: map['author']?.toString() ?? '',
      license: map['license']?.toString() ?? '',
      url: map['url']?.toString() ?? '',
    );
  }
}

class RadioPackManifest {
  const RadioPackManifest({
    this.releaseTag = '',
    this.packs = const [],
    this.credits = const [],
  });

  final String releaseTag;
  final List<RadioPackCatalogEntry> packs;
  final List<RadioSampleCredit> credits;

  factory RadioPackManifest.fromJsonString(String raw) {
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! Map<String, dynamic>) return const RadioPackManifest();
      final rawPacks = (decoded['packs'] as List?) ?? const [];
      final rawSources = (decoded['sources'] as List?) ?? const [];
      return RadioPackManifest(
        releaseTag: decoded['release_tag']?.toString() ?? '',
        packs: rawPacks
            .whereType<Map<String, dynamic>>()
            .map(RadioPackCatalogEntry.fromJson)
            .toList(growable: false),
        credits: rawSources
            .whereType<Map<String, dynamic>>()
            .map(RadioSampleCredit.fromJson)
            .toList(growable: false),
      );
    } catch (_) {
      return const RadioPackManifest();
    }
  }
}

