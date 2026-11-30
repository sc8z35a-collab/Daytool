import 'dart:async';

import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/export_logs/export_logs_screen.dart';
import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/file_size_predictor.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/engine/codec_selector.dart';
import 'package:daytool/features/media_concat/engine/ffmpeg_command_builder.dart';
import 'package:daytool/features/media_concat/state/export_settings_controller.dart';
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

const _dims = OutputDimensions(1920, 1080);

MediaClip _videoClip({bool hasAudio = true}) => MediaClip(
      id: 'v1',
      uri: 'content://v1',
      displayName: 'v1.mp4',
      mimeType: 'video/mp4',
      isVideo: true,
      width: 1920,
      height: 1080,
      sourceDurationMs: 10000,
      durationTicks: 200,
      trimStartTicks: 0,
      trimEndTicks: 200,
      hasAudio: hasAudio,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: false,
      requiresImagePredecode: false,
      metadataProbed: true,
    );

String _finalCmd(ExportSettings settings) => FfmpegCommandBuilder.buildFinalConcatCommand(
      concatListPath: '/tmp/list.txt',
      finalOutputPath: '/tmp/out.${settings.format.container}',
      settings: settings,
      dimensions: _dims,
    ).join(' ');

void main() {
  group('Container / audio codec compatibility', () {
    test('every format lists its recommended codec first and always offers "none"', () {
      for (final format in ExportFormat.values) {
        expect(format.supportedAudioCodecs.first, format.defaultAudioCodec, reason: format.id);
        expect(format.supportedAudioCodecs, contains(TargetAudioCodec.none), reason: format.id);
        expect(format.supportedAudioCodecs.toSet().length, format.supportedAudioCodecs.length);
      }
    });

    test('WebM only carries Opus/Vorbis and MP4 never carries FLAC or PCM', () {
      expect(
        ExportFormat.vp9Webm.supportedAudioCodecs,
        [TargetAudioCodec.opus, TargetAudioCodec.vorbis, TargetAudioCodec.none],
      );
      for (final f in ExportFormat.values.where((f) => f.container == 'mp4')) {
        expect(f.supportedAudioCodecs, isNot(contains(TargetAudioCodec.flac)));
        expect(f.supportedAudioCodecs, isNot(contains(TargetAudioCodec.pcmS16le)));
      }
      expect(ExportFormat.av1Mkv.supportedAudioCodecs, contains(TargetAudioCodec.flac));
    });

    test('an unsupported preference falls back to the container default', () {
      const s = ExportSettings(
        format: ExportFormat.vp9Webm,
        audioCodecPreference: TargetAudioCodec.aac,
      );
      expect(s.effectiveAudioCodec, TargetAudioCodec.opus);
      expect(_finalCmd(s), contains('-c:a libopus'));
    });
  });

  group('Audio bitrate', () {
    test('auto uses the high tier normally and the low tier for very low video bitrates', () {
      const s = ExportSettings(format: ExportFormat.h264Mp4);
      expect(s.isAudioBitrateAuto, isTrue);
      expect(s.effectiveAudioBitrateBps(_dims), 192000);
      final low = s.copyWith(videoBitrateBps: 300000);
      expect(low.effectiveAudioBitrateBps(_dims), 128000);
    });

    test('a chosen bitrate is snapped to the codec options', () {
      const s = ExportSettings(
        format: ExportFormat.av1Mkv,
        audioCodecPreference: TargetAudioCodec.opus,
        audioBitrateKbps: 320,
      );
      // Opus options stop at 256 kbps
      expect(s.effectiveAudioBitrateBps(_dims), 256000);
      // the same preference is honoured exactly by AAC
      expect(
        s.copyWith(audioCodecPreference: TargetAudioCodec.aac).effectiveAudioBitrateBps(_dims),
        320000,
      );
    });

    test('lossless codecs ignore the bitrate and "none" has no audio at all', () {
      const pcm = ExportSettings(format: ExportFormat.proresMov, audioBitrateKbps: 64);
      expect(pcm.effectiveAudioBitrateBps(_dims), 1536000);
      const flac = ExportSettings(
        format: ExportFormat.av1Mkv,
        audioCodecPreference: TargetAudioCodec.flac,
      );
      expect(flac.effectiveAudioBitrateBps(_dims), 950000);
      const mute = ExportSettings(audioCodecPreference: TargetAudioCodec.none);
      expect(mute.effectiveAudioBitrateBps(_dims), 0);
    });
  });

  group('FFmpeg Stage 2 audio arguments', () {
    test('lossy codecs pass encoder + bitrate at 48 kHz stereo', () {
      final mp3 = _finalCmd(
        const ExportSettings(audioCodecPreference: TargetAudioCodec.mp3, audioBitrateKbps: 320),
      );
      expect(mp3, contains('-c:a libmp3lame -b:a 320000 -ar 48000 -ac 2'));
      final vorbis = _finalCmd(
        const ExportSettings(
          format: ExportFormat.vp9Webm,
          audioCodecPreference: TargetAudioCodec.vorbis,
          audioBitrateKbps: 128,
        ),
      );
      expect(vorbis, contains('-c:a libvorbis -b:a 128000'));
      final opusMp4 = _finalCmd(
        const ExportSettings(audioCodecPreference: TargetAudioCodec.opus, audioBitrateKbps: 96),
      );
      expect(opusMp4, contains('-c:a libopus -b:a 96000'));
      expect(opusMp4, contains('-movflags +faststart'));
    });

    test('FLAC / PCM never get a -b:a and "none" drops the audio track', () {
      final flac = _finalCmd(
        const ExportSettings(
          format: ExportFormat.av1Mkv,
          audioCodecPreference: TargetAudioCodec.flac,
        ),
      );
      expect(flac, contains('-c:a flac -ar 48000 -ac 2'));
      expect(flac, isNot(contains('-b:a')));

      final mute = _finalCmd(const ExportSettings(audioCodecPreference: TargetAudioCodec.none));
      expect(mute, contains('-an'));
      expect(mute, isNot(contains('-c:a')));
      expect(mute, contains('-c:v copy'));
    });

    test('every supported pair produces exactly one audio directive', () {
      for (final format in ExportFormat.values) {
        for (final codec in format.supportedAudioCodecs) {
          final cmd = _finalCmd(ExportSettings(format: format, audioCodecPreference: codec));
          final directives = RegExp(r'(-c:a |-an)').allMatches(cmd).length;
          expect(directives, 1, reason: '${format.id} + ${codec.id}');
        }
      }
    });
  });

  group('Persistence', () {
    test('audio preferences round-trip through JSON and old JSON stays valid', () {
      const s = ExportSettings(
        format: ExportFormat.av1Mkv,
        audioCodecPreference: TargetAudioCodec.flac,
        audioBitrateKbps: 160,
      );
      final restored = ExportSettings.fromJson(s.toJson());
      expect(restored.audioCodecPreference, TargetAudioCodec.flac);
      expect(restored.audioBitrateKbps, 160);

      final legacy = ExportSettings.fromJson({'format': 'h264_mp4'});
      expect(legacy.audioCodecPreference, isNull);
      expect(legacy.audioBitrateKbps, isNull);
      expect(legacy.effectiveAudioCodec, TargetAudioCodec.aac);

      final garbage = ExportSettings.fromJson({'audioCodec': 'dolby', 'audioBitrateKbps': 99999});
      expect(garbage.audioCodecPreference, isNull);
      expect(garbage.audioBitrateKbps, ExportSettings.maxAudioBitrateKbps);
    });
  });

  group('File size prediction', () {
    test('no audio track removes the audio payload and PCM is larger than AAC', () {
      final clips = [_videoClip()];
      PredictedFileSize predict(ExportSettings s) => FileSizePredictor.predictDetailed(
            settings: s,
            dimensions: _dims,
            clips: clips,
            totalDurationSec: 10,
            totalFrames: 300,
            encoder: const SelectedEncoder(
              backend: EncoderBackend.swFfmpeg,
              ffmpegEncoderName: 'libx264',
              supportsCbr: true,
            ),
          );

      final aac = predict(const ExportSettings(format: ExportFormat.av1Mkv, audioCodecPreference: TargetAudioCodec.aac));
      final pcm = predict(const ExportSettings(format: ExportFormat.av1Mkv, audioCodecPreference: TargetAudioCodec.pcmS16le));
      final none = predict(const ExportSettings(format: ExportFormat.av1Mkv, audioCodecPreference: TargetAudioCodec.none));

      expect(none.audioPayloadBytes, 0);
      expect(none.totalBytes, lessThan(aac.totalBytes));
      expect(pcm.totalBytes, greaterThan(aac.totalBytes));
    });

    test('CBR MP3 does not shrink on silence, VBR AAC does', () {
      final silentClips = [_videoClip(hasAudio: false)];
      int audioBytes(TargetAudioCodec codec) => FileSizePredictor.predictDetailed(
            settings: ExportSettings(audioCodecPreference: codec, audioBitrateKbps: 192),
            dimensions: _dims,
            clips: silentClips,
            totalDurationSec: 10,
            totalFrames: 300,
          ).audioPayloadBytes;

      expect(audioBytes(TargetAudioCodec.mp3), 240000); // 192 kbps * 10 s / 8
      expect(audioBytes(TargetAudioCodec.aac), lessThan(audioBytes(TargetAudioCodec.mp3)));
    });
  });

  group('ExportSettingsController', () {
    late AppDatabase db;
    late ProviderContainer container;

    setUp(() {
      db = AppDatabase(NativeDatabase.memory());
      final store = MemorySessionStore();
      final api = ApiClient(baseUrl: '');
      final sync = SyncService(database: db, sessionStore: store, apiClient: api);
      container = ProviderContainer(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
        ],
      );
    });

    tearDown(() async {
      container.dispose();
      await db.close();
    });

    test('codec choice respects the container and survives compatible format changes', () {
      final ctrl = container.read(exportSettingsControllerProvider.notifier);
      ExportSettings read() => container.read(exportSettingsControllerProvider);

      ctrl.setAudioCodec(TargetAudioCodec.flac); // MP4 cannot carry FLAC
      expect(read().audioCodecPreference, isNull);

      ctrl.setAudioCodec(TargetAudioCodec.mp3);
      expect(read().effectiveAudioCodec, TargetAudioCodec.mp3);

      ctrl.setFormat(ExportFormat.av1Mkv); // MKV carries MP3 -> kept
      expect(read().effectiveAudioCodec, TargetAudioCodec.mp3);

      ctrl.setFormat(ExportFormat.vp9Webm); // WebM cannot -> reset to Opus
      expect(read().audioCodecPreference, isNull);
      expect(read().effectiveAudioCodec, TargetAudioCodec.opus);

      ctrl.setAudioBitrateKbps(64);
      expect(read().effectiveAudioBitrateBps(_dims), 64000);
      ctrl.setAudioBitrateKbps(null);
      expect(read().isAudioBitrateAuto, isTrue);
      ctrl.setAudioBitrateKbps(5000);
      expect(read().audioBitrateKbps, ExportSettings.maxAudioBitrateKbps);
    });

    test('fresh-session reset keeps the filename pattern but resets audio', () {
      final ctrl = container.read(exportSettingsControllerProvider.notifier);
      ctrl.setOutputFilenamePattern('Trip_{date}');
      ctrl.setAudioCodec(TargetAudioCodec.none);
      ctrl.resetToForcedDefaults();
      final s = container.read(exportSettingsControllerProvider);
      expect(s.outputFilenamePattern, 'Trip_{date}');
      expect(s.audioCodecPreference, isNull);
      expect(s.format, ExportFormat.h264Mp4);
    });

    test('persistence is debounced and the saved pattern is restored on a cold start', () async {
      final ctrl = container.read(exportSettingsControllerProvider.notifier);
      for (var i = 0; i < 20; i++) {
        ctrl.setVideoBitrateBps(1000000 + i * 100000);
      }
      ctrl.setOutputFilenamePattern('Saved_{res}');
      expect(await db.getSetting('concat.export_settings'), isNull); // not written yet
      await Future<void>.delayed(const Duration(milliseconds: 900));
      expect(await db.getSetting('concat.export_settings'), isNotNull);

      // New container on the same DB = app restart
      final store = MemorySessionStore();
      final api = ApiClient(baseUrl: '');
      final restarted = ProviderContainer(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(
            SyncService(database: db, sessionStore: store, apiClient: api),
          ),
        ],
      );
      addTearDown(restarted.dispose);
      expect(restarted.read(exportSettingsControllerProvider).format, ExportFormat.h264Mp4);
      final completer = Completer<String>();
      restarted.listen<ExportSettings>(exportSettingsControllerProvider, (_, next) {
        if (!completer.isCompleted) completer.complete(next.outputFilenamePattern);
      });
      expect(await completer.future.timeout(const Duration(seconds: 2)), 'Saved_{res}');
    });
  });

  test('export log labels describe the recorded audio codec', () {
    expect(formatLoggedAudio('aac', 192000), 'AAC 192k');
    expect(formatLoggedAudio('flac', 950000), 'FLAC');
    expect(formatLoggedAudio('none', 0), '音声なし');
    expect(formatLoggedAudio(null, 192000), isNull);
    expect(formatLoggedAudio('unknown', 1), isNull);
  });
}
