import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/file_size_predictor.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('FileSizePredictor computes exact MP4 container overhead and AAC bitrate', () {
    const settings = ExportSettings(
      aspectRatioPreset: AspectRatioPreset.r16x9,
      resolutionPreset: ResolutionPreset.p1080,
      fps: 30,
      format: ExportFormat.h264Mp4,
      videoBitrateBps: 8000000,
    );
    final dims = settings.resolveDimensions();
    expect(dims, const OutputDimensions(1920, 1080));

    final pred = FileSizePredictor.predict(
      settings: settings,
      dimensions: dims,
      totalDurationSec: 60.0,
      totalFrames: 1800,
    );

    // (8,000,000 + 192,000) * 60 / 8 = 61,440,000 raw bytes
    // * 1.012 = 62,177,280 + 4096 + 1800 * 12 (21,600) = 62,202,976
    expect(pred.effectiveVideoBitrateBps, 8000000);
    expect(pred.effectiveAudioBitrateBps, 192000);
    expect(pred.totalBytes, 62202976);
  });

  test('Strict container audio codec mapping holds for all 8 export formats', () {
    expect(ExportFormat.h264Mp4.audioCodec, TargetAudioCodec.aac);
    expect(ExportFormat.hevcMp4.audioCodec, TargetAudioCodec.aac);
    expect(ExportFormat.hevcMov.audioCodec, TargetAudioCodec.aac);
    expect(ExportFormat.av1Mp4.audioCodec, TargetAudioCodec.aac);
    expect(ExportFormat.mpeg4Mp4.audioCodec, TargetAudioCodec.aac);
    expect(ExportFormat.vp9Webm.audioCodec, TargetAudioCodec.opus);
    expect(ExportFormat.av1Mkv.audioCodec, TargetAudioCodec.opus);
    expect(ExportFormat.proresMov.audioCodec, TargetAudioCodec.pcmS16le);
  });

  test('ProRes MOV uses 1536 kbps uncompressed PCM audio and scales across 4 profiles', () {
    const dims = OutputDimensions(1920, 1080);

    final sizes = ProResProfile.values.map((profile) {
      final settings = ExportSettings(
        resolutionPreset: ResolutionPreset.p1080,
        fps: 30,
        format: ExportFormat.proresMov,
        proResProfile: profile,
      );
      final pred = FileSizePredictor.predict(
        settings: settings,
        dimensions: dims,
        totalDurationSec: 10.0,
        totalFrames: 300,
      );
      expect(pred.effectiveAudioBitrateBps, 1536000);
      return pred.totalBytes;
    }).toList();

    // Proxy < LT < Standard < HQ strictly monotonic
    expect(sizes[0], lessThan(sizes[1]));
    expect(sizes[1], lessThan(sizes[2]));
    expect(sizes[2], lessThan(sizes[3]));
  });

  test('Aspect ratio Auto uses first clip dimensions and aligns to even pixels', () {
    const settings = ExportSettings(
      aspectRatioPreset: AspectRatioPreset.auto,
      resolutionPreset: ResolutionPreset.p1080,
    );
    // Portrait smartphone photo 3024x4032 (3:4)
    final portrait = settings.resolveDimensions(
      firstClipWidth: 3024,
      firstClipHeight: 4032,
    );
    expect(portrait.width, 1080);
    expect(portrait.height, 1440);
    expect(portrait.width % 2, 0);
    expect(portrait.height % 2, 0);

    // Custom 16:10 at 720p
    const custom = ExportSettings(
      aspectRatioPreset: AspectRatioPreset.custom,
      customAspectW: 16,
      customAspectH: 10,
      resolutionPreset: ResolutionPreset.p720,
    );
    final customDims = custom.resolveDimensions();
    expect(customDims.width, 1152);
    expect(customDims.height, 720);
  });
}
