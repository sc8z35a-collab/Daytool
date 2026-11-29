import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/engine/codec_selector.dart';
import 'package:flutter_test/flutter_test.dart';

DeviceSpec _mockSpec({
  bool h264Hw = true,
  int h264MaxW = 3840,
  int h264MaxH = 2160,
  int h264MaxFps = 60,
  int h264MaxBitrate = 50000000,
  bool h264Cbr = true,
  bool av1Hw = false,
}) {
  return DeviceSpec(
    manufacturer: 'Google',
    model: 'Pixel 9',
    device: 'tokay',
    socModel: 'Tensor G4',
    androidVersion: '15',
    sdkInt: 35,
    totalRamBytes: 12000000000,
    availableRamBytes: 6000000000,
    cpuCores: 8,
    supportedAbis: const ['arm64-v8a'],
    specHash: 'hash',
    probedAtMs: 0,
    codecs: {
      'h264': CodecCapability(
        codecKey: 'h264',
        mimeType: 'video/avc',
        available: true,
        hardwareAccelerated: h264Hw,
        encoderName: 'c2.exynos.h264.encoder',
        maxWidth: h264MaxW,
        maxHeight: h264MaxH,
        widthAlignment: 2,
        heightAlignment: 2,
        maxFrameRate: h264MaxFps,
        minBitrateBps: 100000,
        maxBitrateBps: h264MaxBitrate,
        supportsCbr: h264Cbr,
        supportsVbr: true,
        supportedMatrix: const {},
      ),
      'av1': CodecCapability(
        codecKey: 'av1',
        mimeType: 'video/av01',
        available: av1Hw,
        hardwareAccelerated: av1Hw,
        encoderName: av1Hw ? 'c2.google.av1.hw' : null,
        maxWidth: av1Hw ? 3840 : 0,
        maxHeight: av1Hw ? 2160 : 0,
        widthAlignment: 2,
        heightAlignment: 2,
        maxFrameRate: av1Hw ? 60 : 0,
        minBitrateBps: 100000,
        maxBitrateBps: av1Hw ? 40000000 : 0,
        supportsCbr: false,
        supportsVbr: av1Hw,
        supportedMatrix: const {},
      ),
    },
  );
}

void main() {
  test('Selects HW h264_mediacodec when request is within probed MediaCodec limits', () {
    final selected = CodecSelector.select(
      format: ExportFormat.h264Mp4,
      dimensions: const OutputDimensions(1920, 1080),
      fps: 60,
      videoBitrateBps: 10000000,
      deviceSpec: _mockSpec(),
      availableFfmpegEncoders: const {'h264_mediacodec', 'libx264'},
    );

    expect(selected.backend, EncoderBackend.hwMediaCodec);
    expect(selected.ffmpegEncoderName, 'h264_mediacodec');
    expect(selected.supportsCbr, isTrue);
  });

  test('Falls back to SW libx264 when requested resolution or FPS exceeds HW ceiling', () {
    final over8k = CodecSelector.select(
      format: ExportFormat.h264Mp4,
      dimensions: const OutputDimensions(7680, 4320),
      fps: 30,
      videoBitrateBps: 20000000,
      deviceSpec: _mockSpec(h264MaxW: 3840, h264MaxH: 2160),
    );
    expect(over8k.backend, EncoderBackend.swFfmpeg);
    expect(over8k.ffmpegEncoderName, 'libx264');

    final over240fps = CodecSelector.select(
      format: ExportFormat.h264Mp4,
      dimensions: const OutputDimensions(1920, 1080),
      fps: 240,
      videoBitrateBps: 10000000,
      deviceSpec: _mockSpec(h264MaxFps: 60),
    );
    expect(over240fps.backend, EncoderBackend.swFfmpeg);
    expect(over240fps.ffmpegEncoderName, 'libx264');
  });

  test('Always uses SW prores_ks for ProRes and falls back to SW when HW codec unavailable', () {
    final prores = CodecSelector.select(
      format: ExportFormat.proresMov,
      dimensions: const OutputDimensions(1920, 1080),
      fps: 30,
      videoBitrateBps: 147000000,
      deviceSpec: _mockSpec(),
    );
    expect(prores.backend, EncoderBackend.swFfmpeg);
    expect(prores.ffmpegEncoderName, 'prores_ks');

    final av1 = CodecSelector.select(
      format: ExportFormat.av1Mkv,
      dimensions: const OutputDimensions(1920, 1080),
      fps: 30,
      videoBitrateBps: 4000000,
      deviceSpec: _mockSpec(av1Hw: false),
    );
    expect(av1.backend, EncoderBackend.swFfmpeg);
    expect(av1.ffmpegEncoderName, 'libaom-av1');
  });

  test('forceSoftware selects SW encoder even when HW MediaCodec is supported and ExportSettings JSON is backwards compatible', () {
    final forcedSw = CodecSelector.select(
      format: ExportFormat.h264Mp4,
      dimensions: const OutputDimensions(1920, 1080),
      fps: 30,
      videoBitrateBps: 8000000,
      deviceSpec: _mockSpec(),
      availableFfmpegEncoders: const {'h264_mediacodec', 'libx264'},
      forceSoftware: true,
    );
    expect(forcedSw.backend, EncoderBackend.swFfmpeg);
    expect(forcedSw.ffmpegEncoderName, 'libx264');

    // Legacy saved JSON without preferHardwareEncoder defaults to true
    final restoredLegacy = ExportSettings.fromJson({'format': 'h264_mp4', 'fps': 60});
    expect(restoredLegacy.preferHardwareEncoder, isTrue);

    // Explicit false round-trips cleanly
    const swSettings = ExportSettings(preferHardwareEncoder: false);
    final restoredSw = ExportSettings.fromJson(swSettings.toJson());
    expect(restoredSw.preferHardwareEncoder, isFalse);
  });
}
