import 'dart:async';
import 'dart:convert';

import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/file_size_predictor.dart';
import 'package:daytool/features/media_concat/domain/filename_pattern.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/domain/timeline_math.dart';
import 'package:daytool/features/media_concat/engine/codec_selector.dart';
import 'package:daytool/features/media_concat/engine/ffmpeg_command_builder.dart';
import 'package:daytool/features/media_concat/presentation/widgets/export_progress_overlay.dart';
import 'package:daytool/features/pass/data/pass_channel.dart';
import 'package:daytool/features/pass/data/pass_import_parser.dart';
import 'package:daytool/features/pass/data/pass_models.dart';
import 'package:daytool/features/pass/presentation/pass_lock_screen.dart';
import 'package:daytool/features/pass/presentation/pass_media_viewer_screen.dart';
import 'package:daytool/features/pass/presentation/pass_secrets_screen.dart';
import 'package:daytool/features/pass/presentation/pass_settings_screen.dart';
import 'package:daytool/features/pass/presentation/widgets/pass_secure_keypad.dart';
import 'package:daytool/features/pass/presentation/widgets/pass_secure_text_field.dart';
import 'package:daytool/features/pass/presentation/widgets/pass_strength_meter.dart';
import 'package:daytool/features/pass/state/pass_controller.dart';
import 'package:daytool/features/pass/state/pass_secure_buffer.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/pass_fakes.dart';

class _ErrorPassChannel extends FakePassChannel {
  _ErrorPassChannel({
    this.enterError,
    this.lockNowError,
    this.importError,
    this.unlockResult,
    this.imeCompleter,
    this.judgeCompleter,
  });

  final Object? enterError;
  final Object? lockNowError;
  final Object? importError;
  final PassUnlockResult? unlockResult;
  final Completer<PassImeStatus>? imeCompleter;
  final Completer<PassJudgeResult>? judgeCompleter;

  @override
  Future<void> enterPass() async {
    calls.add('enterPass');
    if (enterError != null) throw enterError!;
  }

  @override
  Future<void> lockNow(String reason) async {
    calls.add('lockNow:$reason');
    if (lockNowError != null) throw lockNowError!;
    emitLocked(reason);
  }

  @override
  Future<PassUnlockResult> unlock(Uint8List password) async {
    password.fillRange(0, password.length, 0);
    return unlockResult ?? const PassUnlockResult(ok: false, error: 'wrong_password', failCount: 3);
  }

  @override
  Future<(int, int)> secretsImport(List<PassSecretInput> inputs) async {
    if (importError != null) throw importError!;
    return super.secretsImport(inputs);
  }

  @override
  Future<PassImeStatus> activeIme() async {
    if (imeCompleter != null) return imeCompleter!.future;
    return super.activeIme();
  }

  @override
  Future<PassJudgeResult> evaluatePassword(Uint8List password) async {
    password.fillRange(0, password.length, 0);
    if (judgeCompleter != null) return judgeCompleter!.future;
    return super.evaluatePassword(Uint8List(0));
  }
}

MediaClip _testClip({
  String id = 'c1',
  String uri = 'content://a',
  bool isVideo = false,
  int durationTicks = 60,
  int sourceDurationMs = 0,
  int trimStartTicks = 0,
  int trimEndTicks = 60,
}) =>
    MediaClip(
      id: id,
      uri: uri,
      displayName: isVideo ? 'a.mp4' : 'a.jpg',
      mimeType: isVideo ? 'video/mp4' : 'image/jpeg',
      isVideo: isVideo,
      width: 1920,
      height: 1080,
      sourceDurationMs: sourceDurationMs,
      durationTicks: durationTicks,
      trimStartTicks: trimStartTicks,
      trimEndTicks: trimEndTicks,
      hasAudio: isVideo,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: false,
      requiresImagePredecode: false,
      metadataProbed: true,
    );

void main() {
  group('Media Concat regressions ([B-101]..[B-147])', () {
    test('[B-101] FilenamePatternEditor.insertToken avoids splitting UTF-16 surrogate pairs and ignores empty tokens', () {
      const emoji = '🎬';
      final noop = FilenamePatternEditor.insertToken(emoji, '', cursor: 1);
      expect(noop.pattern, emoji);

      final inserted = FilenamePatternEditor.insertToken('a${emoji}b', '{date}', cursor: 2);
      expect(inserted.pattern, 'a${emoji}_{date}_b');
      expect(inserted.pattern.runes.length, 'a${emoji}_{date}_b'.runes.length);
    });

    test('[B-102][B-103] TimelineMath validates fps bounds and clamps negative formatTicks', () {
      const zeroPlan = TimelinePlan(
        fps: 0,
        segments: [],
        totalNominalDurationMs: 0,
        totalFrames: 0,
        totalExactDurationSec: 0,
        totalAudioSamples: 0,
      );
      expect(zeroPlan.samplesPerFrame, 0);
      expect(
        () => TimelineMath.buildPlan(
          clips: [_testClip()],
          fps: kAudioSampleRate + 1,
        ),
        throwsArgumentError,
      );
      expect(TimelineMath.formatTicks(-500), '0.00s');
    });

    test('[B-104][B-105][B-106] MediaClip sanitizes malformed JSON/native inputs and preserves pre-probe trims', () {
      expect(() => MediaClip.fromJson(const {'id': '', 'uri': 'u'}), throwsFormatException);
      expect(() => MediaClip.fromJson(const {'id': 'c1', 'uri': '   '}), throwsFormatException);

      final sanitized = MediaClip.fromJson(const {
        'id': 'c1',
        'uri': 'content://video/1',
        'displayName': 'clip.mp4',
        'isVideo': true,
        'sourceDurationMs': double.nan,
        'durationTicks': -10,
        'trimStartTicks': -5,
        'trimEndTicks': -1,
        'width': -100,
        'height': -200,
      });
      expect(sanitized.sourceDurationMs, 0);
      expect(sanitized.trimStartSec, 0.0);
      expect(sanitized.trimEndSec, greaterThanOrEqualTo(0.0));
      expect(sanitized.width, 0);
      expect(sanitized.height, 0);

      final fromNative = MediaClip.fromNative(
        const NativeMediaItem(
          uri: 'content://img/2',
          displayName: 'img.jpg',
          mimeType: 'image/jpeg',
          isVideo: false,
          sizeBytes: -5,
          width: -10,
          height: -20,
          durationMs: -100,
          hasAudio: false,
          rotationDegrees: 0,
          exifOrientation: 1,
          isHdr: false,
          requiresImagePredecode: false,
          metadataProbed: true,
        ),
        defaultImageTicks: 0,
      );
      expect(fromNative.durationTicks, kMinClipTicks);
      expect(fromNative.width, 0);
      expect(fromNative.sizeBytes, 0);

      final preTrimmed = _testClip(
        id: 'v1',
        uri: 'content://v/1',
        isVideo: true,
        sourceDurationMs: 0,
        durationTicks: 60,
        trimStartTicks: 10,
        trimEndTicks: 40,
      );
      final probed = preTrimmed.applyProbedMetadata(
        const NativeMediaItem(
          uri: 'content://v/1',
          displayName: 'v.mp4',
          mimeType: 'video/mp4',
          isVideo: true,
          sizeBytes: 1024,
          width: 1920,
          height: 1080,
          durationMs: 10000,
          hasAudio: true,
          rotationDegrees: 0,
          exifOrientation: 1,
          isHdr: false,
          requiresImagePredecode: false,
          metadataProbed: true,
        ),
      );
      expect(probed.trimStartTicks, 10);
      expect(probed.trimEndTicks, 40);
    });

    test('[B-107] CodecSelector ignores unavailable hardware encoder capability', () {
      const spec = DeviceSpec(
        manufacturer: 'Test',
        model: 'TestModel',
        device: 'test',
        socModel: 'TestSoC',
        androidVersion: '14',
        sdkInt: 34,
        totalRamBytes: 8 * 1024 * 1024 * 1024,
        availableRamBytes: 4 * 1024 * 1024 * 1024,
        cpuCores: 8,
        supportedAbis: ['arm64-v8a'],
        codecs: {
          'h264': CodecCapability(
            codecKey: 'h264',
            mimeType: 'video/avc',
            available: false,
            hardwareAccelerated: true,
            encoderName: 'broken.hw',
            maxWidth: 3840,
            maxHeight: 2160,
            widthAlignment: 2,
            heightAlignment: 2,
            maxFrameRate: 60,
            minBitrateBps: 100000,
            maxBitrateBps: 50000000,
            supportsCbr: true,
            supportsVbr: true,
            supportedMatrix: {},
          ),
        },
        specHash: 'hash',
        probedAtMs: 0,
      );
      final result = CodecSelector.select(
        format: ExportFormat.h264Mp4,
        dimensions: const OutputDimensions(1920, 1080),
        fps: 30,
        videoBitrateBps: 8000000,
        deviceSpec: spec,
        availableFfmpegEncoders: const {'h264_mediacodec', 'libx264'},
      );
      expect(result.isHardware, isFalse);
      expect(result.ffmpegEncoderName, 'libx264');
    });

    test('[B-108]..[B-114] ExportPreset guards inverted ranges, extreme aspect ratios, DOS reserved names, and malformed JSON', () {
      const inverted = CodecFpsRange(minFps: 60, maxFps: 30, sourceLabel: 'test');
      expect(inverted.clampFps(45), 45);
      expect(inverted.clampFps(10), 30);
      expect(inverted.clampFps(120), 60);

      expect(ProResProfile.hq.estimateBitrateBps(width: 0, height: 1080, fps: 30), greaterThan(0));
      expect(const OutputDimensions(0, 1080).aspectRatio, greaterThan(0));

      const nonDynamic = ExportSettings(
        format: ExportFormat.proresMov,
        autoDynamicAspectSwitch: true,
      );
      expect(nonDynamic.aspectRatioLabel, isNot('自動切替'));

      final extreme = const ExportSettings(
        resolutionPreset: ResolutionPreset.p1080,
        aspectRatioPreset: AspectRatioPreset.custom,
        customAspectW: 1000,
        customAspectH: 1,
      ).resolveDimensions(alignment: 0);
      expect(extreme.width, lessThanOrEqualTo(16384));
      expect(extreme.height, greaterThan(0));
      expect(extreme.width / extreme.height, lessThanOrEqualTo(8.5));

      final reserved = ExportSettings.sanitizeFilenameBase('CON', fallbackNow: DateTime(2026, 1, 1));
      expect(reserved.toUpperCase(), isNot('CON'));

      final bidi = ExportSettings.sanitizeFilenameBase('safe\u202Ename', fallbackNow: DateTime(2026, 1, 1));
      expect(bidi.contains('\u202E'), isFalse);

      final jsonSettings = ExportSettings.fromJson(const {
        'fps': double.nan,
        'videoBitrateBps': -999,
        'customAspectW': 0,
        'customAspectH': -5,
        'format': 'prores_mov',
        'autoDynamicAspectSwitch': true,
      });
      expect(jsonSettings.fps, greaterThan(0));
      expect(jsonSettings.videoBitrateBps, greaterThan(0));
      expect(jsonSettings.customAspectW, greaterThan(0));
      expect(jsonSettings.customAspectH, greaterThan(0));
      expect(jsonSettings.autoDynamicAspectSwitch, isFalse);
    });

    test('[B-115][B-116] FileSizePredictor guards NaN/Infinity duration and corrupted calibration', () {
      const settings = ExportSettings();
      const dims = OutputDimensions(1920, 1080);
      expect(
        FileSizePredictor.predict(
          settings: settings,
          dimensions: dims,
          totalDurationSec: double.nan,
          totalFrames: 300,
        ).totalBytes,
        0,
      );
      final detailed = FileSizePredictor.predictDetailed(
        settings: settings,
        dimensions: dims,
        clips: [_testClip()],
        totalDurationSec: 10,
        totalFrames: 300,
        calibration: const SizeCalibrationProfile(
          factor: double.nan,
          sampleCount: -4,
        ),
      );
      expect(detailed.totalBytes, greaterThan(0));
      expect(detailed.maxRangeBytes, greaterThanOrEqualTo(detailed.totalBytes));
      expect(detailed.calibrationSamples, 0);
      expect(detailed.calibrationFactor, 1.0);
    });

    test('[B-117]..[B-119] FfmpegCommandBuilder scales boxblur radii safely on tiny dimensions', () {
      final clip = _testClip();
      final seg = PlannedClipSegment(
        index: 0,
        clip: clip,
        nominalDurationMs: 1000,
        startFrame: 0,
        endFrame: 1,
        allocatedFrames: 0,
        exactAudioSamples: 0,
        exactDurationSec: 0,
      );
      final args = FfmpegCommandBuilder.buildMicroChunkCommand(
        segment: seg,
        resolvedInputPath: '/tmp/in.jpg',
        outputPath: '/tmp/out.mkv',
        settings: const ExportSettings(fitMode: FitMode.blur),
        dimensions: const OutputDimensions(16, 16),
        encoder: const SelectedEncoder(
          backend: EncoderBackend.swFfmpeg,
          ffmpegEncoderName: 'libx264',
          supportsCbr: true,
        ),
      );
      final filterIdx = args.indexOf('-filter_complex');
      expect(filterIdx, isNonNegative);
      final graph = args[filterIdx + 1];
      expect(graph, contains('boxblur='));
      expect(graph, isNot(contains('boxblur=20:5')));
    });

    testWidgets('[B-141] ExportProgressOverlay handles NaN/Infinity progress cleanly at 320px / 2.0x text scale', (tester) async {
      tester.view.physicalSize = const Size(320, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        MaterialApp(
          theme: DaytoolTheme.build(),
          home: MediaQuery(
            data: const MediaQueryData(size: Size(320, 640), textScaler: TextScaler.linear(2.0)),
            child: Scaffold(
              body: ExportProgressOverlay(
                progress: double.nan,
                processedBytes: 0,
                totalEstimatedBytes: 0,
                estimatedRemainingSec: null,
                cancelling: false,
                onCancel: () {},
              ),
            ),
          ),
        ),
      );
      await tester.pump();
      expect(tester.takeException(), isNull);
      expect(find.text('0%'), findsOneWidget);
    });
  });

  group('Bucket PASS regressions ([B-148]..[B-200])', () {
    test('[B-148][B-149][B-150] PassSecureBuffer guards double dispose, setText overflow return value, negative capacity, and constant-time sameAs', () {
      expect(() => PassSecureBuffer(capacity: -1), throwsRangeError);

      final buf = PassSecureBuffer(capacity: 4);
      expect(buf.setText('abcd'), isTrue);
      expect(buf.setText('abcde'), isFalse);
      expect(buf.isEmpty, isTrue, reason: 'overflow clears prior content and reports false');

      final shorter = PassSecureBuffer(capacity: 8)..add('abc');
      final longer = PassSecureBuffer(capacity: 8)..add('abcd');
      expect(shorter.sameAs(longer), isFalse);
      expect(longer.sameAs(shorter), isFalse);

      buf.dispose();
      expect(buf.dispose, returnsNormally, reason: 'double dispose must be a safe no-op');
      shorter.dispose();
      longer.dispose();
    });

    test('[B-154] passErrorMessage never leaks FormatException.source and omits empty parentheses', () {
      final msg = passErrorMessage(
        const FormatException('不正なJSON', 'SUPER_SECRET_PASSWORD_12345', 4),
      );
      expect(msg, '不正なJSON');
      expect(msg, isNot(contains('SUPER_SECRET_PASSWORD_12345')));

      expect(passErrorMessage(PlatformException(code: 'tampered', message: '')), '改ざんを検知しました');
      expect(passErrorMessage(PlatformException(code: 'malformed_media', message: '   ')), 'ファイルの構造が壊れているか細工されています');
      expect(passErrorMessage(PlatformException(code: 'invalid_input', message: '')), '入力内容が正しくありません');
    });

    test('[B-155][B-156] pass_import_parser trims JSON metadata, preserves secret spaces, and sanitizes tooLongAsText titles', () {
      final parsed = parsePassJson(jsonEncode([
        {'title': '   ', 'name': '  Mail  ', 'password': '  secret  ', 'username': ' alice '},
        {'title': 'Bad\tTitle\nLine', 'value': 'x' * 101},
      ]));
      expect(parsed.rows.first.title, 'Mail');
      expect(parsed.rows.first.value, '  secret  ');
      expect(parsed.rows.first.username, 'alice');

      final exported = parsed.tooLongAsText();
      expect(exported.split('\n'), hasLength(1));
      expect(exported, startsWith('Bad Title Line\t'));
    });

    test('[B-157]..[B-160] PassModels handle null strings, malformed lists, invalid resumeTtl, and negative/NaN numbers', () {
      final gate = PassGateResult.fromMap(const {
        'allowed': true,
        'reasons': ['ok', null, 42],
      });
      expect(gate.reasons, ['ok', '42']);

      final status = PassStatus.fromMap(const {
        'nativeAvailable': true,
        'nativeError': 123,
        'lockoutRemainingMs': -500,
        'failCount': double.nan,
      });
      expect(status.nativeError, isNull);
      expect(status.lockoutRemainingMs, 0);
      expect(status.failCount, 0);

      final resume = PassResumeListing.fromMap(const {'jobs': 'not-a-list', 'pruned': 99});
      expect(resume.jobs, isEmpty);
      expect(resume.pruned, isEmpty);

      final verify = PassLogVerify.fromMap(const {
        'ok': false,
        'entries': -5,
        'breaks': [
          {'seqNo': null, 'reason': null},
        ],
      });
      expect(verify.entries, 0);
      expect(verify.breaks.single, isNot(contains('null')));

      final settings = PassVaultSettings.fromMap(const {'resumeTtl': 'invalid_ttl'});
      expect(settings.resumeTtl, '7d');

      final kdf = PassKdfCalibration.fromMap(const {'mKib': 0, 'tCost': -2, 'pLanes': double.nan});
      expect(kdf.mKib, 256 * 1024);
      expect(kdf.tCost, 6);
      expect(kdf.pLanes, 4);
    });

    test('[B-161]..[B-166] PassController fails closed on enterPass error, ignores delayed post-leave lock, and formats unlock messages accurately', () async {
      final failEnter = _ErrorPassChannel(enterError: PlatformException(code: 'forbidden', message: 'FLAG_SECURE failed'));
      final c1 = ProviderContainer(overrides: [passChannelProvider.overrideWithValue(failEnter)]);
      addTearDown(c1.dispose);
      await c1.read(passControllerProvider.notifier).enter();
      expect(c1.read(passControllerProvider).phase, PassPhase.blocked);

      final fake = _ErrorPassChannel(
        lockNowError: PlatformException(code: 'io_error', message: 'channel failed'),
        unlockResult: const PassUnlockResult(ok: false, error: 'wrong_password', failCount: 3, lockoutMs: 30000),
      );
      final c2 = ProviderContainer(overrides: [passChannelProvider.overrideWithValue(fake)]);
      addTearDown(c2.dispose);
      final ctrl = c2.read(passControllerProvider.notifier);
      await ctrl.enter();

      // NaN resumePruned event must not crash
      fake.eventsController.add({'type': 'resumePruned', 'count': double.nan, 'bytes': double.infinity});
      await Future<void>.delayed(Duration.zero);

      // Unlock failure message rounds 30s lockout up to 1 min (never 0 分間)
      await ctrl.unlock(Uint8List.fromList(utf8.encode('Wrong#Pass1234')));
      expect(c2.read(passControllerProvider).message, contains('1 分間'));

      // lockNow failure still forces Dart lock generation bump
      final genBefore = c2.read(passControllerProvider).lockGeneration;
      await ctrl.lockNow('manual');
      expect(c2.read(passControllerProvider).lockGeneration, greaterThan(genBefore));

      // Delayed native locked event after leave() does not bump lockGeneration
      await ctrl.leave('manual');
      final genAfterLeave = c2.read(passControllerProvider).lockGeneration;
      fake.emitLocked('delayed_pause');
      await Future<void>.delayed(Duration.zero);
      expect(c2.read(passControllerProvider).lockGeneration, genAfterLeave);
    });

    testWidgets('[B-173][B-176][B-177] PassSecureTextField fails closed while checking IME and PassStrengthMeter avoids 320px/2.0x overflow', (tester) async {
      tester.view.physicalSize = const Size(320, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final imeCompleter = Completer<PassImeStatus>();
      final fake = _ErrorPassChannel(imeCompleter: imeCompleter);
      final ctrl = TextEditingController();
      addTearDown(ctrl.dispose);

      await tester.pumpWidget(
        passTestApp(
          fake,
          MediaQuery(
            data: const MediaQueryData(size: Size(320, 640), textScaler: TextScaler.linear(2.0)),
            child: Scaffold(
              body: ListView(
                padding: const EdgeInsets.all(12),
                children: [
                  PassSecureTextField(controller: ctrl, fieldKey: const ValueKey('pending_ime_field')),
                  const SizedBox(height: 12),
                  PassStrengthMeter(
                    result: const PassJudgeResult(
                      level: PassJudgeLevel.danger,
                      log10Guesses: 4.5,
                      length: 10,
                      reasons: ['短すぎます'],
                    ),
                    onGenerate: () {},
                  ),
                ],
              ),
            ),
          ),
        ),
      );
      await tester.pump();
      expect(tester.takeException(), isNull);
      // Fail-closed while activeIme() is still pending
      expect(tester.widget<TextField>(find.byKey(const ValueKey('pending_ime_field'))).readOnly, isTrue);

      imeCompleter.complete(PassImeStatus.unknown);
      await tester.pumpAndSettle();
      // Still fail-closed on PassImeStatus.unknown
      expect(tester.widget<TextField>(find.byKey(const ValueKey('pending_ime_field'))).readOnly, isTrue);
    });

    testWidgets('[B-176] PassJudgeWatcher clears stale judge result synchronously on edits', (tester) async {
      final pendingJudge = Completer<PassJudgeResult>();
      final fake = _ErrorPassChannel(judgeCompleter: pendingJudge);
      final buf = PassSecureBuffer();
      addTearDown(buf.dispose);
      final seen = <PassJudgeResult?>[];

      await tester.pumpWidget(
        passTestApp(
          fake,
          Consumer(
            builder: (context, ref, _) {
              return _WatcherHarness(ref: ref, buffer: buf, onResult: seen.add);
            },
          ),
        ),
      );

      buf.add('a');
      expect(seen.last, isNull, reason: 'must clear stale judge result before async evaluate completes');
      pendingJudge.complete(const PassJudgeResult(level: PassJudgeLevel.ok, log10Guesses: 14, length: 1));
      await tester.pumpAndSettle();
      expect(seen.last?.level, PassJudgeLevel.ok);
    });

    testWidgets('[B-192] PassImportPreviewScreen displays import failure as error and remains retryable', (tester) async {
      final fake = _ErrorPassChannel(importError: PlatformException(code: 'no_space'));
      final preview = parsePassTxt('Mail\tpw-1\n');
      await tester.pumpWidget(passTestApp(fake, PassImportPreviewScreen(preview: preview, fileName: 'a.txt')));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const ValueKey('pass_import_accept')));
      await tester.pumpAndSettle();
      expect(find.text('空き容量が不足しています'), findsOneWidget);
      expect(find.byIcon(Icons.error_outline), findsOneWidget);
      expect(find.byIcon(Icons.check_circle_outline), findsNothing);
      final btn = tester.widget<FilledButton>(find.byKey(const ValueKey('pass_import_accept')));
      expect(btn.onPressed, isNotNull, reason: 'failed import must remain retryable');
    });

    testWidgets('[B-196] PassTextView Markdown preview uses PASS-only SelectionArea', (tester) async {
      final fake = FakePassChannel()..mediaTexts['md1'] = '# Secret Heading\n\nBody text';
      const item = PassMediaItem(id: 'md1', name: 'secret.md', kind: 'text', category: 'text', size: 28);
      await tester.pumpWidget(passTestApp(fake, const PassMediaViewerScreen(item: item)));
      await tester.pumpAndSettle();

      // Exactly one SelectionArea (ours, with PASS-only contextMenuBuilder) — no nested default SelectionArea from MarkdownLite.
      final areas = tester.widgetList<SelectionArea>(find.byType(SelectionArea)).toList();
      expect(areas, hasLength(1));
      expect(areas.single.onSelectionChanged, isNotNull);
      expect(areas.single.contextMenuBuilder, isNotNull);
    });

    testWidgets('[B-171][B-186][B-200] PASS keypad, lock screen, and settings render cleanly at 320x640 and 2.0x scale', (tester) async {
      tester.view.physicalSize = const Size(320, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final fake = FakePassChannel();
      await tester.pumpWidget(
        passTestApp(
          fake,
          const MediaQuery(
            data: MediaQueryData(size: Size(320, 640), textScaler: TextScaler.linear(2.0)),
            child: PassLockScreen(),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(
        passTestApp(
          fake,
          const MediaQuery(
            data: MediaQueryData(size: Size(320, 640), textScaler: TextScaler.linear(2.0)),
            child: PassSettingsScreen(),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      // Verify PassSecureKeypad syncs mode when modes list changes
      final buf = PassSecureBuffer();
      addTearDown(buf.dispose);
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: PassSecureKeypad(
              buffer: buf,
              initialMode: PassKeypadMode.lower,
              modes: const [PassKeypadMode.lower, PassKeypadMode.upper],
            ),
          ),
        ),
      );
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: PassSecureKeypad(
              buffer: buf,
              initialMode: PassKeypadMode.upper,
              modes: const [PassKeypadMode.upper, PassKeypadMode.digits],
            ),
          ),
        ),
      );
      expect(find.byKey(const ValueKey('pass_key_Q')), findsOneWidget);
    });
  });
}

class _WatcherHarness extends StatefulWidget {
  const _WatcherHarness({required this.ref, required this.buffer, required this.onResult});

  final WidgetRef ref;
  final PassSecureBuffer buffer;
  final void Function(PassJudgeResult? result) onResult;

  @override
  State<_WatcherHarness> createState() => _WatcherHarnessState();
}

class _WatcherHarnessState extends State<_WatcherHarness> {
  late final PassJudgeWatcher _watcher;

  @override
  void initState() {
    super.initState();
    _watcher = PassJudgeWatcher(ref: widget.ref, buffer: widget.buffer, onResult: widget.onResult);
  }

  @override
  void dispose() {
    _watcher.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => const SizedBox.shrink();
}
