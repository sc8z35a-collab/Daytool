import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:daytool/core/db/app_database.dart';
import 'package:daytool/core/network/api_client.dart';
import 'package:daytool/core/network/sync_service.dart';
import 'package:daytool/core/platform/device_spec_channel.dart';
import 'package:daytool/core/platform/diagnostics_channel.dart';
import 'package:daytool/core/platform/export_service_channel.dart';
import 'package:daytool/core/platform/media_picker_channel.dart';
import 'package:daytool/core/platform/video_player_channel.dart';
import 'package:daytool/core/providers.dart';
import 'package:daytool/core/theme/daytool_theme.dart';
import 'package:daytool/features/auth/session_store.dart';
import 'package:daytool/features/device_info/device_info_screen.dart';
import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/file_size_predictor.dart';
import 'package:daytool/features/media_concat/domain/media_clip.dart';
import 'package:daytool/features/media_concat/domain/timeline_math.dart';
import 'package:daytool/features/media_concat/engine/batch_export_pipeline.dart';
import 'package:daytool/features/media_concat/engine/codec_selector.dart';
import 'package:daytool/features/media_concat/engine/ffmpeg_command_builder.dart';
import 'package:daytool/features/media_concat/presentation/widgets/export_progress_overlay.dart';
import 'package:daytool/features/media_concat/presentation/widgets/media_preview_modal.dart';
import 'package:daytool/features/media_concat/presentation/widgets/mediastore_picker_sheet.dart';
import 'package:daytool/features/media_concat/state/export_job_controller.dart';
import 'package:daytool/features/media_concat/state/export_settings_controller.dart';
import 'package:daytool/features/media_concat/state/timeline_controller.dart';
import 'package:daytool/features/pass/data/pass_import_parser.dart';
import 'package:daytool/features/pass/data/pass_models.dart';
import 'package:daytool/features/pass/presentation/pass_backup_screen.dart';
import 'package:daytool/features/pass/presentation/pass_file_browser_screen.dart';
import 'package:daytool/features/pass/presentation/pass_logs_screen.dart';
import 'package:daytool/features/pass/presentation/pass_media_screen.dart';
import 'package:daytool/features/pass/presentation/pass_media_viewer_screen.dart';
import 'package:daytool/features/pass/presentation/pass_secrets_screen.dart';
import 'package:daytool/features/pass/presentation/pass_setup_screen.dart';
import 'package:daytool/features/pass/presentation/pass_shell_screen.dart';
import 'package:daytool/features/pass/presentation/widgets/pass_secure_image_provider.dart';
import 'package:daytool/features/pass/presentation/widgets/pass_secure_keypad.dart';
import 'package:daytool/features/pass/presentation/widgets/pass_secure_text_field.dart';
import 'package:daytool/features/pass/state/pass_controller.dart';
import 'package:daytool/features/pass/state/pass_secure_buffer.dart';
import 'package:drift/drift.dart' hide isNotNull, isNull;
import 'package:drift/native.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

import '../support/pass_fakes.dart';

/// 1x1 transparent PNG bytes.
final _kPng1x1 = Uint8List.fromList(const [
  0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
  0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
  0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
  0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
  0x42, 0x60, 0x82,
]);

class _ExtendedFakePassChannel extends FakePassChannel {
  bool throwOnGetStatus = false;
  bool emitLockOnLockNow = true;
  Completer<void>? leaveGate;
  Completer<void>? enterGate;
  Completer<PassUnlockResult>? unlockGate;
  Completer<String>? generateGate;
  Completer<void>? resumeGate;
  bool throwOnBrowserList = false;
  bool throwOnLogsPage2 = false;
  bool throwOnIme = false;

  int logsListCalls = 0;
  int videoStatusCalls = 0;
  final List<int> disposedTextures = [];
  final List<(List<String>, bool?)> importStartCalls = [];
  final List<String> resumeJobCalls = [];
  final List<String> discardJobCalls = [];
  final List<PassSecretSummary> secrets = [];
  final Map<String, String> revealedById = {};
  List<PassResumeJob> resumeJobs = const [];
  PassVolumes volumes = const PassVolumes(
    allFilesAccess: true,
    volumes: [PassVolume(path: '/storage/emulated/0', label: '内部ストレージ', primary: true, removable: false)],
  );

  @override
  Future<PassStatus> getStatus() async {
    if (throwOnGetStatus) throw PlatformException(code: 'status_failed');
    return super.getStatus();
  }

  @override
  Future<void> enterPass() async {
    calls.add('enterPass');
    await enterGate?.future;
  }

  @override
  Future<void> leavePass({required String reason, bool keepSecure = false}) async {
    calls.add('leavePass:$reason');
    await leaveGate?.future;
  }

  @override
  Future<void> lockNow(String reason) async {
    calls.add('lockNow:$reason');
    if (emitLockOnLockNow) emitLocked(reason);
  }

  @override
  Future<PassUnlockResult> unlock(Uint8List password) async {
    password.fillRange(0, password.length, 0);
    if (unlockGate != null) return unlockGate!.future;
    return const PassUnlockResult(ok: true, viaRecovery: true, newRecoveryCode: 'REC11-REC22-REC33-REC44-REC55');
  }

  @override
  Future<String> createVault(Uint8List password, PassKdfCalibration? kdf) async {
    password.fillRange(0, password.length, 0);
    return 'ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2';
  }

  @override
  Future<PassKdfCalibration> calibrate() async =>
      const PassKdfCalibration(mKib: 65536, tCost: 3, pLanes: 2, estimatedMs: 100, slowDevice: false);

  @override
  Future<String> generatePassword({int length = 20}) async {
    if (generateGate != null) return generateGate!.future;
    return super.generatePassword(length: length);
  }

  @override
  Future<PassImeStatus> activeIme() async {
    if (throwOnIme) throw PlatformException(code: 'ime_err');
    return super.activeIme();
  }

  @override
  Future<List<PassSecretSummary>> secretsList() async => List.of(secrets);

  @override
  Future<String> secretReveal(String id) async => revealedById[id] ?? '';

  @override
  Future<void> secretDelete(String id) async {
    secrets.removeWhere((s) => s.id == id);
  }

  @override
  Future<List<PassMediaItem>> mediaList() async => const [];

  @override
  Future<PassResumeListing> resumeList() async => PassResumeListing(jobs: resumeJobs, pruned: const []);

  @override
  Future<PassImportEstimate> importEstimate(List<String> paths) async =>
      const PassImportEstimate(totalBytes: 1024, etaMs: 100, freeBytes: 1 << 30, requiredBytes: 1 << 29, enoughSpace: true);

  @override
  Future<void> importStart(List<String> paths, {bool? strip}) async {
    importStartCalls.add((paths, strip));
  }

  @override
  Future<void> resumeJob(String itemId) async {
    resumeJobCalls.add(itemId);
    await resumeGate?.future;
  }

  @override
  Future<void> discardJob(String itemId) async {
    discardJobCalls.add(itemId);
  }

  @override
  Future<Map<Object?, Object?>> videoOpen(String id) async => {
        'textureId': 7,
        'width': 1280,
        'height': 720,
        'durationMs': 10000,
      };

  @override
  Future<void> videoPlay(int textureId) async {}

  @override
  Future<void> videoPause(int textureId) async {}

  @override
  Future<void> videoSetMuted(int textureId, bool muted) async {}

  @override
  Future<Map<Object?, Object?>> videoStatus(int textureId) async {
    videoStatusCalls++;
    return {'positionMs': 1000, 'durationMs': 10000, 'playing': true};
  }

  @override
  Future<void> videoDispose(int textureId) async {
    disposedTextures.add(textureId);
  }

  @override
  Future<Map<Object?, Object?>> audioOutputs() async => {'privateConnected': true};

  @override
  Future<PassVolumes> browserVolumes() async => volumes;

  @override
  Future<PassDirListing> browserList(String path, {Set<String>? kinds}) async {
    if (throwOnBrowserList) {
      throw PlatformException(code: 'io_err', message: 'ボリュームにアクセスできません');
    }
    return PassDirListing(
      path: path,
      parent: '',
      entries: [
        PassDirEntry(name: 'photo.jpg', path: '$path/photo.jpg', isDir: false, size: 100, modifiedMs: 1700000000000, kind: 'image'),
      ],
    );
  }

  @override
  Future<PassLogPage> logsList({
    int offset = 0,
    int limit = 100,
    String query = '',
    List<PassLogType> types = const [],
    String? archiveId,
  }) async {
    logsListCalls++;
    if (throwOnLogsPage2 && offset > 0) {
      throw PlatformException(code: 'logs_io', message: 'page 2 failed');
    }
    return super.logsList(offset: offset, limit: limit, query: query, types: types, archiveId: archiveId);
  }
}

class _FakeMediaPicker extends MediaPickerChannel {
  Completer<bool>? permissionGate;
  bool returnEmptyHasMore = false;
  int queryCalls = 0;
  bool failNextProbe = false;
  int probeCalls = 0;

  @override
  Future<bool> requestMediaPermissions() async {
    if (permissionGate != null) return permissionGate!.future;
    return true;
  }

  @override
  Future<List<MediaBucket>> listMediaBuckets() async => const [
        MediaBucket(bucketId: '__ALL__', name: 'すべて', count: 10),
      ];

  @override
  Future<MediaPageResult> queryMediaStorePage({
    String? bucketId,
    String mediaFilter = 'all',
    required int offset,
    int limit = 120,
  }) async {
    queryCalls++;
    if (returnEmptyHasMore && offset > 0) {
      return const MediaPageResult(items: [], totalCount: 200, hasMore: true);
    }
    return MediaPageResult(
      items: List.generate(
        5,
        (i) => NativeMediaItem(
          uri: 'content://media/${offset + i}',
          displayName: 'item_${offset + i}.jpg',
          mimeType: 'image/jpeg',
          isVideo: false,
          sizeBytes: 1000,
          width: 1920,
          height: 1080,
          durationMs: 0,
          hasAudio: false,
          rotationDegrees: 0,
          exifOrientation: 1,
          isHdr: false,
          requiresImagePredecode: false,
          metadataProbed: true,
        ),
      ),
      totalCount: 200,
      hasMore: true,
    );
  }

  @override
  Future<NativeMediaItem> probeClipMetadata(String uri, {String? mediaTypeHint}) async {
    probeCalls++;
    if (failNextProbe) {
      failNextProbe = false;
      throw PlatformException(code: 'PROBE_FAILED');
    }
    return NativeMediaItem(
      uri: uri,
      displayName: 'v.mkv',
      mimeType: 'video/x-matroska',
      isVideo: true,
      sizeBytes: 2048,
      width: 1920,
      height: 1080,
      durationMs: 12000,
      hasAudio: false,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: false,
      requiresImagePredecode: false,
      metadataProbed: true,
    );
  }

  @override
  Future<PreparedExportInput> prepareInputForExport({
    required String uri,
    required String targetDirPath,
    required String baseName,
    required bool isVideo,
    String? displayName,
    String? mimeType,
  }) async {
    final f = File(p.join(targetDirPath, '$baseName.mp4'));
    await f.parent.create(recursive: true);
    await f.writeAsBytes(const [0, 1, 2, 3]);
    return PreparedExportInput(path: f.path, isTempCopy: true, sizeBytes: 4);
  }
}

class _FakePipelineFfmpeg implements FfmpegExecutor {
  _FakePipelineFfmpeg({
    this.failMissingAudioOnHasAudio = false,
    this.chunkBytes = 4096,
    this.gate,
  });

  final bool failMissingAudioOnHasAudio;
  final int chunkBytes;
  final Completer<void>? gate;
  final List<List<String>> calls = [];

  @override
  Future<FfmpegCapabilities> probeCapabilities() async => const FfmpegCapabilities(
        encoders: {'h264_mediacodec', 'libx264', 'aac'},
        hasZscaleTonemap: false,
      );

  @override
  Future<String> resolveInputPath(String uri) async => uri;

  @override
  Future<FfmpegRunResult> run({
    required List<String> arguments,
    void Function(int timeMs)? onTimeMs,
  }) async {
    calls.add(List<String>.from(arguments));
    if (gate != null) await gate!.future;
    final joined = arguments.join(' ');
    if (failMissingAudioOnHasAudio && joined.contains('[0:a]')) {
      return const FfmpegRunResult(
        success: false,
        cancelled: false,
        outputLog: "Stream specifier ':a' in filtergraph description matches no streams.",
      );
    }
    final outFile = File(arguments.last);
    await outFile.parent.create(recursive: true);
    await outFile.writeAsBytes(List<int>.filled(chunkBytes, 1));
    onTimeMs?.call(500);
    return const FfmpegRunResult(success: true, cancelled: false, outputLog: '');
  }

  @override
  Future<void> cancelAll() async {}
}

class _NoopDiagnostics extends DiagnosticsChannel {
  @override
  Future<void> resetExportStageLog(String header) async {}

  @override
  Future<void> recordExportStage(String stage, [String detail = '']) async {}
}

class _FakeExportService extends ExportServiceChannel {
  @override
  Stream<ExportServiceEvent> get events => const Stream.empty();

  @override
  Future<bool> requestNotificationPermission() async => true;

  @override
  Future<bool> ensureLegacyWritePermission() async => true;

  @override
  Future<bool> startForegroundExport({
    required String title,
    required String subtitle,
    required int progress,
    required int elapsedSec,
  }) async =>
      false;

  @override
  Future<SavedVideoResult> saveVideoToMediaStore({
    required String sourcePath,
    required String displayName,
    required String mimeType,
  }) async {
    final f = File(sourcePath);
    final sz = await f.exists() ? await f.length() : 4096;
    return SavedVideoResult(
      uri: 'content://media/video/1',
      displayName: displayName,
      relativePath: 'Movies/DAYTOOL/$displayName',
      sizeBytes: sz,
    );
  }
}

class _SeekTrackingPlayer extends VideoPlayerChannel {
  final List<int> seeks = [];
  int positionMs = 5000;

  @override
  Future<NativeVideoSession> open(String uri) async =>
      const NativeVideoSession(textureId: 11, width: 1920, height: 1080, durationMs: 10000);

  @override
  Future<void> setLooping(int textureId, bool looping) async {}

  @override
  Future<void> seekTo(int textureId, int positionMs) async {
    seeks.add(positionMs);
    this.positionMs = positionMs;
  }

  @override
  Future<void> play(int textureId) async {}

  @override
  Future<NativeVideoStatus> getStatus(int textureId) async =>
      NativeVideoStatus(positionMs: positionMs, durationMs: 10000, isPlaying: true);

  @override
  Future<void> dispose(int textureId) async {}
}

MediaClip _sampleClip({
  String id = 'c1',
  bool isVideo = true,
  bool hasAudio = true,
  bool metadataProbed = true,
  int width = 1920,
  int height = 1080,
  int trimStartTicks = 0,
  int trimEndTicks = 200,
}) =>
    MediaClip(
      id: id,
      uri: 'content://clip/$id',
      displayName: isVideo ? '$id.mp4' : '$id.jpg',
      mimeType: isVideo ? 'video/mp4' : 'image/jpeg',
      isVideo: isVideo,
      width: width,
      height: height,
      sourceDurationMs: isVideo ? 10000 : 0,
      durationTicks: 200,
      trimStartTicks: trimStartTicks,
      trimEndTicks: trimEndTicks,
      hasAudio: hasAudio,
      rotationDegrees: 0,
      exifOrientation: 1,
      isHdr: false,
      requiresImagePredecode: false,
      metadataProbed: metadataProbed,
    );

DeviceSpec _deviceSpec4k60() => const DeviceSpec(
      manufacturer: 'Google',
      model: 'Pixel',
      device: 'px',
      socModel: 'Tensor',
      androidVersion: '15',
      sdkInt: 35,
      totalRamBytes: 12000000000,
      availableRamBytes: 6000000000,
      cpuCores: 8,
      supportedAbis: ['arm64-v8a'],
      specHash: 'h',
      probedAtMs: 0,
      codecs: {
        'h264': CodecCapability(
          codecKey: 'h264',
          mimeType: 'video/avc',
          available: true,
          hardwareAccelerated: true,
          encoderName: 'c2.hw.h264',
          maxWidth: 3840,
          maxHeight: 2160,
          widthAlignment: 2,
          heightAlignment: 2,
          maxFrameRate: 240,
          minBitrateBps: 100000,
          maxBitrateBps: 100000000,
          supportsCbr: true,
          supportsVbr: true,
          supportedMatrix: {},
          fpsRangeByResolution: {
            '1080p': [1, 120],
            '2160p': [1, 60],
          },
        ),
      },
    );

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });

  group('PASS Regressions [B-030..B-045]', () {
    test('[B-030] PassController.finishSetup fails closed when getStatus fails, is locked, or is tamperHalted', () async {
      final ch = _ExtendedFakePassChannel()
        ..status = const PassStatus(
          nativeAvailable: true,
          vaultExists: true,
          unlocked: false,
          lockoutRemainingMs: 0,
          failCount: 0,
          tamperHalted: false,
          tamperReason: '',
          protectionLevel: 'StrongBox',
          strongBox: true,
          nativeVersion: '1.0',
          backPracticeDone: true,
        );
      final c = ProviderContainer(overrides: [passChannelProvider.overrideWithValue(ch)]);
      addTearDown(() async {
        c.dispose();
        await ch.eventsController.close();
      });
      await c.read(passControllerProvider.notifier).enter();
      await c.read(passControllerProvider.notifier).finishSetup();
      expect(c.read(passControllerProvider).phase, PassPhase.locked);

      ch.throwOnGetStatus = true;
      await c.read(passControllerProvider.notifier).finishSetup();
      expect(c.read(passControllerProvider).phase, isNot(PassPhase.unlocked));
    });

    test('[B-031] PassController enter/leave/lockNow/onBackground close epoch & recoveryCode races', () async {
      final ch = _ExtendedFakePassChannel()..emitLockOnLockNow = false;
      final c = ProviderContainer(overrides: [passChannelProvider.overrideWithValue(ch)]);
      addTearDown(() async {
        c.dispose();
        await ch.eventsController.close();
      });
      final ctrl = c.read(passControllerProvider.notifier);

      // 1. Stale leave() completing after new enter() must not bump lockGeneration or eject.
      ch.leaveGate = Completer<void>();
      final leaveFut = ctrl.leave('closed');
      await Future<void>.delayed(Duration.zero);
      await ctrl.enter();
      final genAfterEnter = c.read(passControllerProvider).lockGeneration;
      ch.leaveGate!.complete();
      await leaveFut;
      expect(c.read(passControllerProvider).lockGeneration, genAfterEnter);
      expect(c.read(passControllerProvider).phase, PassPhase.unlocked);

      // 2. Delayed locked event arriving while enterPass is in flight must be ignored.
      ch.enterGate = Completer<void>();
      final enterFut = ctrl.enter();
      await Future<void>.delayed(Duration.zero);
      ch.emitLocked('stale_leave');
      ch.enterGate!.complete();
      await enterFut;
      expect(c.read(passControllerProvider).phase, PassPhase.unlocked);

      // 3. lockNow() transitions to locked even if EventChannel omits 'locked', and cancels in-flight unlock.
      ch.unlockGate = Completer<PassUnlockResult>();
      await ctrl.lockNow('manual');
      expect(c.read(passControllerProvider).phase, PassPhase.locked);

      // 4. onBackground() clears pendingRecoveryCode and invalidates in-flight unlock().
      final pendingUnlock = ctrl.unlock(Uint8List.fromList(utf8.encode('pw')));
      await Future<void>.delayed(Duration.zero);
      ctrl.onBackground();
      ch.unlockGate!.complete(
        const PassUnlockResult(ok: true, viaRecovery: true, newRecoveryCode: 'SECRET-CODE'),
      );
      final unlockRes = await pendingUnlock;
      expect(unlockRes.ok, isFalse);
      expect(c.read(passControllerProvider).pendingRecoveryCode, isNull);
    });

    testWidgets('[B-032][B-041] PassMediaScreen passes explicit strip:true and serializes resume/discard actions', (tester) async {
      final ch = _ExtendedFakePassChannel()
        ..settings = const PassVaultSettings(stripJpeg: false, stripPng: false, stripVideo: false)
        ..resumeJobs = [
          const PassResumeJob(
            itemId: 'job1',
            name: 'clip1.mp4',
            sourceSize: 1000,
            doneBytes: 500,
            partialBytes: 500,
            createdAtMs: 1,
            expiresAtMs: 0,
          ),
          const PassResumeJob(
            itemId: 'job2',
            name: 'clip2.mp4',
            sourceSize: 1000,
            doneBytes: 100,
            partialBytes: 100,
            createdAtMs: 2,
            expiresAtMs: 0,
          ),
        ];
      addTearDown(ch.eventsController.close);

      await tester.pumpWidget(passTestApp(ch, const PassMediaScreen()));
      await tester.pumpAndSettle();

      // [B-041] Starting resume on job1 must disable job2 & discard buttons until batchFinished.
      ch.resumeGate = Completer<void>();
      await tester.tap(find.descendant(of: find.byKey(const ValueKey('pass_resume_job1')), matching: find.text('再開')));
      await tester.pump();
      final job2Resume = tester.widget<FilledButton>(
        find.ancestor(
          of: find.descendant(of: find.byKey(const ValueKey('pass_resume_job2')), matching: find.text('再開')),
          matching: find.byType(FilledButton),
        ),
      );
      expect(job2Resume.onPressed, isNull);
      final job1Discard = tester.widget<TextButton>(
        find.ancestor(
          of: find.descendant(of: find.byKey(const ValueKey('pass_resume_job1')), matching: find.text('今すぐ破棄')),
          matching: find.byType(TextButton),
        ),
      );
      expect(job1Discard.onPressed, isNull);
      ch.resumeGate!.complete();
      await tester.pump();
      expect(ch.resumeJobCalls, ['job1']);
      ch.eventsController.add({'type': 'batchFinished', 'imported': 1, 'failed': 0});
      await tester.pumpAndSettle();

      // [B-032] Toggling metadata strip ON in _ImportConfirmDialog must pass strip: true (not null).
      ch.resumeJobs = const [];
      await tester.tap(find.byKey(const ValueKey('pass_media_import')));
      await tester.pumpAndSettle();
      // Select internal storage -> photo.jpg -> confirm
      await tester.tap(find.text('内部ストレージ'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('photo.jpg'));
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey('pass_browser_confirm')));
      await tester.pumpAndSettle();
      // Vault had stripJpeg/Png/Video all false -> toggle switch ON and tap 開始
      await tester.tap(find.byType(SwitchListTile));
      await tester.pump();
      await tester.tap(find.text('開始'));
      await tester.pumpAndSettle();
      expect(ch.importStartCalls, hasLength(1));
      expect(ch.importStartCalls.single.$2, isTrue);
    });

    testWidgets('[B-033] PassSecureImage disposes revoked image safely via fallback timer and never upscales', (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: PassSecureImage(
              load: () async => Uint8List.fromList(_kPng1x1),
              targetWidth: 1080,
            ),
          ),
        ),
      );
      await tester.runAsync(() async {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      });
      await tester.pump();
      final raw = tester.widget<RawImage>(find.byType(RawImage));
      expect(raw.image, isNotNull);
      // 1x1 PNG must NOT be upscaled to 1080x1080.
      expect(raw.image!.width, 1);
      expect(raw.image!.height, 1);

      final imgRef = raw.image!;
      PassSecureImageRegistry.disposeAll();
      await tester.pump(const Duration(milliseconds: 80));
      expect(imgRef.debugDisposed, isTrue);
      expect(tester.takeException(), isNull);
    });

    testWidgets('[B-034] PassSecureTextField re-checks IME on tap/focus even when previously allowed and shows banner on error/block', (tester) async {
      final ch = _ExtendedFakePassChannel();
      addTearDown(ch.eventsController.close);
      final ctrl = TextEditingController();
      addTearDown(ctrl.dispose);

      await tester.pumpWidget(
        passTestApp(
          ch,
          Scaffold(
            body: PassSecureTextField(
              controller: ctrl,
              label: '検索',
              showImeHeader: false,
              fieldKey: const ValueKey('sec_field'),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.widget<TextField>(find.byKey(const ValueKey('sec_field'))).readOnly, isFalse);

      // Mid-session switch to 3rd-party IME without app pause/resume: tapping must re-check and lock readOnly + show switcher.
      ch.ime = const PassImeStatus(
        label: '3rdPartyIME',
        packageName: 'com.untrusted.ime',
        allowed: false,
        verification: 'サードパーティ製',
      );
      await tester.tap(find.byKey(const ValueKey('sec_field')));
      await tester.pumpAndSettle();
      expect(tester.widget<TextField>(find.byKey(const ValueKey('sec_field'))).readOnly, isTrue);
      expect(find.text('切り替える'), findsOneWidget);

      // Re-check error must fail closed (never reuse stale allowed status).
      ch.ime = const PassImeStatus(label: 'Gboard', packageName: 'com.google', allowed: true, verification: 'ok');
      await tester.tap(find.byKey(const ValueKey('sec_field')));
      await tester.pumpAndSettle();
      expect(tester.widget<TextField>(find.byKey(const ValueKey('sec_field'))).readOnly, isFalse);

      ch.throwOnIme = true;
      await tester.tap(find.byKey(const ValueKey('sec_field')));
      await tester.pumpAndSettle();
      expect(tester.widget<TextField>(find.byKey(const ValueKey('sec_field'))).readOnly, isTrue);
    });

    testWidgets('[B-035] collectPassCapsuleSecrets registers wiper and wipes collected secrets on onBackground', (tester) async {
      final ch = _ExtendedFakePassChannel();
      addTearDown(ch.eventsController.close);
      Future<PassCapsuleSecrets?>? pending;

      await tester.pumpWidget(
        passTestApp(
          ch,
          Builder(
            builder: (context) => Scaffold(
              body: Consumer(
                builder: (ctx, ref, _) => FilledButton(
                  onPressed: () {
                    pending = collectPassCapsuleSecrets(
                      ctx,
                      passController: ref.read(passControllerProvider.notifier),
                    );
                  },
                  child: const Text('start'),
                ),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('start'));
      await tester.pumpAndSettle();

      // Complete prompt 1 (master password) so got[0] holds secret bytes while prompt 2 is open.
      await typeOnPassKeypad(tester, 'Abcdef123456');
      await tester.tap(find.byKey(const ValueKey('pass_key_submit')));
      await tester.pumpAndSettle();

      // Trigger background wipe while prompt 2 is still open.
      final container = ProviderScope.containerOf(tester.element(find.text('start')));
      container.read(passControllerProvider.notifier).onBackground();
      // Dismiss prompt 2
      Navigator.of(tester.element(find.byKey(const ValueKey('pass_secure_keypad')))).pop();
      await tester.pumpAndSettle();
      expect(await pending, isNull);
    });

    testWidgets('[B-036][B-037][B-042] PassSecretsScreen excludes revealed secret from Semantics, wipes preview on lock, and caps/preserves parser metadata', (tester) async {
      // [B-042] Row-count cap & metadata preservation in tooLongAsText().
      final hugeTxt = List.generate(kPassMaxImportRows + 1, (i) => 't$i\tv$i').join('\n');
      expect(() => parsePassTxt(hugeTxt), throwsFormatException);
      final hugeJson = jsonEncode(List.generate(kPassMaxImportRows + 1, (i) => {'title': 't$i', 'value': 'v$i'}));
      expect(() => parsePassJson(hugeJson), throwsFormatException);

      final parsedMeta = parsePassJson(jsonEncode([
        {
          'title': 'API Token',
          'value': 'x' * 120,
          'username': 'alice',
          'url': 'https://example.com',
          'notes': 'prod key',
        },
      ]));
      expect(parsedMeta.tooLongAsText(), 'API Token\t${'x' * 120}\talice\thttps://example.com\tprod key');

      // [B-036] Revealed secret must NOT appear in Semantics tree.
      final ch = _ExtendedFakePassChannel()
        ..secrets.add(const PassSecretSummary(id: 's1', title: 'Bank', valueLength: 10))
        ..revealedById['s1'] = 'MySecret#99';
      addTearDown(ch.eventsController.close);

      final semanticsHandle = tester.ensureSemantics();
      try {
        await tester.pumpWidget(passTestApp(ch, const PassSecretsScreen()));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Bank'));
        await tester.pumpAndSettle();
        expect(find.text('MySecret#99'), findsOneWidget);
        final semNode = tester.getSemantics(find.byKey(const ValueKey('pass_secret_value_s1')));
        expect(semNode.label.contains('MySecret#99'), isFalse);
      } finally {
        semanticsHandle.dispose();
      }

      // [B-037] PassImportPreviewScreen hides imported rows & disables actions after wipe.
      final preview = parsePassTxt('SecretTitle\tVal123456');
      await tester.pumpWidget(passTestApp(ch, PassImportPreviewScreen(preview: preview, fileName: 'import.txt')));
      await tester.pumpAndSettle();
      expect(find.text('SecretTitle'), findsOneWidget);
      final container = ProviderScope.containerOf(tester.element(find.byType(PassImportPreviewScreen)));
      container.read(passControllerProvider.notifier).onBackground();
      await tester.pump();
      expect(find.text('SecretTitle'), findsNothing);
    });

    testWidgets('[B-038][B-044] PassSetupScreen wipe exits recoveryCode without soft-lock and guards generatePassword race', (tester) async {
      final ch = _ExtendedFakePassChannel();
      addTearDown(ch.eventsController.close);
      await tester.pumpWidget(passTestApp(ch, const PassSetupScreen()));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const ValueKey('pass_setup_start')));
      await tester.pumpAndSettle();
      // Advance calibrate -> blockWords -> password.
      await tester.tap(find.text('次へ'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('次へ（マスターパスワード）'));
      await tester.pumpAndSettle();

      // [B-044] Enter valid password, start delayed generatePassword, assert submit is disabled while generating.
      await typeOnPassKeypad(tester, 'Abcdef123456');
      await tester.pump(const Duration(milliseconds: 220));
      ch.generateGate = Completer<String>();
      await tester.ensureVisible(find.byKey(const ValueKey('pass_generate_green')));
      await tester.tap(find.byKey(const ValueKey('pass_generate_green')));
      await tester.pump();
      final keypadWhileGen = tester.widget<PassSecureKeypad>(find.byKey(const ValueKey('pass_setup_keypad')));
      expect(keypadWhileGen.submitEnabled, isFalse);

      // Wipe cancels stale generatePassword application.
      final container = ProviderScope.containerOf(tester.element(find.byType(PassSetupScreen)));
      container.read(passControllerProvider.notifier).onBackground();
      ch.generateGate!.complete('StaleGen#123456');
      await tester.pumpAndSettle();
      expect(tester.widget<PassSecureKeypad>(find.byKey(const ValueKey('pass_setup_keypad'))).buffer.isEmpty, isTrue);

      // [B-038] Advance through vault creation to recoveryCode, wipe, and verify backOverride is cleared & UI is not blank.
      ch.generateGate = null;
      await typeOnPassKeypad(tester, 'Abcdef123456');
      await tester.pump(const Duration(milliseconds: 220));
      await tester.ensureVisible(find.byKey(const ValueKey('pass_key_submit')));
      await tester.tap(find.byKey(const ValueKey('pass_key_submit')));
      await tester.pumpAndSettle();
      await typeOnPassKeypad(tester, 'Abcdef123456');
      await tester.ensureVisible(find.byKey(const ValueKey('pass_key_submit')));
      await tester.tap(find.byKey(const ValueKey('pass_key_submit')));
      await tester.pumpAndSettle();
      expect(find.text('ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2'), findsOneWidget);
      container.read(passControllerProvider.notifier).onBackground();
      await tester.pumpAndSettle();
      expect(container.read(passControllerProvider.notifier).backOverride, isNull);
      expect(find.byKey(const ValueKey('pass_practice_done')), findsOneWidget);
    });

    testWidgets('[B-039] PassShellScreen._exitToHub never pops root when shellRoute already removed', (tester) async {
      final ch = _ExtendedFakePassChannel();
      addTearDown(ch.eventsController.close);
      final navKey = GlobalKey<NavigatorState>();
      await tester.pumpWidget(
        ProviderScope(
          overrides: passOverrides(ch),
          child: MaterialApp(
            navigatorKey: navKey,
            theme: DaytoolTheme.build(),
            home: const Scaffold(body: Text('ROOT_HUB')),
          ),
        ),
      );
      unawaited(navKey.currentState!.push(MaterialPageRoute<void>(builder: (_) => const PassShellScreen())));
      await tester.pumpAndSettle();

      ch.leaveGate = Completer<void>();
      ch.emitLocked('screen_off');
      await tester.pump();
      // External lockdown removes PassShellScreen route before leave() completes.
      navKey.currentState!.popUntil((r) => r.isFirst);
      ch.leaveGate!.complete();
      await tester.pumpAndSettle();
      expect(find.text('ROOT_HUB'), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets('[B-040] PassVideoView filters textureId and tears down Texture/ticker on videoError', (tester) async {
      final ch = _ExtendedFakePassChannel();
      addTearDown(ch.eventsController.close);
      const item = PassMediaItem(id: 'v1', name: 'clip.mp4', kind: 'video', category: 'video', size: 1000);
      await tester.pumpWidget(passTestApp(ch, const Scaffold(body: PassVideoView(item: item))));
      await tester.pumpAndSettle();
      expect(find.byType(Texture), findsOneWidget);

      // Stale textureId error must be ignored.
      ch.eventsController.add({'type': 'videoError', 'textureId': 999, 'message': 'STALE'});
      await tester.pump();
      await tester.pump();
      expect(find.byType(Texture), findsOneWidget);

      // Active textureId error must dispose texture, stop polling, and show error.
      ch.eventsController.add({'type': 'videoError', 'textureId': 7, 'message': 'DECODER_FAIL'});
      await tester.pump();
      await tester.pump();
      expect(find.byType(Texture), findsNothing);
      expect(find.textContaining('DECODER_FAIL'), findsOneWidget);
      expect(ch.disposedTextures, contains(7));
      final callsBefore = ch.videoStatusCalls;
      await tester.pump(const Duration(seconds: 2));
      expect(ch.videoStatusCalls, callsBefore);
    });

    testWidgets('[B-043] PassFileBrowserScreen displays volume-open error and PassLogsScreen prevents scroll retry storm', (tester) async {
      final ch = _ExtendedFakePassChannel()
        ..throwOnBrowserList = true
        ..throwOnLogsPage2 = true
        ..logEntries.addAll(
          List.generate(
            120,
            (i) => PassLogEntry(
              seqNo: i + 1,
              wallTimeMs: 1700000000000 + i * 1000,
              monotonicMs: i * 1000,
              bootCount: 1,
              type: PassLogType.passwordAccess,
              result: 'SUCCESS',
              vaultName: 'entry_$i',
              itemId: 'id_$i',
            ),
          ),
        );
      addTearDown(ch.eventsController.close);

      await tester.pumpWidget(
        passTestApp(ch, const PassFileBrowserScreen(mode: PassBrowseMode.pickFile)),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('内部ストレージ'));
      await tester.pumpAndSettle();
      expect(find.textContaining('ボリュームにアクセスできません'), findsOneWidget);

      // PassLogsScreen: failing page 2 shows retry button and does not spam logsList on extra scroll ticks.
      await tester.pumpWidget(passTestApp(ch, const PassLogsScreen()));
      await tester.pumpAndSettle();
      final scrollable = find.byType(Scrollable).first;
      await tester.scrollUntilVisible(
        find.byKey(const ValueKey('pass_logs_retry_more')),
        800,
        scrollable: scrollable,
      );
      await tester.pumpAndSettle();
      final callsAfterError = ch.logsListCalls;
      await tester.drag(scrollable, const Offset(0, -500));
      await tester.pumpAndSettle();
      expect(ch.logsListCalls, callsAfterError);
      expect(find.byKey(const ValueKey('pass_logs_retry_more')), findsOneWidget);
    });

    testWidgets('[B-045] PassSecretDisplay press-and-hold peek survives >= 600ms without Tooltip cancellation', (tester) async {
      final buf = PassSecureBuffer()..add('HoldSecret1234');
      addTearDown(buf.dispose);
      await tester.pumpWidget(
        MaterialApp(
          theme: DaytoolTheme.build(),
          home: Scaffold(body: PassSecretDisplay(buffer: buf)),
        ),
      );
      final gesture = await tester.startGesture(tester.getCenter(find.byKey(const ValueKey('pass_secret_peek_btn'))));
      await tester.pump();
      expect(find.text('HoldSecret1234'), findsOneWidget);
      await tester.pump(const Duration(milliseconds: 700));
      expect(find.text('HoldSecret1234'), findsOneWidget);
      await gesture.up();
      await tester.pump();
      expect(find.text('HoldSecret1234'), findsNothing);
    });
  });

  group('MEDIA_CONCAT Regressions [B-046..B-054]', () {
    test('[B-046] ExportSettingsController clamps fps on async DeviceSpec load and CodecSelector checks per-resolution FPS', () async {
      final specCompleter = Completer<DeviceSpec>();
      final container = ProviderContainer(
        overrides: [
          deviceSpecProvider.overrideWith((_) => specCompleter.future),
        ],
      );
      addTearDown(container.dispose);

      final ctrl = container.read(exportSettingsControllerProvider.notifier);
      ctrl.setResolution(ResolutionPreset.p2160);
      ctrl.setFps(120);
      expect(container.read(exportSettingsControllerProvider).fps, 120);

      specCompleter.complete(_deviceSpec4k60());
      await container.read(deviceSpecProvider.future);
      await Future<void>.delayed(Duration.zero);
      expect(container.read(exportSettingsControllerProvider).fps, 60);

      // CodecSelector falls back to SW for 4K@120fps even though global maxFrameRate is 240.
      final selected = CodecSelector.select(
        format: ExportFormat.h264Mp4,
        dimensions: const OutputDimensions(3840, 2160),
        fps: 120,
        videoBitrateBps: 20000000,
        deviceSpec: _deviceSpec4k60(),
        availableFfmpegEncoders: const {'h264_mediacodec', 'libx264'},
        resolutionId: ResolutionPreset.p2160.id,
      );
      expect(selected.isHardware, isFalse);
      expect(selected.ffmpegEncoderName, 'libx264');
    });

    test('[B-047] Failed probe keeps metadataProbed=false for retry and pipeline falls back to synthetic silence on missing [0:a]', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final picker = _FakeMediaPicker()..failNextProbe = true;
      final store = MemorySessionStore();
      final api = ApiClient(baseUrl: '');
      final sync = SyncService(database: db, sessionStore: store, apiClient: api);
      addTearDown(sync.dispose);

      final container = ProviderContainer(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          mediaPickerChannelProvider.overrideWithValue(picker),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
        ],
      );
      addTearDown(container.dispose);

      final timeline = container.read(timelineControllerProvider.notifier);
      timeline.setClips([_sampleClip(id: 'v1', metadataProbed: false, hasAudio: true)]);
      final first = await timeline.probeAllUnprobedBeforeExport();
      expect(first.single.metadataProbed, isFalse);

      // Retry succeeds and updates duration & hasAudio.
      final second = await timeline.probeAllUnprobedBeforeExport();
      expect(second.single.metadataProbed, isTrue);
      expect(second.single.hasAudio, isFalse);

      // Pipeline synthetic-silence fallback when silent video fails [0:a].
      final tmp = await Directory.systemTemp.createTemp('daytool_b047_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      final ffmpeg = _FakePipelineFfmpeg(failMissingAudioOnHasAudio: true);
      final pipeline = BatchExportPipeline(
        ffmpegExecutor: ffmpeg,
        mediaPickerChannel: picker,
        exportServiceChannel: _FakeExportService(),
        tempRootProvider: () async => tmp,
      );
      final res = await pipeline.execute(
        clips: [_sampleClip(id: 'silent_mkv', hasAudio: true, metadataProbed: false)],
        settings: const ExportSettings(preferHardwareEncoder: false),
        dimensions: const OutputDimensions(1920, 1080),
        deviceSpec: null,
        onProgress: (_) {},
      );
      expect(res.status, 'success');
      expect(ffmpeg.calls.any((a) => a.join(' ').contains('anullsrc')), isTrue);
    });

    test('[B-048] Undoing restoreAutoSave restores previous draftId without overwriting restored historical draft', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      final store = MemorySessionStore();
      final api = ApiClient(baseUrl: '');
      final sync = SyncService(database: db, sessionStore: store, apiClient: api);
      addTearDown(sync.dispose);

      final container = ProviderContainer(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
        ],
      );
      addTearDown(container.dispose);

      final timeline = container.read(timelineControllerProvider.notifier);
      timeline.setClips([_sampleClip(id: 'draftB_clip')]);
      await timeline.flushAutoSaveNow();
      final savedDraftB = container.read(timelineControllerProvider).latestAutoSave!.draftId;

      await timeline.startFreshSession();
      timeline.setClips([_sampleClip(id: 'projectA_clip')]);
      expect(await timeline.restoreAutoSave(savedDraftB), isTrue);
      expect(container.read(timelineControllerProvider).clips.single.id, 'draftB_clip');

      // Undo back to projectA and flush: draftB in SQLite MUST remain untouched!
      expect(timeline.undo(), isTrue);
      expect(container.read(timelineControllerProvider).clips.single.id, 'projectA_clip');
      await timeline.flushAutoSaveNow();

      final loadedB = await db.loadTimelineDraft(savedDraftB);
      expect(loadedB.items.single.id, 'draftB_clip');
    });

    test('[B-049] RealFfmpegKitExecutor rolling log stays capped at 16 KiB and retains trailing error lines; concurrent execute rejected', () async {
      final chunks = <String>[];
      var len = 0;
      for (var i = 0; i < 1000; i++) {
        final line = 'frame=$i error detail line padding 0123456789abcdef\n';
        final combined = RealFfmpegKitExecutor.appendRollingLog(chunks, len, line);
        len = combined.length;
      }
      final finalLog = chunks.join();
      expect(finalLog.length, lessThanOrEqualTo(RealFfmpegKitExecutor.maxCapturedLogChars));
      expect(finalLog, contains('frame=999'));

      final tmp = await Directory.systemTemp.createTemp('daytool_b049_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      final gate = Completer<void>();
      final pipeline = BatchExportPipeline(
        ffmpegExecutor: _FakePipelineFfmpeg(gate: gate),
        mediaPickerChannel: _FakeMediaPicker(),
        exportServiceChannel: _FakeExportService(),
        tempRootProvider: () async => tmp,
      );
      final first = pipeline.execute(
        clips: [_sampleClip(id: 'c1', isVideo: false)],
        settings: const ExportSettings(preferHardwareEncoder: false),
        dimensions: const OutputDimensions(1920, 1080),
        deviceSpec: null,
        onProgress: (_) {},
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));
      final concurrent = await pipeline.execute(
        clips: [_sampleClip(id: 'c2', isVideo: false)],
        settings: const ExportSettings(preferHardwareEncoder: false),
        dimensions: const OutputDimensions(1920, 1080),
        deviceSpec: null,
        onProgress: (_) {},
      );
      expect(concurrent.status, 'failed');
      gate.complete();
      expect((await first).status, 'success');
    });

    testWidgets('[B-050] MediaPreviewModal loops IN-only trimmed clip back to trimStartMs and avoids seek storm', (tester) async {
      final player = _SeekTrackingPlayer();
      await tester.pumpWidget(
        ProviderScope(
          overrides: [videoPlayerChannelProvider.overrideWithValue(player)],
          child: MaterialApp(
            theme: DaytoolTheme.build(),
            home: Material(
              child: MediaPreviewModal(
                clip: _sampleClip(trimStartTicks: 100, trimEndTicks: 200), // IN = 5.0s, OUT = 10.0s (full end)
                onOpenDurationEdit: () {},
                onOpenFileInfo: () {},
              ),
            ),
          ),
        ),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
      expect(player.seeks, contains(5000));

      // Native looping wraps back to 100ms (< 5000 - 150) -> poll must seek back to 5000ms.
      player.positionMs = 100;
      await tester.pump(const Duration(milliseconds: 150));
      await tester.pump();
      expect(player.seeks.last, 5000);
      await tester.pumpWidget(const MaterialApp(home: SizedBox()));
    });

    testWidgets('[B-051] MediaStorePickerSheet gates filters during permission load and stops infinite paging on empty+hasMore', (tester) async {
      final picker = _FakeMediaPicker()
        ..permissionGate = Completer<bool>()
        ..returnEmptyHasMore = true;
      await tester.pumpWidget(
        ProviderScope(
          overrides: [mediaPickerChannelProvider.overrideWithValue(picker)],
          child: MaterialApp(
            theme: DaytoolTheme.build(),
            home: const Scaffold(body: MediaStorePickerSheet()),
          ),
        ),
      );
      await tester.pump();
      // Filter SegmentedButton disabled while permission request is pending -> 0 premature queries.
      final seg = tester.widget<SegmentedButton<String>>(find.byType(SegmentedButton<String>));
      expect(seg.onSelectionChanged, isNull);
      expect(picker.queryCalls, 0);

      picker.permissionGate!.complete(true);
      await tester.pumpAndSettle();
      expect(picker.queryCalls, 1);

      // Scroll to trigger page 2 returning empty+hasMore -> stops further queries.
      await tester.drag(find.byType(GridView), const Offset(0, -2000));
      await tester.pumpAndSettle();
      final callsAfterEmpty = picker.queryCalls;
      await tester.drag(find.byType(GridView), const Offset(0, -2000));
      await tester.pumpAndSettle();
      expect(picker.queryCalls, callsAfterEmpty);
    });

    test('[B-052][B-053] Even dims/boxblur safety, dynamic-aspect HW precheck, and bytePercent never jumps to 100% mid-export', () async {
      // [B-052] Odd alignment & tiny blur dimensions stay valid.
      final dims = const ExportSettings(
        resolutionPreset: ResolutionPreset.p1080,
        aspectRatioPreset: AspectRatioPreset.r16x9,
      ).resolveDimensions(alignment: 3);
      expect(dims.width.isEven, isTrue);
      expect(dims.height.isEven, isTrue);

      final blurArgs = FfmpegCommandBuilder.buildMicroChunkCommand(
        segment: PlannedClipSegment(
          index: 0,
          clip: _sampleClip(isVideo: false),
          nominalDurationMs: 1000,
          startFrame: 0,
          endFrame: 30,
          allocatedFrames: 30,
          exactDurationSec: 1.0,
          exactAudioSamples: 48000,
        ),
        resolvedInputPath: '/tmp/a.jpg',
        outputPath: '/tmp/out.mkv',
        settings: const ExportSettings(fitMode: FitMode.blur),
        dimensions: const OutputDimensions(3, 3),
        encoder: const SelectedEncoder(
          backend: EncoderBackend.swFfmpeg,
          ffmpegEncoderName: 'libx264',
          supportsCbr: true,
        ),
      );
      final graph = blurArgs[blurArgs.indexOf('-filter_complex') + 1];
      expect(graph, contains('scale=2:2:'));
      expect(graph, contains('chroma_radius=0'));

      // [B-052] Dynamic aspect with panoramic clip exceeding HW maxWidth selects SW upfront.
      final tmp = await Directory.systemTemp.createTemp('daytool_b052_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      final snapshots = <ExportProgressSnapshot>[];
      final pipeline = BatchExportPipeline(
        ffmpegExecutor: _FakePipelineFfmpeg(chunkBytes: 10 * 1024 * 1024),
        mediaPickerChannel: _FakeMediaPicker(),
        exportServiceChannel: _FakeExportService(),
        tempRootProvider: () async => tmp,
      );
      final res = await pipeline.execute(
        clips: [
          _sampleClip(id: 'normal', isVideo: false, width: 1920, height: 1080),
          _sampleClip(id: 'pano', isVideo: false, width: 5400, height: 1080),
        ],
        settings: const ExportSettings(
          aspectRatioPreset: AspectRatioPreset.auto,
          autoDynamicAspectSwitch: true,
          resolutionPreset: ResolutionPreset.p1080,
          preferHardwareEncoder: true,
        ),
        dimensions: const OutputDimensions(1920, 1080),
        deviceSpec: _deviceSpec4k60(),
        onProgress: snapshots.add,
      );
      expect(res.status, 'success');
      expect(res.encoder.isHardware, isFalse);

      // [B-053] Mid-export snapshots never hit 100% before final completion.
      for (final snap in snapshots.where((s) => s.progress < 1.0)) {
        final jobState = ExportJobState(
          running: true,
          progress: snap.progress,
          processedBytes: snap.processedBytes,
          totalEstimatedBytes: snap.totalEstimatedBytes,
        );
        expect(jobState.bytePercent, lessThan(100));
      }
      expect(
        const ExportJobState(
          running: true,
          progress: 0.94,
          processedBytes: 999,
          totalEstimatedBytes: 1000,
        ).bytePercent,
        lessThan(100),
      );
    });

    testWidgets('[B-053][B-054] ExportProgressOverlay caps <100% mid-export and FileSizePredictor keeps PCM audio unscaled', (tester) async {
      // [B-053] Overlay widget caps at 99% when progress < 1.0 even if raw bytes round to 100%.
      await tester.pumpWidget(
        MaterialApp(
          theme: DaytoolTheme.build(),
          home: Scaffold(
            body: ExportProgressOverlay(
              progress: 0.94,
              processedBytes: 999,
              totalEstimatedBytes: 1000,
              estimatedRemainingSec: 30,
              cancelling: false,
              onCancel: () {},
            ),
          ),
        ),
      );
      expect(find.text('99%'), findsOneWidget);

      // [B-054] Uncompressed PCM audio must NOT be scaled down by low video calibration factor (0.55).
      final pred = FileSizePredictor.predictDetailed(
        settings: const ExportSettings(
          format: ExportFormat.proresMov,
          videoBitrateBps: 500000,
          audioCodecPreference: TargetAudioCodec.pcmS16le,
        ),
        dimensions: const OutputDimensions(1920, 1080),
        clips: [_sampleClip(isVideo: true, hasAudio: true)],
        totalDurationSec: 10.0,
        totalFrames: 300,
        calibration: const SizeCalibrationProfile(factor: 0.55, sampleCount: 10),
      );
      expect(pred.totalBytes, greaterThanOrEqualTo(pred.videoPayloadBytes + pred.audioPayloadBytes));
      expect(pred.totalBytes, greaterThanOrEqualTo(pred.audioPayloadBytes));
    });

    test('[B-054] ExportJobController recomputes calibration after async DeviceSpec resolves', () async {
      final db = AppDatabase(NativeDatabase.memory());
      addTearDown(db.close);
      // Insert 4 HW logs with 1.25x ratio and 4 SW logs with 0.65x ratio.
      for (var i = 0; i < 4; i++) {
        await db.insertExportLog(
          ExportLogsTableCompanion.insert(
            id: 'hw-$i',
            deviceId: 'd',
            startedAt: 1000 + i,
            finishedAt: 2000 + i,
            elapsedMs: 1000,
            itemCount: 1,
            totalDurationMs: 10000,
            aspectRatioLabel: '16:9',
            width: 1920,
            height: 1080,
            fps: 30,
            fitMode: 'fit',
            container: 'mp4',
            videoCodec: 'h264',
            encoderBackend: 'hw_mediacodec',
            encoderName: 'h264_mediacodec',
            videoBitrateBps: 8000000,
            audioBitrateBps: 192000,
            audioCodec: const Value('aac'),
            predictedSizeBytes: 10000000,
            actualSizeBytes: const Value(12500000),
            status: 'success',
            createdAt: 2000 + i,
            updatedAt: 2000 + i,
          ),
        );
        await db.insertExportLog(
          ExportLogsTableCompanion.insert(
            id: 'sw-$i',
            deviceId: 'd',
            startedAt: 3000 + i,
            finishedAt: 4000 + i,
            elapsedMs: 1000,
            itemCount: 1,
            totalDurationMs: 10000,
            aspectRatioLabel: '16:9',
            width: 1920,
            height: 1080,
            fps: 30,
            fitMode: 'fit',
            container: 'mp4',
            videoCodec: 'h264',
            encoderBackend: 'sw_ffmpeg',
            encoderName: 'libx264',
            videoBitrateBps: 8000000,
            audioBitrateBps: 192000,
            audioCodec: const Value('aac'),
            predictedSizeBytes: 10000000,
            actualSizeBytes: const Value(6500000),
            status: 'success',
            createdAt: 4000 + i,
            updatedAt: 4000 + i,
          ),
        );
      }

      final store = MemorySessionStore();
      final api = ApiClient(baseUrl: '');
      final sync = SyncService(database: db, sessionStore: store, apiClient: api);
      addTearDown(sync.dispose);

      final tmpDir = await Directory.systemTemp.createTemp('fix800_b054_');
      addTearDown(() async {
        if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
      });
      const pathChannel = MethodChannel('plugins.flutter.io/path_provider');
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(pathChannel, (call) async => tmpDir.path);
      addTearDown(() => messenger.setMockMethodCallHandler(pathChannel, null));

      final specCompleter = Completer<DeviceSpec>();
      final container = ProviderContainer(
        overrides: [
          appDatabaseProvider.overrideWithValue(db),
          sessionStoreProvider.overrideWithValue(store),
          apiClientProvider.overrideWithValue(api),
          syncServiceProvider.overrideWithValue(sync),
          diagnosticsChannelProvider.overrideWithValue(_NoopDiagnostics()),
          deviceSpecProvider.overrideWith((_) => specCompleter.future),
          ffmpegExecutorProvider.overrideWithValue(_FakePipelineFfmpeg()),
          mediaPickerChannelProvider.overrideWithValue(_FakeMediaPicker()),
          exportServiceChannelProvider.overrideWithValue(_FakeExportService()),
        ],
      );
      addTearDown(container.dispose);

      // Start export BEFORE deviceSpecProvider resolves, then resolve with HW spec.
      final jobFuture = container.read(exportJobControllerProvider.notifier).startExport(
            subsetClips: [_sampleClip(id: 'exp1', isVideo: false)],
          );
      await Future<void>.delayed(const Duration(milliseconds: 200));
      specCompleter.complete(_deviceSpec4k60());
      final result = await jobFuture;
      expect(result, isNotNull);
      expect(result!.status, 'success', reason: 'error=${result.errorMessage}');
      expect(result.encoder.isHardware, isTrue);

      // Predicted size must reflect HW 1.25x calibration (significantly higher than SW 0.65x).
      final uncal = FileSizePredictor.predictDetailed(
        settings: container.read(exportSettingsControllerProvider),
        dimensions: const OutputDimensions(1920, 1080),
        clips: [_sampleClip(id: 'exp1', isVideo: false)],
        totalDurationSec: 10.0,
        totalFrames: 300,
        encoder: result.encoder,
      ).totalBytes;
      expect(result.predictedSizeBytes, greaterThan(uncal));
    });
  });
}
