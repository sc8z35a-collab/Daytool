import 'dart:async';

import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../features/auth/session_store.dart';
import 'db/app_database.dart';
import 'db/encrypted_database.dart';
import 'network/api_client.dart';
import 'network/sync_service.dart';
import 'platform/device_spec_channel.dart';
import 'platform/diagnostics_channel.dart';
import 'platform/export_service_channel.dart';
import 'platform/media_picker_channel.dart';
import 'platform/plugin_exporter_channel.dart';
import 'platform/security_channel.dart';
import 'platform/video_player_channel.dart';
import 'security/security_controller.dart';
import 'settings/local_prefs.dart';

final appDatabaseProvider = Provider<AppDatabase>((ref) {
  final db = AppDatabase(
    openEncryptedAppDatabase(
      keyManager: DatabaseKeyManager(
        securityChannel: ref.watch(securityChannelProvider),
      ),
    ),
  );
  ref.onDispose(() => unawaited(db.close().catchError((_) {})));
  return db;
});

final securityChannelProvider = Provider<SecurityChannel>((ref) {
  return const SecurityChannel();
});

final videoPlayerChannelProvider = Provider<VideoPlayerChannel>((ref) {
  return const VideoPlayerChannel();
});

/// android-play-forge ZIP save (Download/DAYTOOL) & share-sheet bridge.
final pluginExporterChannelProvider = Provider<PluginExporterChannel>((ref) {
  return const PluginExporterChannel();
});

final sessionStoreProvider = Provider<SessionStore>((ref) {
  return SecureSessionStore(
    securityChannel: ref.watch(securityChannelProvider),
  );
});

final apiClientProvider = Provider<ApiClient>((ref) {
  final securityChannel = ref.watch(securityChannelProvider);
  final client = ApiClient(
    isCloudBlockedBySecurity: () {
      if (!ref.mounted) return true;
      return ref.read(securityControllerProvider).cloudSyncBlocked;
    },
    clientIntegrityHeader: () {
      if (!ref.mounted) return SecurityThreatLevel.critical.id;
      return ref.read(securityControllerProvider).level.id;
    },
    deviceBindingPublicKey: () => securityChannel.getDeviceBindingPublicKey(),
    signDeviceProof: (message) => securityChannel.signDeviceProof(message),
    signDpopProof: ({required htm, required htu, ath}) =>
        securityChannel.signDpopProof(
          htm: htm,
          htu: htu,
          ath: ath,
        ),
    exportAttestationChain: (challenge) =>
        securityChannel.exportAttestationChain(challenge),
    requestPlayIntegrityToken: (requestHash) =>
        securityChannel.requestPlayIntegrityToken(requestHash),
  );
  ref.onDispose(client.dispose);
  return client;
});

final deviceSpecChannelProvider = Provider<DeviceSpecChannel>((ref) {
  return const DeviceSpecChannel();
});

final mediaPickerChannelProvider = Provider<MediaPickerChannel>((ref) {
  return const MediaPickerChannel();
});

final exportServiceChannelProvider = Provider<ExportServiceChannel>((ref) {
  return const ExportServiceChannel();
});

final diagnosticsChannelProvider = Provider<DiagnosticsChannel>((ref) {
  return const DiagnosticsChannel();
});

/// Installed versionName / versionCode (follows pubspec `version`).
final appVersionProvider = FutureProvider<AppVersionInfo>((ref) async {
  return ref.watch(diagnosticsChannelProvider).getAppVersion();
});

final diagnosticsReportProvider = FutureProvider<DiagnosticsReport>((ref) async {
  return ref.watch(diagnosticsChannelProvider).getDiagnostics();
});

final deviceProfileProviderCallback = Provider<DeviceProfileProvider?>((ref) {
  final specChannel = ref.watch(deviceSpecChannelProvider);
  final sessionStore = ref.watch(sessionStoreProvider);
  return () async {
    try {
      final deviceId = await sessionStore.getOrCreateDeviceId();
      final spec = await specChannel.probeDeviceSpec();
      return spec.toSyncDeviceProfile(deviceId);
    } catch (_) {
      return null;
    }
  };
});

final syncServiceProvider = Provider<SyncService>((ref) {
  final service = SyncService(
    database: ref.watch(appDatabaseProvider),
    sessionStore: ref.watch(sessionStoreProvider),
    apiClient: ref.watch(apiClientProvider),
    connectivity: Connectivity(),
    deviceProfileProvider: ref.watch(deviceProfileProviderCallback),
    isSyncBlockedBySecurity: () {
      if (!ref.mounted) return true;
      return ref.read(securityControllerProvider).cloudSyncBlocked;
    },
    isSyncDisabledByUser: () async {
      if (!ref.mounted) return true;
      return !(await ref.read(cloudSyncEnabledProvider.notifier).ensureLoaded());
    },
  );
  ref.onDispose(() => unawaited(service.dispose().catchError((_) {})));
  return service;
});

final syncStatusProvider = StreamProvider<SyncStatusState>((ref) {
  final service = ref.watch(syncServiceProvider);
  final controller = StreamController<SyncStatusState>();
  final sub = service.stream.listen(
    controller.add,
    onError: controller.addError,
    onDone: () {
      if (!controller.isClosed) {
        unawaited(controller.close());
      }
    },
  );
  controller.add(service.state);
  ref.onDispose(() {
    unawaited(sub.cancel().catchError((_) {}));
    if (!controller.isClosed) {
      unawaited(controller.close());
    }
  });
  return controller.stream;
});
