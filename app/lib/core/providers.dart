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
  ref.onDispose(db.close);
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
  final client = ApiClient(
    isCloudBlockedBySecurity: () =>
        ref.read(securityControllerProvider).cloudSyncBlocked,
    clientIntegrityHeader: () =>
        ref.read(securityControllerProvider).level.id,
    deviceBindingPublicKey: () =>
        ref.read(securityChannelProvider).getDeviceBindingPublicKey(),
    signDeviceProof: (message) =>
        ref.read(securityChannelProvider).signDeviceProof(message),
    signDpopProof: ({required htm, required htu, ath}) =>
        ref.read(securityChannelProvider).signDpopProof(
          htm: htm,
          htu: htu,
          ath: ath,
        ),
    exportAttestationChain: (challenge) =>
        ref.read(securityChannelProvider).exportAttestationChain(challenge),
    requestPlayIntegrityToken: (requestHash) =>
        ref.read(securityChannelProvider).requestPlayIntegrityToken(requestHash),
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
    isSyncBlockedBySecurity: () =>
        ref.read(securityControllerProvider).cloudSyncBlocked,
    isSyncDisabledByUser: () async =>
        !(await ref.read(cloudSyncEnabledProvider.notifier).ensureLoaded()),
  );
  ref.onDispose(service.dispose);
  return service;
});

final syncStatusProvider = StreamProvider<SyncStatusState>((ref) async* {
  final service = ref.watch(syncServiceProvider);
  yield service.state;
  yield* service.stream;
});
