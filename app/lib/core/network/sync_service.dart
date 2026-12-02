import 'dart:async';

import 'package:connectivity_plus/connectivity_plus.dart';

import '../../features/auth/auth_models.dart';
import '../../features/auth/session_store.dart';
import '../db/app_database.dart';
import 'api_client.dart';

enum SyncPhase { idle, syncing, offline, synced, reauthRequired, error, disabled }

class SyncStatusState {
  const SyncStatusState({
    required this.phase,
    this.isOnline = false,
    this.pendingCount = 0,
    this.lastSyncedAtMs,
    this.message,
  });

  final SyncPhase phase;
  final bool isOnline;
  final int pendingCount;
  final int? lastSyncedAtMs;
  final String? message;

  bool get needsReauth => phase == SyncPhase.reauthRequired;

  SyncStatusState copyWith({
    SyncPhase? phase,
    bool? isOnline,
    int? pendingCount,
    int? lastSyncedAtMs,
    String? message,
    bool clearMessage = false,
  }) {
    return SyncStatusState(
      phase: phase ?? this.phase,
      isOnline: isOnline ?? this.isOnline,
      pendingCount: pendingCount ?? this.pendingCount,
      lastSyncedAtMs: lastSyncedAtMs ?? this.lastSyncedAtMs,
      message: clearMessage ? null : (message ?? this.message),
    );
  }
}

typedef DeviceProfileProvider = Future<Map<String, dynamic>?> Function();

/// Offline-first delta sync coordinator.
///
/// Guarantees:
/// - Never blocks local app functionality, exports, or log browsing when offline
///   or when the Refresh Token has expired/been revoked after prolonged offline use.
/// - Uploads only dirty local rows and changed `specHash` device profiles in 1 request.
/// - On Refresh Token expiration/revocation, preserves local session and emits
///   `SyncPhase.reauthRequired` for non-intrusive UI status display.
class SyncService {
  SyncService({
    required AppDatabase database,
    required SessionStore sessionStore,
    required ApiClient apiClient,
    Connectivity? connectivity,
    DeviceProfileProvider? deviceProfileProvider,
    bool Function()? isSyncBlockedBySecurity,
    FutureOr<bool> Function()? isSyncDisabledByUser,
    Duration minSyncCooldown = const Duration(seconds: 15),
  }) : _db = database,
       _isSyncDisabledByUser = isSyncDisabledByUser,
       _sessionStore = sessionStore,
       _apiClient = apiClient,
       _connectivity = connectivity,
       _deviceProfileProvider = deviceProfileProvider,
       _isSyncBlockedBySecurity = isSyncBlockedBySecurity,
       _minSyncCooldown = minSyncCooldown;

  final AppDatabase _db;
  final SessionStore _sessionStore;
  final ApiClient _apiClient;
  final Connectivity? _connectivity;
  final DeviceProfileProvider? _deviceProfileProvider;
  final bool Function()? _isSyncBlockedBySecurity;

  /// Local "cloud sync off" switch (CloudSyncPreference): nothing is sent while it is on.
  final FutureOr<bool> Function()? _isSyncDisabledByUser;
  final Duration _minSyncCooldown;

  /// Upper bound of request rounds per sync call (each round uploads at most
  /// [AppDatabase.syncBatchLimit] rows per table and pulls one delta page).
  static const int maxRoundsPerSync = 10;

  final _controller = StreamController<SyncStatusState>.broadcast();
  StreamSubscription<List<ConnectivityResult>>? _connSub;

  SyncStatusState _state = const SyncStatusState(phase: SyncPhase.idle);
  bool _syncInFlight = false;

  /// A sync was requested while one was running: run once more when it ends, so the
  /// change behind that request (e.g. a deleted log) is not left waiting.
  bool _rerunRequested = false;
  bool _rerunForce = false;
  bool _disposed = false;
  DateTime? _lastAttemptAt;
  Timer? _trailingSyncTimer;

  SyncStatusState get state => _state;
  Stream<SyncStatusState> get stream => _controller.stream;

  void _emit(SyncStatusState next) {
    if (_disposed) return;
    _state = next;
    if (!_controller.isClosed) {
      _controller.add(next);
    }
  }

  Future<void>? _startMonitoringInFlight;

  Future<void> startMonitoring({bool autoSync = true}) {
    if (_disposed) return Future<void>.value();
    final existing = _startMonitoringInFlight;
    if (existing != null) return existing;
    final next = _startMonitoringInternal(autoSync: autoSync);
    _startMonitoringInFlight = next;
    return next.whenComplete(() {
      if (identical(_startMonitoringInFlight, next)) {
        _startMonitoringInFlight = null;
      }
    });
  }

  Future<void> _startMonitoringInternal({required bool autoSync}) async {
    if (_disposed) return;
    var pending = 0;
    try {
      pending = await _db.countPendingSyncItems();
    } catch (_) {}
    if (_disposed) return;
    var lastSynced = 0;
    try {
      lastSynced = await _db.getLastSyncedAt();
    } catch (_) {}
    if (_disposed) return;
    AuthSession? session;
    try {
      session = await _sessionStore.readSession();
    } catch (_) {}
    if (_disposed) return;
    var disabledByUser = false;
    try {
      disabledByUser = await (_isSyncDisabledByUser?.call() ?? false);
    } catch (_) {
      disabledByUser = true;
    }
    if (_disposed) return;

    final conn = _connectivity;
    var online = false;
    if (conn != null) {
      try {
        final results = await conn.checkConnectivity();
        online = _hasNetwork(results);
      } catch (_) {
        online = false;
      }
      if (_disposed) return;

      final oldSub = _connSub;
      _connSub = null;
      await oldSub?.cancel();
      if (_disposed) return;
      _connSub = conn.onConnectivityChanged.listen((results) {
        if (_disposed) return;
        final nowOnline = _hasNetwork(results);
        final wasOffline = !_state.isOnline;
        final nextPhase = _state.needsReauth
            ? SyncPhase.reauthRequired
            : (_state.phase == SyncPhase.disabled
                ? SyncPhase.disabled
                : (nowOnline
                    ? (_state.phase == SyncPhase.offline ? SyncPhase.idle : _state.phase)
                    : SyncPhase.offline));
        _emit(
          _state.copyWith(
            isOnline: nowOnline,
            phase: nextPhase,
          ),
        );
        if (nowOnline && wasOffline) {
          unawaited(syncIfPossible(force: false));
        }
      }, onError: (_) {});
    }

    _emit(
      SyncStatusState(
        phase: disabledByUser
            ? SyncPhase.disabled
            : ((session?.reauthRequired ?? false)
                ? SyncPhase.reauthRequired
                : (online ? SyncPhase.idle : SyncPhase.offline)),
        isOnline: online,
        pendingCount: pending,
        lastSyncedAtMs: lastSynced > 0 ? lastSynced : null,
        message: disabledByUser
            ? 'クラウド同期はオフです（端末内にだけ保存しています）'
            : ((session?.reauthRequired ?? false)
                ? '同期の再認証が必要です（ローカル機能は利用可能）'
                : null),
      ),
    );

    if (autoSync && !disabledByUser && online && session != null && !session.reauthRequired) {
      unawaited(syncIfPossible(force: false));
    }
  }

  Future<void> refreshPendingCount() async {
    if (_disposed) return;
    final pending = await _db.countPendingSyncItems();
    if (_disposed) return;
    _emit(_state.copyWith(pendingCount: pending));
  }

  Future<void> onReauthenticated(
    AuthSession freshSession, {
    bool persistSession = true,
  }) async {
    if (_disposed) return;
    if (persistSession) {
      await _sessionStore.writeSession(
        freshSession.copyWith(reauthRequired: false),
      );
      if (_disposed) return;
    }
    final disabledByUser = await (_isSyncDisabledByUser?.call() ?? false);
    if (_disposed) return;
    if (disabledByUser) {
      final pending = await _db.countPendingSyncItems();
      if (_disposed) return;
      _emit(
        _state.copyWith(
          phase: SyncPhase.disabled,
          pendingCount: pending,
          message: 'クラウド同期はオフです（端末内にだけ保存しています）',
        ),
      );
      return;
    }
    _emit(
      _state.copyWith(
        phase: _state.isOnline ? SyncPhase.idle : SyncPhase.offline,
        clearMessage: true,
      ),
    );
    await syncIfPossible(force: true);
  }

  Future<bool> syncIfPossible({bool force = false}) async {
    if (_disposed) return false;
    // Claimed before the first await. Two overlapping calls (app resume + connectivity
    // change, or a tap during an automatic sync) used to both pass this check, and each
    // rotated the same refresh token: the server takes the second use of a rotated token
    // as theft and revokes every token of the device, which forced a new sign-in.
    if (_syncInFlight) {
      _rerunRequested = true;
      _rerunForce = _rerunForce || force;
      return false;
    }
    _syncInFlight = true;
    try {
      return await _syncOnce(force: force);
    } catch (_) {
      // Storage / database failures outside the network round-trip (e.g. Keystore):
      // everything stays local and the next attempt retries. Throwing here reached
      // fire-and-forget callers and was recorded as an app crash.
      _emit(
        _state.copyWith(
          phase: SyncPhase.error,
          message: '同期を一時保留しました（ローカル保存済み）',
        ),
      );
      return false;
    } finally {
      _syncInFlight = false;
      if (_rerunRequested && !_disposed) {
        final rerunForce = _rerunForce;
        _rerunRequested = false;
        _rerunForce = false;
        unawaited(Future<void>(() => syncIfPossible(force: rerunForce)));
      }
    }
  }

  Future<void> _exitSyncing({
    required SyncPhase phase,
    String? message,
    bool clearMessage = false,
  }) async {
    if (_disposed) return;
    var pending = _state.pendingCount;
    try {
      pending = await _db.countPendingSyncItems();
    } catch (_) {}
    if (_disposed) return;
    _emit(
      _state.copyWith(
        phase: phase,
        pendingCount: pending,
        message: message,
        clearMessage: clearMessage,
      ),
    );
  }

  Future<bool> _syncOnce({required bool force}) async {
    if (_disposed || !_apiClient.isConfigured) return false;
    final disabledByUser = await (_isSyncDisabledByUser?.call() ?? false);
    if (_disposed) return false;
    if (disabledByUser) {
      final pending = await _db.countPendingSyncItems();
      _emit(
        _state.copyWith(
          phase: SyncPhase.disabled,
          pendingCount: pending,
          message: 'クラウド同期はオフです（端末内にだけ保存しています）',
        ),
      );
      return false;
    }
    if (_isSyncBlockedBySecurity?.call() == true) {
      final pending = await _db.countPendingSyncItems();
      _emit(
        _state.copyWith(
          phase: SyncPhase.idle,
          pendingCount: pending,
          message: 'セキュリティ保護により同期を一時保留中（オフライン利用可能）',
        ),
      );
      return false;
    }

    final now = DateTime.now();
    if (!force && _lastAttemptAt != null) {
      final elapsed = now.difference(_lastAttemptAt!);
      if (!elapsed.isNegative && elapsed < _minSyncCooldown) {
        // Trailing edge: a change made during the cooldown is still uploaded once it ends
        // instead of waiting for an unrelated future trigger.
        _scheduleTrailingSync(_minSyncCooldown - elapsed);
        return false;
      }
    }

    var session = await _sessionStore.readSession();
    if (_disposed || session == null) return false;

    if (session.reauthRequired && !force) {
      _emit(
        _state.copyWith(
          phase: SyncPhase.reauthRequired,
          message: '同期の再認証が必要です（ローカル機能は利用可能）',
        ),
      );
      return false;
    }

    if (_connectivity != null) {
      try {
        final results = await _connectivity.checkConnectivity();
        final online = _hasNetwork(results);
        if (!online) {
          final pending = await _db.countPendingSyncItems();
          _emit(
            _state.copyWith(
              isOnline: false,
              pendingCount: pending,
              phase: session.reauthRequired
                  ? SyncPhase.reauthRequired
                  : SyncPhase.offline,
            ),
          );
          return false;
        }
      } catch (_) {
        // Proceed and rely on network error handling below.
      }
    }

    if (_disposed) return false;
    _trailingSyncTimer?.cancel();
    _trailingSyncTimer = null;
    _lastAttemptAt = now;
    final initialPending = await _db.countPendingSyncItems();
    _emit(
      _state.copyWith(
        phase: SyncPhase.syncing,
        isOnline: true,
        pendingCount: initialPending,
        clearMessage: true,
      ),
    );

    try {
      // Refresh proactively when access token is close to expiry
      if (session.isAccessTokenLikelyExpired) {
        session = await _refreshAndPersist(session);
        if (session == null) {
          if (_state.phase == SyncPhase.syncing) {
            await _exitSyncing(phase: SyncPhase.idle, clearMessage: true);
          }
          return false;
        }
      }

      final activeUserId = session.user.id;
      var lastServerTimeMs = await _db.getLastSyncedAt();
      for (var round = 0; round < maxRoundsPerSync; round++) {
        if (_disposed) return false;
        if (await (_isSyncDisabledByUser?.call() ?? false)) {
          await _exitSyncing(
            phase: SyncPhase.disabled,
            message: 'クラウド同期はオフです（端末内にだけ保存しています）',
          );
          return false;
        }
        if (_isSyncBlockedBySecurity?.call() == true) {
          await _exitSyncing(
            phase: SyncPhase.idle,
            message: 'セキュリティ保護により同期を一時保留中（オフライン利用可能）',
          );
          return false;
        }
        final payload = await _buildSyncPayload();
        SyncResponseData response;
        try {
          response = await _apiClient.sync(
            accessToken: session!.accessToken,
            payload: payload,
          );
        } on ApiException catch (e) {
          if (e.isAccessTokenExpired) {
            session = await _refreshAndPersist(session!);
            if (session == null) {
              if (_state.phase == SyncPhase.syncing) {
                await _exitSyncing(phase: SyncPhase.idle, clearMessage: true);
              }
              return false;
            }
            response = await _apiClient.sync(
              accessToken: session.accessToken,
              payload: payload,
            );
          } else {
            rethrow;
          }
        }

        if (_disposed) return false;
        if (await (_isSyncDisabledByUser?.call() ?? false)) {
          await _exitSyncing(
            phase: SyncPhase.disabled,
            message: 'クラウド同期はオフです（端末内にだけ保存しています）',
          );
          return false;
        }
        if (_isSyncBlockedBySecurity?.call() == true) {
          await _exitSyncing(
            phase: SyncPhase.idle,
            message: 'セキュリティ保護により同期を一時保留中（オフライン利用可能）',
          );
          return false;
        }
        final liveSession = await _sessionStore.readSession();
        if (liveSession == null || liveSession.user.id != activeUserId) {
          await _exitSyncing(phase: SyncPhase.idle, clearMessage: true);
          return false;
        }

        // Atomically mark uploaded rows as synced (compare-and-set: rows edited while
        // the request was in flight stay pending) and apply server deltas only if the
        // DB sync owner still belongs to this account.
        final committed = await _db.transaction<bool>(() async {
          final owner = await _db.getMeta('sync_owner_user_id');
          if (owner != null && owner != activeUserId) {
            return false;
          }
          await _db.markSettingsSynced({
            for (final s in payload.settings)
              s['settingKey'] as String: s['updatedAt'] as int,
          });
          await _db.markExportLogsSynced({
            for (final l in payload.exportLogs)
              l['id'] as String: l['updatedAt'] as int,
          });

          if (response.settings.isNotEmpty) {
            await _db.applyRemoteSettings(response.settings);
          }
          if (response.exportLogs.isNotEmpty) {
            await _db.applyRemoteExportLogs(response.exportLogs);
          }
          if (payload.deviceProfile != null &&
              payload.deviceProfile!['specHash'] is String) {
            await _db.setMeta(
              'last_device_spec_hash',
              payload.deviceProfile!['specHash'] as String,
            );
          }
          await _db.setLastSyncedAt(response.serverTimeMs);
          return true;
        });
        if (!committed) {
          await _exitSyncing(phase: SyncPhase.idle, clearMessage: true);
          return false;
        }

        final cursorAdvanced = response.serverTimeMs > lastServerTimeMs;
        lastServerTimeMs = response.serverTimeMs;

        final uploadFull =
            payload.settings.length >= AppDatabase.syncBatchLimit ||
            payload.exportLogs.length >= AppDatabase.syncBatchLimit;
        final moreToPull = response.hasMore && cursorAdvanced;
        if (!uploadFull && !moreToPull) break;
      }

      final remainingPending = await _db.countPendingSyncItems();

      _emit(
        SyncStatusState(
          phase: SyncPhase.synced,
          isOnline: true,
          pendingCount: remainingPending,
          lastSyncedAtMs: lastServerTimeMs > 0 ? lastServerTimeMs : _state.lastSyncedAtMs,
        ),
      );
      if (remainingPending > 0 && !_disposed && _minSyncCooldown > Duration.zero) {
        _scheduleTrailingSync(_minSyncCooldown);
      }
      return true;
    } on ApiException catch (e) {
      final pending = await _db.countPendingSyncItems();
      if (e.code == 'NETWORK_OFFLINE' ||
          e.code == 'NETWORK_ERROR' ||
          e.code == 'NETWORK_TIMEOUT') {
        _emit(
          _state.copyWith(
            phase: SyncPhase.offline,
            isOnline: false,
            pendingCount: pending,
            clearMessage: true,
          ),
        );
      } else {
        _emit(
          _state.copyWith(
            phase: SyncPhase.error,
            pendingCount: pending,
            message: '同期を一時保留しました（ローカル保存済み）',
          ),
        );
      }
      return false;
    } catch (_) {
      final pending = await _db.countPendingSyncItems();
      _emit(
        _state.copyWith(
          phase: SyncPhase.error,
          pendingCount: pending,
          message: '同期を一時保留しました（ローカル保存済み）',
        ),
      );
      return false;
    }
  }

  /// Attempts to rotate the Refresh Token.
  /// If expired/revoked after long offline use, preserves local session with
  /// `reauthRequired = true` instead of clearing local auth or blocking local tools.
  Future<AuthSession?> _refreshAndPersist(AuthSession current) async {
    try {
      final refreshed = await _apiClient.refreshSession(
        refreshToken: current.refreshToken,
        deviceId: current.deviceId,
      );
      if (_disposed || _isSyncBlockedBySecurity?.call() == true) return null;
      final latest = await _sessionStore.readSession();
      if (latest == null ||
          latest.user.id != current.user.id ||
          latest.refreshToken != current.refreshToken) {
        return null;
      }
      await _sessionStore.writeSession(refreshed);
      return refreshed;
    } on ApiException catch (e) {
      if (e.isRefreshTokenDead) {
        if (_disposed || _isSyncBlockedBySecurity?.call() == true) return null;
        final latest = await _sessionStore.readSession();
        if (latest == null ||
            latest.user.id != current.user.id ||
            latest.refreshToken != current.refreshToken) {
          return null;
        }
        // CRITICAL: Never sign out or block offline tools; mark non-intrusive reauth status.
        final marked = current.copyWith(reauthRequired: true);
        await _sessionStore.writeSession(marked);
        final pending = await _db.countPendingSyncItems();
        _emit(
          _state.copyWith(
            phase: SyncPhase.reauthRequired,
            pendingCount: pending,
            message: 'セッション期限切れ: 再認証でクラウド同期を再開できます',
          ),
        );
        return null;
      }
      rethrow;
    }
  }

  Future<SyncPayload> _buildSyncPayload() async {
    final lastSyncedAt = await _db.getLastSyncedAt();
    // The Worker accepts at most 200 rows per table per request.
    final dirtySettings = await _db.getPendingSettings(
      limit: AppDatabase.syncBatchLimit,
    );
    final dirtyLogs = await _db.getPendingExportLogs(
      limit: AppDatabase.syncBatchLimit,
    );

    Map<String, dynamic>? deviceProfileToSend;
    if (_deviceProfileProvider != null) {
      try {
        final currentProfile = await _deviceProfileProvider();
        final lastHash = await _db.getMeta('last_device_spec_hash');
        if (currentProfile != null &&
            currentProfile['specHash'] is String &&
            currentProfile['specHash'] != lastHash) {
          deviceProfileToSend = currentProfile;
        }
      } catch (_) {
        // Optional telemetry must never block settings/export-log synchronization.
      }
    }

    return SyncPayload(
      lastSyncedAt: lastSyncedAt,
      deviceProfile: deviceProfileToSend,
      settings: dirtySettings
          .map(
            (s) => {
              'settingKey': s.settingKey,
              'settingValue': s.settingValue,
              'updatedAt': s.updatedAt,
              'deletedAt': s.deletedAt,
            },
          )
          .toList(),
      exportLogs: dirtyLogs
          .map(
            (l) => {
              'id': l.id,
              'deviceId': l.deviceId,
              'toolId': l.toolId,
              'startedAt': l.startedAt,
              'finishedAt': l.finishedAt,
              'elapsedMs': l.elapsedMs,
              'itemCount': l.itemCount,
              'totalDurationMs': l.totalDurationMs,
              'aspectRatioLabel': l.aspectRatioLabel,
              'width': l.width,
              'height': l.height,
              'fps': l.fps,
              'fitMode': l.fitMode,
              'container': l.container,
              'videoCodec': l.videoCodec,
              'encoderBackend': l.encoderBackend,
              'encoderName': l.encoderName,
              'videoBitrateBps': l.videoBitrateBps,
              'audioBitrateBps': l.audioBitrateBps,
              'audioCodec': ?l.audioCodec,
              'predictedSizeBytes': l.predictedSizeBytes,
              'actualSizeBytes': l.actualSizeBytes,
              'status': l.status,
              'errorMessage': l.errorMessage,
              'outputDisplayName': l.outputDisplayName,
              'createdAt': l.createdAt,
              'updatedAt': l.updatedAt,
              'deletedAt': l.deletedAt,
            },
          )
          .toList(),
    );
  }

  void _scheduleTrailingSync(Duration delay) {
    if (_disposed) return;
    if (_trailingSyncTimer?.isActive ?? false) return;
    final wait = delay.isNegative ? Duration.zero : delay;
    _trailingSyncTimer = Timer(wait + const Duration(milliseconds: 50), () {
      if (_disposed) return;
      unawaited(syncIfPossible(force: false));
    });
  }

  static bool _hasNetwork(List<ConnectivityResult> results) {
    return results.any((r) => r != ConnectivityResult.none);
  }

  Future<void> dispose() async {
    _disposed = true;
    _trailingSyncTimer?.cancel();
    _trailingSyncTimer = null;
    await _connSub?.cancel();
    _connSub = null;
    await _controller.close();
  }
}
