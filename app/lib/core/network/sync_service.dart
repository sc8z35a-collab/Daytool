import 'dart:async';
import 'dart:convert';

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

  /// Conservative UTF-8 JSON body budget (safely below Worker's 512 KiB limit).
  static const int maxSyncRequestBytes = 400 * 1024;
  static const int _maxClientFutureSkewMs = 60000;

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

  int _monitorEpoch = 0;
  int _stateVersion = 0;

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
  bool? _startMonitoringInFlightAutoSync;
  int _startMonitoringInFlightEpoch = 0;

  Future<void> startMonitoring({bool autoSync = true}) {
    if (_disposed) return Future<void>.value();
    final existing = _startMonitoringInFlight;
    if (existing != null &&
        _startMonitoringInFlightAutoSync == autoSync &&
        _startMonitoringInFlightEpoch == _monitorEpoch) {
      return existing;
    }
    final epoch = ++_monitorEpoch;
    final next = _startMonitoringInternal(autoSync: autoSync, monitorEpoch: epoch);
    _startMonitoringInFlight = next;
    _startMonitoringInFlightAutoSync = autoSync;
    _startMonitoringInFlightEpoch = epoch;
    return next.whenComplete(() {
      if (identical(_startMonitoringInFlight, next)) {
        _startMonitoringInFlight = null;
        _startMonitoringInFlightAutoSync = null;
      }
    });
  }

  /// Stops background connectivity monitoring & trailing timers and clears user-specific
  /// sync status upon sign-out or security token quarantine.
  Future<void> resetForSignOut() async {
    _monitorEpoch++;
    _stateVersion++;
    _startMonitoringInFlight = null;
    _startMonitoringInFlightAutoSync = null;
    _trailingSyncTimer?.cancel();
    _trailingSyncTimer = null;
    _rerunRequested = false;
    _rerunForce = false;
    _lastAttemptAt = null;
    final sub = _connSub;
    _connSub = null;
    try {
      await sub?.cancel();
    } catch (_) {}
    if (!_disposed) {
      _emit(const SyncStatusState(phase: SyncPhase.idle));
    }
  }

  Future<void> _startMonitoringInternal({
    required bool autoSync,
    required int monitorEpoch,
  }) async {
    if (_disposed || monitorEpoch != _monitorEpoch) return;
    final startStateVersion = _stateVersion;
    var pending = 0;
    try {
      pending = await _db.countPendingSyncItems();
    } catch (_) {}
    if (_disposed || monitorEpoch != _monitorEpoch) return;
    var lastSynced = 0;
    try {
      lastSynced = await _db.getLastSyncedAt();
    } catch (_) {}
    if (_disposed || monitorEpoch != _monitorEpoch) return;
    AuthSession? session;
    try {
      session = await _sessionStore.readSession();
    } catch (_) {}
    if (_disposed || monitorEpoch != _monitorEpoch) return;
    var disabledByUser = false;
    try {
      disabledByUser = await (_isSyncDisabledByUser?.call() ?? false);
    } catch (_) {
      disabledByUser = true;
    }
    if (_disposed || monitorEpoch != _monitorEpoch) return;

    final conn = _connectivity;
    var online = false;
    if (conn != null) {
      try {
        final results = await conn.checkConnectivity();
        online = _hasNetwork(results);
      } catch (_) {
        online = false;
      }
      if (_disposed || monitorEpoch != _monitorEpoch) return;

      final oldSub = _connSub;
      _connSub = null;
      try {
        await oldSub?.cancel();
      } catch (_) {}
      if (_disposed || monitorEpoch != _monitorEpoch) return;
      _connSub = conn.onConnectivityChanged.listen((results) {
        if (_disposed || monitorEpoch != _monitorEpoch) return;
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

    if (_disposed || monitorEpoch != _monitorEpoch) return;
    // Do not clobber a newer active/completed sync or reauth state with stale pre-await snapshots.
    if (_syncInFlight || _stateVersion != startStateVersion) {
      if (_state.isOnline != online) {
        _emit(_state.copyWith(isOnline: online));
      }
    } else {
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
    }

    if (autoSync &&
        !disabledByUser &&
        online &&
        session != null &&
        !session.reauthRequired) {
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
    _stateVersion++;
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
      _stateVersion++;
      _emit(
        _state.copyWith(
          phase: SyncPhase.disabled,
          pendingCount: pending,
          message: 'クラウド同期はオフです（端末内にだけ保存しています）',
        ),
      );
      return;
    }
    _stateVersion++;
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
    _stateVersion++;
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
      var hasMoreRemote = false;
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
        // Verify DB sync owner BEFORE building/uploading payload so mismatched account rows
        // are never uploaded into another account's cloud tables.
        final preUploadOwner = await _db.getMeta('sync_owner_user_id');
        if (preUploadOwner != null && preUploadOwner != activeUserId) {
          await _exitSyncing(phase: SyncPhase.idle, clearMessage: true);
          return false;
        }

        final built = await _buildSyncPayload();
        final payload = built.payload;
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
            try {
              response = await _apiClient.sync(
                accessToken: session.accessToken,
                payload: payload,
              );
            } on ApiException catch (retryErr) {
              if (retryErr.isRefreshTokenDead) {
                await _markReauthRequired(session);
                return false;
              }
              rethrow;
            }
          } else if (e.isRefreshTokenDead) {
            await _markReauthRequired(session!);
            return false;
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

        final echoedSettingsUpdatedAt = <String, int>{};
        for (final item in response.settings) {
          final key = item['settingKey'];
          final ts = item['updatedAt'];
          if (key is String && ts is num && ts.isFinite && ts >= 0) {
            echoedSettingsUpdatedAt[key] = ts.toInt();
          }
        }
        final echoedLogsUpdatedAt = <String, int>{};
        for (final item in response.exportLogs) {
          final id = item['id'];
          final ts = item['updatedAt'];
          if (id is String && ts is num && ts.isFinite && ts >= 0) {
            echoedLogsUpdatedAt[id] = ts.toInt();
          }
        }
        final maxServerAlignedTs = response.serverTimeMs + _maxClientFutureSkewMs;

        // Atomically mark uploaded rows as synced (compare-and-set: rows edited while
        // the request was in flight stay pending, while fast-clock uploaded rows align
        // down to the server's clamped updatedAt) and apply server deltas only if the
        // DB sync owner still belongs to this account.
        final committed = await _db.transaction<bool>(() async {
          final owner = await _db.getMeta('sync_owner_user_id');
          if (owner != null && owner != activeUserId) {
            return false;
          }
          await _db.markSettingsSynced(
            built.uploadedSettingUpdatedAtByKey,
            serverUpdatedAtByKey: echoedSettingsUpdatedAt,
            maxAllowedUpdatedAt: maxServerAlignedTs,
          );
          await _db.markExportLogsSynced(
            built.uploadedLogUpdatedAtById,
            serverUpdatedAtById: echoedLogsUpdatedAt,
            maxAllowedUpdatedAt: maxServerAlignedTs,
          );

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
            built.trimmedByBudget ||
            payload.settings.length >= AppDatabase.syncBatchLimit ||
            payload.exportLogs.length >= AppDatabase.syncBatchLimit;
        final moreToPull = response.hasMore && cursorAdvanced;
        hasMoreRemote = moreToPull;
        if (!uploadFull && !moreToPull) {
          hasMoreRemote = false;
          break;
        }
      }

      final remainingPending = await _db.countPendingSyncItems();
      _stateVersion++;

      _emit(
        SyncStatusState(
          phase: hasMoreRemote ? SyncPhase.idle : SyncPhase.synced,
          isOnline: true,
          pendingCount: remainingPending,
          lastSyncedAtMs: lastServerTimeMs > 0 ? lastServerTimeMs : _state.lastSyncedAtMs,
        ),
      );
      if ((hasMoreRemote || remainingPending > 0) && !_disposed) {
        final delay = _minSyncCooldown > Duration.zero
            ? _minSyncCooldown
            : const Duration(milliseconds: 50);
        if (hasMoreRemote || _minSyncCooldown > Duration.zero) {
          _scheduleTrailingSync(delay);
        }
      }
      return true;
    } on ApiException catch (e) {
      _stateVersion++;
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
      _stateVersion++;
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

  Future<bool> _writeSessionAtomicIfMatching(
    AuthSession expected,
    AuthSession next,
  ) async {
    if (_disposed || _isSyncBlockedBySecurity?.call() == true) return false;
    final store = _sessionStore;
    if (store is AtomicSessionStore) {
      return store.writeSessionIfMatching(
        expectedUserId: expected.user.id,
        expectedRefreshToken: expected.refreshToken,
        next: next,
      );
    }
    final latest = await store.readSession();
    if (_disposed || _isSyncBlockedBySecurity?.call() == true) return false;
    if (latest == null ||
        latest.user.id != expected.user.id ||
        latest.refreshToken != expected.refreshToken) {
      return false;
    }
    await store.writeSession(next);
    return true;
  }

  Future<void> _markReauthRequired(AuthSession current) async {
    if (_disposed || _isSyncBlockedBySecurity?.call() == true) return;
    final marked = current.copyWith(reauthRequired: true);
    final updated = await _writeSessionAtomicIfMatching(current, marked);
    if (!updated || _disposed) {
      if (_state.phase == SyncPhase.syncing) {
        await _exitSyncing(phase: SyncPhase.idle, clearMessage: true);
      }
      return;
    }
    _stateVersion++;
    final pending = await _db.countPendingSyncItems();
    _emit(
      _state.copyWith(
        phase: SyncPhase.reauthRequired,
        pendingCount: pending,
        message: 'セッション期限切れ: 再認証でクラウド同期を再開できます',
      ),
    );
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
      final persisted = await _writeSessionAtomicIfMatching(current, refreshed);
      if (!persisted) return null;
      return refreshed;
    } on ApiException catch (e) {
      if (e.isRefreshTokenDead) {
        await _markReauthRequired(current);
        return null;
      }
      rethrow;
    }
  }

  static final RegExp _controlChars = RegExp(r'[\u0000-\u001F\u007F]');

  static String _safeTruncate(String value, int maxChars) {
    if (maxChars <= 0 || value.isEmpty) return '';
    if (value.length <= maxChars) return value;
    var cut = maxChars;
    final lastUnit = value.codeUnitAt(cut - 1);
    if (lastUnit >= 0xD800 && lastUnit <= 0xDBFF) {
      cut--;
    }
    return value.substring(0, cut);
  }

  static String _sanitizeSingleLine(String value, int maxChars, {required String fallback}) {
    final cleaned = value.replaceAll(_controlChars, ' ').trim();
    if (cleaned.isEmpty) return fallback;
    return _safeTruncate(cleaned, maxChars);
  }

  static String? _sanitizeNullableSingleLine(String? value, int maxChars) {
    if (value == null) return null;
    final cleaned = value.replaceAll(_controlChars, ' ').trim();
    if (cleaned.isEmpty) return null;
    return _safeTruncate(cleaned, maxChars);
  }

  static String? _sanitizeNullableMultiline(String? value, int maxChars) {
    if (value == null) return null;
    final cleaned = value.replaceAll('\u0000', '');
    return _safeTruncate(cleaned, maxChars);
  }

  static bool _isValidDeviceProfile(Map<String, dynamic> profile) {
    final specHash = profile['specHash'];
    final deviceId = profile['deviceId'];
    final sdkInt = profile['sdkInt'];
    final capsJson = profile['codecCapabilitiesJson'];
    if (specHash is! String || specHash.trim().isEmpty || specHash.length > 128) {
      return false;
    }
    if (deviceId is! String || deviceId.trim().isEmpty || deviceId.length > 128) {
      return false;
    }
    if (sdkInt is! int || sdkInt < 1 || sdkInt > 1000) {
      return false;
    }
    if (capsJson is! String || capsJson.trim().isEmpty || capsJson.length > 65536) {
      return false;
    }
    return true;
  }

  Future<_BuiltSyncPayload> _buildSyncPayload() async {
    final lastSyncedAt = await _db.getLastSyncedAt();
    // The Worker accepts at most 200 rows per table per request and 512 KiB total JSON body.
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
            _isValidDeviceProfile(currentProfile) &&
            currentProfile['specHash'] != lastHash) {
          deviceProfileToSend = currentProfile;
        }
      } catch (_) {
        // Optional telemetry must never block settings/export-log synchronization.
      }
    }

    var estimatedBytes = utf8
        .encode(
          jsonEncode({
            'lastSyncedAt': lastSyncedAt,
            'deviceProfile': ?deviceProfileToSend,
            'settings': const <Object>[],
            'exportLogs': const <Object>[],
          }),
        )
        .length;
    var trimmedByBudget = false;

    final settingsOut = <Map<String, dynamic>>[];
    final uploadedSettingUpdatedAtByKey = <String, int>{};
    for (final s in dirtySettings) {
      final rawVal = s.settingValue.replaceAll('\u0000', '');
      final safeVal = rawVal.trim().isEmpty
          ? 'null'
          : _safeTruncate(rawVal, 8192);
      final safeUpdatedAt = s.updatedAt < 0 ? 0 : s.updatedAt;
      final safeDeletedAt = s.deletedAt != null && s.deletedAt! < 0 ? 0 : s.deletedAt;
      final entry = <String, dynamic>{
        'settingKey': _sanitizeSingleLine(s.settingKey, 128, fallback: 'setting'),
        'settingValue': safeVal,
        'updatedAt': safeUpdatedAt,
        'deletedAt': safeDeletedAt,
      };
      final itemBytes = utf8.encode(jsonEncode(entry)).length + 1;
      if (settingsOut.isNotEmpty &&
          estimatedBytes + itemBytes > maxSyncRequestBytes) {
        trimmedByBudget = true;
        break;
      }
      estimatedBytes += itemBytes;
      settingsOut.add(entry);
      uploadedSettingUpdatedAtByKey[s.settingKey] = s.updatedAt;
    }

    final logsOut = <Map<String, dynamic>>[];
    final uploadedLogUpdatedAtById = <String, int>{};
    for (final l in dirtyLogs) {
      final safeStartedAt = l.startedAt < 0 ? 0 : l.startedAt;
      final safeFinishedAt =
          l.finishedAt < safeStartedAt ? safeStartedAt : l.finishedAt;
      final safeCreatedAt = l.createdAt < 0 ? 0 : l.createdAt;
      final safeUpdatedAt = l.updatedAt < 0 ? 0 : l.updatedAt;
      final safeDeletedAt = l.deletedAt != null && l.deletedAt! < 0 ? 0 : l.deletedAt;
      final safeActualSize =
          l.actualSizeBytes != null && l.actualSizeBytes! < 0
              ? 0
              : l.actualSizeBytes;
      final entry = <String, dynamic>{
        'id': _sanitizeSingleLine(l.id, 128, fallback: l.id),
        'deviceId': _sanitizeSingleLine(l.deviceId, 128, fallback: 'device'),
        'toolId': _sanitizeSingleLine(l.toolId, 64, fallback: 'media_concat'),
        'startedAt': safeStartedAt,
        'finishedAt': safeFinishedAt,
        'elapsedMs': l.elapsedMs.clamp(0, 30 * 24 * 60 * 60 * 1000),
        'itemCount': l.itemCount.clamp(0, 1000000),
        'totalDurationMs': l.totalDurationMs.clamp(0, 365 * 24 * 60 * 60 * 1000),
        'aspectRatioLabel': _sanitizeSingleLine(l.aspectRatioLabel, 64, fallback: 'auto'),
        'width': l.width.clamp(1, 16384),
        'height': l.height.clamp(1, 16384),
        'fps': l.fps.clamp(1, 1000),
        'fitMode': l.fitMode,
        'container': l.container,
        'videoCodec': l.videoCodec,
        'encoderBackend': l.encoderBackend,
        'encoderName': _sanitizeSingleLine(l.encoderName, 128, fallback: 'unknown'),
        'videoBitrateBps': l.videoBitrateBps.clamp(0, 2000000000),
        'audioBitrateBps': l.audioBitrateBps.clamp(0, 100000000),
        'audioCodec': ?l.audioCodec,
        'predictedSizeBytes': l.predictedSizeBytes < 0 ? 0 : l.predictedSizeBytes,
        'actualSizeBytes': safeActualSize,
        'status': l.status,
        'errorMessage': _sanitizeNullableMultiline(l.errorMessage, 2048),
        'outputDisplayName': _sanitizeNullableSingleLine(l.outputDisplayName, 256),
        'createdAt': safeCreatedAt,
        'updatedAt': safeUpdatedAt,
        'deletedAt': safeDeletedAt,
      };
      final itemBytes = utf8.encode(jsonEncode(entry)).length + 1;
      if ((logsOut.isNotEmpty || settingsOut.isNotEmpty) &&
          estimatedBytes + itemBytes > maxSyncRequestBytes) {
        trimmedByBudget = true;
        break;
      }
      estimatedBytes += itemBytes;
      logsOut.add(entry);
      uploadedLogUpdatedAtById[l.id] = l.updatedAt;
    }

    return _BuiltSyncPayload(
      payload: SyncPayload(
        lastSyncedAt: lastSyncedAt,
        deviceProfile: deviceProfileToSend,
        settings: settingsOut,
        exportLogs: logsOut,
      ),
      uploadedSettingUpdatedAtByKey: uploadedSettingUpdatedAtByKey,
      uploadedLogUpdatedAtById: uploadedLogUpdatedAtById,
      trimmedByBudget: trimmedByBudget,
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
    _monitorEpoch++;
    _trailingSyncTimer?.cancel();
    _trailingSyncTimer = null;
    final sub = _connSub;
    _connSub = null;
    try {
      await sub?.cancel();
    } catch (_) {
    } finally {
      if (!_controller.isClosed) {
        await _controller.close();
      }
    }
  }
}

class _BuiltSyncPayload {
  const _BuiltSyncPayload({
    required this.payload,
    required this.uploadedSettingUpdatedAtByKey,
    required this.uploadedLogUpdatedAtById,
    required this.trimmedByBudget,
  });

  final SyncPayload payload;
  final Map<String, int> uploadedSettingUpdatedAtByKey;
  final Map<String, int> uploadedLogUpdatedAtById;
  final bool trimmedByBudget;
}
