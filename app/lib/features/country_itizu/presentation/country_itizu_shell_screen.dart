import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/db/app_database.dart';
import '../../../core/motion/daytool_motion.dart';
import '../../../core/theme/daytool_theme.dart';
import '../data/itizu_models.dart';
import '../state/itizu_controller.dart';
import 'itizu_map_canvas.dart';
import 'itizu_skyplot_painter.dart';

/// Country Itizu — White minimalism rural Aichi cycling lock-in screen.
///
/// - Idle (`!isLocked`): Pure white `#FFFFFF` canvas + single centered Blue `GO` button +
///   tiny top-right `...` menu (containing all 7 name meanings, arrival records, offline
///   pack manager, bike profile, and HyperOS 3 persistence diagnostics).
/// - Locked (`isLocked`): Smooth radial expansion into fixed 1-destination map + bicycle
///   route + 300m ring + tiny 1-line GNSS HUD chip + tiny top-right `...` menu.
///   ZERO reroll / ZERO cancel / ZERO skip controls.
class CountryItizuShellScreen extends ConsumerStatefulWidget {
  const CountryItizuShellScreen({
    super.key,
    this.mapCanvasBuilder,
    this.overrideCatalog,
    this.allowTestPackBypass = false,
  });

  static const String routeName = '/country_itizu';

  final ItizuMapCanvasBuilder? mapCanvasBuilder;
  final ItizuSpotCatalog? overrideCatalog;
  final bool allowTestPackBypass;

  @override
  ConsumerState<CountryItizuShellScreen> createState() =>
      _CountryItizuShellScreenState();
}

class _CountryItizuShellScreenState
    extends ConsumerState<CountryItizuShellScreen>
    with SingleTickerProviderStateMixin {
  static const Color _goBlue = Color(0xFF1565C0);

  late final AnimationController _revealCtrl;
  late final CurvedAnimation _revealCurve;
  bool _prevLocked = false;

  @override
  void initState() {
    super.initState();
    _revealCtrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 460),
    );
    _revealCurve = CurvedAnimation(
      parent: _revealCtrl,
      curve: DaytoolMotion.emphasizedCurve,
      reverseCurve: Curves.easeInCubic,
    );
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      unawaited(
        ref.read(itizuControllerProvider.notifier).initialize(
              overrideCatalog: widget.overrideCatalog,
              allowTestPackBypass: widget.allowTestPackBypass,
            ),
      );
    });
  }

  @override
  void dispose() {
    _revealCurve.dispose();
    _revealCtrl.dispose();
    super.dispose();
  }

  void _syncReveal(bool isLocked) {
    if (isLocked == _prevLocked) return;
    _prevLocked = isLocked;
    final reduced = DaytoolMotion.reduceMotion(context);
    if (isLocked) {
      if (reduced) {
        _revealCtrl.value = 1.0;
      } else {
        _revealCtrl.forward(from: 0.0);
      }
    } else {
      if (reduced) {
        _revealCtrl.value = 0.0;
      } else {
        _revealCtrl.reverse();
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final st = ref.watch(itizuControllerProvider);
    final ctrl = ref.read(itizuControllerProvider.notifier);

    ref.listen<ItizuState>(itizuControllerProvider, (prev, next) {
      if (next.isLocked != (prev?.isLocked ?? false)) {
        _syncReveal(next.isLocked);
      }
      if (next.errorMessage != null && next.errorMessage != prev?.errorMessage) {
        ScaffoldMessenger.maybeOf(context)
          ?..hideCurrentSnackBar()
          ..showSnackBar(SnackBar(content: Text(next.errorMessage!)));
      }
      if (next.justCompletedArrival != null &&
          next.justCompletedArrival != prev?.justCompletedArrival) {
        unawaited(_showArrivalDetailSheet(context, next.justCompletedArrival!, isJustUnlocked: true));
      }
    });

    if (st.isLocked && _revealCtrl.value == 0.0 && !_revealCtrl.isAnimating && !_prevLocked) {
      _prevLocked = true;
      _revealCtrl.value = 1.0;
    }

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      body: SafeArea(
        child: st.loading
            ? const Center(
                child: SizedBox(
                  width: 24,
                  height: 24,
                  child: CircularProgressIndicator(
                    strokeWidth: 1.8,
                    color: _goBlue,
                  ),
                ),
              )
            : st.tamperHalted
                ? _TamperHaltView(
                    reason: st.tamperReason,
                    onBackToHub: () => Navigator.of(context).maybePop(),
                  )
                : Stack(
                    fit: StackFit.expand,
                    children: [
                      // Layer 0: Minimalist White Idle Screen with single centered Blue GO button
                      _IdleGoView(
                        state: st,
                        onPressGo: () async {
                          HapticFeedback.mediumImpact();
                          await ctrl.pressGo();
                        },
                        onImportPack: () => ctrl.importOfflinePack(),
                      ),

                      // Layer 1: Smooth radial reveal into fixed 1-destination map
                      AnimatedBuilder(
                        animation: _revealCurve,
                        builder: (context, child) {
                          if (_revealCurve.value <= 0.001 && !st.isLocked) {
                            return const SizedBox.shrink();
                          }
                          return ClipPath(
                            clipper: _RadialRevealClipper(_revealCurve.value),
                            child: child,
                          );
                        },
                        child: st.lockState?.targetLat != null &&
                                st.lockState?.targetLon != null
                            ? _LockedMapOverlay(
                                state: st,
                                mapCanvasBuilder: widget.mapCanvasBuilder,
                                onTapGnssChip: () => _showGnssDiagnosticsSheet(context),
                              )
                            : const SizedBox.shrink(),
                      ),

                      // Layer 2: Minimalist top bar (left subtle back to Hub, right tiny `...`)
                      Positioned(
                        top: 8,
                        left: 8,
                        right: 8,
                        child: Row(
                          mainAxisAlignment: MainAxisAlignment.spaceBetween,
                          children: [
                            _MinimalCornerIconButton(
                              key: const ValueKey('itizu_back_to_hub'),
                              icon: Icons.chevron_left_rounded,
                              tooltip: 'DAYTOOL ハブへ戻る',
                              onTap: () => Navigator.of(context).maybePop(),
                            ),
                            _MinimalCornerIconButton(
                              key: const ValueKey('itizu_overflow_menu'),
                              icon: Icons.more_horiz_rounded,
                              tooltip: 'Country Itizu メニュー',
                              onTap: () => _showOverflowMenuSheet(context),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
      ),
    );
  }

  Future<void> _showOverflowMenuSheet(BuildContext context) async {
    if (!mounted) return;
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetCtx) {
        return Consumer(
          builder: (ctx, ref, _) {
            final st = ref.watch(itizuControllerProvider);
            final ctrl = ref.read(itizuControllerProvider.notifier);
            return SafeArea(
              child: SingleChildScrollView(
                padding: const EdgeInsets.fromLTRB(16, 14, 16, 20),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      children: [
                        const Expanded(
                          child: Text(
                            'Country Itizu',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w700,
                              letterSpacing: 0.4,
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Flexible(
                          flex: 0,
                          child: Text(
                            '到達 ${st.totalCompletionCount} · Season ${st.currentSeason}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: DaytoolTheme.monoNumeric.copyWith(
                              fontSize: 11.5,
                              color: DaytoolColors.inkSecondary,
                            ),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 12),
                    const Divider(),
                    _MenuTile(
                      key: const ValueKey('itizu_menu_meanings'),
                      icon: Icons.auto_stories_outlined,
                      title: '名称「Country Itizu」の由来（7つの意味）',
                      subtitle: '田舎・Count・愛知・愛知の地図・I TIZU・aichi\'s・一途',
                      onTap: () {
                        Navigator.of(sheetCtx).pop();
                        if (mounted) unawaited(_showNameMeaningsSheet(this.context));
                      },
                    ),
                    _MenuTile(
                      key: const ValueKey('itizu_menu_records'),
                      icon: Icons.flag_outlined,
                      title: '到達記録・制覇率・エクスポート',
                      subtitle:
                          '通算 ${st.totalCompletionCount} 回 / Season ${st.currentSeason} 制覇率 ${(st.seasonCoverageRatio * 100).toStringAsFixed(1)}%',
                      onTap: () {
                        Navigator.of(sheetCtx).pop();
                        if (mounted) unawaited(_showArrivalRecordsSheet(this.context));
                      },
                    ),
                    _MenuTile(
                      key: const ValueKey('itizu_menu_pack'),
                      icon: Icons.map_outlined,
                      title: '愛知県オフライン地図・経路パック管理',
                      subtitle: st.environment.installedPack != null
                          ? '検証済 v${st.environment.installedPack!.packVersion} (Ed25519 + ODbL 1.0)'
                          : '未導入（SAF から署名付き愛知県パックを読込）',
                      onTap: () {
                        Navigator.of(sheetCtx).pop();
                        if (mounted) unawaited(_showOfflinePackSheet(this.context));
                      },
                    ),
                    _MenuTile(
                      key: const ValueKey('itizu_menu_profile'),
                      icon: Icons.pedal_bike_outlined,
                      title: '自転車ルート・プライバシー設定',
                      subtitle:
                          '経路: ${st.bicycleProfile == 'gravel' ? 'グラベル許容' : '舗装優先'} / GPX: ${st.gpxRecordingEnabled ? 'ON' : 'OFF'} / 500mマスク: ${st.exportPrivacyTrimEnabled ? 'ON' : 'OFF'}',
                      onTap: () {
                        Navigator.of(sheetCtx).pop();
                        if (mounted) unawaited(_showSettingsSheet(this.context));
                      },
                    ),
                    _MenuTile(
                      key: const ValueKey('itizu_menu_hyperos'),
                      icon: Icons.satellite_alt_outlined,
                      title: 'HyperOS 3 / GNSS 精度・測位持続診断',
                      subtitle:
                          '${st.environment.hasBarometer ? '気圧+DEM' : 'DEM+GNSS自動構成'} / ${st.environment.keystoreProtection}',
                      onTap: () {
                        Navigator.of(sheetCtx).pop();
                        if (mounted) unawaited(_showGnssDiagnosticsSheet(this.context));
                      },
                    ),
                    if (st.isLocked)
                      _MenuTile(
                        key: const ValueKey('itizu_menu_gmaps'),
                        icon: Icons.open_in_new_rounded,
                        title: 'Google マップ（外部アプリ）で経路を開く',
                        subtitle: 'GPL v3 境界分離の外部連携起動（ロックは維持）',
                        onTap: () async {
                          Navigator.of(sheetCtx).pop();
                          final launched = await ctrl.openExternalGoogleMaps();
                          if (!launched && mounted) {
                            ScaffoldMessenger.maybeOf(this.context)
                              ?..hideCurrentSnackBar()
                              ..showSnackBar(
                                const SnackBar(content: Text('外部 Google マップを開けませんでした')),
                              );
                          }
                        },
                      ),
                  ],
                ),
              ),
            );
          },
        );
      },
    );
  }

  Future<void> _showNameMeaningsSheet(BuildContext context) async {
    if (!mounted) return;
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetCtx) {
        return DraggableScrollableSheet(
          expand: false,
          initialChildSize: 0.72,
          minChildSize: 0.45,
          maxChildSize: 0.92,
          builder: (_, scrollCtrl) {
            return ListView(
              controller: scrollCtrl,
              padding: const EdgeInsets.fromLTRB(18, 16, 18, 28),
              children: [
                const Text(
                  'Country Itizu — 名称に込めた 7 つの意味',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 6),
                const Text(
                  '愛知県だけを一途に選び、自転車で1地点ずつ到達を刻むミニマルマップ。',
                  style: TextStyle(fontSize: 12.5, color: DaytoolColors.inkSecondary),
                ),
                const SizedBox(height: 14),
                for (final m in kCountryItizuNameMeanings) ...[
                  Container(
                    margin: const EdgeInsets.only(bottom: 10),
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: DaytoolColors.surface,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: DaytoolColors.border, width: 0.75),
                    ),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Container(
                          width: 24,
                          height: 24,
                          alignment: Alignment.center,
                          decoration: BoxDecoration(
                            color: _goBlue,
                            borderRadius: BorderRadius.circular(6),
                          ),
                          child: Text(
                            '${m.index}',
                            style: DaytoolTheme.monoNumeric.copyWith(
                              fontSize: 11.5,
                              color: DaytoolColors.background,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                '${m.keyword}  —  ${m.reading}',
                                style: const TextStyle(
                                  fontSize: 13.5,
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                              const SizedBox(height: 4),
                              Text(
                                m.description,
                                style: const TextStyle(
                                  fontSize: 12,
                                  height: 1.45,
                                  color: DaytoolColors.inkSecondary,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ],
            );
          },
        );
      },
    );
  }

  Future<void> _showArrivalRecordsSheet(BuildContext context) async {
    if (!mounted) return;
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetCtx) {
        return Consumer(
          builder: (ctx, ref, _) {
            final st = ref.watch(itizuControllerProvider);
            return DraggableScrollableSheet(
              expand: false,
              initialChildSize: 0.78,
              minChildSize: 0.45,
              maxChildSize: 0.94,
              builder: (_, scrollCtrl) {
                return ListView(
                  controller: scrollCtrl,
                  padding: const EdgeInsets.fromLTRB(18, 16, 18, 28),
                  children: [
                    Row(
                      children: [
                        const Expanded(
                          child: Text(
                            '到達記録（改ざん検知ハッシュ連鎖）',
                            maxLines: 2,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Text(
                          '${st.visitedSpotIdsCurrentSeason.length} / ${st.totalSpotsCount}',
                          style: DaytoolTheme.monoNumeric.copyWith(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    LinearProgressIndicator(
                      value: st.seasonCoverageRatio,
                      minHeight: 5,
                      backgroundColor: DaytoolColors.surfaceElevated,
                      color: _goBlue,
                      borderRadius: BorderRadius.circular(4),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'Season ${st.currentSeason} 制覇率 ${(st.seasonCoverageRatio * 100).toStringAsFixed(1)}% · 通算到達 ${st.totalCompletionCount} 地点（完全ローカル暗号化保管・D1 非同期）',
                      style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary),
                    ),
                    const SizedBox(height: 14),
                    if (st.arrivals.isEmpty)
                      Container(
                        padding: const EdgeInsets.all(20),
                        decoration: BoxDecoration(
                          color: DaytoolColors.surface,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: DaytoolColors.border),
                        ),
                        child: const Text(
                          'まだ到達記録がありません。GO ボタンで愛知の田舎を抽選し、半径 300m へ到達すると詳細テレメトリと衛星スカイプロット指紋が刻印されます。',
                          style: TextStyle(fontSize: 12.5, height: 1.5, color: DaytoolColors.inkSecondary),
                        ),
                      )
                    else
                      for (final rec in st.arrivals)
                        Container(
                          margin: const EdgeInsets.only(bottom: 10),
                          child: DaytoolPressable(
                            onTap: () {
                              Navigator.of(sheetCtx).pop();
                              if (mounted) unawaited(_showArrivalDetailSheet(this.context, rec));
                            },
                            borderRadius: BorderRadius.circular(10),
                            child: Container(
                              padding: const EdgeInsets.all(12),
                              decoration: BoxDecoration(
                                color: DaytoolColors.surface,
                                borderRadius: BorderRadius.circular(10),
                                border: Border.all(color: DaytoolColors.border, width: 0.75),
                              ),
                              child: Row(
                                children: [
                                  Container(
                                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
                                    decoration: BoxDecoration(
                                      color: DaytoolColors.background,
                                      borderRadius: BorderRadius.circular(6),
                                      border: Border.all(color: DaytoolColors.border),
                                    ),
                                    child: Text(
                                      '#${rec.completionNumber}',
                                      style: DaytoolTheme.monoNumeric.copyWith(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w700,
                                        color: _goBlue,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(width: 12),
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        Text(
                                          rec.spotName,
                                          style: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600),
                                        ),
                                        const SizedBox(height: 2),
                                        Text(
                                          '${rec.municipality} · ${rec.arrivalNetworkMode} · 残${(rec.finalGeodesicDistanceM.isFinite ? rec.finalGeodesicDistanceM : 0.0).toStringAsFixed(0)}m (±${(rec.finalWeightedAccuracyM.isFinite ? rec.finalWeightedAccuracyM : 999.0).toStringAsFixed(0)}m)',
                                          style: DaytoolTheme.monoNumeric.copyWith(
                                            fontSize: 11,
                                            color: DaytoolColors.inkSecondary,
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                  const Icon(Icons.chevron_right_rounded, size: 18, color: DaytoolColors.inkMuted),
                                ],
                              ),
                            ),
                          ),
                        ),
                  ],
                );
              },
            );
          },
        );
      },
    );
  }

  static String _formatHashPreview(String raw) {
    if (raw.isEmpty) return '-';
    if (raw.length <= 18) return raw;
    return '${raw.substring(0, 18)}...';
  }

  Future<void> _showArrivalDetailSheet(
    BuildContext context,
    ItizuArrivalRecordsTableData rec, {
    bool isJustUnlocked = false,
  }) async {
    if (!mounted) return;
    final skyList = <ItizuSatellitePoint>[];
    try {
      final decoded = jsonDecode(rec.skyplotJson);
      if (decoded is List) {
        for (final item in decoded) {
          if (item is Map<String, dynamic>) {
            skyList.add(ItizuSatellitePoint.fromMap(item));
          }
        }
      }
    } catch (_) {}

    final spot = ref.read(itizuControllerProvider).catalog?.byId(rec.spotId);
    final ctrl = ref.read(itizuControllerProvider.notifier);

    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetCtx) {
        final safeDurMs = rec.monotonicDurationMs < 0 ? 0 : rec.monotonicDurationMs;
        final durationMin = (safeDurMs / 60000.0).toStringAsFixed(1);
        var exporting = false;
        return StatefulBuilder(
          builder: (sbCtx, setSheetState) {
            Future<void> runExport(String format, bool share) async {
              if (exporting) return;
              setSheetState(() => exporting = true);
              try {
                final ok = await ctrl.exportArrival(
                  record: rec,
                  format: format,
                  shareInsteadOfSave: share,
                );
                if (mounted) {
                  ScaffoldMessenger.maybeOf(this.context)
                    ?..hideCurrentSnackBar()
                    ..showSnackBar(
                      SnackBar(
                        content: Text(
                          ok
                              ? (share ? 'エクスポート共有を起動しました' : '到達記録を保存しました')
                              : 'エクスポートはキャンセルまたは失敗しました',
                        ),
                      ),
                    );
                }
              } finally {
                if (sbCtx.mounted) {
                  setSheetState(() => exporting = false);
                }
              }
            }

            return DraggableScrollableSheet(
              expand: false,
              initialChildSize: 0.85,
              minChildSize: 0.5,
              maxChildSize: 0.95,
              builder: (_, scrollCtrl) {
                return ListView(
                  controller: scrollCtrl,
                  padding: const EdgeInsets.fromLTRB(18, 16, 18, 28),
                  children: [
                    if (isJustUnlocked) ...[
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                        margin: const EdgeInsets.only(bottom: 10),
                        decoration: BoxDecoration(
                          color: _goBlue.withValues(alpha: 0.08),
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(color: _goBlue.withValues(alpha: 0.35)),
                        ),
                        child: const Text(
                          '半径 300m 到達確認 — ロック解除・到達記録を刻印しました',
                          style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: _goBlue),
                        ),
                      ),
                    ],
                    Text(
                      '#${rec.completionNumber}  ${rec.spotName}',
                      style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
                    ),
                    const SizedBox(height: 3),
                    Text(
                      '${rec.municipality} · ${kItizuAreaGroupLabels[rec.areaGroup] ?? rec.areaGroup} · Season ${rec.season}',
                      style: const TextStyle(fontSize: 12, color: DaytoolColors.inkSecondary),
                    ),
                    const SizedBox(height: 16),

                    // Idea #3: Arrival Satellite Constellation Skyplot Fingerprint Art
                    Container(
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: DaytoolColors.surface,
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: DaytoolColors.border, width: 0.75),
                      ),
                      child: Column(
                        children: [
                          const Text(
                            '到達瞬間の衛星星座スカイプロット指紋（DEM ホライズン重畳）',
                            style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w600),
                          ),
                          const SizedBox(height: 10),
                          ItizuSkyplotArt(
                            satellites: skyList,
                            horizonProfileDeg: spot?.horizonProfileDeg,
                            size: 168,
                          ),
                          const SizedBox(height: 8),
                          Text(
                            '使用衛星 ${rec.satellitesUsed} · L5 ${rec.l5LockCount} · QZSS ${rec.qzssLockCount} · 平均 C/N0 ${rec.meanBasebandCn0DbHz.toStringAsFixed(1)} dB-Hz',
                            style: DaytoolTheme.monoNumeric.copyWith(
                              fontSize: 11,
                              color: DaytoolColors.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 14),

                    // Detailed telemetry table (Q15:A)
                    _TelemetryCard(
                      rows: [
                        ('到達測位モード', rec.arrivalNetworkMode),
                        ('最終 WGS84 楕円体距離', '${rec.finalGeodesicDistanceM.toStringAsFixed(1)} m'),
                        ('重み付き水平精度', '±${rec.finalWeightedAccuracyM.toStringAsFixed(1)} m'),
                        ('所要時間（単調クロック）', '$durationMin 分'),
                        ('開始時直線距離', '${(rec.startGeodesicDistanceM / 1000).toStringAsFixed(2)} km'),
                        ('計画自転車ルート / 獲得標高', '${(rec.plannedRouteDistanceM / 1000).toStringAsFixed(2)} km / +${rec.plannedElevationGainM.toStringAsFixed(0)} m'),
                        ('実測 EKF 距離 / 獲得標高', '${(rec.actualEkfDistanceM / 1000).toStringAsFixed(2)} km / +${rec.actualElevationGainM.toStringAsFixed(0)} m'),
                        ('平均 / 最高速度', '${rec.avgSpeedKmh.toStringAsFixed(1)} / ${rec.maxSpeedKmh.toStringAsFixed(1)} km/h'),
                        ('プロファイル / 偽装スコア', '${rec.bicycleProfile} / ${(rec.spoofCheckScore * 100).toStringAsFixed(0)}%'),
                        ('GNSS ストール自動復旧', '${rec.gnssStallRecoveries} 回'),
                        ('Season Commit Root', _formatHashPreview(rec.seasonCommitRoot)),
                        ('SHA-512 連鎖ハッシュ', _formatHashPreview(rec.entrySha512)),
                      ],
                    ),
                    const SizedBox(height: 14),
                    const Text(
                      'エクスポート（完全ローカル生成・出発 500m マスク設定準拠）',
                      style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        FilledButton.icon(
                          onPressed: exporting ? null : () => runExport('zero_proof', true),
                          icon: const Icon(Icons.verified_outlined, size: 15),
                          label: const Text('ゼロ座標到達証明を共有'),
                        ),
                        OutlinedButton(
                          onPressed: exporting ? null : () => runExport('json', false),
                          child: const Text('JSON 保存'),
                        ),
                        OutlinedButton(
                          onPressed: exporting ? null : () => runExport('csv', false),
                          child: const Text('CSV 保存'),
                        ),
                        if (rec.hasGpxTrack)
                          OutlinedButton(
                            onPressed: exporting ? null : () => runExport('gpx', false),
                            child: const Text('GPX 1.1 保存'),
                          ),
                      ],
                    ),
                  ],
                );
              },
            );
          },
        );
      },
    );
    if (isJustUnlocked && mounted) {
      ctrl.dismissJustCompletedBanner();
    }
  }

  Future<void> _showOfflinePackSheet(BuildContext context) async {
    if (!mounted) return;
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetCtx) {
        return Consumer(
          builder: (ctx, ref, _) {
            final st = ref.watch(itizuControllerProvider);
            final ctrl = ref.read(itizuControllerProvider.notifier);
            final pack = st.environment.installedPack;
            final packMb = pack != null
                ? ((pack.totalBytes < 0 ? 0 : pack.totalBytes) / (1024 * 1024)).toStringAsFixed(1)
                : '0.0';
            return SafeArea(
              child: SingleChildScrollView(
                padding: const EdgeInsets.fromLTRB(18, 16, 18, 24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Text(
                      '愛知県オフライン地図・自転車経路パック',
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                    ),
                    const SizedBox(height: 8),
                    Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: DaytoolColors.surface,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: DaytoolColors.border),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            pack != null
                                ? '導入済: ${pack.packId} v${pack.packVersion} ($packMb MB)'
                                : '未導入（初回のみ署名付き愛知県パックを導入してください）',
                            style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
                          ),
                          const SizedBox(height: 4),
                          Text(
                            '帰属: ${pack?.attribution ?? '© OpenStreetMap contributors (ODbL 1.0)'}\n'
                            '検証方式: Ed25519 署名 + SHA-256 + Zip-Slip 遮断（Fail-Close）\n'
                            'スポットDB: ${st.catalog?.spots.length ?? 0} 地点（SHA-256 ピン検証済）',
                            style: const TextStyle(
                              fontSize: 11.5,
                              height: 1.45,
                              color: DaytoolColors.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 12),
                    FilledButton.icon(
                      onPressed: st.busy ? null : () => ctrl.importOfflinePack(),
                      icon: const Icon(Icons.folder_zip_outlined, size: 16),
                      label: Text(st.busy ? '検証中...' : '署名付きオフラインパック (.zip) を読込'),
                    ),
                    const SizedBox(height: 8),
                    OutlinedButton.icon(
                      onPressed: st.busy ? null : () => ctrl.triggerAgnssPrewarm(),
                      icon: const Icon(Icons.satellite_outlined, size: 16),
                      label: const Text('出発前 A-GNSS / 予測衛星軌道プリウォーム'),
                    ),
                  ],
                ),
              ),
            );
          },
        );
      },
    );
  }

  Future<void> _showSettingsSheet(BuildContext context) async {
    if (!mounted) return;
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetCtx) {
        return Consumer(
          builder: (ctx, ref, _) {
            final st = ref.watch(itizuControllerProvider);
            final ctrl = ref.read(itizuControllerProvider.notifier);
            return SafeArea(
              child: SingleChildScrollView(
                padding: const EdgeInsets.fromLTRB(18, 16, 18, 22),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Text(
                      '自転車ルート・プライバシー設定',
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                    ),
                    const SizedBox(height: 12),
                    SegmentedButton<String>(
                      segments: const [
                        ButtonSegment(
                          value: 'paved',
                          label: Text('舗装優先（既定）', maxLines: 1, overflow: TextOverflow.ellipsis),
                        ),
                        ButtonSegment(
                          value: 'gravel',
                          label: Text('グラベル許容', maxLines: 1, overflow: TextOverflow.ellipsis),
                        ),
                      ],
                      selected: {st.bicycleProfile},
                      onSelectionChanged: st.busy
                          ? null
                          : (sel) {
                              if (sel.isNotEmpty) ctrl.setBicycleProfile(sel.first);
                            },
                    ),
                    const SizedBox(height: 10),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('GPX 走行軌跡を記録（既定 OFF）', style: TextStyle(fontSize: 13)),
                      subtitle: const Text('ローカル暗号化 DB のみに保存', style: TextStyle(fontSize: 11.5)),
                      value: st.gpxRecordingEnabled,
                      onChanged: st.busy ? null : ctrl.setGpxRecordingEnabled,
                    ),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('エクスポート時の出発 500m プライバシーマスク', style: TextStyle(fontSize: 13)),
                      subtitle: const Text('自宅周辺の座標を自動トリムして出力', style: TextStyle(fontSize: 11.5)),
                      value: st.exportPrivacyTrimEnabled,
                      onChanged: st.busy ? null : ctrl.setExportPrivacyTrimEnabled,
                    ),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('画面保護（FLAG_SECURE）', style: TextStyle(fontSize: 13)),
                      subtitle: const Text('スクリーンショット・画面録画を遮断', style: TextStyle(fontSize: 11.5)),
                      value: st.flagSecureEnabled,
                      onChanged: st.busy ? null : ctrl.setFlagSecureEnabled,
                    ),
                  ],
                ),
              ),
            );
          },
        );
      },
    );
  }

  Future<void> _showGnssDiagnosticsSheet(BuildContext context) async {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetCtx) {
        return Consumer(
          builder: (ctx, ref, _) {
            final st = ref.watch(itizuControllerProvider);
            final channel = ref.read(itizuChannelProvider);
            final env = st.environment;
            final g = st.gnss;
            return DraggableScrollableSheet(
              expand: false,
              initialChildSize: 0.82,
              minChildSize: 0.45,
              maxChildSize: 0.94,
              builder: (_, scrollCtrl) {
                return ListView(
                  controller: scrollCtrl,
                  padding: const EdgeInsets.fromLTRB(18, 16, 18, 28),
                  children: [
                    const Text(
                      'GNSS RF / 衛星品質・HyperOS 3 測位持続診断',
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                    ),
                    const SizedBox(height: 12),
                    Center(
                      child: ItizuSkyplotArt(
                        satellites: g.skyplot,
                        horizonProfileDeg: st.activeSpot?.horizonProfileDeg,
                        size: 164,
                      ),
                    ),
                    const SizedBox(height: 12),
                    _TelemetryCard(
                      rows: [
                        ('通信 / 測位モード', g.isOfflineGnss ? 'OFFLINE GNSS 単体' : 'ONLINE GNSS'),
                        ('WGS84 測地線残距離', '${g.geodesicDistanceM.toStringAsFixed(1)} m（連続確定 ${g.consecutiveInsideCount}/3）'),
                        ('重み付き水平精度', '±${g.weightedAccuracyM.toStringAsFixed(1)} m（上限 50m）'),
                        ('使用衛星 / L5 / QZSS', '${g.satellitesUsed} / ${g.l5LockCount} / ${g.qzssLockCount}'),
                        ('DEM Sky-Masking NLOS 除外', '${g.nlosRejectedCount} 衛星'),
                        ('平均 Baseband C/N0', '${g.meanBasebandCn0DbHz.toStringAsFixed(1)} dB-Hz'),
                        ('アダプティブ階層 / FullTrack', '${g.adaptiveTier} / ${g.fullTrackingActive ? 'ON' : 'OFF'}'),
                        ('標高エンジン', '${g.elevationMode}（気圧計: ${env.hasBarometer ? '搭載' : '非搭載→DEM自動切替'}）'),
                        ('サーマル状態 / Headroom', 'Status ${g.thermalStatus} / ${g.thermalHeadroom.toStringAsFixed(2)} ${g.thermalThrottled ? '(測位保護縮退中)' : ''}'),
                        ('GNSS ストール自動復旧', '${g.stallRecoveries} 回'),
                        ('耐リセットハードウェア鍵', env.keystoreProtection),
                        ('バッテリー最適化除外', env.isIgnoringBatteryOptimizations ? '除外済 (OK)' : '未除外（要設定）'),
                      ],
                    ),
                    const SizedBox(height: 14),
                    const Text(
                      'HyperOS 3 / Xiaomi 省電力制限対策（画面消灯中の測位維持）',
                      style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700),
                    ),
                    const SizedBox(height: 6),
                    const Text(
                      '1. バッテリーセーバー →「制限なし」\n'
                      '2. アプリ権限 →「バックグラウンド自動起動」ON\n'
                      '3. タスク一覧で DAYTOOL を長押し → 鍵アイコンでバックグラウンドロック',
                      style: TextStyle(fontSize: 12, height: 1.5, color: DaytoolColors.inkSecondary),
                    ),
                    const SizedBox(height: 10),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        OutlinedButton(
                          onPressed: () => channel.openHyperOsSettings('hyperos_battery'),
                          child: const Text('バッテリー制限設定を開く'),
                        ),
                        OutlinedButton(
                          onPressed: () => channel.openHyperOsSettings('hyperos_autostart'),
                          child: const Text('自動起動設定を開く'),
                        ),
                        OutlinedButton(
                          onPressed: () => ref.read(itizuControllerProvider.notifier).refreshEnvironment(),
                          child: const Text('診断を再更新'),
                        ),
                      ],
                    ),
                  ],
                );
              },
            );
          },
        );
      },
    );
  }
}

class _IdleGoView extends StatelessWidget {
  const _IdleGoView({
    required this.state,
    required this.onPressGo,
    required this.onImportPack,
  });

  final ItizuState state;
  final VoidCallback onPressGo;
  final VoidCallback onImportPack;

  static const Color _goBlue = Color(0xFF1565C0);

  @override
  Widget build(BuildContext context) {
    final enabled = state.canPressGo;
    return Container(
      color: DaytoolColors.background,
      child: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.symmetric(vertical: 24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              DaytoolPressable(
                key: const ValueKey('itizu_blue_go_button'),
                enabled: enabled,
                pressedScale: 0.94,
                borderRadius: BorderRadius.circular(999),
                onTap: enabled ? onPressGo : null,
                child: AnimatedContainer(
                  duration: DaytoolMotion.standard,
                  curve: DaytoolMotion.snappy,
                  width: 148,
                  height: 148,
                  alignment: Alignment.center,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    color: enabled ? _goBlue : _goBlue.withValues(alpha: 0.28),
                    boxShadow: enabled
                        ? [
                            BoxShadow(
                              color: _goBlue.withValues(alpha: 0.22),
                              blurRadius: 28,
                              offset: const Offset(0, 10),
                            ),
                          ]
                        : null,
                  ),
                  child: state.busy
                      ? const SizedBox(
                          width: 28,
                          height: 28,
                          child: CircularProgressIndicator(
                            strokeWidth: 2.2,
                            color: DaytoolColors.background,
                          ),
                        )
                      : const Text(
                          'GO',
                          style: TextStyle(
                            fontSize: 32,
                            fontWeight: FontWeight.w700,
                            letterSpacing: 3.0,
                            color: DaytoolColors.background,
                          ),
                        ),
                ),
              ),
              if (!state.hasVerifiedOfflinePack) ...[
                const SizedBox(height: 28),
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 32),
                  child: OutlinedButton.icon(
                    key: const ValueKey('itizu_initial_pack_setup_btn'),
                    onPressed: state.busy ? null : onImportPack,
                    icon: const Icon(Icons.download_for_offline_outlined, size: 16),
                    label: const Text('初回のみ愛知県オフラインパックを導入して GO を解放'),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _LockedMapOverlay extends StatelessWidget {
  const _LockedMapOverlay({
    required this.state,
    required this.mapCanvasBuilder,
    required this.onTapGnssChip,
  });

  final ItizuState state;
  final ItizuMapCanvasBuilder? mapCanvasBuilder;
  final VoidCallback onTapGnssChip;

  @override
  Widget build(BuildContext context) {
    final lock = state.lockState!;
    final g = state.gnss;
    final targetLat = lock.targetLat!;
    final targetLon = lock.targetLon!;
    final pmtilesPath = state.environment.installedPack?.pmtilesPath;

    final mapWidget = mapCanvasBuilder != null
        ? mapCanvasBuilder!(
            context,
            targetLat: targetLat,
            targetLon: targetLon,
            routePoints: state.routePoints,
            riderDisplayLat: g.displayLat,
            riderDisplayLon: g.displayLon,
            localPmtilesPath: pmtilesPath,
            thermalPaused: g.thermalSevere,
          )
        : ItizuMapLibreCanvas(
            targetLat: targetLat,
            targetLon: targetLon,
            routePoints: state.routePoints,
            riderDisplayLat: g.displayLat,
            riderDisplayLon: g.displayLon,
            localPmtilesPath: pmtilesPath,
            thermalPaused: g.thermalSevere,
          );

    final safeDistM =
        (g.geodesicDistanceM.isFinite && g.geodesicDistanceM >= 0)
            ? g.geodesicDistanceM
            : 0.0;
    final distLabel = safeDistM >= 1000
        ? '${(safeDistM / 1000).toStringAsFixed(2)}km'
        : '${safeDistM.toStringAsFixed(0)}m';
    final accLabel =
        (g.weightedAccuracyM.isFinite && g.weightedAccuracyM >= 0 && g.weightedAccuracyM < 500)
            ? '±${g.weightedAccuracyM.toStringAsFixed(0)}m'
            : '捕捉中';
    final modeLabel = g.stallRecovering
        ? 'GNSS再同期'
        : (g.isOfflineGnss ? 'OFFLINE GNSS' : 'ONLINE GNSS');

    return Stack(
      fit: StackFit.expand,
      children: [
        mapWidget,
        // Compact destination card at bottom-left + tiny 1-line GNSS HUD chip
        Positioned(
          left: 12,
          right: 12,
          bottom: 14,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              // Extreme minimalist 1-line GNSS quality chip (Q37:A)
              DaytoolPressable(
                key: const ValueKey('itizu_gnss_chip'),
                onTap: onTapGnssChip,
                borderRadius: BorderRadius.circular(18),
                child: Container(
                  padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
                  decoration: BoxDecoration(
                    color: DaytoolColors.background.withValues(alpha: 0.94),
                    borderRadius: BorderRadius.circular(18),
                    border: Border.all(
                      color: g.thermalThrottled ? DaytoolColors.warning : DaytoolColors.borderStrong,
                      width: 0.8,
                    ),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(
                        g.isOfflineGnss ? Icons.satellite_alt_rounded : Icons.gps_fixed_rounded,
                        size: 13,
                        color: const Color(0xFF1565C0),
                      ),
                      const SizedBox(width: 6),
                      Flexible(
                        child: Text(
                          '$modeLabel · $accLabel · $distLabel',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: DaytoolTheme.monoNumeric.copyWith(
                            fontSize: 11,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 8),
              // Fixed destination info pill (NO cancel / NO reroll buttons!)
              Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
                decoration: BoxDecoration(
                  color: DaytoolColors.background.withValues(alpha: 0.95),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: DaytoolColors.border, width: 0.8),
                ),
                child: Row(
                  children: [
                    const Icon(Icons.lock_rounded, size: 15, color: Color(0xFF1565C0)),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            lock.spotName ?? '愛知の田舎',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w700),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            '${lock.municipality ?? '愛知県'} · 半径300m到達で解放 (${g.consecutiveInsideCount}/3) · © OSM',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: DaytoolTheme.monoNumeric.copyWith(
                              fontSize: 10.5,
                              color: DaytoolColors.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _TamperHaltView extends StatelessWidget {
  const _TamperHaltView({
    required this.reason,
    required this.onBackToHub,
  });

  final String reason;
  final VoidCallback onBackToHub;

  @override
  Widget build(BuildContext context) {
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(Icons.gpp_bad_outlined, size: 44, color: DaytoolColors.danger),
            const SizedBox(height: 12),
            const Text(
              '整合性異常によりフェイルクローズ停止中',
              style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 8),
            Text(
              'Country Itizu の二重アンカーまたは単調クロック検証で改ざん・不整合を検知しました ($reason)。'
              '不正リセット防止のため抽選およびロック解除はブロックされ、Secua Z2 L22 へ刻印されました。',
              style: const TextStyle(fontSize: 12.5, height: 1.5, color: DaytoolColors.inkSecondary),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 16),
            OutlinedButton(
              onPressed: onBackToHub,
              child: const Text('DAYTOOL ハブへ戻る'),
            ),
          ],
        ),
      ),
    );
  }
}

class _MinimalCornerIconButton extends StatelessWidget {
  const _MinimalCornerIconButton({
    super.key,
    required this.icon,
    required this.tooltip,
    required this.onTap,
  });

  final IconData icon;
  final String tooltip;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: DaytoolColors.background.withValues(alpha: 0.86),
      shape: const CircleBorder(
        side: BorderSide(color: DaytoolColors.border, width: 0.75),
      ),
      child: IconButton(
        tooltip: tooltip,
        icon: Icon(icon, size: 19, color: DaytoolColors.inkSecondary),
        visualDensity: VisualDensity.compact,
        onPressed: onTap,
      ),
    );
  }
}

class _MenuTile extends StatelessWidget {
  const _MenuTile({
    super.key,
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.onTap,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return ListTile(
      contentPadding: const EdgeInsets.symmetric(horizontal: 4, vertical: 2),
      leading: Icon(icon, size: 20, color: DaytoolColors.ink),
      title: Text(title, style: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600)),
      subtitle: Text(
        subtitle,
        maxLines: 2,
        overflow: TextOverflow.ellipsis,
        style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary),
      ),
      trailing: const Icon(Icons.chevron_right_rounded, size: 18, color: DaytoolColors.inkMuted),
      onTap: onTap,
    );
  }
}

class _TelemetryCard extends StatelessWidget {
  const _TelemetryCard({required this.rows});

  final List<(String, String)> rows;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: DaytoolColors.border, width: 0.75),
      ),
      child: Column(
        children: [
          for (var i = 0; i < rows.length; i++) ...[
            if (i > 0) const Divider(height: 12),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(
                  flex: 5,
                  child: Text(
                    rows[i].$1,
                    style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  flex: 6,
                  child: Text(
                    rows[i].$2,
                    textAlign: TextAlign.right,
                    style: DaytoolTheme.monoNumeric.copyWith(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

class _RadialRevealClipper extends CustomClipper<Path> {
  const _RadialRevealClipper(this.progress);

  final double progress;

  @override
  Path getClip(Size size) {
    final w = size.width.isFinite && size.width > 0 ? size.width : 0.0;
    final h = size.height.isFinite && size.height > 0 ? size.height : 0.0;
    final center = Offset(w / 2, h / 2);
    final maxR = math.sqrt(w * w + h * h) * 0.6;
    final p = progress.isFinite ? progress.clamp(0.0, 1.0) : 0.0;
    final startR = math.min(74.0, maxR);
    final r = startR + (maxR - startR) * p;
    return Path()..addOval(Rect.fromCircle(center: center, radius: r));
  }

  @override
  bool shouldReclip(covariant _RadialRevealClipper oldClipper) =>
      oldClipper.progress != progress;
}
