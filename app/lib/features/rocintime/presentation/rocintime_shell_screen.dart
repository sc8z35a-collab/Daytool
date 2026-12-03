import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/theme/daytool_theme.dart';
import '../../pass/presentation/widgets/pass_secure_keypad.dart';
import '../../pass/presentation/widgets/pass_ui.dart';
import '../../pass/state/pass_secure_buffer.dart';
import '../data/rocintime_models.dart';
import '../state/rocintime_controller.dart';

/// Main entry screen for **Rocin'Time（ロックタイム）v1.0**.
///
/// Strictly 10-year fixed digital time capsule UI reusing DAYTOOL's minimalist
/// design language and Bucket PASS's zero-IME `PassSecureKeypad` / `PassSecureBuffer`.
class RocinTimeShellScreen extends ConsumerStatefulWidget {
  const RocinTimeShellScreen({super.key});

  static const routeName = '/rocintime';

  @override
  ConsumerState<RocinTimeShellScreen> createState() => _RocinTimeShellScreenState();
}

class _RocinTimeShellScreenState extends ConsumerState<RocinTimeShellScreen> {
  final TextEditingController _inlineTextCtrl = TextEditingController();
  final TextEditingController _inlineNameCtrl = TextEditingController(text: 'letter_2036.txt');
  final TextEditingController _customRelayCtrl = TextEditingController();
  final TextEditingController _sigHexCtrl = TextEditingController();
  final List<TextEditingController> _quizCtrls = List.generate(3, (_) => TextEditingController());
  final List<TextEditingController> _recoveryLineCtrls =
      List.generate(4, (_) => TextEditingController());

  final PassSecureBuffer _sealPwBuf1 = PassSecureBuffer(capacity: 256);
  final PassSecureBuffer _sealPwBuf2 = PassSecureBuffer(capacity: 256);
  final PassSecureBuffer _unlockPwBuf = PassSecureBuffer(capacity: 256);
  bool _sealPwConfirmMode = false;
  bool _unlockUseRecovery = false;
  bool _submittingQuiz = false;
  bool _sealing = false;
  bool _unlocking = false;

  @override
  void dispose() {
    _inlineTextCtrl.clear();
    _inlineTextCtrl.dispose();
    _inlineNameCtrl.dispose();
    _customRelayCtrl.dispose();
    _sigHexCtrl.dispose();
    for (final c in _quizCtrls) {
      c.clear();
      c.dispose();
    }
    for (final c in _recoveryLineCtrls) {
      c.clear();
      c.dispose();
    }
    _sealPwBuf1.dispose();
    _sealPwBuf2.dispose();
    _unlockPwBuf.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final st = ref.watch(rocinTimeControllerProvider);
    final ctrl = ref.read(rocinTimeControllerProvider.notifier);

    ref.listen<String>(
      rocinTimeControllerProvider.select((s) => s.unlockSigHex),
      (_, next) {
        if (_sigHexCtrl.text != next) {
          _sigHexCtrl.text = next;
        }
      },
    );

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        title: const Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.hourglass_top_rounded, size: 18),
            SizedBox(width: 8),
            Flexible(
              child: Text(
                "Rocin'Time",
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700, letterSpacing: 0.8),
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: '環境・Secua Z1 再確認',
            icon: const Icon(Icons.refresh_rounded, size: 19),
            onPressed: st.busy ? null : ctrl.refreshEnvironment,
          ),
          const SizedBox(width: 4),
        ],
      ),
      body: SafeArea(
        child: Column(
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 10, 16, 8),
              child: _EnvironmentGateBanner(env: st.env, loading: st.loadingEnv),
            ),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16),
              child: SegmentedButton<RocinTimeTab>(
                key: const ValueKey('rocintime_tab_selector'),
                segments: const [
                  ButtonSegment(
                    value: RocinTimeTab.seal,
                    icon: Icon(Icons.lock_clock_outlined, size: 16),
                    label: Text('10年封印', maxLines: 1, overflow: TextOverflow.ellipsis),
                  ),
                  ButtonSegment(
                    value: RocinTimeTab.health,
                    icon: Icon(Icons.health_and_safety_outlined, size: 16),
                    label: Text('検査・修復', maxLines: 1, overflow: TextOverflow.ellipsis),
                  ),
                  ButtonSegment(
                    value: RocinTimeTab.unlock,
                    icon: Icon(Icons.lock_open_rounded, size: 16),
                    label: Text('解錠・救出', maxLines: 1, overflow: TextOverflow.ellipsis),
                  ),
                ],
                selected: {st.tab},
                onSelectionChanged: (st.busy || _sealing || _unlocking)
                    ? null
                    : (sel) => ctrl.setTab(sel.first),
              ),
            ),
            if (st.busy)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 10, 16, 0),
                child: _BusyProgressCard(
                  label: st.busyLabel,
                  progress: st.progress,
                  onCancel: ctrl.cancelCurrent,
                ),
              ),
            if (st.error != null)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 10, 16, 0),
                child: PassBanner(
                  icon: Icons.error_outline_rounded,
                  text: st.error!,
                  color: DaytoolColors.danger,
                ),
              ),
            if (st.notice != null)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 10, 16, 0),
                child: PassBanner(
                  icon: Icons.check_circle_outline_rounded,
                  text: st.notice!,
                  color: DaytoolColors.ink,
                ),
              ),
            const SizedBox(height: 8),
            Expanded(
              child: SingleChildScrollView(
                padding: const EdgeInsets.fromLTRB(16, 4, 16, 28),
                child: switch (st.tab) {
                  RocinTimeTab.seal => _buildSealTab(context, st, ctrl),
                  RocinTimeTab.health => _buildHealthTab(context, st, ctrl),
                  RocinTimeTab.unlock => _buildUnlockTab(context, st, ctrl),
                },
              ),
            ),
          ],
        ),
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // TAB 1: 10-YEAR FIXED SEAL WIZARD
  // ---------------------------------------------------------------------------
  Widget _buildSealTab(
    BuildContext context,
    RocinTimeState st,
    RocinTimeController ctrl,
  ) {
    final envOk = st.env?.secuaZ1Allowed ?? false;
    final res = st.sealResult;
    final hasValidQuizIndices = st.quizIndices.length >= 3 &&
        st.quizIndices.take(3).every((idx) => idx >= 0 && idx < 16);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _SectionCard(
          title: '固定ポリシー（変更不可）',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                '• 封印期間: 10年固定（105,192,000 drand quicknet ラウンド／短縮不可）\n'
                '• コンテナ: Store専用 ZIP64 + 100% RS-FEC + 4-Stripe インターリーブ\n'
                '• 容量上限: JPEG・動画 <= 3.0倍 / テキスト <= 30.0倍\n'
                '• クラウド同期なし（完全ローカル完結・外部通信は公開鍵ビーコンのみ）',
                style: TextStyle(fontSize: 12, height: 1.55, color: DaytoolColors.inkSecondary),
              ),
              const SizedBox(height: 10),
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                dense: true,
                title: const Text(
                  'EXIF / GPS / MP4メタデータを無劣化除去（推奨）',
                  style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
                ),
                value: st.sanitizeMedia,
                onChanged: (st.busy || _sealing) ? null : ctrl.setSanitizeMedia,
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),

        // Step 1: Quorum round verification
        _SectionCard(
          title: '1. 現在ラウンド検証（独立2系統以上）',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _customRelayCtrl,
                decoration: const InputDecoration(
                  isDense: true,
                  labelText: 'カスタム https:// drand リレー（任意）',
                  hintText: '空欄で League of Entropy 公式リレーを使用',
                ),
              ),
              const SizedBox(height: 10),
              FilledButton.icon(
                key: const ValueKey('rocintime_fetch_quorum_btn'),
                onPressed: (!envOk || st.busy || _sealing)
                    ? null
                    : () => ctrl.fetchQuorum(customRelay: _customRelayCtrl.text),
                icon: const Icon(Icons.verified_outlined, size: 17),
                label: const Text('現在ラウンドを暗号検証して取得'),
              ),
              if (st.quorum != null) ...[
                const SizedBox(height: 10),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: DaytoolColors.background,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: DaytoolColors.border, width: 0.75),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '現在ラウンド: #${st.quorum!.currentRound}',
                        style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        '10年後解錠ラウンド: #${st.quorum!.unlockRound}',
                        style: DaytoolTheme.monoNumeric.copyWith(
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        '解錠予定日時: ${formatUtcTimestamp(st.quorum!.unlockUtcUnix)}',
                        style: const TextStyle(fontSize: 12, color: DaytoolColors.inkSecondary),
                      ),
                    ],
                  ),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 12),

        // Step 2: Content selection (In-memory UTF-8 text + SAF media with 2036 compat score)
        _SectionCard(
          title: '2. 封印するテキスト・JPEG・動画',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                key: const ValueKey('rocintime_inline_text_name'),
                controller: _inlineNameCtrl,
                decoration: const InputDecoration(
                  isDense: true,
                  labelText: '直接入力テキストの保存ファイル名',
                ),
              ),
              const SizedBox(height: 8),
              TextField(
                key: const ValueKey('rocintime_inline_text_field'),
                controller: _inlineTextCtrl,
                minLines: 3,
                maxLines: 6,
                enableSuggestions: false,
                autocorrect: false,
                decoration: const InputDecoration(
                  labelText: '2036年へのメッセージ（アプリ内メモリ直入力・一時ファイル非保存）',
                  hintText: 'テキストのみ、またはJPEG/動画と同時封印が可能',
                ),
              ),
              const SizedBox(height: 10),
              OutlinedButton.icon(
                key: const ValueKey('rocintime_pick_media_btn'),
                onPressed: (st.busy || _sealing) ? null : ctrl.pickMediaForSeal,
                icon: const Icon(Icons.add_photo_alternate_outlined, size: 17),
                label: const Text('JPEG / 動画 / テキストファイルを追加（SAF）'),
              ),
              if (st.pickedMedia.isNotEmpty) ...[
                const SizedBox(height: 10),
                for (var i = 0; i < st.pickedMedia.length; i++)
                  _PickedMediaTile(
                    file: st.pickedMedia[i],
                    onRemove: (st.busy || _sealing) ? null : () => ctrl.removePickedMedia(i),
                  ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 12),

        // Step 3: Protection Mode (2FA Zero-Oracle default vs Timelock-Only opt-in)
        _SectionCard(
          title: '3. 保護モード（耐量子2要素が標準）',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SwitchListTile.adaptive(
                key: const ValueKey('rocintime_timelock_only_switch'),
                contentPadding: EdgeInsets.zero,
                title: Text(
                  st.timelockOnly
                      ? 'タイムロック単独モード（オプトイン）'
                      : '2要素保護（drand + パスフレーズ／耐量子・推奨）',
                  style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                ),
                subtitle: Text(
                  st.timelockOnly
                      ? '注意: パスフレーズ無し。10年後はZIPを持つ誰でも解錠可能であり耐量子保護も無効です。'
                      : 'Argon2id 512 MiB + ゼロオラクル設計 + 256-bit紙リカバリーシートを発行します。',
                  style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary),
                ),
                value: st.timelockOnly,
                onChanged: (st.busy || _sealing)
                    ? null
                    : (v) {
                        if (v) {
                          _sealPwBuf1.clear();
                          _sealPwBuf2.clear();
                          setState(() => _sealPwConfirmMode = false);
                        }
                        ctrl.setTimelockOnly(v);
                      },
              ),
              if (st.timelockOnly) ...[
                CheckboxListTile(
                  key: const ValueKey('rocintime_timelock_consent_cb'),
                  contentPadding: EdgeInsets.zero,
                  controlAffinity: ListTileControlAffinity.leading,
                  value: st.ackTimelockOnlyRisk,
                  onChanged: (st.busy || _sealing)
                      ? null
                      : (v) => ctrl.setAckTimelockOnlyRisk(v ?? false),
                  title: const Text(
                    '量子計算機による早期解読リスクおよび10年後の第三者公開解錠リスクを理解して同意します',
                    style: TextStyle(fontSize: 12, color: DaytoolColors.warning),
                  ),
                ),
              ] else ...[
                const SizedBox(height: 6),
                ListenableBuilder(
                  listenable: Listenable.merge([_sealPwBuf1, _sealPwBuf2]),
                  builder: (context, _) {
                    final matched = _sealPwBuf1.isNotEmpty && _sealPwBuf1.sameAs(_sealPwBuf2);
                    return Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Row(
                          children: [
                            Expanded(
                              child: Text(
                                _sealPwConfirmMode
                                    ? '確認入力（${_sealPwBuf2.charLength}文字）'
                                    : 'パスフレーズ入力（${_sealPwBuf1.charLength}文字 / システムIME不使用）',
                                style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                              ),
                            ),
                            TextButton(
                              onPressed: (st.busy || _sealing)
                                  ? null
                                  : () {
                                      setState(() => _sealPwConfirmMode = !_sealPwConfirmMode);
                                    },
                              child: Text(_sealPwConfirmMode ? '1回目に戻る' : '2回目確認へ'),
                            ),
                          ],
                        ),
                        if (_sealPwBuf2.isNotEmpty)
                          Padding(
                            padding: const EdgeInsets.only(bottom: 6),
                            child: Text(
                              matched ? '一致しました' : '1回目と一致しません',
                              style: TextStyle(
                                fontSize: 11.5,
                                color: matched ? DaytoolColors.ink : DaytoolColors.danger,
                              ),
                            ),
                          ),
                        PassSecureKeypad(
                          key: const ValueKey('rocintime_seal_keypad'),
                          buffer: _sealPwConfirmMode ? _sealPwBuf2 : _sealPwBuf1,
                          maxChars: 64,
                          allowSpace: true,
                          submitLabel: _sealPwConfirmMode ? '確認完了' : '確認へ',
                          onSubmit: () {
                            if (!_sealPwConfirmMode && !st.busy && !_sealing) {
                              setState(() => _sealPwConfirmMode = true);
                            }
                          },
                        ),
                      ],
                    );
                  },
                ),
              ],
              const SizedBox(height: 14),
              FilledButton.icon(
                key: const ValueKey('rocintime_execute_seal_btn'),
                onPressed: (!envOk || st.busy || _sealing || st.quorum == null)
                    ? null
                    : () => _handleSealSubmit(ctrl),
                icon: const Icon(Icons.lock_rounded, size: 17),
                label: const Text('10年固定カプセルを封印して書き出す'),
              ),
            ],
          ),
        ),

        // Step 4: Post-seal recovery sheet + mandatory 3-block dry-run quiz + approved delete
        if (res != null) ...[
          const SizedBox(height: 14),
          _SectionCard(
            title: '4. 封印結果 & リカバリーシート確認',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  '保存先: ${res.savedRelativePath}\n'
                  'ZIP容量: ${formatBytesHuman(res.outputZipBytes)} (${res.geometryTier})\n'
                  'Superblock健全性: ${res.healthySuperblocks} / 3 (リードバック検証済)\n'
                  '2036単体WASM同梱: ${res.embeddedWasm ? "あり (検証済 decryptor.wasm)" : "自動スキップ (容量予算優先)"}\n'
                  '解錠予定: ${formatUtcTimestamp(res.unlockUtcUnix)} (#${res.unlockRound})',
                  style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5, height: 1.5),
                ),
                if (res.recoverySheet != null && !st.quizConfirmed) ...[
                  const SizedBox(height: 12),
                  const PassBanner(
                    icon: Icons.warning_amber_rounded,
                    text: '以下の4行リカバリーシートを必ず紙に控え、下の3ブロック確認テストを完了してください。確認後、画面とメモリから即座に消去されます。',
                    color: DaytoolColors.warning,
                  ),
                  const SizedBox(height: 8),
                  Container(
                    key: const ValueKey('rocintime_recovery_sheet_box'),
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: DaytoolColors.background,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: DaytoolColors.ink, width: 1),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        for (var i = 0; i < res.recoverySheet!.length; i++)
                          Padding(
                            padding: const EdgeInsets.symmetric(vertical: 2),
                            child: Text(
                              'L${i + 1}: ${res.recoverySheet![i]}',
                              style: DaytoolTheme.monoNumeric.copyWith(
                                fontSize: 13,
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                          ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 10),
                  const Text(
                    '紙控えチェック（指定された3箇所の4文字ブロックを入力）',
                    style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 8),
                  if (hasValidQuizIndices) ...[
                    Row(
                      children: [
                        for (var i = 0; i < 3; i++)
                          Expanded(
                            child: Padding(
                              padding: EdgeInsets.only(right: i < 2 ? 8 : 0),
                              child: TextField(
                                key: ValueKey('rocintime_quiz_input_$i'),
                                controller: _quizCtrls[i],
                                enabled: !_submittingQuiz && !st.busy,
                                textCapitalization: TextCapitalization.characters,
                                maxLength: 4,
                                decoration: InputDecoration(
                                  isDense: true,
                                  counterText: '',
                                  labelText: 'Block #${st.quizIndices[i] + 1}',
                                ),
                              ),
                            ),
                          ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    FilledButton(
                      key: const ValueKey('rocintime_quiz_verify_btn'),
                      onPressed: (_submittingQuiz || st.busy)
                          ? null
                          : () async {
                              setState(() => _submittingQuiz = true);
                              try {
                                final ok = await ctrl.submitRecoveryQuiz(
                                  _quizCtrls.map((c) => c.text).toList(growable: false),
                                );
                                if (ok && mounted) {
                                  for (final c in _quizCtrls) {
                                    c.clear();
                                  }
                                }
                              } finally {
                                if (mounted) {
                                  setState(() => _submittingQuiz = false);
                                }
                              }
                            },
                      child: const Text('3ブロック確認テストを完了してシートを消去'),
                    ),
                  ],
                ],
                if (st.quizConfirmed && res.sourceMediaUris.isNotEmpty) ...[
                  const SizedBox(height: 12),
                  OutlinedButton.icon(
                    key: const ValueKey('rocintime_delete_originals_btn'),
                    onPressed: (st.originalsDeleted || st.busy) ? null : ctrl.requestDeleteOriginals,
                    icon: const Icon(Icons.delete_outline_rounded, size: 17),
                    label: Text(
                      st.originalsDeleted
                          ? '元メディア削除済'
                          : '元メディアをシステム承認ダイアログで削除（MediaStore）',
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ],
    );
  }

  Future<void> _handleSealSubmit(RocinTimeController ctrl) async {
    if (_sealing) return;
    final latest = ref.read(rocinTimeControllerProvider);
    if (latest.busy) return;
    setState(() => _sealing = true);
    Uint8List? pw;
    try {
      if (!latest.timelockOnly) {
        if (_sealPwBuf1.isEmpty) {
          ScaffoldMessenger.maybeOf(context)?.showSnackBar(
            const SnackBar(content: Text('パスフレーズを入力してください')),
          );
          return;
        }
        if (!_sealPwBuf1.sameAs(_sealPwBuf2)) {
          ScaffoldMessenger.maybeOf(context)?.showSnackBar(
            const SnackBar(content: Text('確認用パスフレーズが一致しません')),
          );
          return;
        }
        pw = _sealPwBuf1.takeCopy();
      }
      final ok = await ctrl.sealCapsule(
        inlineText: _inlineTextCtrl.text,
        inlineTextName: _inlineNameCtrl.text.trim().isEmpty
            ? 'letter_2036.txt'
            : _inlineNameCtrl.text.trim(),
        passphrase: pw,
      );
      if (ok && mounted) {
        _sealPwBuf1.clear();
        _sealPwBuf2.clear();
        _inlineTextCtrl.clear();
        setState(() => _sealPwConfirmMode = false);
      }
    } finally {
      pw?.fillRange(0, pw.length, 0);
      if (mounted) {
        setState(() => _sealing = false);
      }
    }
  }

  // ---------------------------------------------------------------------------
  // TAB 2: PARALLEL BIT-ROT HEALTH GAUGE & NON-DECRYPTING SCRUB/REPAIR
  // ---------------------------------------------------------------------------
  Widget _buildHealthTab(
    BuildContext context,
    RocinTimeState st,
    RocinTimeController ctrl,
  ) {
    final envOk = st.env?.secuaZ1Allowed ?? false;
    final h = st.healthSummary;
    final scrub = st.scrubResult;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _SectionCard(
          title: '並列ビット腐敗ヘルス検査 & 非復号スクラブ修復',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Text(
                '解錠日（2036年）の前でも、パスフレーズや drand 署名なしで全シャードの SHA-256 破損率を検査し、劣化シャードを RS-FEC で新品同様へ再生成できます。複数コピー同時選択で統合修復も可能です。',
                style: TextStyle(fontSize: 12, height: 1.5, color: DaytoolColors.inkSecondary),
              ),
              const SizedBox(height: 12),
              FilledButton.icon(
                key: const ValueKey('rocintime_pick_health_btn'),
                onPressed: (!envOk || st.busy) ? null : ctrl.pickCapsulesForHealth,
                icon: const Icon(Icons.folder_open_rounded, size: 17),
                label: const Text('検査・修復するカプセル ZIP を選択（複数コピー可）'),
              ),
              if (st.healthFiles.isNotEmpty) ...[
                const SizedBox(height: 8),
                Text(
                  '選択済: ${st.healthFiles.map((e) => e.name).join(", ")}',
                  style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary),
                ),
              ],
            ],
          ),
        ),
        if (h != null) ...[
          const SizedBox(height: 12),
          _HealthGaugeCard(summary: h),
          const SizedBox(height: 12),
          FilledButton.icon(
            key: const ValueKey('rocintime_scrub_repair_btn'),
            onPressed: (!envOk || st.busy) ? null : ctrl.scrubRepairSelected,
            icon: const Icon(Icons.healing_rounded, size: 17),
            label: Text(
              st.healthFiles.length > 1
                  ? '${st.healthFiles.length}コピーを統合して非復号修復 ZIP を書き出す'
                  : '非復号 RS-FEC スクラブ修復を実行して書き出す',
            ),
          ),
        ],
        if (scrub != null) ...[
          const SizedBox(height: 12),
          _SectionCard(
            title: 'スクラブ修復完了',
            child: Text(
              '保存先: ${scrub.savedRelativePath}\n'
              '修復シャード数: ${scrub.repairedShards}\n'
              'ZIPバイパス・カービング使用: ${scrub.usedCarving ? "はい" : "いいえ"}\n'
              '修復後健全性: ${(scrub.healthRatio.isFinite ? (scrub.healthRatio * 100).clamp(0.0, 100.0) : 0.0).toStringAsFixed(1)}% (Superblock ${scrub.healthySuperblocks}/3)',
              style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5, height: 1.5),
            ),
          ),
        ],
      ],
    );
  }

  // ---------------------------------------------------------------------------
  // TAB 3: UNLOCK & MULTI-COPY MERGE RESCUE
  // ---------------------------------------------------------------------------
  Widget _buildUnlockTab(
    BuildContext context,
    RocinTimeState st,
    RocinTimeController ctrl,
  ) {
    final envOk = st.env?.secuaZ1Allowed ?? false;
    final h = st.unlockSummary;
    final res = st.unlockResult;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _SectionCard(
          title: '1. カプセル選択（1ファイルまたは複数破損コピー統合救出）',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              OutlinedButton.icon(
                key: const ValueKey('rocintime_pick_unlock_btn'),
                onPressed: (!envOk || st.busy || _unlocking) ? null : ctrl.pickCapsulesForUnlock,
                icon: const Icon(Icons.unarchive_outlined, size: 17),
                label: const Text('解錠する ZIP を選択（複数コピー同時選択でマージ救出）'),
              ),
              if (h != null) ...[
                const SizedBox(height: 10),
                Text(
                  '選択数: ${st.unlockFiles.length} ファイル\n'
                  '保護モード: ${h.isTwoFactor ? "2要素保護 (drand + パスフレーズ/シート)" : "タイムロック単独"}\n'
                  '必要ラウンド: #${h.unlockRound} (${formatUtcTimestamp(h.unlockUtcUnix)})\n'
                  'ZIPバイパス・カービング: ${h.usedCarving ? "発動（ZIPヘッダ破損を自動迂回）" : "不要"}',
                  style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5, height: 1.5),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 12),

        _SectionCard(
          title: '2. drand quicknet 48B 署名（自動取得またはオフライン手動入力）',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              OutlinedButton.icon(
                key: const ValueKey('rocintime_fetch_sig_btn'),
                onPressed: (!envOk || st.busy || _unlocking || h == null)
                    ? null
                    : () => ctrl.fetchSignatureForUnlock(customRelay: _customRelayCtrl.text),
                icon: const Icon(Icons.cloud_download_outlined, size: 17),
                label: const Text('対象ラウンドの公開鍵ビーコン署名を自動取得'),
              ),
              const SizedBox(height: 8),
              TextField(
                key: const ValueKey('rocintime_sig_hex_field'),
                controller: _sigHexCtrl,
                enabled: !st.busy && !_unlocking,
                onChanged: ctrl.setUnlockSigHex,
                maxLines: 2,
                style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11),
                decoration: const InputDecoration(
                  isDense: true,
                  labelText: '48バイト G1 署名（96桁HEX・オフライン直接貼付対応）',
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),

        if (h == null || h.isTwoFactor)
          _SectionCard(
            title: '3. ユーザー秘密（パスフレーズまたは4行リカバリーシート）',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SwitchListTile.adaptive(
                  contentPadding: EdgeInsets.zero,
                  dense: true,
                  title: Text(
                    _unlockUseRecovery ? '4行紙リカバリーシートで解錠' : 'パスフレーズで解錠（IME不使用）',
                    style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
                  ),
                  value: _unlockUseRecovery,
                  onChanged: (st.busy || _unlocking)
                      ? null
                      : (v) {
                          if (v) {
                            _unlockPwBuf.clear();
                          } else {
                            for (final c in _recoveryLineCtrls) {
                              c.clear();
                            }
                          }
                          setState(() => _unlockUseRecovery = v);
                        },
                ),
                if (_unlockUseRecovery) ...[
                  for (var i = 0; i < 4; i++)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: TextField(
                        key: ValueKey('rocintime_unlock_rc_$i'),
                        controller: _recoveryLineCtrls[i],
                        enabled: !st.busy && !_unlocking,
                        textCapitalization: TextCapitalization.characters,
                        style: DaytoolTheme.monoNumeric.copyWith(fontSize: 12),
                        decoration: InputDecoration(
                          isDense: true,
                          labelText: 'Line ${i + 1} (XXXX-XXXX-XXXX-XXXX)',
                        ),
                      ),
                    ),
                ] else ...[
                  ListenableBuilder(
                    listenable: _unlockPwBuf,
                    builder: (context, _) => Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Text(
                          '入力済: ${_unlockPwBuf.charLength} 文字',
                          style: const TextStyle(fontSize: 11.5, color: DaytoolColors.inkSecondary),
                        ),
                        const SizedBox(height: 6),
                        PassSecureKeypad(
                          buffer: _unlockPwBuf,
                          maxChars: 64,
                          allowSpace: true,
                          submitLabel: '入力済',
                          onSubmit: () {},
                        ),
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),

        const SizedBox(height: 12),
        FilledButton.icon(
          key: const ValueKey('rocintime_execute_unlock_btn'),
          onPressed: (!envOk || st.busy || _unlocking || st.unlockFiles.isEmpty)
              ? null
              : () => _handleUnlockSubmit(ctrl),
          icon: const Icon(Icons.lock_open_rounded, size: 17),
          label: const Text('検証してタイムカプセルを解錠・復元する'),
        ),

        if (res != null) ...[
          const SizedBox(height: 12),
          _SectionCard(
            title: '解錠・復元完了',
            child: Text(
              '復元ファイル: ${res.extractedFiles.join(", ")}\n'
              '保存先:\n${res.exportedRelativePaths.map((p) => "  • $p").join("\n")}\n'
              'RS-FEC 修復シャード数: ${res.repairedShards}\n'
              'カービング発動: ${res.usedCarving ? "はい" : "いいえ"}',
              style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5, height: 1.5),
            ),
          ),
        ],
      ],
    );
  }

  Future<void> _handleUnlockSubmit(RocinTimeController ctrl) async {
    if (_unlocking) return;
    final latest = ref.read(rocinTimeControllerProvider);
    if (latest.busy || latest.unlockFiles.isEmpty) return;
    final h = latest.unlockSummary;
    setState(() => _unlocking = true);
    Uint8List? pw;
    List<String>? lines;
    try {
      if (h == null || h.isTwoFactor) {
        if (_unlockUseRecovery) {
          lines = _recoveryLineCtrls
              .map((c) => c.text.trim())
              .toList(growable: false);
        } else {
          pw = _unlockPwBuf.takeCopy();
        }
      }
      final ok = await ctrl.unlockSelected(passphrase: pw, recoveryLines: lines);
      if (ok && mounted) {
        _unlockPwBuf.clear();
        for (final c in _recoveryLineCtrls) {
          c.clear();
        }
      }
    } finally {
      pw?.fillRange(0, pw.length, 0);
      if (mounted) {
        setState(() => _unlocking = false);
      }
    }
  }
}

class _EnvironmentGateBanner extends StatelessWidget {
  const _EnvironmentGateBanner({required this.env, required this.loading});

  final RocinTimeEnvironment? env;
  final bool loading;

  @override
  Widget build(BuildContext context) {
    if (loading) {
      return const PassBanner(
        icon: Icons.security_rounded,
        text: 'Android 16+ / 64-bit / Secua Z1 実行環境を確認中...',
      );
    }
    final e = env;
    if (e == null) {
      return const PassBanner(
        icon: Icons.warning_amber_rounded,
        text: '実行環境情報を取得できませんでした',
        color: DaytoolColors.warning,
      );
    }
    if (!e.secuaZ1Allowed) {
      return PassBanner(
        key: const ValueKey('rocintime_gate_blocked_banner'),
        icon: Icons.gpp_bad_outlined,
        text: '保護ゲートにより制限中: ${e.reasons.join(" / ")}',
        color: DaytoolColors.danger,
      );
    }
    return PassBanner(
      key: const ValueKey('rocintime_gate_ok_banner'),
      icon: Icons.verified_user_outlined,
      text:
          'API ${e.apiLevel} / 64-bit / Secua Z1 OK • 空き ${formatBytesHuman(e.freeSpaceBytes)} • 温度: ${e.thermalStatus}',
      color: DaytoolColors.ink,
    );
  }
}

class _BusyProgressCard extends StatelessWidget {
  const _BusyProgressCard({
    required this.label,
    required this.progress,
    required this.onCancel,
  });

  final String label;
  final RocinTimeProgressEvent? progress;
  final VoidCallback onCancel;

  @override
  Widget build(BuildContext context) {
    final pct = (progress?.percent ?? 0).clamp(0, 100);
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: DaytoolColors.border, width: 0.75),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              const SizedBox(
                width: 14,
                height: 14,
                child: CircularProgressIndicator(strokeWidth: 1.8, color: DaytoolColors.ink),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  label,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                ),
              ),
              TextButton(
                onPressed: onCancel,
                child: const Text('中止'),
              ),
            ],
          ),
          const SizedBox(height: 6),
          LinearProgressIndicator(
            value: (progress != null && progress!.total > 0)
                ? (pct / 100.0).clamp(0.0, 1.0)
                : null,
            color: DaytoolColors.ink,
            backgroundColor: DaytoolColors.border,
          ),
          if (progress != null && progress!.total > 0)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                'Super-Stripe ${progress!.done}/${progress!.total} ($pct%) • 熱状態: ${progress!.thermalStatus}',
                style: DaytoolTheme.monoNumeric.copyWith(fontSize: 10.5, color: DaytoolColors.inkMuted),
              ),
            ),
        ],
      ),
    );
  }
}

class _HealthGaugeCard extends StatelessWidget {
  const _HealthGaugeCard({required this.summary});

  final RocinTimeHealthSummary summary;

  @override
  Widget build(BuildContext context) {
    final pct = (summary.healthRatio * 100).clamp(0.0, 100.0);
    final statusColor = !summary.recoverable
        ? DaytoolColors.danger
        : summary.needsRepair
            ? DaytoolColors.warning
            : DaytoolColors.ink;

    return _SectionCard(
      key: const ValueKey('rocintime_health_gauge_card'),
      title: '並列ビット腐敗ヘルスゲージ',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Expanded(
                child: Text(
                  summary.recoverable
                      ? (summary.needsRepair ? '要スクラブ修復（復元可能）' : '100% 健全')
                      : '単体復元不可（別コピー統合救出が必要）',
                  style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700, color: statusColor),
                ),
              ),
              const SizedBox(width: 8),
              Text(
                '${pct.toStringAsFixed(1)}%',
                style: DaytoolTheme.monoNumeric.copyWith(
                  fontSize: 16,
                  fontWeight: FontWeight.w700,
                  color: statusColor,
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          ClipRRect(
            borderRadius: BorderRadius.circular(4),
            child: LinearProgressIndicator(
              minHeight: 8,
              value: summary.healthRatio.clamp(0.0, 1.0),
              color: statusColor,
              backgroundColor: DaytoolColors.border,
            ),
          ),
          const SizedBox(height: 10),
          Text(
            'Superblock コピー: ${summary.healthySuperblockCopies} / 3\n'
            '健全シャード: ${summary.healthyShards} / ${summary.totalShards} (破損: ${summary.damagedShards})\n'
            '最悪ストライプ余裕度: ${summary.worstStripeMargin} シャード\n'
            '残存連続バースト耐性: ${formatBytesHuman(summary.remainingBurstToleranceBytes)}\n'
            '階層: ${summary.geometryTier} • 解錠予定: ${formatUtcTimestamp(summary.unlockUtcUnix)}',
            style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11.5, height: 1.5),
          ),
        ],
      ),
    );
  }
}

class _PickedMediaTile extends StatelessWidget {
  const _PickedMediaTile({required this.file, required this.onRemove});

  final RocinTimePickedFile file;
  final VoidCallback? onRemove;

  @override
  Widget build(BuildContext context) {
    final score = file.compatScore;
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: DaytoolColors.background,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: DaytoolColors.border, width: 0.75),
      ),
      child: Row(
        children: [
          Icon(
            switch (file.entryType) {
              2 => Icons.image_outlined,
              3 => Icons.videocam_outlined,
              _ => Icons.description_outlined,
            },
            size: 18,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  file.name,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
                ),
                Text(
                  '${formatBytesHuman(file.sizeBytes)}${score != null ? " • 2036互換性: $score/100 (${file.compatSummary ?? ""})" : ""}',
                  style: const TextStyle(fontSize: 11, color: DaytoolColors.inkSecondary),
                ),
                if (file.compatWarnings.isNotEmpty)
                  Text(
                    file.compatWarnings.join(' / '),
                    style: const TextStyle(fontSize: 10.5, color: DaytoolColors.warning),
                  ),
              ],
            ),
          ),
          IconButton(
            icon: const Icon(Icons.close_rounded, size: 16),
            onPressed: onRemove,
          ),
        ],
      ),
    );
  }
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({super.key, required this.title, required this.child});

  final String title;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: DaytoolColors.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: const BorderSide(color: DaytoolColors.border, width: 0.75),
      ),
      clipBehavior: Clip.antiAlias,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              title,
              style: const TextStyle(
                fontSize: 13.5,
                fontWeight: FontWeight.w700,
                color: DaytoolColors.ink,
              ),
            ),
            const SizedBox(height: 10),
            child,
          ],
        ),
      ),
    );
  }
}
