// SPDX-License-Identifier: GPL-3.0-or-later
// Main application controller wiring Headless 120Hz Simulation Core, WebGL2 VoxelRenderer,
// Web Audio Sync Engine, Cash Drive Partitioned KV Bridge, 360 Bestiary Viewer, and
// 64 KiB Chaos Replay Theater. Zero `innerHTML` (XSS-safe `textContent` only).

import { HarunAudioEngine } from "../audio/audio_engine.mjs";
import { CashDriveRpcClient, PartitionedSaveStore } from "../bridge/cash_drive_bridge.mjs";
import { CHARACTERS, CHARACTER_ORDER, DIFFICULTIES, STAGES } from "../core/catalog.mjs";
import { ChaosReplayRecorder, FIXED_DT, FIXED_HZ, HarunCallSimulation } from "../core/simulation.mjs";
import { VoxelRenderer } from "../gfx/voxel_renderer.mjs";

const $ = (id) => (typeof document !== "undefined" ? document.getElementById(id) : null);

export class HarunCallApp {
  constructor() {
    this.rpc = new CashDriveRpcClient();
    this.store = new PartitionedSaveStore(this.rpc);
    this.audio = new HarunAudioEngine();
    this.renderer = new VoxelRenderer($("glCanvas"));

    this.save = null;
    this.mode = "loader"; // loader | menu | play | pause | result | bestiary | replays | replay_watch | calib
    this.selectedStageId = "stage1";
    this.selectedDiffId = "normal";

    this.sim = null;
    this.lastSummary = null;
    this.lastFrameTs = 0;
    this.fixedAcc = 0;
    this.timeSec = 0;

    // HUD transient timers
    this.bubbleText = "呼んだ？";
    this.bubbleCryo = false;
    this.playerBubbleText = "";
    this.playerBubbleTimer = 0;
    this.judgeText = "";
    this.judgeTimer = 0;
    this.playerCallEnv = 0;

    // 360 Bestiary state
    this.bestiaryList = [];
    this.bestiaryIdx = 0;
    this.zoomLevels = [0.8, 1.0, 1.35, 1.75];
    this.zoomIdx = 1;
    this.lightPresets = [
      ["palace", "照明: 黄金宮殿"],
      ["cryo", "照明: 氷結シアン"],
      ["studio", "照明: スタジオ"],
    ];
    this.lightIdx = 0;

    // Replay Theater state
    this.replayData = null;
    this.replayCursor = 0;
    this.replaySlow = false;
    this.replayMaxTicks = 0;

    // Calibration metronome state
    this.calibTimer = null;
    this._calibFlashTimeout = null;
    this.calibLastBeatMs = 0;
    this.calibSamples = [];

    // Touch flick tracker per pointerId
    this.activePointers = new Map();
    this.heartbeatInterval = null;
    this._heartbeatInFlight = false;
    this._startingStage = false;
    this._startingReplay = false;
    this._finishingStage = false;
    this._savingReplay = false;
    this._shatterTimeout = null;
    this._replayCompleted = false;
    this._rafId = null;
    this._disposed = false;
    this._onVisibilityChange = null;
    this._onKeyDown = null;
    this._onPageHide = null;
  }

  async boot() {
    this._bindEvents();
    this._setLoader(0.08, "Cash Drive 隔離セッション接続中...");
    const hb = await this.rpc.heartbeat();
    this.renderer.setHostEffectiveFps(hb.effectiveFps);

    this.save = await this.store.loadAll();
    this.audio.setCalibrationOffsetMs(this.save.settings.audioOffsetMs);
    this.audio.applyVolumes({
      master: this.save.settings.masterVolume,
      bgm: this.save.settings.bgmVolume,
      voice: this.save.settings.voiceVolume,
      sfx: this.save.settings.sfxVolume,
    });
    this.renderer.setQualityOverride(this.save.settings.qualityMode);

    const gpuInfo = await this.renderer.init((p, msg) => this._setLoader(0.1 + p * 0.72, msg));
    this._setLoader(0.86, "音声コアパック準備中...");
    try {
      await Promise.race([
        this.audio.loadCorePack((p) => this._setLoader(0.86 + p * 0.14, "音声パック展開中...")),
        new Promise((resolve) => setTimeout(resolve, 1500)),
      ]);
    } catch {
      // AudioContext may unlock on first tap on strict WebView policies
    }

    $("menuMetaBadge").textContent =
      `120Hz · ${gpuInfo.displayP3 ? "Display-P3" : "sRGB"} · ${gpuInfo.voxelTransport} · ${gpuInfo.virtualViewport.virtW}x${gpuInfo.virtualViewport.virtH}`;

    this._renderMenuUI();
    this._switchMode("menu");
    if (!this.save.settings.tutorialDone) {
      $("screenGuide").classList.add("active");
    }

    // Periodic thermal / effectiveFps heartbeat polling (every 2s, zero host change!)
    this.heartbeatInterval = setInterval(async () => {
      if (document.hidden || this._heartbeatInFlight) return;
      this._heartbeatInFlight = true;
      try {
        const res = await this.rpc.heartbeat();
        this.renderer.setHostEffectiveFps(res.effectiveFps);
      } catch {
        // Keep rendering cleanly if host heartbeat transiently fails
      } finally {
        this._heartbeatInFlight = false;
      }
    }, 2000);

    // Pause cleanly on Android onPause / background switch (Android 17 audio hardening)
    this._onVisibilityChange = () => {
      if (document.hidden) {
        this.audio.pause();
        if (this.mode === "play") this._openPause();
      }
    };
    document.addEventListener("visibilitychange", this._onVisibilityChange);
    this._onPageHide = () => this.dispose();
    window.addEventListener("pagehide", this._onPageHide);

    this.lastFrameTs = performance.now();
    this._rafId = requestAnimationFrame((ts) => this._loop(ts));
  }

  dispose() {
    if (this._disposed) return;
    this._disposed = true;
    if (this._rafId !== null && typeof cancelAnimationFrame === "function") {
      cancelAnimationFrame(this._rafId);
      this._rafId = null;
    }
    if (this.heartbeatInterval) {
      clearInterval(this.heartbeatInterval);
      this.heartbeatInterval = null;
    }
    this._stopCalibMetronome();
    if (this._shatterTimeout) {
      clearTimeout(this._shatterTimeout);
      this._shatterTimeout = null;
    }
    this._clearPendingPointerTimers();
    if (typeof document !== "undefined" && this._onVisibilityChange) {
      document.removeEventListener("visibilitychange", this._onVisibilityChange);
      this._onVisibilityChange = null;
    }
    if (typeof window !== "undefined") {
      if (this._onKeyDown) {
        window.removeEventListener("keydown", this._onKeyDown);
        this._onKeyDown = null;
      }
      if (this._onPageHide) {
        window.removeEventListener("pagehide", this._onPageHide);
        this._onPageHide = null;
      }
    }
    this.audio.dispose();
    this.renderer.dispose();
    this.rpc.dispose();
  }

  _setLoader(progress, statusText) {
    $("loaderFill").style.width = `${Math.round(Math.max(4, Math.min(100, progress * 100)))}%`;
    $("loaderStatus").textContent = statusText;
  }

  _clearPendingPointerTimers() {
    for (const st of this.activePointers.values()) {
      if (st.deferTimer) clearTimeout(st.deferTimer);
    }
    this.activePointers.clear();
  }

  _resetDefaultPadLabels() {
    const defaults = ["あっ", "らー", "や", "な"];
    const pads = document.querySelectorAll(".syllable-pad");
    pads.forEach((el) => {
      const idx = Number(el.dataset.pad);
      el.classList.remove("cue-gold", "cue-cryo", "pressed");
      const kanaEl = el.querySelector(".pad-kana");
      if (kanaEl && idx >= 0 && idx < defaults.length) {
        kanaEl.textContent = defaults[idx];
      }
    });
  }

  _switchMode(nextMode) {
    if (this.mode === "calib" && nextMode !== "calib") {
      this._stopCalibMetronome();
    }
    if (this._shatterTimeout && nextMode !== "bestiary") {
      clearTimeout(this._shatterTimeout);
      this._shatterTimeout = null;
    }
    if (nextMode !== "play") {
      this._clearPendingPointerTimers();
    }
    this.mode = nextMode;
    for (const id of ["screenLoader", "screenMenu", "screenPlay", "screenPause", "screenResult", "screenBestiary", "screenReplays", "screenCalib"]) {
      $(id).classList.remove("active");
    }
    $("screenReplayBar").classList.add("hidden");
    this.renderer.viewerMode = false;

    if (nextMode === "loader") $("screenLoader").classList.add("active");
    else if (nextMode === "menu") $("screenMenu").classList.add("active");
    else if (nextMode === "play") $("screenPlay").classList.add("active");
    else if (nextMode === "pause") {
      $("screenPlay").classList.add("active");
      $("screenPause").classList.add("active");
    } else if (nextMode === "result") $("screenResult").classList.add("active");
    else if (nextMode === "bestiary") {
      this.renderer.viewerMode = true;
      $("screenBestiary").classList.add("active");
    } else if (nextMode === "replays") $("screenReplays").classList.add("active");
    else if (nextMode === "replay_watch") {
      this.renderer.viewerMode = false;
      $("screenReplayBar").classList.remove("hidden");
    } else if (nextMode === "calib") $("screenCalib").classList.add("active");
  }

  _renderMenuUI() {
    if (!this.save) return;
    const diffGrid = $("diffGrid");
    diffGrid.textContent = "";
    for (const d of Object.values(DIFFICULTIES)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `chip-btn${d.id === this.selectedDiffId ? " selected" : ""}`;
      btn.textContent = d.labelJa;
      btn.addEventListener("click", () => {
        this.selectedDiffId = d.id;
        this._tapSfx("sfx_ui_tap");
        this._renderMenuUI();
      });
      diffGrid.appendChild(btn);
    }

    const stageList = $("stageList");
    stageList.textContent = "";
    for (const st of STAGES) {
      const rec = this.save.progress.stages?.[st.id];
      const item = document.createElement("button");
      item.type = "button";
      item.className = `stage-item${st.id === this.selectedStageId ? " selected" : ""}`;

      const left = document.createElement("div");
      const title = document.createElement("div");
      title.className = "stage-item-title";
      title.textContent = st.titleJa;
      const sub = document.createElement("div");
      sub.className = "stage-item-sub";
      sub.textContent = `${st.subtitleJa} · ${st.bpm} BPM`;
      left.appendChild(title);
      left.appendChild(sub);

      const right = document.createElement("div");
      right.className = "stage-item-score";
      right.textContent = rec ? `${rec.bestRank} / ${rec.bestScore}` : "未挑戦";

      item.appendChild(left);
      item.appendChild(right);
      item.addEventListener("click", () => {
        this.selectedStageId = st.id;
        this._tapSfx("sfx_ui_tap");
        this._renderMenuUI();
      });
      stageList.appendChild(item);
    }
  }

  async _tapSfx(id) {
    try {
      await this.audio.unlock();
      if (this.audio.coreBuffers.size === 0) await this.audio.loadCorePack();
      this.audio.playSfx(id);
    } catch {
      // Ignore audio lock errors
    }
  }

  async _startStage(stageId, difficultyId) {
    if (this._startingStage || !this.save) return;
    this._startingStage = true;
    this._finishingStage = false;
    try {
      await this.audio.unlock();
      if (this.audio.coreBuffers.size === 0) await this.audio.loadCorePack();

      const st = STAGES.find((s) => s.id === stageId) || STAGES[0];
      this._switchMode("loader");
      this._setLoader(0.45, `${st.titleJa} の音声＆譜面を展開中...`);
      await this.audio.loadStagePack(st.audioPack);
      const hb = await this.rpc.heartbeat();

      this.sim = new HarunCallSimulation({
        stageId: st.id,
        difficultyId,
        seedHex: hb.seedHex,
      });
      this.fixedAcc = 0;
      this.bubbleText = "あっらーやな！で呼んでみよ！";
      this.bubbleCryo = false;
      this.playerBubbleText = "";
      this.judgeText = "";
      this.renderer.orbitYaw = 0;
      this.renderer.injectThermalBurst(0.5, 0.5, 0.6, 0.35);
      this._resetDefaultPadLabels();

      $("hudStageLabel").textContent = `${st.id.toUpperCase()} · ${st.bpm} BPM`;
      $("diagOverlay").classList.toggle("hidden", !this.save.settings.showDiagnostics);

      this._switchMode("play");
      this.audio.startBgm(st.bgmId, 0);
      this.audio.playSfx("sfx_golden_gong");
    } catch {
      this.audio.stopBgm();
      this._renderMenuUI();
      this._switchMode("menu");
    } finally {
      this._startingStage = false;
    }
  }

  _openPause() {
    if (!this.sim) return;
    this.audio.pause();
    $("pauseMeta").textContent =
      `SCORE ${this.sim.score} · MAX COMBO ${this.sim.maxCombo} · 熱狂 ${Math.round(this.sim.heat)}%`;
    this._switchMode("pause");
  }

  async _resumeStage() {
    if (!this.sim) return;
    this._switchMode("play");
    await this.audio.resume(this.sim.stage.bgmId);
  }

  async _finishStage(summary) {
    if (this._finishingStage || !this.save) return;
    this._finishingStage = true;
    try {
      const stageTitle = this.sim?.stage?.titleJa || summary.stageId;
      const diffLabel = this.sim?.difficulty?.labelJa || summary.difficultyId;
      this.audio.stopBgm();
      this.lastSummary = summary;
      this.audio.playSfx(summary.rank.startsWith("S") ? "sfx_rank_s" : "sfx_unlock");

      // Persist progress & bestiary into partitioned self-healing Cash Drive KV (Q26:A)
      const prev = Object.hasOwn(this.save.progress.stages, summary.stageId)
        ? this.save.progress.stages[summary.stageId]
        : null;
      if (!prev || typeof prev !== "object" || summary.score > (prev.bestScore || 0)) {
        this.save.progress.stages[summary.stageId] = {
          bestScore: summary.score,
          bestRank: summary.rank,
          bestCombo: Math.max(prev?.bestCombo || 0, summary.maxCombo),
          plays: (prev?.plays || 0) + 1,
        };
      } else {
        prev.plays = (prev.plays || 0) + 1;
      }
      const titleSet = new Set([...(this.save.progress.unlockedTitles || []), ...summary.unlockedTitles]);
      this.save.progress.unlockedTitles = Array.from(titleSet);

      for (const cid of summary.discoveredChars) {
        if (Object.hasOwn(CHARACTERS, cid)) {
          this.save.bestiary.characters[cid] = (this.save.bestiary.characters[cid] || 0) + 1;
        }
      }
      const hybMap = new Map(
        (this.save.bestiary.hybrids || [])
          .filter((h) => h && typeof h === "object" && typeof h.hybridId === "string")
          .map((h) => [h.hybridId, h]),
      );
      for (const h of summary.discoveredHybrids) {
        const ex = hybMap.get(h.hybridId);
        if (ex) ex.count = (ex.count || 1) + 1;
        else hybMap.set(h.hybridId, { ...h, count: 1 });
      }
      this.save.bestiary.hybrids = Array.from(hybMap.values()).slice(-24);

      try {
        await this.store.writePartition("progress.v1", this.save.progress);
        await this.store.writePartition("bestiary.v1", this.save.bestiary);
      } catch {
        // Non-fatal save error
      }

      $("resRank").textContent = summary.rank;
      $("resTitle").textContent = `${stageTitle} 完了`;
      $("resSub").textContent = `${diffLabel} · 精度 ${Math.round(summary.accuracy * 100)}%`;

      const grid = $("resStatsGrid");
      grid.textContent = "";
      const stats = [
        `SCORE: ${summary.score}`,
        `MAX COMBO: ${summary.maxCombo}`,
        `PERFECT: ${summary.perfectCount}`,
        `GOOD / MISS: ${summary.goodCount} / ${summary.missCount}`,
        `冷却カウンター: ${summary.coolDownCounters}回`,
        `変異召喚: ${summary.discoveredHybrids.length}種`,
      ];
      for (const line of stats) {
        const div = document.createElement("div");
        div.className = "stat-pill";
        div.textContent = line;
        grid.appendChild(div);
      }

      const disc = $("resDiscoveries");
      const names = summary.discoveredChars
        .map((id) => (Object.hasOwn(CHARACTERS, id) ? CHARACTERS[id].shortJa : id))
        .join("・");
      disc.textContent = `今回の召喚: ${names}${summary.discoveredHybrids.length > 0 ? ` ＋ 変異体 ${summary.discoveredHybrids[0].nameJa}` : ""}`;
      $("btnSaveReplay").disabled = false;
      $("btnSaveReplay").textContent = `カオス再現を保存 (${Math.ceil(summary.replayJson.length / 1024)} KiB)`;
      this._switchMode("result");
    } finally {
      this._finishingStage = false;
    }
  }

  // --- 360 Bestiary Viewer (Q38:A) ---
  _openBestiary() {
    if (!this.save) return;
    this._tapSfx("sfx_ui_tap");
    this.bestiaryList = [];
    for (const cid of CHARACTER_ORDER) {
      if (Object.hasOwn(this.save.bestiary.characters, cid) && this.save.bestiary.characters[cid]) {
        const c = CHARACTERS[cid];
        this.bestiaryList.push({
          id: cid,
          isHybrid: false,
          nameJa: c.nameJa,
          lineJa: c.lines[0],
          bio: c.bio,
          voicePrimary: c.voices[0],
          voiceSecondary: null,
          parts: { body: cid, head: cid, accessory: cid, prop: cid, jaw: cid },
          element: c.element,
        });
      }
    }
    const safeCharId = (raw) => (typeof raw === "string" && Object.hasOwn(CHARACTERS, raw) ? raw : "harun");
    for (const h of this.save.bestiary.hybrids || []) {
      if (!h || typeof h !== "object") continue;
      const rawParts = h.parts && typeof h.parts === "object" ? h.parts : {};
      const safeParts = {
        body: safeCharId(rawParts.body),
        head: safeCharId(rawParts.head),
        accessory: safeCharId(rawParts.accessory),
        prop: safeCharId(rawParts.prop),
        jaw: safeCharId(rawParts.jaw),
      };
      this.bestiaryList.push({
        id: h.hybridId || `hyb_${safeParts.head}_${safeParts.body}`,
        isHybrid: true,
        nameJa: `[変異] ${h.nameJa || "ハイブリッド"}`,
        lineJa: h.lineJa || "呼んだ？",
        bio: `音韻ドリフトで誕生したハイブリッド変異体（頭:${CHARACTERS[safeParts.head].shortJa} × 体:${CHARACTERS[safeParts.body].shortJa} × 飾:${CHARACTERS[safeParts.accessory].shortJa}）`,
        voicePrimary: CHARACTERS[safeParts.head].voices[0] || "v_harun_1",
        voiceSecondary: CHARACTERS[safeParts.body].voices[0] || "v_netsusama_1",
        parts: safeParts,
        element: CHARACTERS[safeParts.body].element || "gold",
      });
    }
    this.bestiaryIdx = 0;
    this.renderer.orbitYaw = 0.35;
    this.renderer.orbitPitch = 0.28;
    this.renderer.orbitZoom = this.zoomLevels[this.zoomIdx];
    this._renderBestiarySelection();
    this._switchMode("bestiary");
  }

  _renderBestiarySelection() {
    const item = this.bestiaryList[this.bestiaryIdx] || this.bestiaryList[0];
    if (!item) return;
    $("bestiaryName").textContent = item.nameJa;
    $("bestiaryLine").textContent = `「${item.lineJa}」`;
    $("bestiaryBio").textContent = item.bio;

    const tabs = $("bestiaryTabs");
    tabs.textContent = "";
    this.bestiaryList.forEach((entry, idx) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = `bestiary-tab${idx === this.bestiaryIdx ? " selected" : ""}`;
      b.textContent = entry.isHybrid ? entry.nameJa.slice(0, 10) : CHARACTERS[entry.id]?.shortJa || entry.nameJa;
      b.addEventListener("click", () => {
        this.bestiaryIdx = idx;
        this.renderer.summonPopAnim = 0;
        this._tapSfx("sfx_ui_tap");
        this._renderBestiarySelection();
      });
      tabs.appendChild(b);
    });
  }

  // --- 64 KiB Chaos Replay Theater (Novel Idea #3) ---
  _openReplays() {
    if (!this.save) return;
    this._tapSfx("sfx_ui_tap");
    const list = $("replayList");
    list.textContent = "";
    const items = this.save.replays.items || [];
    if (items.length === 0) {
      const empty = document.createElement("p");
      empty.className = "mono-status";
      empty.textContent = "保存済みのカオス再現はまだありません。ステージ完了画面から保存できます。";
      list.appendChild(empty);
    } else {
      items.forEach((rawJson, idx) => {
        let meta = null;
        try {
          meta = ChaosReplayRecorder.parseVerified(rawJson);
        } catch {
          return;
        }
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "stage-item";
        const l = document.createElement("div");
        const t = document.createElement("div");
        t.className = "stage-item-title";
        t.textContent = `#${idx + 1} ${meta.stageId.toUpperCase()} (${meta.rank}) · ${meta.score}点`;
        const s = document.createElement("div");
        s.className = "stage-item-sub";
        s.textContent = `MAX COMBO ${meta.maxCombo} · ${meta.events.length}入力 · ${Math.ceil(rawJson.length / 1024)} KiB`;
        l.appendChild(t);
        l.appendChild(s);
        btn.appendChild(l);
        btn.addEventListener("click", () => this._startReplayWatch(meta));
        list.appendChild(btn);
      });
    }
    this._switchMode("replays");
  }

  async _startReplayWatch(parsedReplay) {
    if (this._startingReplay) return;
    this._startingReplay = true;
    try {
      await this.audio.unlock();
      const st = STAGES.find((s) => s.id === parsedReplay.stageId) || STAGES[0];
      await this.audio.loadStagePack(st.audioPack);
      this.sim = new HarunCallSimulation({
        stageId: parsedReplay.stageId,
        difficultyId: parsedReplay.difficultyId,
        seedHex: parsedReplay.seedHex,
      });
      this.replayData = parsedReplay;
      this.replayCursor = 0;
      this.replaySlow = false;
      this._replayCompleted = false;
      this.fixedAcc = 0;
      if (this.sim.stage.endless) {
        const lastEvTick = (parsedReplay.events || []).reduce((mx, ev) => (ev[0] > mx ? ev[0] : mx), 0);
        const fallbackTicks = Math.max(Math.ceil((this.sim.chart.totalDurationSec + 1) * FIXED_HZ), lastEvTick + FIXED_HZ * 2);
        this.replayMaxTicks =
          Number.isInteger(parsedReplay.durationTicks) && parsedReplay.durationTicks > 0
            ? Math.min(FIXED_HZ * 600, parsedReplay.durationTicks)
            : Math.min(FIXED_HZ * 600, fallbackTicks);
      } else {
        this.replayMaxTicks = 0;
      }
      $("btnReplaySlow").textContent = "0.5x スロー";
      this.renderer.orbitYaw = 0;
      this._switchMode("replay_watch");
      this.audio.startBgm(st.bgmId, 0);
    } catch {
      this.audio.stopBgm();
      this._switchMode("replays");
    } finally {
      this._startingReplay = false;
    }
  }

  // --- Audio Sync Calibration (Q25:A) ---
  _openCalib() {
    if (!this.save) return;
    this._tapSfx("sfx_ui_tap");
    this._renderCalibUI();
    this._switchMode("calib");
  }

  _renderCalibUI() {
    if (!this.save) return;
    $("calibOffsetVal").textContent = `${this.save.settings.audioOffsetMs} ms`;
    $("calibHardwareInfo").textContent =
      `AudioContext 報告遅延: 約 ${this.audio.getReportedOutputLatencyMs()} ms · 音声キャッシュ: ${(this.audio.estimatedDecodedBytes / 1048576).toFixed(1)} MB`;
    $("chkDiag").checked = !!this.save.settings.showDiagnostics;

    const qGrid = $("qualityChips");
    qGrid.textContent = "";
    const modes = [
      ["auto", "自動 (120Hz最優先)"],
      ["ultra", "最高画質 (4段GI)"],
      ["balanced", "標準 (2段GI)"],
      ["performance", "省熱 (軽量)"],
    ];
    for (const [id, label] of modes) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = `chip-btn${this.save.settings.qualityMode === id ? " selected" : ""}`;
      b.textContent = label;
      b.addEventListener("click", () => {
        this.save.settings.qualityMode = id;
        this.renderer.setQualityOverride(id);
        this._renderCalibUI();
      });
      qGrid.appendChild(b);
    }
  }

  _stopCalibMetronome() {
    if (this.calibTimer) {
      clearInterval(this.calibTimer);
      this.calibTimer = null;
    }
    if (this._calibFlashTimeout) {
      clearTimeout(this._calibFlashTimeout);
      this._calibFlashTimeout = null;
    }
  }

  _shouldDeferTapForFlick() {
    if (!this.sim) return false;
    if (this.sim.misSummonActive || this.sim.heat >= 75) return true;
    const goodSec = this.sim.difficulty.goodMs / 1000;
    for (let i = this.sim.nextNoteCursor; i < Math.min(this.sim.chart.notes.length, this.sim.nextNoteCursor + 4); i++) {
      const n = this.sim.chart.notes[i];
      if (n.judged) continue;
      if (Math.abs(this.sim.songSec - n.targetSec) <= goodSec * 1.4 && n.isPhraseEnd) {
        return true;
      }
      break;
    }
    return false;
  }

  // --- Event Wiring ---
  _bindEvents() {
    $("btnStartStage").addEventListener("click", () => this._startStage(this.selectedStageId, this.selectedDiffId));
    $("btnShowGuide").addEventListener("click", () => {
      this._tapSfx("sfx_ui_tap");
      $("screenGuide").classList.add("active");
    });
    $("btnGuideOk").addEventListener("click", async () => {
      this._tapSfx("sfx_ui_tap");
      $("screenGuide").classList.remove("active");
      if (!this.save) return;
      this.save.settings.tutorialDone = true;
      await this.store.writePartition("settings.v1", this.save.settings).catch(() => {});
    });

    $("btnPause").addEventListener("click", () => this._openPause());
    $("btnResume").addEventListener("click", () => this._resumeStage());
    $("btnRestart").addEventListener("click", () => this._startStage(this.selectedStageId, this.selectedDiffId));
    $("btnQuitToMenu").addEventListener("click", () => {
      this.audio.stopBgm();
      this._renderMenuUI();
      this._switchMode("menu");
    });

    $("btnReplayStage").addEventListener("click", () => this._startStage(this.selectedStageId, this.selectedDiffId));
    $("btnResultMenu").addEventListener("click", () => {
      this._renderMenuUI();
      this._switchMode("menu");
    });
    $("btnSaveReplay").addEventListener("click", async () => {
      if (this._savingReplay || !this.save || !this.lastSummary?.replayJson) return;
      this._savingReplay = true;
      $("btnSaveReplay").disabled = true;
      try {
        this.save.replays.items.unshift(this.lastSummary.replayJson);
        this.save.replays.items = this.save.replays.items.slice(0, 4);
        await this.store.writePartition("replays.v1", this.save.replays).catch(() => {});
        $("btnSaveReplay").textContent = "暗号化 KV へ保存済！";
        this._tapSfx("sfx_unlock");
      } finally {
        this._savingReplay = false;
      }
    });

    // Bestiary Viewer controls
    $("btnOpenBestiary").addEventListener("click", () => this._openBestiary());
    $("btnBestiaryBack").addEventListener("click", () => {
      this._tapSfx("sfx_ui_back");
      this.renderer.orbitYaw = 0;
      this._switchMode("menu");
    });
    $("btnBestiaryVoice").addEventListener("click", async () => {
      await this.audio.unlock();
      const item = this.bestiaryList[this.bestiaryIdx];
      if (item) this.audio.playVoice(item.voicePrimary, item.voiceSecondary);
    });
    $("btnShatterTest").addEventListener("click", () => {
      const item = this.bestiaryList[this.bestiaryIdx];
      if (!item) return;
      this.audio.playSfx("sfx_shatter");
      this.renderer.spawnCharacterShatter(item.parts.head, 0, 0, 0, 1.0, true);
      if (this._shatterTimeout) clearTimeout(this._shatterTimeout);
      this._shatterTimeout = setTimeout(() => {
        this._shatterTimeout = null;
        if (this.mode === "bestiary") this.audio.playSfx("sfx_rebuild");
      }, 920);
    });
    $("btnLightCycle").addEventListener("click", () => {
      this.lightIdx = (this.lightIdx + 1) % this.lightPresets.length;
      this.renderer.lightingPreset = this.lightPresets[this.lightIdx][0];
      $("btnLightCycle").textContent = this.lightPresets[this.lightIdx][1];
    });
    $("btnZoomCycle").addEventListener("click", () => {
      this.zoomIdx = (this.zoomIdx + 1) % this.zoomLevels.length;
      this.renderer.orbitZoom = this.zoomLevels[this.zoomIdx];
      $("btnZoomCycle").textContent = `拡大: ${this.renderer.orbitZoom.toFixed(1)}x`;
    });

    // Drag to orbit 360 in Bestiary & Replay Theater
    let dragPtr = null;
    let lastX = 0;
    let lastY = 0;
    const attachOrbit = (el) => {
      el.addEventListener("pointerdown", (e) => {
        if (this.mode !== "bestiary" && this.mode !== "replay_watch") return;
        dragPtr = e.pointerId;
        lastX = e.clientX;
        lastY = e.clientY;
        el.setPointerCapture?.(e.pointerId);
      });
      el.addEventListener("pointermove", (e) => {
        if (dragPtr !== e.pointerId) return;
        const dx = e.clientX - lastX;
        const dy = e.clientY - lastY;
        lastX = e.clientX;
        lastY = e.clientY;
        this.renderer.orbitYaw += dx * 0.012;
        if (this.mode === "bestiary") {
          this.renderer.orbitPitch = Math.max(-0.2, Math.min(1.05, this.renderer.orbitPitch + dy * 0.008));
        }
      });
      const endDrag = () => { dragPtr = null; };
      el.addEventListener("pointerup", endDrag);
      el.addEventListener("pointercancel", endDrag);
    };
    attachOrbit($("viewerDragZone"));
    attachOrbit($("glCanvas"));

    // Replay Theater controls
    $("btnOpenReplays").addEventListener("click", () => this._openReplays());
    $("btnReplaysBack").addEventListener("click", () => this._switchMode("menu"));
    $("btnReplayExit").addEventListener("click", () => {
      this.audio.stopBgm();
      this.renderer.orbitYaw = 0;
      this._switchMode("menu");
    });
    $("btnReplaySlow").addEventListener("click", () => {
      this.replaySlow = !this.replaySlow;
      $("btnReplaySlow").textContent = this.replaySlow ? "1.0x 通常" : "0.5x スロー";
    });

    // Calibration controls
    $("btnOpenCalib").addEventListener("click", () => this._openCalib());
    const nudge = (d) => {
      if (!this.save) return;
      this.save.settings.audioOffsetMs = Math.max(-250, Math.min(250, this.save.settings.audioOffsetMs + d));
      this.audio.setCalibrationOffsetMs(this.save.settings.audioOffsetMs);
      this._renderCalibUI();
    };
    $("btnOffsetMinus10").addEventListener("click", () => nudge(-10));
    $("btnOffsetMinus1").addEventListener("click", () => nudge(-1));
    $("btnOffsetPlus1").addEventListener("click", () => nudge(1));
    $("btnOffsetPlus10").addEventListener("click", () => nudge(10));
    $("btnCalibBeatToggle").addEventListener("click", async () => {
      await this.audio.unlock();
      if (this.calibTimer) {
        this._stopCalibMetronome();
      } else {
        this.calibSamples = [];
        this.calibTimer = setInterval(() => {
          this.calibLastBeatMs = performance.now();
          this.audio.playSfx("sfx_tick");
          $("calibFlashDot")?.classList.add("flash");
          if (this._calibFlashTimeout) clearTimeout(this._calibFlashTimeout);
          this._calibFlashTimeout = setTimeout(() => {
            this._calibFlashTimeout = null;
            $("calibFlashDot")?.classList.remove("flash");
          }, 85);
        }, 500);
      }
    });
    $("btnCalibTap").addEventListener("click", () => {
      if (!this.calibLastBeatMs || !this.save) return;
      let delta = performance.now() - this.calibLastBeatMs;
      if (delta > 250) delta -= 500;
      this.calibSamples.push(delta);
      if (this.calibSamples.length > 8) this.calibSamples.shift();
      const avg = Math.round(this.calibSamples.reduce((a, b) => a + b, 0) / this.calibSamples.length);
      this.save.settings.audioOffsetMs = Math.max(-250, Math.min(250, avg));
      this.audio.setCalibrationOffsetMs(this.save.settings.audioOffsetMs);
      this._renderCalibUI();
    });
    $("btnCalibSave").addEventListener("click", async () => {
      this._stopCalibMetronome();
      if (this.save) {
        this.save.settings.showDiagnostics = $("chkDiag").checked;
        await this.store.writePartition("settings.v1", this.save.settings).catch(() => {});
      }
      this._switchMode("menu");
    });

    // Q28:A Dual-Thumb 4-Syllable Pad + Flick Gesture Detection (pointerdown + flick move/up)
    const pads = document.querySelectorAll(".syllable-pad");
    pads.forEach((padEl) => {
      const padIdx = Number(padEl.dataset.pad);
      padEl.addEventListener("pointerdown", (e) => {
        if (this.mode !== "play" || !this.sim) return;
        padEl.classList.add("pressed");
        padEl.setPointerCapture?.(e.pointerId);
        const deferForFlick = this._shouldDeferTapForFlick();
        const st = {
          padIdx,
          startY: e.clientY,
          fired: !deferForFlick,
          deferTimer: null,
        };
        if (deferForFlick) {
          // Allow brief 75ms window to recognize down/up flick before committing neutral tap
          st.deferTimer = setTimeout(() => {
            st.deferTimer = null;
            if (!st.fired && this.mode === "play") {
              st.fired = true;
              this._firePadTap(st.padIdx, "none");
            }
          }, 75);
        } else {
          this._firePadTap(padIdx, "none");
        }
        this.activePointers.set(e.pointerId, st);
      });
      padEl.addEventListener("pointermove", (e) => {
        const st = this.activePointers.get(e.pointerId);
        if (!st || st.fired || this.mode !== "play") return;
        const dy = e.clientY - st.startY;
        if (Math.abs(dy) >= 26) {
          if (st.deferTimer) {
            clearTimeout(st.deferTimer);
            st.deferTimer = null;
          }
          st.fired = true;
          const flick = dy > 0 ? "down" : "up";
          this.audio.playSfx(flick === "down" ? "sfx_flick_down" : "sfx_flick_up");
          this._firePadTap(st.padIdx, flick);
        }
      });
      const release = (e) => {
        padEl.classList.remove("pressed");
        const st = this.activePointers.get(e.pointerId);
        if (st) {
          if (st.deferTimer) {
            clearTimeout(st.deferTimer);
            st.deferTimer = null;
          }
          if (!st.fired && this.mode === "play") {
            st.fired = true;
            this._firePadTap(st.padIdx, "none");
          }
          this.activePointers.delete(e.pointerId);
        }
      };
      padEl.addEventListener("pointerup", release);
      padEl.addEventListener("pointercancel", release);
    });

    // Desktop keyboard support for quick testing (A/S/K/L + ArrowDown/ArrowUp)
    this._onKeyDown = (e) => {
      if (this.mode !== "play" || !this.sim || e.repeat) return;
      const map = { KeyA: 0, KeyS: 1, KeyK: 2, KeyL: 3 };
      if (Object.hasOwn(map, e.code)) this._firePadTap(map[e.code], e.shiftKey ? "down" : "none");
      else if (e.code === "ArrowDown") this._firePadTap(3, "down");
      else if (e.code === "ArrowUp") this._firePadTap(0, "up");
    };
    window.addEventListener("keydown", this._onKeyDown);
  }

  _firePadTap(padIdx, flick) {
    if (!this.sim || this.mode !== "play") return;
    this.audio.playSfx(`sfx_pad_${padIdx}`);
    this.playerCallEnv = 1.0;
    const res = this.sim.handleInput(padIdx, flick, true);
    if (res && res.judgment === "perfect") {
      this.audio.playSfx("sfx_perfect", 1.0 + Math.min(0.25, this.sim.combo * 0.004));
      this.judgeText = "PERFECT!";
      this.judgeTimer = 0.55;
    } else if (res && res.judgment === "good") {
      this.audio.playSfx("sfx_good");
      this.judgeText = "GOOD";
      this.judgeTimer = 0.45;
    }
  }

  _processSimEvents() {
    if (!this.sim) return;
    const events = this.sim.consumeEvents();
    for (const ev of events) {
      if (ev.type === "pad_tap") {
        this.playerBubbleText =
          ev.flick === "down" ? "はーるーよ↓！" : ev.flick === "up" ? "ちがう↑！" : `「${ev.syllable}」`;
        this.playerBubbleTimer = 0.7;
      } else if (ev.type === "note_miss") {
        this.audio.playSfx("sfx_miss");
        this.judgeText = "MISS";
        this.judgeTimer = 0.55;
      } else if (ev.type === "tsukkomi_shatter") {
        this.audio.playSfx("sfx_tsukkomi_hit");
        this.audio.playSfx("sfx_shatter");
        this.audio.playVoice("v_player_tsukkomi_1");
        this.renderer.spawnCharacterShatter(ev.charId, 0, 1, -2, 1.35, false);
        this.renderer.triggerCameraPunch(1.3, 0.045);
        this.judgeText = "ツッコミ粉砕！";
        this.judgeTimer = 0.8;
      } else if (ev.type === "cooldown_counter") {
        this.audio.playSfx("sfx_cryo_freeze");
        this.audio.playSfx("sfx_fever");
        this.renderer.injectThermalBurst(0.5, 0.5, 0.85, -1.6);
        this.renderer.triggerCameraPunch(1.4, 0.05);
        this.judgeText = "急速冷却 FEVER ×3!";
        this.judgeTimer = 1.4;
      } else if (ev.type === "overheat_burst") {
        this.audio.playSfx("sfx_overheat_burst");
        this.renderer.injectThermalBurst(0.5, 0.5, 0.9, 1.4);
        this.renderer.triggerCameraPunch(1.8, 0.06);
        this.judgeText = "過熱暴走！↓で冷却！";
        this.judgeTimer = 1.2;
      } else if (ev.type === "summon") {
        const sm = ev.summon;
        this.bubbleText = `${sm.lineJa}`;
        this.bubbleCryo = sm.element === "cryo";
        this.audio.playVoice(sm.voicePrimary, sm.voiceSecondary, sm.pitchShift);
        if (sm.isHybrid) this.audio.playSfx("sfx_hybrid");
        this.renderer.triggerSummonBurst(sm.charId, sm.element, 0, 1, -2, sm.kind === "mis_summon");
        this.renderer.injectThermalBurst(0.5, 0.5, 0.45, sm.element === "cryo" ? -1.1 : 0.75);
        this.renderer.triggerCameraPunch(sm.element === "cryo" ? 0.9 : 0.65, 0.02);
      } else if (ev.type === "stage_complete" && this.mode === "play") {
        this._finishStage(ev).catch(() => {});
      }
    }
  }

  _updatePlayDomHud() {
    if (!this.sim) return;
    $("hudScore").textContent = String(this.sim.score).padStart(6, "0");
    const heat = Math.round(this.sim.heat);
    $("hudHeatLabel").textContent = heat >= 75 ? `高熱 ${heat}% → ↓冷却チャンス!` : `宮殿熱狂 ${heat}%`;
    $("hudHeatFill").style.width = `${heat}%`;
    $("hudFeverBadge").classList.toggle("hidden", this.sim.feverTicks <= 0);

    // Highlight next approaching pad cue
    let nextNote = null;
    for (let i = this.sim.nextNoteCursor; i < Math.min(this.sim.chart.notes.length, this.sim.nextNoteCursor + 4); i++) {
      const n = this.sim.chart.notes[i];
      if (!n.judged) { nextNote = n; break; }
    }
    const pads = document.querySelectorAll(".syllable-pad");
    pads.forEach((el) => {
      const idx = Number(el.dataset.pad);
      el.classList.remove("cue-gold", "cue-cryo");
      if (nextNote && nextNote.pad === idx && nextNote.targetSec - this.sim.songSec < 0.65) {
        el.classList.add(nextNote.intent === "cryo" ? "cue-cryo" : "cue-gold");
        el.querySelector(".pad-kana").textContent = nextNote.syllable;
      }
    });

    if (this.sim.heat >= 75) {
      $("hudActionHint").textContent = "↓ 下フリックで「ハールーヨ・ネツサマシート」冷却カウンター発動！";
    } else if (this.sim.misSummonActive) {
      $("hudActionHint").textContent = "↑ 上フリックで乱入キャラにボクセル粉砕ツッコミ！";
    } else {
      $("hudActionHint").textContent = nextNote ? `お題: ${nextNote.phraseLabel}` : "";
    }

    if (this.save?.settings?.showDiagnostics) {
      $("diagOverlay").textContent =
        `p95: ${this.renderer.frameP95Ms.toFixed(1)}ms | Tier ${this.renderer.qualityTier} | Host ${this.renderer.hostEffectiveFps}Hz\n` +
        `Virt: ${this.renderer.vpInfo.virtW}x${this.renderer.vpInfo.virtH} (x${this.renderer.vpInfo.scale}) | Debris: ${this.renderer.debrisCount}\n` +
        `Temp: ${this.sim.thermal.avgTemperature.toFixed(2)} | AudioBuf: ${(this.audio.estimatedDecodedBytes / 1048576).toFixed(1)}MB`;
    }
  }

  _stepReplayPlayback(dt) {
    if (!this.sim || !this.replayData) return;
    const rate = this.replaySlow ? 0.5 : 1.0;
    this.fixedAcc += dt * rate;
    const flickMap = ["none", "down", "up"];
    const hitEndlessLimit = () =>
      this.sim.stage.endless && this.replayMaxTicks > 0 && this.sim.tick >= this.replayMaxTicks;
    while (this.fixedAcc >= FIXED_DT && !this.sim.finished && !hitEndlessLimit()) {
      this.sim.stepFixed(null);
      while (
        this.replayCursor < this.replayData.events.length &&
        this.replayData.events[this.replayCursor][0] <= this.sim.tick
      ) {
        const [, pad, fc] = this.replayData.events[this.replayCursor++];
        this.sim.handleInput(pad, flickMap[fc] || "none", false);
      }
      this.fixedAcc -= FIXED_DT;
    }
    this._processSimEvents();
    const replayDone = this.sim.finished || hitEndlessLimit();
    const statusEl = $("replayStatusText");
    if (replayDone) {
      if (!this._replayCompleted) {
        this._replayCompleted = true;
        this.audio.stopBgm();
      }
      if (statusEl) {
        statusEl.textContent =
          `再現完了 SCORE ${this.sim.score} · MAX COMBO ${this.sim.maxCombo} · ドラッグで 360° 回転`;
      }
    } else if (statusEl) {
      statusEl.textContent =
        `再現中 SCORE ${this.sim.score} · COMBO ${this.sim.combo} · ドラッグで 360° 回転`;
    }
  }

  _loop(ts) {
    if (this._disposed) return;
    const rawDelta = Number.isFinite(ts) && Number.isFinite(this.lastFrameTs) ? ts - this.lastFrameTs : 8.33;
    const rawFrameMs = Math.max(0.5, rawDelta);
    if (Number.isFinite(ts)) this.lastFrameTs = ts;
    // Clamp dt on resume after Android onPause() so timers never explode
    const dt = Math.min(0.0333, rawFrameMs / 1000);
    this.timeSec += dt;
    this.playerCallEnv = Math.max(0, this.playerCallEnv - dt * 4.5);
    if (this.playerBubbleTimer > 0) {
      this.playerBubbleTimer -= dt;
      if (this.playerBubbleTimer <= 0) this.playerBubbleText = "";
    }
    if (this.judgeTimer > 0) {
      this.judgeTimer -= dt;
      if (this.judgeTimer <= 0) this.judgeText = "";
    }

    // Step fixed 120Hz headless simulation in play or replay_watch mode
    if (this.mode === "play" && this.sim && !this.sim.finished) {
      const syncedSec = this.audio.bgmPlaying ? this.audio.getSyncedSongSec() : null;
      this.fixedAcc += dt;
      while (this.fixedAcc >= FIXED_DT) {
        this.sim.stepFixed(syncedSec);
        this.fixedAcc -= FIXED_DT;
      }
      this._processSimEvents();
      this.audio.updateTemperatureDsp(this.sim.thermal.avgTemperature);
      this._updatePlayDomHud();
    } else if (this.mode === "replay_watch" && this.sim && this.replayData) {
      this._stepReplayPlayback(dt);
    }

    // Prepare render state
    const voiceEnv = this.audio.sampleVoiceEnvelope();
    let activeSummon = this.sim?.activeSummon || {
      charId: "harun",
      parts: { body: "harun", head: "harun", accessory: "harun", prop: "harun", jaw: "harun" },
      element: "gold",
    };
    if (this.mode === "bestiary" && this.bestiaryList[this.bestiaryIdx]) {
      activeSummon = this.bestiaryList[this.bestiaryIdx];
    }

    const bpm = this.sim?.chart?.bpm || 112;
    const beatPhase = ((this.sim ? this.sim.songSec : this.timeSec) * bpm) / 60;
    const hudOverlay =
      this.mode === "play" || this.mode === "replay_watch"
        ? {
            bubbleText: this.bubbleText,
            bubbleCryo: this.bubbleCryo,
            playerBubbleText: this.playerBubbleText,
            judgeText: this.judgeText,
            combo: this.sim?.combo || 0,
            songSec: this.sim?.songSec || 0,
            nextNoteCursor: this.sim?.nextNoteCursor || 0,
            notes: this.sim?.chart?.notes || null,
          }
        : null;

    this.renderer.renderFrame(dt, rawFrameMs, {
      timeSec: this.timeSec,
      beatPhase,
      voiceEnv,
      playerCallEnv: this.playerCallEnv,
      activeSummon,
      avgTemperature: this.sim ? this.sim.thermal.avgTemperature : 0.15,
      feverActive: (this.sim?.feverTicks || 0) > 0,
      ambientTint: this.sim?.stage?.ambientTint || [1.0, 0.78, 0.42],
      hudOverlay,
    });

    this._rafId = requestAnimationFrame((nextTs) => this._loop(nextTs));
  }
}

if (typeof document !== "undefined" && document.getElementById("glCanvas")) {
  const app = new HarunCallApp();
  app.boot().catch((err) => {
    const status = $("loaderStatus");
    if (status) status.textContent = `初期化エラー: ${err?.message || err}`;
  });
}
