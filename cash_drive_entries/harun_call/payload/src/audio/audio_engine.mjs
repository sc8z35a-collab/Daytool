// SPDX-License-Identifier: GPL-3.0-or-later
// Offline Web Audio Sync Engine + Temperature-Modulated DSP + Stage LRU Loader
// (Q7:A, Q25:A, Q30:A, Q35:A, Novel Idea #1 & #4).
// Zero `fetch()` calls: decodes OGG/Opus packs from PNG-RGB byte-pack / ES Module chunks.

import { loadVerifiedBinaryPack } from "./bytepack.mjs";

const STAGE_PACK_LOADERS = {
  stage1: () => import("../../gen/audio_stage1.mjs"),
  stage2: () => import("../../gen/audio_stage2.mjs"),
  stage3: () => import("../../gen/audio_stage3.mjs"),
  endless: () => import("../../gen/audio_endless.mjs"),
};

function clampFiniteAudio(value, fallback, lo, hi) {
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(lo, Math.min(hi, n));
}

export class HarunAudioEngine {
  constructor() {
    this.ctx = null;
    this.masterGain = null;
    this.bgmGain = null;
    this.voiceGain = null;
    this.sfxGain = null;
    this.voiceFilter = null;
    this.reverbSend = null;
    this.cryoDelay = null;
    this.cryoFeedback = null;
    this.cryoWet = null;
    this.voiceAnalyser = null;
    this.analyserBins = new Uint8Array(128);

    this.coreBuffers = new Map();
    this.stageBuffers = new Map();
    this.loadedStagePack = null;
    this.coreTransport = "unloaded";
    this._coreLoadPromise = null;
    this._stageLoadToken = 0;
    this._bgmOpToken = 0;
    this._activeSources = new Set();

    this.bgmSource = null;
    this.bgmStartContextTime = 0;
    this.bgmPausedOffset = 0;
    this.bgmPlaying = false;
    this.lastSongSec = 0;
    this.userOffsetMs = 0;
    this.estimatedDecodedBytes = 0;

    this.volumes = { master: 0.9, bgm: 0.65, voice: 1.0, sfx: 0.85 };
  }

  ensureContext() {
    if (this.ctx && this.ctx.state !== "closed") return this.ctx;
    if (this.ctx && this.ctx.state === "closed") {
      this.ctx = null;
    }
    const scope = typeof globalThis !== "undefined" ? globalThis : null;
    const AudioCtx = scope && (scope.AudioContext || scope.webkitAudioContext);
    if (typeof AudioCtx !== "function") {
      return null;
    }
    this.ctx = new AudioCtx({ latencyHint: "interactive" });

    this.masterGain = this.ctx.createGain();
    this.bgmGain = this.ctx.createGain();
    this.voiceGain = this.ctx.createGain();
    this.sfxGain = this.ctx.createGain();

    // Temperature-modulated DSP filter (Novel Idea #1: warm gold vs crystalline cryo)
    this.voiceFilter = this.ctx.createBiquadFilter();
    this.voiceFilter.type = "highshelf";
    this.voiceFilter.frequency.value = 2600;
    this.voiceFilter.gain.value = 0;

    // Procedural Palace Hall Reverb (generated deterministically in RAM, zero external file)
    const convolver = this.ctx.createConvolver();
    convolver.buffer = this._buildPalaceImpulse(this.ctx, 0.72);
    this.reverbSend = this.ctx.createGain();
    this.reverbSend.gain.value = 0.22;

    // Crystalline Cryo Shimmer Delay (ramps up when palace cools below 0)
    this.cryoDelay = this.ctx.createDelay(0.5);
    this.cryoDelay.delayTime.value = 0.085;
    this.cryoFeedback = this.ctx.createGain();
    this.cryoFeedback.gain.value = 0.28;
    this.cryoWet = this.ctx.createGain();
    this.cryoWet.gain.value = 0.0;

    // Voice envelope analyser -> drives 120Hz character jaw/mouth lip-sync (Q21:A)
    this.voiceAnalyser = this.ctx.createAnalyser();
    this.voiceAnalyser.fftSize = 128;
    this.voiceAnalyser.smoothingTimeConstant = 0.55;
    this.analyserBins = new Uint8Array(this.voiceAnalyser.fftSize);

    // Routing graph
    this.bgmGain.connect(this.masterGain);
    this.sfxGain.connect(this.masterGain);

    this.voiceGain.connect(this.voiceFilter);
    this.voiceFilter.connect(this.voiceAnalyser);
    this.voiceAnalyser.connect(this.masterGain);
    this.voiceFilter.connect(this.reverbSend);
    this.reverbSend.connect(convolver);
    convolver.connect(this.masterGain);

    this.voiceFilter.connect(this.cryoDelay);
    this.cryoDelay.connect(this.cryoFeedback);
    this.cryoFeedback.connect(this.cryoDelay);
    this.cryoDelay.connect(this.cryoWet);
    this.cryoWet.connect(this.masterGain);

    this.masterGain.connect(this.ctx.destination);
    this.applyVolumes(this.volumes);
    return this.ctx;
  }

  _buildPalaceImpulse(ctx, seconds) {
    const sr = ctx.sampleRate;
    const len = Math.max(1, Math.floor(sr * seconds));
    const buf = ctx.createBuffer(2, len, sr);
    let rng = 0x51a9d411;
    const rand = () => {
      rng = (Math.imul(rng, 1664525) + 1013904223) >>> 0;
      return rng / 2147483648 - 1;
    };
    for (let ch = 0; ch < 2; ch++) {
      const data = buf.getChannelData(ch);
      for (let i = 0; i < len; i++) {
        const decay = Math.pow(1 - i / len, 2.8);
        data[i] = rand() * decay * 0.45;
      }
    }
    return buf;
  }

  async unlock() {
    const ctx = this.ensureContext();
    if (ctx && ctx.state === "suspended") {
      await ctx.resume();
    }
  }

  applyVolumes({ master, bgm, voice, sfx } = {}) {
    this.volumes = {
      master: clampFiniteAudio(master ?? this.volumes.master, this.volumes.master, 0, 1.5),
      bgm: clampFiniteAudio(bgm ?? this.volumes.bgm, this.volumes.bgm, 0, 1.5),
      voice: clampFiniteAudio(voice ?? this.volumes.voice, this.volumes.voice, 0, 1.5),
      sfx: clampFiniteAudio(sfx ?? this.volumes.sfx, this.volumes.sfx, 0, 1.5),
    };
    if (!this.ctx || this.ctx.state === "closed") return;
    const now = this.ctx.currentTime;
    this.masterGain.gain.setTargetAtTime(this.volumes.master, now, 0.015);
    this.bgmGain.gain.setTargetAtTime(this.volumes.bgm, now, 0.015);
    this.voiceGain.gain.setTargetAtTime(this.volumes.voice, now, 0.015);
    this.sfxGain.gain.setTargetAtTime(this.volumes.sfx, now, 0.015);
  }

  setCalibrationOffsetMs(offsetMs) {
    this.userOffsetMs = clampFiniteAudio(offsetMs, 0, -250, 250);
  }

  /** Modulates DSP timbre live from Novel Idea #1 palace avgTemperature in [-1, 1]. */
  updateTemperatureDsp(avgTemp) {
    if (!this.ctx || this.ctx.state === "closed") return;
    const safeTemp = clampFiniteAudio(avgTemp, 0, -1, 1);
    const now = this.ctx.currentTime;
    const cryo = Math.max(0, -safeTemp);
    const heat = Math.max(0, safeTemp);
    this.voiceFilter.gain.setTargetAtTime(cryo * 6.5 - heat * 2.0, now, 0.08);
    this.reverbSend.gain.setTargetAtTime(0.18 + heat * 0.24, now, 0.08);
    this.cryoWet.gain.setTargetAtTime(cryo * 0.34, now, 0.08);
  }

  /** Loads core SFX + core Harun/Netsusama voices once (via PNG-RGB byte-pack or ESM fallback). */
  async loadCorePack(onProgress = null) {
    if (!this.ensureContext()) return { transport: "unavailable", clips: 0 };
    if (this.coreBuffers.size > 0) return { transport: this.coreTransport, clips: this.coreBuffers.size };
    if (this._coreLoadPromise) return this._coreLoadPromise;

    this._coreLoadPromise = (async () => {
      const mod = await import("../../gen/audio_core.mjs");
      const packed = await loadVerifiedBinaryPack({
        pngUrl: mod.AUDIO_PACK_PNG,
        fallbackBase64: mod.AUDIO_PACK_B64,
        expectedCrc32: mod.AUDIO_PACK_CRC32,
      });
      this.coreTransport = packed.transport;
      await this._decodePackIntoMap(packed.bytes, mod.AUDIO_PACK_INDEX, this.coreBuffers, onProgress);
      this._recomputeMemoryEstimate();
      return { transport: this.coreTransport, clips: this.coreBuffers.size };
    })();

    try {
      return await this._coreLoadPromise;
    } finally {
      this._coreLoadPromise = null;
    }
  }

  /** Q35:A Stage-scoped on-demand audio pack decode with explicit LRU release of previous stage. */
  async loadStagePack(packName) {
    if (!this.ensureContext()) return;
    if (this.loadedStagePack === packName && this.stageBuffers.size > 0) return;

    const token = ++this._stageLoadToken;
    // Explicitly release prior stage AudioBuffers to respect 256MB Android 17 Memory Limiter
    this.stopBgm();
    this.stageBuffers.clear();
    this.loadedStagePack = null;

    const loader = Object.hasOwn(STAGE_PACK_LOADERS, packName) ? STAGE_PACK_LOADERS[packName] : null;
    if (!loader) return;
    const mod = await loader();
    if (token !== this._stageLoadToken) return;
    const packed = await loadVerifiedBinaryPack({
      pngUrl: mod.AUDIO_PACK_PNG,
      fallbackBase64: mod.AUDIO_PACK_B64,
      expectedCrc32: mod.AUDIO_PACK_CRC32,
    });
    if (token !== this._stageLoadToken) return;
    const freshMap = new Map();
    await this._decodePackIntoMap(packed.bytes, mod.AUDIO_PACK_INDEX, freshMap);
    if (token !== this._stageLoadToken) return;
    this.stageBuffers = freshMap;
    this.loadedStagePack = packName;
    this._recomputeMemoryEstimate();
  }

  async _decodePackIntoMap(blobBytes, indexObj, targetMap, onProgress = null) {
    const keys = Object.keys(indexObj || {});
    if (keys.length === 0) {
      if (onProgress) onProgress(1);
      return;
    }
    let done = 0;
    const batchSize = 8;
    for (let i = 0; i < keys.length; i += batchSize) {
      const batch = keys.slice(i, i + batchSize);
      await Promise.all(
        batch.map(async (id) => {
          const entry = indexObj[id];
          if (Array.isArray(entry) && entry.length >= 2) {
            const offset = entry[0];
            const len = entry[1];
            if (
              Number.isSafeInteger(offset) &&
              Number.isSafeInteger(len) &&
              offset >= 0 &&
              len > 0 &&
              offset + len <= blobBytes.length &&
              this.ctx &&
              this.ctx.state !== "closed"
            ) {
              const slice = blobBytes.slice(offset, offset + len).buffer;
              try {
                const audioBuf = await this.ctx.decodeAudioData(slice);
                targetMap.set(id, audioBuf);
              } catch {
                // Skip undecodable clip gracefully rather than crashing renderer
              }
            }
          }
          done++;
          if (onProgress) onProgress(done / keys.length);
        }),
      );
    }
  }

  _recomputeMemoryEstimate() {
    let bytes = 0;
    for (const b of this.coreBuffers.values()) {
      bytes += b.length * b.numberOfChannels * 4;
    }
    for (const b of this.stageBuffers.values()) {
      bytes += b.length * b.numberOfChannels * 4;
    }
    this.estimatedDecodedBytes = bytes;
  }

  _getBuffer(id) {
    return this.stageBuffers.get(id) || this.coreBuffers.get(id) || null;
  }

  _trackOneShotSource(src, extraNode = null) {
    const MAX_ACTIVE_ONE_SHOTS = 32;
    if (this._activeSources.size >= MAX_ACTIVE_ONE_SHOTS) {
      const oldest = this._activeSources.values().next().value;
      if (oldest) this._stopOneShotEntry(oldest);
    }
    const entry = { src, extraNode };
    this._activeSources.add(entry);
    src.onended = () => {
      this._activeSources.delete(entry);
      try {
        src.disconnect();
      } catch {
        // Ignore already disconnected
      }
      if (extraNode) {
        try {
          extraNode.disconnect();
        } catch {
          // Ignore already disconnected
        }
      }
    };
  }

  _stopOneShotEntry(entry) {
    this._activeSources.delete(entry);
    try {
      entry.src.onended = null;
    } catch {
      // Ignore
    }
    try {
      entry.src.stop();
    } catch {
      // Ignore already stopped
    }
    try {
      entry.src.disconnect();
    } catch {
      // Ignore already disconnected
    }
    if (entry.extraNode) {
      try {
        entry.extraNode.disconnect();
      } catch {
        // Ignore already disconnected
      }
    }
  }

  stopAllOneShots() {
    for (const entry of Array.from(this._activeSources)) {
      this._stopOneShotEntry(entry);
    }
  }

  /** Starts looping BGM synced to AudioContext hardware clock. */
  startBgm(bgmId, offsetSec = 0) {
    if (!this.ctx || this.ctx.state === "closed") return false;
    this.stopBgm();
    const buf = this._getBuffer(bgmId);
    if (!buf || !Number.isFinite(buf.duration) || buf.duration <= 0) return false;

    const safeOffset = Math.max(0, Number.isFinite(offsetSec) ? offsetSec : 0);
    const dur = buf.duration;
    const loopedOffset = ((safeOffset % dur) + dur) % dur;

    const src = this.ctx.createBufferSource();
    src.buffer = buf;
    src.loop = true;
    src.connect(this.bgmGain);
    const startAt = this.ctx.currentTime + 0.03;
    src.start(startAt, loopedOffset);

    this.bgmSource = src;
    this.bgmStartContextTime = startAt - safeOffset;
    this.bgmPausedOffset = safeOffset;
    this.lastSongSec = safeOffset;
    this.bgmPlaying = true;
    return true;
  }

  stopBgm() {
    this._bgmOpToken++;
    if (this.bgmSource) {
      const src = this.bgmSource;
      this.bgmSource = null;
      try {
        src.stop();
      } catch {
        // Ignore already stopped
      }
      try {
        src.disconnect();
      } catch {
        // Ignore already disconnected
      }
    }
    this.bgmPlaying = false;
  }

  pause() {
    this._bgmOpToken++;
    if (this.bgmPlaying) {
      this.bgmPausedOffset = this.getSyncedSongSec();
      this.stopBgm();
    }
    this.stopAllOneShots();
    if (this.ctx && this.ctx.state === "running") {
      this.ctx.suspend().catch(() => {});
    }
  }

  async resume(bgmId = null) {
    const token = ++this._bgmOpToken;
    if (this.ctx && this.ctx.state === "suspended") {
      await this.ctx.resume();
    }
    if (token !== this._bgmOpToken || !this.ctx || this.ctx.state !== "running") return;
    if (bgmId) {
      this.startBgm(bgmId, this.bgmPausedOffset);
    }
  }

  dispose() {
    this._stageLoadToken++;
    this._bgmOpToken++;
    this.stopBgm();
    this.stopAllOneShots();
    this.coreBuffers.clear();
    this.stageBuffers.clear();
    this.loadedStagePack = null;
    this.estimatedDecodedBytes = 0;
    if (this.ctx && this.ctx.state !== "closed") {
      this.ctx.close?.().catch(() => {});
    }
    this.ctx = null;
  }

  /**
   * Q25:A Dual-clock audio-synchronized song position using `getOutputTimestamp()`
   * + `outputLatency` + manual ±250ms calibration, strictly monotonic.
   */
  getSyncedSongSec() {
    if (!this.ctx || this.ctx.state === "closed" || !this.bgmPlaying) return this.lastSongSec;
    let outputContextTime = this.ctx.currentTime;
    const rawOutLat = this.ctx.outputLatency;
    const outLat = typeof rawOutLat === "number" && Number.isFinite(rawOutLat) && rawOutLat >= 0 ? rawOutLat : 0;

    if (typeof this.ctx.getOutputTimestamp === "function" && typeof performance !== "undefined") {
      const ts = this.ctx.getOutputTimestamp();
      if (ts && Number.isFinite(ts.contextTime) && ts.contextTime > 0 && Number.isFinite(ts.performanceTime) && ts.performanceTime > 0) {
        const deltaPerfSec = Math.max(0, Math.min(0.05, (performance.now() - ts.performanceTime) / 1000));
        outputContextTime = ts.contextTime + deltaPerfSec;
      } else {
        outputContextTime = Math.max(0, this.ctx.currentTime - outLat);
      }
    } else {
      outputContextTime = Math.max(0, this.ctx.currentTime - outLat);
    }

    const rawSongSec = outputContextTime - this.bgmStartContextTime - this.userOffsetMs / 1000;
    // Monotonic guard prevents tiny hardware timestamp jitter from moving notes backward
    if (Number.isFinite(rawSongSec) && rawSongSec > this.lastSongSec) {
      this.lastSongSec = rawSongSec;
    }
    return this.lastSongSec;
  }

  getReportedOutputLatencyMs() {
    if (!this.ctx || this.ctx.state === "closed") return 0;
    const out = typeof this.ctx.outputLatency === "number" && Number.isFinite(this.ctx.outputLatency) ? this.ctx.outputLatency : 0;
    const base = typeof this.ctx.baseLatency === "number" && Number.isFinite(this.ctx.baseLatency) ? this.ctx.baseLatency : 0;
    return Math.round((out + base) * 1000);
  }

  playSfx(id, playbackRate = 1.0, gainScale = 1.0) {
    if (!this.ctx || this.ctx.state !== "running") return;
    const buf = this._getBuffer(id);
    if (!buf) return;
    const src = this.ctx.createBufferSource();
    src.buffer = buf;
    src.playbackRate.value = clampFiniteAudio(playbackRate, 1.0, 0.25, 4.0);
    const g = this.ctx.createGain();
    g.gain.value = clampFiniteAudio(gainScale, 1.0, 0, 2.0);
    src.connect(g);
    g.connect(this.sfxGain);
    this._trackOneShotSource(src, g);
    src.start(0);
  }

  /** Plays a character voice (or crossfaded dual voice for Novel Idea #2 Phonetic Drift hybrids!). */
  playVoice(primaryId, secondaryId = null, pitchShift = 1.0) {
    if (!this.ctx || this.ctx.state !== "running") return;
    const safePitch = clampFiniteAudio(pitchShift, 1.0, 0.5, 2.0);
    const buf1 = this._getBuffer(primaryId);
    if (buf1) {
      const src1 = this.ctx.createBufferSource();
      src1.buffer = buf1;
      src1.playbackRate.value = safePitch;
      src1.connect(this.voiceGain);
      this._trackOneShotSource(src1, null);
      src1.start(0);
    }
    if (secondaryId) {
      const buf2 = this._getBuffer(secondaryId);
      if (buf2) {
        const src2 = this.ctx.createBufferSource();
        src2.buffer = buf2;
        src2.playbackRate.value = Math.max(0.78, Math.min(1.28, safePitch * 1.07));
        const g2 = this.ctx.createGain();
        g2.gain.value = 0.72;
        src2.connect(g2);
        g2.connect(this.voiceGain);
        this._trackOneShotSource(src2, g2);
        src2.start(this.ctx.currentTime + 0.16);
      }
    }
  }

  /** Returns normalized [0..1] live voice envelope for 120Hz character jaw/mouth lip-sync (Q21:A). */
  sampleVoiceEnvelope() {
    if (!this.voiceAnalyser || !this.ctx || this.ctx.state !== "running") return 0;
    this.voiceAnalyser.getByteTimeDomainData(this.analyserBins);
    let sumSq = 0;
    for (let i = 0; i < this.analyserBins.length; i++) {
      const v = (this.analyserBins[i] - 128) / 128;
      sumSq += v * v;
    }
    const rms = Math.sqrt(sumSq / this.analyserBins.length);
    return Math.min(1, rms * 4.5);
  }
}
