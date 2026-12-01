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
    this.analyserBins = new Uint8Array(64);

    this.coreBuffers = new Map();
    this.stageBuffers = new Map();
    this.loadedStagePack = null;
    this.coreTransport = "unloaded";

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
    if (this.ctx) return this.ctx;
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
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
    const len = Math.floor(sr * seconds);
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
    if (ctx.state === "suspended") {
      await ctx.resume();
    }
  }

  applyVolumes({ master, bgm, voice, sfx }) {
    this.volumes = {
      master: master ?? this.volumes.master,
      bgm: bgm ?? this.volumes.bgm,
      voice: voice ?? this.volumes.voice,
      sfx: sfx ?? this.volumes.sfx,
    };
    if (!this.ctx) return;
    const now = this.ctx.currentTime;
    this.masterGain.gain.setTargetAtTime(this.volumes.master, now, 0.015);
    this.bgmGain.gain.setTargetAtTime(this.volumes.bgm, now, 0.015);
    this.voiceGain.gain.setTargetAtTime(this.volumes.voice, now, 0.015);
    this.sfxGain.gain.setTargetAtTime(this.volumes.sfx, now, 0.015);
  }

  setCalibrationOffsetMs(offsetMs) {
    this.userOffsetMs = Math.max(-250, Math.min(250, Number(offsetMs) || 0));
  }

  /** Modulates DSP timbre live from Novel Idea #1 palace avgTemperature in [-1, 1]. */
  updateTemperatureDsp(avgTemp) {
    if (!this.ctx) return;
    const now = this.ctx.currentTime;
    const cryo = Math.max(0, -avgTemp);
    const heat = Math.max(0, avgTemp);
    this.voiceFilter.gain.setTargetAtTime(cryo * 6.5 - heat * 2.0, now, 0.08);
    this.reverbSend.gain.setTargetAtTime(0.18 + heat * 0.24, now, 0.08);
    this.cryoWet.gain.setTargetAtTime(cryo * 0.34, now, 0.08);
  }

  /** Loads core SFX + core Harun/Netsusama voices once (via PNG-RGB byte-pack or ESM fallback). */
  async loadCorePack(onProgress = null) {
    this.ensureContext();
    if (this.coreBuffers.size > 0) return { transport: this.coreTransport };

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
  }

  /** Q35:A Stage-scoped on-demand audio pack decode with explicit LRU release of previous stage. */
  async loadStagePack(packName) {
    this.ensureContext();
    if (this.loadedStagePack === packName && this.stageBuffers.size > 0) return;

    // Explicitly release prior stage AudioBuffers to respect 256MB Android 17 Memory Limiter
    this.stopBgm();
    this.stageBuffers.clear();
    this.loadedStagePack = null;

    const loader = STAGE_PACK_LOADERS[packName];
    if (!loader) return;
    const mod = await loader();
    const packed = await loadVerifiedBinaryPack({
      pngUrl: mod.AUDIO_PACK_PNG,
      fallbackBase64: mod.AUDIO_PACK_B64,
      expectedCrc32: mod.AUDIO_PACK_CRC32,
    });
    await this._decodePackIntoMap(packed.bytes, mod.AUDIO_PACK_INDEX, this.stageBuffers);
    this.loadedStagePack = packName;
    this._recomputeMemoryEstimate();
  }

  async _decodePackIntoMap(blobBytes, indexObj, targetMap, onProgress = null) {
    const keys = Object.keys(indexObj);
    let done = 0;
    const batchSize = 8;
    for (let i = 0; i < keys.length; i += batchSize) {
      const batch = keys.slice(i, i + batchSize);
      await Promise.all(
        batch.map(async (id) => {
          const [offset, len] = indexObj[id];
          const slice = blobBytes.slice(offset, offset + len).buffer;
          try {
            const audioBuf = await this.ctx.decodeAudioData(slice);
            targetMap.set(id, audioBuf);
          } catch {
            // Skip undecodable clip gracefully rather than crashing renderer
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

  /** Starts looping BGM synced to AudioContext hardware clock. */
  startBgm(bgmId, offsetSec = 0) {
    if (!this.ctx) return false;
    this.stopBgm();
    const buf = this._getBuffer(bgmId);
    if (!buf) return false;

    const src = this.ctx.createBufferSource();
    src.buffer = buf;
    src.loop = true;
    src.connect(this.bgmGain);
    const startAt = this.ctx.currentTime + 0.03;
    const loopedOffset = offsetSec % Math.max(0.1, buf.duration);
    src.start(startAt, loopedOffset);

    this.bgmSource = src;
    this.bgmStartContextTime = startAt - offsetSec;
    this.bgmPausedOffset = offsetSec;
    this.lastSongSec = offsetSec;
    this.bgmPlaying = true;
    return true;
  }

  stopBgm() {
    if (this.bgmSource) {
      try {
        this.bgmSource.stop();
        this.bgmSource.disconnect();
      } catch {
        // Ignore already stopped
      }
      this.bgmSource = null;
    }
    this.bgmPlaying = false;
  }

  pause() {
    if (this.bgmPlaying) {
      this.bgmPausedOffset = this.getSyncedSongSec();
      this.stopBgm();
    }
    if (this.ctx && this.ctx.state === "running") {
      this.ctx.suspend().catch(() => {});
    }
  }

  async resume(bgmId = null) {
    if (this.ctx && this.ctx.state === "suspended") {
      await this.ctx.resume();
    }
    if (bgmId) {
      this.startBgm(bgmId, this.bgmPausedOffset);
    }
  }

  /**
   * Q25:A Dual-clock audio-synchronized song position using `getOutputTimestamp()`
   * + `outputLatency` + manual ±250ms calibration, strictly monotonic.
   */
  getSyncedSongSec() {
    if (!this.ctx || !this.bgmPlaying) return this.lastSongSec;
    let outputContextTime = this.ctx.currentTime;
    const outLat = typeof this.ctx.outputLatency === "number" ? this.ctx.outputLatency : 0;

    if (typeof this.ctx.getOutputTimestamp === "function") {
      const ts = this.ctx.getOutputTimestamp();
      if (ts && ts.contextTime > 0 && ts.performanceTime > 0) {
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
    if (rawSongSec > this.lastSongSec) {
      this.lastSongSec = rawSongSec;
    }
    return this.lastSongSec;
  }

  getReportedOutputLatencyMs() {
    if (!this.ctx) return 0;
    const out = typeof this.ctx.outputLatency === "number" ? this.ctx.outputLatency : 0;
    const base = typeof this.ctx.baseLatency === "number" ? this.ctx.baseLatency : 0;
    return Math.round((out + base) * 1000);
  }

  playSfx(id, playbackRate = 1.0, gainScale = 1.0) {
    if (!this.ctx || this.ctx.state !== "running") return;
    const buf = this._getBuffer(id);
    if (!buf) return;
    const src = this.ctx.createBufferSource();
    src.buffer = buf;
    src.playbackRate.value = playbackRate;
    const g = this.ctx.createGain();
    g.gain.value = gainScale;
    src.connect(g);
    g.connect(this.sfxGain);
    src.start(0);
  }

  /** Plays a character voice (or crossfaded dual voice for Novel Idea #2 Phonetic Drift hybrids!). */
  playVoice(primaryId, secondaryId = null, pitchShift = 1.0) {
    if (!this.ctx || this.ctx.state !== "running") return;
    const buf1 = this._getBuffer(primaryId);
    if (buf1) {
      const src1 = this.ctx.createBufferSource();
      src1.buffer = buf1;
      src1.playbackRate.value = pitchShift;
      src1.connect(this.voiceGain);
      src1.start(0);
    }
    if (secondaryId) {
      const buf2 = this._getBuffer(secondaryId);
      if (buf2) {
        const src2 = this.ctx.createBufferSource();
        src2.buffer = buf2;
        src2.playbackRate.value = Math.max(0.78, Math.min(1.28, pitchShift * 1.07));
        const g2 = this.ctx.createGain();
        g2.gain.value = 0.72;
        src2.connect(g2);
        g2.connect(this.voiceGain);
        src2.start(this.ctx.currentTime + 0.16);
      }
    }
  }

  /** Returns normalized [0..1] live voice envelope for 120Hz character jaw/mouth lip-sync (Q21:A). */
  sampleVoiceEnvelope() {
    if (!this.voiceAnalyser) return 0;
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
