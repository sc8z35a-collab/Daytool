// SPDX-License-Identifier: GPL-3.0-or-later
// Headless 120Hz Fixed-Timestep Deterministic Game Simulation Core (Q27:A)
// Zero DOM / Canvas / WebGL / WebAudio references. Fully testable in Node.js.
// Integrates:
//   - Q28:A Syllable Pad + End-of-Phrase Flick Inflection Input
//   - Q29:A Overheat <-> Haruyo Netsusama-sheet Rapid Cool-Down Counter Dual Rule
//   - Novel Idea #1: Headless 24x24 Thermal Cellular Automaton PDE (alpha = 0.18 < 0.25)
//   - Novel Idea #2: 2D Phonetic Drift Continuous Hybrid Summoning Matrix
//   - Novel Idea #3: Compact <= 64 KiB Deterministic Chaos Replay Recorder & Player

import { CHARACTERS, DIFFICULTIES, STAGES, TITLES, computeRank } from "./catalog.mjs";
import { generateStageChart } from "./charts.mjs";
import { resolvePhoneticDrift } from "./drift.mjs";
import { Xoshiro128StarStar, fnv1a32 } from "./prng.mjs";

export const FIXED_HZ = 120;
export const FIXED_DT = 1 / FIXED_HZ;
export const THERMAL_GRID_SIZE = 24;
export const MAX_REPLAY_BYTES = 64 * 1024;

const REPLAY_TEXT_ENCODER = new TextEncoder();
const MAX_ENDLESS_REPLAY_TICKS = FIXED_HZ * 600;

/** Novel Idea #1: Stable 2D Heat/Cryo PDE Cellular Automaton mirror (average temp in [-1, 1]). */
export class ThermalAutomaton2D {
  constructor(size = THERMAL_GRID_SIZE) {
    const safeSize = Number.isFinite(size) ? Math.max(2, Math.min(256, Math.floor(size))) : THERMAL_GRID_SIZE;
    this.size = safeSize;
    this.front = new Float32Array(safeSize * safeSize);
    this.back = new Float32Array(safeSize * safeSize);
    this.avgTemperature = 0;
  }

  reset(initialTemp = 0.12) {
    const t = Number.isFinite(initialTemp) ? Math.max(-1, Math.min(1, initialTemp)) : 0.12;
    this.front.fill(t);
    this.back.fill(t);
    this.avgTemperature = t;
  }

  inject(gx, gy, radius, delta) {
    if (!Number.isFinite(gx) || !Number.isFinite(gy) || !Number.isFinite(radius) || !Number.isFinite(delta)) {
      return;
    }
    if (radius < 0) return;
    const n = this.size;
    const r2 = radius * radius;
    const y0 = Math.max(0, Math.floor(gy - radius));
    const y1 = Math.min(n - 1, Math.ceil(gy + radius));
    const x0 = Math.max(0, Math.floor(gx - radius));
    const x1 = Math.min(n - 1, Math.ceil(gx + radius));
    for (let y = y0; y <= y1; y++) {
      for (let x = x0; x <= x1; x++) {
        const d2 = (x - gx) * (x - gx) + (y - gy) * (y - gy);
        if (d2 <= r2) {
          const w = 1 - Math.sqrt(d2) / (radius + 0.001);
          const idx = y * n + x;
          this.front[idx] = Math.max(-1, Math.min(1, this.front[idx] + delta * w));
        }
      }
    }
  }

  step(alpha = 0.18, decay = 0.996) {
    // Explicit 5-point stencil: strictly stable for alpha <= 0.25
    const a = Number.isFinite(alpha) ? Math.min(0.24, Math.max(0.01, alpha)) : 0.18;
    const d = Number.isFinite(decay) ? Math.min(1.0, Math.max(0.0, decay)) : 0.996;
    const n = this.size;
    const src = this.front;
    const dst = this.back;
    let sum = 0;
    for (let y = 0; y < n; y++) {
      const ym = y > 0 ? y - 1 : 0;
      const yp = y < n - 1 ? y + 1 : n - 1;
      for (let x = 0; x < n; x++) {
        const xm = x > 0 ? x - 1 : 0;
        const xp = x < n - 1 ? x + 1 : n - 1;
        const c = src[y * n + x];
        const lap = src[y * n + xm] + src[y * n + xp] + src[ym * n + x] + src[yp * n + x] - 4 * c;
        const next = Math.max(-1, Math.min(1, (c + a * lap) * d));
        dst[y * n + x] = next;
        sum += next;
      }
    }
    this.front = dst;
    this.back = src;
    this.avgTemperature = sum / (n * n);
    return this.avgTemperature;
  }
}

function computeReplayChecksum(obj) {
  return fnv1a32(
    `${JSON.stringify(obj.events)}|${obj.seedHex}|${obj.stageId}|${obj.difficultyId}|${obj.score}|${obj.rank}|${obj.maxCombo}|${obj.durationTicks || 0}`,
  );
}

/** Novel Idea #3: Compact deterministic input replay recorder (bounded strictly <= 64 KiB). */
export class ChaosReplayRecorder {
  constructor(meta) {
    const safeStage = STAGES.some((s) => s.id === meta?.stageId) ? meta.stageId : STAGES[0].id;
    const safeDiff = Object.hasOwn(DIFFICULTIES, meta?.difficultyId) ? meta.difficultyId : "normal";
    this.meta = {
      v: 1,
      stageId: safeStage,
      difficultyId: safeDiff,
      seedHex: String(meta?.seedHex ?? "").slice(0, 64),
      createdAt: Number.isFinite(meta?.createdAt) ? Math.floor(meta.createdAt) : 0,
    };
    this.events = []; // [tick, pad, flickCode]
  }

  record(tick, pad, flick) {
    if (this.events.length >= 4096) return;
    const prevTick = this.events.length > 0 ? this.events[this.events.length - 1][0] : 0;
    const rawTick = Number.isFinite(tick) ? Math.floor(tick) : prevTick;
    const safeTick = Math.max(prevTick, Math.min(MAX_ENDLESS_REPLAY_TICKS, Math.max(0, rawTick)));
    const safePad = ((pad | 0) % 4 + 4) % 4;
    const fc = flick === "down" ? 1 : flick === "up" ? 2 : 0;
    this.events.push([safeTick, safePad, fc]);
  }

  serializeCapped(summary = {}) {
    const safeScore = Number.isFinite(summary.score) && summary.score >= 0 ? Math.floor(summary.score) : 0;
    const safeRank =
      typeof summary.rank === "string" && summary.rank.length > 0 && summary.rank.length <= 4 && !summary.rank.includes("|")
        ? summary.rank
        : "C";
    const safeMaxCombo =
      Number.isInteger(summary.maxCombo) && summary.maxCombo >= 0 ? summary.maxCombo : 0;
    const safeDuration =
      Number.isInteger(summary.durationTicks) && summary.durationTicks > 0
        ? Math.min(MAX_ENDLESS_REPLAY_TICKS, summary.durationTicks)
        : 0;
    const makePayload = (evCount) => {
      const obj = {
        ...this.meta,
        score: safeScore,
        rank: safeRank,
        maxCombo: safeMaxCombo,
        durationTicks: safeDuration,
        checksum: 0,
        events: this.events.slice(0, evCount),
      };
      obj.checksum = computeReplayChecksum(obj);
      return JSON.stringify(obj);
    };
    const byteCap = MAX_REPLAY_BYTES - 128;
    let json = makePayload(this.events.length);
    if (REPLAY_TEXT_ENCODER.encode(json).length <= byteCap) {
      return json;
    }
    let lo = 0;
    let hi = this.events.length;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      const cand = makePayload(mid);
      if (REPLAY_TEXT_ENCODER.encode(cand).length <= byteCap) {
        lo = mid;
        json = cand;
      } else {
        hi = mid - 1;
      }
    }
    return makePayload(lo);
  }

  static parseVerified(rawJson) {
    if (typeof rawJson !== "string" || REPLAY_TEXT_ENCODER.encode(rawJson).length > MAX_REPLAY_BYTES) {
      throw new Error("INVALID_REPLAY_SIZE");
    }
    const obj = JSON.parse(rawJson);
    if (
      !obj ||
      typeof obj !== "object" ||
      Array.isArray(obj) ||
      obj.v !== 1 ||
      typeof obj.stageId !== "string" ||
      !STAGES.some((s) => s.id === obj.stageId) ||
      typeof obj.difficultyId !== "string" ||
      !Object.hasOwn(DIFFICULTIES, obj.difficultyId) ||
      typeof obj.seedHex !== "string" ||
      obj.seedHex.length > 128 ||
      obj.seedHex.includes("|") ||
      typeof obj.score !== "number" ||
      !Number.isFinite(obj.score) ||
      obj.score < 0 ||
      typeof obj.rank !== "string" ||
      obj.rank.length === 0 ||
      obj.rank.length > 4 ||
      obj.rank.includes("|") ||
      typeof obj.maxCombo !== "number" ||
      !Number.isInteger(obj.maxCombo) ||
      obj.maxCombo < 0 ||
      (obj.durationTicks !== undefined &&
        (!Number.isInteger(obj.durationTicks) ||
          obj.durationTicks < 0 ||
          obj.durationTicks > MAX_ENDLESS_REPLAY_TICKS)) ||
      !Array.isArray(obj.events) ||
      obj.events.length > 4096
    ) {
      throw new Error("INVALID_REPLAY_FORMAT");
    }
    let prevTick = 0;
    for (const ev of obj.events) {
      if (
        !Array.isArray(ev) ||
        ev.length !== 3 ||
        !Number.isInteger(ev[0]) ||
        ev[0] < prevTick ||
        ev[0] > MAX_ENDLESS_REPLAY_TICKS ||
        !Number.isInteger(ev[1]) ||
        ev[1] < 0 ||
        ev[1] > 3 ||
        !Number.isInteger(ev[2]) ||
        ev[2] < 0 ||
        ev[2] > 2
      ) {
        throw new Error("INVALID_REPLAY_EVENT");
      }
      prevTick = ev[0];
    }
    const expected = computeReplayChecksum(obj);
    if (obj.checksum !== expected) {
      throw new Error("REPLAY_CHECKSUM_MISMATCH");
    }
    return obj;
  }
}

const FLICK_FROM_CODE = ["none", "down", "up"];

/** Main 120Hz headless deterministic simulation engine. */
export class HarunCallSimulation {
  constructor({ stageId = "stage1", difficultyId = "normal", seedHex = "0123456789abcdef0123456789abcdef" } = {}) {
    this.stage = STAGES.find((s) => s.id === stageId) || STAGES[0];
    this.difficulty = Object.hasOwn(DIFFICULTIES, difficultyId) ? DIFFICULTIES[difficultyId] : DIFFICULTIES.normal;
    this.seedHex = String(seedHex ?? "0123456789abcdef0123456789abcdef").slice(0, 64);
    this.prng = new Xoshiro128StarStar(this.seedHex);
    this.thermal = new ThermalAutomaton2D(THERMAL_GRID_SIZE);
    this.recorder = new ChaosReplayRecorder({
      stageId: this.stage.id,
      difficultyId: this.difficulty.id,
      seedHex: this.seedHex,
    });
    this.reset();
  }

  reset() {
    this.prng.reseedHex(this.seedHex);
    this.thermal.reset(0.15);
    this.recorder.events = [];
    this.tick = 0;
    this.songSec = 0;
    this.finished = false;
    this.score = 0;
    this.combo = 0;
    this.maxCombo = 0;
    this.heat = 15; // 0..100; 75..99 = High Heat Cool-Down Counter Window!
    this.feverTicks = 0;
    this.overheatLockTicks = 0;
    this.coolDownCounters = 0;
    this.perfectCount = 0;
    this.goodCount = 0;
    this.missCount = 0;
    this.misSummonActive = null; // { charId, expireTick }
    this.activeSummon = {
      isHybrid: false,
      charId: "harun",
      parts: { body: "harun", head: "harun", accessory: "harun", prop: "harun", jaw: "harun" },
      nameJa: CHARACTERS.harun.nameJa,
      lineJa: "呼んだ？",
      element: "gold",
      spawnTick: 0,
    };
    this.discoveredChars = new Set(["player", "harun"]);
    this.discoveredHybrids = new Map();
    this.pendingEvents = [];
    this.phraseDriftAcc = { sumDx: 0, count: 0 };
    this.endlessChunkIndex = 0;
    this.chart = generateStageChart(this.stage.id, this.difficulty.id, this.prng, 0, 16);
    this.nextNoteCursor = 0;
  }

  consumeEvents() {
    const out = this.pendingEvents;
    this.pendingEvents = [];
    return out;
  }

  _emit(type, payload) {
    this.pendingEvents.push({ type, tick: this.tick, songSec: this.songSec, ...payload });
  }

  /** Executes exactly one 120Hz fixed simulation tick (dt = 1/120s). */
  stepFixed(externalSongSec = null) {
    if (this.finished) return;
    this.tick += 1;
    const validExternal =
      typeof externalSongSec === "number" && Number.isFinite(externalSongSec) && externalSongSec >= 0;
    this.songSec = validExternal ? Math.max(this.songSec, externalSongSec) : this.tick * FIXED_DT;

    if (this.feverTicks > 0) this.feverTicks -= 1;
    if (this.overheatLockTicks > 0) this.overheatLockTicks -= 1;

    // Passive heat decay (~0.54%/sec) and 2D Thermal Automaton diffusion every 4 ticks (30Hz PDE)
    this.heat = Math.max(0, this.heat - 0.0045);
    if (this.tick % 4 === 0) {
      this.thermal.step(0.18, 0.996);
    }

    // Expire active mis-summon tsukkomi window
    if (this.misSummonActive && this.tick >= this.misSummonActive.expireTick) {
      this.misSummonActive = null;
    }

    // Check missed notes past the good judgment window
    const goodSec = this.difficulty.goodMs / 1000;
    while (this.nextNoteCursor < this.chart.notes.length) {
      const note = this.chart.notes[this.nextNoteCursor];
      if (note.judged) {
        this.nextNoteCursor++;
        continue;
      }
      if (this.songSec > note.targetSec + goodSec) {
        note.judged = true;
        note.judgment = "miss";
        this.nextNoteCursor++;
        this._handleMiss(note);
      } else {
        break;
      }
    }

    // Endless chunk append
    if (this.stage.endless && this.songSec >= this.chart.totalDurationSec - 4.0) {
      this.endlessChunkIndex++;
      const startBar = this.endlessChunkIndex * 16;
      const more = generateStageChart(this.stage.id, this.difficulty.id, this.prng, startBar, 16);
      const offsetSec = this.chart.totalDurationSec;
      for (const n of more.notes) {
        n.targetSec += offsetSec;
        n.responseSec += offsetSec;
        this.chart.notes.push(n);
      }
      this.chart.totalDurationSec += more.totalDurationSec;
      this.chart.bpm = more.bpm;
      this._emit("endless_speedup", { bpm: more.bpm });
    }

    // Non-endless stage completion
    if (!this.stage.endless && this.songSec >= this.chart.totalDurationSec) {
      this.finished = true;
      this._emit("stage_complete", this.getSummary());
    }
  }

  /** Handles player pad tap (0..3) + optional flick ('none'|'down'|'up'). */
  handleInput(pad, flick = "none", record = true) {
    if (this.finished) return null;
    const safePad = ((pad | 0) % 4 + 4) % 4;
    const safeFlick = flick === "down" || flick === "up" ? flick : "none";
    if (record) this.recorder.record(this.tick, safePad, safeFlick);

    // Quick Tsukkomi recovery when a comedic mis-summon is lingering on stage
    if (safeFlick === "up" && this.misSummonActive) {
      const targetId = this.misSummonActive.charId;
      this.misSummonActive = null;
      this.score += Math.round(350 * this.difficulty.scoreMult);
      this._emit("tsukkomi_shatter", { charId: targetId, lineJa: "ちがう！" });
    }

    const perfSec = this.difficulty.perfectMs / 1000;
    const goodSec = this.difficulty.goodMs / 1000;

    // Find closest unjudged note within +/- goodSec
    let bestNote = null;
    let bestDelta = Infinity;
    for (let i = this.nextNoteCursor; i < Math.min(this.chart.notes.length, this.nextNoteCursor + 8); i++) {
      const n = this.chart.notes[i];
      if (n.judged) continue;
      const dt = this.songSec - n.targetSec;
      if (Math.abs(dt) <= goodSec && Math.abs(dt) < Math.abs(bestDelta)) {
        bestDelta = dt;
        bestNote = n;
      }
    }

    this._emit("pad_tap", { pad: safePad, flick: safeFlick, syllable: bestNote?.syllable || ["あっ", "らー", "や", "な"][safePad] });

    if (!bestNote) {
      return { judgment: "empty", pad: safePad, flick: safeFlick };
    }

    const padMatched = bestNote.pad === safePad || this.difficulty.flickAssist;
    const absDt = Math.abs(bestDelta);
    const dx = Math.max(-1, Math.min(1, bestDelta / goodSec));

    let judgment = "good";
    if (padMatched && absDt <= perfSec) {
      judgment = "perfect";
      this.perfectCount++;
    } else if (padMatched) {
      judgment = "good";
      this.goodCount++;
    } else {
      judgment = "good"; // Wrong syllable pad shifts Phonetic Drift rather than hard-killing fun!
      this.goodCount++;
    }

    bestNote.judged = true;
    bestNote.judgment = judgment;
    this.combo += 1;
    if (this.combo > this.maxCombo) this.maxCombo = this.combo;

    const heatMult = 1 + Math.min(1.5, (this.heat / 100) * 1.5);
    const feverMult = this.feverTicks > 0 ? 3.0 : 1.0;
    const basePts = judgment === "perfect" ? 180 : 110;
    this.score += Math.round(basePts * heatMult * feverMult * this.difficulty.scoreMult);

    this.phraseDriftAcc.sumDx += padMatched ? dx : dx + (safePad > bestNote.pad ? 0.55 : -0.55);
    this.phraseDriftAcc.count += 1;

    this._emit("note_judge", {
      noteId: bestNote.id,
      pad: safePad,
      judgment,
      deltaMs: Math.round(bestDelta * 1000),
      combo: this.combo,
      syllable: bestNote.syllable,
    });

    if (bestNote.isPhraseEnd) {
      const avgDx = this.phraseDriftAcc.count > 0 ? this.phraseDriftAcc.sumDx / this.phraseDriftAcc.count : dx;
      this.phraseDriftAcc = { sumDx: 0, count: 0 };
      const assistedFlick = bestNote.assistFlick || bestNote.requiredFlick || "none";
      const effectiveFlick = this.difficulty.flickAssist && safeFlick === "none" ? assistedFlick : safeFlick;
      let dy = 0;
      if (bestNote.requiredFlick === "down" && effectiveFlick !== "down") dy = 0.65;
      else if (bestNote.requiredFlick === "up" && effectiveFlick !== "up") dy = -0.65;
      else if (bestNote.requiredFlick === "none" && effectiveFlick === "down") dy = -0.5;
      else if (bestNote.requiredFlick === "none" && effectiveFlick === "up") dy = 0.5;
      this._triggerSummon(bestNote.intent, effectiveFlick, avgDx, dy);
    }

    return { judgment, deltaMs: Math.round(bestDelta * 1000), combo: this.combo };
  }

  _triggerSummon(targetIntent, actualFlick, dx, dy) {
    const summon = resolvePhoneticDrift({
      dx,
      dy,
      targetIntent,
      actualFlick,
      heat: this.heat,
      combo: this.combo,
      prng: this.prng,
    });

    this.activeSummon = { ...summon, spawnTick: this.tick };
    this.discoveredChars.add(summon.charId);
    if (summon.isHybrid && summon.hybridId) {
      this.discoveredHybrids.set(summon.hybridId, {
        hybridId: summon.hybridId,
        nameJa: summon.nameJa,
        lineJa: summon.lineJa,
        parts: summon.parts,
      });
    }

    // Q29:A Strategic Dual Rule — High-Heat Rapid Cool-Down Counter!
    let coolDownTriggered = false;
    if ((summon.charId === "netsusama" || summon.element === "cryo") && this.heat >= 75) {
      coolDownTriggered = true;
      this.coolDownCounters += 1;
      this.feverTicks = FIXED_HZ * 6; // 6 seconds x3.0 Cryo Fever!
      this.heat = Math.max(8, this.heat - 52);
      this.score += Math.round(1600 * this.difficulty.scoreMult);
      this.thermal.inject(12, 12, 10, -1.35);
      this._emit("cooldown_counter", {
        charId: summon.charId,
        nameJa: summon.nameJa,
        lineJa: "急速冷却！こんにちは！",
        heat: this.heat,
      });
    } else {
      this.heat = Math.max(0, Math.min(100, this.heat + summon.heatDelta));
      const feverMult = this.feverTicks > 0 ? 3.0 : 1.0;
      this.score += Math.round(summon.scoreBonus * feverMult * this.difficulty.scoreMult);
      if (summon.element === "cryo") {
        this.thermal.inject(12, 12, 7, -0.85);
      } else if (summon.element === "gold" || summon.element === "heat") {
        this.thermal.inject(12, 12, 7, 0.85);
      }
    }

    // Overheat 100% penalty
    if (this.heat >= 100) {
      this.heat = 55;
      this.combo = Math.floor(this.combo / 2);
      this.overheatLockTicks = FIXED_HZ * 2;
      this.thermal.inject(12, 12, 11, 1.0);
      this._emit("overheat_burst", { heat: this.heat, combo: this.combo });
    }

    if (summon.kind === "mis_summon" || summon.kind === "hybrid_drift") {
      this.misSummonActive = { charId: summon.charId, expireTick: this.tick + FIXED_HZ * 2 };
    }

    this._emit("summon", {
      summon,
      coolDownTriggered,
      heat: this.heat,
      avgTemperature: this.thermal.avgTemperature,
      score: this.score,
      combo: this.combo,
    });
  }

  _handleMiss(note) {
    this.missCount += 1;
    this.combo = 0;
    this.phraseDriftAcc = { sumDx: 0, count: 0 };
    this._emit("note_miss", { noteId: note.id, pad: note.pad });

    if (note.isPhraseEnd) {
      // Missed end of call triggers comedic mis-summon!
      this._triggerSummon(note.intent, "none", 0.92, 0.5);
    }
  }

  getAccuracy() {
    const total = this.perfectCount + this.goodCount + this.missCount;
    if (total === 0) return 1.0;
    return (this.perfectCount + this.goodCount * 0.65) / total;
  }

  getSummary() {
    const accuracy = this.getAccuracy();
    const rank = computeRank(this.score, accuracy, this.maxCombo);
    const unlockedTitles = [];
    if (!this.stage.endless && this.finished) unlockedTitles.push("first_call");
    if (this.coolDownCounters >= 3) unlockedTitles.push("cryo_master");
    if (this.maxCombo >= 50) unlockedTitles.push("combo_50");
    if (this.discoveredHybrids.size >= 5) unlockedTitles.push("hybrid_collector");
    if (this.discoveredChars.size >= 10) unlockedTitles.push("bestiary_all");
    if (rank === "S+") unlockedTitles.push("rank_s_plus");

    return {
      stageId: this.stage.id,
      difficultyId: this.difficulty.id,
      score: this.score,
      rank,
      accuracy: Number(accuracy.toFixed(4)),
      maxCombo: this.maxCombo,
      perfectCount: this.perfectCount,
      goodCount: this.goodCount,
      missCount: this.missCount,
      coolDownCounters: this.coolDownCounters,
      discoveredChars: Array.from(this.discoveredChars).sort(),
      discoveredHybrids: Array.from(this.discoveredHybrids.values()),
      unlockedTitles: unlockedTitles.filter((t) => TITLES.some((x) => x.id === t)),
      replayJson: this.recorder.serializeCapped({
        score: this.score,
        rank,
        maxCombo: this.maxCombo,
        durationTicks: this.tick,
      }),
    };
  }
}

/** Replays a recorded Chaos Replay deterministically on the headless core. */
export function simulateChaosReplay(rawReplayJson) {
  const data = ChaosReplayRecorder.parseVerified(rawReplayJson);
  const sim = new HarunCallSimulation({
    stageId: data.stageId,
    difficultyId: data.difficultyId,
    seedHex: data.seedHex,
  });
  let evIdx = 0;
  let maxTicks = Math.ceil((sim.chart.totalDurationSec + 1) * FIXED_HZ);
  if (sim.stage.endless) {
    if (Number.isInteger(data.durationTicks) && data.durationTicks > 0) {
      maxTicks = Math.min(MAX_ENDLESS_REPLAY_TICKS, data.durationTicks);
    } else {
      const lastEvTick = data.events.reduce((mx, ev) => (ev[0] > mx ? ev[0] : mx), 0);
      maxTicks = Math.min(MAX_ENDLESS_REPLAY_TICKS, Math.max(maxTicks, lastEvTick + FIXED_HZ * 2));
    }
  }
  for (let t = 1; t <= maxTicks && !sim.finished; t++) {
    sim.stepFixed(null);
    while (evIdx < data.events.length && data.events[evIdx][0] <= sim.tick) {
      const [, pad, flickCode] = data.events[evIdx++];
      sim.handleInput(pad, FLICK_FROM_CODE[flickCode] || "none", false);
    }
  }
  return sim.getSummary();
}
