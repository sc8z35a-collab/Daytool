// SPDX-License-Identifier: GPL-3.0-or-later
// Deterministic BPM-locked syllable call & response chart generator for all stages.

import { DIFFICULTIES, STAGES } from "./catalog.mjs";

const CALL_PHRASES = Object.freeze({
  gold: [
    { syllables: ["あっ", "らー", "や", "な"], pads: [0, 1, 2, 3], flick: "none", label: "あっらーやな！" },
    { syllables: ["あっ", "らー", "しー", "ど"], pads: [0, 1, 3, 2], flick: "none", label: "あっらーしーど！" },
  ],
  cryo: [
    { syllables: ["はー", "るー", "よ", "↓"], pads: [0, 1, 2, 3], flick: "down", label: "はーるーよ！（冷却）" },
    { syllables: ["ね", "つ", "さ", "ま↓"], pads: [1, 2, 0, 3], flick: "down", label: "ねつさま↓（冷却）" },
  ],
  tsukkomi: [
    { syllables: ["ち", "が", "う", "↑"], pads: [2, 1, 3, 0], flick: "up", label: "ちがう↑（ツッコミ）" },
  ],
});

/**
 * Generates a deterministic array of note events for a stage + difficulty.
 * Each phrase has 4 syllable notes spaced on half-beats/quarter-beats, followed by a
 * response beat where Harun al-Rashid or Haruyo Netsusama-sheet answers!
 */
export function generateStageChart(stageId, difficultyId, prng, endlessStartBar = 0, endlessBars = 16) {
  const stage = STAGES.find((s) => s.id === stageId) || STAGES[0];
  const diff = Object.hasOwn(DIFFICULTIES, difficultyId) ? DIFFICULTIES[difficultyId] : DIFFICULTIES.normal;

  const safeStartBar = Math.max(0, Number.isFinite(endlessStartBar) ? Math.floor(endlessStartBar) : 0);
  const safeEndlessBars = Math.max(2, Number.isFinite(endlessBars) ? Math.floor(endlessBars) : 16);

  const rawBpm = stage.endless ? stage.bpm + Math.floor(safeStartBar / 16) * 8 : stage.bpm;
  const baseBpm = Math.max(40, Math.min(300, rawBpm));
  const beatSec = 60 / baseBpm;
  const totalBars = stage.endless ? safeEndlessBars : Math.floor(stage.durationSec / (beatSec * 4));
  const notes = [];
  let nextId = safeStartBar * 16 + 1;

  // Phrase cadence: every 2 bars (8 beats) -> 4 beats player call + 4 beats character response
  // At expert/chaos or later stages, denser double-time phrases appear!
  const leadInBeats = stage.endless && safeStartBar > 0 ? 0 : 4;
  let goldStreak = 0;

  for (let bar = 0; bar < totalBars; bar += 2) {
    const absBar = safeStartBar + bar;
    const phraseStartBeat = leadInBeats + bar * 4;

    // Decide phrase intent deterministically:
    // Every 4th gold phrase encourages a Cryo Cool-Down counter ("はーるーよ↓")!
    let intent = "gold";
    if (goldStreak >= 3) {
      intent = "cryo";
      goldStreak = 0;
    } else if ((stage.index >= 1 || stage.endless) && absBar % 10 === 6) {
      intent = "tsukkomi";
    } else {
      goldStreak++;
    }

    const pool = CALL_PHRASES[intent];
    const tpl = prng ? prng.pick(pool) : pool[absBar % pool.length];

    // Syllable spacing scales by difficulty and stage
    const spacingBeats =
      diff.id === "chaos"
        ? 0.5
        : diff.id === "expert"
          ? stage.index >= 1
            ? 0.5
            : 0.75
          : diff.id === "easy"
            ? 1.0
            : 0.75;

    const phraseId = `ph_${absBar}`;
    for (let s = 0; s < 4; s++) {
      const isFinal = s === 3;
      const targetBeat = phraseStartBeat + s * spacingBeats;
      const assistFlick = isFinal ? tpl.flick : "none";
      const requiredFlick = isFinal ? (diff.flickAssist ? "none" : tpl.flick) : "none";
      notes.push({
        id: nextId++,
        phraseId,
        syllableIndex: s,
        isPhraseEnd: isFinal,
        syllable: tpl.syllables[s],
        phraseLabel: tpl.label,
        pad: tpl.pads[s],
        intent,
        requiredFlick,
        assistFlick,
        targetSec: targetBeat * beatSec,
        responseSec: (phraseStartBeat + 4 * spacingBeats + 0.5) * beatSec,
        judged: false,
        judgment: null,
      });
    }
  }

  const tailBeats = stage.endless && safeStartBar > 0 ? 0 : 2;
  return {
    stageId: stage.id,
    difficultyId: diff.id,
    bpm: baseBpm,
    beatSec,
    totalDurationSec: (leadInBeats + totalBars * 4 + tailBeats) * beatSec,
    notes,
  };
}
