// SPDX-License-Identifier: GPL-3.0-or-later
// Novel Idea #2: 2D Phonetic Drift Summoning Matrix (continuous timing x inflection space)
// Maps (dx = timing drift, dy = flick/inflection drift) to canonical OR emergent hybrid
// voxel characters (zero-clipping hierarchical part composition + dual-voice blend).

import { CHARACTERS, SOCKET_RULES } from "./catalog.mjs";

const HYBRID_PREFIXES = Object.freeze({
  harun: "ハールーン",
  netsusama: "ハールーヨ",
  harun_sleepy: "ネボケ",
  hokkairo: "ホッカ",
  napolitan: "アッラーヤ",
  scribe_bot: "キカイ",
  fan_rasheed: "ソウフウ",
  tsubo_seed: "ツボオシ",
  carpet_delivery: "ソラトブ",
  player: "ヨビテ",
});

const HYBRID_SUFFIXES = Object.freeze({
  harun: "アッラシード",
  netsusama: "ネツサマシート",
  harun_sleepy: "パジャマ",
  hokkairo: "カイロ",
  napolitan: "ナポリタン",
  scribe_bot: "書記ロボ",
  fan_rasheed: "扇風機",
  tsubo_seed: "ツボ師",
  carpet_delivery: "カーペット便",
  player: "コール",
});

const HYBRID_SPEECH_A = Object.freeze({
  harun: "呼んだ",
  netsusama: "こんにちは",
  harun_sleepy: "いま呼んだ",
  hokkairo: "あったかい",
  napolitan: "大盛り",
  scribe_bot: "記録",
  fan_rasheed: "強風",
  tsubo_seed: "効きます",
  carpet_delivery: "置き配",
});

const HYBRID_SPEECH_B = Object.freeze({
  harun: "ぞ！",
  netsusama: "、貼りますよ",
  harun_sleepy: "……zzZ",
  hokkairo: "よ！",
  napolitan: "です！",
  scribe_bot: "しました",
  fan_rasheed: "でお届け！",
  tsubo_seed: "か？",
  carpet_delivery: "完了です！",
});

/**
 * Resolves a completed call phrase into either a canonical character or a Phonetic Drift
 * emergent hybrid fusion.
 *
 * @param {object} params
 * @param {number} params.dx          Timing drift in [-1, 1] (-1 = early, 0 = exact, +1 = late)
 * @param {number} params.dy          Inflection/flick drift in [-1, 1] (-1 = down/cool, 0 = neutral, +1 = up/strong)
 * @param {"gold"|"cryo"|"tsukkomi"} params.targetIntent Expected phrase intent
 * @param {"none"|"down"|"up"} params.actualFlick Actual player flick
 * @param {number} params.heat        Current palace heat in [0, 100]
 * @param {number} params.combo       Current combo
 * @param {import("./prng.mjs").Xoshiro128StarStar} params.prng
 */
export function resolvePhoneticDrift({ dx, dy, targetIntent, actualFlick, heat, combo, prng }) {
  const safeDx = Number.isFinite(dx) ? Math.max(-1, Math.min(1, dx)) : 0;
  const safeDy = Number.isFinite(dy) ? Math.max(-1, Math.min(1, dy)) : 0;
  const safeHeat = Number.isFinite(heat) ? Math.max(0, Math.min(100, heat)) : 0;
  const safeCombo = Number.isFinite(combo) ? Math.max(0, Math.floor(combo)) : 0;
  const absX = Math.abs(safeDx);
  const absY = Math.abs(safeDy);
  const radial = Math.hypot(absX, absY);

  // Special bonus triggers on high combos / exact timing
  if (radial < 0.22 && safeCombo > 0 && safeCombo % 50 === 0) {
    return makeCanonical("scribe_bot", "bonus", safeDx, safeDy, prng);
  }
  if (radial < 0.22 && targetIntent === "gold" && safeHeat >= 65 && safeCombo >= 24 && safeCombo % 24 === 0) {
    return makeCanonical("carpet_delivery", "bonus", safeDx, safeDy, prng);
  }

  // Exact or near-exact canonical call
  if (targetIntent === "gold" && actualFlick !== "down" && absX < 0.38) {
    return makeCanonical("harun", "canonical", safeDx, safeDy, prng);
  }
  if ((targetIntent === "cryo" || actualFlick === "down") && absX < 0.42) {
    if (actualFlick === "up" && safeHeat >= 50) {
      return makeCanonical("fan_rasheed", "cryo_bonus", safeDx, safeDy, prng);
    }
    if (actualFlick === "down") {
      return makeCanonical("netsusama", "canonical_cryo", safeDx, safeDy, prng);
    }
  }
  if (targetIntent === "tsukkomi" && actualFlick === "up" && absX < 0.5) {
    return makeCanonical("fan_rasheed", "tsukkomi_clear", safeDx, safeDy, prng);
  }

  // Mid-band drift -> Novel Idea #2: Continuous Hybrid Fusion!
  if (radial >= 0.36 && radial <= 0.84) {
    const primary = safeDx < -0.2 ? "harun_sleepy" : actualFlick === "down" ? "netsusama" : "harun";
    let secondary;
    if (safeDy < -0.25) {
      secondary = safeHeat >= 65 ? "netsusama" : "fan_rasheed";
    } else if (safeDy > 0.25) {
      secondary = safeHeat >= 70 ? "hokkairo" : "napolitan";
    } else if (safeDx > 0.35) {
      secondary = "tsubo_seed";
    } else {
      secondary = primary === "harun" ? "netsusama" : "harun";
    }
    if (secondary === primary) {
      secondary = primary === "harun" ? "netsusama" : "harun";
    }
    const accPool = ["harun", "netsusama", "hokkairo", "scribe_bot", "carpet_delivery", "fan_rasheed"];
    const accChar = prng ? prng.pick(accPool) : secondary;
    const cA = CHARACTERS[primary];
    const cB = CHARACTERS[secondary];
    const hybridId = `hyb_${primary}_${secondary}_${accChar}`;
    const nameJa = `${HYBRID_PREFIXES[primary] || cA.shortJa}・${HYBRID_SUFFIXES[secondary] || cB.shortJa}`;
    const lineJa = `${HYBRID_SPEECH_A[primary] || "呼んだ"}…${HYBRID_SPEECH_B[secondary] || "こんにちは"}`;
    const voiceA = prng ? prng.pick(cA.voices) : cA.voices[0];
    const voiceB = prng ? prng.pick(cB.voices) : cB.voices[0];

    return {
      isHybrid: true,
      kind: "hybrid_drift",
      charId: primary,
      secondaryCharId: secondary,
      hybridId,
      nameJa,
      lineJa,
      parts: {
        body: secondary,
        head: primary,
        accessory: accChar,
        prop: secondary,
        jaw: primary,
      },
      voicePrimary: voiceA,
      voiceSecondary: voiceB,
      pitchShift: 1.0 + Math.max(-0.18, Math.min(0.18, safeDy * 0.14 - safeDx * 0.08)),
      heatDelta: Math.round((cA.heatDelta + cB.heatDelta) * 0.5),
      scoreBonus: Math.round((cA.scoreBonus + cB.scoreBonus) * 0.65),
      element: cB.element === "cryo" || cA.element === "cryo" ? "cryo" : cA.element,
      driftCoord: [Number(safeDx.toFixed(3)), Number(safeDy.toFixed(3))],
    };
  }

  // Extreme drift -> Comedic Mis-Summon
  let misId = "napolitan";
  if (safeDx < -0.45) {
    misId = "harun_sleepy";
  } else if (safeDx > 0.45) {
    misId = "tsubo_seed";
  } else if (safeHeat >= 60 && actualFlick !== "down") {
    misId = "hokkairo";
  } else if (actualFlick === "down") {
    misId = "netsusama";
  }
  return makeCanonical(misId, misId === "netsusama" ? "canonical_cryo" : "mis_summon", safeDx, safeDy, prng);
}

function makeCanonical(charId, kind, dx, dy, prng) {
  const c = Object.hasOwn(CHARACTERS, charId) ? CHARACTERS[charId] : CHARACTERS.harun;
  const lineJa = prng ? prng.pick(c.lines) : c.lines[0];
  const voicePrimary = prng ? prng.pick(c.voices) : c.voices[0];
  return {
    isHybrid: false,
    kind,
    charId: c.id,
    secondaryCharId: null,
    hybridId: null,
    nameJa: c.nameJa,
    lineJa,
    parts: {
      body: c.id,
      head: c.id,
      accessory: c.id,
      prop: c.id,
      jaw: c.id,
    },
    voicePrimary,
    voiceSecondary: null,
    pitchShift: 1.0,
    heatDelta: c.heatDelta,
    scoreBonus: c.scoreBonus,
    element: c.element,
    driftCoord: [Number(dx.toFixed(3)), Number(dy.toFixed(3))],
  };
}

/**
 * Verifies every character's hierarchical part bounding boxes obey SOCKET_RULES
 * so ANY arbitrary hybrid combination (10 x 10 x 10 x 10 = 10,000 fusions) has
 * guaranteed zero inter-part voxel clipping.
 */
export function verifyAllHybridSocketBounds(voxelCatalog) {
  const errors = [];
  const chars = voxelCatalog?.characters || {};
  const ids = Object.keys(chars);
  for (const cid of ids) {
    const parts = chars[cid]?.parts;
    if (!parts || typeof parts !== "object") {
      errors.push(`${cid}: missing parts map`);
      continue;
    }
    for (const [partKey, rule] of Object.entries(SOCKET_RULES)) {
      const p = parts[partKey];
      if (!p || p.vertexCount === 0) continue;
      if (!Array.isArray(p.bbox) || p.bbox.length !== 6) {
        errors.push(`${cid}.${rule.name} invalid bbox`);
        continue;
      }
      const [minX, minY, minZ, maxX, maxY, maxZ] = p.bbox;
      if (rule.minY !== undefined && minY < rule.minY) {
        errors.push(`${cid}.${rule.name} minY=${minY} < ${rule.minY}`);
      }
      if (rule.maxY !== undefined && maxY > rule.maxY) {
        errors.push(`${cid}.${rule.name} maxY=${maxY} > ${rule.maxY}`);
      }
      if (rule.minX !== undefined && minX < rule.minX) {
        errors.push(`${cid}.${rule.name} minX=${minX} < ${rule.minX}`);
      }
      if (rule.maxX !== undefined && maxX > rule.maxX) {
        errors.push(`${cid}.${rule.name} maxX=${maxX} > ${rule.maxX}`);
      }
      if (rule.maxAbsX !== undefined && (Math.abs(minX) > rule.maxAbsX || Math.abs(maxX) > rule.maxAbsX)) {
        errors.push(`${cid}.${rule.name} absX exceeds ${rule.maxAbsX}: [${minX},${maxX}]`);
      }
      if (rule.minZ !== undefined && minZ < rule.minZ) {
        errors.push(`${cid}.${rule.name} minZ=${minZ} < ${rule.minZ}`);
      }
    }
  }

  // Pairwise body(0) vs head(1) vs accessory(2) vs prop(3) separation check across all pairs
  for (const a of ids) {
    const partsA = chars[a]?.parts;
    if (!partsA) continue;
    const bBodyA = partsA["0"]?.bbox;
    const bHeadA = partsA["1"]?.bbox;
    for (const b of ids) {
      const partsB = chars[b]?.parts;
      if (!partsB) continue;
      const bHeadB = partsB["1"]?.bbox;
      const bAccB = partsB["2"]?.bbox;
      const bPropB = partsB["3"]?.bbox;
      if (bBodyA && bHeadB && bBodyA[4] > bHeadB[1]) {
        errors.push(`Overlap body(${a}).maxY=${bBodyA[4]} > head(${b}).minY=${bHeadB[1]}`);
      }
      if (bHeadA && bAccB && bHeadA[4] > bAccB[1]) {
        errors.push(`Overlap head(${a}).maxY=${bHeadA[4]} > acc(${b}).minY=${bAccB[1]}`);
      }
      if (
        bBodyA &&
        bPropB &&
        bPropB[0] < bBodyA[3] &&
        bPropB[3] > bBodyA[0] &&
        bPropB[1] < bBodyA[4] &&
        bPropB[4] > bBodyA[1] &&
        bPropB[2] < bBodyA[5] &&
        bPropB[5] > bBodyA[2]
      ) {
        errors.push(`Overlap prop(${b}).minX=${bPropB[0]} < body(${a}).maxX=${bBodyA[3]}`);
      }
      if (
        bHeadA &&
        bPropB &&
        bPropB[0] < bHeadA[3] &&
        bPropB[3] > bHeadA[0] &&
        bPropB[1] < bHeadA[4] &&
        bPropB[4] > bHeadA[1] &&
        bPropB[2] < bHeadA[5] &&
        bPropB[5] > bHeadA[2]
      ) {
        errors.push(`Overlap prop(${b}).minX=${bPropB[0]} < head(${a}).maxX=${bHeadA[3]}`);
      }
    }
  }
  return { ok: errors.length === 0, checkedCharacters: ids.length, errors };
}
