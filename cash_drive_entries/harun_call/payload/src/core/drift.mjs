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
  const absX = Math.abs(dx);
  const absY = Math.abs(dy);
  const radial = Math.hypot(absX, absY);

  // Special bonus triggers on high combos / exact timing
  if (radial < 0.22 && combo > 0 && combo % 50 === 0) {
    return makeCanonical("scribe_bot", "bonus", dx, dy, prng);
  }
  if (radial < 0.22 && targetIntent === "gold" && heat >= 65 && combo >= 24 && combo % 24 === 0) {
    return makeCanonical("carpet_delivery", "bonus", dx, dy, prng);
  }

  // Exact or near-exact canonical call
  if (targetIntent === "gold" && actualFlick !== "down" && absX < 0.38) {
    return makeCanonical("harun", "canonical", dx, dy, prng);
  }
  if ((targetIntent === "cryo" || actualFlick === "down") && absX < 0.42) {
    if (actualFlick === "up" && heat >= 50) {
      return makeCanonical("fan_rasheed", "cryo_bonus", dx, dy, prng);
    }
    if (actualFlick === "down") {
      return makeCanonical("netsusama", "canonical_cryo", dx, dy, prng);
    }
  }
  if (targetIntent === "tsukkomi" && actualFlick === "up" && absX < 0.5) {
    return makeCanonical("fan_rasheed", "tsukkomi_clear", dx, dy, prng);
  }

  // Mid-band drift -> Novel Idea #2: Continuous Hybrid Fusion!
  if (radial >= 0.36 && radial <= 0.84) {
    const primary = dx < -0.2 ? "harun_sleepy" : actualFlick === "down" ? "netsusama" : "harun";
    let secondary;
    if (dy < -0.25) {
      secondary = heat >= 65 ? "netsusama" : "fan_rasheed";
    } else if (dy > 0.25) {
      secondary = heat >= 70 ? "hokkairo" : "napolitan";
    } else if (dx > 0.35) {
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
      pitchShift: 1.0 + Math.max(-0.18, Math.min(0.18, dy * 0.14 - dx * 0.08)),
      heatDelta: Math.round((cA.heatDelta + cB.heatDelta) * 0.5),
      scoreBonus: Math.round((cA.scoreBonus + cB.scoreBonus) * 0.65),
      element: cB.element === "cryo" || cA.element === "cryo" ? "cryo" : cA.element,
      driftCoord: [Number(dx.toFixed(3)), Number(dy.toFixed(3))],
    };
  }

  // Extreme drift -> Comedic Mis-Summon
  let misId = "napolitan";
  if (dx < -0.45) {
    misId = "harun_sleepy";
  } else if (dx > 0.45) {
    misId = "tsubo_seed";
  } else if (heat >= 60 && actualFlick !== "down") {
    misId = "hokkairo";
  } else if (actualFlick === "down") {
    misId = "netsusama";
  }
  return makeCanonical(misId, misId === "netsusama" ? "canonical_cryo" : "mis_summon", dx, dy, prng);
}

function makeCanonical(charId, kind, dx, dy, prng) {
  const c = CHARACTERS[charId] || CHARACTERS.harun;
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
    const parts = chars[cid].parts;
    for (const [partKey, rule] of Object.entries(SOCKET_RULES)) {
      const p = parts?.[partKey];
      if (!p || p.vertexCount === 0) continue;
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
    for (const b of ids) {
      const bBody = chars[a].parts["0"].bbox;
      const bHead = chars[b].parts["1"].bbox;
      const bAcc = chars[b].parts["2"].bbox;
      const bProp = chars[b].parts["3"].bbox;
      if (bBody[4] > bHead[1]) {
        errors.push(`Overlap body(${a}).maxY=${bBody[4]} > head(${b}).minY=${bHead[1]}`);
      }
      if (bHead[4] > bAcc[1]) {
        errors.push(`Overlap head(${b}).maxY=${bHead[4]} > acc(${b}).minY=${bAcc[1]}`);
      }
      if (bProp[0] < bBody[3] && bProp[3] > bBody[0] && bProp[1] < bBody[4] && bProp[4] > bBody[1]) {
        // Prop sits at x >= 7 while body maxAbsX <= 7 (x in [-6..7])
        if (bProp[0] < bBody[3]) {
          errors.push(`Overlap prop(${b}).minX=${bProp[0]} < body(${a}).maxX=${bBody[3]}`);
        }
      }
    }
  }
  return { ok: errors.length === 0, checkedCharacters: ids.length, errors };
}
