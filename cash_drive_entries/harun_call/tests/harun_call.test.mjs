// SPDX-License-Identifier: GPL-3.0-or-later
// Automated Headless Unit, Property-Based, Determinism, Security & Socket Bounds Test Suite
// Run with: node --test cash_drive_entries/harun_call/tests/harun_call.test.mjs

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { AUDIO_PACK_B64 as CORE_B64, AUDIO_PACK_CRC32 as CORE_CRC, AUDIO_PACK_INDEX as CORE_IDX } from "../payload/gen/audio_core.mjs";
import { AUDIO_PACK_B64 as END_B64, AUDIO_PACK_CRC32 as END_CRC, AUDIO_PACK_INDEX as END_IDX } from "../payload/gen/audio_endless.mjs";
import { AUDIO_PACK_B64 as S1_B64, AUDIO_PACK_CRC32 as S1_CRC, AUDIO_PACK_INDEX as S1_IDX } from "../payload/gen/audio_stage1.mjs";
import { AUDIO_PACK_B64 as S2_B64, AUDIO_PACK_CRC32 as S2_CRC, AUDIO_PACK_INDEX as S2_IDX } from "../payload/gen/audio_stage2.mjs";
import { AUDIO_PACK_B64 as S3_B64, AUDIO_PACK_CRC32 as S3_CRC, AUDIO_PACK_INDEX as S3_IDX } from "../payload/gen/audio_stage3.mjs";
import { FONT_METRICS } from "../payload/gen/font_metrics.mjs";
import { VOXEL_BIN_B64, VOXEL_BIN_BYTE_LENGTH, VOXEL_BIN_CRC32, VOXEL_CATALOG } from "../payload/gen/voxels_pack.mjs";
import { decodeBase64ToBytes, loadVerifiedBinaryPack } from "../payload/src/audio/bytepack.mjs";
import { CashDriveRpcClient, DEFAULT_PROGRESS, PartitionedSaveStore } from "../payload/src/bridge/cash_drive_bridge.mjs";
import { CHARACTER_ORDER } from "../payload/src/core/catalog.mjs";
import { resolvePhoneticDrift, verifyAllHybridSocketBounds } from "../payload/src/core/drift.mjs";
import { Xoshiro128StarStar, crc32Bytes } from "../payload/src/core/prng.mjs";
import {
  ChaosReplayRecorder,
  FIXED_HZ,
  HarunCallSimulation,
  MAX_REPLAY_BYTES,
  ThermalAutomaton2D,
  simulateChaosReplay,
} from "../payload/src/core/simulation.mjs";
import { computeIntegerVirtualViewport } from "../payload/src/gfx/math.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PAYLOAD_DIR = path.resolve(__dirname, "..", "payload");

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

test("Strict Cash Drive CSP & Zero-Network Static Security Audit", () => {
  const files = walkFiles(PAYLOAD_DIR).filter((f) => /\.(html|mjs|js|css)$/i.test(f));
  assert.ok(files.length >= 10, "Expected payload web sources");
  for (const file of files) {
    if (file.includes(`${path.sep}gen${path.sep}`)) continue;
    const raw = fs.readFileSync(file, "utf8");
    // Strip single-line and block comments so security comments don't trigger false positives
    const text = raw.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    const rel = path.relative(PAYLOAD_DIR, file);
    assert.ok(!/\bfetch\s*\(/.test(text), `Forbidden fetch() in ${rel} (blocked by connect-src 'none')`);
    assert.ok(!/\bXMLHttpRequest\b/.test(text), `Forbidden XMLHttpRequest in ${rel}`);
    assert.ok(!/\bWebSocket\b/.test(text), `Forbidden WebSocket in ${rel}`);
    assert.ok(!/\binnerHTML\b/.test(text), `Forbidden innerHTML in ${rel}`);
    assert.ok(!/\beval\s*\(/.test(text), `Forbidden eval() in ${rel}`);
    assert.ok(!/\blocalStorage\b/.test(text), `Forbidden localStorage in ${rel} (domStorageEnabled=false)`);
    assert.ok(!/https?:\/\//i.test(text), `Forbidden external URL in ${rel}`);
    if (rel === "index.html") {
      const inlineScripts = raw.match(/<script(?![^>]*\bsrc=)[^>]*>/gi);
      assert.equal(inlineScripts, null, "Inline <script> violates strict CSP script-src 'self'");
    }
  }
});

test("Novel Idea #2: All 10 characters & 10,000 hybrid part swaps obey non-overlapping socket bounds", () => {
  const res = verifyAllHybridSocketBounds(VOXEL_CATALOG);
  assert.equal(res.checkedCharacters, 10);
  assert.deepEqual(res.errors, []);
  assert.equal(res.ok, true);

  for (const cid of CHARACTER_ORDER) {
    assert.ok(VOXEL_CATALOG.characters[cid], `Missing sculpted voxel character: ${cid}`);
    assert.ok(VOXEL_CATALOG.characters[cid].debris.length >= 50, `Expected debris cells for ${cid}`);
  }
});

test("Binary Voxel & Audio Packs pass CRC32 verification and cover all 55 voices + 4 BGMs + 24 SFX", async () => {
  const loadedVox = await loadVerifiedBinaryPack({
    pngUrl: null,
    fallbackBase64: VOXEL_BIN_B64,
    expectedCrc32: VOXEL_BIN_CRC32,
  });
  assert.equal(loadedVox.crcVerified, true);
  assert.equal(loadedVox.bytes.length, VOXEL_BIN_BYTE_LENGTH);
  const voxBytes = decodeBase64ToBytes(VOXEL_BIN_B64);
  assert.equal(voxBytes.length, VOXEL_BIN_BYTE_LENGTH);
  assert.equal(crc32Bytes(voxBytes), VOXEL_BIN_CRC32 >>> 0);

  const audioPacks = [
    ["core", CORE_B64, CORE_CRC, CORE_IDX],
    ["stage1", S1_B64, S1_CRC, S1_IDX],
    ["stage2", S2_B64, S2_CRC, S2_IDX],
    ["stage3", S3_B64, S3_CRC, S3_IDX],
    ["endless", END_B64, END_CRC, END_IDX],
  ];
  let totalVoices = 0;
  let totalBgms = 0;
  let totalSfx = 0;
  for (const [name, b64, expectedCrc, idx] of audioPacks) {
    const bytes = decodeBase64ToBytes(b64);
    assert.equal(crc32Bytes(bytes), expectedCrc >>> 0, `CRC mismatch in audio pack ${name}`);
    for (const [clipId, [off, len]] of Object.entries(idx)) {
      assert.ok(off >= 0 && len > 100 && off + len <= bytes.length, `Invalid slice for ${clipId}`);
      if (clipId.startsWith("v_")) totalVoices++;
      else if (clipId.startsWith("bgm_")) totalBgms++;
      else if (clipId.startsWith("sfx_")) totalSfx++;
    }
  }
  assert.equal(totalVoices, 55, "Expected 55 Japanese voice clips");
  assert.equal(totalBgms, 4, "Expected 4 looping Hijaz BGMs");
  assert.equal(totalSfx, 24, "Expected 24 crisp SFX clips");

  // Verify essential Japanese dialogue glyphs exist in voxel bitmap atlas (Q34:A)
  for (const ch of "あっらーやな呼んだ？こんにちはハールーン・アッラシードネツサマシート急速冷却ツッコミ粉砕↑↓") {
    assert.ok(FONT_METRICS.glyphs[ch], `Missing glyph '${ch}' in voxel font atlas`);
  }
});

test("Q27:A & Novel Idea #3: 120Hz Headless Determinism & <=64KiB Chaos Replay exact reproduction", () => {
  const seedHex = "deadbeef0123456789abcdef11223344";
  const sim = new HarunCallSimulation({ stageId: "stage1", difficultyId: "normal", seedHex });
  let noteIdx = 0;

  // Drive a full Stage 1 run hitting notes with intentional gold calls, cryo counters, and drift
  const totalTicks = Math.ceil((sim.chart.totalDurationSec + 0.5) * FIXED_HZ);
  for (let t = 1; t <= totalTicks && !sim.finished; t++) {
    sim.stepFixed(null);
    while (noteIdx < sim.chart.notes.length) {
      const n = sim.chart.notes[noteIdx];
      // Intentionally introduce mild drift on phrase #3 to trigger a Phonetic Drift hybrid
      const driftOffset = n.phraseId === "ph_4" ? 0.068 : 0.0;
      if (sim.songSec >= n.targetSec + driftOffset) {
        const flick = n.isPhraseEnd
          ? sim.heat >= 75
            ? "down"
            : n.requiredFlick
          : "none";
        sim.handleInput(n.pad, flick, true);
        noteIdx++;
      } else {
        break;
      }
    }
  }

  assert.equal(sim.finished, true);
  const summary1 = sim.getSummary();
  assert.ok(summary1.score > 10000, `Expected high score, got ${summary1.score}`);
  assert.ok(summary1.coolDownCounters >= 1, `Expected >=1 High-Heat Cool-Down Counter, got ${summary1.coolDownCounters}`);
  assert.ok(summary1.replayJson.length <= MAX_REPLAY_BYTES, "Replay exceeded 64 KiB cap");

  // Exact bit-for-bit replay determinism check
  const summary2 = simulateChaosReplay(summary1.replayJson);
  assert.equal(summary2.score, summary1.score);
  assert.equal(summary2.maxCombo, summary1.maxCombo);
  assert.equal(summary2.perfectCount, summary1.perfectCount);
  assert.equal(summary2.coolDownCounters, summary1.coolDownCounters);
  assert.deepEqual(summary2.discoveredChars, summary1.discoveredChars);

  // Tampered replay must fail closed on checksum verification
  const tampered = summary1.replayJson.replace('"stage1"', '"stage2"');
  assert.throws(() => ChaosReplayRecorder.parseVerified(tampered), /CHECKSUM/);
});

test("Q29:A Property Test: Overheat <-> Haruyo Netsusama-sheet Rapid Cool-Down Counter & Phonetic Drift", () => {
  for (let i = 0; i < 30; i++) {
    const prng = new Xoshiro128StarStar(`${i.toString(16).padStart(8, "0")}abcdef0123456789abcdef01`);
    const hyb = resolvePhoneticDrift({
      dx: 0.52,
      dy: -0.35,
      targetIntent: "gold",
      actualFlick: "none",
      heat: 80,
      combo: 12,
      prng,
    });
    assert.equal(hyb.isHybrid, true);
    assert.ok(hyb.voicePrimary && hyb.voiceSecondary);
    assert.ok(hyb.parts.head && hyb.parts.body && hyb.parts.accessory);
  }

  // Verify direct High-Heat Cool-Down Counter activation at heat=82%
  const sim = new HarunCallSimulation({ stageId: "stage2", difficultyId: "normal", seedHex: "1234567890abcdef1234567890abcdef" });
  const cryoIdx = sim.chart.notes.findIndex((n) => n.isPhraseEnd && n.intent === "cryo");
  assert.ok(cryoIdx >= 0, "Expected cryo phrase in stage2");
  sim.nextNoteCursor = cryoIdx;
  sim.heat = 82;
  sim.songSec = sim.chart.notes[cryoIdx].targetSec;
  sim.handleInput(sim.chart.notes[cryoIdx].pad, "down", false);
  const evs = sim.consumeEvents();
  assert.ok(evs.some((e) => e.type === "cooldown_counter"), "Expected cooldown_counter event");
  assert.equal(sim.feverTicks, FIXED_HZ * 6, "Expected 6 seconds of x3 Cryo Fever");
  assert.ok(sim.heat < 45, "Expected palace heat to drop rapidly");
});

test("Novel Idea #1: Thermal Cellular Automaton PDE stays bounded and numerically stable", () => {
  const pde = new ThermalAutomaton2D(24);
  pde.reset(0.2);
  for (let step = 0; step < 500; step++) {
    if (step % 25 === 0) pde.inject(12, 12, 8, step % 50 === 0 ? 1.5 : -1.5);
    const avg = pde.step(0.18, 0.996);
    assert.ok(Number.isFinite(avg) && avg >= -1 && avg <= 1, `Unstable thermal avg=${avg}`);
  }
});

test("Q26:A Partitioned Save Store self-heals corrupted primary partition from *.bak", async () => {
  const rpc = new CashDriveRpcClient(null);
  const store = new PartitionedSaveStore(rpc);

  const v1 = { stages: { stage1: { bestScore: 22222, bestRank: "A", bestCombo: 25, plays: 1 } }, unlockedTitles: ["first_call"] };
  const v2 = { stages: { stage1: { bestScore: 44444, bestRank: "S", bestCombo: 45, plays: 2 } }, unlockedTitles: ["first_call"] };

  await store.writePartition("progress.v1", v1);
  await store.writePartition("progress.v1", v2);

  // Corrupt primary key (simulate mid-crash or bit flip)
  rpc.mockKv.set("progress.v1", '{"schemaVersion":1,"checksum":999999,"data":{"broken":true}}');

  const res = await store.readPartition("progress.v1", DEFAULT_PROGRESS);
  assert.equal(res.recoveredFromBackup, true);
  assert.equal(res.data.stages.stage1.bestScore, 22222);

  // Subsequent read should now succeed from healed primary without needing backup
  const res2 = await store.readPartition("progress.v1", DEFAULT_PROGRESS);
  assert.equal(res2.recoveredFromBackup, false);
  assert.equal(res2.data.stages.stage1.bestScore, 22222);
});

test("Q19:A Integer Virtual Viewport matches POCO F7 (1280x2772) and 1080x2400 exact grids", () => {
  const pocoTier0 = computeIntegerVirtualViewport(1280, 2772, 360);
  assert.equal(pocoTier0.scale, 3);
  assert.equal(pocoTier0.virtW, 426);
  assert.equal(pocoTier0.virtH, 924);
  assert.equal(pocoTier0.drawH, 2772);

  const pocoTier2 = computeIntegerVirtualViewport(1280, 2772, 320);
  assert.equal(pocoTier2.scale, 4);
  assert.equal(pocoTier2.virtW, 320);
  assert.equal(pocoTier2.virtH, 693);
  assert.equal(pocoTier2.drawW, 1280);
  assert.equal(pocoTier2.drawH, 2772);

  const fhd = computeIntegerVirtualViewport(1080, 2400, 360);
  assert.equal(fhd.scale, 3);
  assert.equal(fhd.virtW, 360);
  assert.equal(fhd.virtH, 800);
});
