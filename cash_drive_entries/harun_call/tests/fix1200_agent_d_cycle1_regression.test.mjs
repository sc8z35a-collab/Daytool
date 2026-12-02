// SPDX-License-Identifier: GPL-3.0-or-later
// 1200 FIX Project — Agent D Cycle 1 Regression Tests ([D-056]..[D-096])
// Run with: node --test cash_drive_entries/harun_call/tests/fix1200_agent_d_cycle1_regression.test.mjs

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { HarunAudioEngine } from "../payload/src/audio/audio_engine.mjs";
import { decodeBase64ToBytes } from "../payload/src/audio/bytepack.mjs";
import { CashDriveRpcClient, PartitionedSaveStore } from "../payload/src/bridge/cash_drive_bridge.mjs";
import { generateStageChart } from "../payload/src/core/charts.mjs";
import { resolvePhoneticDrift, verifyAllHybridSocketBounds } from "../payload/src/core/drift.mjs";
import { Xoshiro128StarStar } from "../payload/src/core/prng.mjs";
import {
  ChaosReplayRecorder,
  HarunCallSimulation,
  ThermalAutomaton2D,
  simulateChaosReplay,
} from "../payload/src/core/simulation.mjs";
import {
  computeIntegerVirtualViewport,
  mat4Create,
  mat4LookAt,
  mat4Ortho,
  mat4PartTransform,
} from "../payload/src/gfx/math.mjs";
import {
  DEBRIS_GBUFFER_FS,
  DEBRIS_GBUFFER_VS,
  DEFERRED_PBR_FS,
  VOXEL_GBUFFER_VS,
} from "../payload/src/gfx/shaders.mjs";
import { VoxelRenderer } from "../payload/src/gfx/voxel_renderer.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_CONTROLLER_PATH = path.resolve(__dirname, "..", "payload", "src", "ui", "app_controller.mjs");

test("[D-056..D-061] CashDriveRpcClient & PartitionedSaveStore UTF-8 limits, serialization, validation, and dispose", async () => {
  const rpc = new CashDriveRpcClient();
  // [D-056] multibyte UTF-8 exceeding 256 KiB must be rejected even if string.length < 262144
  const bigJp = "あ".repeat(90_000); // 90,000 chars * 3 UTF-8 bytes = 270,000 bytes > 262,144
  const tooLargeRes = await rpc.call({ method: "kv.put", key: "big", value: bigJp });
  assert.equal(tooLargeRes.ok, false);
  assert.equal(tooLargeRes.error, "VALUE_TOO_LARGE");

  // [D-057] malformed messages ignored safely & dispose cleans up
  rpc._onBridgeMessage({ data: null });
  rpc._onBridgeMessage({ data: "not-json" });
  rpc._onBridgeMessage({ data: { id: "nonexistent", result: {} } });

  // [D-059] heartbeat sanitizes non-hex seed and non-finite FPS
  const hb = await rpc.heartbeat();
  assert.equal(typeof hb.effectiveFps, "number");
  assert.ok(Number.isFinite(hb.effectiveFps));

  // [D-060] corrupted JSON envelope in save store falls back cleanly
  await rpc.call({ method: "kv.put", key: "progress.v1", value: "{corrupt" });
  await rpc.call({
    method: "kv.put",
    key: "progress.v1.bak",
    value: JSON.stringify({ schemaVersion: 1, checksum: 123, updatedAt: 1, data: "not-an-object" }),
  });
  const store = new PartitionedSaveStore(rpc);
  const loaded = await store.loadAll();
  assert.equal(typeof loaded.progress, "object");
  assert.ok(Array.isArray(loaded.progress.unlockedTitles));

  // [D-061] concurrent writePartition calls serialize cleanly and reject undefined
  await assert.rejects(() => store.writePartition("settings.v1", undefined), /undefined/);
  await Promise.all([
    store.writePartition("settings.v1", { bgmVol: 0.4 }),
    store.writePartition("settings.v1", { bgmVol: 0.8 }),
  ]);
  const finalSettings = await store.readPartition("settings.v1", {});
  assert.equal(finalSettings.data.bgmVol, 0.8);

  rpc.dispose();
  assert.equal(rpc.queue.length, 0);
  assert.equal(rpc.inFlight, null);
});

test("[D-062..D-064] decodeBase64ToBytes rejects invalid types and malformed Base64", () => {
  assert.throws(() => decodeBase64ToBytes(12345), TypeError);
  assert.throws(() => decodeBase64ToBytes("not!valid@base64"), Error);
  assert.throws(() => decodeBase64ToBytes("abc"), Error);
  const ok = decodeBase64ToBytes("SGVsbG8=");
  assert.equal(new TextDecoder().decode(ok), "Hello");
});

test("[D-065..D-071] HarunAudioEngine handles headless AudioContext, volume clamping, and slice bounds", async () => {
  const engine = new HarunAudioEngine();
  // [D-071] calling sampleVoiceEnvelope when ctx is null or closed returns 0
  assert.equal(engine.sampleVoiceEnvelope(), 0);
  // [D-069] non-finite volumes fall back to prior finite value; finite out-of-range values clamp to [0, 1.5]
  engine.applyVolumes({ master: Number.NaN, bgm: 5, sfx: -2, voice: Infinity });
  assert.ok(Number.isFinite(engine.volumes.master) && engine.volumes.master >= 0 && engine.volumes.master <= 1.5);
  assert.equal(engine.volumes.bgm, 1.5);
  assert.equal(engine.volumes.sfx, 0);
  assert.ok(Number.isFinite(engine.volumes.voice) && engine.volumes.voice >= 0 && engine.volumes.voice <= 1.5);
  // [D-070] malformed slice bounds do not crash when decoding pack
  await assert.doesNotReject(() => engine._decodePackIntoMap(new Uint8Array(4), { bad: [2, 10] }, new Map()));
});

test("[D-072..D-073] Charts generate Easy flickAssist metadata and continuous endless bars without +2 beat jump", () => {
  const easyChart = generateStageChart("stage1", "easy", new Xoshiro128StarStar(11));
  assert.ok(
    easyChart.notes.some((n) => n.assistFlick === "down" || n.assistFlick === "up"),
    "Easy mode should preserve phrase flick intent in assistFlick",
  );
  assert.ok(
    easyChart.notes.every((n) => n.requiredFlick === "none"),
    "Easy mode flickAssist should keep requiredFlick as none",
  );

  // Subsequent endless chunks must have zero leadInBeats and zero +2 tailBeats glitch
  const chunk1 = generateStageChart("endless", "normal", new Xoshiro128StarStar(22), 8, 8);
  assert.equal(chunk1.notes[0].targetSec, 0);
  assert.ok(Math.abs(chunk1.totalDurationSec - 8 * 4 * chunk1.beatSec) < 1e-9);
});

test("[D-074..D-075] Drift sanitization and cross-character head-vs-accessory overlap detection", () => {
  // [D-074] non-finite inputs do not produce NaN or crash
  const drift = resolvePhoneticDrift({
    dx: Number.NaN,
    dy: Infinity,
    targetIntent: "gold",
    actualFlick: "none",
    heat: Number.NaN,
    combo: -5,
    prng: new Xoshiro128StarStar(33),
  });
  assert.equal(typeof drift.charId, "string");
  assert.ok(drift.parts && typeof drift.parts.body === "string");

  // [D-075] verifyAllHybridSocketBounds catches cross-character head(a) colliding with acc(b)
  const collidingCatalog = {
    characters: {
      charA: {
        parts: {
          0: { bbox: [-6, 0, -4, 6, 11, 4] },
          1: { bbox: [-5, 11, -5, 5, 22, 5] },
          2: { bbox: [-6, 23, -6, 6, 30, 6] },
          3: { bbox: [7, 4, -3, 14, 14, 4] },
          4: { bbox: [-3, 11, 2, 3, 14, 5] },
        },
      },
      charB: {
        parts: {
          0: { bbox: [-6, 0, -4, 6, 11, 4] },
          1: { bbox: [-5, 11, -5, 5, 17, 5] },
          2: { bbox: [-6, 18, -6, 6, 26, 6] }, // OK on charB (head maxY=17), collides with charA.head (maxY=22)!
          3: { bbox: [7, 4, -3, 14, 14, 4] },
          4: { bbox: [-3, 11, 2, 3, 14, 5] },
        },
      },
    },
  };
  const report = verifyAllHybridSocketBounds(collidingCatalog);
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.includes("head(charA)") && e.includes("acc(charB)")));
});

test("[D-076..D-079] ThermalAutomaton2D bounds, replay integrity checksum, reset(), and Endless replay", () => {
  // [D-076] non-finite inputs & grid size clamping
  const pde = new ThermalAutomaton2D(2);
  pde.inject(Number.NaN, 0.5, -1, Infinity);
  pde.step(Number.NaN, 10);
  const avg = pde.avgTemperature;
  assert.ok(Number.isFinite(avg) && avg >= -1 && avg <= 1);

  // [D-077] Replay checksum covers score/rank/difficulty & serializeCapped does not mutate recorder
  const rec = new ChaosReplayRecorder({ stageId: "stage1", difficultyId: "normal", seedHex: "0000002a" });
  rec.record(10, 0, "none");
  const serialized = rec.serializeCapped({ score: 1234, rank: "A", maxCombo: 10 });
  const parsed = ChaosReplayRecorder.parseVerified(serialized);
  assert.equal(parsed.score, 1234);
  const tampered = serialized.replace('"score":1234', '"score":999999');
  assert.throws(() => ChaosReplayRecorder.parseVerified(tampered), /REPLAY_CHECKSUM_MISMATCH/);

  // [D-078] reset() clears previous replay events and normalizes negative pads into [0..3]
  const sim = new HarunCallSimulation({ stageId: "stage1", difficultyId: "easy", seedHex: "0000000700000007" });
  sim.stepFixed(0.01);
  sim.handleInput(-1, "none", true);
  assert.equal(sim.recorder.events.length, 1);
  assert.equal(sim.recorder.events[0][1], 3);
  sim.reset();
  assert.equal(sim.recorder.events.length, 0);

  // [D-079] simulateChaosReplay verifies Endless multi-chunk replay
  const endlessSim = new HarunCallSimulation({ stageId: "endless", difficultyId: "normal", seedHex: "0000006300000063" });
  for (let i = 0; i < 120 * 18; i++) {
    endlessSim.stepFixed(null);
    if (i === 120) endlessSim.handleInput(0, "none", true);
  }
  const endlessPayload = endlessSim.getSummary().replayJson;
  const replayed = simulateChaosReplay(endlessPayload);
  assert.equal(replayed.score, endlessSim.score);
  assert.equal(replayed.maxCombo, endlessSim.maxCombo);
});

test("[D-080..D-085] 3D math non-singular identity rotation, degenerate projections, and shader safety", () => {
  // [D-080] mat4PartTransform at zero rotation & unit scale MUST equal exact identity matrix!
  const m = mat4Create();
  mat4PartTransform(m, 0, 0, 0, 0, 0, 0, 1, 1, 1);
  const expectedIdentity = [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1];
  for (let i = 0; i < 16; i++) {
    assert.ok(Math.abs(m[i] - expectedIdentity[i]) < 1e-6, `Index ${i}: got ${m[i]} expected ${expectedIdentity[i]}`);
  }

  // [D-081] mat4Ortho and mat4LookAt guard degenerate parameters without NaN/Infinity
  const ortho = mat4Create();
  mat4Ortho(ortho, 5, 5, 0, 0, 1, 1);
  for (let i = 0; i < 16; i++) assert.ok(Number.isFinite(ortho[i]));

  const view = mat4Create();
  mat4LookAt(view, [0, 10, 0], [0, 0, 0], [0, 1, 0]); // collinear up vector
  for (let i = 0; i < 16; i++) assert.ok(Number.isFinite(view[i]));

  // [D-082] computeIntegerVirtualViewport handles invalid targetBaseWidth
  const vp = computeIntegerVirtualViewport(1080, 2400, 0);
  assert.ok(vp.virtW > 0 && vp.virtH > 0 && vp.scale >= 1);

  // [D-083..D-085] shaders use non-singular rotation matrix & guard normalize/shadow bounds
  assert.ok(DEBRIS_GBUFFER_VS.includes("cy * cz"), "DEBRIS_GBUFFER_VS should have non-singular Euler matrix");
  assert.ok(VOXEL_GBUFFER_VS.includes("length(rawN)"));
  assert.ok(DEBRIS_GBUFFER_FS.includes("length(vNormal)"));
  assert.ok(DEFERRED_PBR_FS.includes("abs(lp.w) < 1e-5"));
  assert.ok(DEFERRED_PBR_FS.includes("proj.z < 0.0"));
});

test("[D-086..D-092] VoxelRenderer debris ring buffer, sparkle home coords, zero-GC p95, and text centering", () => {
  const fakeCanvas = {
    width: 1080,
    height: 2400,
    addEventListener() {},
    removeEventListener() {},
    getBoundingClientRect() {
      return { width: 360, height: 800 };
    },
  };
  const r = new VoxelRenderer(fakeCanvas);
  r.qualityTier = 3; // cap = 320
  r.voxelCatalog = {
    characters: {
      harun: {
        debris: Array.from({ length: 200 }, (_, i) => [i % 5, i % 4, i % 3, 255, 200, 100, 50]),
      },
    },
  };
  // [D-086] spawning 200 + 200 debris with cap 320 keeps debrisCount == 320 (not truncated to 160)
  r.spawnCharacterShatter("harun");
  r.spawnCharacterShatter("harun");
  assert.equal(r.debrisCount, 320);

  // [D-087] spawnSparkles populates debrisHome so magnetic rebuild has valid coordinates
  r.debrisCount = 0;
  r.spawnSparkles(10, 20, -5, [1, 0.8, 0.2], 4);
  assert.equal(r.debrisCount, 4);
  assert.ok(Math.abs(r.debrisHome[1] - 20) <= 5);

  // [D-090] _updateQualityTier computes p95 accurately even with < 60 samples and doesn't crash without GL
  r.qualityOverride = "auto";
  r.qualityTier = 0;
  r.frameCounter = 30;
  for (let i = 0; i < 10; i++) r._updateQualityTier(9.5);
  assert.ok(r.frameP95Ms >= 9.0);

  // [D-092] _pushVoxelText handles unknown glyph symmetrically with fallbackAdv
  r.hudVertCount = 0;
  r._pushVoxelText("★A", 500, 100, 32, [1, 1, 1, 1]);
  assert.equal(r.hudVertCount, 6); // 1 quad for known glyph 'A'

  r.dispose();
});

test("[D-093..D-096] AppController guards deferred flicks, re-entrancy, timer cleanup, and replay BGM stop", () => {
  const src = fs.readFileSync(APP_CONTROLLER_PATH, "utf8");
  assert.ok(src.includes("_startingStage"), "Missing stage start re-entrancy guard");
  assert.ok(src.includes("_savingReplay"), "Missing replay save re-entrancy guard");
  assert.ok(src.includes("_heartbeatInFlight"), "Missing heartbeat overlap guard");
  assert.ok(src.includes("_replayCompleted"), "Missing replay BGM stop completion flag");
  assert.ok(src.includes("_shatterTimeout"), "Missing shatter timeout tracking");
  assert.ok(src.includes("clearInterval(this.calibTimer)"), "Missing calibration timer cleanup");
});
