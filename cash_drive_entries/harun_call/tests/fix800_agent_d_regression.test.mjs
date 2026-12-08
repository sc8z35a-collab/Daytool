// SPDX-License-Identifier: GPL-3.0-or-later
// 800FIX — Agent D Regression Tests for Harun Call ([CAND-15]..[CAND-21])
// Run with: node --test cash_drive_entries/harun_call/tests/fix800_agent_d_regression.test.mjs

import assert from "node:assert/strict";
import test from "node:test";

import { HarunAudioEngine } from "../payload/src/audio/audio_engine.mjs";
import { loadVerifiedBinaryPack } from "../payload/src/audio/bytepack.mjs";
import { CashDriveRpcClient, PartitionedSaveStore } from "../payload/src/bridge/cash_drive_bridge.mjs";
import { generateStageChart } from "../payload/src/core/charts.mjs";
import { resolvePhoneticDrift } from "../payload/src/core/drift.mjs";
import { Xoshiro128StarStar, crc32Bytes } from "../payload/src/core/prng.mjs";
import { ChaosReplayRecorder, FIXED_HZ, HarunCallSimulation } from "../payload/src/core/simulation.mjs";
import { mat4Create, mat4LookAt, mat4Ortho, mat4PartTransform } from "../payload/src/gfx/math.mjs";
import { COMPOSITE_ACES_FS, DEFERRED_PBR_FS, HUD_2D_VS, THERMAL_PDE_FS } from "../payload/src/gfx/shaders.mjs";
import { VoxelRenderer, invertMat4 } from "../payload/src/gfx/voxel_renderer.mjs";
import { HarunCallApp } from "../payload/src/ui/app_controller.mjs";

test("[CAND-15] CashDriveRpcClient post-dispose, payload validation, backup fail-closed, and deep save sanitization", async () => {
  // 1) Post-dispose call must return RPC_DISPOSED immediately (not hang waiting on removed listener)
  let postedAfterDispose = 0;
  const fakeBridge = {
    addEventListener() {},
    removeEventListener() {},
    postMessage() {
      postedAfterDispose++;
    },
  };
  const rpc = new CashDriveRpcClient(fakeBridge);
  rpc.dispose();
  const afterDispose = await rpc.call({ method: "runtime.heartbeat" });
  assert.equal(afterDispose.ok, false);
  assert.equal(afterDispose.error, "RPC_DISPOSED");
  assert.equal(postedAfterDispose, 0);

  // 2) Invalid payloads & empty keys rejected safely without throwing TypeError
  const mockRpc = new CashDriveRpcClient(null);
  assert.equal((await mockRpc.call(null)).error, "INVALID_PAYLOAD");
  assert.equal((await mockRpc.call({ method: "kv.get", key: "" })).error, "INVALID_KEY");

  // 3) Backup write failure aborts primary overwrite (preserving last valid save!)
  const store = new PartitionedSaveStore(mockRpc);
  await store.writePartition("progress.v1", { stages: { stage1: { bestScore: 1000, bestRank: "B", bestCombo: 10, plays: 1 } } });
  const origCall = mockRpc.call.bind(mockRpc);
  mockRpc.call = async (payload) => {
    if (payload.method === "kv.put" && payload.key === "progress.v1.bak") {
      return { ok: false, error: "DISK_FULL" };
    }
    return origCall(payload);
  };
  await assert.rejects(() => store.writePartition("progress.v1", { stages: { stage1: { bestScore: 2000 } } }), /backup/i);
  mockRpc.call = origCall;
  const preserved = await store.readPartition("progress.v1", {});
  assert.equal(preserved.data.stages.stage1.bestScore, 1000);

  // 4) Deep sanitization strips prototype keys & corrupt elements from loaded partitions
  const craftedProgress = JSON.parse(
    '{"stages":{"stage1":"corrupt","stage2":{"bestScore":5000,"bestRank":"INVALID","bestCombo":"bad","plays":2},"__proto__":{"polluted":1},"constructor":{"x":1}},"unlockedTitles":[123,null,"first_call","first_call"]}',
  );
  await store.writePartition("progress.v1", craftedProgress);
  const craftedBestiary = JSON.parse(
    '{"characters":{"harun":3,"__proto__":99,"bad":-5},"hybrids":[null,42,{"hybridId":"hyb_1","parts":{"head":"constructor","body":"netsusama"}}]}',
  );
  await store.writePartition("bestiary.v1", craftedBestiary);
  const loaded = await store.loadAll();
  assert.equal(Object.hasOwn(loaded.progress.stages, "stage1"), false);
  assert.equal(Object.hasOwn(loaded.progress.stages, "__proto__"), false);
  assert.equal(Object.hasOwn(loaded.progress.stages, "constructor"), false);
  assert.equal(loaded.progress.stages.stage2.bestRank, "C");
  assert.deepEqual(loaded.progress.unlockedTitles, ["first_call"]);
  assert.equal(Object.hasOwn(loaded.bestiary.characters, "__proto__"), false);
  assert.equal(loaded.bestiary.hybrids.length, 1);
  assert.equal(loaded.bestiary.hybrids[0].parts.head, undefined);
  assert.equal(loaded.bestiary.hybrids[0].parts.body, "netsusama");
});

test("[CAND-16] Prototype property names (constructor/toString/__proto__) cannot hijack dictionary lookups", async () => {
  // charts.mjs & simulation.mjs
  const chart = generateStageChart("stage1", "constructor", new Xoshiro128StarStar(7));
  assert.equal(chart.difficultyId, "normal");

  const sim = new HarunCallSimulation({ stageId: "stage1", difficultyId: "toString", seedHex: "0123456789abcdef0123456789abcdef" });
  assert.equal(sim.difficulty.id, "normal");
  assert.ok(Number.isFinite(sim.difficulty.goodMs));
  sim.stepFixed(sim.chart.notes[0].targetSec);
  const judge = sim.handleInput(sim.chart.notes[0].pad, "none", true);
  assert.equal(judge.judgment, "perfect");
  assert.ok(Number.isFinite(sim.score) && sim.score > 0);

  // audio_engine.mjs STAGE_PACK_LOADERS["toString"] must NOT invoke Object.prototype.toString
  const audio = new HarunAudioEngine();
  audio.ctx = { state: "running", currentTime: 0, createBufferSource() {}, close() { return Promise.resolve(); } };
  await assert.doesNotReject(() => audio.loadStagePack("toString"));
  assert.equal(audio.loadedStagePack, null);

  // voxel_renderer.mjs spawnCharacterShatter("constructor") must safely no-op
  const vr = new VoxelRenderer({ addEventListener() {}, removeEventListener() {} });
  vr.voxelCatalog = { characters: { harun: { debris: [[0, 0, 0, 255, 255, 255, 0]] } } };
  assert.doesNotThrow(() => vr.spawnCharacterShatter("constructor"));
  assert.equal(vr.debrisCount, 0);

  // drift.mjs remains finite
  const dr = resolvePhoneticDrift({ dx: 0, dy: 0, targetIntent: "gold", actualFlick: "none", heat: 10, combo: 1, prng: new Xoshiro128StarStar(9) });
  assert.equal(dr.charId, "harun");
});

test("[CAND-17] loadVerifiedBinaryPack strictly validates expectedCrc32 and crcVerified flag", async () => {
  const b64 = Buffer.from("hello-harun").toString("base64");
  const validCrc = crc32Bytes(new TextEncoder().encode("hello-harun"));

  // Invalid expectedCrc32 types must throw TypeError instead of coercing to 0
  for (const badCrc of [null, Number.NaN, Infinity, -1, "12345", 1.5, 0x100000000]) {
    await assert.rejects(
      () => loadVerifiedBinaryPack({ pngUrl: null, fallbackBase64: b64, expectedCrc32: badCrc }),
      TypeError,
    );
  }

  // Omitting expectedCrc32 must NOT falsely claim crcVerified === true
  const unverified = await loadVerifiedBinaryPack({ pngUrl: null, fallbackBase64: b64, expectedCrc32: undefined });
  assert.equal(unverified.crcVerified, false);

  // Valid expectedCrc32 reports crcVerified === true
  const verified = await loadVerifiedBinaryPack({ pngUrl: null, fallbackBase64: b64, expectedCrc32: validCrc });
  assert.equal(verified.crcVerified, true);
});

test("[CAND-18] HarunAudioEngine prevents pause/resume race, isolates disconnect, caps one-shots, and validates duration/slice", async () => {
  const engine = new HarunAudioEngine();
  let resumeResolver = null;
  let startedBgmCount = 0;
  let disconnectedCount = 0;
  let closedCalled = false;

  const makeMockSrc = (throwOnStop = false) => ({
    buffer: null,
    loop: false,
    playbackRate: { value: 1 },
    onended: null,
    connect() {},
    start() {
      startedBgmCount++;
    },
    stop() {
      if (throwOnStop) throw new Error("already stopped");
    },
    disconnect() {
      disconnectedCount++;
    },
  });

  engine.ctx = {
    state: "suspended",
    currentTime: 1.0,
    resume() {
      return new Promise((r) => {
        resumeResolver = () => {
          engine.ctx.state = "running";
          r();
        };
      });
    },
    suspend() {
      engine.ctx.state = "suspended";
      return Promise.resolve();
    },
    close() {
      closedCalled = true;
      engine.ctx.state = "closed";
      return Promise.resolve();
    },
    createBufferSource() {
      return makeMockSrc(false);
    },
    createGain() {
      return { gain: { value: 1, setTargetAtTime() {} }, connect() {}, disconnect() {} };
    },
    decodeAudioData() {
      throw new Error("should not be called on non-integer bounds");
    },
  };
  engine.bgmGain = {};
  engine.sfxGain = {};
  engine.voiceGain = {};
  engine.masterGain = { gain: { setTargetAtTime() {} } };
  engine.voiceFilter = { gain: { setTargetAtTime() {} } };
  engine.reverbSend = { gain: { setTargetAtTime() {} } };
  engine.cryoWet = { gain: { setTargetAtTime() {} } };
  engine.stageBuffers.set("bgm_stage1", { duration: 10.0, length: 100, numberOfChannels: 2 });
  engine.stageBuffers.set("bgm_zero", { duration: 0, length: 0, numberOfChannels: 1 });
  engine.coreBuffers.set("sfx_tick", { duration: 0.05, length: 10, numberOfChannels: 1 });

  // 1) pause() while resume() is in-flight cancels pending startBgm
  const resumePromise = engine.resume("bgm_stage1");
  engine.pause();
  resumeResolver();
  await resumePromise;
  assert.equal(engine.bgmPlaying, false);
  assert.equal(startedBgmCount, 0);

  // 2) Zero-duration buffer rejected cleanly
  assert.equal(engine.startBgm("bgm_zero", 0), false);

  // 3) stopBgm still disconnects even when stop() throws
  engine.bgmSource = makeMockSrc(true);
  engine.bgmPlaying = true;
  engine.stopBgm();
  assert.equal(disconnectedCount, 1);

  // 4) Non-integer slice indices in _decodePackIntoMap are rejected without bitwise coercion
  await assert.doesNotReject(() => engine._decodePackIntoMap(new Uint8Array(16), { badFloat: [1.5, 4], badStr: ["0", 4] }, new Map()));

  // 5) Polyphony cap & dispose cleanup
  engine.ctx.state = "running";
  for (let i = 0; i < 40; i++) engine.playSfx("sfx_tick");
  assert.ok(engine._activeSources.size <= 32);
  engine.dispose();
  assert.equal(closedCalled, true);
  assert.equal(engine._activeSources.size, 0);
  assert.equal(engine.ctx, null);
});

test("[CAND-19] ChaosReplayRecorder validates whitelist/bounds/monotonic ticks & HarunCallSimulation enforces monotonic externalSongSec", () => {
  // 1) Oversized seedHex truncated so serializeCapped always satisfies MAX_REPLAY_BYTES
  const rec = new ChaosReplayRecorder({
    stageId: "stage1",
    difficultyId: "normal",
    seedHex: "a".repeat(100_000),
  });
  rec.record(10, 0, "none");
  const jsonStr = rec.serializeCapped({ score: 500, rank: "B", maxCombo: 4, durationTicks: 120 });
  const parsed = ChaosReplayRecorder.parseVerified(jsonStr);
  assert.equal(parsed.seedHex.length, 64);

  // 2) Unknown stageId / prototype difficultyId / non-monotonic ticks / invalid score rejected
  const makeRaw = (patch) => {
    const base = JSON.parse(jsonStr);
    Object.assign(base, patch);
    return JSON.stringify(base);
  };
  assert.throws(() => ChaosReplayRecorder.parseVerified(makeRaw({ stageId: "stage1|normal" })), /INVALID_REPLAY_FORMAT/);
  assert.throws(() => ChaosReplayRecorder.parseVerified(makeRaw({ difficultyId: "constructor" })), /INVALID_REPLAY_FORMAT/);
  assert.throws(() => ChaosReplayRecorder.parseVerified(makeRaw({ score: -5 })), /INVALID_REPLAY_FORMAT/);
  assert.throws(() => ChaosReplayRecorder.parseVerified(makeRaw({ events: [[100, 0, 0], [50, 1, 0]] })), /INVALID_REPLAY_EVENT/);
  assert.throws(() => ChaosReplayRecorder.parseVerified(makeRaw({ events: [[999_999_999, 0, 0]] })), /INVALID_REPLAY_EVENT/);

  // 3) External song clock cannot move songSec backward
  const sim = new HarunCallSimulation({ stageId: "stage1", difficultyId: "normal" });
  sim.stepFixed(5.0);
  assert.equal(sim.songSec, 5.0);
  sim.stepFixed(2.0);
  assert.equal(sim.songSec, 5.0);
});

test("[CAND-20] Mat4 NaN/singular inversion, GLSL guards, and VoxelRenderer context-restore & dt/fps safety", () => {
  // 1) mat4Ortho / mat4LookAt / mat4PartTransform / invertMat4 never emit NaN/Infinity on bad inputs
  const m = mat4Create();
  mat4Ortho(m, Number.NaN, Infinity, -1, 1, -1, 1);
  assert.ok(Array.from(m).every(Number.isFinite));
  mat4LookAt(m, [Number.NaN, 0, 0], [0, 0, 0], [0, 1, 0]);
  assert.ok(Array.from(m).every(Number.isFinite));
  mat4PartTransform(m, Number.NaN, 0, 0, Infinity, 0, 0, 1, 1, 1);
  assert.ok(Array.from(m).every(Number.isFinite));

  // Subnormal near-singular matrix (det ~ 1e-320) must invert safely to identity instead of Infinity/NaN
  const nearSingular = new Float32Array([1e-80, 0, 0, 0, 0, 1e-80, 0, 0, 0, 0, 1e-80, 0, 0, 0, 0, 1e-80]);
  const inv = mat4Create();
  invertMat4(inv, nearSingular);
  assert.ok(Array.from(inv).every(Number.isFinite));
  assert.equal(inv[0], 1);

  // 2) GLSL shader NaN/div-by-zero guards present
  assert.ok(DEFERRED_PBR_FS.includes("abs(wp.w) > 1e-5"));
  assert.ok(DEFERRED_PBR_FS.includes("clamp(1.0 - max(dot(H, V), 0.0), 0.0, 1.0)"));
  assert.ok(DEFERRED_PBR_FS.includes("clamp(1.0 - max(dot(N, V), 0.0), 0.0, 1.0)"));
  assert.ok(COMPOSITE_ACES_FS.includes("max(x, vec3(0.0))"));
  assert.ok(THERMAL_PDE_FS.includes("uInject.z > 1e-4"));
  assert.ok(HUD_2D_VS.includes("max(uViewport, vec2(1.0))"));

  // 3) VoxelRenderer skips renderFrame while _gpuReady === false (during async context restore!)
  const vr = new VoxelRenderer({ addEventListener() {}, removeEventListener() {} });
  vr.gl = {}; // non-null GL stub with empty fbos/progs (simulating mid-context-restore!)
  vr.contextLost = false;
  vr._gpuReady = false;
  vr.voxelCatalog = { characters: {} };
  assert.doesNotThrow(() => vr.renderFrame(0.016, 16, { timeSec: 1, beatPhase: 0, voiceEnv: 0, avgTemperature: 0 }));

  // 4) Non-finite dt / fps & flashLights cap
  vr.setHostEffectiveFps(Number.NaN);
  vr.setHostEffectiveFps(-10);
  assert.equal(vr.hostEffectiveFps, 120);
  vr.debrisCount = 1;
  vr.debrisLife[0] = 1.0;
  vr._stepDebrisPhysics(Number.NaN);
  assert.equal(vr.debrisLife[0], 1.0);
  for (let i = 0; i < 30; i++) vr.triggerSummonBurst("harun", "gold");
  assert.ok(vr.flashLights.length <= 16);
});

test("[CAND-21] HarunCallApp terminates Endless replays at durationTicks, sanitizes NaN RAF ts, and disposes cleanly", () => {
  const app = new HarunCallApp();
  const endlessSim = new HarunCallSimulation({ stageId: "endless", difficultyId: "normal", seedHex: "00112233445566778899aabbccddeeff" });
  for (let i = 0; i < 60; i++) endlessSim.stepFixed(null);
  const parsed = ChaosReplayRecorder.parseVerified(endlessSim.getSummary().replayJson);

  let bgmStopped = 0;
  app.audio.stopBgm = () => {
    bgmStopped++;
  };
  app.sim = new HarunCallSimulation({ stageId: parsed.stageId, difficultyId: parsed.difficultyId, seedHex: parsed.seedHex });
  app.replayData = parsed;
  app.replayCursor = 0;
  app.replayMaxTicks = parsed.durationTicks;
  app._replayCompleted = false;
  app.fixedAcc = 0;

  // Step replay for 1 second (120 ticks > 60 durationTicks): MUST stop at tick 60 and stop BGM!
  for (let f = 0; f < 60; f++) {
    app._stepReplayPlayback(1 / 60);
  }
  assert.equal(app.sim.tick, 60);
  assert.equal(app._replayCompleted, true);
  assert.equal(bgmStopped, 1);

  // Dispose must clean up without throwing in headless mode
  app.dispose();
  assert.equal(app._disposed, true);
});
