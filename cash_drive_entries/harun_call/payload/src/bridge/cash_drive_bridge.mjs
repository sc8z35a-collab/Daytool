// SPDX-License-Identifier: GPL-3.0-or-later
// Cash Drive WebMessageListener JSON-RPC Bridge & Partitioned Self-Healing KV Store (Q8:A, Q26:A).
//
// Important host contract (`SandboxedWebRunner.kt`):
// - `window.cashDriveBridge` replies without an echo request ID, so this client strictly
//   serializes outgoing JSON-RPC messages through a FIFO queue to guarantee 1:1 pairing.
// - Each KV value is bounded to <= 256 KiB and encrypted by `CashDriveVaultStore` (AES-256-GCM).
// - Partitioned domains (`meta.v1`, `progress.v1`, `bestiary.v1`, `settings.v1`, `replays.v1`)
//   wrap payloads with `{ schemaVersion, checksum, updatedAt, data }` and perform two-phase
//   `*.bak` backup commits + automatic checksum self-healing fallback on load.

import { fnv1a32 } from "../core/prng.mjs";

export const KV_SCHEMA_VERSION = 1;
export const MAX_KV_VALUE_BYTES = 240 * 1024; // Safe headroom under host's 256 KiB cap

export const DEFAULT_SETTINGS = Object.freeze({
  audioOffsetMs: 0,
  masterVolume: 0.9,
  bgmVolume: 0.65,
  voiceVolume: 1.0,
  sfxVolume: 0.85,
  qualityMode: "auto", // auto | ultra | balanced | performance
  showDiagnostics: false,
  tutorialDone: false,
});

export const DEFAULT_PROGRESS = Object.freeze({
  stages: {}, // stageId -> { bestScore, bestRank, bestCombo, plays }
  unlockedTitles: [],
});

export const DEFAULT_BESTIARY = Object.freeze({
  characters: { player: 1, harun: 1, netsusama: 1 },
  hybrids: [], // { hybridId, nameJa, lineJa, parts, count }
});

export const DEFAULT_REPLAYS = Object.freeze({
  items: [], // up to 4 compact <= 64 KiB Chaos Replays (total kept well under 240 KiB)
});

const MAX_RPC_QUEUE = 64;
const HEX_SEED_RE = /^[0-9a-fA-F]{16,}$/;
const TEXT_ENCODER = new TextEncoder();

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function clampFinite(v, fallback, lo, hi) {
  const n = typeof v === "number" ? v : Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(lo, Math.min(hi, n));
}

/** Low-level serialized JSON-RPC client for `window.cashDriveBridge` (with headless mock support). */
export class CashDriveRpcClient {
  constructor(bridgeObj = null) {
    this.bridge = bridgeObj ?? (typeof window !== "undefined" ? window.cashDriveBridge || null : null);
    this.queue = [];
    this.inFlight = null;
    this.mockKv = new Map();
    this.seedHex = "486172756e43616c6c32303236563031";
    this.effectiveFps = 120;
    this._boundMessageHandler = (ev) => this._onBridgeMessage(ev);

    if (this.bridge && typeof this.bridge.addEventListener === "function") {
      this.bridge.addEventListener("message", this._boundMessageHandler);
    } else if (this.bridge && "onmessage" in this.bridge) {
      this.bridge.onmessage = this._boundMessageHandler;
    }
  }

  dispose() {
    if (this.inFlight) {
      clearTimeout(this.inFlight.timer);
      const pending = this.inFlight;
      this.inFlight = null;
      pending.resolve({ ok: false, error: "RPC_DISPOSED" });
    }
    while (this.queue.length > 0) {
      const item = this.queue.shift();
      item.resolve({ ok: false, error: "RPC_DISPOSED" });
    }
    if (this.bridge && typeof this.bridge.removeEventListener === "function") {
      this.bridge.removeEventListener("message", this._boundMessageHandler);
    } else if (this.bridge && "onmessage" in this.bridge && this.bridge.onmessage === this._boundMessageHandler) {
      this.bridge.onmessage = null;
    }
  }

  isNativeBridgeAvailable() {
    return !!(this.bridge && typeof this.bridge.postMessage === "function");
  }

  _onBridgeMessage(ev) {
    const active = this.inFlight;
    if (!active) return;
    this.inFlight = null;
    clearTimeout(active.timer);
    let parsed = { ok: false, error: "INVALID_RESPONSE" };
    try {
      const raw = typeof ev === "string" ? ev : ev?.data;
      const decoded = typeof raw === "string" ? JSON.parse(raw) : raw;
      parsed = isPlainObject(decoded) ? decoded : { ok: false, error: "INVALID_RESPONSE" };
    } catch {
      parsed = { ok: false, error: "JSON_PARSE_ERROR" };
    }
    active.resolve(parsed);
    this._pump();
  }

  _pump() {
    if (this.inFlight || this.queue.length === 0) return;
    const item = this.queue.shift();
    this.inFlight = item;
    item.timer = setTimeout(() => {
      if (this.inFlight === item) {
        this.inFlight = null;
        item.resolve({ ok: false, error: "RPC_TIMEOUT" });
        this._pump();
      }
    }, 3500);
    try {
      this.bridge.postMessage(JSON.stringify(item.payload));
    } catch {
      clearTimeout(item.timer);
      this.inFlight = null;
      item.resolve({ ok: false, error: "POST_MESSAGE_FAILED" });
      this._pump();
    }
  }

  async call(payload) {
    if (!this.isNativeBridgeAvailable()) {
      return this._mockCall(payload);
    }
    if (this.queue.length >= MAX_RPC_QUEUE) {
      return { ok: false, error: "RPC_QUEUE_FULL" };
    }
    return new Promise((resolve) => {
      this.queue.push({ payload, resolve, timer: null });
      this._pump();
    });
  }

  _mockCall(payload) {
    const m = payload.method;
    if (m === "runtime.heartbeat") {
      return Promise.resolve({ ok: true, seedHex: this.seedHex, effectiveFps: this.effectiveFps });
    }
    if (m === "runtime.requestExit") {
      return Promise.resolve({ ok: true });
    }
    if (m === "kv.get") {
      const val = this.mockKv.has(payload.key) ? this.mockKv.get(payload.key) : null;
      return Promise.resolve({ ok: true, value: val });
    }
    if (m === "kv.put") {
      const val = String(payload.value ?? "");
      if (TEXT_ENCODER.encode(val).length > 256 * 1024) {
        return Promise.resolve({ ok: false, error: "VALUE_TOO_LARGE" });
      }
      this.mockKv.set(payload.key, val);
      return Promise.resolve({ ok: true });
    }
    if (m === "kv.delete") {
      this.mockKv.delete(payload.key);
      return Promise.resolve({ ok: true });
    }
    return Promise.resolve({ ok: false, error: "METHOD_NOT_ALLOWED" });
  }

  async heartbeat() {
    const res = await this.call({ method: "runtime.heartbeat" });
    if (res && res.ok) {
      if (typeof res.seedHex === "string" && HEX_SEED_RE.test(res.seedHex)) {
        this.seedHex = res.seedHex;
      }
      if (typeof res.effectiveFps === "number" && Number.isFinite(res.effectiveFps) && res.effectiveFps >= 30 && res.effectiveFps <= 240) {
        this.effectiveFps = res.effectiveFps;
      }
    }
    return { ok: !!res?.ok, seedHex: this.seedHex, effectiveFps: this.effectiveFps };
  }

  async requestExit() {
    return this.call({ method: "runtime.requestExit" });
  }
}

/** Partitioned, checksum-verified, self-healing (`*.bak`) save repository over Cash Drive KV. */
export class PartitionedSaveStore {
  constructor(rpcClient) {
    this.rpc = rpcClient;
    this._writeLocks = new Map();
  }

  static wrapEnvelope(data) {
    if (data === undefined) {
      throw new TypeError("KV partition data cannot be undefined");
    }
    const canonical = JSON.stringify(data);
    if (typeof canonical !== "string") {
      throw new TypeError("KV partition data is not JSON-serializable");
    }
    const envelope = {
      schemaVersion: KV_SCHEMA_VERSION,
      checksum: fnv1a32(canonical),
      updatedAt: Date.now(),
      data,
    };
    return JSON.stringify(envelope);
  }

  static unwrapEnvelope(raw) {
    if (typeof raw !== "string" || raw.length === 0) return null;
    try {
      const env = JSON.parse(raw);
      if (
        !isPlainObject(env) ||
        env.schemaVersion !== KV_SCHEMA_VERSION ||
        env.data === undefined ||
        typeof env.checksum !== "number" ||
        !Number.isInteger(env.checksum)
      ) {
        return null;
      }
      const canonical = JSON.stringify(env.data);
      if (typeof canonical !== "string") {
        return null;
      }
      const actual = fnv1a32(canonical);
      if (actual !== env.checksum) {
        return null;
      }
      return env.data;
    } catch {
      return null;
    }
  }

  async readPartition(key, fallbackDefault) {
    const primaryRes = await this.rpc.call({ method: "kv.get", key });
    const primaryData = primaryRes?.ok ? PartitionedSaveStore.unwrapEnvelope(primaryRes.value) : null;
    if (primaryData !== null) {
      return { data: primaryData, recoveredFromBackup: false };
    }

    // Primary missing or corrupted -> self-heal from *.bak
    const bakKey = `${key}.bak`;
    const bakRes = await this.rpc.call({ method: "kv.get", key: bakKey });
    const bakData = bakRes?.ok ? PartitionedSaveStore.unwrapEnvelope(bakRes.value) : null;
    if (bakData !== null) {
      // Repair primary partition automatically
      await this.rpc.call({ method: "kv.put", key, value: PartitionedSaveStore.wrapEnvelope(bakData) });
      return { data: bakData, recoveredFromBackup: true };
    }

    return { data: structuredClone(fallbackDefault), recoveredFromBackup: false };
  }

  async writePartition(key, data) {
    const prev = this._writeLocks.get(key) || Promise.resolve();
    const next = prev.catch(() => {}).then(() => this._writePartitionSerialized(key, data));
    this._writeLocks.set(key, next);
    try {
      return await next;
    } finally {
      if (this._writeLocks.get(key) === next) {
        this._writeLocks.delete(key);
      }
    }
  }

  async _writePartitionSerialized(key, data) {
    const wrapped = PartitionedSaveStore.wrapEnvelope(data);
    if (TEXT_ENCODER.encode(wrapped).length > MAX_KV_VALUE_BYTES) {
      throw new Error(`KV partition '${key}' exceeded safe cap (${MAX_KV_VALUE_BYTES} B)`);
    }

    // Phase 1: Preserve existing valid primary into `*.bak` before overwriting
    const existing = await this.rpc.call({ method: "kv.get", key });
    if (existing?.ok && PartitionedSaveStore.unwrapEnvelope(existing.value) !== null) {
      await this.rpc.call({ method: "kv.put", key: `${key}.bak`, value: existing.value });
    }

    // Phase 2: Commit new verified envelope into primary key
    const putRes = await this.rpc.call({ method: "kv.put", key, value: wrapped });
    if (!putRes?.ok) {
      throw new Error(`KV write failed for '${key}': ${putRes?.error || "UNKNOWN"}`);
    }

    // Update lightweight metadata index
    if (key !== "meta.v1") {
      await this.rpc.call({
        method: "kv.put",
        key: "meta.v1",
        value: PartitionedSaveStore.wrapEnvelope({ lastPartition: key, schema: KV_SCHEMA_VERSION }),
      });
    }
    return true;
  }

  async loadAll() {
    const [settings, progress, bestiary, replays] = await Promise.all([
      this.readPartition("settings.v1", DEFAULT_SETTINGS),
      this.readPartition("progress.v1", DEFAULT_PROGRESS),
      this.readPartition("bestiary.v1", DEFAULT_BESTIARY),
      this.readPartition("replays.v1", DEFAULT_REPLAYS),
    ]);
    const rawSettings = isPlainObject(settings.data) ? settings.data : {};
    const rawProgress = isPlainObject(progress.data) ? progress.data : {};
    const rawBestiary = isPlainObject(bestiary.data) ? bestiary.data : {};
    const rawReplays = isPlainObject(replays.data) ? replays.data : {};
    const validQualityModes = new Set(["auto", "ultra", "balanced", "performance"]);
    return {
      settings: {
        audioOffsetMs: clampFinite(rawSettings.audioOffsetMs, DEFAULT_SETTINGS.audioOffsetMs, -250, 250),
        masterVolume: clampFinite(rawSettings.masterVolume, DEFAULT_SETTINGS.masterVolume, 0, 1.5),
        bgmVolume: clampFinite(rawSettings.bgmVolume, DEFAULT_SETTINGS.bgmVolume, 0, 1.5),
        voiceVolume: clampFinite(rawSettings.voiceVolume, DEFAULT_SETTINGS.voiceVolume, 0, 1.5),
        sfxVolume: clampFinite(rawSettings.sfxVolume, DEFAULT_SETTINGS.sfxVolume, 0, 1.5),
        qualityMode: validQualityModes.has(rawSettings.qualityMode)
          ? rawSettings.qualityMode
          : DEFAULT_SETTINGS.qualityMode,
        showDiagnostics: Boolean(rawSettings.showDiagnostics),
        tutorialDone: Boolean(rawSettings.tutorialDone),
      },
      progress: {
        stages: isPlainObject(rawProgress.stages) ? { ...rawProgress.stages } : {},
        unlockedTitles: Array.isArray(rawProgress.unlockedTitles) ? rawProgress.unlockedTitles : [],
      },
      bestiary: {
        characters: {
          ...DEFAULT_BESTIARY.characters,
          ...(isPlainObject(rawBestiary.characters) ? rawBestiary.characters : {}),
        },
        hybrids: Array.isArray(rawBestiary.hybrids) ? rawBestiary.hybrids : [],
      },
      replays: {
        items: Array.isArray(rawReplays.items) ? rawReplays.items : [],
      },
      recoveredAny:
        settings.recoveredFromBackup ||
        progress.recoveredFromBackup ||
        bestiary.recoveredFromBackup ||
        replays.recoveredFromBackup,
    };
  }
}
