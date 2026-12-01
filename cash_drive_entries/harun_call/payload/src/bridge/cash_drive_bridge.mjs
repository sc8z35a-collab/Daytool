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

/** Low-level serialized JSON-RPC client for `window.cashDriveBridge` (with headless mock support). */
export class CashDriveRpcClient {
  constructor(bridgeObj = null) {
    this.bridge = bridgeObj ?? (typeof window !== "undefined" ? window.cashDriveBridge || null : null);
    this.queue = [];
    this.inFlight = null;
    this.mockKv = new Map();
    this.seedHex = "486172756e43616c6c32303236563031";
    this.effectiveFps = 120;

    if (this.bridge && typeof this.bridge.addEventListener === "function") {
      this.bridge.addEventListener("message", (ev) => this._onBridgeMessage(ev));
    } else if (this.bridge && "onmessage" in this.bridge) {
      this.bridge.onmessage = (ev) => this._onBridgeMessage(ev);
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
      parsed = JSON.parse(raw);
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
      if (val.length > 256 * 1024) {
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
      if (typeof res.seedHex === "string" && res.seedHex.length >= 16) {
        this.seedHex = res.seedHex;
      }
      if (typeof res.effectiveFps === "number" && res.effectiveFps >= 30) {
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
  }

  static wrapEnvelope(data) {
    const canonical = JSON.stringify(data);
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
      if (!env || typeof env !== "object" || env.schemaVersion !== KV_SCHEMA_VERSION) {
        return null;
      }
      const canonical = JSON.stringify(env.data);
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
    const wrapped = PartitionedSaveStore.wrapEnvelope(data);
    if (new TextEncoder().encode(wrapped).length > MAX_KV_VALUE_BYTES) {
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
    return {
      settings: { ...DEFAULT_SETTINGS, ...settings.data },
      progress: { ...DEFAULT_PROGRESS, ...progress.data },
      bestiary: {
        characters: { ...DEFAULT_BESTIARY.characters, ...(bestiary.data?.characters || {}) },
        hybrids: Array.isArray(bestiary.data?.hybrids) ? bestiary.data.hybrids : [],
      },
      replays: {
        items: Array.isArray(replays.data?.items) ? replays.data.items : [],
      },
      recoveredAny:
        settings.recoveredFromBackup ||
        progress.recoveredFromBackup ||
        bestiary.recoveredFromBackup ||
        replays.recoveredFromBackup,
    };
  }
}
