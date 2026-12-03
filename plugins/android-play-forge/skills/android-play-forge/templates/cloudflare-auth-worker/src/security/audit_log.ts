import { type AuditRow, ConflictError, type Storage } from '../adapters/storage.js';
import { canonicalJson, sha256Hex } from '../util/encoding.js';

/**
 * Tamper-evident (hash-chained) audit log.
 * hash_n = SHA-256(prev_hash || "\n" || canonical_json({ts, actor, action, detail}))
 * Any edit/deletion in the middle breaks every following hash → detectable with verifyAuditChain().
 */
export const GENESIS_HASH = 'GENESIS';

const EMAIL_RE = /([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9])[A-Za-z0-9.-]*(\.[A-Za-z]{2,})/g;
const IPV4_RE = /\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b/g;
const LONG_TOKEN_RE = /\b[A-Za-z0-9_-]{32,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|\b[A-Za-z0-9_-]{40,}\b/g;
const SENSITIVE_KEYS =
  /^(password|passphrase|secret|client_?secret|token|refresh_?token|access_?token|id_?token|authorization|credential|private_?key|integrity_?token|purchase_?token|api_?key|cookie|set_?cookie|jwt|session_?id|pepper|otp|pin|dpop|dpop_?proof)$/i;

/** Masks e-mail addresses, IPv4 host parts and bearer-like tokens; drops values of sensitive keys. */
export function maskPii(value: unknown, depth = 0, seen = new WeakSet<object>()): unknown {
  if (depth > 6) return '[depth]';
  if (typeof value === 'string') {
    return value.replace(LONG_TOKEN_RE, '[redacted-token]').replace(EMAIL_RE, '$1***@$2***$3').replace(IPV4_RE, '$1.x');
  }
  if (value && typeof value === 'object') {
    if (seen.has(value)) return '[circular]';
    seen.add(value);
    if (Array.isArray(value)) return value.map((v) => maskPii(v, depth + 1, seen));
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = SENSITIVE_KEYS.test(k) ? '[redacted]' : maskPii(v, depth + 1, seen);
    }
    return out;
  }
  return value;
}

export function shardKeyFor(actor: string, tsMs: number, shards = 16): string {
  const safeTs = Number.isFinite(tsMs) ? tsMs : Date.now();
  const safeShards = Number.isInteger(shards) && shards > 0 ? shards : 16;
  const day = new Date(safeTs).toISOString().slice(0, 10);
  // 32-bit FNV-1a gives deterministic shard routing with zero async overhead.
  let h = 2166136261;
  for (let i = 0; i < actor.length; i++) {
    h ^= actor.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const bucket = (h >>> 0) % safeShards;
  return `${day}:s${bucket}`;
}

export async function computeAuditHash(
  prevHash: string,
  entry: { chainKey: string; ts: number; actor: string; action: string; detail: string },
): Promise<string> {
  return sha256Hex(`${prevHash}\n${canonicalJson(entry)}`);
}

export async function appendAudit(
  storage: Storage,
  event: { actor: string; action: string; detail?: Record<string, unknown>; ts?: number; chainKey?: string },
  maxAttempts = 8,
): Promise<AuditRow> {
  const ts = event.ts ?? Date.now();
  const detail = JSON.stringify(maskPii(event.detail ?? {}));
  const actor = String(maskPii(event.actor));
  const chainKey = event.chainKey ?? shardKeyFor(actor, ts);
  const attempts = Number.isFinite(maxAttempts) ? Math.max(1, Math.floor(maxAttempts)) : 8;
  for (let attempt = 0; attempt < attempts; attempt++) {
    const prevHash = (await storage.getLastAuditHash(chainKey)) ?? GENESIS_HASH;
    const hash = await computeAuditHash(prevHash, { chainKey, ts, actor, action: event.action, detail });
    const row: AuditRow = { chainKey, prevHash, hash, ts, actor, action: event.action, detail };
    try {
      await storage.insertAudit(row);
      return row;
    } catch (err) {
      if (!(err instanceof ConflictError)) throw err;
      // Another isolate appended to the same shard first: re-read tip and retry.
    }
  }
  throw new Error('audit append failed after retries');
}

export async function verifyAuditChain(
  rows: AuditRow[],
): Promise<{ ok: true } | { ok: false; brokenAtIndex: number; chainKey: string }> {
  const prevByChain = new Map<string, string>();
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i]!;
    const chainKey = r.chainKey || 'global';
    const prev = prevByChain.get(chainKey) ?? GENESIS_HASH;
    if (r.prevHash !== prev) return { ok: false, brokenAtIndex: i, chainKey };
    const expected = await computeAuditHash(prev, { chainKey, ts: r.ts, actor: r.actor, action: r.action, detail: r.detail });
    if (expected !== r.hash) return { ok: false, brokenAtIndex: i, chainKey };
    prevByChain.set(chainKey, r.hash);
  }
  return { ok: true };
}
