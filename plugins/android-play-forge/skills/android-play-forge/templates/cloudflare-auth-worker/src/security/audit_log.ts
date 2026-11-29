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
const SENSITIVE_KEYS = /^(password|secret|token|refresh_?token|access_?token|id_?token|authorization|credential|private_?key|integrity_?token|purchase_?token)$/i;

/** Masks e-mail addresses, IPv4 host parts and bearer-like tokens; drops values of sensitive keys. */
export function maskPii(value: unknown, depth = 0): unknown {
  if (depth > 6) return '[depth]';
  if (typeof value === 'string') {
    return value.replace(LONG_TOKEN_RE, '[redacted-token]').replace(EMAIL_RE, '$1***@$2***$3').replace(IPV4_RE, '$1.x');
  }
  if (Array.isArray(value)) return value.map((v) => maskPii(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = SENSITIVE_KEYS.test(k) ? '[redacted]' : maskPii(v, depth + 1);
    }
    return out;
  }
  return value;
}

export async function computeAuditHash(prevHash: string, entry: { ts: number; actor: string; action: string; detail: string }): Promise<string> {
  return sha256Hex(`${prevHash}\n${canonicalJson(entry)}`);
}

export async function appendAudit(
  storage: Storage,
  event: { actor: string; action: string; detail?: Record<string, unknown>; ts?: number },
  maxAttempts = 4,
): Promise<AuditRow> {
  const ts = event.ts ?? Date.now();
  const detail = JSON.stringify(maskPii(event.detail ?? {}));
  const actor = String(maskPii(event.actor));
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const prevHash = (await storage.getLastAuditHash()) ?? GENESIS_HASH;
    const hash = await computeAuditHash(prevHash, { ts, actor, action: event.action, detail });
    const row: AuditRow = { prevHash, hash, ts, actor, action: event.action, detail };
    try {
      await storage.insertAudit(row);
      return row;
    } catch (err) {
      if (!(err instanceof ConflictError)) throw err;
      // Another isolate appended first: re-read the tip and retry.
    }
  }
  throw new Error('audit append failed after retries');
}

export async function verifyAuditChain(rows: AuditRow[]): Promise<{ ok: true } | { ok: false; brokenAtIndex: number }> {
  let prev = GENESIS_HASH;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i]!;
    if (r.prevHash !== prev) return { ok: false, brokenAtIndex: i };
    const expected = await computeAuditHash(prev, { ts: r.ts, actor: r.actor, action: r.action, detail: r.detail });
    if (expected !== r.hash) return { ok: false, brokenAtIndex: i };
    prev = r.hash;
  }
  return { ok: true };
}
