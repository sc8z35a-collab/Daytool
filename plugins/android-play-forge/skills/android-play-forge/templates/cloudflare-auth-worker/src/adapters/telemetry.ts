import { maskPii } from '../security/audit_log.js';

export type Severity = 'debug' | 'info' | 'warn' | 'error' | 'security';

/** Zero-lock-in telemetry port: console (Workers Logs / Logpush) by default, swap for Cloud Logging etc. */
export interface Telemetry {
  log(severity: Severity, event: string, fields?: Record<string, unknown>): void;
}

function safeStringify(obj: Record<string, unknown>): string {
  const seen = new WeakSet<object>();
  try {
    return JSON.stringify(obj, (_key, value: unknown) => {
      if (typeof value === 'bigint') return value.toString();
      if (value instanceof Error) return { name: value.name, message: value.message };
      if (value && typeof value === 'object') {
        if (seen.has(value)) return '[circular]';
        seen.add(value);
      }
      return value;
    });
  } catch {
    return JSON.stringify({ severity: obj.severity, event: obj.event, ts: obj.ts, error: 'telemetry_serialization_failed' });
  }
}

export class ConsoleTelemetry implements Telemetry {
  log(severity: Severity, event: string, fields: Record<string, unknown> = {}): void {
    const masked = maskPii(fields);
    const extra = masked && typeof masked === 'object' && !Array.isArray(masked) ? (masked as Record<string, unknown>) : {};
    const line = safeStringify({ ...extra, severity, event, ts: Date.now() });
    if (severity === 'error' || severity === 'security') console.error(line);
    else if (severity === 'warn') console.warn(line);
    else console.log(line);
  }
}

/** Collects events in memory (tests). */
export class MemoryTelemetry implements Telemetry {
  readonly events: { severity: Severity; event: string; fields: Record<string, unknown> }[] = [];

  log(severity: Severity, event: string, fields: Record<string, unknown> = {}): void {
    const masked = maskPii(fields);
    const extra = masked && typeof masked === 'object' && !Array.isArray(masked) ? (masked as Record<string, unknown>) : {};
    this.events.push({ severity, event, fields: extra });
  }
}
