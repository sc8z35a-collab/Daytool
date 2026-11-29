import { maskPii } from '../security/audit_log.js';

export type Severity = 'debug' | 'info' | 'warn' | 'error' | 'security';

/** Zero-lock-in telemetry port: console (Workers Logs / Logpush) by default, swap for Cloud Logging etc. */
export interface Telemetry {
  log(severity: Severity, event: string, fields?: Record<string, unknown>): void;
}

export class ConsoleTelemetry implements Telemetry {
  log(severity: Severity, event: string, fields: Record<string, unknown> = {}): void {
    const line = JSON.stringify({ severity, event, ts: Date.now(), ...(maskPii(fields) as Record<string, unknown>) });
    if (severity === 'error' || severity === 'security') console.error(line);
    else if (severity === 'warn') console.warn(line);
    else console.log(line);
  }
}

/** Collects events in memory (tests). */
export class MemoryTelemetry implements Telemetry {
  readonly events: { severity: Severity; event: string; fields: Record<string, unknown> }[] = [];

  log(severity: Severity, event: string, fields: Record<string, unknown> = {}): void {
    this.events.push({ severity, event, fields: maskPii(fields) as Record<string, unknown> });
  }
}
