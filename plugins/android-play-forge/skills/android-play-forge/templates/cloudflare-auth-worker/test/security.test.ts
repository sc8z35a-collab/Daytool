import { describe, expect, it } from 'vitest';
import { MemoryStorage } from '../src/adapters/memory_storage.js';
import { appendAudit, maskPii, verifyAuditChain } from '../src/security/audit_log.js';
import { CircuitBreaker, evaluateForClient, parseAppConfig, rolloutBucket } from '../src/security/kill_switch.js';
import { evaluateIntegrity, type IntegrityPayload } from '../src/security/integrity.js';
import { signInRequestHash } from '../src/routes/auth.js';
import { normalizeCertDigest, sha256Base64Url } from '../src/util/encoding.js';

describe('Android ⇄ Worker contract', () => {
  it('builds the same sign-in requestHash as PlayIntegrityStandardClient.signInOperation()', async () => {
    const jwk = { kty: 'EC', crv: 'P-256', x: 'abc_-1', y: 'def-_2' };
    const kotlinString = 'signin|nonce-123|device-0000000001|{"crv":"P-256","kty":"EC","x":"abc_-1","y":"def-_2"}';
    expect(await signInRequestHash('nonce-123', 'device-0000000001', jwk)).toBe(await sha256Base64Url(kotlinString));
  });
});

describe('hash-chained audit log', () => {
  it('detects modification of any past entry across shards', async () => {
    const storage = new MemoryStorage();
    for (let i = 0; i < 4; i++) await appendAudit(storage, { actor: 'u1', action: `a${i}`, detail: { i }, ts: 1_800_000_000_000 + i });
    await appendAudit(storage, { actor: 'u2', action: 'other', detail: { x: 1 }, ts: 1_800_000_000_010 });
    const rows = await storage.listAudit(100);
    expect(await verifyAuditChain(rows)).toEqual({ ok: true });

    rows[1] = { ...rows[1]!, detail: JSON.stringify({ i: 999 }) };
    const result = await verifyAuditChain(rows);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.brokenAtIndex).toBe(1);
  });

  it('masks PII and secrets before storing', () => {
    const masked = maskPii({ email: 'alice@example.com', note: 'from 203.0.113.42 alice@example.com', refreshToken: 'abc', nested: { idToken: 'x' } }) as Record<string, unknown>;
    expect(masked.email).toBe('a***@e***.com');
    expect(masked.note).toBe('from 203.0.113.x a***@e***.com');
    expect(masked.refreshToken).toBe('[redacted]');
    expect((masked.nested as Record<string, unknown>).idToken).toBe('[redacted]');
  });
});

describe('remote control plane', () => {
  const config = parseAppConfig({
    minVersionCode: 100,
    latestVersionCode: 120,
    updatePolicy: 'soft',
    killedVersionCodes: [110],
    killMessage: 'update now',
    features: { editor: { enabled: true, rollout: 0.5 }, beta: { enabled: true, minVersionCode: 115 } },
  });

  it('computes forced / soft / killed decisions', async () => {
    expect((await evaluateForClient(config, 99, null)).update).toBe('forced');
    expect((await evaluateForClient(config, 105, null)).update).toBe('soft');
    expect((await evaluateForClient(config, 120, null)).update).toBe('none');
    const killed = await evaluateForClient(config, 110, null);
    expect(killed).toMatchObject({ update: 'forced', killed: true, message: 'update now' });
    expect((await evaluateForClient(config, 114, 'u1')).features.beta).toBe(false);
    expect((await evaluateForClient(config, 115, 'u1')).features.beta).toBe(true);
  });

  it('assigns rollout buckets deterministically', async () => {
    const a = await rolloutBucket('user-42', 'editor');
    expect(await rolloutBucket('user-42', 'editor')).toBe(a);
    expect(a).toBeGreaterThanOrEqual(0);
    expect(a).toBeLessThan(1);
    let on = 0;
    for (let i = 0; i < 400; i++) if ((await evaluateForClient(config, 120, `u${i}`)).features.editor) on++;
    expect(on).toBeGreaterThan(140);
    expect(on).toBeLessThan(260);
  });

  it('trips the circuit breaker on sustained upstream failures and half-opens later', () => {
    const breaker = new CircuitBreaker(0.5, 4, 60_000, 1_000);
    for (let i = 0; i < 4; i++) breaker.record(false, 10);
    expect(breaker.canPass(20)).toBe(false);
    expect(breaker.canPass(2_000)).toBe(true);
  });
});

describe('Play Integrity policy', () => {
  const nowMs = 1_800_000_000_000;
  const certHex = 'AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89';
  const good: IntegrityPayload = {
    requestDetails: { requestPackageName: 'com.example.forge', requestHash: 'hash-1', timestampMillis: String(nowMs - 1_000) },
    appIntegrity: { appRecognitionVerdict: 'PLAY_RECOGNIZED', packageName: 'com.example.forge', certificateSha256Digest: [normalizeCertDigest(certHex)] },
    deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_DEVICE_INTEGRITY'] },
    accountDetails: { appLicensingVerdict: 'LICENSED' },
  };
  const policy = { packageName: 'com.example.forge', expectedRequestHash: 'hash-1', allowedCertDigests: [certHex], mode: 'play' as const, nowMs };

  it('accepts a healthy Play-recognized app', () => {
    expect(evaluateIntegrity(good, policy)).toEqual({ risk: 'low', reasons: [], accepted: true });
  });

  it('fails closed in play mode when allowedCertDigests or certificateSha256Digest is empty', () => {
    expect(evaluateIntegrity(good, { ...policy, allowedCertDigests: [] })).toMatchObject({
      risk: 'high',
      accepted: false,
      reasons: ['missing_allowed_cert_config'],
    });
    const noCerts = { ...good, appIntegrity: { ...good.appIntegrity, certificateSha256Digest: [] } };
    expect(evaluateIntegrity(noCerts, policy)).toMatchObject({
      risk: 'high',
      accepted: false,
      reasons: ['missing_signing_certificate'],
    });
  });

  it('rejects binding mismatches and re-signed binaries', () => {
    expect(evaluateIntegrity(good, { ...policy, expectedRequestHash: 'other' }).accepted).toBe(false);
    const resigned = { ...good, appIntegrity: { ...good.appIntegrity, certificateSha256Digest: ['ZmFrZQ'] } };
    expect(evaluateIntegrity(resigned, policy)).toMatchObject({ risk: 'high', accepted: false });
  });

  it('treats sideloaded test builds as medium only in sideload-test mode', () => {
    const sideloaded = { ...good, appIntegrity: { ...good.appIntegrity, appRecognitionVerdict: 'UNRECOGNIZED_VERSION' } };
    expect(evaluateIntegrity(sideloaded, policy).accepted).toBe(false);
    expect(evaluateIntegrity(sideloaded, { ...policy, mode: 'sideload-test' })).toMatchObject({ risk: 'medium', accepted: true });
  });

  it('downgrades weak devices to medium without blocking', () => {
    const weak = { ...good, deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_BASIC_INTEGRITY'] } };
    expect(evaluateIntegrity(weak, policy)).toMatchObject({ risk: 'medium', accepted: true, reasons: ['basic_integrity_only'] });
  });
});
