import { describe, expect, it } from 'vitest';
import { MemoryStorage } from '../src/adapters/memory_storage.js';
import { signAccessToken, signingKeysFromEnv, verifyAccessToken } from '../src/auth/jwt.js';
import { issueRefreshToken, rotateRefreshToken } from '../src/auth/refresh.js';
import { verifyDpopProof } from '../src/auth/dpop.js';
import { HttpError } from '../src/env.js';
import { createDeviceKey } from './helpers.js';

const S1 = 'secret-one-with-at-least-thirty-two-chars-aaaa';
const S2 = 'secret-two-with-at-least-thirty-two-chars-bbbb';
const S3 = 'secret-three-with-at-least-thirty-two-chars-cc';

describe('atomic JWT_KEYS_JSON & dual-key (kid) access tokens', () => {
  it('rotates atomically with a single JWT_KEYS_JSON secret', async () => {
    const now = 1_800_000_000;
    const ring1 = signingKeysFromEnv({ JWT_KEYS_JSON: JSON.stringify([{ kid: 'k1', secret: S1 }]) });
    const old = await signAccessToken({ iss: 'api', sub: 'u1', did: 'device-0000000001', ttlSeconds: 900, nowSeconds: now }, ring1);

    const ring2 = signingKeysFromEnv({
      JWT_KEYS_JSON: JSON.stringify([
        { kid: 'k3', secret: S3 },
        { kid: 'k2', secret: S2 },
        { kid: 'k1', secret: S1 },
      ]),
    });
    await expect(verifyAccessToken(old.token, ring2, 'api', now + 10)).resolves.toMatchObject({ sub: 'u1' });
    const fresh = await signAccessToken({ iss: 'api', sub: 'u1', did: 'device-0000000001', ttlSeconds: 900, nowSeconds: now }, ring2);
    await expect(verifyAccessToken(fresh.token, ring2, 'api', now + 10)).resolves.toMatchObject({ sub: 'u1' });
  });

  it('keeps old tokens valid across a zero-downtime rotation', async () => {
    const now = 1_800_000_000;
    const old = await signAccessToken({ iss: 'api', sub: 'u1', did: 'device-0000000001', ttlSeconds: 900, nowSeconds: now }, { current: { kid: 'k1', secret: S1 } });
    // After rotation: k2 signs, k1 still verifies.
    const rotated = { current: { kid: 'k2', secret: S2 }, previous: { kid: 'k1', secret: S1 } };
    await expect(verifyAccessToken(old.token, rotated, 'api', now + 10)).resolves.toMatchObject({ sub: 'u1', did: 'device-0000000001' });
    const fresh = await signAccessToken({ iss: 'api', sub: 'u1', did: 'device-0000000001', ttlSeconds: 900, nowSeconds: now }, rotated);
    await expect(verifyAccessToken(fresh.token, rotated, 'api', now + 10)).resolves.toBeTruthy();
    // Once k1 is removed, old tokens are rejected.
    await expect(verifyAccessToken(old.token, { current: { kid: 'k2', secret: S2 } }, 'api', now + 10)).rejects.toBeInstanceOf(HttpError);
  });

  it('rejects tampering, wrong issuer and expiry', async () => {
    const now = 1_800_000_000;
    const keys = { current: { kid: 'k1', secret: S1 } };
    const { token } = await signAccessToken({ iss: 'api', sub: 'u1', did: 'device-0000000001', ttlSeconds: 60, nowSeconds: now }, keys);
    const [h, , s] = token.split('.');
    const forgedPayload = btoa(JSON.stringify({ iss: 'api', sub: 'admin', did: 'x', iat: now, exp: now + 60, jti: 'j' })).replace(/=+$/, '');
    await expect(verifyAccessToken(`${h}.${forgedPayload}.${s}`, keys, 'api', now)).rejects.toThrow();
    await expect(verifyAccessToken(token, keys, 'other', now)).rejects.toThrow();
    await expect(verifyAccessToken(token, keys, 'api', now + 61)).rejects.toMatchObject({ code: 'ACCESS_TOKEN_EXPIRED' });
  });
});

describe('refresh token rotation', () => {
  it('rotates and revokes the whole family on reuse', async () => {
    const storage = new MemoryStorage();
    const now = 1_800_000_000;
    const first = await issueRefreshToken(storage, { userId: 'u1', deviceId: 'd1', ttlSeconds: 1000, now });
    const second = await rotateRefreshToken(storage, first.token, { ttlSeconds: 1000, now: now + 1 });
    expect(second.next.token).not.toBe(first.token);

    let reused = false;
    await expect(
      rotateRefreshToken(storage, first.token, { ttlSeconds: 1000, now: now + 2, onReuse: () => { reused = true; } }),
    ).rejects.toMatchObject({ code: 'REFRESH_TOKEN_REUSED' });
    expect(reused).toBe(true);
    // The attacker's (or victim's) newer token is now revoked too.
    await expect(rotateRefreshToken(storage, second.next.token, { ttlSeconds: 1000, now: now + 3 })).rejects.toMatchObject({ code: 'REFRESH_TOKEN_REVOKED' });
  });

  it('rejects expired and unknown tokens', async () => {
    const storage = new MemoryStorage();
    const t = await issueRefreshToken(storage, { userId: 'u1', deviceId: 'd1', ttlSeconds: 10, now: 100 });
    await expect(rotateRefreshToken(storage, t.token, { ttlSeconds: 10, now: 111 })).rejects.toMatchObject({ code: 'REFRESH_TOKEN_EXPIRED' });
    await expect(rotateRefreshToken(storage, 'x'.repeat(43), { ttlSeconds: 10, now: 100 })).rejects.toMatchObject({ code: 'INVALID_REFRESH_TOKEN' });
  });
});

describe('DPoP device proofs', () => {
  it('accepts a valid proof once and rejects replays and mismatches', async () => {
    const storage = new MemoryStorage();
    const deviceId = 'device-0000000001';
    const key = await createDeviceKey(deviceId);
    const now = 1_800_000_000;
    const url = 'https://api.example.com/v1/me';
    const proof = await key.proof('GET', url, now, 'access-token');
    const base = { method: 'GET', url: `${url}?q=1`, accessToken: 'access-token', publicJwk: key.publicJwk, expectedKid: deviceId, storage, nowSeconds: now };

    await expect(verifyDpopProof({ ...base, proof })).resolves.toMatchObject({ htm: 'GET' });
    await expect(verifyDpopProof({ ...base, proof })).rejects.toMatchObject({ code: 'DPOP_REPLAY' });

    const p2 = await key.proof('GET', url, now, 'access-token');
    await expect(verifyDpopProof({ ...base, proof: p2, method: 'POST' })).rejects.toMatchObject({ code: 'INVALID_DPOP' });
    const p3 = await key.proof('GET', url, now, 'other-token');
    await expect(verifyDpopProof({ ...base, proof: p3 })).rejects.toMatchObject({ code: 'INVALID_DPOP' });
    const p4 = await key.proof('GET', url, now - 120, 'access-token');
    await expect(verifyDpopProof({ ...base, proof: p4 })).rejects.toMatchObject({ code: 'INVALID_DPOP' });

    const other = await createDeviceKey(deviceId);
    const p5 = await other.proof('GET', url, now, 'access-token');
    await expect(verifyDpopProof({ ...base, proof: p5 })).rejects.toMatchObject({ code: 'INVALID_DPOP' });
  });
});
