import { beforeEach, describe, expect, it } from 'vitest';
import { MemoryStorage } from '../src/adapters/memory_storage.js';
import { MemoryTelemetry } from '../src/adapters/telemetry.js';
import { clearGoogleJwksCache } from '../src/auth/google_jwks.js';
import { computeBillingAccountId, revokeOrRefundPurchase, verifyAndAcknowledge } from '../src/billing/play_billing.js';
import { routeRequest } from '../src/index.js';
import { clearAppConfigCache } from '../src/routes/config.js';
import { WEB_CLIENT_ID, createDeviceKey, createFakeServiceAccountJson, createGoogleSigner, makeEnv } from './helpers.js';

const BASE = 'https://api.example.com';
const NOW = 1_800_000_000;
const allowAll = { allow: async () => true };

describe('Play Billing v2, account recovery, consumables & RTDN', () => {
  beforeEach(() => {
    clearGoogleJwksCache();
    clearAppConfigCache();
  });

  it('rejects missing or mismatched obfuscatedExternalAccountId BEFORE calling acknowledge', async () => {
    const storage = new MemoryStorage();
    const sa = await createFakeServiceAccountJson();
    const calls: string[] = [];

    const mockFetcher = (accountId?: string): typeof fetch => async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      if (url.includes('oauth2.googleapis.com/token')) {
        return new Response(JSON.stringify({ access_token: 'mock-token', expires_in: 3600 }));
      }
      if (url.includes('/purchases/productsv2/tokens/')) {
        return new Response(
          JSON.stringify({
            productLineItem: [{ productId: 'pro_unlock' }],
            purchaseStateContext: { purchaseState: 'PURCHASED' },
            acknowledgementState: 'ACKNOWLEDGEMENT_STATE_PENDING',
            orderId: 'GPA.1234',
            ...(accountId ? { obfuscatedExternalAccountId: accountId } : {}),
          }),
        );
      }
      return new Response('{}', { status: 200 });
    };

    await expect(
      verifyAndAcknowledge(
        { kind: 'product', productId: 'pro_unlock', purchaseToken: 'token-missing-account-1234', userId: 'u1', accountHash: 'a'.repeat(64) },
        { storage, packageName: 'com.example.forge', serviceAccountJson: sa, fetcher: mockFetcher(undefined), now: NOW * 1000 },
      ),
    ).rejects.toMatchObject({ code: 'ACCOUNT_BINDING_MISSING' });
    expect(calls.some((u) => u.includes(':acknowledge'))).toBe(false);

    calls.length = 0;
    await expect(
      verifyAndAcknowledge(
        { kind: 'product', productId: 'pro_unlock', purchaseToken: 'token-wrong-account-1234', userId: 'u1', accountHash: 'a'.repeat(64) },
        { storage, packageName: 'com.example.forge', serviceAccountJson: sa, fetcher: mockFetcher('b'.repeat(64)), now: NOW * 1000 },
      ),
    ).rejects.toMatchObject({ code: 'ACCOUNT_MISMATCH' });
    expect(calls.some((u) => u.includes(':acknowledge'))).toBe(false);
  });

  it('consumes consumable products server-side and prevents double-granting', async () => {
    const storage = new MemoryStorage();
    const sa = await createFakeServiceAccountJson();
    const accountHash = 'c'.repeat(64);
    let consumeCalls = 0;

    const fetcher: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('oauth2.googleapis.com/token')) return new Response(JSON.stringify({ access_token: 'mock', expires_in: 3600 }));
      if (url.includes('/purchases/productsv2/tokens/')) {
        return new Response(
          JSON.stringify({
            productLineItem: [{ productId: 'gems_100', productOfferDetails: { consumptionState: 'CONSUMPTION_STATE_YET_TO_BE_CONSUMED' } }],
            purchaseStateContext: { purchaseState: 'PURCHASED' },
            acknowledgementState: 'ACKNOWLEDGEMENT_STATE_PENDING',
            orderId: 'GPA.GEMS.1',
            obfuscatedExternalAccountId: accountHash,
          }),
        );
      }
      if (url.endsWith(':consume')) {
        consumeCalls += 1;
        return new Response(null, { status: 204 });
      }
      return new Response('unexpected', { status: 500 });
    };

    const first = await verifyAndAcknowledge(
      { kind: 'product', productId: 'gems_100', purchaseToken: 'token-consumable-0001', userId: 'u1', accountHash, consumable: true },
      { storage, packageName: 'com.example.forge', serviceAccountJson: sa, fetcher, now: NOW * 1000 },
    );
    expect(first).toMatchObject({ granted: true, consumed: true, alreadyProcessed: false });
    expect(consumeCalls).toBe(1);

    const replay = await verifyAndAcknowledge(
      { kind: 'product', productId: 'gems_100', purchaseToken: 'token-consumable-0001', userId: 'u1', accountHash, consumable: true },
      { storage, packageName: 'com.example.forge', serviceAccountJson: sa, fetcher, now: NOW * 1000 },
    );
    expect(replay).toMatchObject({ granted: false, state: 'already_consumed', alreadyProcessed: true, consumed: true });
    expect(consumeCalls).toBe(1);
  });

  it('anonymizes purchases on account deletion, re-attaches them on re-registration, and revokes on RTDN', async () => {
    const sa = await createFakeServiceAccountJson();
    const env = makeEnv({ PLAY_SERVICE_ACCOUNT_JSON: sa });
    const storage = new MemoryStorage();
    const telemetry = new MemoryTelemetry();
    const google = await createGoogleSigner();
    const deviceId = 'device-billing-0123456789';
    const device = await createDeviceKey(deviceId);
    const billingAccountId = await computeBillingAccountId('google-sub-buyer', env);
    let playPurchaseState: 'PURCHASED' | 'CANCELLED' = 'PURCHASED';

    const combinedFetcher: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === env.GOOGLE_JWKS_URL) return google.fetcher(input, init);
      if (url.includes('oauth2.googleapis.com/token')) return new Response(JSON.stringify({ access_token: 'mock', expires_in: 3600 }));
      if (url.includes('/purchases/productsv2/tokens/')) {
        return new Response(
          JSON.stringify({
            productLineItem: [{ productId: 'pro_unlock' }],
            purchaseStateContext: { purchaseState: playPurchaseState },
            acknowledgementState: 'ACKNOWLEDGEMENT_STATE_PENDING',
            orderId: 'GPA.PRO.99',
            obfuscatedExternalAccountId: billingAccountId,
          }),
        );
      }
      if (url.endsWith(':acknowledge') || url.includes(':refund?revoke=true')) return new Response(null, { status: 204 });
      return new Response('not found', { status: 404 });
    };

    const opts = { storage, telemetry, fetcher: combinedFetcher, nowSeconds: () => NOW, rateLimiter: allowAll };

    // 1. First sign-in + purchase verification
    const n1 = 'nonce-billing-first-0001';
    const id1 = await google.signIdToken({
      iss: 'https://accounts.google.com', aud: WEB_CLIENT_ID, sub: 'google-sub-buyer', email: 'buyer@example.com',
      email_verified: true, iat: NOW, exp: NOW + 600, nonce: n1,
    });
    const s1Res = await routeRequest(new Request(`${BASE}/v1/auth/google`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ idToken: id1, nonce: n1, deviceId, devicePublicKey: device.publicJwk }),
    }), env, opts);
    expect(s1Res.status).toBe(200);
    const s1 = (await s1Res.json()) as { accessToken: string; billingAccountId: string };
    expect(s1.billingAccountId).toBe(billingAccountId);

    const verifyUrl = `${BASE}/v1/billing/verify`;
    const v1 = await routeRequest(new Request(verifyUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${s1.accessToken}`,
        'dpop-proof': await device.proof('POST', verifyUrl, NOW, s1.accessToken),
      },
      body: JSON.stringify({ kind: 'product', productId: 'pro_unlock', purchaseToken: 'purchase-token-restore-001' }),
    }), env, opts);
    expect(v1.status).toBe(200);

    // 2. Delete account -> user removed, purchase anonymized (userId = null, accountHash preserved)
    const delUrl = `${BASE}/v1/account`;
    const del = await routeRequest(new Request(delUrl, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${s1.accessToken}`, 'dpop-proof': await device.proof('DELETE', delUrl, NOW, s1.accessToken) },
    }), env, opts);
    expect(del.status).toBe(200);
    expect((await storage.getPurchase('purchase-token-restore-001'))?.userId).toBeNull();

    // 3. Re-register with the same Google account -> purchase automatically re-attached!
    const n2 = 'nonce-billing-second-0002';
    const id2 = await google.signIdToken({
      iss: 'https://accounts.google.com', aud: WEB_CLIENT_ID, sub: 'google-sub-buyer', email: 'buyer@example.com',
      email_verified: true, iat: NOW, exp: NOW + 600, nonce: n2,
    });
    const s2Res = await routeRequest(new Request(`${BASE}/v1/auth/google`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ idToken: id2, nonce: n2, deviceId, devicePublicKey: device.publicJwk }),
    }), env, opts);
    const s2 = (await s2Res.json()) as { accessToken: string; user: { id: string } };
    expect((await storage.getPurchase('purchase-token-restore-001'))?.userId).toBe(s2.user.id);

    const entUrl = `${BASE}/v1/billing/entitlements`;
    const ent1 = await routeRequest(new Request(entUrl, {
      headers: { authorization: `Bearer ${s2.accessToken}`, 'dpop-proof': await device.proof('GET', entUrl, NOW, s2.accessToken) },
    }), env, opts);
    expect(((await ent1.json()) as { entitlements: Array<{ productId: string }> }).entitlements.map((e) => e.productId)).toEqual(['pro_unlock']);

    // 4. RTDN voided purchase webhook (secret required + re-queries Play API + revokes entitlement)
    const rtdnPayload = btoa(JSON.stringify({
      packageName: 'com.example.forge',
      voidedPurchaseNotification: { purchaseToken: 'purchase-token-restore-001', orderId: 'GPA.PRO.99', productType: 2, refundType: 1 },
    }));
    const badRtdn = await routeRequest(new Request(`${BASE}/v1/billing/rtdn`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-forge-rtdn-secret': 'wrong-secret' },
      body: JSON.stringify({ message: { data: rtdnPayload, messageId: 'msg-1' } }),
    }), env, opts);
    expect(badRtdn.status).toBe(401);

    playPurchaseState = 'CANCELLED';
    const okRtdn = await routeRequest(new Request(`${BASE}/v1/billing/rtdn?token=${encodeURIComponent(env.RTDN_WEBHOOK_SECRET!)}`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: { data: rtdnPayload, messageId: 'msg-1' } }),
    }), env, opts);
    expect(okRtdn.status).toBe(200);
    expect((await storage.getPurchase('purchase-token-restore-001'))?.revokedAt).not.toBeNull();

    // Entitlement is now revoked
    const ent2 = await routeRequest(new Request(entUrl, {
      headers: { authorization: `Bearer ${s2.accessToken}`, 'dpop-proof': await device.proof('GET', entUrl, NOW, s2.accessToken) },
    }), env, opts);
    expect(((await ent2.json()) as { entitlements: unknown[] }).entitlements).toEqual([]);

    // 5. Operator refund helper works with orders:refund?revoke=true
    await expect(
      revokeOrRefundPurchase(
        { kind: 'product', purchaseToken: 'purchase-token-restore-001', orderId: 'GPA.PRO.99', reason: 'support_refund' },
        { storage, packageName: 'com.example.forge', serviceAccountJson: sa, fetcher: combinedFetcher, now: NOW * 1000 },
      ),
    ).resolves.toEqual({ ok: true });
  });
});
