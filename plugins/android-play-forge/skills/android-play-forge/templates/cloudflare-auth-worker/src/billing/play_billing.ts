import { HttpError } from '../env.js';
import type { PurchaseRecord, Storage } from '../adapters/storage.js';
import { getGoogleAccessToken } from '../google/service_account.js';

/**
 * Server-side verification for Google Play Billing (client library v8+/9.1).
 * One-time products: purchases.products.get / :acknowledge
 * Subscriptions:     purchases.subscriptionsv2.get / purchases.subscriptions:acknowledge
 * Always acknowledge within 3 days or Google refunds the purchase automatically.
 * Check the Android Publisher API reference for newer endpoints before going live.
 */
const SCOPE = 'https://www.googleapis.com/auth/androidpublisher';
const API = 'https://androidpublisher.googleapis.com/androidpublisher/v3/applications';

export interface VerifyPurchaseInput {
  kind: 'product' | 'subscription';
  productId: string;
  purchaseToken: string;
  userId: string;
  /** Expected obfuscatedExternalAccountId (e.g. SHA-256 of the user id) set by the client. */
  expectedAccountId?: string;
}

export interface VerifiedPurchase {
  granted: boolean;
  state: string;
  orderId: string | null;
  alreadyProcessed: boolean;
}

interface ProductPurchase {
  purchaseState?: number; // 0 purchased, 1 canceled, 2 pending
  acknowledgementState?: number; // 0 not yet, 1 acknowledged
  orderId?: string;
  obfuscatedExternalAccountId?: string;
}

interface SubscriptionPurchaseV2 {
  subscriptionState?: string;
  acknowledgementState?: string;
  latestOrderId?: string;
  lineItems?: { productId?: string; expiryTime?: string }[];
  externalAccountIdentifiers?: { obfuscatedExternalAccountId?: string };
}

export async function verifyAndAcknowledge(
  input: VerifyPurchaseInput,
  deps: { storage: Storage; packageName: string; serviceAccountJson: string | undefined; fetcher?: typeof fetch; now?: number },
): Promise<VerifiedPurchase> {
  if (!/^[A-Za-z0-9._-]{1,200}$/.test(input.productId)) throw new HttpError(400, 'INVALID_PRODUCT', 'Invalid product id.');
  if (!/^[A-Za-z0-9._-]{10,1000}$/.test(input.purchaseToken)) throw new HttpError(400, 'INVALID_PURCHASE_TOKEN', 'Invalid purchase token.');

  const fetcher = deps.fetcher ?? fetch;
  const now = deps.now ?? Date.now();
  const existing = await deps.storage.getPurchase(input.purchaseToken);
  if (existing && existing.userId !== input.userId) {
    throw new HttpError(409, 'PURCHASE_OWNED_BY_OTHER_USER', 'This purchase belongs to another account.');
  }

  const accessToken = await getGoogleAccessToken(deps.serviceAccountJson, SCOPE, fetcher);
  const auth = { authorization: `Bearer ${accessToken}` };
  const pkg = encodeURIComponent(deps.packageName);
  const token = encodeURIComponent(input.purchaseToken);

  let granted = false;
  let state = 'unknown';
  let orderId: string | null = null;
  let needsAck = false;
  let accountId: string | undefined;

  if (input.kind === 'product') {
    const res = await fetcher(`${API}/${pkg}/purchases/products/${encodeURIComponent(input.productId)}/tokens/${token}`, { headers: auth });
    if (!res.ok) throw new HttpError(502, 'PLAY_VERIFY_FAILED', `products.get HTTP ${res.status}`);
    const p = (await res.json()) as ProductPurchase;
    state = p.purchaseState === 0 ? 'purchased' : p.purchaseState === 2 ? 'pending' : 'canceled';
    granted = p.purchaseState === 0;
    needsAck = granted && p.acknowledgementState === 0;
    orderId = p.orderId ?? null;
    accountId = p.obfuscatedExternalAccountId;
    if (needsAck) {
      const ack = await fetcher(`${API}/${pkg}/purchases/products/${encodeURIComponent(input.productId)}/tokens/${token}:acknowledge`, {
        method: 'POST',
        headers: { ...auth, 'content-type': 'application/json' },
        body: '{}',
      });
      if (!ack.ok) throw new HttpError(502, 'PLAY_ACK_FAILED', `acknowledge HTTP ${ack.status}`);
    }
  } else {
    const res = await fetcher(`${API}/${pkg}/purchases/subscriptionsv2/tokens/${token}`, { headers: auth });
    if (!res.ok) throw new HttpError(502, 'PLAY_VERIFY_FAILED', `subscriptionsv2.get HTTP ${res.status}`);
    const s = (await res.json()) as SubscriptionPurchaseV2;
    const item = (s.lineItems ?? []).find((li) => li.productId === input.productId);
    if (!item) throw new HttpError(400, 'PRODUCT_MISMATCH', 'Subscription does not contain the product.');
    state = s.subscriptionState ?? 'unknown';
    granted = state === 'SUBSCRIPTION_STATE_ACTIVE' || state === 'SUBSCRIPTION_STATE_IN_GRACE_PERIOD';
    needsAck = granted && s.acknowledgementState === 'ACKNOWLEDGEMENT_STATE_PENDING';
    orderId = s.latestOrderId ?? null;
    accountId = s.externalAccountIdentifiers?.obfuscatedExternalAccountId;
    if (needsAck) {
      const ack = await fetcher(`${API}/${pkg}/purchases/subscriptions/${encodeURIComponent(input.productId)}/tokens/${token}:acknowledge`, {
        method: 'POST',
        headers: { ...auth, 'content-type': 'application/json' },
        body: '{}',
      });
      if (!ack.ok) throw new HttpError(502, 'PLAY_ACK_FAILED', `acknowledge HTTP ${ack.status}`);
    }
  }

  if (input.expectedAccountId && accountId && accountId !== input.expectedAccountId) {
    throw new HttpError(409, 'ACCOUNT_MISMATCH', 'Purchase was made for a different account.');
  }

  const record: PurchaseRecord = {
    purchaseToken: input.purchaseToken,
    userId: input.userId,
    productId: input.productId,
    kind: input.kind,
    state,
    orderId,
    acknowledged: granted,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };
  await deps.storage.upsertPurchase(record); // idempotent on purchase_token
  return { granted, state, orderId, alreadyProcessed: existing !== null };
}
