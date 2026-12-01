import { type Env, HttpError } from '../env.js';
import type { PurchaseRecord, Storage } from '../adapters/storage.js';
import { getGoogleAccessToken } from '../google/service_account.js';
import { hmacSha256Hex, timingSafeEqual } from '../util/encoding.js';

/**
 * Server-side verification for Google Play Billing (client library v8+/9.1).
 * - One-time products: purchases.productsv2.getproductpurchasev2, products:acknowledge, products:consume
 * - Subscriptions:     purchases.subscriptionsv2.get, subscriptions:acknowledge, subscriptionsv2:revoke
 * - Refunds/Revokes:   orders:refund?revoke=true (one-time) / subscriptionsv2:revoke (subscriptions)
 *
 * Security invariants:
 * 1. Never call :acknowledge or :consume before verifying ownership and obfuscatedExternalAccountId.
 * 2. Fail closed when obfuscatedExternalAccountId is absent or mismatched (unless legacy bypass is explicitly enabled).
 * 3. Derive billingAccountId = HMAC-SHA256(ACCOUNT_ID_PEPPER, "billing-account:" + googleSub) (exact 64 hex chars,
 *    matching Google Play's 64-char setObfuscatedAccountId limit) so account deletion + re-registration stays consistent.
 */
const SCOPE = 'https://www.googleapis.com/auth/androidpublisher';
const API = 'https://androidpublisher.googleapis.com/androidpublisher/v3/applications';

export async function computeBillingAccountId(googleSub: string, env: Pick<Env, 'ACCOUNT_ID_PEPPER'>): Promise<string> {
  const pepper = env.ACCOUNT_ID_PEPPER;
  if (!pepper || pepper.length < 32) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'ACCOUNT_ID_PEPPER must be configured (>= 32 chars).');
  }
  return hmacSha256Hex(pepper, `billing-account:${googleSub}`);
}

export interface VerifyPurchaseInput {
  kind: 'product' | 'subscription';
  productId: string;
  purchaseToken: string;
  userId: string;
  /** Stable non-PII account hash returned at sign-in and passed to BillingFlowParams.setObfuscatedAccountId(). */
  accountHash: string;
  /** True for consumable in-app products (gems/coins/tickets) that must be consumed server-side. */
  consumable?: boolean;
  /** Only set true during a one-time migration of legacy purchases created without obfuscatedAccountId. */
  allowUnboundLegacy?: boolean;
}

export interface VerifiedPurchase {
  granted: boolean;
  state: string;
  orderId: string | null;
  alreadyProcessed: boolean;
  consumed: boolean;
}

export interface PlayBillingDeps {
  storage: Storage;
  packageName: string;
  serviceAccountJson: string | undefined;
  fetcher?: typeof fetch;
  now?: number;
}

interface ProductPurchaseV2 {
  productLineItem?: Array<{
    productId?: string;
    productOfferDetails?: {
      offerToken?: string;
      quantity?: number;
      refundableQuantity?: number;
      consumptionState?: 'CONSUMPTION_STATE_UNSPECIFIED' | 'CONSUMPTION_STATE_YET_TO_BE_CONSUMED' | 'CONSUMPTION_STATE_CONSUMED';
    };
  }>;
  purchaseStateContext?: {
    purchaseState?: 'PURCHASE_STATE_UNSPECIFIED' | 'PURCHASED' | 'CANCELLED' | 'PENDING';
  };
  acknowledgementState?: 'ACKNOWLEDGEMENT_STATE_UNSPECIFIED' | 'ACKNOWLEDGEMENT_STATE_PENDING' | 'ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED';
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

function isProductStateGranted(state: string | undefined): boolean {
  return state === 'PURCHASED';
}

function normalizeProductState(state: string | undefined): string {
  switch (state) {
    case 'PURCHASED':
      return 'purchased';
    case 'PENDING':
      return 'pending';
    case 'CANCELLED':
      return 'canceled';
    default:
      return 'unknown';
  }
}

export function isSubscriptionStateGranted(state: string | undefined): boolean {
  return state === 'SUBSCRIPTION_STATE_ACTIVE' || state === 'SUBSCRIPTION_STATE_IN_GRACE_PERIOD';
}

export async function verifyAndAcknowledge(
  input: VerifyPurchaseInput,
  deps: PlayBillingDeps,
): Promise<VerifiedPurchase> {
  if (!/^[A-Za-z0-9._-]{1,200}$/.test(input.productId)) throw new HttpError(400, 'INVALID_PRODUCT', 'Invalid product id.');
  if (!/^[A-Za-z0-9._-]{10,1000}$/.test(input.purchaseToken)) throw new HttpError(400, 'INVALID_PURCHASE_TOKEN', 'Invalid purchase token.');
  if (!input.accountHash || input.accountHash.length > 64) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Invalid accountHash.');
  }

  const fetcher = deps.fetcher ?? fetch;
  const now = deps.now ?? Date.now();
  const existing = await deps.storage.getPurchase(input.purchaseToken);
  if (existing) {
    if (existing.userId !== null && existing.userId !== input.userId) {
      throw new HttpError(409, 'PURCHASE_OWNED_BY_OTHER_USER', 'This purchase belongs to another account.');
    }
    if (existing.accountHash && !timingSafeEqual(existing.accountHash, input.accountHash)) {
      throw new HttpError(409, 'ACCOUNT_MISMATCH', 'This purchase is bound to a different account hash.');
    }
    if (existing.revokedAt !== null) {
      throw new HttpError(409, 'PURCHASE_REVOKED', 'This purchase was refunded or revoked.');
    }
    if (input.consumable && existing.consumed) {
      return { granted: false, state: 'already_consumed', orderId: existing.orderId, alreadyProcessed: true, consumed: true };
    }
  }

  const accessToken = await getGoogleAccessToken(deps.serviceAccountJson, SCOPE, fetcher);
  const auth = { authorization: `Bearer ${accessToken}` };
  const pkg = encodeURIComponent(deps.packageName);
  const token = encodeURIComponent(input.purchaseToken);

  let granted = false;
  let state = 'unknown';
  let orderId: string | null = null;
  let needsAck = false;
  let needsConsume = false;
  let alreadyConsumed = false;
  let accountId: string | undefined;

  if (input.kind === 'product') {
    const res = await fetcher(`${API}/${pkg}/purchases/productsv2/tokens/${token}`, { headers: auth });
    if (!res.ok) throw new HttpError(502, 'PLAY_VERIFY_FAILED', `productsv2.get HTTP ${res.status}`);
    const p = (await res.json()) as ProductPurchaseV2;
    const item = (p.productLineItem ?? []).find((li) => li.productId === input.productId);
    if (!item) throw new HttpError(400, 'PRODUCT_MISMATCH', 'Purchase does not contain the requested product.');
    const rawState = p.purchaseStateContext?.purchaseState;
    state = normalizeProductState(rawState);
    granted = isProductStateGranted(rawState);
    orderId = p.orderId ?? null;
    accountId = p.obfuscatedExternalAccountId;
    alreadyConsumed = item.productOfferDetails?.consumptionState === 'CONSUMPTION_STATE_CONSUMED';
    if (input.consumable) {
      needsConsume = granted && !alreadyConsumed;
      if (alreadyConsumed) {
        granted = false;
        state = 'already_consumed';
      }
    } else {
      needsAck = granted && p.acknowledgementState !== 'ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED';
    }
  } else {
    const res = await fetcher(`${API}/${pkg}/purchases/subscriptionsv2/tokens/${token}`, { headers: auth });
    if (!res.ok) throw new HttpError(502, 'PLAY_VERIFY_FAILED', `subscriptionsv2.get HTTP ${res.status}`);
    const s = (await res.json()) as SubscriptionPurchaseV2;
    const item = (s.lineItems ?? []).find((li) => li.productId === input.productId);
    if (!item) throw new HttpError(400, 'PRODUCT_MISMATCH', 'Subscription does not contain the product.');
    state = s.subscriptionState ?? 'unknown';
    granted = isSubscriptionStateGranted(state);
    needsAck = granted && s.acknowledgementState === 'ACKNOWLEDGEMENT_STATE_PENDING';
    orderId = s.latestOrderId ?? null;
    accountId = s.externalAccountIdentifiers?.obfuscatedExternalAccountId;
  }

  // SECURITY: Verify account binding fail-closed BEFORE calling :acknowledge or :consume.
  // Rejecting here leaves the purchase unacknowledged so Google Play auto-refunds fraudulent claims
  // instead of finalizing them.
  if (!input.allowUnboundLegacy) {
    if (!accountId) {
      throw new HttpError(409, 'ACCOUNT_BINDING_MISSING', 'Purchase is missing obfuscatedExternalAccountId.');
    }
    if (!timingSafeEqual(accountId, input.accountHash)) {
      throw new HttpError(409, 'ACCOUNT_MISMATCH', 'Purchase was made for a different account.');
    }
  } else if (accountId && !timingSafeEqual(accountId, input.accountHash)) {
    throw new HttpError(409, 'ACCOUNT_MISMATCH', 'Purchase was made for a different account.');
  }

  let consumed = alreadyConsumed;
  if (needsConsume) {
    // Google Play purchases.products.consume requires an empty POST body.
    const consumeRes = await fetcher(`${API}/${pkg}/purchases/products/${encodeURIComponent(input.productId)}/tokens/${token}:consume`, {
      method: 'POST',
      headers: auth,
    });
    if (!consumeRes.ok) throw new HttpError(502, 'PLAY_CONSUME_FAILED', `consume HTTP ${consumeRes.status}`);
    consumed = true;
  } else if (needsAck) {
    const ackPath =
      input.kind === 'product'
        ? `${API}/${pkg}/purchases/products/${encodeURIComponent(input.productId)}/tokens/${token}:acknowledge`
        : `${API}/${pkg}/purchases/subscriptions/${encodeURIComponent(input.productId)}/tokens/${token}:acknowledge`;
    const ack = await fetcher(ackPath, {
      method: 'POST',
      headers: { ...auth, 'content-type': 'application/json' },
      body: '{}',
    });
    if (!ack.ok) throw new HttpError(502, 'PLAY_ACK_FAILED', `acknowledge HTTP ${ack.status}`);
  }

  const record: PurchaseRecord = {
    purchaseToken: input.purchaseToken,
    userId: input.userId,
    accountHash: input.accountHash,
    productId: input.productId,
    kind: input.kind,
    state,
    orderId,
    acknowledged: granted || consumed || (existing?.acknowledged ?? false),
    consumed,
    revokedAt: null,
    revokeReason: null,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };
  await deps.storage.upsertPurchase(record); // idempotent on purchase_token
  return { granted, state, orderId, alreadyProcessed: existing !== null, consumed };
}

/**
 * Re-queries Google Play Developer API after an RTDN event and synchronizes local entitlement state.
 * Never trusts notification payload alone without authoritative verification against Play API.
 */
export async function syncPurchaseFromPlay(
  input: {
    kind: 'product' | 'subscription';
    purchaseToken: string;
    productId?: string;
    orderId?: string;
    reason: string;
    forceRevoke?: boolean;
  },
  deps: PlayBillingDeps,
): Promise<{ updated: boolean; revoked: boolean; state: string }> {
  const fetcher = deps.fetcher ?? fetch;
  const now = deps.now ?? Date.now();
  const existing = await deps.storage.getPurchase(input.purchaseToken);
  const accessToken = await getGoogleAccessToken(deps.serviceAccountJson, SCOPE, fetcher);
  const auth = { authorization: `Bearer ${accessToken}` };
  const pkg = encodeURIComponent(deps.packageName);
  const token = encodeURIComponent(input.purchaseToken);

  let state = 'unknown';
  let productId = existing?.productId ?? input.productId ?? 'unknown';
  let orderId = existing?.orderId ?? input.orderId ?? null;
  let accountHash = existing?.accountHash ?? '';
  let acknowledged = existing?.acknowledged ?? false;
  let consumed = existing?.consumed ?? false;
  let revoked = Boolean(input.forceRevoke);

  if (input.kind === 'product') {
    const res = await fetcher(`${API}/${pkg}/purchases/productsv2/tokens/${token}`, { headers: auth });
    if (!res.ok) throw new HttpError(502, 'PLAY_VERIFY_FAILED', `productsv2.get HTTP ${res.status}`);
    const p = (await res.json()) as ProductPurchaseV2;
    const line = p.productLineItem?.[0];
    if (line?.productId) productId = line.productId;
    const rawState = p.purchaseStateContext?.purchaseState;
    state = input.forceRevoke ? 'revoked' : normalizeProductState(rawState);
    if (rawState === 'CANCELLED' || (line?.productOfferDetails?.refundableQuantity === 0 && !consumed)) {
      revoked = true;
    }
    orderId = p.orderId ?? orderId;
    accountHash = p.obfuscatedExternalAccountId ?? accountHash;
    acknowledged = p.acknowledgementState === 'ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED' || acknowledged;
    consumed = line?.productOfferDetails?.consumptionState === 'CONSUMPTION_STATE_CONSUMED' || consumed;
  } else {
    const res = await fetcher(`${API}/${pkg}/purchases/subscriptionsv2/tokens/${token}`, { headers: auth });
    if (!res.ok) throw new HttpError(502, 'PLAY_VERIFY_FAILED', `subscriptionsv2.get HTTP ${res.status}`);
    const s = (await res.json()) as SubscriptionPurchaseV2;
    if (s.lineItems?.[0]?.productId) productId = s.lineItems[0].productId;
    state = input.forceRevoke ? 'SUBSCRIPTION_STATE_REVOKED' : (s.subscriptionState ?? 'unknown');
    if (state === 'SUBSCRIPTION_STATE_EXPIRED' || state === 'SUBSCRIPTION_STATE_REVOKED' || state === 'SUBSCRIPTION_STATE_CANCELED') {
      revoked = true;
    }
    orderId = s.latestOrderId ?? orderId;
    accountHash = s.externalAccountIdentifiers?.obfuscatedExternalAccountId ?? accountHash;
    acknowledged = s.acknowledgementState === 'ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED' || acknowledged;
  }

  if (!existing && !revoked) {
    return { updated: false, revoked: false, state };
  }

  await deps.storage.upsertPurchase({
    purchaseToken: input.purchaseToken,
    userId: existing?.userId ?? null,
    accountHash,
    productId,
    kind: input.kind,
    state,
    orderId,
    acknowledged,
    consumed,
    revokedAt: revoked ? (existing?.revokedAt ?? now) : null,
    revokeReason: revoked ? (existing?.revokeReason ?? input.reason) : null,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  });
  return { updated: true, revoked, state };
}

/**
 * Operator / support helper to refund & immediately revoke a purchase via Google Play Developer API.
 * - One-time purchase: POST /orders/{orderId}:refund?revoke=true (empty body)
 * - Subscription:      POST /purchases/subscriptionsv2/tokens/{token}:revoke (with revocationContext)
 */
export async function revokeOrRefundPurchase(
  input: {
    kind: 'product' | 'subscription';
    purchaseToken: string;
    orderId?: string;
    reason: string;
    refundMode?: 'full' | 'prorated';
  },
  deps: PlayBillingDeps,
): Promise<{ ok: true }> {
  const fetcher = deps.fetcher ?? fetch;
  const now = deps.now ?? Date.now();
  const accessToken = await getGoogleAccessToken(deps.serviceAccountJson, SCOPE, fetcher);
  const auth = { authorization: `Bearer ${accessToken}` };
  const pkg = encodeURIComponent(deps.packageName);

  if (input.kind === 'product') {
    if (!input.orderId) throw new HttpError(400, 'ORDER_ID_REQUIRED', 'orderId is required to refund a one-time product.');
    const res = await fetcher(`${API}/${pkg}/orders/${encodeURIComponent(input.orderId)}:refund?revoke=true`, {
      method: 'POST',
      headers: auth,
    });
    if (!res.ok) throw new HttpError(502, 'PLAY_REFUND_FAILED', `orders.refund HTTP ${res.status}`);
  } else {
    const token = encodeURIComponent(input.purchaseToken);
    const revocationContext = input.refundMode === 'prorated' ? { proratedRefund: {} } : { fullRefund: {} };
    const res = await fetcher(`${API}/${pkg}/purchases/subscriptionsv2/tokens/${token}:revoke`, {
      method: 'POST',
      headers: { ...auth, 'content-type': 'application/json' },
      body: JSON.stringify({ revocationContext }),
    });
    if (!res.ok) throw new HttpError(502, 'PLAY_REVOKE_FAILED', `subscriptionsv2.revoke HTTP ${res.status}`);
  }

  const existing = await deps.storage.getPurchase(input.purchaseToken);
  if (existing) {
    await deps.storage.upsertPurchase({
      ...existing,
      state: input.kind === 'product' ? 'revoked' : 'SUBSCRIPTION_STATE_REVOKED',
      revokedAt: now,
      revokeReason: input.reason,
      updatedAt: now,
    });
  }
  return { ok: true };
}
