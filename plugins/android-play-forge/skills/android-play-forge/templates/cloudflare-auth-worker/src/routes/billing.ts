import { HttpError, jsonResponse, readJson } from '../env.js';
import {
  computeBillingAccountId,
  isSubscriptionStateGranted,
  syncPurchaseFromPlay,
  verifyAndAcknowledge,
} from '../billing/play_billing.js';
import { appendAudit } from '../security/audit_log.js';
import { base64ToBytes, fromUtf8, timingSafeEqual } from '../util/encoding.js';
import type { Deps } from './auth.js';

interface PubSubPushEnvelope {
  message?: {
    data?: string;
    messageId?: string;
    publishTime?: string;
  };
  subscription?: string;
}

interface DeveloperNotification {
  version?: string;
  packageName?: string;
  eventTimeMillis?: string;
  oneTimeProductNotification?: {
    version?: string;
    notificationType?: number;
    purchaseToken?: string;
    sku?: string;
  };
  subscriptionNotification?: {
    version?: string;
    notificationType?: number;
    purchaseToken?: string;
    subscriptionId?: string;
  };
  voidedPurchaseNotification?: {
    purchaseToken?: string;
    orderId?: string;
    productType?: number; // 1 = SUBSCRIPTION, 2 = ONE_TIME
    refundType?: number;
  };
  pendingRefundReviewNotification?: {
    version?: string;
    reviewToken?: string;
    orderId?: string;
    reason?: number;
  };
  testNotification?: { version?: string };
}

export async function handleVerifyPurchase(request: Request, deps: Deps, userId: string): Promise<Response> {
  const body = await readJson<{ kind?: unknown; productId?: unknown; purchaseToken?: unknown; consumable?: unknown }>(request);
  if (
    (body.kind !== 'product' && body.kind !== 'subscription') ||
    typeof body.productId !== 'string' || !body.productId ||
    typeof body.purchaseToken !== 'string' || !body.purchaseToken
  ) {
    throw new HttpError(400, 'INVALID_REQUEST', 'kind, productId and purchaseToken are required.');
  }
  const user = await deps.storage.getUser(userId);
  if (!user) throw new HttpError(401, 'UNAUTHENTICATED', 'User not found.');
  const accountHash = await computeBillingAccountId(user.googleSub, deps.env);

  const result = await verifyAndAcknowledge(
    {
      kind: body.kind,
      productId: body.productId,
      purchaseToken: body.purchaseToken,
      userId,
      // Client sets BillingFlowParams.setObfuscatedAccountId(billingAccountId) from /v1/auth/google or /v1/me.
      accountHash,
      consumable: Boolean(body.consumable),
    },
    {
      storage: deps.storage,
      packageName: deps.env.APP_PACKAGE_NAME,
      serviceAccountJson: deps.env.PLAY_SERVICE_ACCOUNT_JSON,
      fetcher: deps.fetcher,
      now: deps.nowSeconds() * 1000,
    },
  );
  await appendAudit(deps.storage, {
    actor: userId,
    action: 'purchase_verified',
    detail: { productId: body.productId, state: result.state, granted: result.granted, consumed: result.consumed },
  });
  return jsonResponse(result);
}

export async function handleGetEntitlements(deps: Deps, userId: string): Promise<Response> {
  const user = await deps.storage.getUser(userId);
  if (!user) throw new HttpError(401, 'UNAUTHENTICATED', 'User not found.');
  const billingAccountId = await computeBillingAccountId(user.googleSub, deps.env);
  const rows = await deps.storage.listPurchasesByUser(userId);
  const active = rows
    .filter(
      (r) =>
        r.revokedAt === null &&
        !r.consumed &&
        ((r.kind === 'product' && r.state === 'purchased') || (r.kind === 'subscription' && isSubscriptionStateGranted(r.state))),
    )
    .map((r) => ({ productId: r.productId, kind: r.kind, state: r.state, orderId: r.orderId, updatedAt: r.updatedAt }));
  return jsonResponse({ billingAccountId, entitlements: active });
}

/**
 * Google Play Real-time Developer Notifications (RTDN) Push webhook.
 * Configure Cloud Pub/Sub Push endpoint with either:
 *   - header `X-Forge-Rtdn-Secret: <RTDN_WEBHOOK_SECRET>` or
 *   - query  `https://<worker>/v1/billing/rtdn?token=<RTDN_WEBHOOK_SECRET>`
 * Always re-queries Google Play Developer API before revoking or updating entitlements.
 */
export async function handleRtdnWebhook(request: Request, deps: Deps): Promise<Response> {
  const expectedSecret = deps.env.RTDN_WEBHOOK_SECRET;
  if (!expectedSecret || expectedSecret.length < 24) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'RTDN_WEBHOOK_SECRET must be configured (>= 24 chars).');
  }
  const url = new URL(request.url);
  const presented = request.headers.get('x-forge-rtdn-secret') ?? url.searchParams.get('token') ?? '';
  if (!presented || !timingSafeEqual(presented, expectedSecret)) {
    throw new HttpError(401, 'RTDN_UNAUTHORIZED', 'Invalid RTDN webhook secret.');
  }

  const envelope = await readJson<PubSubPushEnvelope>(request);
  const encoded = envelope.message?.data;
  if (typeof encoded !== 'string' || !encoded || encoded.length > 65536) {
    throw new HttpError(400, 'INVALID_RTDN', 'Missing Pub/Sub message.data.');
  }

  let notificationRaw: unknown;
  try {
    notificationRaw = JSON.parse(fromUtf8(base64ToBytes(encoded)));
  } catch {
    throw new HttpError(400, 'INVALID_RTDN', 'Undecodable RTDN payload.');
  }
  if (typeof notificationRaw !== 'object' || notificationRaw === null || Array.isArray(notificationRaw)) {
    throw new HttpError(400, 'INVALID_RTDN', 'RTDN payload must be a JSON object.');
  }
  const notification = notificationRaw as DeveloperNotification;

  const isTestNotification = typeof notification.testNotification === 'object' && notification.testNotification !== null;
  if (notification.packageName !== undefined && notification.packageName !== deps.env.APP_PACKAGE_NAME) {
    throw new HttpError(400, 'PACKAGE_MISMATCH', 'RTDN packageName does not match APP_PACKAGE_NAME.');
  }
  if (!isTestNotification && notification.packageName !== deps.env.APP_PACKAGE_NAME) {
    throw new HttpError(400, 'PACKAGE_MISMATCH', 'RTDN packageName is required and must match APP_PACKAGE_NAME.');
  }

  const nowSec = deps.nowSeconds();
  const messageId = envelope.message?.messageId;
  if (typeof messageId === 'string' && messageId.length > 0 && messageId.length <= 200) {
    const fresh = await deps.storage.consumeOnce(`rtdn:${messageId}`, nowSec + 86_400, nowSec);
    if (!fresh) return jsonResponse({ ok: true, duplicate: true });
  }

  if (isTestNotification) {
    await appendAudit(deps.storage, { actor: 'rtdn', action: 'rtdn_test', detail: { version: notification.testNotification?.version ?? '1.0' } });
    return jsonResponse({ ok: true, handled: 'test' });
  }

  const billingDeps = {
    storage: deps.storage,
    packageName: deps.env.APP_PACKAGE_NAME,
    serviceAccountJson: deps.env.PLAY_SERVICE_ACCOUNT_JSON,
    fetcher: deps.fetcher,
    now: nowSec * 1000,
  };

  if (typeof notification.voidedPurchaseNotification?.purchaseToken === 'string' && notification.voidedPurchaseNotification.purchaseToken) {
    const v = notification.voidedPurchaseNotification;
    const kind = v.productType === 1 ? 'subscription' : 'product';
    const sync = await syncPurchaseFromPlay(
      {
        kind,
        purchaseToken: v.purchaseToken!,
        ...(typeof v.orderId === 'string' && v.orderId ? { orderId: v.orderId } : {}),
        reason: `voided_rtdn_${v.refundType ?? 0}`,
        forceRevoke: true,
      },
      billingDeps,
    );
    await appendAudit(deps.storage, {
      actor: 'rtdn',
      action: 'rtdn_voided_purchase',
      detail: { kind, orderId: v.orderId ?? null, refundType: v.refundType ?? null, state: sync.state },
    });
    return jsonResponse({ ok: true, handled: 'voided', ...sync });
  }

  if (typeof notification.oneTimeProductNotification?.purchaseToken === 'string' && notification.oneTimeProductNotification.purchaseToken) {
    const o = notification.oneTimeProductNotification;
    const sync = await syncPurchaseFromPlay(
      {
        kind: 'product',
        purchaseToken: o.purchaseToken!,
        ...(typeof o.sku === 'string' && o.sku ? { productId: o.sku } : {}),
        reason: `rtdn_product_${o.notificationType ?? 0}`,
        forceRevoke: o.notificationType === 2,
      },
      billingDeps,
    );
    await appendAudit(deps.storage, {
      actor: 'rtdn',
      action: 'rtdn_one_time_product',
      detail: { sku: o.sku ?? null, notificationType: o.notificationType ?? null, revoked: sync.revoked, state: sync.state },
    });
    return jsonResponse({ ok: true, handled: 'one_time_product', ...sync });
  }

  if (typeof notification.subscriptionNotification?.purchaseToken === 'string' && notification.subscriptionNotification.purchaseToken) {
    const s = notification.subscriptionNotification;
    const sync = await syncPurchaseFromPlay(
      {
        kind: 'subscription',
        purchaseToken: s.purchaseToken!,
        ...(typeof s.subscriptionId === 'string' && s.subscriptionId ? { productId: s.subscriptionId } : {}),
        reason: `rtdn_sub_${s.notificationType ?? 0}`,
        forceRevoke: s.notificationType === 12, // SUBSCRIPTION_REVOKED
      },
      billingDeps,
    );
    await appendAudit(deps.storage, {
      actor: 'rtdn',
      action: 'rtdn_subscription',
      detail: { subscriptionId: s.subscriptionId ?? null, notificationType: s.notificationType ?? null, revoked: sync.revoked, state: sync.state },
    });
    return jsonResponse({ ok: true, handled: 'subscription', ...sync });
  }

  if (notification.pendingRefundReviewNotification) {
    const p = notification.pendingRefundReviewNotification;
    await appendAudit(deps.storage, {
      actor: 'rtdn',
      action: 'rtdn_pending_refund_review',
      detail: { orderId: p.orderId ?? null, reason: p.reason ?? null },
    });
    deps.telemetry.log('security', 'rtdn_pending_refund_review', { orderId: p.orderId ?? null });
    return jsonResponse({ ok: true, handled: 'pending_refund_review' });
  }

  return jsonResponse({ ok: true, handled: 'ignored' });
}
