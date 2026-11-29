import { HttpError, jsonResponse, readJson } from '../env.js';
import { verifyAndAcknowledge } from '../billing/play_billing.js';
import { appendAudit } from '../security/audit_log.js';
import { sha256Hex } from '../util/encoding.js';
import type { Deps } from './auth.js';

export async function handleVerifyPurchase(request: Request, deps: Deps, userId: string): Promise<Response> {
  const body = await readJson<{ kind?: string; productId?: string; purchaseToken?: string }>(request);
  if ((body.kind !== 'product' && body.kind !== 'subscription') || !body.productId || !body.purchaseToken) {
    throw new HttpError(400, 'INVALID_REQUEST', 'kind, productId and purchaseToken are required.');
  }
  const result = await verifyAndAcknowledge(
    {
      kind: body.kind,
      productId: body.productId,
      purchaseToken: body.purchaseToken,
      userId,
      // The client sets obfuscatedAccountId = SHA-256(userId) in BillingFlowParams.
      expectedAccountId: await sha256Hex(userId),
    },
    {
      storage: deps.storage,
      packageName: deps.env.APP_PACKAGE_NAME,
      serviceAccountJson: deps.env.PLAY_SERVICE_ACCOUNT_JSON,
      fetcher: deps.fetcher,
      now: deps.nowSeconds() * 1000,
    },
  );
  await appendAudit(deps.storage, { actor: userId, action: 'purchase_verified', detail: { productId: body.productId, state: result.state, granted: result.granted } });
  return jsonResponse(result);
}
