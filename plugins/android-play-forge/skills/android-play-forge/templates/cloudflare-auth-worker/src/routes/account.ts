import { HttpError, htmlResponse, jsonResponse, listVar, readJson } from '../env.js';
import { verifyGoogleIdToken } from '../auth/google_jwks.js';
import { appendAudit } from '../security/audit_log.js';
import { bytesToBase64Url } from '../util/encoding.js';
import type { Deps } from './auth.js';

/**
 * Account deletion (Google Play "User Data" policy):
 *  - in-app:  DELETE /v1/account (Bearer + DPoP)
 *  - web:     GET /account/delete → Sign in with Google + Turnstile → POST /v1/account/delete-web
 * Register the web URL in Play Console → App content → Data deletion.
 */
export async function deleteAccountData(deps: Deps, userId: string, via: 'app' | 'web'): Promise<void> {
  await deps.storage.revokeAllForUser(userId, 'account_deleted', deps.nowSeconds());
  await deps.storage.deleteUser(userId);
  // Keep a minimal, PII-free audit trail of the deletion itself (legal accountability).
  await appendAudit(deps.storage, { actor: 'system', action: 'account_deleted', detail: { via } });
}

export async function handleDeleteAccountInApp(deps: Deps, userId: string): Promise<Response> {
  await deleteAccountData(deps, userId, 'app');
  return jsonResponse({ ok: true, deleted: true });
}

async function verifyTurnstile(deps: Deps, token: string, ip: string | null): Promise<void> {
  const secret = deps.env.TURNSTILE_SECRET_KEY;
  if (!secret) throw new HttpError(500, 'SERVER_MISCONFIGURED', 'TURNSTILE_SECRET_KEY is not configured.');
  const form = new URLSearchParams({ secret, response: token });
  if (ip) form.set('remoteip', ip);
  const init: RequestInit = { method: 'POST', body: form };
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    init.signal = AbortSignal.timeout(10_000);
  }
  const res = await deps.fetcher('https://challenges.cloudflare.com/turnstile/v0/siteverify', init);
  if (!res.ok) throw new HttpError(502, 'TURNSTILE_UNAVAILABLE', `Turnstile siteverify HTTP ${res.status}`);
  const body = (await res.json()) as unknown;
  if (!body || typeof body !== 'object' || (body as { success?: unknown }).success !== true) {
    throw new HttpError(403, 'TURNSTILE_FAILED', 'Human verification failed.');
  }
}

export async function handleDeleteAccountWeb(request: Request, deps: Deps): Promise<Response> {
  const body = await readJson<{ credential?: unknown; turnstileToken?: unknown }>(request);
  if (
    typeof body.credential !== 'string' || !body.credential || body.credential.length > 16384 ||
    typeof body.turnstileToken !== 'string' || !body.turnstileToken || body.turnstileToken.length > 4096
  ) {
    throw new HttpError(400, 'INVALID_REQUEST', 'credential and turnstileToken are required.');
  }
  await verifyTurnstile(deps, body.turnstileToken, request.headers.get('cf-connecting-ip'));
  const google = await verifyGoogleIdToken(body.credential, {
    allowedClientIds: listVar(deps.env.GOOGLE_CLIENT_IDS),
    nowSeconds: deps.nowSeconds(),
    fetcher: deps.fetcher,
    ...(deps.env.GOOGLE_JWKS_URL ? { jwksUrl: deps.env.GOOGLE_JWKS_URL } : {}),
  });
  const user = await deps.storage.getUserByGoogleSub(google.sub);
  if (user) await deleteAccountData(deps, user.id, 'web');
  // Same response whether or not an account existed (no account enumeration).
  return jsonResponse({ ok: true, message: 'アカウントと関連データを削除しました（存在した場合）。' });
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c);
}

export function handleDeleteAccountPage(deps: Deps): Response {
  const clientId = escapeHtml(listVar(deps.env.GOOGLE_CLIENT_IDS)[0] ?? '');
  const siteKey = escapeHtml(deps.env.TURNSTILE_SITE_KEY ?? '');
  const contact = escapeHtml(deps.env.ACCOUNT_DELETION_CONTACT ?? '');
  const appName = escapeHtml(deps.env.API_ISSUER ?? 'App');
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const nonce = bytesToBase64Url(nonceBytes);
  const html = `<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${appName} アカウント削除</title>
<style nonce="${nonce}">body{font-family:system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px;color:#111;background:#fff;line-height:1.6}
.box{border:1px solid #e5e5e5;border-radius:10px;padding:16px;background:#f7f7f7}#result{margin-top:16px;font-weight:600}</style>
<script nonce="${nonce}" src="https://accounts.google.com/gsi/client" async></script>
<script nonce="${nonce}" src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
</head><body>
<h1>アカウントとデータの削除</h1>
<div class="box"><p>${appName} のアカウントと、サーバーに保存された関連データ（プロフィール、端末登録、ログイン情報）を削除します。法令上および不正防止のために保持が必要な課金記録は、アカウント情報と切り離した非個人情報（匿名化状態）としてのみ保持します。</p>
<p>削除するには、アプリで使っている Google アカウントでログインしてください。</p></div>
<div class="cf-turnstile" data-sitekey="${siteKey}" data-callback="onTurnstile"></div>
<div id="g_id_onload" data-client_id="${clientId}" data-callback="onGoogle" data-auto_prompt="false"></div>
<div class="g_id_signin" data-type="standard" data-text="signin_with" data-locale="ja"></div>
<p id="result" role="status"></p>
<p>お問い合わせ: ${contact}</p>
<script nonce="${nonce}">
let turnstileToken = null;
let submitting = false;
window.onTurnstile = (t) => { turnstileToken = t; };
window.onGoogle = async (resp) => {
  const out = document.getElementById('result');
  if (submitting) return;
  if (!turnstileToken) { out.textContent = '先に「人間であることの確認」を完了してください。'; return; }
  if (!confirm('本当に削除しますか？この操作は取り消せません。')) return;
  submitting = true;
  const tokenToSend = turnstileToken;
  turnstileToken = null;
  try {
    const r = await fetch('/v1/account/delete-web', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ credential: resp.credential, turnstileToken: tokenToSend }) });
    const j = await r.json().catch(() => ({}));
    out.textContent = r.ok ? (j.message || '削除しました。') : ('削除できませんでした: ' + ((j.error && j.error.message) || r.status));
  } catch {
    out.textContent = '通信エラーが発生しました。再試行してください。';
  } finally {
    submitting = false;
    if (window.turnstile && typeof window.turnstile.reset === 'function') window.turnstile.reset();
  }
};
</script>
</body></html>`;
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${nonce}' https://accounts.google.com/gsi/client https://challenges.cloudflare.com`,
    `style-src 'nonce-${nonce}' https://accounts.google.com/gsi/style`,
    'frame-src https://accounts.google.com/gsi/ https://challenges.cloudflare.com',
    "connect-src 'self' https://accounts.google.com/gsi/",
    "img-src 'self' data: https://*.googleusercontent.com",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
  return htmlResponse(html, 200, { 'content-security-policy': csp, 'cache-control': 'no-store' });
}
