import { HttpError } from '../env.js';
import { getGoogleAccessToken } from '../google/service_account.js';
import { normalizeCertDigest, timingSafeEqual } from '../util/encoding.js';

/**
 * Play Integrity (standard request) verification + risk-based policy.
 * The client binds the token to the operation with requestHash = base64url(SHA-256(<operation>)).
 */
export type RiskLevel = 'low' | 'medium' | 'high';

export interface IntegrityPayload {
  requestDetails?: { requestPackageName?: string; requestHash?: string; timestampMillis?: string };
  appIntegrity?: { appRecognitionVerdict?: string; packageName?: string; certificateSha256Digest?: string[]; versionCode?: string };
  deviceIntegrity?: { deviceRecognitionVerdict?: string[] };
  accountDetails?: { appLicensingVerdict?: string };
  environmentDetails?: { appAccessRiskVerdict?: { appsDetected?: string[] }; playProtectVerdict?: string };
}

export interface IntegrityDecision {
  risk: RiskLevel;
  reasons: string[];
  /** false → reject the request outright. */
  accepted: boolean;
}

export interface IntegrityPolicy {
  packageName: string;
  expectedRequestHash: string;
  allowedCertDigests: string[];
  /** "play": production builds must be Play-recognized. "sideload-test": CI-signed test APKs allowed (medium). */
  mode: 'play' | 'sideload-test';
  nowMs?: number;
  maxAgeMs?: number;
}

const SCOPE = 'https://www.googleapis.com/auth/playintegrity';

export async function decodeIntegrityToken(
  token: string,
  packageName: string,
  serviceAccountJson: string | undefined,
  fetcher: typeof fetch = fetch,
): Promise<IntegrityPayload> {
  if (!token || token.length > 16_384) throw new HttpError(400, 'INVALID_INTEGRITY_TOKEN', 'Missing or oversized integrity token.');
  const accessToken = await getGoogleAccessToken(serviceAccountJson, SCOPE, fetcher);
  const res = await fetcher(`https://playintegrity.googleapis.com/v1/${encodeURIComponent(packageName)}:decodeIntegrityToken`, {
    method: 'POST',
    headers: { authorization: `Bearer ${accessToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ integrity_token: token }),
  });
  if (!res.ok) throw new HttpError(502, 'INTEGRITY_DECODE_FAILED', `decodeIntegrityToken HTTP ${res.status}`);
  const body = (await res.json()) as { tokenPayloadExternal?: IntegrityPayload };
  if (!body.tokenPayloadExternal) throw new HttpError(502, 'INTEGRITY_DECODE_FAILED', 'Empty integrity payload.');
  return body.tokenPayloadExternal;
}

export function evaluateIntegrity(payload: IntegrityPayload, policy: IntegrityPolicy): IntegrityDecision {
  const reasons: string[] = [];
  // Widened explicitly: `raise` mutates it inside a closure, which control-flow narrowing cannot see.
  let risk = 'low' as RiskLevel;
  const raise = (level: RiskLevel, reason: string) => {
    reasons.push(reason);
    if (level === 'high' || (level === 'medium' && risk === 'low')) risk = level;
  };

  const req = payload.requestDetails ?? {};
  if (req.requestPackageName !== policy.packageName) return { risk: 'high', reasons: ['package_mismatch'], accepted: false };
  if (!req.requestHash || !timingSafeEqual(req.requestHash, policy.expectedRequestHash)) {
    return { risk: 'high', reasons: ['request_hash_mismatch'], accepted: false };
  }
  const now = policy.nowMs ?? Date.now();
  const ts = Number(req.timestampMillis ?? 0);
  if (!Number.isFinite(ts) || now - ts > (policy.maxAgeMs ?? 5 * 60_000) || ts - now > 60_000) {
    return { risk: 'high', reasons: ['stale_or_future_token'], accepted: false };
  }

  const app = payload.appIntegrity ?? {};
  if (app.packageName && app.packageName !== policy.packageName) {
    raise('high', 'app_package_mismatch');
  }
  const allowed = new Set(policy.allowedCertDigests.map(normalizeCertDigest).filter((c) => c.length > 0));
  const certs = (app.certificateSha256Digest ?? []).map(normalizeCertDigest).filter((c) => c.length > 0);
  if (policy.mode === 'play') {
    if (allowed.size === 0) {
      raise('high', 'missing_allowed_cert_config');
    } else if (certs.length === 0) {
      raise('high', 'missing_signing_certificate');
    } else if (!certs.every((c) => allowed.has(c))) {
      raise('high', 'unknown_signing_certificate'); // re-signed / tampered binary
    }
  } else if (allowed.size > 0 && certs.length > 0 && !certs.every((c) => allowed.has(c))) {
    raise('high', 'unknown_signing_certificate');
  }

  switch (app.appRecognitionVerdict) {
    case 'PLAY_RECOGNIZED':
      break;
    case 'UNRECOGNIZED_VERSION':
      raise(policy.mode === 'play' ? 'high' : 'medium', 'unrecognized_version');
      break;
    default:
      raise(policy.mode === 'play' ? 'high' : 'medium', 'app_unevaluated');
  }

  const device = payload.deviceIntegrity?.deviceRecognitionVerdict ?? [];
  if (!device.includes('MEETS_DEVICE_INTEGRITY')) {
    raise('medium', device.includes('MEETS_BASIC_INTEGRITY') ? 'basic_integrity_only' : 'no_device_integrity');
  }

  const licensing = payload.accountDetails?.appLicensingVerdict;
  if (licensing === 'UNLICENSED') raise('medium', 'unlicensed');

  const apps = payload.environmentDetails?.appAccessRiskVerdict?.appsDetected ?? [];
  if (apps.includes('UNKNOWN_CAPTURING') || apps.includes('UNKNOWN_CONTROLLING')) {
    // Informational: accessibility tools are legitimate. Protect sensitive screens, do not block users.
    reasons.push('screen_capture_or_control_apps_present');
  }
  if (payload.environmentDetails?.playProtectVerdict === 'HIGH_RISK') raise('medium', 'play_protect_high_risk');

  return { risk, reasons, accepted: risk !== 'high' };
}
