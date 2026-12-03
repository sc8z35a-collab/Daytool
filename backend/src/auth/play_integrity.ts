import { HttpError } from '../env.js';

/**
 * Secua Z2 / TEPPEKI L18 (Tier-A Google Play distribution):
 * Server-side Google Play Integrity Standard API token decoding & verdict enforcement.
 *
 * Calls `https://playintegrity.googleapis.com/v1/{packageName}:decodeIntegrityToken`
 * when a Google OAuth bearer access token is provided (`PLAY_INTEGRITY_ACCESS_TOKEN`),
 * and verifies:
 * - `requestDetails.requestPackageName` === expected package
 * - `requestDetails.requestHash` === expected challenge/request binding
 * - `appIntegrity.appRecognitionVerdict` === 'PLAY_RECOGNIZED'
 * - `deviceIntegrity.deviceRecognitionVerdict` includes MEETS_STRONG_INTEGRITY (or MEETS_DEVICE_INTEGRITY)
 * - `environmentDetails.appAccessRiskVerdict` rejects active screen capture / overlay control threats
 */

export interface PlayIntegrityVerdict {
  appRecognized: boolean;
  strongIntegrity: boolean;
  deviceIntegrity: boolean;
  appAccessRiskBlocked: boolean;
  packageName: string;
}

interface DecodeResponse {
  tokenPayloadExternal?: {
    requestDetails?: {
      requestPackageName?: string;
      requestHash?: string;
      timestampMillis?: string;
    };
    appIntegrity?: {
      appRecognitionVerdict?: string;
      packageName?: string;
      certificateSha256Digest?: string[];
    };
    deviceIntegrity?: {
      deviceRecognitionVerdict?: string[];
    };
    environmentDetails?: {
      appAccessRiskVerdict?: {
        appsDetected?: string[];
      };
    };
  };
}

const MAX_INTEGRITY_AGE_MS = 5 * 60 * 1000;
const MAX_INTEGRITY_FUTURE_SKEW_MS = 60 * 1000;
const PLAY_INTEGRITY_FETCH_TIMEOUT_MS = 10_000;
const MAX_PLAY_INTEGRITY_RESPONSE_BYTES = 256 * 1024;
const MAX_INTEGRITY_TOKEN_LENGTH = 16_384;
const MAX_REQUEST_HASH_LENGTH = 512;
const ANDROID_PACKAGE_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const BLOCKED_ACCESS_RISK_SIGNALS = new Set([
  'UNKNOWN_CAPTURING',
  'UNKNOWN_CONTROLLING',
  'KNOWN_INSTALLED_CAPTURING',
  'KNOWN_INSTALLED_CONTROLLING',
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

async function readBoundedResponseText(res: Response, maxBytes: number): Promise<string> {
  if (res.body) {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel();
            throw new Error('Play Integrity response exceeds size limit');
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(merged);
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new Error('Play Integrity response exceeds size limit');
  }
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(buf);
}

function normalizeCertDigestToHex(raw: string): string | null {
  const trimmed = raw.trim();
  const hexCandidate = trimmed.replace(/:/g, '').toLowerCase();
  if (SHA256_HEX_RE.test(hexCandidate)) {
    return hexCandidate;
  }
  // Google Play Integrity encodes certificateSha256Digest as base64url (no padding) of 32 SHA-256 bytes.
  let b64 = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    return null;
  }
  const rem = b64.length % 4;
  if (rem === 1) return null;
  if (rem !== 0) b64 += '='.repeat(4 - rem);
  try {
    const bin = atob(b64);
    if (bin.length !== 32) return null;
    let hex = '';
    for (let i = 0; i < bin.length; i++) {
      hex += bin.charCodeAt(i).toString(16).padStart(2, '0');
    }
    return hex;
  } catch {
    return null;
  }
}

export async function verifyPlayIntegrityToken(options: {
  integrityToken: string;
  expectedPackageName: string;
  expectedRequestHash: string;
  accessToken: string;
  expectedSigningDigests?: string[];
  requireStrongIntegrity?: boolean;
  fetcher?: typeof fetch;
  nowMs?: number;
}): Promise<PlayIntegrityVerdict> {
  if (
    !ANDROID_PACKAGE_RE.test(options.expectedPackageName) ||
    options.expectedPackageName.length > 255 ||
    !options.accessToken.trim() ||
    /[\s\x00-\x1f\x7f]/.test(options.accessToken)
  ) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Invalid Play Integrity verifier configuration.');
  }
  if (
    !options.integrityToken.trim() ||
    options.integrityToken.length > MAX_INTEGRITY_TOKEN_LENGTH ||
    !options.expectedRequestHash.trim() ||
    options.expectedRequestHash.length > MAX_REQUEST_HASH_LENGTH
  ) {
    throw new HttpError(401, 'PLAY_INTEGRITY_INVALID', 'Missing or oversized Play Integrity token or request hash.');
  }

  let normalizedAllowedDigests: string[] | undefined;
  if (options.expectedSigningDigests && options.expectedSigningDigests.length > 0) {
    normalizedAllowedDigests = [];
    for (const d of options.expectedSigningDigests) {
      const hex = normalizeCertDigestToHex(d);
      if (!hex) {
        throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Invalid EXPECTED_SIGNING_SHA256 entry.');
      }
      normalizedAllowedDigests.push(hex);
    }
  }

  const fetcher = options.fetcher ?? fetch;
  const endpoint = `https://playintegrity.googleapis.com/v1/${encodeURIComponent(
    options.expectedPackageName,
  )}:decodeIntegrityToken`;

  let res: Response;
  try {
    const fetchInit: RequestInit = {
      method: 'POST',
      redirect: 'error',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${options.accessToken}`,
      },
      body: JSON.stringify({ integrity_token: options.integrityToken }),
      ...(typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? { signal: AbortSignal.timeout(PLAY_INTEGRITY_FETCH_TIMEOUT_MS) }
        : {}),
    };
    res = await fetcher(endpoint, fetchInit);
  } catch {
    throw new HttpError(
      502,
      'PLAY_INTEGRITY_UNAVAILABLE',
      'Failed to contact Play Integrity API.',
    );
  }

  if (!res.ok) {
    throw new HttpError(
      502,
      'PLAY_INTEGRITY_UNAVAILABLE',
      `Play Integrity API returned HTTP ${res.status}.`,
    );
  }

  let parsed: DecodeResponse;
  try {
    const rawText = await readBoundedResponseText(res, MAX_PLAY_INTEGRITY_RESPONSE_BYTES);
    const raw: unknown = JSON.parse(rawText);
    if (!isPlainObject(raw)) {
      throw new Error('Non-object JSON');
    }
    parsed = raw as DecodeResponse;
  } catch {
    throw new HttpError(502, 'PLAY_INTEGRITY_INVALID', 'Invalid Play Integrity API JSON.');
  }

  const payload = parsed.tokenPayloadExternal;
  if (!isPlainObject(payload)) {
    throw new HttpError(401, 'PLAY_INTEGRITY_INVALID', 'Missing tokenPayloadExternal.');
  }

  const req = payload.requestDetails;
  if (
    !isPlainObject(req) ||
    typeof req.requestPackageName !== 'string' ||
    typeof req.requestHash !== 'string' ||
    req.requestPackageName !== options.expectedPackageName ||
    !constantTimeEqual(req.requestHash, options.expectedRequestHash)
  ) {
    throw new HttpError(401, 'PLAY_INTEGRITY_BINDING_MISMATCH', 'Play Integrity request binding mismatch.');
  }

  const nowMs = options.nowMs ?? Date.now();
  const rawTs = typeof req.timestampMillis === 'string' ? req.timestampMillis.trim() : '';
  const ts = /^\d+$/.test(rawTs) ? Number(rawTs) : Number.NaN;
  if (
    !Number.isSafeInteger(ts) ||
    ts <= 0 ||
    nowMs - ts > MAX_INTEGRITY_AGE_MS ||
    ts - nowMs > MAX_INTEGRITY_FUTURE_SKEW_MS
  ) {
    throw new HttpError(401, 'PLAY_INTEGRITY_EXPIRED', 'Play Integrity token timestamp expired.');
  }

  const appIntegrity = isPlainObject(payload.appIntegrity) ? payload.appIntegrity : undefined;
  if (
    appIntegrity?.packageName !== undefined &&
    (typeof appIntegrity.packageName !== 'string' ||
      appIntegrity.packageName !== options.expectedPackageName)
  ) {
    throw new HttpError(401, 'PLAY_INTEGRITY_BINDING_MISMATCH', 'Play Integrity app package mismatch.');
  }

  const appRecognized = appIntegrity?.appRecognitionVerdict === 'PLAY_RECOGNIZED';
  if (!appRecognized) {
    throw new HttpError(401, 'PLAY_INTEGRITY_UNRECOGNIZED_APP', 'App is not PLAY_RECOGNIZED.');
  }

  if (normalizedAllowedDigests && normalizedAllowedDigests.length > 0) {
    const rawDigests = appIntegrity?.certificateSha256Digest;
    const reportedHexDigests = Array.isArray(rawDigests)
      ? rawDigests
          .filter((d): d is string => typeof d === 'string')
          .map((d) => normalizeCertDigestToHex(d))
          .filter((d): d is string => d !== null)
      : [];
    const matched = reportedHexDigests.some((reported) =>
      normalizedAllowedDigests.some((allowed) => constantTimeEqual(reported, allowed)),
    );
    if (!matched) {
      throw new HttpError(
        401,
        'PLAY_INTEGRITY_SIGNING_MISMATCH',
        'Play Integrity signing certificate digest mismatch.',
      );
    }
  }

  const deviceIntegrityObj = isPlainObject(payload.deviceIntegrity)
    ? payload.deviceIntegrity
    : undefined;
  const rawVerdicts = deviceIntegrityObj?.deviceRecognitionVerdict;
  const verdicts = new Set(
    Array.isArray(rawVerdicts) ? rawVerdicts.filter((v): v is string => typeof v === 'string') : [],
  );
  const strongIntegrity = verdicts.has('MEETS_STRONG_INTEGRITY');
  const deviceIntegrity = strongIntegrity || verdicts.has('MEETS_DEVICE_INTEGRITY');
  if (options.requireStrongIntegrity ? !strongIntegrity : !deviceIntegrity) {
    throw new HttpError(401, 'PLAY_INTEGRITY_DEVICE_FAILED', 'Device failed Play Integrity check.');
  }

  const envDetails = isPlainObject(payload.environmentDetails)
    ? payload.environmentDetails
    : undefined;
  const riskObj = isPlainObject(envDetails?.appAccessRiskVerdict)
    ? envDetails.appAccessRiskVerdict
    : undefined;
  const rawRisks = riskObj?.appsDetected;
  const detectedRisks = Array.isArray(rawRisks)
    ? rawRisks.filter((s): s is string => typeof s === 'string')
    : [];
  const appAccessRiskBlocked = detectedRisks.some((s) => BLOCKED_ACCESS_RISK_SIGNALS.has(s));
  if (appAccessRiskBlocked) {
    throw new HttpError(
      401,
      'PLAY_INTEGRITY_ACCESS_RISK',
      'Active screen capture or device control risk detected by Play Integrity.',
    );
  }

  return {
    appRecognized,
    strongIntegrity,
    deviceIntegrity,
    appAccessRiskBlocked,
    packageName: req.requestPackageName,
  };
}
