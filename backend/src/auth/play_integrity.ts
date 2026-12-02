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
const BLOCKED_ACCESS_RISK_SIGNALS = new Set([
  'UNKNOWN_CAPTURING',
  'UNKNOWN_CONTROLLING',
  'KNOWN_INSTALLED_CAPTURING',
  'KNOWN_INSTALLED_CONTROLLING',
]);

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

export async function verifyPlayIntegrityToken(options: {
  integrityToken: string;
  expectedPackageName: string;
  expectedRequestHash: string;
  accessToken: string;
  requireStrongIntegrity?: boolean;
  fetcher?: typeof fetch;
  nowMs?: number;
}): Promise<PlayIntegrityVerdict> {
  if (
    !options.expectedPackageName.trim() ||
    /[\s\x00-\x1f\x7f]/.test(options.expectedPackageName) ||
    !options.accessToken.trim() ||
    /[\r\n\x00]/.test(options.accessToken)
  ) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Invalid Play Integrity verifier configuration.');
  }
  if (!options.integrityToken.trim() || !options.expectedRequestHash.trim()) {
    throw new HttpError(401, 'PLAY_INTEGRITY_INVALID', 'Missing Play Integrity token or request hash.');
  }

  const fetcher = options.fetcher ?? fetch;
  const endpoint = `https://playintegrity.googleapis.com/v1/${encodeURIComponent(
    options.expectedPackageName,
  )}:decodeIntegrityToken`;

  let res: Response;
  try {
    res = await fetcher(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${options.accessToken}`,
      },
      body: JSON.stringify({ integrity_token: options.integrityToken }),
    });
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
    const raw: unknown = await res.json();
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new Error('Non-object JSON');
    }
    parsed = raw as DecodeResponse;
  } catch {
    throw new HttpError(502, 'PLAY_INTEGRITY_INVALID', 'Invalid Play Integrity API JSON.');
  }

  const payload = parsed.tokenPayloadExternal;
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new HttpError(401, 'PLAY_INTEGRITY_INVALID', 'Missing tokenPayloadExternal.');
  }

  const req = payload.requestDetails;
  if (
    !req ||
    typeof req !== 'object' ||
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
  if (!Number.isSafeInteger(ts) || Math.abs(nowMs - ts) > MAX_INTEGRITY_AGE_MS) {
    throw new HttpError(401, 'PLAY_INTEGRITY_EXPIRED', 'Play Integrity token timestamp expired.');
  }

  if (
    payload.appIntegrity?.packageName !== undefined &&
    (typeof payload.appIntegrity.packageName !== 'string' ||
      payload.appIntegrity.packageName !== options.expectedPackageName)
  ) {
    throw new HttpError(401, 'PLAY_INTEGRITY_BINDING_MISMATCH', 'Play Integrity app package mismatch.');
  }

  const appRecognized = payload.appIntegrity?.appRecognitionVerdict === 'PLAY_RECOGNIZED';
  if (!appRecognized) {
    throw new HttpError(401, 'PLAY_INTEGRITY_UNRECOGNIZED_APP', 'App is not PLAY_RECOGNIZED.');
  }

  const rawVerdicts = payload.deviceIntegrity?.deviceRecognitionVerdict;
  const verdicts = new Set(Array.isArray(rawVerdicts) ? rawVerdicts : []);
  const strongIntegrity = verdicts.has('MEETS_STRONG_INTEGRITY');
  const deviceIntegrity = strongIntegrity || verdicts.has('MEETS_DEVICE_INTEGRITY');
  if (options.requireStrongIntegrity ? !strongIntegrity : !deviceIntegrity) {
    throw new HttpError(401, 'PLAY_INTEGRITY_DEVICE_FAILED', 'Device failed Play Integrity check.');
  }

  const rawRisks = payload.environmentDetails?.appAccessRiskVerdict?.appsDetected;
  const detectedRisks = Array.isArray(rawRisks) ? rawRisks : [];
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
