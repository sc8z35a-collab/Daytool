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

export async function verifyPlayIntegrityToken(options: {
  integrityToken: string;
  expectedPackageName: string;
  expectedRequestHash: string;
  accessToken: string;
  requireStrongIntegrity?: boolean;
  fetcher?: typeof fetch;
  nowMs?: number;
}): Promise<PlayIntegrityVerdict> {
  const fetcher = options.fetcher ?? fetch;
  const endpoint = `https://playintegrity.googleapis.com/v1/${encodeURIComponent(
    options.expectedPackageName,
  )}:decodeIntegrityToken`;

  const res = await fetcher(endpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${options.accessToken}`,
    },
    body: JSON.stringify({ integrity_token: options.integrityToken }),
  });

  if (!res.ok) {
    throw new HttpError(
      502,
      'PLAY_INTEGRITY_UNAVAILABLE',
      `Play Integrity API returned HTTP ${res.status}.`,
    );
  }

  let parsed: DecodeResponse;
  try {
    parsed = (await res.json()) as DecodeResponse;
  } catch {
    throw new HttpError(502, 'PLAY_INTEGRITY_INVALID', 'Invalid Play Integrity API JSON.');
  }

  const payload = parsed.tokenPayloadExternal;
  if (!payload) {
    throw new HttpError(401, 'PLAY_INTEGRITY_INVALID', 'Missing tokenPayloadExternal.');
  }

  const req = payload.requestDetails;
  if (
    !req ||
    req.requestPackageName !== options.expectedPackageName ||
    req.requestHash !== options.expectedRequestHash
  ) {
    throw new HttpError(401, 'PLAY_INTEGRITY_BINDING_MISMATCH', 'Play Integrity request binding mismatch.');
  }

  const nowMs = options.nowMs ?? Date.now();
  const ts = Number.parseInt(req.timestampMillis ?? '', 10);
  if (!Number.isFinite(ts) || Math.abs(nowMs - ts) > MAX_INTEGRITY_AGE_MS) {
    throw new HttpError(401, 'PLAY_INTEGRITY_EXPIRED', 'Play Integrity token timestamp expired.');
  }

  const appRecognized = payload.appIntegrity?.appRecognitionVerdict === 'PLAY_RECOGNIZED';
  if (!appRecognized) {
    throw new HttpError(401, 'PLAY_INTEGRITY_UNRECOGNIZED_APP', 'App is not PLAY_RECOGNIZED.');
  }

  const verdicts = new Set(payload.deviceIntegrity?.deviceRecognitionVerdict ?? []);
  const strongIntegrity = verdicts.has('MEETS_STRONG_INTEGRITY');
  const deviceIntegrity = strongIntegrity || verdicts.has('MEETS_DEVICE_INTEGRITY');
  if (options.requireStrongIntegrity ? !strongIntegrity : !deviceIntegrity) {
    throw new HttpError(401, 'PLAY_INTEGRITY_DEVICE_FAILED', 'Device failed Play Integrity check.');
  }

  const detectedRisks = payload.environmentDetails?.appAccessRiskVerdict?.appsDetected ?? [];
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
