import { HttpError } from '../env.js';

/** TEPPEKI L15: the device key (base64 SPKI) and a proof signed with it (base64url). */
export interface DeviceBindingFields {
  devicePublicKey?: string;
  deviceProof?: string;
}

export interface GoogleAuthRequest extends DeviceBindingFields {
  idToken: string;
  deviceId: string;
  allowUnbind?: boolean;
  attestationChallenge?: string;
  attestationChain?: string[];
  playIntegrityToken?: string;
}

export interface AuthChallengeRequest {
  deviceId: string;
}

export interface RefreshAuthRequest extends DeviceBindingFields {
  refreshToken: string;
  deviceId: string;
}

export interface LogoutAuthRequest {
  refreshToken?: string;
  deviceId?: string;
}

export interface SyncDeviceProfileInput {
  deviceId: string;
  manufacturer: string;
  model: string;
  socModel: string;
  androidVersion: string;
  sdkInt: number;
  totalRamBytes: number;
  codecCapabilitiesJson: string;
  specHash: string;
  updatedAt: number;
}

export interface SyncSettingInput {
  settingKey: string;
  settingValue: string;
  updatedAt: number;
  deletedAt: number | null;
}

export interface SyncExportLogInput {
  id: string;
  deviceId: string;
  toolId: string;
  startedAt: number;
  finishedAt: number;
  elapsedMs: number;
  itemCount: number;
  totalDurationMs: number;
  aspectRatioLabel: string;
  width: number;
  height: number;
  fps: number;
  fitMode: 'fit' | 'fill' | 'blur';
  container: 'mp4' | 'mov' | 'webm' | 'mkv';
  videoCodec: 'h264' | 'hevc' | 'vp9' | 'av1' | 'mpeg4' | 'prores';
  encoderBackend: 'hw_mediacodec' | 'sw_ffmpeg';
  encoderName: string;
  videoBitrateBps: number;
  audioBitrateBps: number;
  predictedSizeBytes: number;
  actualSizeBytes: number | null;
  status: 'success' | 'cancelled' | 'failed';
  errorMessage: string | null;
  outputDisplayName: string | null;
  createdAt: number;
  updatedAt: number;
  deletedAt: number | null;
}

export interface SyncRequestBody {
  lastSyncedAt: number;
  deviceProfile?: SyncDeviceProfileInput | null;
  settings: SyncSettingInput[];
  exportLogs: SyncExportLogInput[];
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function requireString(
  obj: Record<string, unknown>,
  field: string,
  maxLength = 4096,
): string {
  const val = obj[field];
  if (typeof val !== 'string' || val.trim().length === 0) {
    throw new HttpError(400, 'VALIDATION_ERROR', `Field '${field}' must be a non-empty string.`);
  }
  if (val.length > maxLength) {
    throw new HttpError(400, 'VALIDATION_ERROR', `Field '${field}' exceeds max length ${maxLength}.`);
  }
  return val;
}

/** Absent, null or empty -> undefined; otherwise a string of at most [maxLength]. */
function optionalString(
  obj: Record<string, unknown>,
  field: string,
  maxLength: number,
): string | undefined {
  const val = obj[field];
  if (val === undefined || val === null || val === '') return undefined;
  if (typeof val !== 'string') {
    throw new HttpError(400, 'VALIDATION_ERROR', `Field '${field}' must be a string.`);
  }
  if (val.length > maxLength) {
    throw new HttpError(400, 'VALIDATION_ERROR', `Field '${field}' exceeds max length ${maxLength}.`);
  }
  return val;
}

function deviceBindingFields(body: Record<string, unknown>): DeviceBindingFields {
  return {
    devicePublicKey: optionalString(body, 'devicePublicKey', 512),
    deviceProof: optionalString(body, 'deviceProof', 256),
  };
}

function optionalNullableString(
  obj: Record<string, unknown>,
  field: string,
  maxLength = 2048,
): string | null {
  const val = obj[field];
  if (val === undefined || val === null) return null;
  if (typeof val !== 'string') {
    throw new HttpError(400, 'VALIDATION_ERROR', `Field '${field}' must be a string or null.`);
  }
  if (val.length > maxLength) {
    throw new HttpError(400, 'VALIDATION_ERROR', `Field '${field}' exceeds max length ${maxLength}.`);
  }
  return val;
}

function requireInt(
  obj: Record<string, unknown>,
  field: string,
  min = 0,
): number {
  const val = obj[field];
  if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < min) {
    throw new HttpError(400, 'VALIDATION_ERROR', `Field '${field}' must be an integer >= ${min}.`);
  }
  return val;
}

function optionalNullableInt(
  obj: Record<string, unknown>,
  field: string,
  min = 0,
): number | null {
  const val = obj[field];
  if (val === undefined || val === null) return null;
  if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < min) {
    throw new HttpError(400, 'VALIDATION_ERROR', `Field '${field}' must be an integer >= ${min} or null.`);
  }
  return val;
}

function requireEnum<T extends string>(
  obj: Record<string, unknown>,
  field: string,
  allowed: readonly T[],
): T {
  const val = obj[field];
  if (typeof val !== 'string' || !(allowed as readonly string[]).includes(val)) {
    throw new HttpError(
      400,
      'VALIDATION_ERROR',
      `Field '${field}' must be one of: ${allowed.join(', ')}.`,
    );
  }
  return val as T;
}

const MAX_JSON_BODY_BYTES = 512 * 1024; // 512 KB DoS guard

export async function parseJsonBody(request: Request): Promise<Record<string, unknown>> {
  const contentLength = request.headers.get('content-length');
  if (contentLength !== null) {
    const declaredBytes = Number.parseInt(contentLength, 10);
    if (Number.isFinite(declaredBytes) && declaredBytes > MAX_JSON_BODY_BYTES) {
      throw new HttpError(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds maximum allowed size.');
    }
  }

  let rawText: string;
  if (request.body) {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > MAX_JSON_BODY_BYTES) {
            await reader.cancel();
            throw new HttpError(
              413,
              'PAYLOAD_TOO_LARGE',
              'Request body exceeds maximum allowed size.',
            );
          }
          chunks.push(value);
        }
      }
    } catch (err) {
      if (err instanceof HttpError) throw err;
      throw new HttpError(400, 'INVALID_JSON', 'Unable to read request body.');
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    rawText = new TextDecoder().decode(merged);
  } else {
    try {
      rawText = await request.text();
    } catch {
      throw new HttpError(400, 'INVALID_JSON', 'Unable to read request body.');
    }
    if (new TextEncoder().encode(rawText).byteLength > MAX_JSON_BODY_BYTES) {
      throw new HttpError(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds maximum allowed size.');
    }
  }

  let raw: unknown;
  try {
    raw = JSON.parse(rawText);
  } catch {
    throw new HttpError(400, 'INVALID_JSON', 'Request body must be valid JSON.');
  }
  if (!isObject(raw)) {
    throw new HttpError(400, 'INVALID_JSON', 'Request body must be a JSON object.');
  }
  return raw;
}

export function validateAuthChallengeRequest(body: Record<string, unknown>): AuthChallengeRequest {
  return {
    deviceId: requireString(body, 'deviceId', 128),
  };
}

export function validateGoogleAuthRequest(body: Record<string, unknown>): GoogleAuthRequest {
  const allowUnbind = body.allowUnbind === true;
  if (body.allowUnbind !== undefined && typeof body.allowUnbind !== 'boolean') {
    throw new HttpError(400, 'VALIDATION_ERROR', "Field 'allowUnbind' must be a boolean.");
  }
  let attestationChain: string[] | undefined;
  if (body.attestationChain !== undefined && body.attestationChain !== null) {
    if (!Array.isArray(body.attestationChain) || body.attestationChain.length > 8) {
      throw new HttpError(
        400,
        'VALIDATION_ERROR',
        "Field 'attestationChain' must be an array of at most 8 base64 certificates.",
      );
    }
    attestationChain = body.attestationChain.map((item, idx) => {
      if (typeof item !== 'string' || item.length === 0 || item.length > 8192) {
        throw new HttpError(
          400,
          'VALIDATION_ERROR',
          `Field 'attestationChain[${idx}]' must be a non-empty base64 string (<= 8192 chars).`,
        );
      }
      return item;
    });
  }
  return {
    idToken: requireString(body, 'idToken', 8192),
    deviceId: requireString(body, 'deviceId', 128),
    allowUnbind,
    attestationChallenge: optionalString(body, 'attestationChallenge', 512),
    attestationChain,
    playIntegrityToken: optionalString(body, 'playIntegrityToken', 8192),
    ...deviceBindingFields(body),
  };
}

export function validateRefreshAuthRequest(body: Record<string, unknown>): RefreshAuthRequest {
  return {
    refreshToken: requireString(body, 'refreshToken', 512),
    deviceId: requireString(body, 'deviceId', 128),
    ...deviceBindingFields(body),
  };
}

export function validateLogoutAuthRequest(body: Record<string, unknown>): LogoutAuthRequest {
  return {
    refreshToken: optionalString(body, 'refreshToken', 512),
    deviceId: optionalString(body, 'deviceId', 128),
  };
}

const FIT_MODES = ['fit', 'fill', 'blur'] as const;
const CONTAINERS = ['mp4', 'mov', 'webm', 'mkv'] as const;
const VIDEO_CODECS = ['h264', 'hevc', 'vp9', 'av1', 'mpeg4', 'prores'] as const;
const ENCODER_BACKENDS = ['hw_mediacodec', 'sw_ffmpeg'] as const;
const LOG_STATUSES = ['success', 'cancelled', 'failed'] as const;

export function validateSyncRequest(body: Record<string, unknown>): SyncRequestBody {
  const lastSyncedAt = requireInt(body, 'lastSyncedAt', 0);

  let deviceProfile: SyncDeviceProfileInput | null = null;
  if (body.deviceProfile !== undefined && body.deviceProfile !== null) {
    if (!isObject(body.deviceProfile)) {
      throw new HttpError(400, 'VALIDATION_ERROR', 'deviceProfile must be an object or null.');
    }
    const dp = body.deviceProfile;
    deviceProfile = {
      deviceId: requireString(dp, 'deviceId', 128),
      manufacturer: requireString(dp, 'manufacturer', 128),
      model: requireString(dp, 'model', 128),
      socModel: requireString(dp, 'socModel', 128),
      androidVersion: requireString(dp, 'androidVersion', 64),
      sdkInt: requireInt(dp, 'sdkInt', 1),
      totalRamBytes: requireInt(dp, 'totalRamBytes', 0),
      codecCapabilitiesJson: requireString(dp, 'codecCapabilitiesJson', 65536),
      specHash: requireString(dp, 'specHash', 128),
      updatedAt: requireInt(dp, 'updatedAt', 0),
    };
  }

  const rawSettings = body.settings ?? [];
  if (!Array.isArray(rawSettings) || rawSettings.length > 200) {
    throw new HttpError(400, 'VALIDATION_ERROR', 'settings must be an array of at most 200 items.');
  }
  const settings: SyncSettingInput[] = rawSettings.map((item, idx) => {
    if (!isObject(item)) {
      throw new HttpError(400, 'VALIDATION_ERROR', `settings[${idx}] must be an object.`);
    }
    return {
      settingKey: requireString(item, 'settingKey', 128),
      settingValue: requireString(item, 'settingValue', 8192),
      updatedAt: requireInt(item, 'updatedAt', 0),
      deletedAt: optionalNullableInt(item, 'deletedAt', 0),
    };
  });

  const rawLogs = body.exportLogs ?? [];
  if (!Array.isArray(rawLogs) || rawLogs.length > 200) {
    throw new HttpError(400, 'VALIDATION_ERROR', 'exportLogs must be an array of at most 200 items.');
  }
  const exportLogs: SyncExportLogInput[] = rawLogs.map((item, idx) => {
    if (!isObject(item)) {
      throw new HttpError(400, 'VALIDATION_ERROR', `exportLogs[${idx}] must be an object.`);
    }
    return {
      id: requireString(item, 'id', 128),
      deviceId: requireString(item, 'deviceId', 128),
      toolId:
        typeof item.toolId === 'string' && item.toolId.length > 0
          ? item.toolId.slice(0, 64)
          : 'media_concat',
      startedAt: requireInt(item, 'startedAt', 0),
      finishedAt: requireInt(item, 'finishedAt', 0),
      elapsedMs: requireInt(item, 'elapsedMs', 0),
      itemCount: requireInt(item, 'itemCount', 0),
      totalDurationMs: requireInt(item, 'totalDurationMs', 0),
      aspectRatioLabel: requireString(item, 'aspectRatioLabel', 64),
      width: requireInt(item, 'width', 1),
      height: requireInt(item, 'height', 1),
      fps: requireInt(item, 'fps', 1),
      fitMode: requireEnum(item, 'fitMode', FIT_MODES),
      container: requireEnum(item, 'container', CONTAINERS),
      videoCodec: requireEnum(item, 'videoCodec', VIDEO_CODECS),
      encoderBackend: requireEnum(item, 'encoderBackend', ENCODER_BACKENDS),
      encoderName: requireString(item, 'encoderName', 128),
      videoBitrateBps: requireInt(item, 'videoBitrateBps', 0),
      audioBitrateBps: requireInt(item, 'audioBitrateBps', 0),
      predictedSizeBytes: requireInt(item, 'predictedSizeBytes', 0),
      actualSizeBytes: optionalNullableInt(item, 'actualSizeBytes', 0),
      status: requireEnum(item, 'status', LOG_STATUSES),
      errorMessage: optionalNullableString(item, 'errorMessage', 2048),
      outputDisplayName: optionalNullableString(item, 'outputDisplayName', 256),
      createdAt: requireInt(item, 'createdAt', 0),
      updatedAt: requireInt(item, 'updatedAt', 0),
      deletedAt: optionalNullableInt(item, 'deletedAt', 0),
    };
  });

  return {
    lastSyncedAt,
    deviceProfile,
    settings,
    exportLogs,
  };
}
