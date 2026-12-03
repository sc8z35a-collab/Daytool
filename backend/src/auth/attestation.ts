import { Env, HttpError } from '../env.js';
import { consumeSingleUseToken } from './dpop.js';

/**
 * Secua Z2 / TEPPEKI L18: Server-side Android Key Attestation & challenge engine.
 *
 * 1. Issues HMAC-signed short-lived challenges (`POST /v1/auth/challenge`) bound to a
 *    deviceId and consumed single-use on presentation (prevents attestation replay).
 * 2. Verifies Android Key Attestation X.509 certificate chains in pure WebCrypto:
 *    - DER/X.509 certificate parser (TBS, signatureAlgorithm, signatureValue, validity,
 *      SPKI, serialNumber, BasicConstraints, KeyUsage, KeyDescription extension OID)
 *    - Cryptographic signature verification (ECDSA P-256 / P-384, RSASSA-PKCS1-v1_5)
 *      up to Google's pinned roots (factory RSA 4096 + RKP EC P-384 CA1)
 *    - RKP validity date enforcement (Google 2026-11 spec)
 *    - KeyDescription parsing: challenge match, securityLevel (TEE/StrongBox),
 *      RootOfTrust (deviceLocked, verifiedBootState), Tag 709 applicationId
 *    - Revocation lookup against Google's attestation status list (cached per isolate)
 */

const CHALLENGE_TTL_SECONDS = 300; // 5 minutes
const KEY_ATTESTATION_OID = '1.3.6.1.4.1.11129.2.1.17';
const BASIC_CONSTRAINTS_OID = '2.5.29.19';
const KEY_USAGE_OID = '2.5.29.15';
const DEFAULT_REVOCATION_URL = 'https://android.googleapis.com/attestation/status';
const REVOCATION_CACHE_TTL_MS = 30 * 60 * 1000;

export const GOOGLE_FACTORY_RSA_ROOT_SPKI_SHA256 =
  'feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae';
export const GOOGLE_RKP_EC_ROOT_SPKI_SHA256 =
  '3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec';

export const GOOGLE_ATTESTATION_ROOTS = new Set<string>([
  GOOGLE_FACTORY_RSA_ROOT_SPKI_SHA256,
  GOOGLE_RKP_EC_ROOT_SPKI_SHA256,
]);

export const GOOGLE_RKP_ROOTS = new Set<string>([GOOGLE_RKP_EC_ROOT_SPKI_SHA256]);

// Per-isolate cache for Google's revocation list keyed by URL
const cachedRevocations = new Map<string, { serials: Set<string>; expiresAtMs: number }>();

export function clearRevocationCacheForTesting(): void {
  cachedRevocations.clear();
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64(input: string): Uint8Array {
  const stripped = input.replace(/\s+/g, '');
  if (stripped.length === 0) throw new Error('Empty base64 input');
  let normalized = stripped.replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) {
    throw new Error('Invalid base64 characters');
  }
  const hasExplicitPad = normalized.endsWith('=');
  if (hasExplicitPad) {
    if (normalized.length % 4 !== 0) {
      throw new Error('Invalid base64 padding length');
    }
  } else {
    const pad = normalized.length % 4;
    if (pad === 1) throw new Error('Invalid base64 length');
    if (pad !== 0) normalized += '='.repeat(4 - pad);
  }
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function fromBase64UrlStrict(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error('Non-canonical base64url');
  }
  const bytes = fromBase64(input);
  if (toBase64Url(bytes) !== input) {
    throw new Error('Non-canonical base64url encoding');
  }
  return bytes;
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

// --- Server-issued HMAC challenges ---

async function challengeHmacKey(secret: string, usages: ('sign' | 'verify')[]): Promise<CryptoKey> {
  const raw = new TextEncoder().encode(secret ?? '');
  if (raw.byteLength < 32) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'JWT_SECRET must be at least 32 bytes.');
  }
  return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, usages);
}

/** Issues a signed, short-lived, device-bound attestation challenge (base64url). */
export async function issueAttestationChallenge(
  deviceId: string,
  secret: string,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): Promise<{ challenge: string; expiresAtMs: number }> {
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const expSec = nowSeconds + CHALLENGE_TTL_SECONDS;
  const payload = JSON.stringify({
    v: 1,
    d: deviceId,
    n: toBase64Url(nonceBytes),
    exp: expSec,
  });
  const payloadB64 = toBase64Url(new TextEncoder().encode(payload));
  const key = await challengeHmacKey(secret, ['sign']);
  const mac = new Uint8Array(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`daytool-att-chal:${payloadB64}`)),
  );
  const challenge = `${payloadB64}.${toBase64Url(mac)}`;
  return { challenge, expiresAtMs: expSec * 1000 };
}

/** Verifies signature, expiry, device binding, and single-use consumption of a challenge. */
export async function verifyAndConsumeAttestationChallenge(
  challenge: string,
  deviceId: string,
  env: Env,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): Promise<void> {
  const parts = challenge.split('.');
  if (parts.length !== 2) {
    throw new HttpError(401, 'ATTESTATION_CHALLENGE_INVALID', 'Malformed attestation challenge.');
  }
  const [payloadB64, macB64] = parts as [string, string];
  let macBytes: Uint8Array;
  let parsed: { v?: number; d?: string; n?: string; exp?: number };
  try {
    macBytes = fromBase64UrlStrict(macB64);
    if (macBytes.byteLength !== 32 || toBase64Url(macBytes) !== macB64) {
      throw new Error('Non-canonical challenge MAC');
    }
    const decoded: unknown = JSON.parse(
      new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(fromBase64UrlStrict(payloadB64)),
    );
    if (typeof decoded !== 'object' || decoded === null || Array.isArray(decoded)) {
      throw new Error('Non-object challenge payload');
    }
    parsed = decoded as { v?: number; d?: string; n?: string; exp?: number };
  } catch {
    throw new HttpError(401, 'ATTESTATION_CHALLENGE_INVALID', 'Unable to decode challenge.');
  }
  const key = await challengeHmacKey(env.JWT_SECRET, ['verify']);
  const ok = await crypto.subtle.verify(
    'HMAC',
    key,
    macBytes,
    new TextEncoder().encode(`daytool-att-chal:${payloadB64}`),
  );
  if (
    !ok ||
    parsed.v !== 1 ||
    typeof parsed.d !== 'string' ||
    !constantTimeStringEqual(parsed.d, deviceId) ||
    typeof parsed.n !== 'string' ||
    parsed.n.length === 0 ||
    typeof parsed.exp !== 'number' ||
    !Number.isSafeInteger(parsed.exp)
  ) {
    throw new HttpError(401, 'ATTESTATION_CHALLENGE_INVALID', 'Challenge verification failed.');
  }
  if (parsed.exp <= nowSeconds) {
    throw new HttpError(401, 'ATTESTATION_CHALLENGE_EXPIRED', 'Attestation challenge has expired.');
  }
  const fresh = await consumeSingleUseToken(
    env,
    'att_chal',
    payloadB64,
    (parsed.exp - nowSeconds + 60) * 1000,
    nowSeconds * 1000,
  );
  if (!fresh) {
    throw new HttpError(401, 'ATTESTATION_CHALLENGE_REPLAY', 'Attestation challenge already used.');
  }
}

// --- Minimal DER / X.509 parser (pure TypeScript / WebCrypto) ---

interface Tlv {
  tagClass: number;
  constructed: boolean;
  tagNumber: number;
  start: number;
  valueStart: number;
  valueEnd: number;
  next: number;
}

const MAX_DER_CHILDREN = 256;
const MAX_REVOCATION_CACHE_ENTRIES = 16;

function readTlv(der: Uint8Array, offset: number, limit: number = der.length): Tlv {
  if (offset >= limit) throw new Error('DER EOF');
  let pos = offset;
  const first = der[pos++]!;
  const tagClass = first >>> 6;
  const constructed = (first & 0x20) !== 0;
  let tagNumber = first & 0x1f;
  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let count = 0;
    while (true) {
      if (pos >= limit || count >= 4) throw new Error('DER bad high tag');
      const b = der[pos++]!;
      if (count === 0 && b === 0x80) throw new Error('DER non-minimal high tag');
      tagNumber = (tagNumber << 7) | (b & 0x7f);
      count++;
      if ((b & 0x80) === 0) break;
    }
    if (tagNumber < 31) throw new Error('DER non-minimal high tag value');
  }
  if (pos >= limit) throw new Error('DER missing length');
  let length = der[pos++]!;
  if ((length & 0x80) !== 0) {
    const n = length & 0x7f;
    if (n < 1 || n > 3) throw new Error('DER bad length');
    length = 0;
    for (let i = 0; i < n; i++) {
      if (pos >= limit) throw new Error('DER truncated length');
      const byte = der[pos++]!;
      if (i === 0 && byte === 0) throw new Error('DER non-minimal length');
      length = (length << 8) | byte;
    }
    if (length < 128) throw new Error('DER non-minimal long-form length');
  }
  const valueEnd = pos + length;
  if (valueEnd > limit) throw new Error('DER truncated value');
  return { tagClass, constructed, tagNumber, start: offset, valueStart: pos, valueEnd, next: valueEnd };
}

function children(der: Uint8Array, parent: Tlv): Tlv[] {
  const out: Tlv[] = [];
  let pos = parent.valueStart;
  while (pos < parent.valueEnd) {
    if (out.length >= MAX_DER_CHILDREN) {
      throw new Error('DER too many child elements');
    }
    const c = readTlv(der, pos, parent.valueEnd);
    out.push(c);
    pos = c.next;
  }
  return out;
}

function decodeOid(der: Uint8Array, tlv: Tlv): string {
  if (tlv.valueStart >= tlv.valueEnd) throw new Error('DER empty OID');
  const first = der[tlv.valueStart]!;
  const parts = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
  let acc = 0;
  let inArc = false;
  for (let i = tlv.valueStart + 1; i < tlv.valueEnd; i++) {
    const b = der[i]!;
    if (!inArc && b === 0x80) throw new Error('DER non-minimal OID arc');
    acc = acc * 128 + (b & 0x7f);
    if (!Number.isSafeInteger(acc)) throw new Error('DER OID arc overflow');
    inArc = true;
    if ((b & 0x80) === 0) {
      parts.push(acc);
      acc = 0;
      inArc = false;
    }
  }
  if (inArc) throw new Error('DER truncated OID');
  return parts.join('.');
}

function readSmallInt(der: Uint8Array, tlv: Tlv): number {
  const len = tlv.valueEnd - tlv.valueStart;
  if (len < 1 || len > 4) throw new Error('DER int too large');
  let v = der[tlv.valueStart]! & 0x80 ? -1 : 0;
  for (let i = tlv.valueStart; i < tlv.valueEnd; i++) {
    v = (v << 8) | der[i]!;
  }
  return v;
}

function parseAsn1Time(der: Uint8Array, tlv: Tlv): Date {
  const str = new TextDecoder().decode(der.subarray(tlv.valueStart, tlv.valueEnd));
  let year: number;
  let month: number;
  let day: number;
  let hour: number;
  let minute: number;
  let second: number;
  if (tlv.tagNumber === 23) {
    // UTCTime: YYMMDDHHMMSSZ
    if (!/^\d{12}Z$/.test(str)) throw new Error('DER malformed UTCTime');
    const yy = Number.parseInt(str.slice(0, 2), 10);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
    month = Number.parseInt(str.slice(2, 4), 10);
    day = Number.parseInt(str.slice(4, 6), 10);
    hour = Number.parseInt(str.slice(6, 8), 10);
    minute = Number.parseInt(str.slice(8, 10), 10);
    second = Number.parseInt(str.slice(10, 12), 10);
  } else if (tlv.tagNumber === 24) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    if (!/^\d{14}Z$/.test(str)) throw new Error('DER malformed GeneralizedTime');
    year = Number.parseInt(str.slice(0, 4), 10);
    month = Number.parseInt(str.slice(4, 6), 10);
    day = Number.parseInt(str.slice(6, 8), 10);
    hour = Number.parseInt(str.slice(8, 10), 10);
    minute = Number.parseInt(str.slice(10, 12), 10);
    second = Number.parseInt(str.slice(12, 14), 10);
  } else {
    throw new Error('DER unexpected time tag');
  }
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    throw new Error('DER out-of-range ASN.1 time');
  }
  const date = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  if (
    Number.isNaN(date.getTime()) ||
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    date.getUTCHours() !== hour ||
    date.getUTCMinutes() !== minute ||
    date.getUTCSeconds() !== second
  ) {
    throw new Error('DER invalid calendar ASN.1 time');
  }
  return date;
}

interface ParsedX509 {
  tbsBytes: Uint8Array;
  sigAlgOid: string;
  signatureBytes: Uint8Array;
  serialHex: string;
  issuerBytes: Uint8Array;
  subjectBytes: Uint8Array;
  notBefore: Date;
  notAfter: Date;
  spkiBytes: Uint8Array;
  spkiAlgOid: string;
  spkiCurveOid?: string;
  isCa: boolean;
  pathLenConstraint?: number;
  keyCertSignAllowed: boolean;
  attestationExtension?: Uint8Array;
}

function parseX509Certificate(der: Uint8Array): ParsedX509 {
  const root = readTlv(der, 0);
  if (!root.constructed || root.tagNumber !== 16 || root.next !== der.length) {
    throw new Error('Not X509 SEQUENCE');
  }
  const rootParts = children(der, root);
  if (rootParts.length !== 3) throw new Error('Malformed X509 top-level SEQUENCE');
  const [tbs, sigAlg, sigVal] = rootParts as [Tlv, Tlv, Tlv];
  if (!tbs.constructed || tbs.tagNumber !== 16 || !sigAlg.constructed || sigAlg.tagNumber !== 16) {
    throw new Error('Malformed X509 TBS or signatureAlgorithm');
  }
  const tbsBytes = der.subarray(tbs.start, tbs.valueEnd);
  const sigAlgParts = children(der, sigAlg);
  if (sigAlgParts.length === 0) throw new Error('Missing sigAlg OID');
  const sigAlgOid = decodeOid(der, sigAlgParts[0]!);
  // BIT STRING: first byte is unused-bits count (must be 0)
  if (sigVal.tagNumber !== 3 || sigVal.valueEnd <= sigVal.valueStart || der[sigVal.valueStart] !== 0) {
    throw new Error('Bad signature BIT STRING');
  }
  const signatureBytes = der.subarray(sigVal.valueStart + 1, sigVal.valueEnd);

  const tbsChildren = children(der, tbs);
  let idx = 0;
  if (tbsChildren.length > 0 && tbsChildren[0]!.tagClass === 2 && tbsChildren[0]!.tagNumber === 0) {
    idx++; // optional [0] version
  }
  if (idx + 6 > tbsChildren.length) throw new Error('Truncated TBSCertificate');
  const serialTlv = tbsChildren[idx++]!;
  if (serialTlv.tagClass !== 0 || serialTlv.constructed || serialTlv.tagNumber !== 2) {
    throw new Error('X509 serialNumber must be DER INTEGER');
  }
  if (serialTlv.valueEnd <= serialTlv.valueStart) {
    throw new Error('Empty X509 serialNumber');
  }
  const tbsSigAlgTlv = tbsChildren[idx++]!;
  const tbsSigAlgParts = children(der, tbsSigAlgTlv);
  if (tbsSigAlgParts.length === 0 || decodeOid(der, tbsSigAlgParts[0]!) !== sigAlgOid) {
    throw new Error('X509 signatureAlgorithm mismatch');
  }
  const issuerTlv = tbsChildren[idx++]!;
  const validityTlv = tbsChildren[idx++]!;
  const subjectTlv = tbsChildren[idx++]!;
  const spkiTlv = tbsChildren[idx++]!;

  const issuerBytes = der.subarray(issuerTlv.start, issuerTlv.valueEnd);
  const subjectBytes = der.subarray(subjectTlv.start, subjectTlv.valueEnd);

  const serialBytes = der.subarray(serialTlv.valueStart, serialTlv.valueEnd);
  const serialHex = Array.from(serialBytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .replace(/^0+/, '') || '0';

  const valParts = children(der, validityTlv);
  if (valParts.length !== 2) throw new Error('Incomplete validity');
  const notBefore = parseAsn1Time(der, valParts[0]!);
  const notAfter = parseAsn1Time(der, valParts[1]!);
  if (notBefore > notAfter) {
    throw new Error('DER inverted validity window');
  }

  const spkiBytes = der.subarray(spkiTlv.start, spkiTlv.valueEnd);
  const spkiParts = children(der, spkiTlv);
  if (spkiParts.length < 2) throw new Error('Incomplete SPKI');
  const spkiAlgParts = children(der, spkiParts[0]!);
  if (spkiAlgParts.length === 0) throw new Error('Missing SPKI alg OID');
  const spkiAlgOid = decodeOid(der, spkiAlgParts[0]!);
  const spkiCurveOid =
    spkiAlgParts.length > 1 && spkiAlgParts[1]!.tagNumber === 6
      ? decodeOid(der, spkiAlgParts[1]!)
      : undefined;

  let isCa = false;
  let pathLenConstraint: number | undefined;
  let keyCertSignAllowed = true;
  let attestationExtension: Uint8Array | undefined;
  const seenExtensionOids = new Set<string>();

  for (let i = idx; i < tbsChildren.length; i++) {
    const extWrap = tbsChildren[i]!;
    if (extWrap.tagClass === 2 && extWrap.tagNumber === 3) {
      const extSeq = readTlv(der, extWrap.valueStart, extWrap.valueEnd);
      if (!extSeq.constructed || extSeq.tagNumber !== 16 || extSeq.next !== extWrap.valueEnd) {
        throw new Error('Malformed X509 extensions SEQUENCE');
      }
      for (const ext of children(der, extSeq)) {
        if (!ext.constructed || ext.tagNumber !== 16) {
          throw new Error('Malformed X509 extension element');
        }
        const parts = children(der, ext);
        if (parts.length < 2 || parts.length > 3) throw new Error('Malformed X509 extension');
        if (
          parts.length === 3 &&
          (parts[1]!.tagClass !== 0 ||
            parts[1]!.constructed ||
            parts[1]!.tagNumber !== 1 ||
            parts[1]!.valueEnd - parts[1]!.valueStart !== 1)
        ) {
          throw new Error('Malformed X509 extension critical flag');
        }
        const oid = decodeOid(der, parts[0]!);
        if (seenExtensionOids.has(oid)) {
          throw new Error('Duplicate X509 extension OID');
        }
        seenExtensionOids.add(oid);
        const valTlv = parts[parts.length - 1]!; // OCTET STRING
        if (valTlv.tagClass !== 0 || valTlv.constructed || valTlv.tagNumber !== 4) {
          throw new Error('X509 extension value must be OCTET STRING');
        }
        if (oid === BASIC_CONSTRAINTS_OID) {
          const bcSeq = readTlv(der, valTlv.valueStart, valTlv.valueEnd);
          if (!bcSeq.constructed || bcSeq.tagNumber !== 16 || bcSeq.next !== valTlv.valueEnd) {
            throw new Error('Malformed BasicConstraints SEQUENCE');
          }
          const bcParts = children(der, bcSeq);
          if (
            bcParts.length > 0 &&
            bcParts[0]!.tagNumber === 1 &&
            bcParts[0]!.valueEnd - bcParts[0]!.valueStart === 1 &&
            der[bcParts[0]!.valueStart] !== 0
          ) {
            isCa = true;
            if (bcParts.length > 1 && bcParts[1]!.tagNumber === 2) {
              const pathLen = readSmallInt(der, bcParts[1]!);
              if (pathLen < 0) throw new Error('Negative BasicConstraints pathLenConstraint');
              pathLenConstraint = pathLen;
            }
          }
        } else if (oid === KEY_USAGE_OID) {
          const kuBits = readTlv(der, valTlv.valueStart, valTlv.valueEnd);
          // Bit 5 (0-indexed MSB) is keyCertSign => byte 1, bit mask 0x04.
          // Reject absent/short BIT STRING or unused-bit count masking off bit 5.
          const kuLen = kuBits.valueEnd - kuBits.valueStart;
          if (kuBits.tagNumber !== 3 || kuBits.next !== valTlv.valueEnd || kuLen < 2) {
            keyCertSignAllowed = false;
          } else {
            const unusedBits = der[kuBits.valueStart]!;
            const firstOctet = der[kuBits.valueStart + 1]!;
            const bit5Present = unusedBits <= 7 && (kuLen > 2 || unusedBits <= 2);
            keyCertSignAllowed = bit5Present && (firstOctet & 0x04) !== 0;
          }
        } else if (oid === KEY_ATTESTATION_OID) {
          attestationExtension = der.subarray(valTlv.valueStart, valTlv.valueEnd);
        }
      }
    }
  }

  return {
    tbsBytes,
    sigAlgOid,
    signatureBytes,
    serialHex,
    issuerBytes,
    subjectBytes,
    notBefore,
    notAfter,
    spkiBytes,
    spkiAlgOid,
    spkiCurveOid,
    isCa,
    pathLenConstraint,
    keyCertSignAllowed,
    attestationExtension,
  };
}

function derEcdsaToP1363(der: Uint8Array, componentSize: number): Uint8Array {
  const seq = readTlv(der, 0);
  if (!seq.constructed || seq.tagNumber !== 16 || seq.next !== der.length) {
    throw new Error('Bad ECDSA DER SEQUENCE');
  }
  const parts = children(der, seq);
  if (parts.length !== 2) throw new Error('Bad ECDSA DER');
  const out = new Uint8Array(componentSize * 2);
  for (let i = 0; i < 2; i++) {
    const p = parts[i]!;
    const rawLen = p.valueEnd - p.valueStart;
    if (p.tagNumber !== 2 || rawLen < 1 || (der[p.valueStart]! & 0x80) !== 0) {
      throw new Error('Bad ECDSA INTEGER component');
    }
    if (rawLen > 1 && der[p.valueStart] === 0 && (der[p.valueStart + 1]! & 0x80) === 0) {
      throw new Error('Non-minimal ECDSA DER INTEGER');
    }
    const start = rawLen > 1 && der[p.valueStart] === 0 ? p.valueStart + 1 : p.valueStart;
    const len = p.valueEnd - start;
    if (len > componentSize) throw new Error('ECDSA component too large');
    let anyNonZero = false;
    for (let j = start; j < p.valueEnd; j++) {
      if (der[j] !== 0) {
        anyNonZero = true;
        break;
      }
    }
    if (!anyNonZero) throw new Error('Zero ECDSA component');
    out.set(der.subarray(start, p.valueEnd), (i + 1) * componentSize - len);
  }
  return out;
}

async function verifyCertSignature(subject: ParsedX509, issuer: ParsedX509): Promise<boolean> {
  try {
    // RSA PKCS#1 v1.5 (SHA-256: 1.2.840.113549.1.1.11, SHA-384: .12, SHA-512: .13)
    if (issuer.spkiAlgOid === '1.2.840.113549.1.1.1') {
      const hash =
        subject.sigAlgOid === '1.2.840.113549.1.1.11'
          ? 'SHA-256'
          : subject.sigAlgOid === '1.2.840.113549.1.1.12'
            ? 'SHA-384'
            : subject.sigAlgOid === '1.2.840.113549.1.1.13'
              ? 'SHA-512'
              : null;
      if (!hash) return false;
      const key = await crypto.subtle.importKey(
        'spki',
        issuer.spkiBytes,
        { name: 'RSASSA-PKCS1-v1_5', hash },
        false,
        ['verify'],
      );
      return await crypto.subtle.verify(
        'RSASSA-PKCS1-v1_5',
        key,
        subject.signatureBytes,
        subject.tbsBytes,
      );
    }

    // ECDSA (1.2.840.10045.2.1): P-256 (1.2.840.10045.3.1.7) or P-384 (1.3.132.0.34)
    if (issuer.spkiAlgOid === '1.2.840.10045.2.1') {
      const namedCurve =
        issuer.spkiCurveOid === '1.2.840.10045.3.1.7'
          ? 'P-256'
          : issuer.spkiCurveOid === '1.3.132.0.34'
            ? 'P-384'
            : null;
      const hash =
        subject.sigAlgOid === '1.2.840.10045.4.3.2'
          ? 'SHA-256'
          : subject.sigAlgOid === '1.2.840.10045.4.3.3'
            ? 'SHA-384'
            : subject.sigAlgOid === '1.2.840.10045.4.3.4'
              ? 'SHA-512'
              : null;
      if (!namedCurve || !hash) return false;
      const componentSize = namedCurve === 'P-256' ? 32 : 48;
      const key = await crypto.subtle.importKey(
        'spki',
        issuer.spkiBytes,
        { name: 'ECDSA', namedCurve },
        false,
        ['verify'],
      );
      const p1363 = derEcdsaToP1363(subject.signatureBytes, componentSize);
      return await crypto.subtle.verify({ name: 'ECDSA', hash }, key, p1363, subject.tbsBytes);
    }

    return false;
  } catch {
    return false;
  }
}

export interface ServerAttestationResult {
  securityLevel: 'SOFTWARE' | 'TRUSTED_ENVIRONMENT' | 'STRONG_BOX' | 'UNKNOWN';
  deviceLocked: boolean | null;
  bootState: 'VERIFIED' | 'SELF_SIGNED' | 'UNVERIFIED' | 'FAILED' | 'UNKNOWN';
  applicationPackages: string[];
  applicationSignatureDigests: string[];
  rootPin: string;
  isRkp: boolean;
}

function decodeSecurityLevel(v: number): ServerAttestationResult['securityLevel'] {
  return v === 0
    ? 'SOFTWARE'
    : v === 1
      ? 'TRUSTED_ENVIRONMENT'
      : v === 2
        ? 'STRONG_BOX'
        : 'UNKNOWN';
}

function parseKeyDescription(extBytes: Uint8Array): {
  securityLevel: ServerAttestationResult['securityLevel'];
  keymasterSecurityLevel: ServerAttestationResult['securityLevel'];
  challenge: Uint8Array;
  deviceLocked: boolean | null;
  bootState: ServerAttestationResult['bootState'];
  applicationPackages: string[];
  applicationSignatureDigests: string[];
} {
  const desc = readTlv(extBytes, 0);
  if (!desc.constructed || desc.tagNumber !== 16 || desc.next !== extBytes.length) {
    throw new Error('Not KeyDescription SEQUENCE');
  }
  const fields = children(extBytes, desc);
  if (fields.length < 8) throw new Error('Short KeyDescription');

  const securityLevel = decodeSecurityLevel(readSmallInt(extBytes, fields[1]!));
  const keymasterSecurityLevel = decodeSecurityLevel(readSmallInt(extBytes, fields[3]!));

  if (fields[4]!.tagClass !== 0 || fields[4]!.constructed || fields[4]!.tagNumber !== 4) {
    throw new Error('KeyDescription attestationChallenge must be OCTET STRING');
  }
  if (!fields[6]!.constructed || fields[6]!.tagNumber !== 16) {
    throw new Error('KeyDescription softwareEnforced must be SEQUENCE');
  }
  if (!fields[7]!.constructed || fields[7]!.tagNumber !== 16) {
    throw new Error('KeyDescription hardwareEnforced must be SEQUENCE');
  }
  const challenge = extBytes.subarray(fields[4]!.valueStart, fields[4]!.valueEnd);

  // Tag 709 in softwareEnforced
  const applicationPackages: string[] = [];
  const applicationSignatureDigests: string[] = [];
  for (const sw of children(extBytes, fields[6]!)) {
    if (sw.tagClass === 2 && sw.tagNumber === 709) {
      const octets = readTlv(extBytes, sw.valueStart, sw.valueEnd);
      if (octets.tagClass !== 0 || octets.constructed || octets.tagNumber !== 4 || octets.next !== sw.valueEnd) {
        throw new Error('Malformed Tag 709 attestationApplicationId OCTET STRING');
      }
      const seq = readTlv(extBytes, octets.valueStart, octets.valueEnd);
      if (!seq.constructed || seq.tagNumber !== 16 || seq.next !== octets.valueEnd) {
        throw new Error('Malformed Tag 709 attestationApplicationId SEQUENCE');
      }
      const parts = children(extBytes, seq);
      if (parts.length >= 2) {
        for (const pkgInfo of children(extBytes, parts[0]!)) {
          const pkgFields = children(extBytes, pkgInfo);
          if (pkgFields.length > 0 && pkgFields[0]!.tagNumber === 4) {
            applicationPackages.push(
              new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(
                extBytes.subarray(pkgFields[0]!.valueStart, pkgFields[0]!.valueEnd),
              ),
            );
          }
        }
        for (const sig of children(extBytes, parts[1]!)) {
          if (sig.tagNumber === 4) {
            const hex = Array.from(extBytes.subarray(sig.valueStart, sig.valueEnd))
              .map((b) => b.toString(16).padStart(2, '0'))
              .join('');
            applicationSignatureDigests.push(hex);
          }
        }
      }
    }
  }

  // Tag 704 RootOfTrust in hardwareEnforced
  let deviceLocked: boolean | null = null;
  let bootState: ServerAttestationResult['bootState'] = 'UNKNOWN';
  for (const hw of children(extBytes, fields[7]!)) {
    if (hw.tagClass === 2 && hw.tagNumber === 704) {
      const rotSeq = readTlv(extBytes, hw.valueStart, hw.valueEnd);
      if (!rotSeq.constructed || rotSeq.tagNumber !== 16 || rotSeq.next !== hw.valueEnd) {
        throw new Error('Malformed RootOfTrust SEQUENCE');
      }
      const parts = children(extBytes, rotSeq);
      if (parts.length >= 3) {
        const lockTlv = parts[1]!;
        if (lockTlv.tagNumber !== 1 || lockTlv.valueEnd - lockTlv.valueStart !== 1) {
          throw new Error('Malformed RootOfTrust deviceLocked BOOLEAN');
        }
        deviceLocked = extBytes[lockTlv.valueStart] !== 0;
        const b = readSmallInt(extBytes, parts[2]!);
        bootState =
          b === 0
            ? 'VERIFIED'
            : b === 1
              ? 'SELF_SIGNED'
              : b === 2
                ? 'UNVERIFIED'
                : b === 3
                  ? 'FAILED'
                  : 'UNKNOWN';
      }
    }
  }

  return {
    securityLevel,
    keymasterSecurityLevel,
    challenge,
    deviceLocked,
    bootState,
    applicationPackages,
    applicationSignatureDigests,
  };
}

const REVOCATION_FETCH_TIMEOUT_MS = 10_000;
const MAX_REVOCATION_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB

async function fetchRevokedSerials(fetcher: typeof fetch, url: string): Promise<Set<string>> {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'ATTESTATION_REVOCATION_URL is not a valid URL.');
  }
  if (parsedUrl.protocol !== 'https:') {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'ATTESTATION_REVOCATION_URL must use https.');
  }

  const now = Date.now();
  const cached = cachedRevocations.get(url);
  if (cached && cached.expiresAtMs > now) {
    return cached.serials;
  }
  let res: Response;
  try {
    const fetchInit: RequestInit = {
      headers: { accept: 'application/json' },
      ...(typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? { signal: AbortSignal.timeout(REVOCATION_FETCH_TIMEOUT_MS) }
        : {}),
    };
    res = await fetcher(url, fetchInit);
  } catch {
    throw new HttpError(502, 'ATTESTATION_REVOCATION_UNAVAILABLE', 'Unable to reach revocation status endpoint.');
  }
  if (!res.ok) {
    throw new HttpError(502, 'ATTESTATION_REVOCATION_UNAVAILABLE', 'Unable to fetch revocation status.');
  }
  let json: { entries?: Record<string, unknown> };
  try {
    let rawText: string;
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
            if (totalBytes > MAX_REVOCATION_RESPONSE_BYTES) {
              await reader.cancel();
              throw new Error('Revocation response exceeds size limit');
            }
            chunks.push(value);
          }
        }
      } finally {
        reader.releaseLock();
      }
      const merged = new Uint8Array(totalBytes);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.byteLength;
      }
      rawText = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(merged);
    } else {
      const buf = new Uint8Array(await res.arrayBuffer());
      if (buf.byteLength > MAX_REVOCATION_RESPONSE_BYTES) {
        throw new Error('Revocation response exceeds size limit');
      }
      rawText = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(buf);
    }
    const raw: unknown = JSON.parse(rawText);
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new Error('Non-object revocation response');
    }
    json = raw as { entries?: Record<string, unknown> };
  } catch {
    throw new HttpError(502, 'ATTESTATION_REVOCATION_UNAVAILABLE', 'Invalid revocation status JSON.');
  }
  if (!json.entries || typeof json.entries !== 'object' || Array.isArray(json.entries)) {
    throw new HttpError(502, 'ATTESTATION_REVOCATION_UNAVAILABLE', 'Missing entries map in revocation status.');
  }
  const serials = new Set<string>();
  for (const [k, entry] of Object.entries(json.entries)) {
    let status: unknown;
    if (typeof entry === 'object' && entry !== null && !Array.isArray(entry)) {
      status = (entry as Record<string, unknown>).status;
    }
    if (status === undefined || status === 'REVOKED' || status === 'SUSPENDED') {
      serials.add(k.trim().toLowerCase().replace(/^0+/, '') || '0');
    }
  }
  if (!cachedRevocations.has(url) && cachedRevocations.size >= MAX_REVOCATION_CACHE_ENTRIES) {
    const oldest = cachedRevocations.keys().next();
    if (!oldest.done) {
      cachedRevocations.delete(oldest.value);
    }
  }
  cachedRevocations.set(url, { serials, expiresAtMs: now + REVOCATION_CACHE_TTL_MS });
  return serials;
}

export interface VerifyAttestationChainOptions {
  chainBase64: string[];
  expectedChallenge: string;
  expectedLeafSpkiBase64?: string;
  expectedPackageName?: string;
  expectedSigningDigests?: string[];
  trustedRoots?: Set<string>;
  rkpRoots?: Set<string>;
  now?: Date;
  fetcher?: typeof fetch;
  revocationUrl?: string;
  revokedSerialsOverride?: Set<string>;
}

/**
 * Verifies an Android Key Attestation chain end-to-end on the Worker.
 */
export async function verifyAndroidKeyAttestation(
  options: VerifyAttestationChainOptions,
): Promise<ServerAttestationResult> {
  if (options.chainBase64.length < 2 || options.chainBase64.length > 8) {
    throw new HttpError(401, 'ATTESTATION_INVALID', 'Attestation certificate chain must have 2..8 certs.');
  }

  let certs: ParsedX509[];
  try {
    certs = options.chainBase64.map((b64) => parseX509Certificate(fromBase64(b64)));
  } catch {
    throw new HttpError(401, 'ATTESTATION_INVALID', 'Malformed X.509 certificate in attestation chain.');
  }

  const leaf = certs[0]!;
  const root = certs[certs.length - 1]!;
  const trustedRoots = options.trustedRoots ?? GOOGLE_ATTESTATION_ROOTS;
  const rkpRoots = options.rkpRoots ?? GOOGLE_RKP_ROOTS;

  // Bind the leaf attestation certificate directly to the registered device public key when supplied.
  if (options.expectedLeafSpkiBase64) {
    let expectedSpki: Uint8Array;
    try {
      expectedSpki = fromBase64(options.expectedLeafSpkiBase64);
    } catch {
      throw new HttpError(401, 'ATTESTATION_KEY_MISMATCH', 'Malformed expectedLeafSpkiBase64.');
    }
    if (!bytesEqual(leaf.spkiBytes, expectedSpki)) {
      throw new HttpError(401, 'ATTESTATION_KEY_MISMATCH', 'Attestation leaf key does not match devicePublicKey.');
    }
  }

  // Verify every CA constraint, DN chaining, pathLenConstraint, and signature up to the self-signed root.
  for (let i = 0; i < certs.length - 1; i++) {
    const subject = certs[i]!;
    const issuer = certs[i + 1]!;
    if (!issuer.isCa || !issuer.keyCertSignAllowed) {
      throw new HttpError(401, 'ATTESTATION_INVALID', 'Non-CA certificate in attestation chain.');
    }
    if (issuer.pathLenConstraint !== undefined && i > issuer.pathLenConstraint) {
      throw new HttpError(401, 'ATTESTATION_INVALID', 'Attestation chain exceeds BasicConstraints pathLenConstraint.');
    }
    if (!bytesEqual(subject.issuerBytes, issuer.subjectBytes)) {
      throw new HttpError(401, 'ATTESTATION_INVALID', 'Attestation chain issuer/subject DN mismatch.');
    }
    if (!(await verifyCertSignature(subject, issuer))) {
      throw new HttpError(401, 'ATTESTATION_INVALID', 'Attestation chain signature verification failed.');
    }
  }
  if (
    !root.isCa ||
    !root.keyCertSignAllowed ||
    !bytesEqual(root.issuerBytes, root.subjectBytes) ||
    !(await verifyCertSignature(root, root))
  ) {
    throw new HttpError(401, 'ATTESTATION_INVALID', 'Attestation root self-signature invalid.');
  }

  const rootPin = await sha256HexBytes(root.spkiBytes);
  if (!trustedRoots.has(rootPin)) {
    throw new HttpError(401, 'ATTESTATION_UNTRUSTED_ROOT', 'Attestation root is not a pinned Google root.');
  }

  const isRkp = rkpRoots.has(rootPin);
  const now = options.now ?? new Date();
  if (isRkp) {
    for (const c of certs) {
      if (now < c.notBefore || now > c.notAfter) {
        throw new HttpError(401, 'ATTESTATION_EXPIRED', 'RKP attestation certificate is expired or not yet valid.');
      }
    }
  }

  // Revocation check
  const revokedSet =
    options.revokedSerialsOverride ??
    (options.fetcher
      ? await fetchRevokedSerials(options.fetcher, options.revocationUrl ?? DEFAULT_REVOCATION_URL)
      : new Set<string>());
  for (const c of certs) {
    if (revokedSet.has(c.serialHex)) {
      throw new HttpError(401, 'ATTESTATION_REVOKED', 'Attestation certificate serial is revoked by Google.');
    }
  }

  if (!leaf.attestationExtension) {
    throw new HttpError(401, 'ATTESTATION_INVALID', 'Leaf certificate lacks Android Key Attestation extension.');
  }
  let record: ReturnType<typeof parseKeyDescription>;
  try {
    record = parseKeyDescription(leaf.attestationExtension);
  } catch {
    throw new HttpError(401, 'ATTESTATION_INVALID', 'Malformed Android Key Attestation extension.');
  }

  const expectedChalBytes = new TextEncoder().encode(options.expectedChallenge);
  if (!bytesEqual(record.challenge, expectedChalBytes)) {
    throw new HttpError(401, 'ATTESTATION_CHALLENGE_MISMATCH', 'Attestation challenge mismatch.');
  }

  const isHwLevel = (lvl: ServerAttestationResult['securityLevel']) =>
    lvl === 'TRUSTED_ENVIRONMENT' || lvl === 'STRONG_BOX';
  if (!isHwLevel(record.securityLevel) || !isHwLevel(record.keymasterSecurityLevel)) {
    throw new HttpError(401, 'ATTESTATION_SOFTWARE_ONLY', 'Software-only attestation is not accepted.');
  }

  if (record.deviceLocked !== true || (record.bootState !== 'VERIFIED' && record.bootState !== 'SELF_SIGNED')) {
    throw new HttpError(401, 'ATTESTATION_BOOT_COMPROMISED', 'Device bootloader unlocked or unverified OS boot.');
  }

  if (options.expectedPackageName) {
    if (!record.applicationPackages.includes(options.expectedPackageName)) {
      throw new HttpError(401, 'ATTESTATION_APP_MISMATCH', 'Attestation application package mismatch.');
    }
  }
  if (options.expectedSigningDigests && options.expectedSigningDigests.length > 0) {
    const allowed = new Set(options.expectedSigningDigests.map((d) => d.replace(/:/g, '').toLowerCase()));
    const matched = record.applicationSignatureDigests.some((d) => allowed.has(d.toLowerCase()));
    if (!matched) {
      throw new HttpError(401, 'ATTESTATION_SIGNING_MISMATCH', 'Attestation signing certificate digest mismatch.');
    }
  }

  return {
    securityLevel: record.securityLevel,
    deviceLocked: record.deviceLocked,
    bootState: record.bootState,
    applicationPackages: record.applicationPackages,
    applicationSignatureDigests: record.applicationSignatureDigests,
    rootPin,
    isRkp,
  };
}
