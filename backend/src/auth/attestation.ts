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

// Per-isolate cache and in-flight deduplication for Google's revocation list keyed by URL
const cachedRevocations = new Map<string, { serials: Set<string>; expiresAtMs: number }>();
const inFlightRevocations = new Map<string, Promise<Set<string>>>();

export function clearRevocationCacheForTesting(): void {
  cachedRevocations.clear();
  inFlightRevocations.clear();
}

function normalizeSerialHex(raw: string): string {
  return raw.trim().toLowerCase().replace(/^0+/, '') || '0';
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
  if (!deviceId.trim() || deviceId.length > 128 || /[\x00-\x1f\x7f]/.test(deviceId)) {
    throw new HttpError(400, 'VALIDATION_ERROR', 'Invalid deviceId for attestation challenge.');
  }
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Invalid challenge timestamp.');
  }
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
  if (challenge.length === 0 || challenge.length > 512) {
    throw new HttpError(401, 'ATTESTATION_CHALLENGE_INVALID', 'Malformed attestation challenge.');
  }
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) {
    throw new HttpError(500, 'SERVER_MISCONFIGURED', 'Invalid challenge verification timestamp.');
  }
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

function assertUniversal(tlv: Tlv, tagNumber: number, constructed: boolean, label: string): void {
  if (tlv.tagClass !== 0 || tlv.constructed !== constructed || tlv.tagNumber !== tagNumber) {
    throw new Error(`DER expected ${label}`);
  }
}

function children(der: Uint8Array, parent: Tlv): Tlv[] {
  if (!parent.constructed) {
    throw new Error('DER primitive element cannot contain children');
  }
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
  assertUniversal(tlv, 6, false, 'OBJECT IDENTIFIER');
  if (tlv.valueStart >= tlv.valueEnd) throw new Error('DER empty OID');
  const arcs: number[] = [];
  let acc = 0;
  let inArc = false;
  for (let i = tlv.valueStart; i < tlv.valueEnd; i++) {
    const b = der[i]!;
    if (!inArc && b === 0x80) throw new Error('DER non-minimal OID arc');
    acc = acc * 128 + (b & 0x7f);
    if (!Number.isSafeInteger(acc)) throw new Error('DER OID arc overflow');
    inArc = true;
    if ((b & 0x80) === 0) {
      arcs.push(acc);
      acc = 0;
      inArc = false;
    }
  }
  if (inArc || arcs.length === 0) throw new Error('DER truncated OID');
  const first = arcs[0]!;
  const parts = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
  for (let i = 1; i < arcs.length; i++) {
    parts.push(arcs[i]!);
  }
  return parts.join('.');
}

function readAsn1Int(der: Uint8Array, tlv: Tlv, expectedTag: 2 | 10 = 2, maxBytes = 7): number {
  assertUniversal(tlv, expectedTag, false, expectedTag === 2 ? 'INTEGER' : 'ENUMERATED');
  const len = tlv.valueEnd - tlv.valueStart;
  if (len < 1 || len > maxBytes) throw new Error('DER int length out of range');
  const first = der[tlv.valueStart]!;
  if (len > 1) {
    const second = der[tlv.valueStart + 1]!;
    if ((first === 0x00 && (second & 0x80) === 0) || (first === 0xff && (second & 0x80) !== 0)) {
      throw new Error('DER non-minimal INTEGER');
    }
  }
  let v = (first & 0x80) !== 0 ? -1n : 0n;
  for (let i = tlv.valueStart; i < tlv.valueEnd; i++) {
    v = (v << 8n) | BigInt(der[i]!);
  }
  const asNum = Number(v);
  if (!Number.isSafeInteger(asNum)) {
    throw new Error('DER int exceeds safe integer range');
  }
  return asNum;
}

function readSmallInt(der: Uint8Array, tlv: Tlv, expectedTag: 2 | 10 = 2): number {
  return readAsn1Int(der, tlv, expectedTag, 4);
}

function readDerBoolean(der: Uint8Array, tlv: Tlv): boolean {
  assertUniversal(tlv, 1, false, 'BOOLEAN');
  if (tlv.valueEnd - tlv.valueStart !== 1) {
    throw new Error('DER malformed BOOLEAN');
  }
  const b = der[tlv.valueStart]!;
  if (b !== 0x00 && b !== 0xff) {
    throw new Error('DER non-canonical BOOLEAN');
  }
  return b === 0xff;
}

function parseAsn1Time(der: Uint8Array, tlv: Tlv): Date {
  if (tlv.tagClass !== 0 || tlv.constructed || (tlv.tagNumber !== 23 && tlv.tagNumber !== 24)) {
    throw new Error('DER unexpected time tag');
  }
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
  } else {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    if (!/^\d{14}Z$/.test(str)) throw new Error('DER malformed GeneralizedTime');
    year = Number.parseInt(str.slice(0, 4), 10);
    month = Number.parseInt(str.slice(4, 6), 10);
    day = Number.parseInt(str.slice(6, 8), 10);
    hour = Number.parseInt(str.slice(8, 10), 10);
    minute = Number.parseInt(str.slice(10, 12), 10);
    second = Number.parseInt(str.slice(12, 14), 10);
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
  assertUniversal(root, 16, true, 'X509 SEQUENCE');
  if (root.next !== der.length) {
    throw new Error('Trailing bytes after X509 SEQUENCE');
  }
  const rootParts = children(der, root);
  if (rootParts.length !== 3) throw new Error('Malformed X509 top-level SEQUENCE');
  const [tbs, sigAlg, sigVal] = rootParts as [Tlv, Tlv, Tlv];
  assertUniversal(tbs, 16, true, 'TBSCertificate SEQUENCE');
  assertUniversal(sigAlg, 16, true, 'signatureAlgorithm SEQUENCE');
  assertUniversal(sigVal, 3, false, 'signatureValue BIT STRING');

  const tbsBytes = der.subarray(tbs.start, tbs.valueEnd);
  const sigAlgParts = children(der, sigAlg);
  if (sigAlgParts.length < 1 || sigAlgParts.length > 2) throw new Error('Malformed sigAlg');
  const sigAlgOid = decodeOid(der, sigAlgParts[0]!);
  // BIT STRING: first byte is unused-bits count (must be 0) followed by non-empty signature bytes
  if (sigVal.valueEnd <= sigVal.valueStart + 1 || der[sigVal.valueStart] !== 0) {
    throw new Error('Bad signature BIT STRING');
  }
  const signatureBytes = der.subarray(sigVal.valueStart + 1, sigVal.valueEnd);

  const tbsChildren = children(der, tbs);
  let idx = 0;
  let version = 0; // X.509 default is v1 (0)
  if (tbsChildren.length > 0 && tbsChildren[0]!.tagClass === 2 && tbsChildren[0]!.tagNumber === 0) {
    const verWrap = tbsChildren[0]!;
    if (!verWrap.constructed) throw new Error('Malformed X509 version wrapper');
    const verParts = children(der, verWrap);
    if (verParts.length !== 1) throw new Error('Malformed X509 version');
    version = readSmallInt(der, verParts[0]!, 2);
    if (version < 0 || version > 2) throw new Error('Unsupported X509 version');
    idx++;
  }
  if (idx + 6 > tbsChildren.length) throw new Error('Truncated TBSCertificate');
  const serialTlv = tbsChildren[idx++]!;
  assertUniversal(serialTlv, 2, false, 'serialNumber INTEGER');
  const serialLen = serialTlv.valueEnd - serialTlv.valueStart;
  if (serialLen < 1 || serialLen > 21) {
    throw new Error('Invalid X509 serialNumber length');
  }
  const serialBytes = der.subarray(serialTlv.valueStart, serialTlv.valueEnd);
  if ((serialBytes[0]! & 0x80) !== 0) {
    throw new Error('Negative X509 serialNumber');
  }
  if (serialLen > 1 && serialBytes[0] === 0 && (serialBytes[1]! & 0x80) === 0) {
    throw new Error('Non-minimal X509 serialNumber');
  }
  if (serialLen === 21 && serialBytes[0] !== 0) {
    throw new Error('X509 serialNumber exceeds 20 octets');
  }

  const tbsSigAlgTlv = tbsChildren[idx++]!;
  assertUniversal(tbsSigAlgTlv, 16, true, 'TBS signatureAlgorithm SEQUENCE');
  // RFC 5280 §4.1.1.2: outer signatureAlgorithm MUST match inner TBSCertificate.signature identically.
  if (
    !bytesEqual(
      der.subarray(sigAlg.start, sigAlg.valueEnd),
      der.subarray(tbsSigAlgTlv.start, tbsSigAlgTlv.valueEnd),
    )
  ) {
    throw new Error('X509 signatureAlgorithm mismatch');
  }

  const issuerTlv = tbsChildren[idx++]!;
  const validityTlv = tbsChildren[idx++]!;
  const subjectTlv = tbsChildren[idx++]!;
  const spkiTlv = tbsChildren[idx++]!;
  assertUniversal(issuerTlv, 16, true, 'issuer Name SEQUENCE');
  assertUniversal(validityTlv, 16, true, 'Validity SEQUENCE');
  assertUniversal(subjectTlv, 16, true, 'subject Name SEQUENCE');
  assertUniversal(spkiTlv, 16, true, 'SubjectPublicKeyInfo SEQUENCE');

  const issuerBytes = der.subarray(issuerTlv.start, issuerTlv.valueEnd);
  const subjectBytes = der.subarray(subjectTlv.start, subjectTlv.valueEnd);

  const serialHex = normalizeSerialHex(
    Array.from(serialBytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(''),
  );

  const valParts = children(der, validityTlv);
  if (valParts.length !== 2) throw new Error('Incomplete validity');
  const notBefore = parseAsn1Time(der, valParts[0]!);
  const notAfter = parseAsn1Time(der, valParts[1]!);
  if (notBefore > notAfter) {
    throw new Error('DER inverted validity window');
  }

  const spkiBytes = der.subarray(spkiTlv.start, spkiTlv.valueEnd);
  const spkiParts = children(der, spkiTlv);
  if (spkiParts.length !== 2) throw new Error('Malformed SPKI');
  assertUniversal(spkiParts[0]!, 16, true, 'SPKI algorithm SEQUENCE');
  assertUniversal(spkiParts[1]!, 3, false, 'SPKI subjectPublicKey BIT STRING');
  if (spkiParts[1]!.valueEnd <= spkiParts[1]!.valueStart + 1 || der[spkiParts[1]!.valueStart] !== 0) {
    throw new Error('Malformed SPKI BIT STRING');
  }
  const spkiAlgParts = children(der, spkiParts[0]!);
  if (spkiAlgParts.length < 1 || spkiAlgParts.length > 2) throw new Error('Malformed SPKI alg');
  const spkiAlgOid = decodeOid(der, spkiAlgParts[0]!);
  const spkiCurveOid =
    spkiAlgParts.length > 1 &&
    spkiAlgParts[1]!.tagClass === 0 &&
    !spkiAlgParts[1]!.constructed &&
    spkiAlgParts[1]!.tagNumber === 6
      ? decodeOid(der, spkiAlgParts[1]!)
      : undefined;

  let isCa = false;
  let pathLenConstraint: number | undefined;
  let keyCertSignAllowed = true;
  let attestationExtension: Uint8Array | undefined;
  const seenExtensionOids = new Set<string>();
  let seenIssuerUniqueId = false;
  let seenSubjectUniqueId = false;
  let seenExtensionsBlock = false;

  for (let i = idx; i < tbsChildren.length; i++) {
    const extWrap = tbsChildren[i]!;
    if (extWrap.tagClass === 2 && extWrap.tagNumber === 1 && !extWrap.constructed) {
      if (version < 1 || seenIssuerUniqueId || seenSubjectUniqueId || seenExtensionsBlock) {
        throw new Error('Invalid X509 issuerUniqueID');
      }
      seenIssuerUniqueId = true;
      continue;
    }
    if (extWrap.tagClass === 2 && extWrap.tagNumber === 2 && !extWrap.constructed) {
      if (version < 1 || seenSubjectUniqueId || seenExtensionsBlock) {
        throw new Error('Invalid X509 subjectUniqueID');
      }
      seenSubjectUniqueId = true;
      continue;
    }
    if (extWrap.tagClass === 2 && extWrap.tagNumber === 3 && extWrap.constructed) {
      if (version !== 2 || seenExtensionsBlock) {
        throw new Error('Invalid or duplicate X509 extensions block');
      }
      seenExtensionsBlock = true;
      const extSeq = readTlv(der, extWrap.valueStart, extWrap.valueEnd);
      assertUniversal(extSeq, 16, true, 'X509 extensions SEQUENCE');
      if (extSeq.next !== extWrap.valueEnd) {
        throw new Error('Malformed X509 extensions SEQUENCE');
      }
      for (const ext of children(der, extSeq)) {
        assertUniversal(ext, 16, true, 'X509 extension SEQUENCE');
        const parts = children(der, ext);
        if (parts.length < 2 || parts.length > 3) throw new Error('Malformed X509 extension');
        if (parts.length === 3) {
          readDerBoolean(der, parts[1]!);
        }
        const oid = decodeOid(der, parts[0]!);
        if (seenExtensionOids.has(oid)) {
          throw new Error('Duplicate X509 extension OID');
        }
        seenExtensionOids.add(oid);
        const valTlv = parts[parts.length - 1]!; // OCTET STRING
        assertUniversal(valTlv, 4, false, 'X509 extension OCTET STRING');
        if (oid === BASIC_CONSTRAINTS_OID) {
          const bcSeq = readTlv(der, valTlv.valueStart, valTlv.valueEnd);
          assertUniversal(bcSeq, 16, true, 'BasicConstraints SEQUENCE');
          if (bcSeq.next !== valTlv.valueEnd) {
            throw new Error('Malformed BasicConstraints SEQUENCE');
          }
          const bcParts = children(der, bcSeq);
          if (bcParts.length > 2) {
            throw new Error('Too many BasicConstraints fields');
          }
          if (bcParts.length > 0) {
            isCa = readDerBoolean(der, bcParts[0]!);
            if (bcParts.length === 2) {
              if (!isCa) {
                throw new Error('BasicConstraints pathLenConstraint requires cA=TRUE');
              }
              const pathLen = readSmallInt(der, bcParts[1]!, 2);
              if (pathLen < 0) throw new Error('Negative BasicConstraints pathLenConstraint');
              pathLenConstraint = pathLen;
            }
          }
        } else if (oid === KEY_USAGE_OID) {
          const kuBits = readTlv(der, valTlv.valueStart, valTlv.valueEnd);
          assertUniversal(kuBits, 3, false, 'KeyUsage BIT STRING');
          const kuLen = kuBits.valueEnd - kuBits.valueStart;
          if (kuBits.next !== valTlv.valueEnd || kuLen < 1) {
            throw new Error('Malformed KeyUsage BIT STRING');
          }
          const unusedBits = der[kuBits.valueStart]!;
          if (unusedBits > 7 || (kuLen === 1 && unusedBits !== 0)) {
            throw new Error('Malformed KeyUsage unused bits');
          }
          if (kuLen >= 2 && unusedBits > 0) {
            const lastOctet = der[kuBits.valueEnd - 1]!;
            if ((lastOctet & ((1 << unusedBits) - 1)) !== 0) {
              throw new Error('Non-zero unused bits in KeyUsage BIT STRING');
            }
          }
          // Bit 5 (0-indexed MSB) is keyCertSign => byte 1, bit mask 0x04.
          if (kuLen < 2) {
            keyCertSignAllowed = false;
          } else {
            const firstOctet = der[kuBits.valueStart + 1]!;
            const bit5Present = kuLen > 2 || unusedBits <= 2;
            keyCertSignAllowed = bit5Present && (firstOctet & 0x04) !== 0;
          }
        } else if (oid === KEY_ATTESTATION_OID) {
          attestationExtension = der.subarray(valTlv.valueStart, valTlv.valueEnd);
        }
      }
      continue;
    }
    throw new Error('Unexpected trailing field in TBSCertificate');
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
  assertUniversal(seq, 16, true, 'ECDSA DER SEQUENCE');
  if (seq.next !== der.length) {
    throw new Error('Trailing bytes in ECDSA DER');
  }
  const parts = children(der, seq);
  if (parts.length !== 2) throw new Error('Bad ECDSA DER');
  const out = new Uint8Array(componentSize * 2);
  for (let i = 0; i < 2; i++) {
    const p = parts[i]!;
    assertUniversal(p, 2, false, 'ECDSA INTEGER');
    const rawLen = p.valueEnd - p.valueStart;
    if (rawLen < 1 || (der[p.valueStart]! & 0x80) !== 0) {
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

function assertRsaSpkiMin2048Bits(spkiBytes: Uint8Array): void {
  const spkiSeq = readTlv(spkiBytes, 0);
  assertUniversal(spkiSeq, 16, true, 'RSA SPKI SEQUENCE');
  const spkiParts = children(spkiBytes, spkiSeq);
  if (spkiParts.length !== 2) throw new Error('Malformed RSA SPKI');
  const bitStr = spkiParts[1]!;
  assertUniversal(bitStr, 3, false, 'RSA SPKI BIT STRING');
  if (bitStr.valueEnd <= bitStr.valueStart + 1 || spkiBytes[bitStr.valueStart] !== 0) {
    throw new Error('Malformed RSA SPKI BIT STRING');
  }
  const rsaPub = readTlv(spkiBytes, bitStr.valueStart + 1, bitStr.valueEnd);
  assertUniversal(rsaPub, 16, true, 'RSAPublicKey SEQUENCE');
  if (rsaPub.next !== bitStr.valueEnd) throw new Error('Trailing bytes in RSAPublicKey');
  const rsaParts = children(spkiBytes, rsaPub);
  if (rsaParts.length !== 2) throw new Error('Malformed RSAPublicKey');
  const modTlv = rsaParts[0]!;
  const expTlv = rsaParts[1]!;
  assertUniversal(modTlv, 2, false, 'RSA modulus INTEGER');
  assertUniversal(expTlv, 2, false, 'RSA exponent INTEGER');
  const modBytes = spkiBytes.subarray(modTlv.valueStart, modTlv.valueEnd);
  if (modBytes.length === 0 || (modBytes[0]! & 0x80) !== 0) throw new Error('Invalid RSA modulus');
  const modStart = modBytes[0] === 0 ? 1 : 0;
  const unsignedModLen = modBytes.length - modStart;
  if (unsignedModLen < 256 || (modBytes[modStart] ?? 0) === 0) {
    throw new Error('RSA key modulus smaller than 2048 bits');
  }
  const expVal = readSmallInt(spkiBytes, expTlv, 2);
  if (expVal < 3 || (expVal & 1) === 0) {
    throw new Error('Invalid RSA public exponent');
  }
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
      assertRsaSpkiMin2048Bits(issuer.spkiBytes);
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
  keyOrigin?: number;
  activeDateTime?: number;
  originationExpireDateTime?: number;
  usageExpireDateTime?: number;
} {
  const desc = readTlv(extBytes, 0);
  assertUniversal(desc, 16, true, 'KeyDescription SEQUENCE');
  if (desc.next !== extBytes.length) {
    throw new Error('Trailing bytes in KeyDescription');
  }
  const fields = children(extBytes, desc);
  if (fields.length !== 8) throw new Error('Invalid KeyDescription field count');

  // attestationVersion (INTEGER), attestationSecurityLevel (ENUMERATED),
  // keymasterVersion (INTEGER), keymasterSecurityLevel (ENUMERATED)
  readSmallInt(extBytes, fields[0]!, 2);
  const securityLevel = decodeSecurityLevel(readSmallInt(extBytes, fields[1]!, 10));
  readSmallInt(extBytes, fields[2]!, 2);
  const keymasterSecurityLevel = decodeSecurityLevel(readSmallInt(extBytes, fields[3]!, 10));

  assertUniversal(fields[4]!, 4, false, 'attestationChallenge OCTET STRING');
  assertUniversal(fields[5]!, 4, false, 'uniqueId OCTET STRING');
  assertUniversal(fields[6]!, 16, true, 'softwareEnforced SEQUENCE');
  assertUniversal(fields[7]!, 16, true, 'hardwareEnforced SEQUENCE');
  const challenge = extBytes.subarray(fields[4]!.valueStart, fields[4]!.valueEnd);

  const readExplicitTagInt = (tagTlv: Tlv): number => {
    if (!tagTlv.constructed) throw new Error('AuthorizationList tag must be constructed EXPLICIT');
    const inner = readTlv(extBytes, tagTlv.valueStart, tagTlv.valueEnd);
    if (inner.next !== tagTlv.valueEnd) throw new Error('Trailing bytes in AuthorizationList tag');
    return readAsn1Int(extBytes, inner, 2);
  };

  let activeDateTime: number | undefined;
  let originationExpireDateTime: number | undefined;
  let usageExpireDateTime: number | undefined;

  const updateLifetimeBounds = (tagNumber: number, val: number): void => {
    if (tagNumber === 400) {
      activeDateTime = activeDateTime === undefined ? val : Math.max(activeDateTime, val);
    } else if (tagNumber === 401) {
      originationExpireDateTime =
        originationExpireDateTime === undefined ? val : Math.min(originationExpireDateTime, val);
    } else if (tagNumber === 402) {
      usageExpireDateTime =
        usageExpireDateTime === undefined ? val : Math.min(usageExpireDateTime, val);
    }
  };

  // softwareEnforced AuthorizationList
  const applicationPackages: string[] = [];
  const applicationSignatureDigests: string[] = [];
  const seenSwTags = new Set<number>();
  for (const sw of children(extBytes, fields[6]!)) {
    if (sw.tagClass !== 2) throw new Error('Non-context tag in softwareEnforced');
    if (seenSwTags.has(sw.tagNumber)) throw new Error('Duplicate tag in softwareEnforced');
    seenSwTags.add(sw.tagNumber);

    if (sw.tagNumber === 702) {
      // Hardware-backed keys must enforce origin in hardwareEnforced, never softwareEnforced.
      throw new Error('Key origin must not be softwareEnforced');
    } else if (sw.tagNumber === 400 || sw.tagNumber === 401 || sw.tagNumber === 402) {
      updateLifetimeBounds(sw.tagNumber, readExplicitTagInt(sw));
    } else if (sw.tagNumber === 709) {
      if (!sw.constructed) throw new Error('Tag 709 must be constructed');
      const octets = readTlv(extBytes, sw.valueStart, sw.valueEnd);
      assertUniversal(octets, 4, false, 'Tag 709 OCTET STRING');
      if (octets.next !== sw.valueEnd) {
        throw new Error('Malformed Tag 709 attestationApplicationId OCTET STRING');
      }
      const seq = readTlv(extBytes, octets.valueStart, octets.valueEnd);
      assertUniversal(seq, 16, true, 'Tag 709 SEQUENCE');
      if (seq.next !== octets.valueEnd) {
        throw new Error('Malformed Tag 709 attestationApplicationId SEQUENCE');
      }
      const parts = children(extBytes, seq);
      if (parts.length !== 2) {
        throw new Error('Malformed Tag 709 attestationApplicationId parts');
      }
      assertUniversal(parts[0]!, 17, true, 'Tag 709 packageInfos SET');
      assertUniversal(parts[1]!, 17, true, 'Tag 709 signatureDigests SET');
      for (const pkgInfo of children(extBytes, parts[0]!)) {
        assertUniversal(pkgInfo, 16, true, 'AttestationPackageInfo SEQUENCE');
        const pkgFields = children(extBytes, pkgInfo);
        if (pkgFields.length !== 2) throw new Error('Malformed AttestationPackageInfo');
        assertUniversal(pkgFields[0]!, 4, false, 'packageName OCTET STRING');
        readAsn1Int(extBytes, pkgFields[1]!, 2);
        const pkgName = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(
          extBytes.subarray(pkgFields[0]!.valueStart, pkgFields[0]!.valueEnd),
        );
        if (pkgName.length === 0) throw new Error('Empty packageName in Tag 709');
        applicationPackages.push(pkgName);
      }
      for (const sig of children(extBytes, parts[1]!)) {
        assertUniversal(sig, 4, false, 'signatureDigest OCTET STRING');
        const digestBytes = extBytes.subarray(sig.valueStart, sig.valueEnd);
        if (digestBytes.byteLength !== 32) {
          throw new Error('Tag 709 signatureDigest must be 32-byte SHA-256');
        }
        const hex = Array.from(digestBytes)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        applicationSignatureDigests.push(hex);
      }
    }
  }

  // hardwareEnforced AuthorizationList
  let deviceLocked: boolean | null = null;
  let bootState: ServerAttestationResult['bootState'] = 'UNKNOWN';
  let keyOrigin: number | undefined;
  const seenHwTags = new Set<number>();
  for (const hw of children(extBytes, fields[7]!)) {
    if (hw.tagClass !== 2) throw new Error('Non-context tag in hardwareEnforced');
    if (seenHwTags.has(hw.tagNumber)) throw new Error('Duplicate tag in hardwareEnforced');
    seenHwTags.add(hw.tagNumber);

    if (hw.tagNumber === 702) {
      keyOrigin = readExplicitTagInt(hw);
    } else if (hw.tagNumber === 400 || hw.tagNumber === 401 || hw.tagNumber === 402) {
      updateLifetimeBounds(hw.tagNumber, readExplicitTagInt(hw));
    } else if (hw.tagNumber === 704) {
      if (!hw.constructed) throw new Error('Tag 704 RootOfTrust must be constructed');
      const rotSeq = readTlv(extBytes, hw.valueStart, hw.valueEnd);
      assertUniversal(rotSeq, 16, true, 'RootOfTrust SEQUENCE');
      if (rotSeq.next !== hw.valueEnd) {
        throw new Error('Malformed RootOfTrust SEQUENCE');
      }
      const parts = children(extBytes, rotSeq);
      if (parts.length !== 3 && parts.length !== 4) {
        throw new Error('Malformed RootOfTrust field count');
      }
      assertUniversal(parts[0]!, 4, false, 'RootOfTrust verifiedBootKey OCTET STRING');
      deviceLocked = readDerBoolean(extBytes, parts[1]!);
      const b = readSmallInt(extBytes, parts[2]!, 10);
      if (parts.length === 4) {
        assertUniversal(parts[3]!, 4, false, 'RootOfTrust verifiedBootHash OCTET STRING');
      }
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

  return {
    securityLevel,
    keymasterSecurityLevel,
    challenge,
    deviceLocked,
    bootState,
    applicationPackages,
    applicationSignatureDigests,
    keyOrigin,
    activeDateTime,
    originationExpireDateTime,
    usageExpireDateTime,
  };
}

const REVOCATION_FETCH_TIMEOUT_MS = 10_000;
const MAX_REVOCATION_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB
const MAX_CERT_BASE64_LENGTH = 16_384;

async function fetchRevokedSerialsUncached(fetcher: typeof fetch, url: string): Promise<Set<string>> {
  const now = Date.now();
  let res: Response;
  try {
    const fetchInit: RequestInit = {
      headers: { accept: 'application/json' },
      redirect: 'error',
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
      const rawStatus = (entry as Record<string, unknown>).status;
      status = typeof rawStatus === 'string' ? rawStatus.trim().toUpperCase() : rawStatus;
    }
    if (status === undefined || status === 'REVOKED' || status === 'SUSPENDED') {
      serials.add(normalizeSerialHex(k));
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
  const inFlight = inFlightRevocations.get(url);
  if (inFlight) {
    return inFlight;
  }
  const pending = fetchRevokedSerialsUncached(fetcher, url).finally(() => {
    if (inFlightRevocations.get(url) === pending) {
      inFlightRevocations.delete(url);
    }
  });
  if (!inFlightRevocations.has(url) && inFlightRevocations.size >= MAX_REVOCATION_CACHE_ENTRIES) {
    const oldest = inFlightRevocations.keys().next();
    if (!oldest.done) {
      inFlightRevocations.delete(oldest.value);
    }
  }
  inFlightRevocations.set(url, pending);
  return pending;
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
    certs = options.chainBase64.map((b64) => {
      if (typeof b64 !== 'string' || b64.length === 0 || b64.length > MAX_CERT_BASE64_LENGTH) {
        throw new Error('Invalid certificate base64 length');
      }
      return parseX509Certificate(fromBase64(b64));
    });
  } catch {
    throw new HttpError(401, 'ATTESTATION_INVALID', 'Malformed X.509 certificate in attestation chain.');
  }

  const leaf = certs[0]!;
  const root = certs[certs.length - 1]!;
  const trustedRoots = options.trustedRoots ?? GOOGLE_ATTESTATION_ROOTS;
  const rkpRoots = options.rkpRoots ?? GOOGLE_RKP_ROOTS;

  if (leaf.isCa) {
    throw new HttpError(401, 'ATTESTATION_INVALID', 'Attestation leaf certificate must not be a CA.');
  }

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

  // Revocation check (fail-closed: default to global fetch when no override is supplied)
  const revokedSet =
    options.revokedSerialsOverride !== undefined
      ? new Set(Array.from(options.revokedSerialsOverride, (s) => normalizeSerialHex(s)))
      : await fetchRevokedSerials(
          options.fetcher ?? fetch,
          options.revocationUrl ?? DEFAULT_REVOCATION_URL,
        );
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

  // Reject keys imported or derived outside secure hardware when Tag 702 (origin) is present.
  if (record.keyOrigin !== undefined && record.keyOrigin !== 0) {
    throw new HttpError(
      401,
      'ATTESTATION_KEY_NOT_GENERATED',
      'Attested key must be generated inside secure hardware (KM_ORIGIN_GENERATED).',
    );
  }

  const nowMs = now.getTime();
  if (
    (record.activeDateTime !== undefined && nowMs < record.activeDateTime) ||
    (record.originationExpireDateTime !== undefined && nowMs > record.originationExpireDateTime) ||
    (record.usageExpireDateTime !== undefined && nowMs > record.usageExpireDateTime)
  ) {
    throw new HttpError(
      401,
      'ATTESTATION_EXPIRED',
      'Attested key is outside its authorized active/expiration window.',
    );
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
