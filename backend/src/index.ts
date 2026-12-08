import { Env, HttpError, jsonResponse } from './env.js';
import { handleHealth } from './routes/health.js';
import {
  handleAuthChallenge,
  handleGoogleAuth,
  handleLogout,
  handleRefreshAuth,
} from './routes/auth.js';
import { handleSync } from './routes/sync.js';

const CORS_BASE_HEADERS: Record<string, string> = {
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-allow-headers':
    'authorization, content-type, dpop, x-daytool-timestamp, x-daytool-nonce, x-daytool-client-integrity',
  'access-control-max-age': '86400',
};

const SECURITY_HEADERS: Record<string, string> = {
  'strict-transport-security': 'max-age=63072000; includeSubDomains; preload',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
};

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

function sanitizeErrorForLog(err: unknown): { name: string; message: string } {
  if (err instanceof Error) {
    return {
      name: err.name.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 64),
      message: err.message.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 256),
    };
  }
  return { name: 'NonError', message: String(err).replace(/[\x00-\x1f\x7f]/g, '').slice(0, 256) };
}

function appendVaryHeader(headers: Headers, token: string): void {
  const existing = headers.get('vary');
  if (!existing) {
    headers.set('vary', token);
    return;
  }
  const tokens = existing
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (!tokens.some((t) => t.toLowerCase() === token.toLowerCase())) {
    tokens.push(token);
  }
  headers.set('vary', tokens.join(', '));
}

function parseAllowedOrigins(raw: string | undefined): Set<string> {
  if (!raw) return new Set();
  const allowed = new Set<string>();
  for (const entry of raw.split(',')) {
    const trimmed = entry.trim();
    if (!trimmed || trimmed === '*') continue;
    try {
      const parsed = new URL(trimmed);
      const schemeOk =
        parsed.protocol === 'https:' ||
        (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase()));
      if (schemeOk && parsed.origin === trimmed) {
        allowed.add(parsed.origin);
      }
    } catch {
      // Ignore malformed origin entries.
    }
  }
  return allowed;
}

function withSecurityAndCors(response: Response, request: Request, env: Env): Response {
  const headers = new Headers(response.headers);
  const origin = request.headers.get('origin');
  const allowedOrigins = parseAllowedOrigins(env.ALLOWED_ORIGINS);
  if (allowedOrigins.size > 0) {
    appendVaryHeader(headers, 'Origin');
  }
  if (origin && allowedOrigins.has(origin)) {
    headers.set('access-control-allow-origin', origin);
    for (const [k, v] of Object.entries(CORS_BASE_HEADERS)) {
      headers.set(k, v);
    }
  }
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function parseIpv4(raw: string): [number, number, number, number] | null {
  const parts = raw.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const val = Number.parseInt(part, 10);
    if (val > 255) return null;
    octets.push(val);
  }
  return octets as [number, number, number, number];
}

function parseIpv6Hextets(part: string, allowTrailingIpv4: boolean): number[] | null {
  if (part === '') return [];
  const segs = part.split(':');
  const out: number[] = [];
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i]!;
    if (i === segs.length - 1 && allowTrailingIpv4 && seg.includes('.')) {
      const v4 = parseIpv4(seg);
      if (!v4) return null;
      out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      continue;
    }
    if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) return null;
    out.push(Number.parseInt(seg, 16));
  }
  return out;
}

/**
 * Validates and canonicalizes a client IP for rate-limit bucketing:
 * - IPv4 -> canonical dotted-quad
 * - IPv4-mapped IPv6 (::ffff:a.b.c.d) -> canonical IPv4 (shares bucket with IPv4)
 * - IPv6 -> canonical /64 network prefix (blocks interface-ID rotation & casing bypasses)
 */
function normalizeClientIpForRateLimit(ip: string): string | null {
  if (ip.length === 0 || ip.length > 45 || /[\s\x00-\x1f\x7f]/.test(ip)) {
    return null;
  }
  const v4 = parseIpv4(ip);
  if (v4) {
    return `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}`;
  }
  if (!ip.includes(':') || !/^[0-9a-fA-F:.]+$/.test(ip)) {
    return null;
  }
  if ((ip.startsWith(':') && !ip.startsWith('::')) || (ip.endsWith(':') && !ip.endsWith('::'))) {
    return null;
  }
  const halves = ip.split('::');
  if (halves.length > 2) return null;
  let groups: number[];
  if (halves.length === 1) {
    const parsed = parseIpv6Hextets(halves[0]!, true);
    if (!parsed || parsed.length !== 8) return null;
    groups = parsed;
  } else {
    const left = parseIpv6Hextets(halves[0]!, false);
    const right = parseIpv6Hextets(halves[1]!, true);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  }
  // IPv4-mapped IPv6 (::ffff:0:0/96) shares bucket with its IPv4 address
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const hi = groups[6]!;
    const lo = groups[7]!;
    return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
  }
  // Bucket IPv6 by canonical /64 prefix to prevent residential /64 interface-ID rotation
  return `${groups[0]!.toString(16)}:${groups[1]!.toString(16)}:${groups[2]!.toString(16)}:${groups[3]!.toString(16)}::/64`;
}

/**
 * Secua Z2 / TEPPEKI L20: per-IP rate limiting on auth and sync endpoints.
 * Fails closed (503) when the limiter throws so an error cannot silently bypass
 * brute-force or abuse protection. Cloudflare sets CF-Connecting-IP in production.
 */
async function enforceRateLimit(
  request: Request,
  limiter: RateLimit | undefined,
  route: string,
  errorMessage: string,
): Promise<void> {
  const rawIp = request.headers.get('cf-connecting-ip');
  if (rawIp === null) return;
  const normalizedIp = normalizeClientIpForRateLimit(rawIp.trim());
  if (!normalizedIp) {
    throw new HttpError(400, 'INVALID_CLIENT_IP', 'Malformed client IP header.');
  }
  if (!limiter) return;
  let allowed: boolean;
  try {
    allowed = (await limiter.limit({ key: `${route}:${normalizedIp}` })).success;
  } catch (err) {
    console.error('Rate limiter unavailable (fail-close):', sanitizeErrorForLog(err));
    throw new HttpError(
      503,
      'RATE_LIMITER_UNAVAILABLE',
      'Rate limiter is temporarily unavailable. Please retry shortly.',
      { 'retry-after': '30' },
    );
  }
  if (!allowed) {
    throw new HttpError(429, 'RATE_LIMITED', errorMessage, { 'retry-after': '60' });
  }
}

export async function routeRequest(
  request: Request,
  env: Env,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return withSecurityAndCors(new Response(null, { status: 204 }), request, env);
  }

  try {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      throw new HttpError(400, 'INVALID_URL', 'Malformed request URL.');
    }
    const path = url.pathname;

    if (request.method === 'GET' && path === '/v1/health') {
      return withSecurityAndCors(handleHealth(), request, env);
    }
    if (request.method === 'POST' && path === '/v1/auth/challenge') {
      await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        'challenge',
        'Too many challenge requests. Please wait a minute and try again.',
      );
      return withSecurityAndCors(await handleAuthChallenge(request, env), request, env);
    }
    if (request.method === 'POST' && path === '/v1/auth/google') {
      await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        'google',
        'Too many sign-in attempts. Please wait a minute and try again.',
      );
      return withSecurityAndCors(await handleGoogleAuth(request, env, fetcher), request, env);
    }
    if (request.method === 'POST' && path === '/v1/auth/refresh') {
      await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        'refresh',
        'Too many sign-in attempts. Please wait a minute and try again.',
      );
      return withSecurityAndCors(await handleRefreshAuth(request, env), request, env);
    }
    if (request.method === 'POST' && path === '/v1/auth/logout') {
      await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        'logout',
        'Too many sign-in attempts. Please wait a minute and try again.',
      );
      return withSecurityAndCors(await handleLogout(request, env), request, env);
    }
    if (request.method === 'POST' && path === '/v1/sync') {
      await enforceRateLimit(
        request,
        env.SYNC_RATE_LIMITER,
        'sync',
        'Too many sync requests. Please wait a minute and try again.',
      );
      return withSecurityAndCors(await handleSync(request, env), request, env);
    }

    const safeMethod = request.method.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 16);
    const safePath = path.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 128);
    throw new HttpError(404, 'NOT_FOUND', `Route ${safeMethod} ${safePath} not found.`);
  } catch (err) {
    if (err instanceof HttpError) {
      return withSecurityAndCors(
        jsonResponse(
          {
            error: {
              code: err.code,
              message: err.message,
            },
          },
          err.status,
          err.headers,
        ),
        request,
        env,
      );
    }

    console.error('Unhandled error in DAYTOOL Workers:', sanitizeErrorForLog(err));
    return withSecurityAndCors(
      jsonResponse(
        {
          error: {
            code: 'INTERNAL_ERROR',
            message: 'An unexpected server error occurred.',
          },
        },
        500,
      ),
      request,
      env,
    );
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return routeRequest(request, env);
  },
};
