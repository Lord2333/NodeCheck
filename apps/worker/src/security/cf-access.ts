import { assertSafePublicUrl, safeFetchWithRedirects } from './ssrf';

export type CfAccessMode = 'off' | 'dual_layer' | 'sso_bypass';

export interface CfAccessConfig {
  mode: CfAccessMode;
  teamDomain: string | null | undefined;
  aud: string | null | undefined;
  allowedEmails?: readonly string[];
}

export interface CfAccessJwtVerificationResult {
  valid: boolean;
  email?: string;
  subject?: string;
  error?: string;
  forbidden?: boolean;
}

export interface CfAccessJwk {
  kid?: string;
  kty?: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
}

export interface CfAccessJwksDocument {
  keys: CfAccessJwk[];
}

export type CfAccessJwksFetcher = (
  jwksUrl: string,
  options?: { forceRefresh?: boolean },
) => Promise<CfAccessJwksDocument>;

export interface VerifyCfAccessJwtOptions {
  nowSec?: number;
  clockSkewSec?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  minRefreshCooldownMs?: number;
}

export const CF_ACCESS_JWKS_TTL_MS = 5 * 60_000;
export const CF_ACCESS_JWKS_REFRESH_COOLDOWN_MS = 30_000;
export const CF_ACCESS_DEFAULT_CLOCK_SKEW_SEC = 60;
const CF_ACCESS_JWKS_TIMEOUT_MS = 5_000;
const CF_ACCESS_JWKS_MAX_BYTES = 131_072;
const CF_ACCESS_MAX_JWT_LEN = 16_384;
const CF_ACCESS_MAX_CANDIDATE_KEYS = 10;
const CF_ACCESS_MAX_CACHE_ENTRIES = 32;

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const IPV4_LITERAL_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

interface JwksCacheEntry {
  keys: CfAccessJwk[];
  fetchedAtMs: number;
  lastForcedRefreshMs: number | null;
  importedKeys: Map<string, CryptoKey>;
}

const defaultJwksCache = new Map<string, JwksCacheEntry>();
const fetcherJwksCaches = new WeakMap<CfAccessJwksFetcher, Map<string, JwksCacheEntry>>();
const fetchImplJwksCaches = new WeakMap<typeof fetch, Map<string, JwksCacheEntry>>();

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });

export function clearCfAccessJwksCache(): void {
  defaultJwksCache.clear();
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Strictly normalizes and validates a Cloudflare Access team domain into a public HTTPS hostname,
 * rejecting schemes other than https, paths, ports, userinfo, queries, fragments, IP literals,
 * and private/loopback/internal hostnames via `assertSafePublicUrl`.
 */
export function normalizeCfAccessTeamDomain(rawDomain: string | null | undefined): string | null {
  if (typeof rawDomain !== 'string') {
    return null;
  }
  const trimmed = rawDomain.trim();
  if (!trimmed || trimmed.length > 255) {
    return null;
  }

  let candidateHost: string;
  if (trimmed.includes('://')) {
    if (!/^https:\/\//i.test(trimmed)) {
      return null;
    }
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return null;
    }
    if (
      parsed.protocol !== 'https:' ||
      parsed.username ||
      parsed.password ||
      parsed.port ||
      parsed.search ||
      parsed.hash ||
      (parsed.pathname !== '' && parsed.pathname !== '/')
    ) {
      return null;
    }
    candidateHost = parsed.hostname.toLowerCase();
  } else {
    if (/[\s/?#@:\\]/.test(trimmed)) {
      return null;
    }
    candidateHost = trimmed.toLowerCase();
  }

  if (!HOSTNAME_RE.test(candidateHost) || IPV4_LITERAL_RE.test(candidateHost)) {
    return null;
  }

  const jwksUrl = `https://${candidateHost}/cdn-cgi/access/certs`;
  try {
    const safe = assertSafePublicUrl(jwksUrl);
    if (safe.protocol !== 'https:' || safe.hostname.toLowerCase() !== candidateHost) {
      return null;
    }
  } catch {
    return null;
  }

  return candidateHost;
}

function parseCookieValue(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) {
    return null;
  }
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) {
      continue;
    }
    const key = part.slice(0, eqIdx).trim();
    if (key === name) {
      const val = part.slice(eqIdx + 1).trim();
      return val.length > 0 ? val : null;
    }
  }
  return null;
}

/**
 * Extracts a Cloudflare Access JWT strictly from `Cf-Access-Jwt-Assertion` or the
 * `CF_Authorization` cookie. NEVER reads spoofable headers such as
 * `Cf-Access-Authenticated-User-Email`.
 */
export function extractCfAccessJwt(request: Request): string | null {
  const assertion = request.headers.get('Cf-Access-Jwt-Assertion')?.trim();
  if (assertion && assertion.length > 0) {
    return assertion;
  }
  return parseCookieValue(request.headers.get('Cookie'), 'CF_Authorization');
}

function decodeBase64UrlToBytes(segment: string): Uint8Array | null {
  if (!segment || !BASE64URL_RE.test(segment) || segment.length % 4 === 1) {
    return null;
  }
  const paddedLen = segment.length + ((4 - (segment.length % 4)) % 4);
  const base64 = segment.replace(/-/g, '+').replace(/_/g, '/').padEnd(paddedLen, '=');
  try {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  const bytes = decodeBase64UrlToBytes(segment);
  if (!bytes) {
    return null;
  }
  try {
    const text = textDecoder.decode(bytes);
    const parsed: unknown = JSON.parse(text);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function getCacheForCall(
  jwksFetcher: CfAccessJwksFetcher | undefined,
  fetchImpl: typeof fetch | undefined,
): Map<string, JwksCacheEntry> {
  if (jwksFetcher) {
    let cache = fetcherJwksCaches.get(jwksFetcher);
    if (!cache) {
      cache = new Map<string, JwksCacheEntry>();
      fetcherJwksCaches.set(jwksFetcher, cache);
    }
    return cache;
  }
  if (fetchImpl) {
    let cache = fetchImplJwksCaches.get(fetchImpl);
    if (!cache) {
      cache = new Map<string, JwksCacheEntry>();
      fetchImplJwksCaches.set(fetchImpl, cache);
    }
    return cache;
  }
  return defaultJwksCache;
}

async function fetchJwksDocument(
  jwksUrl: string,
  forceRefresh: boolean,
  jwksFetcher?: CfAccessJwksFetcher,
  options?: VerifyCfAccessJwtOptions,
): Promise<CfAccessJwk[]> {
  if (jwksFetcher) {
    const doc = await jwksFetcher(jwksUrl, { forceRefresh });
    if (!doc || !Array.isArray(doc.keys)) {
      throw new Error('JWKS response missing keys array');
    }
    return doc.keys.filter((k): k is CfAccessJwk => isPlainObject(k));
  }

  const timeoutMs =
    typeof options?.timeoutMs === 'number' &&
    Number.isFinite(options.timeoutMs) &&
    options.timeoutMs > 0
      ? Math.min(10_000, Math.trunc(options.timeoutMs))
      : CF_ACCESS_JWKS_TIMEOUT_MS;

  const { response, bodyText } = await safeFetchWithRedirects(jwksUrl, {
    maxBytes: CF_ACCESS_JWKS_MAX_BYTES,
    timeoutMs,
    maxRedirects: 0,
    fetchImpl: options?.fetchImpl,
    init: {
      method: 'GET',
      headers: { Accept: 'application/json' },
    },
  });

  if (!response.ok) {
    throw new Error(`Failed to fetch Cloudflare Access JWKS (HTTP ${response.status})`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new Error('Cloudflare Access JWKS response is not valid JSON');
  }

  if (!isPlainObject(parsed) || !Array.isArray(parsed.keys)) {
    throw new Error('Cloudflare Access JWKS response missing keys array');
  }

  return parsed.keys.filter((k): k is CfAccessJwk => isPlainObject(k));
}

function isUsableRs256Jwk(jwk: unknown): jwk is CfAccessJwk {
  if (!isPlainObject(jwk)) {
    return false;
  }
  if (jwk.kty !== 'RSA') {
    return false;
  }
  if (typeof jwk.n !== 'string' || jwk.n.length === 0 || typeof jwk.e !== 'string' || jwk.e.length === 0) {
    return false;
  }
  if (jwk.use !== undefined && jwk.use !== 'sig') {
    return false;
  }
  if (jwk.alg !== undefined && jwk.alg !== 'RS256') {
    return false;
  }
  return true;
}

function jwkFingerprint(jwk: CfAccessJwk): string {
  return `${jwk.kid ?? ''}|${jwk.kty ?? ''}|${jwk.n ?? ''}|${jwk.e ?? ''}|${jwk.alg ?? ''}|${jwk.use ?? ''}`;
}

function preserveImportedKeys(
  previous: Map<string, CryptoKey> | undefined,
  nextKeys: readonly CfAccessJwk[],
): Map<string, CryptoKey> {
  const nextMap = new Map<string, CryptoKey>();
  if (!previous || previous.size === 0) {
    return nextMap;
  }
  for (const jwk of nextKeys) {
    if (!isUsableRs256Jwk(jwk)) {
      continue;
    }
    const fp = jwkFingerprint(jwk);
    const existingKey = previous.get(fp);
    if (existingKey) {
      nextMap.set(fp, existingKey);
    }
  }
  return nextMap;
}

function selectCandidateJwks(keys: readonly CfAccessJwk[], kid: string | undefined): CfAccessJwk[] {
  const usable = keys.filter(isUsableRs256Jwk);
  if (kid) {
    return usable.filter((k) => k.kid === kid).slice(0, CF_ACCESS_MAX_CANDIDATE_KEYS);
  }
  return usable.slice(0, CF_ACCESS_MAX_CANDIDATE_KEYS);
}

async function importOrGetCryptoKey(
  entry: JwksCacheEntry,
  jwk: CfAccessJwk,
): Promise<CryptoKey | null> {
  const fingerprint = jwkFingerprint(jwk);
  const cached = entry.importedKeys.get(fingerprint);
  if (cached) {
    return cached;
  }
  try {
    const key = await crypto.subtle.importKey(
      'jwk',
      {
        kty: 'RSA',
        n: jwk.n,
        e: jwk.e,
        alg: 'RS256',
        ext: true,
      },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    entry.importedKeys.set(fingerprint, key);
    return key;
  } catch {
    return null;
  }
}

async function verifySignatureWithEntry(
  entry: JwksCacheEntry,
  kid: string | undefined,
  signingInputBytes: Uint8Array,
  signatureBytes: Uint8Array,
): Promise<{ verified: boolean; matchedKeyCount: number }> {
  const candidates = selectCandidateJwks(entry.keys, kid);
  if (candidates.length === 0) {
    return { verified: false, matchedKeyCount: 0 };
  }

  for (const jwk of candidates) {
    const cryptoKey = await importOrGetCryptoKey(entry, jwk);
    if (!cryptoKey) {
      continue;
    }
    try {
      const ok = await crypto.subtle.verify(
        'RSASSA-PKCS1-v1_5',
        cryptoKey,
        signatureBytes,
        signingInputBytes,
      );
      if (ok) {
        return { verified: true, matchedKeyCount: candidates.length };
      }
    } catch {
      // Continue trying remaining candidates if any
    }
  }

  return { verified: false, matchedKeyCount: candidates.length };
}

/**
 * Cryptographically verifies a Cloudflare Access RS256 JWT (`Cf-Access-Jwt-Assertion` header
 * or `CF_Authorization` cookie) against `https://<teamDomain>/cdn-cgi/access/certs` JWKS,
 * enforcing issuer, audience, expiration, not-before, and `allowedEmails` policy.
 */
export async function verifyCfAccessJwt(
  request: Request,
  config: CfAccessConfig,
  jwksFetcher?: CfAccessJwksFetcher,
  options?: VerifyCfAccessJwtOptions,
): Promise<CfAccessJwtVerificationResult> {
  if (config.mode === 'off') {
    return { valid: false, error: 'Cloudflare Access verification is disabled' };
  }
  if (config.mode !== 'dual_layer' && config.mode !== 'sso_bypass') {
    return { valid: false, error: 'Unsupported Cloudflare Access mode' };
  }

  const normalizedHost = normalizeCfAccessTeamDomain(config.teamDomain);
  if (!normalizedHost) {
    return { valid: false, error: 'Invalid or unsafe Cloudflare Access teamDomain' };
  }

  const expectedAud = typeof config.aud === 'string' ? config.aud.trim() : '';
  if (!expectedAud) {
    return { valid: false, error: 'Missing Cloudflare Access aud configuration' };
  }

  const allowedEmails = (config.allowedEmails ?? [])
    .filter((e): e is string => typeof e === 'string')
    .map((e) => e.trim().toLowerCase())
    .filter((e) => e.length > 0);

  if (config.mode === 'sso_bypass' && allowedEmails.length === 0) {
    return {
      valid: false,
      error: 'Cloudflare Access sso_bypass mode requires a non-empty allowedEmails allowlist',
    };
  }

  const token = extractCfAccessJwt(request);
  if (!token) {
    return {
      valid: false,
      error: 'Missing Cf-Access-Jwt-Assertion header or CF_Authorization cookie',
    };
  }
  if (token.length > CF_ACCESS_MAX_JWT_LEN) {
    return { valid: false, error: 'Cloudflare Access JWT exceeds maximum allowed length' };
  }

  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { valid: false, error: 'Malformed Cloudflare Access JWT structure' };
  }

  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  const header = decodeBase64UrlJson(headerB64);
  if (!header) {
    return { valid: false, error: 'Invalid Cloudflare Access JWT header' };
  }

  // Strictly accept RS256 ONLY — reject alg:none, HS256, ES256, etc. before any JWKS lookup.
  if (header.alg !== 'RS256') {
    return { valid: false, error: 'Unsupported Cloudflare Access JWT algorithm; RS256 required' };
  }

  let kid: string | undefined;
  if (header.kid !== undefined) {
    if (typeof header.kid !== 'string' || header.kid.trim().length === 0) {
      return { valid: false, error: 'Invalid Cloudflare Access JWT kid header' };
    }
    kid = header.kid.trim();
  }

  const payload = decodeBase64UrlJson(payloadB64);
  if (!payload) {
    return { valid: false, error: 'Invalid Cloudflare Access JWT payload' };
  }

  const sigBytes = decodeBase64UrlToBytes(sigB64);
  if (!sigBytes || sigBytes.byteLength === 0) {
    return { valid: false, error: 'Invalid Cloudflare Access JWT signature encoding' };
  }

  const nowSec =
    typeof options?.nowSec === 'number' && Number.isFinite(options.nowSec)
      ? options.nowSec
      : Math.floor(Date.now() / 1000);
  const nowMs = nowSec * 1000;
  const clockSkewSec =
    typeof options?.clockSkewSec === 'number' &&
    Number.isFinite(options.clockSkewSec) &&
    options.clockSkewSec >= 0
      ? options.clockSkewSec
      : CF_ACCESS_DEFAULT_CLOCK_SKEW_SEC;
  const minRefreshCooldownMs =
    typeof options?.minRefreshCooldownMs === 'number' &&
    Number.isFinite(options.minRefreshCooldownMs) &&
    options.minRefreshCooldownMs >= 0
      ? options.minRefreshCooldownMs
      : CF_ACCESS_JWKS_REFRESH_COOLDOWN_MS;

  const jwksUrl = `https://${normalizedHost}/cdn-cgi/access/certs`;
  const cache = getCacheForCall(jwksFetcher, options?.fetchImpl);
  let entry = cache.get(normalizedHost);
  let usedCachedEntry = false;

  const setCacheEntry = (host: string, value: JwksCacheEntry): void => {
    if (!cache.has(host) && cache.size >= CF_ACCESS_MAX_CACHE_ENTRIES) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey !== undefined) {
        cache.delete(oldestKey);
      }
    }
    cache.set(host, value);
  };

  if (entry && nowMs - entry.fetchedAtMs < CF_ACCESS_JWKS_TTL_MS && nowMs >= entry.fetchedAtMs) {
    usedCachedEntry = true;
  } else {
    try {
      const keys = await fetchJwksDocument(jwksUrl, false, jwksFetcher, options);
      entry = {
        keys,
        fetchedAtMs: nowMs,
        lastForcedRefreshMs: null,
        importedKeys: preserveImportedKeys(entry?.importedKeys, keys),
      };
      setCacheEntry(normalizedHost, entry);
    } catch (err) {
      return {
        valid: false,
        error: err instanceof Error ? err.message : 'Failed to load Cloudflare Access JWKS',
      };
    }
  }

  const signingInputBytes = textEncoder.encode(`${headerB64}.${payloadB64}`);
  let sigResult = await verifySignatureWithEntry(entry, kid, signingInputBytes, sigBytes);

  // On cache hit, perform at most ONE refresh per cooldown window if an unseen kid arrives
  // (handles Cloudflare key rotation while preventing unauthenticated unknown-kid amplification DoS).
  const canForceRefresh =
    entry.lastForcedRefreshMs === null ||
    nowMs < entry.lastForcedRefreshMs ||
    nowMs - entry.lastForcedRefreshMs >= minRefreshCooldownMs;
  if (
    !sigResult.verified &&
    usedCachedEntry &&
    (sigResult.matchedKeyCount === 0 || !kid) &&
    canForceRefresh
  ) {
    entry.lastForcedRefreshMs = nowMs;
    try {
      const refreshedKeys = await fetchJwksDocument(jwksUrl, true, jwksFetcher, options);
      entry = {
        keys: refreshedKeys,
        fetchedAtMs: nowMs,
        lastForcedRefreshMs: nowMs,
        importedKeys: preserveImportedKeys(entry.importedKeys, refreshedKeys),
      };
      setCacheEntry(normalizedHost, entry);
      sigResult = await verifySignatureWithEntry(entry, kid, signingInputBytes, sigBytes);
    } catch (err) {
      return {
        valid: false,
        error: err instanceof Error ? err.message : 'Failed to refresh Cloudflare Access JWKS',
      };
    }
  }

  if (!sigResult.verified) {
    return {
      valid: false,
      error:
        sigResult.matchedKeyCount === 0
          ? 'No matching Cloudflare Access JWK found for JWT kid'
          : 'Invalid Cloudflare Access JWT signature',
    };
  }

  // Validate issuer (`iss`)
  const expectedIss = `https://${normalizedHost}`;
  const rawIss = typeof payload.iss === 'string' ? payload.iss.trim().replace(/\/+$/, '') : '';
  if (!rawIss || rawIss.toLowerCase() !== expectedIss) {
    return { valid: false, error: 'Cloudflare Access JWT issuer mismatch' };
  }

  // Validate audience (`aud`: string or string[])
  const rawAud = payload.aud;
  const audMatched =
    typeof rawAud === 'string'
      ? rawAud === expectedAud
      : Array.isArray(rawAud) &&
        rawAud.some((entryAud) => typeof entryAud === 'string' && entryAud === expectedAud);
  if (!audMatched) {
    return { valid: false, error: 'Cloudflare Access JWT audience mismatch' };
  }

  // Validate expiration (`exp`)
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    return { valid: false, error: 'Cloudflare Access JWT missing valid exp claim' };
  }
  if (nowSec >= payload.exp + clockSkewSec) {
    return { valid: false, error: 'Cloudflare Access JWT has expired' };
  }

  // Validate not-before (`nbf`, optional)
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) {
      return { valid: false, error: 'Cloudflare Access JWT has invalid nbf claim' };
    }
    if (payload.nbf - clockSkewSec > nowSec) {
      return { valid: false, error: 'Cloudflare Access JWT is not yet valid' };
    }
  }

  const email =
    typeof payload.email === 'string' && payload.email.trim().length > 0
      ? payload.email.trim()
      : undefined;
  const subject =
    typeof payload.sub === 'string' && payload.sub.trim().length > 0
      ? payload.sub.trim()
      : undefined;

  if (config.mode === 'sso_bypass' || allowedEmails.length > 0) {
    const emailLower = email?.toLowerCase();
    if (!emailLower || !allowedEmails.includes(emailLower)) {
      return {
        valid: false,
        email,
        subject,
        forbidden: true,
        error: 'Email is not allowed by Cloudflare Access policy',
      };
    }
  }

  return {
    valid: true,
    ...(email !== undefined ? { email } : {}),
    ...(subject !== undefined ? { subject } : {}),
  };
}
