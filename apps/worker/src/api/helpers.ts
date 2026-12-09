import {
  CfPlanSchema,
  CostEstimateInputSchema,
  DEFAULT_GFW_BLOCK_DIAGNOSE_RATIO,
  DualStackPolicySchema,
  PollingConfigSchema,
  StagesConfigSchema,
  ZERO_COST_RECOMMENDED_PRESET,
  estimateSystemCost,
  type CfPlan,
  type CostEstimateInput,
  type CostEstimateOutput,
  type CostPlanInput,
  type CostProviderEntryInput,
  type DualStackPolicy,
  type ProviderType,
} from '@nodecheck/shared';
import { eq } from 'drizzle-orm';
import type { Context } from 'hono';
import type { ContentfulStatusCode } from 'hono/utils/http-status';
import { ZodError, z } from 'zod';
import type { AppDb } from '../db/client';
import {
  appSettings,
  auditLogs,
  checkPlans,
  nodes,
  providerAccounts,
} from '../db/schema';
import { DEFAULT_DNS_CACHE_TTL_SEC, DEFAULT_DOH_ENDPOINTS } from '../dns/doh';
import { DEFAULT_CONTROL_TARGETS, type ControlTargetsConfig } from '../queue/handlers';
import { maskSecret } from '../security/crypto';
import { redactSensitive } from '../security/redact';
import { assertSafePublicUrl } from '../security/ssrf';

export const SESSION_COOKIE_NAME = 'nc_session';
export const SESSION_MAX_AGE_SEC = 604_800; // 7 days
export const SESSION_MAX_AGE_MS = SESSION_MAX_AGE_SEC * 1000;
export const LOGIN_WINDOW_MS = 900_000; // 15 minutes
export const LOGIN_MAX_FAILURES = 5;
export const LOGIN_LOCKOUT_MS = 900_000; // 15 minutes

export const CfAccessModeSchema = z.enum(['off', 'dual_layer', 'sso_bypass']);
export type CfAccessMode = z.infer<typeof CfAccessModeSchema>;

export interface CfAccessSettingsDoc {
  mode: CfAccessMode;
  teamDomain: string | null;
  aud: string | null;
  allowedEmails: string[];
}

export interface RetentionDaysConfig {
  observations: number;
  batches: number;
  daily: number;
}

export interface RuntimeSettingsDoc {
  defaultTimezone: string;
  defaultPollIntervalSec: number;
  defaultMaxPollAttempts: number;
  defaultDeadlineSec: number;
  defaultChunkSize: number;
  queueSaverMode: boolean;
  controlTargets: ControlTargetsConfig;
  retentionDays: RetentionDaysConfig;
  dohEndpoints: string[];
  dnsCacheDefaultTtlSec: number;
  defaultDualStackPolicy: DualStackPolicy;
  globalAuxDiagnosticPorts: number[];
  ipv6FallbackProviderIds: string[];
}

export interface CostModelSettingsDoc {
  cfPlan: CfPlan;
  warnPct: number;
  dangerPct: number;
  avgUiReqDay: number;
  reviewTriggerRatio: number;
}

export interface StoredAuthSetting {
  passwordHash: string;
  salt: string;
  iterations: number;
  hashVersion: string;
  updatedAt: number;
}

export interface AuthContext {
  actor: string;
  method: 'session' | 'cf_access_sso' | 'cf_access_dual';
  sessionId?: string;
  sessionExpiresAt?: number | null;
  email?: string;
  mustChangePassword: boolean;
}

export interface CfAccessVerifyResult {
  authenticated: boolean;
  email?: string;
  subject?: string;
  error?: string;
  forbidden?: boolean;
}

export type CfAccessVerifier = (
  request: Request,
  config: CfAccessSettingsDoc,
) => Promise<CfAccessVerifyResult>;

export interface ApiVariables {
  db: AppDb;
  auth: AuthContext | null;
  clientIp: string;
  requestId: string;
}

export type ApiAppEnv = {
  Bindings: Cloudflare.Env;
  Variables: ApiVariables;
};

export type ApiContext = Context<ApiAppEnv>;

export const DEFAULT_RUNTIME_SETTINGS: RuntimeSettingsDoc = {
  defaultTimezone: 'Asia/Shanghai',
  defaultPollIntervalSec: 15,
  defaultMaxPollAttempts: 10,
  defaultDeadlineSec: 300,
  defaultChunkSize: 8,
  queueSaverMode: false,
  controlTargets: {
    domestic: [...DEFAULT_CONTROL_TARGETS.domestic],
    overseas: [...DEFAULT_CONTROL_TARGETS.overseas],
    domesticV6: [...DEFAULT_CONTROL_TARGETS.domesticV6],
    overseasV6: [...DEFAULT_CONTROL_TARGETS.overseasV6],
  },
  retentionDays: {
    observations: 14,
    batches: 90,
    daily: 365,
  },
  dohEndpoints: [...DEFAULT_DOH_ENDPOINTS],
  dnsCacheDefaultTtlSec: DEFAULT_DNS_CACHE_TTL_SEC,
  defaultDualStackPolicy: 'dual_both',
  globalAuxDiagnosticPorts: [],
  ipv6FallbackProviderIds: [],
};

export const DEFAULT_COST_MODEL_SETTINGS: CostModelSettingsDoc = {
  cfPlan: 'free',
  warnPct: 60,
  dangerPct: 85,
  avgUiReqDay: 200,
  reviewTriggerRatio: 0.1,
};

export const DEFAULT_CF_ACCESS_SETTINGS: CfAccessSettingsDoc = {
  mode: 'off',
  teamDomain: null,
  aud: null,
  allowedEmails: [],
};

export class ApiError extends Error {
  readonly status: ContentfulStatusCode;
  readonly code: string;
  readonly details?: unknown;
  readonly headers?: Record<string, string>;

  constructor(
    status: ContentfulStatusCode,
    code: string,
    message: string,
    opts?: { details?: unknown; headers?: Record<string, string> },
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = opts?.details;
    this.headers = opts?.headers;
  }
}

export function ok<T>(
  c: ApiContext,
  data: T,
  status: ContentfulStatusCode = 200,
): Response {
  return c.json({ ok: true, data }, status);
}

export function fail(
  c: ApiContext,
  status: ContentfulStatusCode,
  code: string,
  message: string,
  details?: unknown,
): Response {
  const errorObj: { code: string; message: string; details?: unknown } = {
    code,
    message,
  };
  if (details !== undefined) {
    errorObj.details = details;
  }
  return c.json({ ok: false, error: errorObj }, status);
}

export function formatZodIssues(err: ZodError): Array<{ path: string; message: string }> {
  return err.issues.map((issue) => ({
    path: issue.path.join('.'),
    message: issue.message,
  }));
}

export async function parseJsonBody<TSchema extends z.ZodType>(
  c: ApiContext,
  schema: TSchema,
  opts?: { allowEmpty?: boolean },
): Promise<z.output<TSchema>> {
  const rawText = await c.req.text();
  let raw: unknown;
  if (rawText.trim().length === 0) {
    if (opts?.allowEmpty) {
      raw = {};
    } else {
      throw new ApiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }
  } else {
    try {
      raw = JSON.parse(rawText);
    } catch {
      throw new ApiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }
  }

  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    throw new ApiError(400, 'VALIDATION_ERROR', 'Invalid request payload', {
      details: formatZodIssues(parsed.error),
    });
  }
  return parsed.data;
}

export function parseQuery<TSchema extends z.ZodType>(
  c: ApiContext,
  schema: TSchema,
): z.output<TSchema> {
  const rawQuery: Record<string, string> = {};
  const url = new URL(c.req.url);
  for (const [k, v] of url.searchParams.entries()) {
    rawQuery[k] = v;
  }
  const parsed = schema.safeParse(rawQuery);
  if (!parsed.success) {
    throw new ApiError(400, 'VALIDATION_ERROR', 'Invalid query parameters', {
      details: formatZodIssues(parsed.error),
    });
  }
  return parsed.data;
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function parseJsonSafe<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw || raw.trim().length === 0) {
    return fallback;
  }
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function chunkArray<T>(items: readonly T[], size: number): T[][] {
  const step = Math.max(1, Math.floor(size));
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += step) {
    out.push(items.slice(i, i + step));
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return out;
}

export function generateSessionToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export function buildSessionCookie(token: string, maxAgeSec: number): string {
  return `${SESSION_COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}`;
}

export function getCookieValue(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) {
    return null;
  }
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) {
      const value = part.slice(idx + 1).trim();
      return value.length > 0 ? value : null;
    }
  }
  return null;
}

export function extractClientIp(req: Request): string {
  const cfIp = req.headers.get('CF-Connecting-IP')?.trim();
  if (cfIp) {
    return cfIp;
  }
  const xff = req.headers.get('X-Forwarded-For');
  if (xff) {
    const first = xff.split(',')[0]?.trim();
    if (first) {
      return first;
    }
  }
  return 'unknown';
}

export function toIpPrefix(ip: string): string {
  const trimmed = ip.trim();
  if (!trimmed || trimmed === 'unknown') {
    return 'unknown';
  }
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(trimmed);
  if (v4) {
    return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
  }
  if (trimmed.includes(':')) {
    const groups = trimmed.split(':').slice(0, 3).join(':');
    return `${groups}::/48`;
  }
  return 'unknown';
}

const HTTP_SCHEME_RE = /^https?:\/\//i;
const URI_SCHEME_RE = /^[a-z][a-z0-9+.-]{1,31}:\/\//i;
const SENSITIVE_HEADER_NAME_RE = /auth|token|key|secret|cookie|sign/i;
const CREDENTIAL_VALUE_RE = /^(?:Bearer|Basic|Token|ApiKey)\s+\S/i;
const MAX_WALK_DEPTH = 20;

export function maskUrlSecret(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return `${parsed.protocol}//${parsed.host}/****`;
    }
    // Non-HTTP(S) URIs (e.g. Apprise `tgram://BOT_TOKEN/CHAT_ID`, `discord://ID/TOKEN`)
    // often embed secrets directly in the host slot; mask everything after the scheme.
    return `${parsed.protocol}//****`;
  } catch {
    const schemeMatch = /^([a-z][a-z0-9+.-]{1,31}:\/\/)/i.exec(trimmed);
    if (schemeMatch) {
      return `${schemeMatch[1]}****`;
    }
    return maskSecret(trimmed);
  }
}

export function formatSafeBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0) {
    return '';
  }
  try {
    const parsed = new URL(trimmed);
    if (
      (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
      parsed.username ||
      parsed.password ||
      parsed.search ||
      parsed.hash
    ) {
      return maskUrlSecret(trimmed);
    }
    return trimmed;
  } catch {
    return maskUrlSecret(trimmed);
  }
}

const SENSITIVE_SEGMENTS = new Set([
  'auth',
  'apikey',
  'token',
  'sign',
  'signature',
  'authorization',
  'password',
  'passwd',
  'passphrase',
  'pwd',
  'secret',
  'uuid',
  'cookie',
  'credentials',
  'credential',
  'hmac',
]);

const SENSITIVE_SUFFIXES = [
  'token',
  'secret',
  'password',
  'passwd',
  'passphrase',
  'signature',
  'authorization',
  'cookie',
  'credentials',
  'credential',
  'uuid',
] as const;

const SENSITIVE_KEY_QUALIFIERS = new Set([
  'api',
  'private',
  'secret',
  'master',
  'signing',
  'encryption',
  'auth',
  'access',
  'session',
  'webhook',
  'client',
  'app',
]);

const SINGULAR_URL_TAIL_SEGMENTS = new Set(['url', 'uri', 'endpoint', 'webhook']);
const PLURAL_URL_TAIL_SEGMENTS = new Set(['urls', 'uris', 'endpoints', 'webhooks']);

function splitKeySegments(key: string): string[] {
  const expanded = key
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2');
  return expanded
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((segment) => segment.length > 0);
}

export function isSingularUrlFieldKey(key: string): boolean {
  const segments = splitKeySegments(key);
  if (segments.length === 0) return false;
  const last = segments[segments.length - 1]!;
  return SINGULAR_URL_TAIL_SEGMENTS.has(last);
}

export function isUrlFieldKey(key: string): boolean {
  const segments = splitKeySegments(key);
  if (segments.length === 0) return false;
  const last = segments[segments.length - 1]!;
  return SINGULAR_URL_TAIL_SEGMENTS.has(last) || PLURAL_URL_TAIL_SEGMENTS.has(last);
}

export function isSensitiveFieldKey(key: string): boolean {
  const segments = splitKeySegments(key);
  if (segments.length === 0) {
    return false;
  }
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i]!;
    if (SENSITIVE_SEGMENTS.has(seg)) {
      return true;
    }
    if (SENSITIVE_SUFFIXES.some((suffix) => seg.endsWith(suffix))) {
      return true;
    }
    if (seg === 'key') {
      if (segments.length === 1 || (i > 0 && SENSITIVE_KEY_QUALIFIERS.has(segments[i - 1]!))) {
        return true;
      }
    }
    if (seg.endsWith('key') && seg.length > 3) {
      const prefix = seg.slice(0, -3);
      for (const qualifier of SENSITIVE_KEY_QUALIFIERS) {
        if (prefix === qualifier || prefix.endsWith(qualifier)) {
          return true;
        }
      }
    }
  }
  return false;
}

export function assertSafePublicUrlNoCredentials(rawUrl: string): URL {
  const parsed = assertSafePublicUrl(rawUrl);
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new ApiError(
      400,
      'VALIDATION_ERROR',
      'Base URL must not contain embedded credentials, query strings, or fragments',
    );
  }
  return parsed;
}

export interface MaskRecordOptions {
  maskBaseUrl?: boolean;
  forceMaskAll?: boolean;
}

function maskArrayValues(
  items: readonly unknown[],
  parentKey: string,
  opts: MaskRecordOptions,
  depth: number,
): unknown[] {
  if (depth >= MAX_WALK_DEPTH) {
    return items.map(() => '****');
  }
  const keySensitive = opts.forceMaskAll === true || isSensitiveFieldKey(parentKey);
  const keyUrl = isUrlFieldKey(parentKey);
  const nextOpts: MaskRecordOptions = keySensitive
    ? { ...opts, forceMaskAll: true, maskBaseUrl: true }
    : opts;
  return items.map((item) => {
    if (item === null || item === undefined) {
      return item;
    }
    if (typeof item === 'string') {
      const trimmed = item.trim();
      if (trimmed.length === 0) return item;
      if (keySensitive || CREDENTIAL_VALUE_RE.test(trimmed)) {
        return maskSecret(item);
      }
      if (keyUrl || URI_SCHEME_RE.test(trimmed)) {
        return maskUrlSecret(trimmed);
      }
      return item;
    }
    if (Array.isArray(item)) {
      return maskArrayValues(item, parentKey, nextOpts, depth + 1);
    }
    if (isPlainObject(item)) {
      return maskSensitiveRecordInternal(item, nextOpts, depth + 1);
    }
    return keySensitive ? '****' : item;
  });
}

function maskSensitiveRecordInternal(
  record: Record<string, unknown>,
  opts: MaskRecordOptions,
  depth: number,
): Record<string, unknown> {
  if (depth >= MAX_WALK_DEPTH) {
    return {};
  }
  const forceMask = opts.forceMaskAll === true;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(record)) {
    if (v === null || v === undefined) {
      out[k] = v;
      continue;
    }
    if (k.toLowerCase() === 'baseurl' && typeof v === 'string') {
      out[k] =
        opts.maskBaseUrl || forceMask
          ? v.trim().length > 0
            ? maskUrlSecret(v)
            : ''
          : formatSafeBaseUrl(v);
      continue;
    }
    if (isUrlFieldKey(k) && typeof v === 'string') {
      out[k] = v.trim().length > 0 ? maskUrlSecret(v) : '';
      continue;
    }
    if (forceMask || isSensitiveFieldKey(k)) {
      const sensitiveOpts: MaskRecordOptions = {
        ...opts,
        forceMaskAll: true,
        maskBaseUrl: true,
      };
      if (typeof v === 'string') {
        out[k] = maskSecret(v);
      } else if (Array.isArray(v)) {
        out[k] = maskArrayValues(v, k, sensitiveOpts, depth + 1);
      } else if (isPlainObject(v)) {
        out[k] = maskSensitiveRecordInternal(v, sensitiveOpts, depth + 1);
      } else {
        out[k] = '****';
      }
      continue;
    }
    if (k.toLowerCase() === 'headers' && isPlainObject(v)) {
      const maskedHeaders: Record<string, string> = {};
      for (const [hk, hv] of Object.entries(v)) {
        const strVal = typeof hv === 'string' ? hv : String(hv);
        const trimmedVal = strVal.trim();
        if (
          SENSITIVE_HEADER_NAME_RE.test(hk) ||
          isSensitiveFieldKey(hk) ||
          CREDENTIAL_VALUE_RE.test(trimmedVal)
        ) {
          maskedHeaders[hk] = maskSecret(strVal);
        } else if (URI_SCHEME_RE.test(trimmedVal)) {
          maskedHeaders[hk] = maskUrlSecret(trimmedVal);
        } else {
          maskedHeaders[hk] = strVal;
        }
      }
      out[k] = maskedHeaders;
      continue;
    }
    if (Array.isArray(v)) {
      out[k] = maskArrayValues(v, k, opts, depth + 1);
      continue;
    }
    if (isPlainObject(v)) {
      out[k] = maskSensitiveRecordInternal(v, opts, depth + 1);
      continue;
    }
    if (typeof v === 'string') {
      const trimmed = v.trim();
      if (CREDENTIAL_VALUE_RE.test(trimmed)) {
        out[k] = maskSecret(v);
      } else if (URI_SCHEME_RE.test(trimmed)) {
        out[k] = maskUrlSecret(trimmed);
      } else {
        out[k] = v;
      }
      continue;
    }
    out[k] = v;
  }
  return out;
}

export function maskSensitiveRecord(
  record: Record<string, unknown>,
  opts: MaskRecordOptions = {},
): Record<string, unknown> {
  return maskSensitiveRecordInternal(record, opts, 0);
}

export function maskCredentialsPlaintext(raw: string): string | Record<string, unknown> {
  const trimmed = raw.trim();
  if (trimmed.startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (isPlainObject(parsed)) {
        return maskSensitiveRecord(parsed, { maskBaseUrl: true, forceMaskAll: true });
      }
    } catch {
      // Fall through to plain string masking
    }
  }
  return maskSecret(raw);
}

function hasSecretInValue(
  value: unknown,
  parentKey: string,
  inheritedSensitive: boolean,
  depth: number,
): boolean {
  if (depth >= MAX_WALK_DEPTH || value === null || value === undefined) {
    return false;
  }
  const effectiveSensitive = inheritedSensitive || isSensitiveFieldKey(parentKey);
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.length === 0) return false;
    return (
      effectiveSensitive ||
      isUrlFieldKey(parentKey) ||
      CREDENTIAL_VALUE_RE.test(trimmed) ||
      URI_SCHEME_RE.test(trimmed)
    );
  }
  if (Array.isArray(value)) {
    return value.some((item) =>
      hasSecretInValue(item, parentKey, effectiveSensitive, depth + 1),
    );
  }
  if (isPlainObject(value)) {
    return hasSecretFieldInConfigInternal(value, effectiveSensitive, depth + 1);
  }
  return effectiveSensitive;
}

function hasSecretFieldInConfigInternal(
  config: Record<string, unknown>,
  inheritedSensitive: boolean,
  depth: number,
): boolean {
  if (depth >= MAX_WALK_DEPTH) {
    return false;
  }
  for (const [k, v] of Object.entries(config)) {
    if (k.toLowerCase() === 'headers' && isPlainObject(v)) {
      for (const [hk, hv] of Object.entries(v)) {
        if (typeof hv === 'string' && hv.trim().length > 0) {
          if (
            inheritedSensitive ||
            SENSITIVE_HEADER_NAME_RE.test(hk) ||
            isSensitiveFieldKey(hk) ||
            CREDENTIAL_VALUE_RE.test(hv.trim()) ||
            URI_SCHEME_RE.test(hv.trim())
          ) {
            return true;
          }
        }
      }
      continue;
    }
    if (hasSecretInValue(v, k, inheritedSensitive, depth + 1)) {
      return true;
    }
  }
  return false;
}

export function hasSecretFieldInConfig(config: Record<string, unknown>): boolean {
  return hasSecretFieldInConfigInternal(config, false, 0);
}

function validateValueUrlsSsrf(value: unknown, parentKey: string, depth: number): void {
  if (value === null || value === undefined) {
    return;
  }
  if (depth >= MAX_WALK_DEPTH) {
    throw new ApiError(
      400,
      'VALIDATION_ERROR',
      'Configuration nesting exceeds maximum allowed depth',
    );
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.length === 0) {
      return;
    }
    if (HTTP_SCHEME_RE.test(trimmed)) {
      assertSafePublicUrl(trimmed);
      return;
    }
    if (isSingularUrlFieldKey(parentKey)) {
      assertSafePublicUrl(trimmed);
      return;
    }
    if (isUrlFieldKey(parentKey) && /^(?:file|gopher|ftp|data|javascript):/i.test(trimmed)) {
      assertSafePublicUrl(trimmed);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      validateValueUrlsSsrf(item, parentKey, depth + 1);
    }
    return;
  }
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      validateValueUrlsSsrf(v, k, depth + 1);
    }
  }
}

export function validateConfigUrlsSsrf(config: Record<string, unknown>): void {
  for (const [k, v] of Object.entries(config)) {
    validateValueUrlsSsrf(v, k, 0);
  }
}

export async function recordAuditLog(
  db: AppDb,
  entry: {
    action: string;
    actor: string;
    targetType?: string | null;
    targetId?: string | null;
    detail?: unknown;
    nowMs?: number;
  },
): Promise<void> {
  const safeDetail =
    entry.detail !== undefined ? JSON.stringify(redactSensitive(entry.detail)) : null;
  await db.insert(auditLogs).values({
    id: `aud_${crypto.randomUUID()}`,
    action: entry.action,
    actor: entry.actor,
    targetType: entry.targetType ?? null,
    targetId: entry.targetId ?? null,
    detailJson: safeDetail,
    createdAt: entry.nowMs ?? Date.now(),
  });
}

export function validateIanaTimezone(timezone: string): boolean {
  const tz = timezone.trim();
  if (!tz) return false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

export async function loadAuthSetting(db: AppDb): Promise<StoredAuthSetting | null> {
  const row = await db.select().from(appSettings).where(eq(appSettings.key, 'auth')).get();
  if (!row) {
    return null;
  }
  const parsed = parseJsonSafe<Record<string, unknown>>(row.valueJson, {});
  const passwordHash =
    typeof parsed.passwordHash === 'string'
      ? parsed.passwordHash
      : typeof parsed.hash === 'string'
        ? parsed.hash
        : null;
  const salt = typeof parsed.salt === 'string' ? parsed.salt : null;
  const iterations = typeof parsed.iterations === 'number' ? parsed.iterations : null;
  const hashVersion = typeof parsed.hashVersion === 'string' ? parsed.hashVersion : null;
  if (!passwordHash || !salt || !iterations || !hashVersion) {
    return null;
  }
  return {
    passwordHash,
    salt,
    iterations,
    hashVersion,
    updatedAt: typeof parsed.updatedAt === 'number' ? parsed.updatedAt : row.updatedAt,
  };
}

export async function loadCfAccessSetting(db: AppDb): Promise<CfAccessSettingsDoc> {
  const row = await db.select().from(appSettings).where(eq(appSettings.key, 'cf_access')).get();
  if (!row) {
    return { ...DEFAULT_CF_ACCESS_SETTINGS, allowedEmails: [] };
  }
  const raw = parseJsonSafe<Record<string, unknown>>(row.valueJson, {});
  const modeParsed = CfAccessModeSchema.safeParse(raw.mode);
  const allowedEmails = Array.isArray(raw.allowedEmails)
    ? raw.allowedEmails
        .filter((e): e is string => typeof e === 'string')
        .map((e) => e.trim())
        .filter((e) => e.length > 0)
    : [];
  return {
    mode: modeParsed.success ? modeParsed.data : 'off',
    teamDomain:
      typeof raw.teamDomain === 'string' && raw.teamDomain.trim().length > 0
        ? raw.teamDomain.trim()
        : null,
    aud: typeof raw.aud === 'string' && raw.aud.trim().length > 0 ? raw.aud.trim() : null,
    allowedEmails,
  };
}

export async function loadRuntimeSettingsDoc(db: AppDb): Promise<RuntimeSettingsDoc> {
  const row = await db.select().from(appSettings).where(eq(appSettings.key, 'runtime')).get();
  if (!row) {
    return {
      ...DEFAULT_RUNTIME_SETTINGS,
      controlTargets: {
        domestic: [...DEFAULT_CONTROL_TARGETS.domestic],
        overseas: [...DEFAULT_CONTROL_TARGETS.overseas],
        domesticV6: [...DEFAULT_CONTROL_TARGETS.domesticV6],
        overseasV6: [...DEFAULT_CONTROL_TARGETS.overseasV6],
      },
      retentionDays: { ...DEFAULT_RUNTIME_SETTINGS.retentionDays },
      dohEndpoints: [...DEFAULT_RUNTIME_SETTINGS.dohEndpoints],
      globalAuxDiagnosticPorts: [...DEFAULT_RUNTIME_SETTINGS.globalAuxDiagnosticPorts],
      ipv6FallbackProviderIds: [...DEFAULT_RUNTIME_SETTINGS.ipv6FallbackProviderIds],
    };
  }
  const raw = parseJsonSafe<Record<string, unknown>>(row.valueJson, {});
  const rawRetention = isPlainObject(raw.retentionDays) ? raw.retentionDays : {};
  const rawControl = isPlainObject(raw.controlTargets) ? raw.controlTargets : {};

  const parseTargets = (
    val: unknown,
    fallback: Array<{ host: string; port: number }>,
  ): Array<{ host: string; port: number }> => {
    if (!Array.isArray(val)) return fallback;
    const valid = val.filter(
      (item): item is { host: string; port: number } =>
        isPlainObject(item) &&
        typeof item.host === 'string' &&
        item.host.trim().length > 0 &&
        typeof item.port === 'number' &&
        Number.isInteger(item.port) &&
        item.port >= 1 &&
        item.port <= 65535,
    );
    return valid.length > 0 ? valid : fallback;
  };

  const parsedDohEndpoints = Array.isArray(raw.dohEndpoints)
    ? [
        ...new Set(
          raw.dohEndpoints
            .filter((u): u is string => typeof u === 'string')
            .map((u) => u.trim())
            .filter((u) => /^https:\/\//i.test(u)),
        ),
      ]
    : [];

  const parsedPolicy = DualStackPolicySchema.safeParse(raw.defaultDualStackPolicy);
  const parsedAuxPorts = Array.isArray(raw.globalAuxDiagnosticPorts)
    ? [
        ...new Set(
          raw.globalAuxDiagnosticPorts.filter(
            (p): p is number =>
              typeof p === 'number' && Number.isInteger(p) && p >= 1 && p <= 65535,
          ),
        ),
      ]
    : [];
  const parsedFallbackIds = Array.isArray(raw.ipv6FallbackProviderIds)
    ? [
        ...new Set(
          raw.ipv6FallbackProviderIds
            .filter((id): id is string => typeof id === 'string')
            .map((id) => id.trim())
            .filter((id) => id.length > 0),
        ),
      ]
    : [];

  const rawTtl =
    typeof raw.dnsCacheDefaultTtlSec === 'number' && Number.isFinite(raw.dnsCacheDefaultTtlSec)
      ? Math.max(300, Math.min(86_400, Math.floor(raw.dnsCacheDefaultTtlSec)))
      : DEFAULT_RUNTIME_SETTINGS.dnsCacheDefaultTtlSec;

  return {
    defaultTimezone:
      typeof raw.defaultTimezone === 'string' && validateIanaTimezone(raw.defaultTimezone)
        ? raw.defaultTimezone.trim()
        : DEFAULT_RUNTIME_SETTINGS.defaultTimezone,
    defaultPollIntervalSec:
      typeof raw.defaultPollIntervalSec === 'number' && raw.defaultPollIntervalSec >= 1
        ? Math.floor(raw.defaultPollIntervalSec)
        : DEFAULT_RUNTIME_SETTINGS.defaultPollIntervalSec,
    defaultMaxPollAttempts:
      typeof raw.defaultMaxPollAttempts === 'number' && raw.defaultMaxPollAttempts >= 1
        ? Math.floor(raw.defaultMaxPollAttempts)
        : DEFAULT_RUNTIME_SETTINGS.defaultMaxPollAttempts,
    defaultDeadlineSec:
      typeof raw.defaultDeadlineSec === 'number' && raw.defaultDeadlineSec >= 10
        ? Math.floor(raw.defaultDeadlineSec)
        : DEFAULT_RUNTIME_SETTINGS.defaultDeadlineSec,
    defaultChunkSize:
      typeof raw.defaultChunkSize === 'number' && raw.defaultChunkSize >= 1
        ? Math.floor(raw.defaultChunkSize)
        : DEFAULT_RUNTIME_SETTINGS.defaultChunkSize,
    queueSaverMode:
      typeof raw.queueSaverMode === 'boolean'
        ? raw.queueSaverMode
        : DEFAULT_RUNTIME_SETTINGS.queueSaverMode,
    controlTargets: {
      domestic: parseTargets(rawControl.domestic, [...DEFAULT_CONTROL_TARGETS.domestic]),
      overseas: parseTargets(rawControl.overseas, [...DEFAULT_CONTROL_TARGETS.overseas]),
      domesticV6: parseTargets(rawControl.domesticV6, [...DEFAULT_CONTROL_TARGETS.domesticV6]),
      overseasV6: parseTargets(rawControl.overseasV6, [...DEFAULT_CONTROL_TARGETS.overseasV6]),
    },
    retentionDays: {
      observations:
        typeof rawRetention.observations === 'number' && rawRetention.observations >= 1
          ? Math.floor(rawRetention.observations)
          : DEFAULT_RUNTIME_SETTINGS.retentionDays.observations,
      batches:
        typeof rawRetention.batches === 'number' && rawRetention.batches >= 1
          ? Math.floor(rawRetention.batches)
          : DEFAULT_RUNTIME_SETTINGS.retentionDays.batches,
      daily:
        typeof rawRetention.daily === 'number' && rawRetention.daily >= 1
          ? Math.floor(rawRetention.daily)
          : DEFAULT_RUNTIME_SETTINGS.retentionDays.daily,
    },
    dohEndpoints:
      parsedDohEndpoints.length > 0
        ? parsedDohEndpoints
        : [...DEFAULT_RUNTIME_SETTINGS.dohEndpoints],
    dnsCacheDefaultTtlSec: rawTtl,
    defaultDualStackPolicy: parsedPolicy.success
      ? parsedPolicy.data
      : DEFAULT_RUNTIME_SETTINGS.defaultDualStackPolicy,
    globalAuxDiagnosticPorts: parsedAuxPorts,
    ipv6FallbackProviderIds: parsedFallbackIds,
  };
}

export async function loadCostModelSetting(db: AppDb): Promise<CostModelSettingsDoc> {
  const row = await db.select().from(appSettings).where(eq(appSettings.key, 'cost_model')).get();
  if (!row) {
    return { ...DEFAULT_COST_MODEL_SETTINGS };
  }
  const raw = parseJsonSafe<Record<string, unknown>>(row.valueJson, {});
  const cfPlanParsed = CfPlanSchema.safeParse(raw.cfPlan);
  const warnPct =
    typeof raw.warnPct === 'number' && raw.warnPct >= 1 && raw.warnPct <= 100
      ? raw.warnPct
      : DEFAULT_COST_MODEL_SETTINGS.warnPct;
  const dangerPct =
    typeof raw.dangerPct === 'number' && raw.dangerPct >= warnPct && raw.dangerPct <= 100
      ? raw.dangerPct
      : Math.max(warnPct, DEFAULT_COST_MODEL_SETTINGS.dangerPct);
  return {
    cfPlan: cfPlanParsed.success ? cfPlanParsed.data : DEFAULT_COST_MODEL_SETTINGS.cfPlan,
    warnPct,
    dangerPct,
    avgUiReqDay:
      typeof raw.avgUiReqDay === 'number' && raw.avgUiReqDay >= 0
        ? raw.avgUiReqDay
        : DEFAULT_COST_MODEL_SETTINGS.avgUiReqDay,
    reviewTriggerRatio:
      typeof raw.reviewTriggerRatio === 'number' &&
      raw.reviewTriggerRatio >= 0 &&
      raw.reviewTriggerRatio <= 1
        ? raw.reviewTriggerRatio
        : DEFAULT_COST_MODEL_SETTINGS.reviewTriggerRatio,
  };
}

const CRON_MONTH_ALIASES: Record<string, number> = {
  JAN: 1,
  FEB: 2,
  MAR: 3,
  APR: 4,
  MAY: 5,
  JUN: 6,
  JUL: 7,
  AUG: 8,
  SEP: 9,
  OCT: 10,
  NOV: 11,
  DEC: 12,
};

const CRON_DOW_ALIASES: Record<string, number> = {
  SUN: 0,
  MON: 1,
  TUE: 2,
  WED: 3,
  THU: 4,
  FRI: 5,
  SAT: 6,
};

function parseCronFieldToken(
  raw: string,
  aliases?: Record<string, number>,
  allowSevenAsSunday = false,
): number | null {
  const trimmed = raw.trim().toUpperCase();
  if (!trimmed) {
    return null;
  }
  if (aliases && Object.prototype.hasOwnProperty.call(aliases, trimmed)) {
    return aliases[trimmed]!;
  }
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(parsed)) {
    return null;
  }
  if (allowSevenAsSunday && parsed === 7) {
    return 0;
  }
  return parsed;
}

function countCronFieldMatches(
  field: string,
  min: number,
  max: number,
  aliases?: Record<string, number>,
  allowSevenAsSunday = false,
): number {
  const values = new Set<number>();
  for (const part of field.split(',')) {
    const [baseRaw, stepRaw] = part.split('/');
    const base = (baseRaw ?? '').trim();
    const parsedStep = stepRaw !== undefined ? Number.parseInt(stepRaw.trim(), 10) : 1;
    const step = Number.isFinite(parsedStep) && parsedStep >= 1 ? parsedStep : 1;
    let start = min;
    let end = max;
    if (base === '*') {
      start = min;
      end = max;
    } else if (base.includes('-')) {
      const [s, e] = base.split('-');
      const parsedStart = parseCronFieldToken(s ?? '', aliases, allowSevenAsSunday);
      const parsedEnd = parseCronFieldToken(e ?? '', aliases, allowSevenAsSunday);
      start = parsedStart !== null ? Math.max(min, Math.min(max, parsedStart)) : min;
      end = parsedEnd !== null ? Math.max(min, Math.min(max, parsedEnd)) : max;
      // Support Sunday-wrapping DOW ranges like FRI-SUN (5-7 / 5-0)
      if (allowSevenAsSunday && start > end && end === 0) {
        for (let v = start; v <= 7; v += step) {
          values.add(v === 7 ? 0 : v);
        }
        continue;
      }
    } else {
      const single = parseCronFieldToken(base, aliases, allowSevenAsSunday);
      if (single !== null) {
        start = Math.max(min, Math.min(max, single));
        end = stepRaw !== undefined ? max : start;
      }
    }
    for (let v = start; v <= end; v += step) {
      values.add(v);
    }
  }
  return Math.max(1, values.size);
}

/**
 * O(1) Workers-CPU-safe estimate of daily executions for a 5-field cron expression.
 */
export function estimateCronRunsPerDay(cronExpr: string): number {
  const parts = cronExpr.trim().split(/\s+/);
  if (parts.length !== 5) {
    return 0;
  }
  const [minF, hourF, domF, monthF, dowF] = parts as [string, string, string, string, string];
  const minCount = countCronFieldMatches(minF, 0, 59);
  const hourCount = countCronFieldMatches(hourF, 0, 23);
  const monthFraction =
    monthF === '*' ? 1 : Math.min(1, countCronFieldMatches(monthF, 1, 12, CRON_MONTH_ALIASES) / 12);

  let dayFraction = 1;
  const domRestricted = domF !== '*';
  const dowRestricted = dowF !== '*';
  if (domRestricted && !dowRestricted) {
    dayFraction = Math.min(1, countCronFieldMatches(domF, 1, 31) / 30);
  } else if (!domRestricted && dowRestricted) {
    dayFraction = Math.min(1, countCronFieldMatches(dowF, 0, 6, CRON_DOW_ALIASES, true) / 7);
  } else if (domRestricted && dowRestricted) {
    const pDom = Math.min(1, countCronFieldMatches(domF, 1, 31) / 30);
    const pDow = Math.min(1, countCronFieldMatches(dowF, 0, 6, CRON_DOW_ALIASES, true) / 7);
    dayFraction = Math.min(1, pDom + pDow - pDom * pDow);
  }

  return Math.min(1440, Math.round(minCount * hourCount * dayFraction * monthFraction * 100) / 100);
}

function estimateProbesFromSelection(sel: {
  groups?: string[];
  probeCodes?: string[];
  limitPerGroup?: number;
}): number {
  if (sel.probeCodes && sel.probeCodes.length > 0) {
    return sel.probeCodes.length;
  }
  if (sel.groups && sel.groups.length > 0) {
    return sel.groups.length * (sel.limitPerGroup ?? 1);
  }
  return sel.limitPerGroup ?? 1;
}

export async function buildLiveCostEstimateInput(
  db: AppDb,
  preloaded?: {
    allNodes?: Array<typeof nodes.$inferSelect>;
    allProviders?: Array<typeof providerAccounts.$inferSelect>;
  },
): Promise<CostEstimateInput> {
  const [runtime, costModel, allNodes, allPlans, allProviders] = await Promise.all([
    loadRuntimeSettingsDoc(db),
    loadCostModelSetting(db),
    preloaded?.allNodes ? Promise.resolve(preloaded.allNodes) : db.select().from(nodes).all(),
    db.select().from(checkPlans).all(),
    preloaded?.allProviders
      ? Promise.resolve(preloaded.allProviders)
      : db.select().from(providerAccounts).all(),
  ]);

  const activeEnabledNodes = allNodes.filter((n) => n.enabled === 1 && n.sourceStatus === 'active');
  const nodeCount = activeEnabledNodes.length;
  const distinctEndpoints = new Set(activeEnabledNodes.map((n) => n.endpointKey)).size;
  const dedupRatio = nodeCount > 0 ? Math.max(0.01, Math.min(1, distinctEndpoints / nodeCount)) : 1;
  const dualStackCount = activeEnabledNodes.filter((n) => n.detectedIpProtocol === 'dual_stack').length;
  const dualStackNodeRatio =
    nodeCount > 0 ? Math.round((dualStackCount / nodeCount) * 10_000) / 10_000 : 0;

  const providerMap = new Map(allProviders.map((p) => [p.id, p]));

  const mapStageEntries = (
    entries: Array<{
      providerAccountId: string;
      checkTypes: string[];
      probeSelection: { groups?: string[]; probeCodes?: string[]; limitPerGroup?: number };
    }>,
  ): CostProviderEntryInput[] => {
    const out: CostProviderEntryInput[] = [];
    for (const entry of entries) {
      const account = providerMap.get(entry.providerAccountId);
      const pType: ProviderType =
        account?.providerType === 'globalping' ||
        account?.providerType === 'self_hosted' ||
        account?.providerType === 'bt_probe' ||
        account?.providerType === 'tcptest'
          ? account.providerType
          : 'globalping';
      const cfg = parseJsonSafe<Record<string, unknown>>(account?.configJson, {});
      const customPricing = isPlainObject(cfg.customPricing) ? cfg.customPricing : undefined;
      const freeQuotaCandidate = customPricing?.freeQuotaMonthly ?? cfg.freeQuotaMonthly;
      const unitPriceCandidate = customPricing?.unitPrice ?? cfg.unitPrice;
      const currencyCandidate = customPricing?.currency ?? cfg.currency;
      const btSelectedNodeCount =
        pType === 'bt_probe' &&
        (!entry.probeSelection.probeCodes || entry.probeSelection.probeCodes.length === 0) &&
        Array.isArray(cfg.selectedNodeIds)
          ? cfg.selectedNodeIds.filter(
              (id) =>
                (typeof id === 'string' && /^-?[1-9]\d*$/.test(id.trim())) ||
                (typeof id === 'number' && Number.isSafeInteger(id) && id !== 0),
            ).length
          : 0;
      out.push({
        type: pType,
        probesPerRun:
          btSelectedNodeCount > 0
            ? btSelectedNodeCount
            : estimateProbesFromSelection(entry.probeSelection),
        checkTypesCount: Math.max(1, entry.checkTypes.length),
        authenticated: Boolean(account?.credentialsEncrypted),
        freeQuotaMonthly:
          typeof freeQuotaCandidate === 'number' && freeQuotaCandidate >= 0
            ? freeQuotaCandidate
            : undefined,
        unitPrice:
          typeof unitPriceCandidate === 'number' && unitPriceCandidate >= 0
            ? unitPriceCandidate
            : undefined,
        currency:
          typeof currencyCandidate === 'string' && currencyCandidate.length > 0
            ? currencyCandidate
            : undefined,
      });
    }
    return out;
  };

  const plans: CostPlanInput[] = allPlans
    .filter((p) => p.enabled === 1)
    .map((p) => {
      const stages = StagesConfigSchema.safeParse(parseJsonSafe(p.stagesConfigJson, {}));
      const polling = PollingConfigSchema.safeParse(parseJsonSafe(p.pollingConfigJson, {}));
      const stagesData = stages.success ? stages.data : StagesConfigSchema.parse({});
      const pollingData = polling.success ? polling.data : PollingConfigSchema.parse({});
      return {
        name: p.name,
        enabled: true,
        runsPerDay: estimateCronRunsPerDay(p.cronExpr),
        strategy: p.checkStrategy === 'full' ? 'full' : 'quota_saver',
        reviewTriggerRatio: costModel.reviewTriggerRatio,
        chunkSize: pollingData.chunkSize,
        pollIntervalSec: pollingData.pollIntervalSec,
        maxPollAttempts: pollingData.maxPollAttempts,
        queueSaverMode: pollingData.queueSaverMode,
        notifyMsgsPerRun: p.notificationPolicyId ? 1 : 0,
        primaryProviders: mapStageEntries(stagesData.primary),
        reviewProviders: mapStageEntries(stagesData.review),
      };
    });

  return {
    nodeCount,
    dedupRatio,
    cfPlan: costModel.cfPlan,
    retentionDays: runtime.retentionDays.observations,
    avgUiReqDay: costModel.avgUiReqDay,
    warnPct: costModel.warnPct,
    dangerPct: costModel.dangerPct,
    dualStackNodeRatio,
    dualStackPolicy: runtime.defaultDualStackPolicy,
    gfwBlockDiagnoseRatio: DEFAULT_GFW_BLOCK_DIAGNOSE_RATIO,
    plans,
  };
}

export async function computeLiveQuotaEstimate(
  db: AppDb,
  preloaded?: {
    allNodes?: Array<typeof nodes.$inferSelect>;
    allProviders?: Array<typeof providerAccounts.$inferSelect>;
  },
): Promise<{
  input: CostEstimateInput;
  estimate: CostEstimateOutput;
}> {
  const input = await buildLiveCostEstimateInput(db, preloaded);
  const parsed = CostEstimateInputSchema.parse(input);
  const estimate = estimateSystemCost(parsed);
  return { input: parsed, estimate };
}

export { ZERO_COST_RECOMMENDED_PRESET };
