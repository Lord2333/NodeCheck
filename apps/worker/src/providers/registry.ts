import { Ipv6ModeSchema, ProbeGroupSchema } from '@nodecheck/shared';
import { and, asc, eq, sql } from 'drizzle-orm';
import type { AppDb } from '../db/client';
import { probeCatalogCache, providerAccounts, selfHostedAgents } from '../db/schema';
import { decryptSecret } from '../security/crypto';
import type { Logger } from '../security/redact';
import {
  BtProbeAdapter,
  type BtProbeAuthConfig,
  type BtProbeEndpointConfig,
  type BtProbeFieldMapper,
} from './bt-probe';
import { GlobalpingAdapter } from './globalping';
import { type SelfHostedAgentConfig, SelfHostedFleetAdapter } from './self-hosted';
import {
  TcpTestAdapter,
  type TcpTestAuthConfig,
  type TcpTestEndpointConfig,
  type TcpTestFieldMapper,
} from './tcptest';
import {
  type Ipv6Mode,
  type PauseReason,
  type ProbeGroup,
  type ProbeProviderAdapter,
  ProviderError,
  type ProviderErrorCode,
  type ProviderType,
} from './types';

export const CIRCUIT_BREAKER_THRESHOLD = 5;
export const CIRCUIT_BREAKER_COOLDOWN_MS = 15 * 60_000;

const CIRCUIT_ERROR_CODES = new Set<ProviderErrorCode>([
  'PROVIDER_OUTAGE',
  'SUBMIT_TIMEOUT_UNCERTAIN',
  'PROVIDER_RATE_LIMITED',
]);

export type ProviderAccountRow = typeof providerAccounts.$inferSelect;

export type ProviderAccountAdapterInput = Pick<
  ProviderAccountRow,
  'id' | 'providerType' | 'credentialsEncrypted' | 'configJson'
>;

export interface ProviderAdapterDeps {
  masterKey?: string;
  decryptedCredentials?: string | Record<string, unknown> | null;
  fetchImpl?: typeof fetch;
  logger?: Logger;
  db?: AppDb;
}

export interface ProviderFactoryInput {
  account: ProviderAccountAdapterInput;
  config: Record<string, unknown>;
  credentials: string | Record<string, unknown> | null;
  deps: ProviderAdapterDeps;
}

export type ProviderAdapterFactory = (
  input: ProviderFactoryInput,
) => ProbeProviderAdapter | Promise<ProbeProviderAdapter>;

export interface ProviderGuardResult {
  allowed: boolean;
  halfOpen?: boolean;
  reason?: 'not_found' | 'disabled' | PauseReason;
  pausedUntil?: number | null;
}

export interface ProviderErrorRecordResult {
  found: boolean;
  consecutiveApiErrors: number;
  pauseReason: PauseReason | null;
  pausedUntil: number | null;
}

export interface ProviderSuccessRecordResult {
  found: boolean;
  usedTodayCredits: number;
  usedTodayDate: string | null;
  pauseReason: PauseReason | null;
  pausedUntil: number | null;
}

export function providerAccountCredentialsAad(accountId: string): string {
  return `provider_accounts:${accountId}:credentials`;
}

export function selfHostedAgentSecretAad(agentId: string): string {
  return `self_hosted_agents:${agentId}:secret`;
}

export function formatUtcDate(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

export function nextUtcMidnightMs(nowMs: number): number {
  const date = new Date(nowMs);
  return Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() + 1, 0, 0, 0, 0);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseConfigJson(
  raw: string | null | undefined,
  providerType?: ProviderType,
): Record<string, unknown> {
  if (!raw || raw.trim().length === 0) {
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new ProviderError('PROVIDER_OUTAGE', 'Invalid provider config_json: malformed JSON', {
      providerType,
      cause: err,
    });
  }
  if (!isPlainObject(parsed)) {
    throw new ProviderError('PROVIDER_OUTAGE', 'Invalid provider config_json: expected JSON object', {
      providerType,
    });
  }
  return parsed;
}

function parseDecryptedCredentials(raw: string): string | Record<string, unknown> {
  const trimmed = raw.trim();
  if (trimmed.startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (isPlainObject(parsed)) {
        return parsed;
      }
    } catch {
      // Treat non-JSON brace-prefixed secrets as raw credential strings.
    }
  }
  return raw;
}

function extractGlobalpingToken(
  credentials: string | Record<string, unknown> | null,
): string | null {
  if (typeof credentials === 'string') {
    const trimmed = credentials.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (isPlainObject(credentials)) {
    const candidate =
      typeof credentials.token === 'string'
        ? credentials.token
        : typeof credentials.apiKey === 'string'
          ? credentials.apiKey
          : null;
    if (candidate) {
      const trimmed = candidate.trim();
      return trimmed.length > 0 ? trimmed : null;
    }
  }
  return null;
}

function extractBtProbeApiKey(
  credentials: string | Record<string, unknown> | null,
): string | null {
  if (typeof credentials === 'string') {
    const trimmed = credentials.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (isPlainObject(credentials)) {
    for (const key of ['apiKey', 'api_key', 'key', 'token'] as const) {
      const candidate = credentials[key];
      if (typeof candidate === 'string') {
        const trimmed = candidate.trim();
        if (trimmed.length > 0) {
          return trimmed;
        }
      }
    }
  }
  return null;
}

const providerFactories = new Map<ProviderType, ProviderAdapterFactory>();

providerFactories.set('globalping', ({ config, credentials, deps }) => {
  const token = extractGlobalpingToken(credentials);
  const baseUrl =
    typeof config.baseUrl === 'string' && config.baseUrl.trim().length > 0
      ? config.baseUrl.trim()
      : undefined;

  return new GlobalpingAdapter({
    token,
    baseUrl,
    fetchImpl: deps.fetchImpl,
    logger: deps.logger,
  });
});

export function extractBtProbeDefaultNodeIds(config: Record<string, unknown>): string[] {
  const rawList = Array.isArray(config.selectedNodeIds)
    ? config.selectedNodeIds
    : Array.isArray(config.defaultProbeCodes)
      ? config.defaultProbeCodes
      : Array.isArray(config.nodeIds)
        ? config.nodeIds
        : [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const entry of rawList) {
    const rawStr =
      typeof entry === 'number' && Number.isSafeInteger(entry)
        ? String(entry)
        : typeof entry === 'string'
          ? entry.trim()
          : '';
    if (!rawStr) continue;
    const normalized = rawStr.toLowerCase().startsWith('bt:') ? rawStr.slice(3).trim() : rawStr;
    if (/^-?[1-9]\d*$/.test(normalized) && !seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return out;
}

export function extractProviderIpv6Mode(
  config: Record<string, unknown>,
  providerType: ProviderType | string,
): Ipv6Mode {
  const parsed = Ipv6ModeSchema.safeParse(config.ipv6Mode);
  if (parsed.success) {
    return parsed.data;
  }
  if (providerType === 'globalping' || providerType === 'self_hosted') {
    return 'native_param';
  }
  if (config.supportsIpv6 === true) {
    return 'native_param';
  }
  return 'disabled';
}

export function extractProviderIpv6SupportedProbeCodes(
  config: Record<string, unknown>,
  providerType: ProviderType | string,
): string[] {
  if (!Array.isArray(config.ipv6SupportedProbeCodes)) {
    return [];
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const entry of config.ipv6SupportedProbeCodes) {
    const rawStr =
      typeof entry === 'number' && Number.isSafeInteger(entry)
        ? String(entry)
        : typeof entry === 'string'
          ? entry.trim()
          : '';
    if (!rawStr) continue;
    const normalized =
      providerType === 'bt_probe' && rawStr.toLowerCase().startsWith('bt:')
        ? rawStr.slice(3).trim()
        : providerType === 'tcptest' && rawStr.toLowerCase().startsWith('tcpt:')
          ? rawStr.slice(5).trim()
          : rawStr;
    if (!normalized) continue;
    if (providerType === 'bt_probe' && !/^-?[1-9]\d*$/.test(normalized)) {
      continue;
    }
    if (!seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return out;
}

async function loadCachedProbesForAccount(
  db: AppDb,
  accountId: string,
): Promise<
  Array<{
    probeCode: string;
    displayName: string;
    probeGroup: ProbeGroup;
    supportsIpv6: boolean;
    online: boolean;
  }> | undefined
> {
  const rows = await db
    .select({
      probeCode: probeCatalogCache.probeCode,
      displayName: probeCatalogCache.displayName,
      probeGroup: probeCatalogCache.probeGroup,
      supportsIpv6: probeCatalogCache.supportsIpv6,
      online: probeCatalogCache.online,
    })
    .from(probeCatalogCache)
    .where(eq(probeCatalogCache.providerAccountId, accountId))
    .all();

  if (rows.length === 0) {
    return undefined;
  }

  const cachedProbes: Array<{
    probeCode: string;
    displayName: string;
    probeGroup: ProbeGroup;
    supportsIpv6: boolean;
    online: boolean;
  }> = [];
  for (const row of rows) {
    const parsedGroup = ProbeGroupSchema.safeParse(row.probeGroup);
    if (parsedGroup.success) {
      cachedProbes.push({
        probeCode: row.probeCode,
        displayName: row.displayName,
        probeGroup: parsedGroup.data,
        supportsIpv6: row.supportsIpv6 === 1,
        online: row.online !== 0,
      });
    }
  }
  return cachedProbes.length > 0 ? cachedProbes : undefined;
}

providerFactories.set('bt_probe', async ({ account, config, credentials, deps }) => {
  const apiKey = extractBtProbeApiKey(credentials);
  const baseUrl =
    typeof config.baseUrl === 'string' && config.baseUrl.trim().length > 0
      ? config.baseUrl.trim()
      : undefined;
  const defaultProbeCodes = extractBtProbeDefaultNodeIds(config);
  const ipv6Mode = extractProviderIpv6Mode(config, 'bt_probe');
  const ipv6SupportedProbeCodes = extractProviderIpv6SupportedProbeCodes(config, 'bt_probe');

  const cachedProbes =
    deps.db && (defaultProbeCodes.length === 0 || ipv6Mode !== 'disabled')
      ? await loadCachedProbesForAccount(deps.db, account.id)
      : undefined;

  return new BtProbeAdapter({
    apiKey,
    baseUrl,
    supportsIdempotencyKey:
      typeof config.supportsIdempotencyKey === 'boolean'
        ? config.supportsIdempotencyKey
        : undefined,
    supportsCustomSniTls:
      typeof config.supportsCustomSniTls === 'boolean' ? config.supportsCustomSniTls : undefined,
    supportsIpv6: typeof config.supportsIpv6 === 'boolean' ? config.supportsIpv6 : undefined,
    ipv6Mode,
    ipv6SupportedProbeCodes:
      ipv6SupportedProbeCodes.length > 0 ? ipv6SupportedProbeCodes : undefined,
    returnsConnectedIp:
      typeof config.returnsConnectedIp === 'boolean' ? config.returnsConnectedIp : undefined,
    resultTtlSec: typeof config.resultTtlSec === 'number' ? config.resultTtlSec : undefined,
    recommendedMinPollSec:
      typeof config.recommendedMinPollSec === 'number' ? config.recommendedMinPollSec : undefined,
    auth: isPlainObject(config.auth) ? (config.auth as Partial<BtProbeAuthConfig>) : undefined,
    endpoints: isPlainObject(config.endpoints)
      ? (config.endpoints as Partial<BtProbeEndpointConfig>)
      : undefined,
    mapper: isPlainObject(config.mapper)
      ? (config.mapper as Partial<BtProbeFieldMapper>)
      : undefined,
    defaultProbeCodes: defaultProbeCodes.length > 0 ? defaultProbeCodes : undefined,
    cachedProbes,
    fetchImpl: deps.fetchImpl,
    logger: deps.logger,
  });
});

providerFactories.set('tcptest', async ({ account, config, credentials, deps }) => {
  const apiKey = extractBtProbeApiKey(credentials);
  const baseUrl =
    typeof config.baseUrl === 'string' && config.baseUrl.trim().length > 0
      ? config.baseUrl.trim()
      : undefined;
  const ipv6Mode = extractProviderIpv6Mode(config, 'tcptest');
  const ipv6SupportedProbeCodes = extractProviderIpv6SupportedProbeCodes(config, 'tcptest');
  const cachedProbes =
    deps.db && ipv6Mode !== 'disabled'
      ? await loadCachedProbesForAccount(deps.db, account.id)
      : undefined;

  return new TcpTestAdapter({
    apiKey,
    baseUrl,
    supportsIdempotencyKey:
      typeof config.supportsIdempotencyKey === 'boolean'
        ? config.supportsIdempotencyKey
        : undefined,
    supportsCustomSniTls:
      typeof config.supportsCustomSniTls === 'boolean' ? config.supportsCustomSniTls : undefined,
    supportsIpv6: typeof config.supportsIpv6 === 'boolean' ? config.supportsIpv6 : undefined,
    ipv6Mode,
    ipv6SupportedProbeCodes:
      ipv6SupportedProbeCodes.length > 0 ? ipv6SupportedProbeCodes : undefined,
    returnsConnectedIp:
      typeof config.returnsConnectedIp === 'boolean' ? config.returnsConnectedIp : undefined,
    resultTtlSec: typeof config.resultTtlSec === 'number' ? config.resultTtlSec : undefined,
    recommendedMinPollSec:
      typeof config.recommendedMinPollSec === 'number' ? config.recommendedMinPollSec : undefined,
    auth: isPlainObject(config.auth) ? (config.auth as Partial<TcpTestAuthConfig>) : undefined,
    endpoints: isPlainObject(config.endpoints)
      ? (config.endpoints as Partial<TcpTestEndpointConfig>)
      : undefined,
    mapper: isPlainObject(config.mapper)
      ? (config.mapper as Partial<TcpTestFieldMapper>)
      : undefined,
    cachedProbes,
    fetchImpl: deps.fetchImpl,
    logger: deps.logger,
  });
});

providerFactories.set('self_hosted', async ({ account, deps }) => {
  if (!deps.db) {
    throw new ProviderError(
      'PROVIDER_OUTAGE',
      `Missing db dependency to load self-hosted agents for provider account ${account.id}`,
      { providerType: 'self_hosted' },
    );
  }

  const rows = await deps.db
    .select()
    .from(selfHostedAgents)
    .where(
      and(eq(selfHostedAgents.providerAccountId, account.id), eq(selfHostedAgents.enabled, 1)),
    )
    .orderBy(asc(selfHostedAgents.createdAt), asc(selfHostedAgents.id))
    .all();

  const agents: SelfHostedAgentConfig[] = [];
  for (const row of rows) {
    const isOnline = row.online === 1;
    let secret = '';

    if (isOnline && row.secretEncrypted && row.secretEncrypted.trim().length > 0) {
      if (!deps.masterKey) {
        throw new ProviderError(
          'PROVIDER_OUTAGE',
          `Missing masterKey to decrypt secret for self-hosted agent ${row.id}`,
          { providerType: 'self_hosted' },
        );
      }
      try {
        secret = await decryptSecret(
          deps.masterKey,
          row.secretEncrypted,
          selfHostedAgentSecretAad(row.id),
        );
      } catch (err) {
        throw new ProviderError(
          'PROVIDER_OUTAGE',
          `Failed to decrypt secret for self-hosted agent ${row.id}`,
          {
            providerType: 'self_hosted',
            cause: err,
          },
        );
      }
    }

    const probeGroup: ProbeGroup = ProbeGroupSchema.safeParse(row.probeGroup).success
      ? (row.probeGroup as ProbeGroup)
      : 'other';

    agents.push({
      id: row.id,
      name: row.name,
      baseUrl: row.baseUrl,
      secret,
      probeGroup,
      country: row.country,
      region: row.region,
      isp: row.isp,
      supportsIpv6: row.supportsIpv6 === 1,
      supportsIcmp: row.supportsIcmp === 1,
      supportsCustomSniTls: row.supportsCustomSniTls === 1,
      enabled: true,
      online: isOnline,
    });
  }

  return new SelfHostedFleetAdapter({
    agents,
    fetchImpl: deps.fetchImpl,
    logger: deps.logger,
  });
});

export function registerProviderFactory(
  providerType: ProviderType,
  factory: ProviderAdapterFactory,
): void {
  providerFactories.set(providerType, factory);
}

export function unregisterProviderFactory(providerType: ProviderType): boolean {
  return providerFactories.delete(providerType);
}

export function hasProviderFactory(providerType: string): boolean {
  return providerFactories.has(providerType as ProviderType);
}

export async function getProviderAdapter(
  account: ProviderAccountAdapterInput,
  deps: ProviderAdapterDeps = {},
): Promise<ProbeProviderAdapter> {
  const providerType = account.providerType as ProviderType;
  const factory = providerFactories.get(providerType);
  if (!factory) {
    throw new ProviderError(
      'PROBE_UNAVAILABLE',
      `Unsupported or unregistered provider type: ${account.providerType}`,
    );
  }

  const config = parseConfigJson(account.configJson, providerType);

  let credentials: string | Record<string, unknown> | null = null;
  if (deps.decryptedCredentials !== undefined) {
    credentials = deps.decryptedCredentials;
  } else if (account.credentialsEncrypted && account.credentialsEncrypted.trim().length > 0) {
    if (!deps.masterKey) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Missing masterKey to decrypt credentials for provider account ${account.id}`,
        { providerType },
      );
    }
    let plaintext: string;
    try {
      plaintext = await decryptSecret(
        deps.masterKey,
        account.credentialsEncrypted,
        providerAccountCredentialsAad(account.id),
      );
    } catch (err) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Failed to decrypt credentials for provider account ${account.id}`,
        {
          providerType,
          cause: err,
        },
      );
    }
    credentials = parseDecryptedCredentials(plaintext);
  }

  return await factory({
    account,
    config,
    credentials,
    deps,
  });
}

function asPauseReason(value: string | null | undefined): PauseReason | null {
  if (value === 'daily_budget' || value === 'quota_exhausted' || value === 'circuit_open') {
    return value;
  }
  return null;
}

function evaluateAccountGuard(account: ProviderAccountRow, nowMs: number): ProviderGuardResult {
  if (!account.enabled) {
    return { allowed: false, reason: 'disabled' };
  }

  const pauseReason = asPauseReason(account.pauseReason);
  const pausedUntil = account.pausedUntil;

  if (pauseReason === 'quota_exhausted') {
    if (pausedUntil === null || pausedUntil > nowMs) {
      return {
        allowed: false,
        reason: 'quota_exhausted',
        pausedUntil,
      };
    }
  } else if (pauseReason === 'daily_budget') {
    if (pausedUntil === null || pausedUntil > nowMs) {
      return {
        allowed: false,
        reason: 'daily_budget',
        pausedUntil,
      };
    }
  } else if (pauseReason === 'circuit_open') {
    if (pausedUntil !== null && pausedUntil <= nowMs) {
      // Allow half-open probe; circuit_open is cleared only once recordProviderSuccess runs.
      return { allowed: true, halfOpen: true };
    }
    return {
      allowed: false,
      reason: 'circuit_open',
      pausedUntil,
    };
  }

  return {
    allowed: true,
    halfOpen: false,
  };
}

export async function checkProviderBudgetAndCircuit(
  db: AppDb,
  accountId: string,
  nowMs: number = Date.now(),
): Promise<ProviderGuardResult> {
  const initial = await db
    .select()
    .from(providerAccounts)
    .where(eq(providerAccounts.id, accountId))
    .get();

  if (!initial) {
    return { allowed: false, reason: 'not_found' };
  }

  if (!initial.enabled) {
    return { allowed: false, reason: 'disabled' };
  }

  const todayUtc = formatUtcDate(nowMs);
  const nextMidnight = nextUtcMidnightMs(nowMs);
  const initialPause = asPauseReason(initial.pauseReason);

  const needsRollover = initial.usedTodayDate !== null && initial.usedTodayDate < todayUtc;
  const needsExpiredDailyBudgetClear =
    initialPause === 'daily_budget' &&
    ((initial.pausedUntil !== null && initial.pausedUntil <= nowMs) ||
      (needsRollover && initial.pausedUntil === null));
  const needsExpiredQuotaClear =
    initialPause === 'quota_exhausted' &&
    initial.pausedUntil !== null &&
    initial.pausedUntil <= nowMs;
  const projectedUsed = needsRollover ? 0 : initial.usedTodayCredits;
  const needsDailyBudgetTrip =
    initialPause !== 'quota_exhausted' &&
    initial.dailyBudgetCredits !== null &&
    initial.dailyBudgetCredits >= 0 &&
    projectedUsed >= initial.dailyBudgetCredits &&
    !(
      initialPause === 'daily_budget' &&
      (initial.pausedUntil === null || initial.pausedUntil > nowMs)
    );

  if (
    !needsRollover &&
    !needsExpiredDailyBudgetClear &&
    !needsExpiredQuotaClear &&
    !needsDailyBudgetTrip
  ) {
    return evaluateAccountGuard(initial, nowMs);
  }

  // Evaluate transitions atomically against the live D1 row so concurrent writers
  // cannot lose credit updates or overwrite quota_exhausted.
  const isRolloverSql = sql`(${providerAccounts.usedTodayDate} IS NOT NULL AND ${providerAccounts.usedTodayDate} < ${todayUtc})`;
  const resetUsedSql = sql`(${isRolloverSql} OR (${providerAccounts.pauseReason} = 'daily_budget' AND ${providerAccounts.pausedUntil} IS NOT NULL AND ${providerAccounts.pausedUntil} <= ${nowMs} AND ${providerAccounts.usedTodayDate} IS NULL))`;
  const nextUsedSql = sql`(CASE WHEN ${resetUsedSql} THEN 0 ELSE ${providerAccounts.usedTodayCredits} END)`;
  const nextDateSql = sql`(CASE
    WHEN ${isRolloverSql} THEN ${todayUtc}
    WHEN ${providerAccounts.usedTodayDate} IS NULL THEN ${todayUtc}
    ELSE ${providerAccounts.usedTodayDate}
  END)`;
  const effectiveNextMidnightSql = sql`(CASE
    WHEN ${providerAccounts.usedTodayDate} IS NOT NULL AND ${providerAccounts.usedTodayDate} > ${todayUtc}
      THEN CAST(strftime('%s', date(${providerAccounts.usedTodayDate}, '+1 day')) AS INTEGER) * 1000
    ELSE ${nextMidnight}
  END)`;
  const budgetExceededSql = sql`(${providerAccounts.dailyBudgetCredits} IS NOT NULL AND ${providerAccounts.dailyBudgetCredits} >= 0 AND ${nextUsedSql} >= ${providerAccounts.dailyBudgetCredits})`;
  const dailyBudgetExpiredSql = sql`(${providerAccounts.pauseReason} = 'daily_budget' AND ((${providerAccounts.pausedUntil} IS NOT NULL AND ${providerAccounts.pausedUntil} <= ${nowMs}) OR (${isRolloverSql} AND ${providerAccounts.pausedUntil} IS NULL)))`;
  const quotaExpiredSql = sql`(${providerAccounts.pauseReason} = 'quota_exhausted' AND ${providerAccounts.pausedUntil} IS NOT NULL AND ${providerAccounts.pausedUntil} <= ${nowMs})`;
  const canTripDailyBudgetSql = sql`((${providerAccounts.pauseReason} IS NULL OR (${providerAccounts.pauseReason} = 'circuit_open' AND ${providerAccounts.pausedUntil} IS NOT NULL AND ${providerAccounts.pausedUntil} <= ${nowMs})) AND ${budgetExceededSql})`;

  const updated = await db
    .update(providerAccounts)
    .set({
      usedTodayCredits: nextUsedSql,
      usedTodayDate: nextDateSql,
      pauseReason: sql`CASE
        WHEN ${providerAccounts.pauseReason} = 'quota_exhausted' AND (${providerAccounts.pausedUntil} IS NULL OR ${providerAccounts.pausedUntil} > ${nowMs}) THEN 'quota_exhausted'
        WHEN ${quotaExpiredSql} THEN CASE WHEN ${budgetExceededSql} THEN 'daily_budget' ELSE NULL END
        WHEN ${dailyBudgetExpiredSql} THEN CASE WHEN ${budgetExceededSql} THEN 'daily_budget' ELSE NULL END
        WHEN ${providerAccounts.pauseReason} = 'daily_budget' THEN 'daily_budget'
        WHEN ${providerAccounts.pauseReason} = 'circuit_open' AND (${providerAccounts.pausedUntil} IS NULL OR ${providerAccounts.pausedUntil} > ${nowMs}) THEN 'circuit_open'
        WHEN ${budgetExceededSql} THEN 'daily_budget'
        ELSE ${providerAccounts.pauseReason}
      END`,
      pausedUntil: sql`CASE
        WHEN ${providerAccounts.pauseReason} = 'quota_exhausted' AND (${providerAccounts.pausedUntil} IS NULL OR ${providerAccounts.pausedUntil} > ${nowMs}) THEN ${providerAccounts.pausedUntil}
        WHEN ${quotaExpiredSql} THEN CASE WHEN ${budgetExceededSql} THEN ${effectiveNextMidnightSql} ELSE NULL END
        WHEN ${dailyBudgetExpiredSql} THEN CASE WHEN ${budgetExceededSql} THEN ${effectiveNextMidnightSql} ELSE NULL END
        WHEN ${providerAccounts.pauseReason} = 'daily_budget' THEN ${providerAccounts.pausedUntil}
        WHEN ${providerAccounts.pauseReason} = 'circuit_open' AND (${providerAccounts.pausedUntil} IS NULL OR ${providerAccounts.pausedUntil} > ${nowMs}) THEN ${providerAccounts.pausedUntil}
        WHEN ${budgetExceededSql} THEN ${effectiveNextMidnightSql}
        ELSE ${providerAccounts.pausedUntil}
      END`,
      updatedAt: sql`CASE WHEN ${providerAccounts.updatedAt} > ${nowMs} THEN ${providerAccounts.updatedAt} ELSE ${nowMs} END`,
    })
    .where(
      and(
        eq(providerAccounts.id, accountId),
        eq(providerAccounts.enabled, 1),
        sql`(${isRolloverSql} OR ${dailyBudgetExpiredSql} OR ${quotaExpiredSql} OR ${canTripDailyBudgetSql})`,
      ),
    )
    .returning()
    .get();

  const current =
    updated ??
    (await db.select().from(providerAccounts).where(eq(providerAccounts.id, accountId)).get());

  if (!current) {
    return { allowed: false, reason: 'not_found' };
  }

  return evaluateAccountGuard(current, nowMs);
}

export async function recordProviderError(
  db: AppDb,
  accountId: string,
  errCode: ProviderErrorCode,
  nowMs: number = Date.now(),
): Promise<ProviderErrorRecordResult> {
  if (errCode === 'PROVIDER_QUOTA_EXHAUSTED') {
    const updated = await db
      .update(providerAccounts)
      .set({
        pauseReason: 'quota_exhausted',
        pausedUntil: null,
        updatedAt: sql`CASE WHEN ${providerAccounts.updatedAt} > ${nowMs} THEN ${providerAccounts.updatedAt} ELSE ${nowMs} END`,
      })
      .where(eq(providerAccounts.id, accountId))
      .returning()
      .get();

    if (!updated) {
      return { found: false, consecutiveApiErrors: 0, pauseReason: null, pausedUntil: null };
    }

    return {
      found: true,
      consecutiveApiErrors: updated.consecutiveApiErrors,
      pauseReason: asPauseReason(updated.pauseReason),
      pausedUntil: updated.pausedUntil,
    };
  }

  if (!CIRCUIT_ERROR_CODES.has(errCode)) {
    const existing = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, accountId))
      .get();
    if (!existing) {
      return { found: false, consecutiveApiErrors: 0, pauseReason: null, pausedUntil: null };
    }
    return {
      found: true,
      consecutiveApiErrors: existing.consecutiveApiErrors,
      pauseReason: asPauseReason(existing.pauseReason),
      pausedUntil: existing.pausedUntil,
    };
  }

  const circuitUntil = nowMs + CIRCUIT_BREAKER_COOLDOWN_MS;
  const updated = await db
    .update(providerAccounts)
    .set({
      consecutiveApiErrors: sql`${providerAccounts.consecutiveApiErrors} + 1`,
      pauseReason: sql`CASE
        WHEN ${providerAccounts.pauseReason} = 'quota_exhausted' THEN 'quota_exhausted'
        WHEN ${providerAccounts.pauseReason} = 'daily_budget' AND (${providerAccounts.pausedUntil} IS NULL OR ${providerAccounts.pausedUntil} > ${nowMs}) THEN 'daily_budget'
        WHEN ${providerAccounts.consecutiveApiErrors} + 1 >= ${CIRCUIT_BREAKER_THRESHOLD} THEN 'circuit_open'
        ELSE ${providerAccounts.pauseReason}
      END`,
      pausedUntil: sql`CASE
        WHEN ${providerAccounts.pauseReason} = 'quota_exhausted' THEN ${providerAccounts.pausedUntil}
        WHEN ${providerAccounts.pauseReason} = 'daily_budget' AND (${providerAccounts.pausedUntil} IS NULL OR ${providerAccounts.pausedUntil} > ${nowMs}) THEN ${providerAccounts.pausedUntil}
        WHEN ${providerAccounts.consecutiveApiErrors} + 1 >= ${CIRCUIT_BREAKER_THRESHOLD} THEN ${circuitUntil}
        ELSE ${providerAccounts.pausedUntil}
      END`,
      updatedAt: sql`CASE WHEN ${providerAccounts.updatedAt} > ${nowMs} THEN ${providerAccounts.updatedAt} ELSE ${nowMs} END`,
    })
    .where(eq(providerAccounts.id, accountId))
    .returning()
    .get();

  if (!updated) {
    return { found: false, consecutiveApiErrors: 0, pauseReason: null, pausedUntil: null };
  }

  return {
    found: true,
    consecutiveApiErrors: updated.consecutiveApiErrors,
    pauseReason: asPauseReason(updated.pauseReason),
    pausedUntil: updated.pausedUntil,
  };
}

export async function recordProviderSuccess(
  db: AppDb,
  accountId: string,
  nowMs: number = Date.now(),
  creditsUsed: number = 0,
): Promise<ProviderSuccessRecordResult> {
  const delta = Number.isFinite(creditsUsed) ? Math.max(0, Math.trunc(creditsUsed)) : 0;
  const todayUtc = formatUtcDate(nowMs);
  const nextMidnight = nextUtcMidnightMs(nowMs);

  const isRolloverSql = sql`(${providerAccounts.usedTodayDate} IS NOT NULL AND ${providerAccounts.usedTodayDate} < ${todayUtc})`;
  const nextUsedExpr = sql`(CASE
    WHEN ${isRolloverSql} THEN ${delta}
    ELSE ${providerAccounts.usedTodayCredits} + ${delta}
  END)`;
  const nextDateExpr = sql`(CASE
    WHEN ${providerAccounts.usedTodayDate} IS NULL OR ${providerAccounts.usedTodayDate} < ${todayUtc}
      THEN ${todayUtc}
    ELSE ${providerAccounts.usedTodayDate}
  END)`;
  const effectiveNextMidnightExpr = sql`(CASE
    WHEN ${providerAccounts.usedTodayDate} IS NOT NULL AND ${providerAccounts.usedTodayDate} > ${todayUtc}
      THEN CAST(strftime('%s', date(${providerAccounts.usedTodayDate}, '+1 day')) AS INTEGER) * 1000
    ELSE ${nextMidnight}
  END)`;

  const updated = await db
    .update(providerAccounts)
    .set({
      consecutiveApiErrors: 0,
      usedTodayCredits: nextUsedExpr,
      usedTodayDate: nextDateExpr,
      pauseReason: sql`CASE
        WHEN ${providerAccounts.pauseReason} = 'quota_exhausted' THEN 'quota_exhausted'
        WHEN ${providerAccounts.dailyBudgetCredits} IS NOT NULL AND ${providerAccounts.dailyBudgetCredits} >= 0 AND ${nextUsedExpr} >= ${providerAccounts.dailyBudgetCredits} THEN 'daily_budget'
        WHEN ${providerAccounts.pauseReason} = 'circuit_open' THEN NULL
        WHEN ${providerAccounts.pauseReason} = 'daily_budget' AND (
          ${isRolloverSql}
          OR (${providerAccounts.pausedUntil} IS NOT NULL AND ${providerAccounts.pausedUntil} <= ${nowMs})
        ) THEN NULL
        ELSE ${providerAccounts.pauseReason}
      END`,
      pausedUntil: sql`CASE
        WHEN ${providerAccounts.pauseReason} = 'quota_exhausted' THEN ${providerAccounts.pausedUntil}
        WHEN ${providerAccounts.dailyBudgetCredits} IS NOT NULL AND ${providerAccounts.dailyBudgetCredits} >= 0 AND ${nextUsedExpr} >= ${providerAccounts.dailyBudgetCredits} THEN ${effectiveNextMidnightExpr}
        WHEN ${providerAccounts.pauseReason} = 'circuit_open' THEN NULL
        WHEN ${providerAccounts.pauseReason} = 'daily_budget' AND (
          ${isRolloverSql}
          OR (${providerAccounts.pausedUntil} IS NOT NULL AND ${providerAccounts.pausedUntil} <= ${nowMs})
        ) THEN NULL
        ELSE ${providerAccounts.pausedUntil}
      END`,
      updatedAt: sql`CASE WHEN ${providerAccounts.updatedAt} > ${nowMs} THEN ${providerAccounts.updatedAt} ELSE ${nowMs} END`,
    })
    .where(eq(providerAccounts.id, accountId))
    .returning()
    .get();

  if (!updated) {
    return {
      found: false,
      usedTodayCredits: 0,
      usedTodayDate: null,
      pauseReason: null,
      pausedUntil: null,
    };
  }

  return {
    found: true,
    usedTodayCredits: updated.usedTodayCredits,
    usedTodayDate: updated.usedTodayDate,
    pauseReason: asPauseReason(updated.pauseReason),
    pausedUntil: updated.pausedUntil,
  };
}
