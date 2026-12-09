import {
  Ipv6ModeSchema,
  ProbeGroupSchema,
  ProviderTypeSchema,
  type ProviderType,
} from '@nodecheck/shared';
import { and, asc, desc, eq } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import { probeCatalogCache, providerAccounts, selfHostedAgents } from '../../db/schema';
import {
  getProviderAdapter,
  hasProviderFactory,
  providerAccountCredentialsAad,
} from '../../providers/registry';
import { isProviderError, type ProviderCapabilities } from '../../providers/types';
import { decryptSecret, encryptSecret, maskSecret } from '../../security/crypto';
import { redactSensitive } from '../../security/redact';
import { safeFetchWithRedirects } from '../../security/ssrf';
import {
  ApiError,
  type ApiAppEnv,
  assertSafePublicUrlNoCredentials,
  bytesToHex,
  chunkArray,
  formatSafeBaseUrl,
  maskCredentialsPlaintext,
  maskSensitiveRecord,
  ok,
  parseJsonBody,
  parseJsonSafe,
  parseQuery,
  recordAuditLog,
} from '../helpers';

const D1_PROBE_INSERT_CHUNK_SIZE = 8; // 8 * 11 cols = 88 bound params (< 100 D1 limit)

const DEFAULT_CAPABILITIES_BY_TYPE: Record<ProviderType, ProviderCapabilities> = {
  globalping: {
    supportsTcpPing: true,
    supportsIcmpPing: true,
    supportsDns: true,
    supportsCustomSniTls: false,
    supportsIpv6: true,
    returnsConnectedIp: true,
    supportsIdempotencyKey: false,
    billingModel: 'free_rate_limited',
    resultTtlSec: null,
    recommendedMinPollSec: 2,
  },
  self_hosted: {
    supportsTcpPing: true,
    supportsIcmpPing: true,
    supportsDns: true,
    supportsCustomSniTls: true,
    supportsIpv6: true,
    returnsConnectedIp: true,
    supportsIdempotencyKey: true,
    billingModel: 'self_hosted_zero',
    resultTtlSec: null,
    recommendedMinPollSec: 10,
  },
  bt_probe: {
    supportsTcpPing: true,
    supportsIcmpPing: true,
    supportsDns: true,
    supportsCustomSniTls: false,
    supportsIpv6: false,
    returnsConnectedIp: true,
    supportsIdempotencyKey: true,
    billingModel: 'per_probe_credit',
    resultTtlSec: 1800,
    recommendedMinPollSec: 10,
  },
  tcptest: {
    supportsTcpPing: true,
    supportsIcmpPing: true,
    supportsDns: true,
    supportsCustomSniTls: false,
    supportsIpv6: false,
    returnsConnectedIp: true,
    supportsIdempotencyKey: false,
    billingModel: 'per_probe_credit',
    resultTtlSec: 1800,
    recommendedMinPollSec: 10,
  },
};

const CredentialsInputSchema = z.union([
  z.string().min(1).max(4096),
  z.record(z.string(), z.unknown()),
]);

const CreateProviderBodySchema = z.object({
  providerType: ProviderTypeSchema,
  name: z.string().trim().min(1).max(120),
  enabled: z.boolean().default(true),
  priority: z.number().int().min(1).max(1000).default(100),
  credentials: CredentialsInputSchema.nullable().optional(),
  config: z.record(z.string(), z.unknown()).default({}),
  capabilities: z.record(z.string(), z.unknown()).optional(),
  dailyBudgetCredits: z.number().int().min(0).nullable().optional(),
});

const PatchProviderBodySchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  enabled: z.boolean().optional(),
  priority: z.number().int().min(1).max(1000).optional(),
  credentials: CredentialsInputSchema.nullable().optional(),
  config: z.record(z.string(), z.unknown()).optional(),
  capabilities: z.record(z.string(), z.unknown()).optional(),
  dailyBudgetCredits: z.number().int().min(0).nullable().optional(),
});

const ListProbesQuerySchema = z.object({
  probeGroup: ProbeGroupSchema.optional(),
});

const CreateAgentBodySchema = z.object({
  name: z.string().trim().min(1).max(120),
  baseUrl: z.string().trim().min(1).max(2048),
  secret: z.string().min(1).max(512),
  country: z.string().trim().max(64).nullable().optional(),
  region: z.string().trim().max(120).nullable().optional(),
  isp: z.string().trim().max(120).nullable().optional(),
  probeGroup: ProbeGroupSchema,
  supportsIpv6: z.boolean().default(false),
  supportsIcmp: z.boolean().default(true),
  supportsCustomSniTls: z.boolean().default(true),
  enabled: z.boolean().default(true),
});

const PatchAgentBodySchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  baseUrl: z.string().trim().min(1).max(2048).optional(),
  secret: z.string().min(1).max(512).optional(),
  country: z.string().trim().max(64).nullable().optional(),
  region: z.string().trim().max(120).nullable().optional(),
  isp: z.string().trim().max(120).nullable().optional(),
  probeGroup: ProbeGroupSchema.optional(),
  supportsIpv6: z.boolean().optional(),
  supportsIcmp: z.boolean().optional(),
  supportsCustomSniTls: z.boolean().optional(),
  enabled: z.boolean().optional(),
});

const textEncoder = new TextEncoder();

async function buildAgentHmacHeaders(secret: string, body: string): Promise<Record<string, string>> {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const nonce = bytesToHex(nonceBytes);
  const signingInput = `${timestamp}.${nonce}.${body}`;
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, textEncoder.encode(signingInput));
  return {
    'X-NC-Timestamp': timestamp,
    'X-NC-Nonce': nonce,
    'X-NC-Signature': bytesToHex(new Uint8Array(sig)),
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function mergeProviderConfig(
  existing: Record<string, unknown>,
  incoming: Record<string, unknown>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...existing };
  for (const [key, val] of Object.entries(incoming)) {
    if (val === null) {
      delete merged[key];
      continue;
    }
    const prev = existing[key];
    if (typeof val === 'string' && val.includes('****')) {
      if (typeof prev === 'string') {
        merged[key] = prev;
        continue;
      }
      throw new ApiError(
        400,
        'VALIDATION_ERROR',
        `Config field "${key}" must not contain masked placeholder values`,
      );
    }
    if (isPlainObject(val)) {
      merged[key] = mergeProviderConfig(isPlainObject(prev) ? prev : {}, val);
      continue;
    }
    merged[key] = val;
  }
  return merged;
}

function validateProviderConfigUrls(config: Record<string, unknown>): void {
  if (typeof config.baseUrl === 'string' && config.baseUrl.trim().length > 0) {
    if (config.baseUrl.includes('****')) {
      throw new ApiError(
        400,
        'VALIDATION_ERROR',
        'Provider baseUrl must not contain masked placeholder values',
      );
    }
    assertSafePublicUrlNoCredentials(config.baseUrl.trim());
  }
}

const NUMERIC_NODE_ID_RE = /^-?[1-9]\d*$/;

function normalizeNodeIdListField(
  providerType: string,
  rawList: unknown,
  fieldName: string,
): string[] {
  if (!Array.isArray(rawList)) {
    throw new ApiError(400, 'VALIDATION_ERROR', `config.${fieldName} must be an array`);
  }
  if (rawList.length > 100) {
    throw new ApiError(400, 'VALIDATION_ERROR', `config.${fieldName} cannot exceed 100 nodes`);
  }

  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const rawItem of rawList) {
    const rawStr =
      typeof rawItem === 'number' && Number.isSafeInteger(rawItem)
        ? String(rawItem)
        : typeof rawItem === 'string'
          ? rawItem.trim()
          : '';
    if (!rawStr) {
      throw new ApiError(
        400,
        'VALIDATION_ERROR',
        `config.${fieldName} entries must be non-empty node IDs`,
      );
    }
    const stripped =
      providerType === 'bt_probe' && rawStr.toLowerCase().startsWith('bt:')
        ? rawStr.slice(3).trim()
        : rawStr;
    if (providerType === 'bt_probe' && !NUMERIC_NODE_ID_RE.test(stripped)) {
      throw new ApiError(
        400,
        'VALIDATION_ERROR',
        `Invalid Baota node ID "${rawStr}": expected a non-zero integer (positive for domestic/city, negative for overseas)`,
      );
    }
    if (!seen.has(stripped)) {
      seen.add(stripped);
      normalized.push(stripped);
    }
  }
  return normalized;
}

function normalizeAndValidateProviderConfig(
  providerType: string,
  config: Record<string, unknown>,
): Record<string, unknown> {
  validateProviderConfigUrls(config);

  const out: Record<string, unknown> = { ...config };

  if (out.selectedNodeIds !== undefined) {
    out.selectedNodeIds = normalizeNodeIdListField(
      providerType,
      out.selectedNodeIds,
      'selectedNodeIds',
    );
  }

  if (out.ipv6Mode !== undefined) {
    const parsedMode = Ipv6ModeSchema.safeParse(out.ipv6Mode);
    if (!parsedMode.success) {
      throw new ApiError(
        400,
        'VALIDATION_ERROR',
        'config.ipv6Mode must be one of "disabled", "literal_pass_through", or "native_param"',
      );
    }
    out.ipv6Mode = parsedMode.data;
  }

  if (out.ipv6SupportedProbeCodes !== undefined) {
    out.ipv6SupportedProbeCodes = normalizeNodeIdListField(
      providerType,
      out.ipv6SupportedProbeCodes,
      'ipv6SupportedProbeCodes',
    );
  }

  return out;
}

export async function formatProviderRow(
  row: typeof providerAccounts.$inferSelect,
  masterKey: string,
) {
  let credentialsMasked: string | Record<string, unknown> | null = null;
  if (row.credentialsEncrypted) {
    try {
      const plaintext = await decryptSecret(
        masterKey,
        row.credentialsEncrypted,
        providerAccountCredentialsAad(row.id),
      );
      credentialsMasked = maskCredentialsPlaintext(plaintext);
    } catch {
      credentialsMasked = '****';
    }
  }

  const rawConfig = parseJsonSafe<Record<string, unknown>>(row.configJson, {});
  const safeConfig = maskSensitiveRecord(rawConfig);

  return {
    id: row.id,
    providerType: row.providerType,
    name: row.name,
    enabled: row.enabled === 1,
    priority: row.priority,
    hasSecret: Boolean(row.credentialsEncrypted),
    hasCredentials: Boolean(row.credentialsEncrypted),
    credentialsMasked,
    config: safeConfig,
    capabilities: parseJsonSafe(row.capabilitiesJson, {}),
    dailyBudgetCredits: row.dailyBudgetCredits,
    usedTodayCredits: row.usedTodayCredits,
    usedTodayDate: row.usedTodayDate,
    pauseReason: row.pauseReason,
    pausedUntil: row.pausedUntil,
    consecutiveApiErrors: row.consecutiveApiErrors,
    lastQuota: parseJsonSafe(row.lastQuotaJson, null),
    lastQuotaSyncedAt: row.lastQuotaSyncedAt,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export async function formatAgentRow(
  row: typeof selfHostedAgents.$inferSelect,
  masterKey: string,
) {
  let secretMasked = '****';
  if (row.secretEncrypted) {
    try {
      const plaintext = await decryptSecret(
        masterKey,
        row.secretEncrypted,
        `self_hosted_agents:${row.id}:secret`,
      );
      secretMasked = maskSecret(plaintext);
    } catch {
      secretMasked = '****';
    }
  }

  return {
    id: row.id,
    providerAccountId: row.providerAccountId,
    name: row.name,
    baseUrl: formatSafeBaseUrl(row.baseUrl),
    hasSecret: Boolean(row.secretEncrypted),
    secretMasked,
    country: row.country,
    region: row.region,
    isp: row.isp,
    probeGroup: row.probeGroup,
    supportsIpv6: row.supportsIpv6 === 1,
    supportsIcmp: row.supportsIcmp === 1,
    supportsCustomSniTls: row.supportsCustomSniTls === 1,
    enabled: row.enabled === 1,
    online: row.online === 1,
    lastHealthAt: row.lastHealthAt,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export function createProvidersRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  app.get('/', async (c) => {
    const db = c.get('db');
    const rows = await db
      .select()
      .from(providerAccounts)
      .orderBy(asc(providerAccounts.priority), desc(providerAccounts.createdAt))
      .all();

    const items = await Promise.all(rows.map((r) => formatProviderRow(r, c.env.APP_MASTER_KEY)));
    return ok(c, { items });
  });

  app.post('/', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, CreateProviderBodySchema);
    const nowMs = Date.now();

    const normalizedConfig = normalizeAndValidateProviderConfig(body.providerType, body.config);

    const id = `prov_${crypto.randomUUID()}`;
    let credentialsEncrypted: string | null = null;
    if (body.credentials !== undefined && body.credentials !== null) {
      const rawCred =
        typeof body.credentials === 'string'
          ? body.credentials
          : JSON.stringify(body.credentials);
      if (rawCred.trim().length > 0) {
        credentialsEncrypted = await encryptSecret(
          c.env.APP_MASTER_KEY,
          rawCred,
          providerAccountCredentialsAad(id),
        );
      }
    }

    const capabilities = body.capabilities
      ? { ...DEFAULT_CAPABILITIES_BY_TYPE[body.providerType], ...body.capabilities }
      : DEFAULT_CAPABILITIES_BY_TYPE[body.providerType];

    const inserted = await db
      .insert(providerAccounts)
      .values({
        id,
        providerType: body.providerType,
        name: body.name,
        enabled: body.enabled ? 1 : 0,
        priority: body.priority,
        credentialsEncrypted,
        configJson: JSON.stringify(normalizedConfig),
        capabilitiesJson: JSON.stringify(capabilities),
        dailyBudgetCredits: body.dailyBudgetCredits ?? null,
        usedTodayCredits: 0,
        usedTodayDate: null,
        pauseReason: null,
        pausedUntil: null,
        consecutiveApiErrors: 0,
        createdAt: nowMs,
        updatedAt: nowMs,
      })
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'provider.created',
      actor: auth.actor,
      targetType: 'provider_account',
      targetId: id,
      detail: {
        providerType: body.providerType,
        name: body.name,
        hasCredentials: credentialsEncrypted !== null,
      },
      nowMs,
    });

    return ok(c, await formatProviderRow(inserted!, c.env.APP_MASTER_KEY), 201);
  });

  app.patch('/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const body = await parseJsonBody(c, PatchProviderBodySchema);
    const nowMs = Date.now();

    const existing = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, id))
      .get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Provider account not found: ${id}`);
    }

    let configJson = existing.configJson;
    if (body.config !== undefined) {
      const existingConfig = parseJsonSafe<Record<string, unknown>>(existing.configJson, {});
      const mergedConfig = mergeProviderConfig(existingConfig, body.config);
      const normalizedConfig = normalizeAndValidateProviderConfig(
        existing.providerType,
        mergedConfig,
      );
      configJson = JSON.stringify(normalizedConfig);
    }

    let credentialsEncrypted = existing.credentialsEncrypted;
    if (body.credentials !== undefined) {
      if (body.credentials === null) {
        credentialsEncrypted = null;
      } else {
        const rawCred =
          typeof body.credentials === 'string'
            ? body.credentials
            : JSON.stringify(body.credentials);
        credentialsEncrypted =
          rawCred.trim().length > 0
            ? await encryptSecret(
                c.env.APP_MASTER_KEY,
                rawCred,
                providerAccountCredentialsAad(id),
              )
            : null;
      }
    }

    const nextDailyBudgetCredits =
      body.dailyBudgetCredits !== undefined
        ? body.dailyBudgetCredits
        : existing.dailyBudgetCredits;
    const credentialsRotated = body.credentials !== undefined && credentialsEncrypted !== null;
    const configUpdatedWhileCircuitOpen =
      body.config !== undefined && existing.pauseReason === 'circuit_open';
    const budgetLiftedWhilePaused =
      body.dailyBudgetCredits !== undefined &&
      existing.pauseReason === 'daily_budget' &&
      (nextDailyBudgetCredits === null || nextDailyBudgetCredits > existing.usedTodayCredits);

    const clearPausePatch: Partial<typeof providerAccounts.$inferInsert> =
      credentialsRotated || configUpdatedWhileCircuitOpen
        ? { pauseReason: null, pausedUntil: null, consecutiveApiErrors: 0 }
        : budgetLiftedWhilePaused
          ? { pauseReason: null, pausedUntil: null }
          : {};

    const updated = await db
      .update(providerAccounts)
      .set({
        name: body.name ?? existing.name,
        enabled: body.enabled !== undefined ? (body.enabled ? 1 : 0) : existing.enabled,
        priority: body.priority ?? existing.priority,
        credentialsEncrypted,
        configJson,
        capabilitiesJson:
          body.capabilities !== undefined
            ? JSON.stringify(body.capabilities)
            : existing.capabilitiesJson,
        dailyBudgetCredits: nextDailyBudgetCredits,
        ...clearPausePatch,
        updatedAt: nowMs,
      })
      .where(eq(providerAccounts.id, id))
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'provider.updated',
      actor: auth.actor,
      targetType: 'provider_account',
      targetId: id,
      detail: {
        name: updated!.name,
        credentialsUpdated: body.credentials !== undefined,
        ...(Object.keys(clearPausePatch).length > 0 ? { autoResumed: true } : {}),
      },
      nowMs,
    });

    return ok(c, await formatProviderRow(updated!, c.env.APP_MASTER_KEY));
  });

  app.delete('/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');

    const deleted = await db
      .delete(providerAccounts)
      .where(eq(providerAccounts.id, id))
      .returning({ id: providerAccounts.id })
      .get();
    if (!deleted) {
      throw new ApiError(404, 'NOT_FOUND', `Provider account not found: ${id}`);
    }

    await recordAuditLog(db, {
      action: 'provider.deleted',
      actor: auth.actor,
      targetType: 'provider_account',
      targetId: id,
    });

    return ok(c, { deleted: true, id });
  });

  app.post('/:id/resume', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const nowMs = Date.now();

    const existing = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, id))
      .get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Provider account not found: ${id}`);
    }

    const updated = await db
      .update(providerAccounts)
      .set({
        pauseReason: null,
        pausedUntil: null,
        consecutiveApiErrors: 0,
        updatedAt: nowMs,
      })
      .where(eq(providerAccounts.id, id))
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'provider.resumed',
      actor: auth.actor,
      targetType: 'provider_account',
      targetId: id,
      detail: {
        previousPauseReason: existing.pauseReason,
        previousConsecutiveErrors: existing.consecutiveApiErrors,
      },
      nowMs,
    });

    return ok(c, await formatProviderRow(updated!, c.env.APP_MASTER_KEY));
  });

  app.post('/:id/sync-probes', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const nowMs = Date.now();

    const account = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, id))
      .get();
    if (!account) {
      throw new ApiError(404, 'NOT_FOUND', `Provider account not found: ${id}`);
    }

    let syncedRows: Array<typeof probeCatalogCache.$inferInsert> = [];

    if (account.providerType === 'self_hosted' && !hasProviderFactory('self_hosted')) {
      const agents = await db
        .select()
        .from(selfHostedAgents)
        .where(eq(selfHostedAgents.providerAccountId, id))
        .all();
      syncedRows = agents.map((a) => ({
        id: `probe_${crypto.randomUUID()}`,
        providerAccountId: id,
        probeCode: a.id,
        displayName: a.name,
        country: a.country,
        region: a.region,
        isp: a.isp,
        probeGroup: a.probeGroup,
        supportsIpv6: a.supportsIpv6,
        online: a.online,
        syncedAt: nowMs,
      }));
    } else {
      try {
        validateProviderConfigUrls(parseJsonSafe<Record<string, unknown>>(account.configJson, {}));
        const adapter = await getProviderAdapter(account, {
          masterKey: c.env.APP_MASTER_KEY,
          db,
        });
        const probes = await adapter.listProbes({ nowMs });
        syncedRows = probes.map((p) => ({
          id: `probe_${crypto.randomUUID()}`,
          providerAccountId: id,
          probeCode: p.probeCode,
          displayName: p.displayName,
          country: p.country ?? null,
          region: p.region ?? null,
          isp: p.isp ?? null,
          probeGroup: p.probeGroup,
          supportsIpv6: p.supportsIpv6 ? 1 : 0,
          online: p.online ? 1 : 0,
          syncedAt: nowMs,
        }));
        const shouldAutoResume = account.pauseReason === 'circuit_open';
        await db
          .update(providerAccounts)
          .set({
            capabilitiesJson: JSON.stringify(adapter.getCapabilities()),
            ...(shouldAutoResume
              ? { pauseReason: null, pausedUntil: null, consecutiveApiErrors: 0 }
              : account.consecutiveApiErrors > 0 && account.pauseReason === null
                ? { consecutiveApiErrors: 0 }
                : {}),
            updatedAt: nowMs,
          })
          .where(eq(providerAccounts.id, id));
      } catch (err) {
        if (isProviderError(err)) {
          throw new ApiError(502, err.code, String(redactSensitive(err.message)));
        }
        throw err;
      }
    }

    const deleteStmt = db
      .delete(probeCatalogCache)
      .where(eq(probeCatalogCache.providerAccountId, id));
    const insertStmts = chunkArray(syncedRows, D1_PROBE_INSERT_CHUNK_SIZE).map((chunk) =>
      db.insert(probeCatalogCache).values(chunk),
    );
    const allStmts = [deleteStmt, ...insertStmts];
    for (const stmtChunk of chunkArray(allStmts, 50)) {
      const [first, ...rest] = stmtChunk;
      if (first) {
        await db.batch([first, ...rest]);
      }
    }

    await recordAuditLog(db, {
      action: 'provider.probes_synced',
      actor: auth.actor,
      targetType: 'provider_account',
      targetId: id,
      detail: { syncedCount: syncedRows.length },
      nowMs,
    });

    return ok(c, {
      providerAccountId: id,
      syncedCount: syncedRows.length,
      syncedAt: nowMs,
    });
  });

  app.post('/:id/test', async (c) => {
    const db = c.get('db');
    const id = c.req.param('id');
    const nowMs = Date.now();

    const account = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, id))
      .get();
    if (!account) {
      throw new ApiError(404, 'NOT_FOUND', `Provider account not found: ${id}`);
    }

    if (account.providerType === 'self_hosted' && !hasProviderFactory('self_hosted')) {
      const agents = await db
        .select()
        .from(selfHostedAgents)
        .where(eq(selfHostedAgents.providerAccountId, id))
        .all();
      return ok(c, {
        ok: true,
        providerType: account.providerType,
        agentCount: agents.length,
        onlineAgents: agents.filter((a) => a.enabled === 1 && a.online === 1).length,
      });
    }

    try {
      validateProviderConfigUrls(parseJsonSafe<Record<string, unknown>>(account.configJson, {}));
      const adapter = await getProviderAdapter(account, {
        masterKey: c.env.APP_MASTER_KEY,
        db,
      });
      const capabilities = adapter.getCapabilities();
      const quota = await adapter.getQuota({ nowMs });
      if (quota) {
        const shouldAutoResume =
          account.pauseReason === 'circuit_open' ||
          (account.pauseReason === 'quota_exhausted' &&
            typeof quota.remainingCredits === 'number' &&
            Number.isFinite(quota.remainingCredits) &&
            quota.remainingCredits > 0);
        await db
          .update(providerAccounts)
          .set({
            capabilitiesJson: JSON.stringify(capabilities),
            lastQuotaJson: JSON.stringify(quota),
            lastQuotaSyncedAt: nowMs,
            ...(shouldAutoResume
              ? { pauseReason: null, pausedUntil: null, consecutiveApiErrors: 0 }
              : account.consecutiveApiErrors > 0 && account.pauseReason === null
                ? { consecutiveApiErrors: 0 }
                : {}),
            updatedAt: nowMs,
          })
          .where(eq(providerAccounts.id, id));
        return ok(c, {
          ok: true,
          providerType: account.providerType,
          capabilities,
          quota,
          ...(shouldAutoResume ? { autoResumed: true } : {}),
        });
      }

      const probes = await adapter.listProbes({ nowMs });
      const shouldAutoResumeNoQuota = account.pauseReason === 'circuit_open';
      await db
        .update(providerAccounts)
        .set({
          capabilitiesJson: JSON.stringify(capabilities),
          ...(shouldAutoResumeNoQuota
            ? { pauseReason: null, pausedUntil: null, consecutiveApiErrors: 0 }
            : account.consecutiveApiErrors > 0 && account.pauseReason === null
              ? { consecutiveApiErrors: 0 }
              : {}),
          updatedAt: nowMs,
        })
        .where(eq(providerAccounts.id, id));
      return ok(c, {
        ok: true,
        providerType: account.providerType,
        capabilities,
        quota: null,
        probeCount: probes.length,
        ...(shouldAutoResumeNoQuota ? { autoResumed: true } : {}),
      });
    } catch (err) {
      if (isProviderError(err)) {
        throw new ApiError(502, err.code, String(redactSensitive(err.message)));
      }
      throw err;
    }
  });

  app.get('/:id/probes', async (c) => {
    const db = c.get('db');
    const id = c.req.param('id');
    const q = parseQuery(c, ListProbesQuerySchema);

    const account = await db
      .select({ id: providerAccounts.id })
      .from(providerAccounts)
      .where(eq(providerAccounts.id, id))
      .get();
    if (!account) {
      throw new ApiError(404, 'NOT_FOUND', `Provider account not found: ${id}`);
    }

    const whereCond = q.probeGroup
      ? and(
          eq(probeCatalogCache.providerAccountId, id),
          eq(probeCatalogCache.probeGroup, q.probeGroup),
        )
      : eq(probeCatalogCache.providerAccountId, id);

    const rows = await db
      .select()
      .from(probeCatalogCache)
      .where(whereCond)
      .orderBy(asc(probeCatalogCache.probeGroup), asc(probeCatalogCache.displayName))
      .all();

    return ok(c, {
      items: rows.map((r) => ({
        id: r.id,
        providerAccountId: r.providerAccountId,
        probeCode: r.probeCode,
        displayName: r.displayName,
        country: r.country,
        region: r.region,
        isp: r.isp,
        probeGroup: r.probeGroup,
        supportsIpv6: r.supportsIpv6 === 1,
        online: r.online === 1,
        syncedAt: r.syncedAt,
      })),
    });
  });

  // -------------------------------------------------------------------------
  // Self-hosted agents sub-routes: /api/v1/providers/:id/agents
  // -------------------------------------------------------------------------

  app.get('/:id/agents', async (c) => {
    const db = c.get('db');
    const id = c.req.param('id');

    const account = await db
      .select({ id: providerAccounts.id })
      .from(providerAccounts)
      .where(eq(providerAccounts.id, id))
      .get();
    if (!account) {
      throw new ApiError(404, 'NOT_FOUND', `Provider account not found: ${id}`);
    }

    const rows = await db
      .select()
      .from(selfHostedAgents)
      .where(eq(selfHostedAgents.providerAccountId, id))
      .orderBy(desc(selfHostedAgents.createdAt))
      .all();

    const items = await Promise.all(rows.map((r) => formatAgentRow(r, c.env.APP_MASTER_KEY)));
    return ok(c, { items });
  });

  app.post('/:id/agents', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const providerAccountId = c.req.param('id');
    const body = await parseJsonBody(c, CreateAgentBodySchema);
    const nowMs = Date.now();

    const account = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, providerAccountId))
      .get();
    if (!account) {
      throw new ApiError(404, 'NOT_FOUND', `Provider account not found: ${providerAccountId}`);
    }
    if (account.providerType !== 'self_hosted') {
      throw new ApiError(
        400,
        'INVALID_PROVIDER_TYPE',
        'Self-hosted agents can only be attached to a self_hosted provider account',
      );
    }

    // SSRF guard + disallow embedded URL credentials on agent baseUrl
    assertSafePublicUrlNoCredentials(body.baseUrl);

    const agentId = `agent_${crypto.randomUUID()}`;
    const secretEncrypted = await encryptSecret(
      c.env.APP_MASTER_KEY,
      body.secret,
      `self_hosted_agents:${agentId}:secret`,
    );

    const inserted = await db
      .insert(selfHostedAgents)
      .values({
        id: agentId,
        providerAccountId,
        name: body.name,
        baseUrl: body.baseUrl.replace(/\/+$/, ''),
        secretEncrypted,
        country: body.country ?? null,
        region: body.region ?? null,
        isp: body.isp ?? null,
        probeGroup: body.probeGroup,
        supportsIpv6: body.supportsIpv6 ? 1 : 0,
        supportsIcmp: body.supportsIcmp ? 1 : 0,
        supportsCustomSniTls: body.supportsCustomSniTls ? 1 : 0,
        enabled: body.enabled ? 1 : 0,
        online: 1,
        lastHealthAt: null,
        createdAt: nowMs,
        updatedAt: nowMs,
      })
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'self_hosted_agent.created',
      actor: auth.actor,
      targetType: 'self_hosted_agent',
      targetId: agentId,
      detail: { providerAccountId, name: body.name, probeGroup: body.probeGroup },
      nowMs,
    });

    return ok(c, await formatAgentRow(inserted!, c.env.APP_MASTER_KEY), 201);
  });

  app.patch('/:id/agents/:agentId', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const providerAccountId = c.req.param('id');
    const agentId = c.req.param('agentId');
    const body = await parseJsonBody(c, PatchAgentBodySchema);
    const nowMs = Date.now();

    const existing = await db
      .select()
      .from(selfHostedAgents)
      .where(
        and(
          eq(selfHostedAgents.id, agentId),
          eq(selfHostedAgents.providerAccountId, providerAccountId),
        ),
      )
      .get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Self-hosted agent not found: ${agentId}`);
    }

    let nextBaseUrl = existing.baseUrl;
    if (body.baseUrl !== undefined) {
      if (body.baseUrl.includes('****')) {
        throw new ApiError(
          400,
          'VALIDATION_ERROR',
          'Agent baseUrl must not contain masked placeholder values',
        );
      }
      assertSafePublicUrlNoCredentials(body.baseUrl);
      nextBaseUrl = body.baseUrl.replace(/\/+$/, '');
    }

    let nextSecretEncrypted = existing.secretEncrypted;
    if (body.secret !== undefined) {
      nextSecretEncrypted = await encryptSecret(
        c.env.APP_MASTER_KEY,
        body.secret,
        `self_hosted_agents:${agentId}:secret`,
      );
    }

    const updated = await db
      .update(selfHostedAgents)
      .set({
        name: body.name ?? existing.name,
        baseUrl: nextBaseUrl,
        secretEncrypted: nextSecretEncrypted,
        country: body.country !== undefined ? body.country : existing.country,
        region: body.region !== undefined ? body.region : existing.region,
        isp: body.isp !== undefined ? body.isp : existing.isp,
        probeGroup: body.probeGroup ?? existing.probeGroup,
        supportsIpv6:
          body.supportsIpv6 !== undefined ? (body.supportsIpv6 ? 1 : 0) : existing.supportsIpv6,
        supportsIcmp:
          body.supportsIcmp !== undefined ? (body.supportsIcmp ? 1 : 0) : existing.supportsIcmp,
        supportsCustomSniTls:
          body.supportsCustomSniTls !== undefined
            ? body.supportsCustomSniTls
              ? 1
              : 0
            : existing.supportsCustomSniTls,
        enabled: body.enabled !== undefined ? (body.enabled ? 1 : 0) : existing.enabled,
        updatedAt: nowMs,
      })
      .where(eq(selfHostedAgents.id, agentId))
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'self_hosted_agent.updated',
      actor: auth.actor,
      targetType: 'self_hosted_agent',
      targetId: agentId,
      detail: { providerAccountId, secretUpdated: body.secret !== undefined },
      nowMs,
    });

    return ok(c, await formatAgentRow(updated!, c.env.APP_MASTER_KEY));
  });

  app.delete('/:id/agents/:agentId', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const providerAccountId = c.req.param('id');
    const agentId = c.req.param('agentId');

    const deleted = await db
      .delete(selfHostedAgents)
      .where(
        and(
          eq(selfHostedAgents.id, agentId),
          eq(selfHostedAgents.providerAccountId, providerAccountId),
        ),
      )
      .returning({ id: selfHostedAgents.id })
      .get();
    if (!deleted) {
      throw new ApiError(404, 'NOT_FOUND', `Self-hosted agent not found: ${agentId}`);
    }

    await recordAuditLog(db, {
      action: 'self_hosted_agent.deleted',
      actor: auth.actor,
      targetType: 'self_hosted_agent',
      targetId: agentId,
      detail: { providerAccountId },
    });

    return ok(c, { deleted: true, id: agentId });
  });

  app.post('/:id/agents/:agentId/health', async (c) => {
    const db = c.get('db');
    const providerAccountId = c.req.param('id');
    const agentId = c.req.param('agentId');
    const nowMs = Date.now();

    const agent = await db
      .select()
      .from(selfHostedAgents)
      .where(
        and(
          eq(selfHostedAgents.id, agentId),
          eq(selfHostedAgents.providerAccountId, providerAccountId),
        ),
      )
      .get();
    if (!agent) {
      throw new ApiError(404, 'NOT_FOUND', `Self-hosted agent not found: ${agentId}`);
    }

    const healthUrl = `${agent.baseUrl.replace(/\/+$/, '')}/health`;
    assertSafePublicUrlNoCredentials(healthUrl);

    let hmacHeaders: Record<string, string> = {};
    if (agent.secretEncrypted) {
      const secret = await decryptSecret(
        c.env.APP_MASTER_KEY,
        agent.secretEncrypted,
        `self_hosted_agents:${agentId}:secret`,
      );
      hmacHeaders = await buildAgentHmacHeaders(secret, '');
    }

    const start = Date.now();
    try {
      const { response } = await safeFetchWithRedirects(healthUrl, {
        maxBytes: 32_768,
        timeoutMs: 5_000,
        maxRedirects: 0,
        init: { method: 'GET', headers: hmacHeaders },
      });
      const latencyMs = Math.max(0, Date.now() - start);
      const isOnline = response.ok;

      await db
        .update(selfHostedAgents)
        .set({
          online: isOnline ? 1 : 0,
          lastHealthAt: nowMs,
          updatedAt: nowMs,
        })
        .where(eq(selfHostedAgents.id, agentId));

      return ok(c, {
        id: agentId,
        online: isOnline,
        httpStatus: response.status,
        latencyMs,
        checkedAt: nowMs,
      });
    } catch (err) {
      await db
        .update(selfHostedAgents)
        .set({
          online: 0,
          lastHealthAt: nowMs,
          updatedAt: nowMs,
        })
        .where(eq(selfHostedAgents.id, agentId));

      const safeErr = String(redactSensitive(err instanceof Error ? err.message : String(err)));
      return ok(c, {
        id: agentId,
        online: false,
        httpStatus: null,
        error: safeErr,
        checkedAt: nowMs,
      });
    }
  });

  return app;
}
