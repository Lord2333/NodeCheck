import {
  CfPlanSchema,
  CheckStrategySchema,
  CheckTypeSchema,
  CostEstimateInputSchema,
  CostPlanInputSchema,
  DualStackPolicySchema,
  PollingConfigSchema,
  StagesConfigSchema,
  ThresholdsSchema,
  TransportFamilySchema,
  ZERO_COST_RECOMMENDED_PRESET,
  createParsedEndpoint,
  estimateSystemCost,
} from '@nodecheck/shared';
import { inArray } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  appSettings,
  checkPlans,
  nodes,
  notificationChannels,
  notificationPolicies,
  providerAccounts,
  selfHostedAgents,
  subscriptions,
} from '../../db/schema';
import { computeNextRunUtc, validateCronExpr } from '../../scheduler/cron';
import { normalizeCfAccessTeamDomain } from '../../security/cf-access';
import { getSystemUpdateStatus } from '../../system/update-check';
import {
  ApiError,
  CfAccessModeSchema,
  type ApiAppEnv,
  type CfAccessSettingsDoc,
  type RuntimeSettingsDoc,
  assertSafePublicUrlNoCredentials,
  buildLiveCostEstimateInput,
  chunkArray,
  formatZodIssues,
  loadAuthSetting,
  loadCfAccessSetting,
  loadCostModelSetting,
  loadRuntimeSettingsDoc,
  ok,
  parseJsonBody,
  parseJsonSafe,
  recordAuditLog,
  validateIanaTimezone,
} from '../helpers';
import {
  QuietHoursSchema,
  formatNotificationChannelRow,
  formatNotificationPolicyRow,
} from './notifications';
import { MissedRunPolicySchema, TargetSelectorSchema, formatPlanRow } from './plans';
import { formatAgentRow, formatProviderRow } from './providers';
import { formatSubscriptionRow } from './subscriptions';

const D1_IN_CHUNK_SIZE = 50;
const D1_NODE_INSERT_CHUNK_SIZE = 3; // 3 * 27 cols = 81 bound params (< 100 D1 limit)

const ControlTargetSchema = z.object({
  host: z.string().trim().min(1).max(255),
  port: z.number().int().min(1).max(65535),
});

const RuntimePatchSchema = z.object({
  defaultTimezone: z
    .string()
    .trim()
    .min(1)
    .max(100)
    .refine(validateIanaTimezone, 'Invalid IANA timezone')
    .optional(),
  defaultPollIntervalSec: z.number().int().min(1).max(300).optional(),
  defaultMaxPollAttempts: z.number().int().min(1).max(60).optional(),
  defaultDeadlineSec: z.number().int().min(10).max(1800).optional(),
  defaultChunkSize: z.number().int().min(1).max(15).optional(),
  queueSaverMode: z.boolean().optional(),
  controlTargets: z
    .object({
      domestic: z.array(ControlTargetSchema).min(1).max(10).optional(),
      overseas: z.array(ControlTargetSchema).min(1).max(10).optional(),
      domesticV6: z.array(ControlTargetSchema).min(1).max(10).optional(),
      overseasV6: z.array(ControlTargetSchema).min(1).max(10).optional(),
    })
    .optional(),
  retentionDays: z
    .object({
      observations: z.number().int().min(1).max(365).optional(),
      batches: z.number().int().min(1).max(365).optional(),
      daily: z.number().int().min(7).max(3650).optional(),
    })
    .optional(),
  dohEndpoints: z.array(z.string().trim().min(1).max(512)).min(1).max(6).optional(),
  dnsCacheDefaultTtlSec: z.number().int().min(300).max(86400).optional(),
  defaultDualStackPolicy: DualStackPolicySchema.optional(),
  globalAuxDiagnosticPorts: z.array(z.number().int().min(1).max(65535)).max(10).optional(),
  ipv6FallbackProviderIds: z.array(z.string().trim().min(1).max(120)).max(20).optional(),
});

function mergeAndValidateRuntimePatch(
  current: RuntimeSettingsDoc,
  patch: z.output<typeof RuntimePatchSchema>,
): RuntimeSettingsDoc {
  let nextDohEndpoints = current.dohEndpoints;
  if (patch.dohEndpoints !== undefined) {
    const deduped: string[] = [];
    const seen = new Set<string>();
    for (const rawUrl of patch.dohEndpoints) {
      const parsed = assertSafePublicUrlNoCredentials(rawUrl);
      if (parsed.protocol !== 'https:') {
        throw new ApiError(
          400,
          'VALIDATION_ERROR',
          `DoH endpoint must use HTTPS: ${rawUrl}`,
        );
      }
      const normalized = parsed.toString();
      if (!seen.has(normalized)) {
        seen.add(normalized);
        deduped.push(normalized);
      }
    }
    nextDohEndpoints = deduped;
  }

  return {
    ...current,
    ...patch,
    dohEndpoints: nextDohEndpoints,
    globalAuxDiagnosticPorts:
      patch.globalAuxDiagnosticPorts !== undefined
        ? [...new Set(patch.globalAuxDiagnosticPorts)]
        : current.globalAuxDiagnosticPorts,
    ipv6FallbackProviderIds:
      patch.ipv6FallbackProviderIds !== undefined
        ? [...new Set(patch.ipv6FallbackProviderIds)]
        : current.ipv6FallbackProviderIds,
    controlTargets: {
      domestic: patch.controlTargets?.domestic ?? current.controlTargets.domestic,
      overseas: patch.controlTargets?.overseas ?? current.controlTargets.overseas,
      domesticV6: patch.controlTargets?.domesticV6 ?? current.controlTargets.domesticV6,
      overseasV6: patch.controlTargets?.overseasV6 ?? current.controlTargets.overseasV6,
    },
    retentionDays: {
      ...current.retentionDays,
      ...(patch.retentionDays ?? {}),
    },
  };
}

const CostModelPatchSchema = z.object({
  cfPlan: CfPlanSchema.optional(),
  warnPct: z.number().min(1).max(100).optional(),
  dangerPct: z.number().min(1).max(100).optional(),
  avgUiReqDay: z.number().min(0).max(1_000_000).optional(),
  reviewTriggerRatio: z.number().min(0).max(1).optional(),
});

const CfAccessPatchSchema = z.object({
  mode: CfAccessModeSchema.optional(),
  teamDomain: z.string().trim().max(255).nullable().optional(),
  aud: z.string().trim().max(255).nullable().optional(),
  allowedEmails: z.array(z.string().trim().email()).max(100).optional(),
});

const PatchSettingsBodySchema = z
  .object({
    runtime: RuntimePatchSchema.optional(),
    cost_model: CostModelPatchSchema.optional(),
    costModel: CostModelPatchSchema.optional(),
    cf_access: CfAccessPatchSchema.optional(),
    cfAccess: CfAccessPatchSchema.optional(),
  })
  .strict();

const CostEstimateRequestSchema = z.object({
  useLiveData: z.boolean().optional(),
  nodeCount: z.number().int().min(0).optional(),
  dedupRatio: z.number().gt(0).max(1).optional(),
  cfPlan: CfPlanSchema.optional(),
  retentionDays: z.number().int().min(1).max(365).optional(),
  avgUiReqDay: z.number().nonnegative().optional(),
  warnPct: z.number().min(1).max(100).optional(),
  dangerPct: z.number().min(1).max(100).optional(),
  dualStackNodeRatio: z.number().finite().optional(),
  dualStackPolicy: DualStackPolicySchema.optional(),
  gfwBlockDiagnoseRatio: z.number().finite().optional(),
  plans: z.array(CostPlanInputSchema).optional(),
});

const BackupImportNodeSchema = z
  .object({
    name: z.string().trim().max(200).optional(),
    host: z.string().trim().min(1).max(255),
    port: z.number().int().min(1).max(65535),
    sni: z.string().trim().max(255).nullable().optional(),
    protocolHint: z.string().trim().max(64).nullable().optional(),
    transportFamily: TransportFamilySchema.optional(),
    tags: z.array(z.string().trim().min(1).max(64)).max(50).optional(),
    groupName: z.string().trim().max(120).nullable().optional(),
    enabled: z.boolean().optional(),
  })
  .strip();

const BackupImportPlanSchema = z.object({
  id: z.string().trim().min(1).max(120).optional(),
  name: z.string().trim().min(1).max(120),
  enabled: z.boolean().default(true),
  targetSelector: TargetSelectorSchema.default({ mode: 'all' }),
  cronExpr: z.string().trim().min(1).max(128),
  visualSchedule: z.record(z.string(), z.unknown()).nullable().optional(),
  timezone: z.string().trim().min(1).max(100).default('Asia/Shanghai'),
  checkStrategy: CheckStrategySchema.default('quota_saver'),
  enabledCheckTypes: z.array(CheckTypeSchema).min(1).default(['tcping']),
  stagesConfig: StagesConfigSchema.default({
    primary: [],
    review: [],
    enableControlCheckOnFailure: true,
  }),
  pollingConfig: PollingConfigSchema.default({
    pollIntervalSec: 15,
    maxPollAttempts: 10,
    deadlineSec: 300,
    chunkSize: 8,
    queueSaverMode: false,
  }),
  thresholds: ThresholdsSchema.default(() => ThresholdsSchema.parse({})),
  overlapPolicy: z.enum(['skip', 'cancel_previous', 'allow']).default('skip'),
  missedRunPolicy: MissedRunPolicySchema.default('coalesce_once'),
  notificationPolicyId: z.string().min(1).nullable().optional(),
});

const BackupImportPolicySchema = z.object({
  id: z.string().trim().min(1).max(120).optional(),
  name: z.string().trim().min(1).max(120),
  channelIds: z.array(z.string().min(1)).default([]),
  contentMode: z.enum(['abnormal_only', 'all_nodes']),
  aggregationMode: z.enum(['batch_summary', 'per_node']),
  triggerMode: z.enum(['every_run', 'state_change_only', 'incident_and_recovery']),
  cooldownMin: z.number().int().min(0).max(10_080).default(60),
  repeatIntervalHr: z.number().int().min(0).max(720).default(0),
  quietHours: QuietHoursSchema.nullable().optional(),
  systemAlertsEnabled: z.boolean().default(true),
});

const BackupImportBodySchema = z.object({
  version: z.string().optional(),
  settings: z
    .object({
      runtime: RuntimePatchSchema.optional(),
      cost_model: CostModelPatchSchema.optional(),
      cf_access: CfAccessPatchSchema.optional(),
    })
    .optional(),
  nodes: z.array(BackupImportNodeSchema).max(2000).optional(),
  plans: z.array(BackupImportPlanSchema).max(200).optional(),
  notificationPolicies: z.array(BackupImportPolicySchema).max(200).optional(),
});

function mergeAndValidateCfAccess(
  current: CfAccessSettingsDoc,
  patch: z.output<typeof CfAccessPatchSchema>,
): CfAccessSettingsDoc {
  const rawDomain = patch.teamDomain !== undefined ? patch.teamDomain : current.teamDomain;
  const rawAud = patch.aud !== undefined ? patch.aud : current.aud;
  const next: CfAccessSettingsDoc = {
    mode: patch.mode ?? current.mode,
    teamDomain:
      typeof rawDomain === 'string' && rawDomain.trim().length > 0 ? rawDomain.trim() : null,
    aud: typeof rawAud === 'string' && rawAud.trim().length > 0 ? rawAud.trim() : null,
    allowedEmails:
      patch.allowedEmails !== undefined
        ? [...new Set(patch.allowedEmails.map((e) => e.trim()).filter((e) => e.length > 0))]
        : current.allowedEmails,
  };

  if (next.teamDomain !== null) {
    const normalized = normalizeCfAccessTeamDomain(next.teamDomain);
    if (!normalized) {
      throw new ApiError(
        400,
        'VALIDATION_ERROR',
        'cf_access.teamDomain must be a valid public HTTPS hostname',
      );
    }
    next.teamDomain = normalized;
  }

  if (next.mode !== 'off') {
    if (!next.teamDomain || !next.aud) {
      throw new ApiError(
        400,
        'VALIDATION_ERROR',
        'cf_access requires teamDomain and aud when mode is dual_layer or sso_bypass',
      );
    }
    if (next.mode === 'sso_bypass' && next.allowedEmails.length === 0) {
      throw new ApiError(
        400,
        'VALIDATION_ERROR',
        'cf_access sso_bypass mode requires a non-empty allowedEmails allowlist',
      );
    }
  }

  return next;
}

async function upsertSetting(
  db: ApiAppEnv['Variables']['db'],
  key: string,
  value: unknown,
  nowMs: number,
): Promise<void> {
  const valueJson = JSON.stringify(value);
  await db
    .insert(appSettings)
    .values({ key, valueJson, updatedAt: nowMs })
    .onConflictDoUpdate({
      target: appSettings.key,
      set: { valueJson, updatedAt: nowMs },
    });
}

export function createSettingsRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  app.get('/', async (c) => {
    const db = c.get('db');
    const [runtime, costModel, cfAccess, authCfg] = await Promise.all([
      loadRuntimeSettingsDoc(db),
      loadCostModelSetting(db),
      loadCfAccessSetting(db),
      loadAuthSetting(db),
    ]);

    return ok(c, {
      runtime,
      cost_model: costModel,
      cf_access: cfAccess,
      auth: {
        initialized: authCfg !== null,
        mustChangePassword: authCfg === null,
        updatedAt: authCfg?.updatedAt ?? null,
        hashVersion: authCfg?.hashVersion ?? null,
      },
      zeroCostPreset: ZERO_COST_RECOMMENDED_PRESET,
    });
  });

  app.patch('/', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, PatchSettingsBodySchema);
    const nowMs = Date.now();

    const updatedKeys: string[] = [];

    let runtime = await loadRuntimeSettingsDoc(db);
    if (body.runtime) {
      runtime = mergeAndValidateRuntimePatch(runtime, body.runtime);
      await upsertSetting(db, 'runtime', runtime, nowMs);
      updatedKeys.push('runtime');
    }

    let costModel = await loadCostModelSetting(db);
    const costPatch = body.cost_model ?? body.costModel;
    if (costPatch) {
      const merged = { ...costModel, ...costPatch };
      if (merged.warnPct > merged.dangerPct) {
        throw new ApiError(400, 'VALIDATION_ERROR', 'warnPct must be less than or equal to dangerPct');
      }
      costModel = merged;
      await upsertSetting(db, 'cost_model', costModel, nowMs);
      updatedKeys.push('cost_model');
    }

    let cfAccess = await loadCfAccessSetting(db);
    const cfPatch = body.cf_access ?? body.cfAccess;
    if (cfPatch) {
      cfAccess = mergeAndValidateCfAccess(cfAccess, cfPatch);
      await upsertSetting(db, 'cf_access', cfAccess, nowMs);
      updatedKeys.push('cf_access');
    }

    if (updatedKeys.length > 0) {
      await recordAuditLog(db, {
        action: 'settings.updated',
        actor: auth.actor,
        targetType: 'app_settings',
        detail: { keys: updatedKeys },
        nowMs,
      });
    }

    const authCfg = await loadAuthSetting(db);
    return ok(c, {
      runtime,
      cost_model: costModel,
      cf_access: cfAccess,
      auth: {
        initialized: authCfg !== null,
        mustChangePassword: authCfg === null,
        updatedAt: authCfg?.updatedAt ?? null,
        hashVersion: authCfg?.hashVersion ?? null,
      },
    });
  });

  app.get('/update-check', async (c) => {
    const db = c.get('db');
    const result = await getSystemUpdateStatus(db, { force: false });
    return ok(c, result);
  });

  app.post('/update-check', async (c) => {
    const db = c.get('db');
    const result = await getSystemUpdateStatus(db, { force: true });
    return ok(c, result);
  });

  app.post('/cost-estimate', async (c) => {
    const db = c.get('db');
    const body = await parseJsonBody(c, CostEstimateRequestSchema, { allowEmpty: true });

    const needsLive =
      body.useLiveData === true || body.nodeCount === undefined || body.plans === undefined;

    const liveInput = needsLive ? await buildLiveCostEstimateInput(db) : null;

    const merged = {
      nodeCount: body.nodeCount ?? liveInput?.nodeCount ?? 0,
      dedupRatio: body.dedupRatio ?? liveInput?.dedupRatio ?? 1,
      cfPlan: body.cfPlan ?? liveInput?.cfPlan ?? 'free',
      retentionDays: body.retentionDays ?? liveInput?.retentionDays ?? 14,
      avgUiReqDay: body.avgUiReqDay ?? liveInput?.avgUiReqDay ?? 200,
      warnPct: body.warnPct ?? liveInput?.warnPct ?? 60,
      dangerPct: body.dangerPct ?? liveInput?.dangerPct ?? 85,
      dualStackNodeRatio: body.dualStackNodeRatio ?? liveInput?.dualStackNodeRatio ?? 0,
      dualStackPolicy: body.dualStackPolicy ?? liveInput?.dualStackPolicy ?? 'dual_both',
      gfwBlockDiagnoseRatio: body.gfwBlockDiagnoseRatio ?? liveInput?.gfwBlockDiagnoseRatio ?? 0.05,
      plans: body.plans ?? liveInput?.plans ?? [],
    };

    const parsed = CostEstimateInputSchema.safeParse(merged);
    if (!parsed.success) {
      throw new ApiError(400, 'VALIDATION_ERROR', 'Invalid cost estimate parameters', {
        details: formatZodIssues(parsed.error),
      });
    }

    const estimate = estimateSystemCost(parsed.data);
    return ok(c, {
      input: parsed.data,
      estimate,
      preset: ZERO_COST_RECOMMENDED_PRESET,
    });
  });

  app.get('/backup/export', async (c) => {
    const db = c.get('db');
    const nowMs = Date.now();

    const [
      runtime,
      costModel,
      cfAccess,
      nodeRows,
      planRows,
      policyRows,
      subRows,
      provRows,
      agentRows,
      channelRows,
    ] = await Promise.all([
      loadRuntimeSettingsDoc(db),
      loadCostModelSetting(db),
      loadCfAccessSetting(db),
      db.select().from(nodes).all(),
      db.select().from(checkPlans).all(),
      db.select().from(notificationPolicies).all(),
      db.select().from(subscriptions).all(),
      db.select().from(providerAccounts).all(),
      db.select().from(selfHostedAgents).all(),
      db.select().from(notificationChannels).all(),
    ]);

    // Strictly mask all secret-bearing tables; NEVER export password hashes, encrypted blobs, or plaintext keys/URLs.
    const [maskedSubs, maskedProviders, maskedAgents, maskedChannels] = await Promise.all([
      Promise.all(subRows.map((r) => formatSubscriptionRow(r, c.env.APP_MASTER_KEY))),
      Promise.all(provRows.map((r) => formatProviderRow(r, c.env.APP_MASTER_KEY))),
      Promise.all(agentRows.map((r) => formatAgentRow(r, c.env.APP_MASTER_KEY))),
      Promise.all(channelRows.map((r) => formatNotificationChannelRow(r, c.env.APP_MASTER_KEY))),
    ]);

    return ok(c, {
      version: '1',
      exportedAt: nowMs,
      secretsStripped: true,
      settings: {
        runtime,
        cost_model: costModel,
        cf_access: cfAccess,
      },
      nodes: nodeRows.map((n) => ({
        id: n.id,
        name: n.name,
        host: n.host,
        port: n.port,
        sni: n.sni,
        endpointKey: n.endpointKey,
        identityKey: n.identityKey,
        transportFamily: n.transportFamily,
        protocolHint: n.protocolHint,
        probeCapability: n.probeCapability,
        tags: parseJsonSafe<string[]>(n.tagsJson, []),
        groupName: n.groupName,
        sourceType: n.sourceType,
        sourceStatus: n.sourceStatus,
        enabled: n.enabled === 1,
      })),
      plans: planRows.map(formatPlanRow),
      notificationPolicies: policyRows.map(formatNotificationPolicyRow),
      subscriptions: maskedSubs,
      providers: maskedProviders,
      selfHostedAgents: maskedAgents,
      notificationChannels: maskedChannels,
    });
  });

  app.post('/backup/import', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, BackupImportBodySchema);
    const nowMs = Date.now();

    // Pre-validate ALL settings, cf_access, and plans BEFORE issuing any D1 write so
    // an invalid plan cron/timezone or cf_access domain never leaves partial writes behind.
    let nextRuntime: Awaited<ReturnType<typeof loadRuntimeSettingsDoc>> | null = null;
    if (body.settings?.runtime) {
      const current = await loadRuntimeSettingsDoc(db);
      nextRuntime = mergeAndValidateRuntimePatch(current, body.settings.runtime);
      if (!validateIanaTimezone(nextRuntime.defaultTimezone)) {
        throw new ApiError(
          400,
          'INVALID_TIMEZONE',
          `Invalid IANA timezone in backup runtime: ${nextRuntime.defaultTimezone}`,
        );
      }
    }

    let nextCostModel: Awaited<ReturnType<typeof loadCostModelSetting>> | null = null;
    if (body.settings?.cost_model) {
      const current = await loadCostModelSetting(db);
      nextCostModel = { ...current, ...body.settings.cost_model };
      if (nextCostModel.warnPct > nextCostModel.dangerPct) {
        throw new ApiError(
          400,
          'VALIDATION_ERROR',
          'warnPct must be <= dangerPct in backup cost_model',
        );
      }
    }

    let nextCfAccess: CfAccessSettingsDoc | null = null;
    if (body.settings?.cf_access) {
      const current = await loadCfAccessSetting(db);
      nextCfAccess = mergeAndValidateCfAccess(current, body.settings.cf_access);
      if (nextCfAccess.teamDomain && !normalizeCfAccessTeamDomain(nextCfAccess.teamDomain)) {
        throw new ApiError(
          400,
          'VALIDATION_ERROR',
          'Invalid or unsafe Cloudflare Access teamDomain in backup cf_access',
        );
      }
    }

    const validatedPlans: Array<{
      plan: NonNullable<typeof body.plans>[number];
      planId: string;
      nextRunAtUtc: number | null;
    }> = [];
    if (body.plans && body.plans.length > 0) {
      for (const plan of body.plans) {
        const cronCheck = validateCronExpr(plan.cronExpr);
        if (!cronCheck.valid) {
          throw new ApiError(400, 'INVALID_CRON', `Plan "${plan.name}": ${cronCheck.error}`);
        }
        if (!validateIanaTimezone(plan.timezone)) {
          throw new ApiError(
            400,
            'INVALID_TIMEZONE',
            `Plan "${plan.name}": Invalid IANA timezone ${plan.timezone}`,
          );
        }
        const planId = plan.id ?? `plan_${crypto.randomUUID()}`;
        const nextRunAtUtc = plan.enabled
          ? computeNextRunUtc(plan.cronExpr, plan.timezone, nowMs)
          : null;
        validatedPlans.push({ plan, planId, nextRunAtUtc });
      }
    }

    // All validation passed — persist settings, nodes, plans, and policies
    const importedSettings: string[] = [];
    if (nextRuntime) {
      await upsertSetting(db, 'runtime', nextRuntime, nowMs);
      importedSettings.push('runtime');
    }
    if (nextCostModel) {
      await upsertSetting(db, 'cost_model', nextCostModel, nowMs);
      importedSettings.push('cost_model');
    }
    if (nextCfAccess) {
      await upsertSetting(db, 'cf_access', nextCfAccess, nowMs);
      importedSettings.push('cf_access');
    }

    let nodesAdded = 0;
    let nodesSkipped = 0;
    if (body.nodes && body.nodes.length > 0) {
      const built: Array<{
        ep: NonNullable<ReturnType<typeof createParsedEndpoint>>;
        enabled: boolean;
      }> = [];
      const seenKeys = new Set<string>();
      for (const n of body.nodes) {
        const ep = createParsedEndpoint({
          name: n.name,
          host: n.host,
          port: n.port,
          sni: n.sni,
          protocolHint: n.protocolHint,
          transportFamily: n.transportFamily,
          tags: n.tags,
          groupName: n.groupName,
        });
        if (!ep || seenKeys.has(ep.identityKey)) {
          nodesSkipped += 1;
          continue;
        }
        seenKeys.add(ep.identityKey);
        built.push({ ep, enabled: n.enabled ?? true });
      }

      const existingKeys = new Set<string>();
      for (const keyChunk of chunkArray(
        built.map((b) => b.ep.identityKey),
        D1_IN_CHUNK_SIZE,
      )) {
        const rows = await db
          .select({ identityKey: nodes.identityKey })
          .from(nodes)
          .where(inArray(nodes.identityKey, keyChunk))
          .all();
        for (const r of rows) existingKeys.add(r.identityKey);
      }

      const missing = built.filter((b) => !existingKeys.has(b.ep.identityKey));
      nodesSkipped += built.length - missing.length;

      const nodeInsertStmts = chunkArray(missing, D1_NODE_INSERT_CHUNK_SIZE).map((chunk) =>
        db
          .insert(nodes)
          .values(
            chunk.map(({ ep, enabled }) => ({
              id: `node_${crypto.randomUUID()}`,
              name: ep.name,
              host: ep.host,
              port: ep.port,
              sni: ep.sni,
              endpointKey: ep.endpointKey,
              identityKey: ep.identityKey,
              transportFamily: ep.transportFamily,
              protocolHint: ep.protocolHint,
              probeCapability: ep.probeCapability,
              tagsJson: JSON.stringify(ep.tags ?? []),
              groupName: ep.groupName ?? null,
              sourceType: 'manual',
              sourceStatus: 'active',
              manualOverrideJson: null,
              enabled: enabled ? 1 : 0,
              createdAt: nowMs,
              updatedAt: nowMs,
            })),
          )
          .onConflictDoNothing({ target: nodes.identityKey })
          .returning({ id: nodes.id }),
      );

      for (const stmtBatch of chunkArray(nodeInsertStmts, 50)) {
        const [first, ...rest] = stmtBatch;
        if (!first) continue;
        const results = await db.batch([first, ...rest]);
        for (const insertedRows of results) {
          nodesAdded += Array.isArray(insertedRows) ? insertedRows.length : 0;
        }
      }
    }

    let plansUpserted = 0;
    if (validatedPlans.length > 0) {
      for (const { plan, planId, nextRunAtUtc } of validatedPlans) {
        await db
          .insert(checkPlans)
          .values({
            id: planId,
            name: plan.name,
            enabled: plan.enabled ? 1 : 0,
            targetSelectorJson: JSON.stringify(plan.targetSelector),
            cronExpr: plan.cronExpr,
            visualScheduleJson:
              plan.visualSchedule !== undefined && plan.visualSchedule !== null
                ? JSON.stringify(plan.visualSchedule)
                : null,
            timezone: plan.timezone,
            checkStrategy: plan.checkStrategy,
            enabledCheckTypesJson: JSON.stringify([...new Set(plan.enabledCheckTypes)]),
            stagesConfigJson: JSON.stringify(plan.stagesConfig),
            pollingConfigJson: JSON.stringify(plan.pollingConfig),
            thresholdsJson: JSON.stringify(plan.thresholds),
            overlapPolicy: plan.overlapPolicy,
            missedRunPolicy: plan.missedRunPolicy,
            notificationPolicyId: plan.notificationPolicyId ?? null,
            nextRunAtUtc,
            lastRunAtUtc: null,
            createdAt: nowMs,
            updatedAt: nowMs,
          })
          .onConflictDoUpdate({
            target: checkPlans.id,
            set: {
              name: plan.name,
              enabled: plan.enabled ? 1 : 0,
              targetSelectorJson: JSON.stringify(plan.targetSelector),
              cronExpr: plan.cronExpr,
              visualScheduleJson:
                plan.visualSchedule !== undefined && plan.visualSchedule !== null
                  ? JSON.stringify(plan.visualSchedule)
                  : null,
              timezone: plan.timezone,
              checkStrategy: plan.checkStrategy,
              enabledCheckTypesJson: JSON.stringify([...new Set(plan.enabledCheckTypes)]),
              stagesConfigJson: JSON.stringify(plan.stagesConfig),
              pollingConfigJson: JSON.stringify(plan.pollingConfig),
              thresholdsJson: JSON.stringify(plan.thresholds),
              overlapPolicy: plan.overlapPolicy,
              missedRunPolicy: plan.missedRunPolicy,
              notificationPolicyId: plan.notificationPolicyId ?? null,
              nextRunAtUtc,
              updatedAt: nowMs,
            },
          });
        plansUpserted += 1;
      }
    }

    let policiesUpserted = 0;
    if (body.notificationPolicies && body.notificationPolicies.length > 0) {
      for (const pol of body.notificationPolicies) {
        const polId = pol.id ?? `pol_${crypto.randomUUID()}`;
        await db
          .insert(notificationPolicies)
          .values({
            id: polId,
            name: pol.name,
            channelIdsJson: JSON.stringify([...new Set(pol.channelIds)]),
            contentMode: pol.contentMode,
            aggregationMode: pol.aggregationMode,
            triggerMode: pol.triggerMode,
            cooldownMin: pol.cooldownMin,
            repeatIntervalHr: pol.repeatIntervalHr,
            quietHoursJson:
              pol.quietHours !== undefined && pol.quietHours !== null
                ? JSON.stringify(pol.quietHours)
                : null,
            systemAlertsEnabled: pol.systemAlertsEnabled ? 1 : 0,
            createdAt: nowMs,
            updatedAt: nowMs,
          })
          .onConflictDoUpdate({
            target: notificationPolicies.id,
            set: {
              name: pol.name,
              channelIdsJson: JSON.stringify([...new Set(pol.channelIds)]),
              contentMode: pol.contentMode,
              aggregationMode: pol.aggregationMode,
              triggerMode: pol.triggerMode,
              cooldownMin: pol.cooldownMin,
              repeatIntervalHr: pol.repeatIntervalHr,
              quietHoursJson:
                pol.quietHours !== undefined && pol.quietHours !== null
                  ? JSON.stringify(pol.quietHours)
                  : null,
              systemAlertsEnabled: pol.systemAlertsEnabled ? 1 : 0,
              updatedAt: nowMs,
            },
          });
        policiesUpserted += 1;
      }
    }

    await recordAuditLog(db, {
      action: 'settings.backup_imported',
      actor: auth.actor,
      targetType: 'backup',
      detail: {
        settings: importedSettings,
        nodesAdded,
        nodesSkipped,
        plansUpserted,
        policiesUpserted,
      },
      nowMs,
    });

    return ok(c, {
      imported: {
        settings: importedSettings,
        nodesAdded,
        nodesSkipped,
        plansUpserted,
        policiesUpserted,
      },
    });
  });

  return app;
}
