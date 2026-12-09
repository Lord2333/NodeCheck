import {
  CheckStrategySchema,
  CheckTypeSchema,
  PollingConfigSchema,
  StagesConfigSchema,
  ThresholdsSchema,
} from '@nodecheck/shared';
import { desc, eq } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import { checkPlans } from '../../db/schema';
import { computeNextRunUtc, previewNextRuns, validateCronExpr } from '../../scheduler/cron';
import { triggerManualBatch } from '../../scheduler/tick';
import {
  ApiError,
  type ApiAppEnv,
  ok,
  parseJsonBody,
  parseJsonSafe,
  recordAuditLog,
  validateIanaTimezone,
} from '../helpers';

export const TargetSelectorSchema = z.object({
  mode: z.enum(['all', 'group', 'tags', 'nodes']).default('all'),
  groups: z.array(z.string().min(1)).optional(),
  tags: z.array(z.string().min(1)).optional(),
  nodeIds: z.array(z.string().min(1)).optional(),
});

const PreviewCronBodySchema = z.object({
  cronExpr: z.string().trim().min(1).max(128),
  timezone: z.string().trim().min(1).max(100).default('Asia/Shanghai'),
  count: z.number().int().min(1).max(20).default(5),
  afterUtcMs: z.number().int().optional(),
});

export const MissedRunPolicySchema = z.enum(['coalesce_once', 'skip_missed']);

const CreatePlanBodySchema = z.object({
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
  thresholds: ThresholdsSchema.default({
    failConfirmRounds: 2,
    recoverConfirmRounds: 2,
    minValidProbes: 2,
    tcpMinSuccessRatePct: 80,
    tcpUnreachableMaxSuccessRatePct: 20,
    groupMinSuccessRatePct: 50,
    crossBorderMinFailedCnIsps: 2,
  }),
  overlapPolicy: z.enum(['skip', 'cancel_previous', 'allow']).default('skip'),
  missedRunPolicy: MissedRunPolicySchema.default('coalesce_once'),
  notificationPolicyId: z.string().min(1).nullable().optional(),
});

const PatchPlanBodySchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  enabled: z.boolean().optional(),
  targetSelector: TargetSelectorSchema.optional(),
  cronExpr: z.string().trim().min(1).max(128).optional(),
  visualSchedule: z.record(z.string(), z.unknown()).nullable().optional(),
  timezone: z.string().trim().min(1).max(100).optional(),
  checkStrategy: CheckStrategySchema.optional(),
  enabledCheckTypes: z.array(CheckTypeSchema).min(1).optional(),
  stagesConfig: StagesConfigSchema.optional(),
  pollingConfig: PollingConfigSchema.optional(),
  thresholds: ThresholdsSchema.optional(),
  overlapPolicy: z.enum(['skip', 'cancel_previous', 'allow']).optional(),
  missedRunPolicy: MissedRunPolicySchema.optional(),
  notificationPolicyId: z.string().min(1).nullable().optional(),
});

const RunNowBodySchema = z.object({
  mutateHysteresis: z.boolean().default(true),
  sendNotifications: z.boolean().default(false),
});

export function formatPlanRow(row: typeof checkPlans.$inferSelect) {
  return {
    id: row.id,
    name: row.name,
    enabled: row.enabled === 1,
    targetSelector: parseJsonSafe(row.targetSelectorJson, { mode: 'all' }),
    cronExpr: row.cronExpr,
    visualSchedule: parseJsonSafe(row.visualScheduleJson, null),
    timezone: row.timezone,
    checkStrategy: row.checkStrategy,
    enabledCheckTypes: parseJsonSafe<string[]>(row.enabledCheckTypesJson, ['tcping']),
    stagesConfig: parseJsonSafe(row.stagesConfigJson, StagesConfigSchema.parse({})),
    pollingConfig: parseJsonSafe(row.pollingConfigJson, PollingConfigSchema.parse({})),
    thresholds: parseJsonSafe(row.thresholdsJson, ThresholdsSchema.parse({})),
    overlapPolicy: row.overlapPolicy,
    missedRunPolicy: row.missedRunPolicy,
    notificationPolicyId: row.notificationPolicyId,
    nextRunAtUtc: row.nextRunAtUtc,
    lastRunAtUtc: row.lastRunAtUtc,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function assertValidSchedule(cronExpr: string, timezone: string): void {
  const cronRes = validateCronExpr(cronExpr);
  if (!cronRes.valid) {
    throw new ApiError(400, 'INVALID_CRON', cronRes.error);
  }
  if (!validateIanaTimezone(timezone)) {
    throw new ApiError(400, 'INVALID_TIMEZONE', `Invalid IANA timezone: ${timezone}`);
  }
}

export function createPlansRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  app.get('/', async (c) => {
    const db = c.get('db');
    const rows = await db.select().from(checkPlans).orderBy(desc(checkPlans.createdAt)).all();
    return ok(c, { items: rows.map(formatPlanRow) });
  });

  app.post('/preview-cron', async (c) => {
    const body = await parseJsonBody(c, PreviewCronBodySchema);
    assertValidSchedule(body.cronExpr, body.timezone);
    try {
      const nextRuns = previewNextRuns(
        body.cronExpr,
        body.timezone,
        body.count,
        body.afterUtcMs ?? Date.now(),
      );
      return ok(c, {
        cronExpr: body.cronExpr,
        timezone: body.timezone,
        nextRuns,
      });
    } catch (err) {
      throw new ApiError(
        400,
        'INVALID_CRON',
        err instanceof Error ? err.message : 'Unable to compute cron preview',
      );
    }
  });

  app.post('/', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, CreatePlanBodySchema);
    const nowMs = Date.now();

    assertValidSchedule(body.cronExpr, body.timezone);

    let nextRunAtUtc: number | null = null;
    if (body.enabled) {
      try {
        nextRunAtUtc = computeNextRunUtc(body.cronExpr, body.timezone, nowMs);
      } catch (err) {
        throw new ApiError(
          400,
          'INVALID_CRON',
          err instanceof Error ? err.message : 'Unable to compute next run timestamp',
        );
      }
    }

    const id = `plan_${crypto.randomUUID()}`;
    const inserted = await db
      .insert(checkPlans)
      .values({
        id,
        name: body.name,
        enabled: body.enabled ? 1 : 0,
        targetSelectorJson: JSON.stringify(body.targetSelector),
        cronExpr: body.cronExpr,
        visualScheduleJson:
          body.visualSchedule !== undefined && body.visualSchedule !== null
            ? JSON.stringify(body.visualSchedule)
            : null,
        timezone: body.timezone,
        checkStrategy: body.checkStrategy,
        enabledCheckTypesJson: JSON.stringify([...new Set(body.enabledCheckTypes)]),
        stagesConfigJson: JSON.stringify(body.stagesConfig),
        pollingConfigJson: JSON.stringify(body.pollingConfig),
        thresholdsJson: JSON.stringify(body.thresholds),
        overlapPolicy: body.overlapPolicy,
        missedRunPolicy: body.missedRunPolicy,
        notificationPolicyId: body.notificationPolicyId ?? null,
        nextRunAtUtc,
        lastRunAtUtc: null,
        createdAt: nowMs,
        updatedAt: nowMs,
      })
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'plan.created',
      actor: auth.actor,
      targetType: 'check_plan',
      targetId: id,
      detail: { name: body.name, cronExpr: body.cronExpr, timezone: body.timezone },
      nowMs,
    });

    return ok(c, formatPlanRow(inserted!), 201);
  });

  app.patch('/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const body = await parseJsonBody(c, PatchPlanBodySchema);
    const nowMs = Date.now();

    const existing = await db.select().from(checkPlans).where(eq(checkPlans.id, id)).get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Check plan not found: ${id}`);
    }

    const nextCron = body.cronExpr ?? existing.cronExpr;
    const nextTz = body.timezone ?? existing.timezone;
    const nextEnabled = body.enabled !== undefined ? body.enabled : existing.enabled === 1;

    if (body.cronExpr !== undefined || body.timezone !== undefined || body.enabled !== undefined) {
      assertValidSchedule(nextCron, nextTz);
    }

    let nextRunAtUtc = existing.nextRunAtUtc;
    if (!nextEnabled) {
      nextRunAtUtc = null;
    } else if (
      body.cronExpr !== undefined ||
      body.timezone !== undefined ||
      (body.enabled === true && existing.enabled !== 1) ||
      nextRunAtUtc === null
    ) {
      try {
        nextRunAtUtc = computeNextRunUtc(nextCron, nextTz, nowMs);
      } catch (err) {
        throw new ApiError(
          400,
          'INVALID_CRON',
          err instanceof Error ? err.message : 'Unable to compute next run timestamp',
        );
      }
    }

    const updated = await db
      .update(checkPlans)
      .set({
        name: body.name ?? existing.name,
        enabled: nextEnabled ? 1 : 0,
        targetSelectorJson:
          body.targetSelector !== undefined
            ? JSON.stringify(body.targetSelector)
            : existing.targetSelectorJson,
        cronExpr: nextCron,
        visualScheduleJson:
          body.visualSchedule !== undefined
            ? body.visualSchedule === null
              ? null
              : JSON.stringify(body.visualSchedule)
            : existing.visualScheduleJson,
        timezone: nextTz,
        checkStrategy: body.checkStrategy ?? existing.checkStrategy,
        enabledCheckTypesJson:
          body.enabledCheckTypes !== undefined
            ? JSON.stringify([...new Set(body.enabledCheckTypes)])
            : existing.enabledCheckTypesJson,
        stagesConfigJson:
          body.stagesConfig !== undefined
            ? JSON.stringify(body.stagesConfig)
            : existing.stagesConfigJson,
        pollingConfigJson:
          body.pollingConfig !== undefined
            ? JSON.stringify(body.pollingConfig)
            : existing.pollingConfigJson,
        thresholdsJson:
          body.thresholds !== undefined
            ? JSON.stringify(body.thresholds)
            : existing.thresholdsJson,
        overlapPolicy: body.overlapPolicy ?? existing.overlapPolicy,
        missedRunPolicy: body.missedRunPolicy ?? existing.missedRunPolicy,
        notificationPolicyId:
          body.notificationPolicyId !== undefined
            ? body.notificationPolicyId
            : existing.notificationPolicyId,
        nextRunAtUtc,
        updatedAt: nowMs,
      })
      .where(eq(checkPlans.id, id))
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'plan.updated',
      actor: auth.actor,
      targetType: 'check_plan',
      targetId: id,
      detail: { name: updated!.name, enabled: nextEnabled, cronExpr: nextCron },
      nowMs,
    });

    return ok(c, formatPlanRow(updated!));
  });

  app.delete('/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');

    const deleted = await db
      .delete(checkPlans)
      .where(eq(checkPlans.id, id))
      .returning({ id: checkPlans.id })
      .get();
    if (!deleted) {
      throw new ApiError(404, 'NOT_FOUND', `Check plan not found: ${id}`);
    }

    await recordAuditLog(db, {
      action: 'plan.deleted',
      actor: auth.actor,
      targetType: 'check_plan',
      targetId: id,
    });

    return ok(c, { deleted: true, id });
  });

  app.post('/:id/run-now', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const body = await parseJsonBody(c, RunNowBodySchema, { allowEmpty: true });

    const existing = await db
      .select({ id: checkPlans.id })
      .from(checkPlans)
      .where(eq(checkPlans.id, id))
      .get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Check plan not found: ${id}`);
    }

    try {
      const result = await triggerManualBatch(c.env, {
        type: 'manual_plan',
        planId: id,
        mutateHysteresis: body.mutateHysteresis,
        sendNotifications: body.sendNotifications,
      });

      await recordAuditLog(db, {
        action: 'plan.run_now',
        actor: auth.actor,
        targetType: 'check_plan',
        targetId: id,
        detail: {
          batchId: result.batchId,
          mutateHysteresis: body.mutateHysteresis,
          sendNotifications: body.sendNotifications,
        },
      });

      return ok(c, { batchId: result.batchId, planId: id }, 202);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to run plan';
      if (/not found/i.test(msg)) {
        throw new ApiError(404, 'NOT_FOUND', msg);
      }
      if (/paused or unavailable/i.test(msg)) {
        throw new ApiError(409, 'PROVIDERS_UNAVAILABLE', msg);
      }
      throw err;
    }
  });

  return app;
}
