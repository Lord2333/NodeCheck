import { APP_VERSION } from '@nodecheck/shared';
import { and, desc, eq, inArray, sql, type SQL } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  notificationChannels,
  notificationLogs,
  notificationPolicies,
} from '../../db/schema';
import { sendNotificationToChannel } from '../../notifications/channels';
import {
  formatRichTestTimestamp,
  type NotificationRichReport,
} from '../../notifications/rich-format';
import { decryptSecret, encryptSecret } from '../../security/crypto';
import {
  ApiError,
  type ApiAppEnv,
  hasSecretFieldInConfig,
  isPlainObject,
  loadRuntimeSettingsDoc,
  maskSensitiveRecord,
  ok,
  parseJsonBody,
  parseJsonSafe,
  parseQuery,
  recordAuditLog,
  validateConfigUrlsSsrf,
  validateIanaTimezone,
} from '../helpers';

const ChannelTypeSchema = z.enum([
  'telegram',
  'feishu',
  'wecom',
  'pushplus',
  'email_cf',
  'email_resend',
  'email_brevo',
  'webhook',
  'apprise',
]);

const CreateChannelBodySchema = z.object({
  name: z.string().trim().min(1).max(120),
  channelType: ChannelTypeSchema,
  enabled: z.boolean().default(true),
  config: z.record(z.string(), z.unknown()),
});

const PatchChannelBodySchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  enabled: z.boolean().optional(),
  config: z.record(z.string(), z.unknown()).optional(),
});

const TestChannelBodySchema = z.object({
  title: z.string().trim().min(1).max(200).optional(),
  content: z.string().trim().min(1).max(2000).optional(),
});

export const QuietHoursSchema = z
  .object({
    enabled: z.boolean(),
    start: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/, 'Expected HH:MM in 24-hour format'),
    end: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/, 'Expected HH:MM in 24-hour format'),
    timezone: z.string().trim().min(1).max(100).default('Asia/Shanghai'),
    morningDigest: z.boolean().default(false),
  })
  .refine((v) => validateIanaTimezone(v.timezone), {
    message: 'Invalid IANA timezone in quietHours',
    path: ['timezone'],
  });

const CreatePolicyBodySchema = z.object({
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

const PatchPolicyBodySchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  channelIds: z.array(z.string().min(1)).optional(),
  contentMode: z.enum(['abnormal_only', 'all_nodes']).optional(),
  aggregationMode: z.enum(['batch_summary', 'per_node']).optional(),
  triggerMode: z.enum(['every_run', 'state_change_only', 'incident_and_recovery']).optional(),
  cooldownMin: z.number().int().min(0).max(10_080).optional(),
  repeatIntervalHr: z.number().int().min(0).max(720).optional(),
  quietHours: QuietHoursSchema.nullable().optional(),
  systemAlertsEnabled: z.boolean().optional(),
});

const ListLogsQuerySchema = z.object({
  channelId: z.string().min(1).optional(),
  batchId: z.string().min(1).optional(),
  planId: z.string().min(1).optional(),
  nodeId: z.string().min(1).optional(),
  alertType: z.string().min(1).optional(),
  status: z.string().min(1).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

export async function formatNotificationChannelRow(
  row: typeof notificationChannels.$inferSelect,
  masterKey: string,
) {
  let configMasked: Record<string, unknown> = {};
  let hasSecret = false;
  if (row.configEncrypted) {
    try {
      const plaintext = await decryptSecret(
        masterKey,
        row.configEncrypted,
        `notification_channels:${row.id}:config`,
      );
      const parsed = parseJsonSafe<Record<string, unknown>>(plaintext, {});
      hasSecret = hasSecretFieldInConfig(parsed);
      configMasked = maskSensitiveRecord(parsed, { maskBaseUrl: true });
    } catch {
      configMasked = {};
      hasSecret = true;
    }
  }

  return {
    id: row.id,
    name: row.name,
    channelType: row.channelType,
    enabled: row.enabled === 1,
    hasSecret,
    configMasked,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export function formatNotificationPolicyRow(row: typeof notificationPolicies.$inferSelect) {
  return {
    id: row.id,
    name: row.name,
    channelIds: parseJsonSafe<string[]>(row.channelIdsJson, []),
    contentMode: row.contentMode,
    aggregationMode: row.aggregationMode,
    triggerMode: row.triggerMode,
    cooldownMin: row.cooldownMin,
    repeatIntervalHr: row.repeatIntervalHr,
    quietHours: parseJsonSafe(row.quietHoursJson, null),
    systemAlertsEnabled: row.systemAlertsEnabled === 1,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export function createNotificationsRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  // -------------------------------------------------------------------------
  // Notification Channels
  // -------------------------------------------------------------------------

  app.get('/channels', async (c) => {
    const db = c.get('db');
    const rows = await db
      .select()
      .from(notificationChannels)
      .orderBy(desc(notificationChannels.createdAt))
      .all();

    const items = await Promise.all(
      rows.map((r) => formatNotificationChannelRow(r, c.env.APP_MASTER_KEY)),
    );
    return ok(c, { items });
  });

  app.post('/channels', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, CreateChannelBodySchema);
    const nowMs = Date.now();

    // SSRF guard on any webhook / API URLs
    validateConfigUrlsSsrf(body.config);

    const id = `ch_${crypto.randomUUID()}`;
    const configEncrypted = await encryptSecret(
      c.env.APP_MASTER_KEY,
      JSON.stringify(body.config),
      `notification_channels:${id}:config`,
    );

    const inserted = await db
      .insert(notificationChannels)
      .values({
        id,
        name: body.name,
        channelType: body.channelType,
        enabled: body.enabled ? 1 : 0,
        configEncrypted,
        createdAt: nowMs,
        updatedAt: nowMs,
      })
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'notification_channel.created',
      actor: auth.actor,
      targetType: 'notification_channel',
      targetId: id,
      detail: { name: body.name, channelType: body.channelType },
      nowMs,
    });

    return ok(c, await formatNotificationChannelRow(inserted!, c.env.APP_MASTER_KEY), 201);
  });

  app.patch('/channels/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const body = await parseJsonBody(c, PatchChannelBodySchema);
    const nowMs = Date.now();

    const existing = await db
      .select()
      .from(notificationChannels)
      .where(eq(notificationChannels.id, id))
      .get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Notification channel not found: ${id}`);
    }

    let nextConfigEncrypted = existing.configEncrypted;
    if (body.config !== undefined) {
      let existingConfig: Record<string, unknown> = {};
      try {
        const decrypted = await decryptSecret(
          c.env.APP_MASTER_KEY,
          existing.configEncrypted,
          `notification_channels:${id}:config`,
        );
        const parsed = parseJsonSafe<unknown>(decrypted, {});
        if (isPlainObject(parsed)) {
          existingConfig = parsed;
        }
      } catch {
        existingConfig = {};
      }

      const mergedConfig: Record<string, unknown> = { ...existingConfig };
      for (const [k, v] of Object.entries(body.config)) {
        if (v !== undefined) {
          mergedConfig[k] = v;
        }
      }

      validateConfigUrlsSsrf(mergedConfig);
      nextConfigEncrypted = await encryptSecret(
        c.env.APP_MASTER_KEY,
        JSON.stringify(mergedConfig),
        `notification_channels:${id}:config`,
      );
    }

    const updated = await db
      .update(notificationChannels)
      .set({
        name: body.name ?? existing.name,
        enabled: body.enabled !== undefined ? (body.enabled ? 1 : 0) : existing.enabled,
        configEncrypted: nextConfigEncrypted,
        updatedAt: nowMs,
      })
      .where(eq(notificationChannels.id, id))
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'notification_channel.updated',
      actor: auth.actor,
      targetType: 'notification_channel',
      targetId: id,
      detail: { name: updated!.name, configUpdated: body.config !== undefined },
      nowMs,
    });

    return ok(c, await formatNotificationChannelRow(updated!, c.env.APP_MASTER_KEY));
  });

  app.delete('/channels/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');

    const deleted = await db
      .delete(notificationChannels)
      .where(eq(notificationChannels.id, id))
      .returning({ id: notificationChannels.id })
      .get();
    if (!deleted) {
      throw new ApiError(404, 'NOT_FOUND', `Notification channel not found: ${id}`);
    }

    await recordAuditLog(db, {
      action: 'notification_channel.deleted',
      actor: auth.actor,
      targetType: 'notification_channel',
      targetId: id,
    });

    return ok(c, { deleted: true, id });
  });

  app.post('/channels/:id/test', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const body = await parseJsonBody(c, TestChannelBodySchema, { allowEmpty: true });
    const nowMs = Date.now();

    const channel = await db
      .select()
      .from(notificationChannels)
      .where(eq(notificationChannels.id, id))
      .get();
    if (!channel) {
      throw new ApiError(404, 'NOT_FOUND', `Notification channel not found: ${id}`);
    }

    let config: Record<string, unknown>;
    try {
      const decrypted = await decryptSecret(
        c.env.APP_MASTER_KEY,
        channel.configEncrypted,
        `notification_channels:${id}:config`,
      );
      const parsed = parseJsonSafe<unknown>(decrypted, {});
      config = isPlainObject(parsed) ? parsed : {};
    } catch {
      throw new ApiError(500, 'DECRYPT_FAILED', 'Failed to decrypt notification channel configuration');
    }

    const runtimeSettings = await loadRuntimeSettingsDoc(db);
    const timezone = runtimeSettings.defaultTimezone || 'Asia/Shanghai';
    const testedAtFormatted = formatRichTestTimestamp(nowMs, timezone);
    const testTitle = body.title ?? 'NodeCheck Test Notification';
    const testContent =
      body.content ??
      `NodeCheck ${APP_VERSION} 通道连通性测试通知。\n通道名称：${channel.name}\n测试时间：${testedAtFormatted}\n本次消耗额度：0 额度（通道连通性测试）`;
    const testRichReport: NotificationRichReport = {
      kind: 'test',
      headerTitle: testTitle,
      severity: 'info',
      alertType: 'test',
      appVersion: APP_VERSION,
      planName: `通道测试 · ${channel.name}`,
      triggerLabel: '通道连通性测试',
      batchId: null,
      testedAtMs: nowMs,
      testedAtFormatted,
      timezone,
      durationSec: null,
      counts: {
        total: 0,
        healthy: 0,
        abnormal: 0,
        gfwBlocked: 0,
        unreachable: 0,
        degraded: 0,
        indeterminate: 0,
        recovered: 0,
      },
      quotaUsage: {
        totalCostUnits: 0,
        totalTasks: 0,
        byProvider: [],
        summaryText: '0 额度（通道连通性测试）',
      },
      nodeResults: [],
      abnormalAnalysis: [],
      plainSummary: testContent,
    };

    const delivery = await sendNotificationToChannel(
      {
        id: channel.id,
        name: channel.name,
        channelType: channel.channelType,
        config,
      },
      {
        title: testTitle,
        content: testContent,
        alertType: 'test',
        severity: 'info',
        templateVars: {
          testedAt: testedAtFormatted,
          quotaUsage: '0 额度（通道连通性测试）',
          totalCostUnits: 0,
          appVersion: APP_VERSION,
        },
        richReport: testRichReport,
      },
      {
        emailBinding: c.env.SEND_EMAIL,
        nowMs,
      },
    );

    await db.insert(notificationLogs).values({
      id: `nlog_${crypto.randomUUID()}`,
      batchId: null,
      planId: null,
      nodeId: null,
      channelId: channel.id,
      alertType: 'test',
      status: delivery.ok ? 'sent' : 'failed',
      attempts: 1,
      errorMessage: delivery.ok ? null : (delivery.errorMessage ?? delivery.errorCode ?? 'Test delivery failed'),
      sentAt: nowMs,
    });

    await recordAuditLog(db, {
      action: 'notification_channel.tested',
      actor: auth.actor,
      targetType: 'notification_channel',
      targetId: id,
      detail: { ok: delivery.ok, httpStatus: delivery.httpStatus ?? null },
      nowMs,
    });

    return ok(c, { delivery });
  });

  // -------------------------------------------------------------------------
  // Notification Policies
  // -------------------------------------------------------------------------

  app.get('/policies', async (c) => {
    const db = c.get('db');
    const rows = await db
      .select()
      .from(notificationPolicies)
      .orderBy(desc(notificationPolicies.createdAt))
      .all();
    return ok(c, { items: rows.map(formatNotificationPolicyRow) });
  });

  app.post('/policies', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, CreatePolicyBodySchema);
    const nowMs = Date.now();

    const id = `pol_${crypto.randomUUID()}`;
    const inserted = await db
      .insert(notificationPolicies)
      .values({
        id,
        name: body.name,
        channelIdsJson: JSON.stringify([...new Set(body.channelIds)]),
        contentMode: body.contentMode,
        aggregationMode: body.aggregationMode,
        triggerMode: body.triggerMode,
        cooldownMin: body.cooldownMin,
        repeatIntervalHr: body.repeatIntervalHr,
        quietHoursJson:
          body.quietHours !== undefined && body.quietHours !== null
            ? JSON.stringify(body.quietHours)
            : null,
        systemAlertsEnabled: body.systemAlertsEnabled ? 1 : 0,
        createdAt: nowMs,
        updatedAt: nowMs,
      })
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'notification_policy.created',
      actor: auth.actor,
      targetType: 'notification_policy',
      targetId: id,
      detail: {
        name: body.name,
        contentMode: body.contentMode,
        aggregationMode: body.aggregationMode,
        triggerMode: body.triggerMode,
      },
      nowMs,
    });

    return ok(c, formatNotificationPolicyRow(inserted!), 201);
  });

  app.patch('/policies/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const body = await parseJsonBody(c, PatchPolicyBodySchema);
    const nowMs = Date.now();

    const existing = await db
      .select()
      .from(notificationPolicies)
      .where(eq(notificationPolicies.id, id))
      .get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Notification policy not found: ${id}`);
    }

    const updated = await db
      .update(notificationPolicies)
      .set({
        name: body.name ?? existing.name,
        channelIdsJson:
          body.channelIds !== undefined
            ? JSON.stringify([...new Set(body.channelIds)])
            : existing.channelIdsJson,
        contentMode: body.contentMode ?? existing.contentMode,
        aggregationMode: body.aggregationMode ?? existing.aggregationMode,
        triggerMode: body.triggerMode ?? existing.triggerMode,
        cooldownMin: body.cooldownMin ?? existing.cooldownMin,
        repeatIntervalHr: body.repeatIntervalHr ?? existing.repeatIntervalHr,
        quietHoursJson:
          body.quietHours !== undefined
            ? body.quietHours === null
              ? null
              : JSON.stringify(body.quietHours)
            : existing.quietHoursJson,
        systemAlertsEnabled:
          body.systemAlertsEnabled !== undefined
            ? body.systemAlertsEnabled
              ? 1
              : 0
            : existing.systemAlertsEnabled,
        updatedAt: nowMs,
      })
      .where(eq(notificationPolicies.id, id))
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'notification_policy.updated',
      actor: auth.actor,
      targetType: 'notification_policy',
      targetId: id,
      detail: { name: updated!.name },
      nowMs,
    });

    return ok(c, formatNotificationPolicyRow(updated!));
  });

  app.delete('/policies/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');

    const deleted = await db
      .delete(notificationPolicies)
      .where(eq(notificationPolicies.id, id))
      .returning({ id: notificationPolicies.id })
      .get();
    if (!deleted) {
      throw new ApiError(404, 'NOT_FOUND', `Notification policy not found: ${id}`);
    }

    await recordAuditLog(db, {
      action: 'notification_policy.deleted',
      actor: auth.actor,
      targetType: 'notification_policy',
      targetId: id,
    });

    return ok(c, { deleted: true, id });
  });

  // -------------------------------------------------------------------------
  // Notification Logs
  // -------------------------------------------------------------------------

  app.get('/logs', async (c) => {
    const db = c.get('db');
    const q = parseQuery(c, ListLogsQuerySchema);

    const conditions: SQL[] = [];
    if (q.channelId) conditions.push(eq(notificationLogs.channelId, q.channelId));
    if (q.batchId) conditions.push(eq(notificationLogs.batchId, q.batchId));
    if (q.planId) conditions.push(eq(notificationLogs.planId, q.planId));
    if (q.nodeId) conditions.push(eq(notificationLogs.nodeId, q.nodeId));
    if (q.alertType) conditions.push(eq(notificationLogs.alertType, q.alertType));
    if (q.status) {
      if (q.status === 'suppressed') {
        conditions.push(
          inArray(notificationLogs.status, ['suppressed_cooldown', 'suppressed_quiet']),
        );
      } else {
        conditions.push(eq(notificationLogs.status, q.status));
      }
    }

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    const [countRow, items] = await Promise.all([
      db
        .select({ total: sql<number>`COUNT(*)` })
        .from(notificationLogs)
        .where(whereClause)
        .get(),
      db
        .select()
        .from(notificationLogs)
        .where(whereClause)
        .orderBy(desc(notificationLogs.sentAt))
        .limit(q.limit)
        .offset(q.offset)
        .all(),
    ]);

    return ok(c, {
      total: Number(countRow?.total ?? 0),
      limit: q.limit,
      offset: q.offset,
      items,
    });
  });

  return app;
}
