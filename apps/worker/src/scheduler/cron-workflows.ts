import {
  IpProtocolSchema,
  estimateSystemCost,
  normalizeNodeStatus,
  type IpProtocol,
} from '@nodecheck/shared';
import { and, asc, desc, eq, gte, inArray, sql } from 'drizzle-orm';
import { buildLiveCostEstimateInput } from '../api/helpers';
import type { AppDb } from '../db/client';
import {
  nodeCurrentStates,
  nodes,
  notificationChannels,
  notificationLogs,
  notificationPolicies,
  providerAccounts,
  subscriptions,
} from '../db/schema';
import { normalizeEvidenceSummary } from '../engine/rollup';
import {
  sendNotificationToChannel,
  type EmailBindingLike,
} from '../notifications/channels';
import {
  buildMorningDigest,
  buildSystemAlertDispatch,
  formatCnLatencySummary,
  isInQuietHours,
  maskGfwBlockScopeForStatus,
  maskRemediationHintForStatus,
  type MorningDigestSourceEntry,
  type NotificationPolicyInput,
  type QuietHoursConfig,
  type SystemAlertInput,
} from '../notifications/policy';
import { formatUtcDate } from '../providers/registry';
import {
  enqueueDnsRefreshChunks,
  isSubrequestLimitError,
  sanitizeErrorMessage,
} from '../queue/handlers';
import { decryptSecret } from '../security/crypto';
import { createLogger, type Logger } from '../security/redact';
import { syncSubscription } from '../subscriptions/sync';

const MAX_SUBSCRIPTIONS_PER_TICK = 2;
const MAX_NOTIFICATION_DISPATCHES_PER_TICK = 8;
const MORNING_DIGEST_LOOKBACK_MS = 24 * 3_600_000;
const CF_FREE_QUOTA_ALERT_THRESHOLD_PCT = 85;

const defaultLogger = createLogger('scheduler.cron_workflows');

export interface CronWorkflowsOptions {
  fetchImpl?: typeof fetch;
  emailBinding?: EmailBindingLike;
  logger?: Logger;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseChannelIds(rawJson: string): string[] {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) return [];
    return [...new Set(parsed.filter((x): x is string => typeof x === 'string' && x.trim().length > 0))];
  } catch {
    return [];
  }
}

function parseQuietHours(rawJson: string | null): QuietHoursConfig | null {
  if (!rawJson) return null;
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!isPlainObject(parsed)) return null;
    if (typeof parsed.enabled !== 'boolean') return null;
    if (typeof parsed.start !== 'string' || typeof parsed.end !== 'string') return null;
    return {
      enabled: parsed.enabled,
      start: parsed.start,
      end: parsed.end,
      timezone: typeof parsed.timezone === 'string' ? parsed.timezone : 'Asia/Shanghai',
      morningDigest: parsed.morningDigest === true,
    };
  } catch {
    return null;
  }
}

function formatLocalDateKey(nowMs: number, timezone: string): string {
  const tz = timezone.trim() || 'Asia/Shanghai';
  try {
    const parts = new Intl.DateTimeFormat('en-CA', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    }).formatToParts(new Date(nowMs));
    const y = parts.find((p) => p.type === 'year')?.value;
    const m = parts.find((p) => p.type === 'month')?.value;
    const d = parts.find((p) => p.type === 'day')?.value;
    if (y && m && d) {
      return `${y}-${m}-${d}`;
    }
  } catch {
    // fallback to UTC
  }
  return formatUtcDate(nowMs);
}

function policyRowToInput(
  row: typeof notificationPolicies.$inferSelect,
  quietHours: QuietHoursConfig | null,
): NotificationPolicyInput {
  return {
    id: row.id,
    name: row.name,
    channelIds: parseChannelIds(row.channelIdsJson),
    contentMode: row.contentMode === 'all_nodes' ? 'all_nodes' : 'abnormal_only',
    aggregationMode: row.aggregationMode === 'per_node' ? 'per_node' : 'batch_summary',
    triggerMode:
      row.triggerMode === 'every_run' || row.triggerMode === 'state_change_only'
        ? row.triggerMode
        : 'incident_and_recovery',
    cooldownMin: row.cooldownMin,
    repeatIntervalHr: row.repeatIntervalHr,
    quietHours,
    systemAlertsEnabled: row.systemAlertsEnabled === 1,
  };
}

async function decryptChannelConfig(
  channel: typeof notificationChannels.$inferSelect,
  masterKey: string,
): Promise<Record<string, unknown>> {
  const plaintext = await decryptSecret(
    masterKey,
    channel.configEncrypted,
    `notification_channels:${channel.id}:config`,
  );
  const parsed: unknown = JSON.parse(plaintext);
  return isPlainObject(parsed) ? parsed : {};
}

/**
 * Scheduled subscription auto-sync: syncs at most 2 due enabled subscriptions per minute tick
 * to stay well within Cloudflare Workers Free CPU and subrequest limits.
 */
export async function runDueSubscriptionAutoSync(
  db: AppDb,
  env: Cloudflare.Env,
  nowMs: number,
  opts?: CronWorkflowsOptions,
): Promise<{ synced: number; errors: string[] }> {
  const logger = opts?.logger ?? defaultLogger;
  const errors: string[] = [];
  let synced = 0;

  const dueSubs = await db
    .select({ id: subscriptions.id })
    .from(subscriptions)
    .where(
      and(
        eq(subscriptions.enabled, 1),
        sql`(${subscriptions.lastSyncAt} IS NULL OR (${subscriptions.lastSyncAt} + ${subscriptions.syncIntervalMin} * 60000) <= ${nowMs})`,
      ),
    )
    .orderBy(asc(sql`COALESCE(${subscriptions.lastSyncAt}, 0)`))
    .limit(MAX_SUBSCRIPTIONS_PER_TICK)
    .all();

  for (const sub of dueSubs) {
    try {
      const res = await syncSubscription(db, { APP_MASTER_KEY: env.APP_MASTER_KEY }, sub.id, {
        nowMs,
        fetchImpl: opts?.fetchImpl,
      });
      if (env.CHECK_QUEUE && res.addedDomainTargets.length > 0) {
        await enqueueDnsRefreshChunks(env.CHECK_QUEUE, res.addedDomainTargets);
      }
      synced++;
    } catch (err) {
      const msg = sanitizeErrorMessage(err);
      errors.push(`subscription_auto_sync(${sub.id}): ${msg}`);
      logger.warn('Scheduled subscription auto-sync failed', {
        subscriptionId: sub.id,
        error: msg,
      });
    }
  }

  return { synced, errors };
}

/**
 * Quiet-hours morning digest dispatcher: for policies with `quietHours.enabled && morningDigest`
 * that are currently OUTSIDE quiet hours, summarizes `suppressed_quiet` logs from the past 24h
 * and dispatches at most once per local day / quiet-window exit.
 */
export async function runQuietHoursMorningDigests(
  db: AppDb,
  env: Cloudflare.Env,
  nowMs: number,
  opts?: CronWorkflowsOptions,
): Promise<{ sent: number; errors: string[] }> {
  const logger = opts?.logger ?? defaultLogger;
  const errors: string[] = [];
  let sent = 0;
  let dispatchesUsed = 0;

  const policies = await db
    .select()
    .from(notificationPolicies)
    .where(sql`${notificationPolicies.quietHoursJson} IS NOT NULL`)
    .all();

  if (policies.length === 0) {
    return { sent, errors };
  }

  let hitSubrequestLimit = false;
  for (const policy of policies) {
    if (hitSubrequestLimit || dispatchesUsed >= MAX_NOTIFICATION_DISPATCHES_PER_TICK) {
      break;
    }

    const quietHours = parseQuietHours(policy.quietHoursJson);
    if (!quietHours || !quietHours.enabled || !quietHours.morningDigest) {
      continue;
    }
    if (isInQuietHours(quietHours, nowMs)) {
      continue;
    }

    const channelIds = parseChannelIds(policy.channelIdsJson);
    if (channelIds.length === 0) {
      continue;
    }

    const tz = quietHours.timezone ?? 'Asia/Shanghai';
    const localDayKey = formatLocalDateKey(nowMs, tz);
    const digestBatchId = `morning_digest:${policy.id}:${localDayKey}`;

    const alreadySentToday = await db
      .select({ id: notificationLogs.id })
      .from(notificationLogs)
      .where(
        and(
          eq(notificationLogs.alertType, 'morning_digest'),
          eq(notificationLogs.batchId, digestBatchId),
        ),
      )
      .get();
    if (alreadySentToday) {
      continue;
    }

    const lastDigest = await db
      .select({ sentAt: notificationLogs.sentAt })
      .from(notificationLogs)
      .where(
        and(
          eq(notificationLogs.alertType, 'morning_digest'),
          eq(notificationLogs.planId, policy.id),
        ),
      )
      .orderBy(desc(notificationLogs.sentAt))
      .limit(1)
      .get();

    const sinceMs = Math.max(
      nowMs - MORNING_DIGEST_LOOKBACK_MS,
      lastDigest ? lastDigest.sentAt + 1 : 0,
    );

    const suppressedLogs = await db
      .select()
      .from(notificationLogs)
      .where(
        and(
          eq(notificationLogs.status, 'suppressed_quiet'),
          inArray(notificationLogs.channelId, channelIds),
          gte(notificationLogs.sentAt, sinceMs),
        ),
      )
      .orderBy(asc(notificationLogs.sentAt))
      .limit(100)
      .all();

    if (suppressedLogs.length === 0) {
      continue;
    }

    // Deduplicate across channels so each (batchId, nodeId, sentAt) event counts once in the digest
    const uniqueNodeIds = [
      ...new Set(suppressedLogs.map((l) => l.nodeId).filter((id): id is string => Boolean(id))),
    ];

    const nodeMap = new Map<string, typeof nodes.$inferSelect>();
    const stateMap = new Map<string, typeof nodeCurrentStates.$inferSelect>();
    if (uniqueNodeIds.length > 0) {
      const [nodeRows, stateRows] = await Promise.all([
        db.select().from(nodes).where(inArray(nodes.id, uniqueNodeIds.slice(0, 50))).all(),
        db
          .select()
          .from(nodeCurrentStates)
          .where(inArray(nodeCurrentStates.nodeId, uniqueNodeIds.slice(0, 50)))
          .all(),
      ]);
      for (const n of nodeRows) nodeMap.set(n.id, n);
      for (const s of stateRows) stateMap.set(s.nodeId, s);
    }

    const seenEventKeys = new Set<string>();
    const sourceEntries: MorningDigestSourceEntry[] = [];
    for (const log of suppressedLogs) {
      const eventKey = `${log.batchId ?? ''}|${log.nodeId ?? ''}|${log.sentAt}`;
      if (seenEventKeys.has(eventKey)) {
        continue;
      }
      seenEventKeys.add(eventKey);
      const nodeRow = log.nodeId ? nodeMap.get(log.nodeId) : undefined;
      const stateRow = log.nodeId ? stateMap.get(log.nodeId) : undefined;
      const resolvedStatus = stateRow?.status
        ? normalizeNodeStatus(stateRow.status)
        : 'endpoint_unreachable';
      const parsedIpProto = IpProtocolSchema.safeParse(nodeRow?.detectedIpProtocol);
      const ipProtocol: IpProtocol | null = parsedIpProto.success ? parsedIpProto.data : null;
      let cnLatencySummary: string | null = null;
      if (stateRow?.evidenceSummaryJson) {
        try {
          cnLatencySummary = formatCnLatencySummary(
            normalizeEvidenceSummary(JSON.parse(stateRow.evidenceSummaryJson)),
          );
        } catch {
          cnLatencySummary = null;
        }
      }
      sourceEntries.push({
        channelId: log.channelId,
        nodeId: log.nodeId,
        reason: 'suppressed_quiet',
        nodeName: nodeRow?.name ?? log.nodeId ?? '未知节点',
        host: nodeRow?.host,
        port: nodeRow?.port,
        status: resolvedStatus,
        gfwBlockScope: maskGfwBlockScopeForStatus(resolvedStatus, stateRow?.gfwBlockScope),
        remediationHint: maskRemediationHintForStatus(resolvedStatus, stateRow?.remediationHint),
        ipProtocol,
        cnLatencySummary,
        explanationText: stateRow?.explanationText ?? null,
        suppressedAt: log.sentAt,
        morningDigestEligible: true,
      });
    }

    const digest = buildMorningDigest(sourceEntries, { timezone: tz, nowMs });
    if (!digest) {
      continue;
    }

    const enabledChannels = await db
      .select()
      .from(notificationChannels)
      .where(and(eq(notificationChannels.enabled, 1), inArray(notificationChannels.id, channelIds)))
      .all();

    for (const ch of enabledChannels) {
      if (dispatchesUsed >= MAX_NOTIFICATION_DISPATCHES_PER_TICK) {
        break;
      }
      dispatchesUsed++;
      try {
        const config = await decryptChannelConfig(ch, env.APP_MASTER_KEY);
        const result = await sendNotificationToChannel(
          {
            id: ch.id,
            name: ch.name,
            channelType: ch.channelType,
            config,
          },
          {
            title: digest.title,
            content: digest.content,
            alertType: digest.alertType,
            severity: digest.severity,
            templateVars: digest.templateVars,
            richReport: digest.richReport,
          },
          {
            fetchImpl: opts?.fetchImpl,
            emailBinding: opts?.emailBinding ?? env.SEND_EMAIL,
            nowMs,
          },
        );

        if (!result.ok && result.errorCode === 'SUBREQUEST_LIMIT') {
          hitSubrequestLimit = true;
          const msg = sanitizeErrorMessage(
            result.errorMessage ?? result.errorCode ?? 'Subrequest limit reached',
          );
          errors.push(`morning_digest(${policy.id}:${ch.id}): ${msg}`);
          logger.warn('Morning digest deferred due to subrequest limit; will retry on next tick', {
            policyId: policy.id,
            channelId: ch.id,
            error: msg,
          });
          break;
        }

        await db.insert(notificationLogs).values({
          id: `nlog_${crypto.randomUUID()}`,
          batchId: digestBatchId,
          planId: policy.id,
          nodeId: null,
          channelId: ch.id,
          alertType: 'morning_digest',
          status: result.ok ? 'sent' : 'failed',
          attempts: 1,
          errorMessage: result.ok
            ? null
            : sanitizeErrorMessage(result.errorMessage ?? result.errorCode ?? 'Morning digest failed'),
          sentAt: nowMs,
        });

        if (result.ok) {
          sent++;
        }
      } catch (err) {
        const msg = sanitizeErrorMessage(err);
        errors.push(`morning_digest(${policy.id}:${ch.id}): ${msg}`);
        if (isSubrequestLimitError(err)) {
          hitSubrequestLimit = true;
          logger.warn('Morning digest deferred due to subrequest limit; will retry on next tick', {
            policyId: policy.id,
            channelId: ch.id,
            error: msg,
          });
          break;
        }
        logger.warn('Morning digest delivery failed', {
          policyId: policy.id,
          channelId: ch.id,
          error: msg,
        });
        await db.insert(notificationLogs).values({
          id: `nlog_${crypto.randomUUID()}`,
          batchId: digestBatchId,
          planId: policy.id,
          nodeId: null,
          channelId: ch.id,
          alertType: 'morning_digest',
          status: 'failed',
          attempts: 1,
          errorMessage: msg,
          sentAt: nowMs,
        });
      }
    }
  }

  return { sent, errors };
}

/**
 * Sends a deduplicated system alert (at-most-once per UTC day per `incidentKey`) to all channels
 * attached to notification policies with `systemAlertsEnabled = 1`.
 */
export async function triggerSystemAlertOncePerUtcDay(
  db: AppDb,
  env: Cloudflare.Env,
  alert: SystemAlertInput,
  incidentKey: string,
  nowMs: number,
  opts?: CronWorkflowsOptions,
): Promise<{ sent: number; errors: string[]; deferredDueToSubrequestLimit?: boolean }> {
  const logger = opts?.logger ?? defaultLogger;
  const errors: string[] = [];
  let sent = 0;
  let deferredDueToSubrequestLimit = false;

  const policies = await db
    .select()
    .from(notificationPolicies)
    .where(eq(notificationPolicies.systemAlertsEnabled, 1))
    .all();

  if (policies.length === 0) {
    return { sent, errors };
  }

  const todayUtc = formatUtcDate(nowMs);
  const dedupBatchId = `sys:${todayUtc}:${incidentKey}`;

  const existing = await db
    .select({ id: notificationLogs.id })
    .from(notificationLogs)
    .where(
      and(
        eq(notificationLogs.alertType, 'system_alert'),
        eq(notificationLogs.batchId, dedupBatchId),
      ),
    )
    .get();
  if (existing) {
    return { sent, errors };
  }

  // Build dispatches across eligible policies and deduplicate by channelId for this incident
  const dispatchByChannel = new Map<string, ReturnType<typeof buildSystemAlertDispatch>[number]>();
  for (const policyRow of policies) {
    const quietHours = parseQuietHours(policyRow.quietHoursJson);
    const plans = buildSystemAlertDispatch(policyRowToInput(policyRow, quietHours), alert, nowMs);
    for (const plan of plans) {
      if (!dispatchByChannel.has(plan.channelId)) {
        dispatchByChannel.set(plan.channelId, plan);
      }
    }
  }

  const channelIds = [...dispatchByChannel.keys()];
  if (channelIds.length === 0) {
    return { sent, errors };
  }

  const enabledChannels = await db
    .select()
    .from(notificationChannels)
    .where(and(eq(notificationChannels.enabled, 1), inArray(notificationChannels.id, channelIds)))
    .all();

  let dispatchesUsed = 0;
  for (const ch of enabledChannels) {
    if (dispatchesUsed >= MAX_NOTIFICATION_DISPATCHES_PER_TICK) {
      break;
    }
    const plan = dispatchByChannel.get(ch.id);
    if (!plan) continue;
    dispatchesUsed++;

    try {
      const config = await decryptChannelConfig(ch, env.APP_MASTER_KEY);
      const result = await sendNotificationToChannel(
        {
          id: ch.id,
          name: ch.name,
          channelType: ch.channelType,
          config,
        },
        {
          title: plan.title,
          content: plan.content,
          alertType: plan.alertType,
          severity: plan.severity,
          templateVars: plan.templateVars,
          richReport: plan.richReport,
        },
        {
          fetchImpl: opts?.fetchImpl,
          emailBinding: opts?.emailBinding ?? env.SEND_EMAIL,
          nowMs,
        },
      );

      if (!result.ok && result.errorCode === 'SUBREQUEST_LIMIT') {
        deferredDueToSubrequestLimit = true;
        const msg = sanitizeErrorMessage(
          result.errorMessage ?? result.errorCode ?? 'Subrequest limit reached',
        );
        errors.push(`system_alert(${incidentKey}:${ch.id}): ${msg}`);
        logger.warn('System alert deferred due to subrequest limit; will retry on next tick', {
          incidentKey,
          channelId: ch.id,
          error: msg,
        });
        break;
      }

      await db.insert(notificationLogs).values({
        id: `nlog_${crypto.randomUUID()}`,
        batchId: dedupBatchId,
        planId: null,
        nodeId: null,
        channelId: ch.id,
        alertType: 'system_alert',
        status: result.ok ? 'sent' : 'failed',
        attempts: 1,
        errorMessage: result.ok
          ? null
          : sanitizeErrorMessage(result.errorMessage ?? result.errorCode ?? 'System alert failed'),
        sentAt: nowMs,
      });

      if (result.ok) {
        sent++;
      }
    } catch (err) {
      const msg = sanitizeErrorMessage(err);
      errors.push(`system_alert(${incidentKey}:${ch.id}): ${msg}`);
      if (isSubrequestLimitError(err)) {
        deferredDueToSubrequestLimit = true;
        logger.warn('System alert deferred due to subrequest limit; will retry on next tick', {
          incidentKey,
          channelId: ch.id,
          error: msg,
        });
        break;
      }
      logger.warn('System alert delivery failed', {
        incidentKey,
        channelId: ch.id,
        error: msg,
      });
      await db.insert(notificationLogs).values({
        id: `nlog_${crypto.randomUUID()}`,
        batchId: dedupBatchId,
        planId: null,
        nodeId: null,
        channelId: ch.id,
        alertType: 'system_alert',
        status: 'failed',
        attempts: 1,
        errorMessage: msg,
        sentAt: nowMs,
      });
    }
  }

  return deferredDueToSubrequestLimit
    ? { sent, errors, deferredDueToSubrequestLimit: true }
    : { sent, errors };
}

/**
 * Evaluates system-health alert conditions during minute ticks (bounded & once-per-UTC-day deduped):
 * 1. Provider accounts paused with `circuit_open` or `quota_exhausted`.
 * 2. Cloudflare Free tier estimated quota utilization exceeding 85%.
 */
export async function runSystemAlertChecks(
  db: AppDb,
  env: Cloudflare.Env,
  nowMs: number,
  opts?: CronWorkflowsOptions,
): Promise<{ sent: number; errors: string[] }> {
  const errors: string[] = [];
  let sent = 0;

  // Fast exit when no notification policy opts into system alerts
  const hasSystemAlertPolicy = await db
    .select({ id: notificationPolicies.id })
    .from(notificationPolicies)
    .where(eq(notificationPolicies.systemAlertsEnabled, 1))
    .limit(1)
    .get();
  if (!hasSystemAlertPolicy) {
    return { sent, errors };
  }

  // 1. Provider circuit_open / quota_exhausted alerts
  const pausedProviders = await db
    .select()
    .from(providerAccounts)
    .where(
      and(
        eq(providerAccounts.enabled, 1),
        inArray(providerAccounts.pauseReason, ['circuit_open', 'quota_exhausted']),
      ),
    )
    .all();

  let hitSubrequestLimit = false;
  for (const prov of pausedProviders) {
    const isCircuit = prov.pauseReason === 'circuit_open';
    const res = await triggerSystemAlertOncePerUtcDay(
      db,
      env,
      {
        kind: isCircuit ? 'provider_circuit_open' : 'provider_quota_exhausted',
        title: isCircuit
          ? `探针供应商熔断开启（${prov.name}）`
          : `探针供应商配额耗尽（${prov.name}）`,
        message: isCircuit
          ? `探针供应商「${prov.name}」连续出现 API 异常，已自动开启熔断保护。`
          : `探针供应商「${prov.name}」上游额度已耗尽，已暂停调度，请充值或手动恢复。`,
        severity: 'critical',
        sourceId: prov.id,
        details: {
          providerId: prov.id,
          providerType: prov.providerType,
          pauseReason: prov.pauseReason,
          consecutiveApiErrors: prov.consecutiveApiErrors,
        },
      },
      `${prov.pauseReason}:${prov.id}`,
      nowMs,
      opts,
    );
    sent += res.sent;
    errors.push(...res.errors);
    if (res.deferredDueToSubrequestLimit) {
      hitSubrequestLimit = true;
      break;
    }
  }

  if (hitSubrequestLimit) {
    return { sent, errors };
  }

  // 2. Cloudflare Free quota warning (> 85%)
  const todayUtc = formatUtcDate(nowMs);
  const cfWarnDedupBatchId = `sys:${todayUtc}:cf_free_quota_warning`;
  const alreadyWarnedCf = await db
    .select({ id: notificationLogs.id })
    .from(notificationLogs)
    .where(
      and(
        eq(notificationLogs.alertType, 'system_alert'),
        eq(notificationLogs.batchId, cfWarnDedupBatchId),
      ),
    )
    .get();

  if (!alreadyWarnedCf) {
    try {
      const estimateInput = await buildLiveCostEstimateInput(db);
      if (estimateInput.cfPlan === 'free') {
        const estimate = estimateSystemCost(estimateInput);
        const cf = estimate.cloudflare;
        const maxPct = Math.max(
          cf.queuesPct,
          cf.d1WritesPct,
          cf.workersReqPct,
          cf.d1StoragePct,
        );
        if (maxPct > CF_FREE_QUOTA_ALERT_THRESHOLD_PCT) {
          const res = await triggerSystemAlertOncePerUtcDay(
            db,
            env,
            {
              kind: 'cf_free_quota_warning',
              title: `Cloudflare Free 免费配额预警（最高 ${Math.round(maxPct)}%）`,
              message: `当前监控计划在 Cloudflare Free 套餐下的预估配额占用已超过 ${CF_FREE_QUOTA_ALERT_THRESHOLD_PCT}%，建议开启省队列模式或调低巡检频率。`,
              severity: maxPct >= 95 ? 'critical' : 'warning',
              sourceId: 'cf_free_quota',
              details: {
                queuesPct: `${cf.queuesPct}%`,
                d1WritesPct: `${cf.d1WritesPct}%`,
                workersReqPct: `${cf.workersReqPct}%`,
                d1StoragePct: `${cf.d1StoragePct}%`,
              },
            },
            'cf_free_quota_warning',
            nowMs,
            opts,
          );
          sent += res.sent;
          errors.push(...res.errors);
        }
      }
    } catch (err) {
      errors.push(`cf_free_quota_check: ${sanitizeErrorMessage(err)}`);
    }
  }

  return { sent, errors };
}
