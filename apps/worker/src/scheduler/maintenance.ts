import { eq } from 'drizzle-orm';
import { archiveExpiredMaintenanceData } from '../archive/r2';
import { createDb, type AppDb } from '../db/client';
import { appSettings } from '../db/schema';
import { formatUtcDate } from '../providers/registry';
import { createLogger, type Logger } from '../security/redact';

export const BATCH_DELETE_LIMIT = 2000;
export const DAY_MS = 86_400_000;
export const OUTBOX_DLQ_RETENTION_DAYS = 7;
export const LOGIN_RATE_LIMIT_WINDOW_MS = 86_400_000;

export interface RetentionDaysConfig {
  observations: number;
  batches: number;
  daily: number;
}

export const DEFAULT_RETENTION_DAYS: Readonly<RetentionDaysConfig> = {
  observations: 14,
  batches: 90,
  daily: 365,
};

export interface MaintenanceSummary {
  statDate: string;
  dailyStatsUpserted: number;
  observationsDeleted: number;
  summariesDeleted: number;
  batchesDeleted: number;
  tasksDeleted: number;
  notificationLogsDeleted: number;
  auditLogsDeleted: number;
  outboxDeleted: number;
  dlqDeleted: number;
  dailyStatsDeleted: number;
  sessionsDeleted: number;
  rateLimitsDeleted: number;
  totalDeleted: number;
}

export interface MaintenanceArchiveContext {
  env: Cloudflare.Env;
  db: AppDb;
  nowMs: number;
  statDate: string;
  retentionDays: RetentionDaysConfig;
  cutoffs: {
    observationsBeforeMs: number;
    summariesBeforeMs: number;
    batchesBeforeMs: number;
    dailyBeforeDate: string;
    outboxAndDlqBeforeMs: number;
  };
  batchDeleteLimit: number;
  logger: Logger;
}

export type MaintenancePreDeleteHook = (ctx: MaintenanceArchiveContext) => Promise<void>;

export interface MaintenanceOptions {
  logger?: Logger;
  batchDeleteLimit?: number;
  beforeDelete?: MaintenancePreDeleteHook;
}

const defaultLogger = createLogger('scheduler.maintenance');

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parsePositiveInt(value: unknown, fallback: number): number {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 1) {
    return Math.floor(value);
  }
  return fallback;
}

function utcDayStartMs(nowMs: number): number {
  const date = new Date(nowMs);
  return Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate(), 0, 0, 0, 0);
}

function extractChanges(result: D1Result): number {
  const changes = Number(result.meta?.changes ?? 0);
  return Number.isFinite(changes) && changes > 0 ? Math.trunc(changes) : 0;
}

export async function loadRetentionDays(db: AppDb): Promise<RetentionDaysConfig> {
  const row = await db.select().from(appSettings).where(eq(appSettings.key, 'runtime')).get();
  if (!row?.valueJson) {
    return { ...DEFAULT_RETENTION_DAYS };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(row.valueJson);
  } catch {
    return { ...DEFAULT_RETENTION_DAYS };
  }

  if (!isPlainObject(parsed) || !isPlainObject(parsed.retentionDays)) {
    return { ...DEFAULT_RETENTION_DAYS };
  }

  const rawRetention = parsed.retentionDays;
  return {
    observations: parsePositiveInt(rawRetention.observations, DEFAULT_RETENTION_DAYS.observations),
    batches: parsePositiveInt(rawRetention.batches, DEFAULT_RETENTION_DAYS.batches),
    daily: parsePositiveInt(rawRetention.daily, DEFAULT_RETENTION_DAYS.daily),
  };
}

/**
 * Aggregates yesterday's UTC `node_batch_summaries` (`[yesterdayStartMs, todayStartMs)`) into
 * `node_daily_stats` using an idempotent `ON CONFLICT(node_id, stat_date) DO UPDATE`.
 */
async function rollupYesterdayDailyStats(
  d1: D1Database,
  statDate: string,
  yesterdayStartMs: number,
  todayStartMs: number,
): Promise<number> {
  const res = await d1
    .prepare(
      `INSERT INTO node_daily_stats (
        node_id,
        stat_date,
        total_checks,
        healthy_checks,
        abnormal_checks,
        indeterminate_checks,
        avg_rtt_ms
      )
      SELECT
        node_id,
        ? AS stat_date,
        COUNT(*) AS total_checks,
        SUM(CASE WHEN status = 'healthy' THEN 1 ELSE 0 END) AS healthy_checks,
        SUM(
          CASE
            WHEN status IN (
              'endpoint_unreachable',
              'gfw_blocked',
              'suspected_cross_border_restricted',
              'partial_degraded'
            ) THEN 1
            ELSE 0
          END
        ) AS abnormal_checks,
        SUM(
          CASE
            WHEN status IN ('check_error_indeterminate', 'unsupported_protocol') THEN 1
            ELSE 0
          END
        ) AS indeterminate_checks,
        AVG(avg_rtt_ms) AS avg_rtt_ms
      FROM node_batch_summaries
      WHERE created_at >= ? AND created_at < ?
      GROUP BY node_id
      ON CONFLICT(node_id, stat_date) DO UPDATE SET
        total_checks = excluded.total_checks,
        healthy_checks = excluded.healthy_checks,
        abnormal_checks = excluded.abnormal_checks,
        indeterminate_checks = excluded.indeterminate_checks,
        avg_rtt_ms = excluded.avg_rtt_ms`,
    )
    .bind(statDate, yesterdayStartMs, todayStartMs)
    .run();

  return extractChanges(res);
}

/**
 * Daily maintenance routine (Spec Section 5.2, invoked at UTC 03:00):
 * 1. Rolls up yesterday's UTC `node_batch_summaries` into `node_daily_stats` BEFORE cleanup.
 * 2. Runs optional pre-delete hook (e.g., R2 archival) when configured.
 * 3. Performs tiered retention cleanup capped strictly at `LIMIT 2000` rows per table per run
 *    using SQLite/D1-safe `rowid IN (SELECT rowid ... LIMIT ?)` subqueries.
 *    NEVER deletes active (`queued`/`running`) batches, `pending` outbox/DLQ rows, unexpired
 *    sessions/active rate-limit locks, `node_plan_states`, or `node_current_states`.
 */
export async function runDailyMaintenance(
  env: Cloudflare.Env,
  nowMs: number = Date.now(),
  opts?: MaintenanceOptions,
): Promise<MaintenanceSummary> {
  const db = createDb(env.DB);
  const logger = opts?.logger ?? defaultLogger;
  const limit =
    typeof opts?.batchDeleteLimit === 'number' && Number.isFinite(opts.batchDeleteLimit)
      ? Math.max(1, Math.min(BATCH_DELETE_LIMIT, Math.floor(opts.batchDeleteLimit)))
      : BATCH_DELETE_LIMIT;

  const retentionDays = await loadRetentionDays(db);

  const todayStartMs = utcDayStartMs(nowMs);
  const yesterdayStartMs = todayStartMs - DAY_MS;
  const statDate = formatUtcDate(yesterdayStartMs);

  const observationsBeforeMs = nowMs - retentionDays.observations * DAY_MS;
  const batchesBeforeMs = nowMs - retentionDays.batches * DAY_MS;
  // Never prune yesterday's UTC rollup window during the same UTC day (even when retentionDays.batches === 1)
  const summariesBeforeMs = Math.min(batchesBeforeMs, yesterdayStartMs);
  const dailyBeforeDate = formatUtcDate(todayStartMs - retentionDays.daily * DAY_MS);
  const outboxAndDlqBeforeMs = nowMs - OUTBOX_DLQ_RETENTION_DAYS * DAY_MS;
  const rateLimitBeforeMs = nowMs - LOGIN_RATE_LIMIT_WINDOW_MS;

  // Step 1: Roll up yesterday's summaries into node_daily_stats BEFORE any observation/summary deletion
  const dailyStatsUpserted = await rollupYesterdayDailyStats(
    env.DB,
    statDate,
    yesterdayStartMs,
    todayStartMs,
  );

  // Step 2: Optional stateless pre-delete archival hook (or R2 archival when ARCHIVE_BUCKET is bound)
  const archiveCtx: MaintenanceArchiveContext = {
    env,
    db,
    nowMs,
    statDate,
    retentionDays,
    cutoffs: {
      observationsBeforeMs,
      summariesBeforeMs,
      batchesBeforeMs,
      dailyBeforeDate,
      outboxAndDlqBeforeMs,
    },
    batchDeleteLimit: limit,
    logger,
  };
  if (opts?.beforeDelete) {
    await opts.beforeDelete(archiveCtx);
  } else if (env.ARCHIVE_BUCKET) {
    await archiveExpiredMaintenanceData(archiveCtx);
  }

  // Step 3: Tiered LIMIT 2000 batched deletions (order avoids hidden ON DELETE CASCADE amplification)
  const observationsDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM probe_observations
      WHERE rowid IN (
        SELECT rowid
        FROM probe_observations
        WHERE observed_at < ?
        ORDER BY observed_at ASC, rowid ASC
        LIMIT ?
      )`,
    )
      .bind(observationsBeforeMs, limit)
      .run(),
  );

  const summariesDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM node_batch_summaries
      WHERE rowid IN (
        SELECT rowid
        FROM node_batch_summaries
        WHERE created_at < ?
        ORDER BY created_at ASC, rowid ASC
        LIMIT ?
      )`,
    )
      .bind(summariesBeforeMs, limit)
      .run(),
  );

  // Delete expired check_tasks first so deleting check_batches never triggers unbounded ON DELETE CASCADE
  const tasksDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM check_tasks
      WHERE rowid IN (
        SELECT t.rowid
        FROM check_tasks t
        LEFT JOIN check_batches b ON b.id = t.batch_id
        WHERE (
          b.id IS NOT NULL
          AND b.status IN ('completed', 'partial_completed', 'paused_budget', 'failed')
          AND COALESCE(b.finished_at, b.started_at) < ?
        ) OR (
          b.id IS NULL
          AND t.updated_at < ?
        )
        ORDER BY COALESCE(b.finished_at, b.started_at, t.updated_at) ASC, t.batch_id ASC, t.rowid ASC
        LIMIT ?
      )`,
    )
      .bind(batchesBeforeMs, batchesBeforeMs, limit)
      .run(),
  );

  // Only delete expired terminal check_batches once their child check_tasks have been drained
  const batchesDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM check_batches
      WHERE rowid IN (
        SELECT b.rowid
        FROM check_batches b
        WHERE b.status IN ('completed', 'partial_completed', 'paused_budget', 'failed')
          AND COALESCE(b.finished_at, b.started_at) < ?
          AND NOT EXISTS (
            SELECT 1 FROM check_tasks t WHERE t.batch_id = b.id
          )
        ORDER BY COALESCE(b.finished_at, b.started_at) ASC, b.rowid ASC
        LIMIT ?
      )`,
    )
      .bind(batchesBeforeMs, limit)
      .run(),
  );

  const notificationLogsDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM notification_logs
      WHERE rowid IN (
        SELECT rowid
        FROM notification_logs
        WHERE sent_at < ?
        ORDER BY sent_at ASC, rowid ASC
        LIMIT ?
      )`,
    )
      .bind(batchesBeforeMs, limit)
      .run(),
  );

  const auditLogsDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM audit_logs
      WHERE rowid IN (
        SELECT rowid
        FROM audit_logs
        WHERE created_at < ?
        ORDER BY created_at ASC, rowid ASC
        LIMIT ?
      )`,
    )
      .bind(batchesBeforeMs, limit)
      .run(),
  );

  const outboxDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM outbox_events
      WHERE rowid IN (
        SELECT rowid
        FROM outbox_events
        WHERE status != 'pending'
          AND COALESCE(dispatched_at, created_at) < ?
        ORDER BY COALESCE(dispatched_at, created_at) ASC, rowid ASC
        LIMIT ?
      )`,
    )
      .bind(outboxAndDlqBeforeMs, limit)
      .run(),
  );

  const dlqDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM dlq_messages
      WHERE rowid IN (
        SELECT rowid
        FROM dlq_messages
        WHERE status != 'pending'
          AND COALESCE(handled_at, received_at) < ?
        ORDER BY COALESCE(handled_at, received_at) ASC, rowid ASC
        LIMIT ?
      )`,
    )
      .bind(outboxAndDlqBeforeMs, limit)
      .run(),
  );

  const sessionsDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM admin_sessions
      WHERE rowid IN (
        SELECT rowid
        FROM admin_sessions
        WHERE expires_at <= ?
        ORDER BY expires_at ASC, rowid ASC
        LIMIT ?
      )`,
    )
      .bind(nowMs, limit)
      .run(),
  );

  const rateLimitsDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM login_rate_limits
      WHERE rowid IN (
        SELECT rowid
        FROM login_rate_limits
        WHERE window_start_at < ?
          AND (locked_until IS NULL OR locked_until <= ?)
        ORDER BY window_start_at ASC, rowid ASC
        LIMIT ?
      )`,
    )
      .bind(rateLimitBeforeMs, nowMs, limit)
      .run(),
  );

  const dailyStatsDeleted = extractChanges(
    await env.DB.prepare(
      `DELETE FROM node_daily_stats
      WHERE rowid IN (
        SELECT rowid
        FROM node_daily_stats
        WHERE stat_date < ?
        ORDER BY stat_date ASC, rowid ASC
        LIMIT ?
      )`,
    )
      .bind(dailyBeforeDate, limit)
      .run(),
  );

  const totalDeleted =
    observationsDeleted +
    summariesDeleted +
    batchesDeleted +
    tasksDeleted +
    notificationLogsDeleted +
    auditLogsDeleted +
    outboxDeleted +
    dlqDeleted +
    dailyStatsDeleted +
    sessionsDeleted +
    rateLimitsDeleted;

  const summary: MaintenanceSummary = {
    statDate,
    dailyStatsUpserted,
    observationsDeleted,
    summariesDeleted,
    batchesDeleted,
    tasksDeleted,
    notificationLogsDeleted,
    auditLogsDeleted,
    outboxDeleted,
    dlqDeleted,
    dailyStatsDeleted,
    sessionsDeleted,
    rateLimitsDeleted,
    totalDeleted,
  };

  logger.info('Daily maintenance completed', { ...summary });
  return summary;
}
