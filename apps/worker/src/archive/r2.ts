import type { MaintenanceArchiveContext } from '../scheduler/maintenance';

export interface R2ArchiveResult {
  archived: boolean;
  observationsArchived: number;
  summariesArchived: number;
  keys: string[];
}

interface ArchiveEnvelope {
  schemaVersion: 1;
  table: 'probe_observations' | 'node_batch_summaries';
  statDate: string;
  archivedAt: number;
  cutoffBeforeMs: number;
  rowCount: number;
  rows: Record<string, unknown>[];
}

/**
 * Archives expiring `probe_observations` and `node_batch_summaries` rows as JSON objects into
 * the optional `env.ARCHIVE_BUCKET` R2 binding before daily maintenance deletes them from D1.
 *
 * Queries use the exact same `WHERE` + `ORDER BY ... ASC, rowid ASC LIMIT ?` clauses as
 * `runDailyMaintenance` so the archived rows match the deleted batch 1:1. Tables with 0
 * expiring rows are skipped to avoid empty R2 objects and wasted Class A writes.
 */
export async function archiveExpiredMaintenanceData(
  ctx: MaintenanceArchiveContext,
): Promise<R2ArchiveResult> {
  const bucket = ctx.env.ARCHIVE_BUCKET;
  if (!bucket) {
    return {
      archived: false,
      observationsArchived: 0,
      summariesArchived: 0,
      keys: [],
    };
  }

  const runId = `${ctx.nowMs}-${crypto.randomUUID().slice(0, 8)}`;
  const keys: string[] = [];

  const obsQuery = await ctx.env.DB.prepare(
    `SELECT *
     FROM probe_observations
     WHERE observed_at < ?
     ORDER BY observed_at ASC, rowid ASC
     LIMIT ?`,
  )
    .bind(ctx.cutoffs.observationsBeforeMs, ctx.batchDeleteLimit)
    .all<Record<string, unknown>>();
  const obsRows = obsQuery.results ?? [];

  const summaryQuery = await ctx.env.DB.prepare(
    `SELECT *
     FROM node_batch_summaries
     WHERE created_at < ?
     ORDER BY created_at ASC, rowid ASC
     LIMIT ?`,
  )
    .bind(ctx.cutoffs.summariesBeforeMs, ctx.batchDeleteLimit)
    .all<Record<string, unknown>>();
  const summaryRows = summaryQuery.results ?? [];

  if (obsRows.length > 0) {
    const key = `archive/probe_observations/${ctx.statDate}/${runId}.json`;
    const envelope: ArchiveEnvelope = {
      schemaVersion: 1,
      table: 'probe_observations',
      statDate: ctx.statDate,
      archivedAt: ctx.nowMs,
      cutoffBeforeMs: ctx.cutoffs.observationsBeforeMs,
      rowCount: obsRows.length,
      rows: obsRows,
    };
    await bucket.put(key, JSON.stringify(envelope), {
      httpMetadata: { contentType: 'application/json' },
      customMetadata: {
        table: 'probe_observations',
        statDate: ctx.statDate,
        rowCount: String(obsRows.length),
      },
    });
    keys.push(key);
  }

  if (summaryRows.length > 0) {
    const key = `archive/node_batch_summaries/${ctx.statDate}/${runId}.json`;
    const envelope: ArchiveEnvelope = {
      schemaVersion: 1,
      table: 'node_batch_summaries',
      statDate: ctx.statDate,
      archivedAt: ctx.nowMs,
      cutoffBeforeMs: ctx.cutoffs.summariesBeforeMs,
      rowCount: summaryRows.length,
      rows: summaryRows,
    };
    await bucket.put(key, JSON.stringify(envelope), {
      httpMetadata: { contentType: 'application/json' },
      customMetadata: {
        table: 'node_batch_summaries',
        statDate: ctx.statDate,
        rowCount: String(summaryRows.length),
      },
    });
    keys.push(key);
  }

  if (keys.length > 0) {
    ctx.logger.info('Archived expired maintenance rows to R2', {
      statDate: ctx.statDate,
      observationsArchived: obsRows.length,
      summariesArchived: summaryRows.length,
      keys,
    });
  }

  return {
    archived: keys.length > 0,
    observationsArchived: obsRows.length,
    summariesArchived: summaryRows.length,
    keys,
  };
}
