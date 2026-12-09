import type { ProbeGroup } from '@nodecheck/shared';
import { and, desc, eq, gte, inArray, sql, type SQL } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  checkBatches,
  checkTasks,
  nodeBatchSummaries,
  probeObservations,
  providerAccounts,
} from '../../db/schema';
import { normalizeEvidenceSummary } from '../../engine/rollup';
import { parseBatchSnapshot } from '../../queue/handlers';
import {
  ApiError,
  type ApiAppEnv,
  chunkArray,
  ok,
  parseJsonSafe,
  parseQuery,
} from '../helpers';

const D1_IN_CHUNK_SIZE = 50;

const ListBatchesQuerySchema = z.object({
  planId: z.string().min(1).optional(),
  status: z.string().min(1).optional(),
  triggerType: z.enum(['schedule', 'manual_plan', 'manual_node']).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  offset: z.coerce.number().int().min(0).default(0),
});

type ObsRow = typeof probeObservations.$inferSelect;

interface GroupedTargetObservations {
  ipv4: ObsRow[];
  ipv6: ObsRow[];
  unknown: ObsRow[];
  byProbeGroup: Record<ProbeGroup, ObsRow[]>;
}

function emptyTargetGroup(): GroupedTargetObservations {
  return {
    ipv4: [],
    ipv6: [],
    unknown: [],
    byProbeGroup: {
      cn_ct: [],
      cn_cu: [],
      cn_cm: [],
      overseas: [],
      other: [],
    },
  };
}

export function createBatchesRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  app.get('/', async (c) => {
    const db = c.get('db');
    const q = parseQuery(c, ListBatchesQuerySchema);

    const conditions: SQL[] = [];
    if (q.planId) conditions.push(eq(checkBatches.planId, q.planId));
    if (q.status) conditions.push(eq(checkBatches.status, q.status));
    if (q.triggerType) conditions.push(eq(checkBatches.triggerType, q.triggerType));

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    const [countRow, rows] = await Promise.all([
      db
        .select({ total: sql<number>`COUNT(*)` })
        .from(checkBatches)
        .where(whereClause)
        .get(),
      db
        .select()
        .from(checkBatches)
        .where(whereClause)
        .orderBy(desc(checkBatches.startedAt))
        .limit(q.limit)
        .offset(q.offset)
        .all(),
    ]);

    const items = rows.map((row) => {
      const snap = parseJsonSafe<{ planName?: string | null; nodes?: unknown[] }>(
        row.snapshotJson,
        {},
      );
      return {
        id: row.id,
        planId: row.planId,
        planName: snap.planName ?? null,
        nodeCount: Array.isArray(snap.nodes) ? snap.nodes.length : 0,
        triggerType: row.triggerType,
        mutateHysteresis: row.mutateHysteresis === 1,
        sendNotifications: row.sendNotifications === 1,
        scheduledForUtc: row.scheduledForUtc,
        status: row.status,
        currentStage: row.currentStage,
        ruleVersion: row.ruleVersion,
        totalTasks: row.totalTasks,
        completedTasks: row.completedTasks,
        failedTasks: row.failedTasks,
        deadlineAt: row.deadlineAt,
        startedAt: row.startedAt,
        finishedAt: row.finishedAt,
      };
    });

    return ok(c, {
      total: Number(countRow?.total ?? 0),
      limit: q.limit,
      offset: q.offset,
      items,
    });
  });

  app.get('/:id', async (c) => {
    const db = c.get('db');
    const id = c.req.param('id');

    const batch = await db.select().from(checkBatches).where(eq(checkBatches.id, id)).get();
    if (!batch) {
      throw new ApiError(404, 'NOT_FOUND', `Batch not found: ${id}`);
    }

    const snapshot = parseBatchSnapshot(batch.snapshotJson);
    const snapNodeById = new Map(snapshot.nodes.map((n) => [n.id, n]));
    const snapNodeIds = [...snapNodeById.keys()];

    const [tasks, observations, summaries] = await Promise.all([
      db.select().from(checkTasks).where(eq(checkTasks.batchId, id)).all(),
      db.select().from(probeObservations).where(eq(probeObservations.batchId, id)).all(),
      (async () => {
        if (snapNodeIds.length === 0) {
          return [] as Array<typeof nodeBatchSummaries.$inferSelect>;
        }
        const rows: Array<typeof nodeBatchSummaries.$inferSelect> = [];
        for (const nodeIdChunk of chunkArray(snapNodeIds, D1_IN_CHUNK_SIZE)) {
          const chunkRows = await db
            .select()
            .from(nodeBatchSummaries)
            .where(
              and(
                inArray(nodeBatchSummaries.nodeId, nodeIdChunk),
                gte(nodeBatchSummaries.createdAt, batch.startedAt),
                eq(nodeBatchSummaries.batchId, id),
              ),
            )
            .all();
          rows.push(...chunkRows);
        }
        return rows;
      })(),
    ]);

    const providerIds = [...new Set(tasks.map((t) => t.providerAccountId))];
    const providerMetaById = new Map<string, { name: string; providerType: string }>();
    for (const provChunk of chunkArray(providerIds, D1_IN_CHUNK_SIZE)) {
      const provRows = await db
        .select({
          id: providerAccounts.id,
          name: providerAccounts.name,
          providerType: providerAccounts.providerType,
        })
        .from(providerAccounts)
        .where(inArray(providerAccounts.id, provChunk))
        .all();
      for (const p of provRows) {
        providerMetaById.set(p.id, { name: p.name, providerType: p.providerType });
      }
    }

    const observationsByTarget: Record<string, GroupedTargetObservations> = {};
    for (const obs of observations) {
      let bucket = observationsByTarget[obs.targetKey];
      if (!bucket) {
        bucket = emptyTargetGroup();
        observationsByTarget[obs.targetKey] = bucket;
      }

      if (obs.ipVersion === 4) {
        bucket.ipv4.push(obs);
      } else if (obs.ipVersion === 6) {
        bucket.ipv6.push(obs);
      } else {
        bucket.unknown.push(obs);
      }

      const group =
        obs.probeGroup === 'cn_ct' ||
        obs.probeGroup === 'cn_cu' ||
        obs.probeGroup === 'cn_cm' ||
        obs.probeGroup === 'overseas' ||
        obs.probeGroup === 'other'
          ? obs.probeGroup
          : 'other';
      bucket.byProbeGroup[group].push(obs);
    }

    return ok(c, {
      batch: {
        id: batch.id,
        planId: batch.planId,
        planName: snapshot.planName,
        triggerType: batch.triggerType,
        mutateHysteresis: batch.mutateHysteresis === 1,
        sendNotifications: batch.sendNotifications === 1,
        scheduledForUtc: batch.scheduledForUtc,
        status: batch.status,
        currentStage: batch.currentStage,
        ruleVersion: batch.ruleVersion,
        totalTasks: batch.totalTasks,
        completedTasks: batch.completedTasks,
        failedTasks: batch.failedTasks,
        deadlineAt: batch.deadlineAt,
        startedAt: batch.startedAt,
        finishedAt: batch.finishedAt,
      },
      snapshot,
      tasks: tasks.map((t) => {
        const provMeta = providerMetaById.get(t.providerAccountId);
        return {
          id: t.id,
          providerAccountId: t.providerAccountId,
          providerName: provMeta?.name ?? null,
          providerType: provMeta?.providerType ?? null,
          targetKey: t.targetKey,
          checkType: t.checkType,
          phase: t.phase,
          targetHost: t.targetHost,
          targetPort: t.targetPort,
          targetSni: t.targetSni,
          probeSelection: parseJsonSafe(t.probeSelectionJson, {}),
          externalTaskId: t.externalTaskId,
          stage: t.stage,
          pollCount: t.pollCount,
          nextPollAt: t.nextPollAt,
          deadlineAt: t.deadlineAt,
          costUnits: t.costUnits,
          errorCode: t.errorCode,
          errorMessage: t.errorMessage,
          updatedAt: t.updatedAt,
        };
      }),
      observations,
      observationsByTarget,
      nodeSummaries: summaries.map((s) => {
        const snapNode = snapNodeById.get(s.nodeId);
        return {
          id: s.id,
          batchId: s.batchId,
          planId: s.planId,
          nodeId: s.nodeId,
          nodeName: snapNode?.name ?? null,
          host: snapNode?.host ?? null,
          port: snapNode?.port ?? null,
          endpointKey: snapNode?.endpointKey ?? null,
          status: s.status,
          ruleVersion: s.ruleVersion,
          cnTcpSuccessRate: s.cnTcpSuccessRate,
          overseasTcpSuccessRate: s.overseasTcpSuccessRate,
          avgRttMs: s.avgRttMs,
          explanationText: s.explanationText,
          evidenceSummary: normalizeEvidenceSummary(parseJsonSafe(s.evidenceSummaryJson, null)),
          createdAt: s.createdAt,
        };
      }),
    });
  });

  return app;
}
