import { NodeStatusValues, type NodeStatus } from '@nodecheck/shared';
import { asc, desc, eq, sql } from 'drizzle-orm';
import { Hono } from 'hono';
import {
  checkBatches,
  dlqMessages,
  nodeCurrentStates,
  nodes,
  providerAccounts,
} from '../../db/schema';
import {
  NODE_STATUS_SEVERITY,
  isAbnormalNodeStatus,
} from '../../engine/rollup';
import {
  type ApiAppEnv,
  computeLiveQuotaEstimate,
  ok,
  parseJsonSafe,
} from '../helpers';

export function createDashboardRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  app.get('/summary', async (c) => {
    const db = c.get('db');
    const nowMs = Date.now();

    const [allNodes, currentStates, allProviders, latestBatchRows, pendingDlqRow, quotaRes] =
      await Promise.all([
        db.select().from(nodes).all(),
        db.select().from(nodeCurrentStates).all(),
        db.select().from(providerAccounts).orderBy(asc(providerAccounts.priority)).all(),
        db.select().from(checkBatches).orderBy(desc(checkBatches.startedAt)).limit(10).all(),
        db
          .select({ count: sql<number>`COUNT(*)` })
          .from(dlqMessages)
          .where(eq(dlqMessages.status, 'pending'))
          .get(),
        computeLiveQuotaEstimate(db),
      ]);

    const stateByNodeId = new Map(currentStates.map((s) => [s.nodeId, s]));

    const byStatus: Record<NodeStatus, number> = {
      healthy: 0,
      partial_degraded: 0,
      suspected_cross_border_restricted: 0,
      endpoint_unreachable: 0,
      check_error_indeterminate: 0,
      unsupported_protocol: 0,
    };

    let enabledNodes = 0;
    let uncheckedNodes = 0;

    interface AbnormalNodeItem {
      nodeId: string;
      name: string;
      host: string;
      port: number;
      groupName: string | null;
      status: NodeStatus;
      explanationText: string | null;
      lastCheckedAt: number | null;
      lastStatusChangedAt: number | null;
      sourcePlanId: string | null;
      lastBatchId: string | null;
    }

    const abnormalNodes: AbnormalNodeItem[] = [];

    for (const node of allNodes) {
      if (node.enabled === 1 && node.sourceStatus === 'active') {
        enabledNodes += 1;
      }
      const state = stateByNodeId.get(node.id);
      if (!state) {
        if (node.enabled === 1 && node.sourceStatus === 'active') {
          uncheckedNodes += 1;
        }
        continue;
      }
      const status = (NodeStatusValues as readonly string[]).includes(state.status)
        ? (state.status as NodeStatus)
        : 'check_error_indeterminate';
      byStatus[status] += 1;

      if (isAbnormalNodeStatus(status)) {
        abnormalNodes.push({
          nodeId: node.id,
          name: node.name,
          host: node.host,
          port: node.port,
          groupName: node.groupName,
          status,
          explanationText: state.explanationText ?? null,
          lastCheckedAt: state.lastCheckedAt ?? null,
          lastStatusChangedAt: state.lastStatusChangedAt ?? null,
          sourcePlanId: state.sourcePlanId ?? null,
          lastBatchId: state.lastBatchId ?? null,
        });
      }
    }

    abnormalNodes.sort((a, b) => {
      const sevDiff = NODE_STATUS_SEVERITY[b.status] - NODE_STATUS_SEVERITY[a.status];
      if (sevDiff !== 0) return sevDiff;
      return (b.lastCheckedAt ?? 0) - (a.lastCheckedAt ?? 0);
    });

    const providers = allProviders.map((p) => {
      const isPaused =
        p.pauseReason !== null && (p.pausedUntil === null || p.pausedUntil > nowMs);
      let healthStatus: 'disabled' | 'paused' | 'degraded' | 'healthy';
      if (p.enabled !== 1) {
        healthStatus = 'disabled';
      } else if (isPaused) {
        healthStatus = 'paused';
      } else if (p.consecutiveApiErrors > 0) {
        healthStatus = 'degraded';
      } else {
        healthStatus = 'healthy';
      }
      return {
        id: p.id,
        providerType: p.providerType,
        name: p.name,
        enabled: p.enabled === 1,
        priority: p.priority,
        healthStatus,
        pauseReason: p.pauseReason,
        pausedUntil: p.pausedUntil,
        consecutiveApiErrors: p.consecutiveApiErrors,
        dailyBudgetCredits: p.dailyBudgetCredits,
        usedTodayCredits: p.usedTodayCredits,
        usedTodayDate: p.usedTodayDate,
        lastQuotaSyncedAt: p.lastQuotaSyncedAt,
      };
    });

    const latestBatches = latestBatchRows.map((b) => {
      const snap = parseJsonSafe<{ planName?: string | null }>(b.snapshotJson, {});
      return {
        id: b.id,
        planId: b.planId,
        planName: snap.planName ?? null,
        triggerType: b.triggerType,
        status: b.status,
        currentStage: b.currentStage,
        totalTasks: b.totalTasks,
        completedTasks: b.completedTasks,
        failedTasks: b.failedTasks,
        startedAt: b.startedAt,
        finishedAt: b.finishedAt,
      };
    });

    return ok(c, {
      nodeCounts: {
        totalNodes: allNodes.length,
        enabledNodes,
        uncheckedNodes,
        byStatus,
      },
      abnormalNodes: abnormalNodes.slice(0, 50),
      providers,
      latestBatches,
      dlqPendingCount: Number(pendingDlqRow?.count ?? 0),
      quotaEstimate: quotaRes.estimate,
    });
  });

  return app;
}
