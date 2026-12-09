import {
  IpProtocolSchema,
  normalizeNodeStatus,
  type DashboardNodeLatencyItem,
  type GfwBlockScope,
  type IpProtocol,
  type IspCellState,
  type IspLatencyCell,
  type NodeStatus,
  type ProbeGroup,
} from '@nodecheck/shared';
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
  GFW_BLOCK_SCOPE_SEVERITY,
  NODE_STATUS_SEVERITY,
  isAbnormalNodeStatus,
  normalizeEvidenceSummary,
  normalizeGfwBlockScope,
  type GroupEvidence,
  type VerdictEvidenceSummary,
} from '../../engine/rollup';
import {
  type ApiAppEnv,
  computeLiveQuotaEstimate,
  ok,
  parseJsonSafe,
} from '../helpers';

function normalizeIpProtocol(raw: unknown): IpProtocol {
  const parsed = IpProtocolSchema.safeParse(raw);
  return parsed.success ? parsed.data : 'unknown';
}

function canCarryGfwScope(status: NodeStatus | 'unchecked'): boolean {
  return status !== 'unchecked' && isAbnormalNodeStatus(status);
}

function buildIspCell(
  evidence: VerdictEvidenceSummary | null,
  probeGroup: ProbeGroup,
): IspLatencyCell {
  const group: GroupEvidence | undefined = evidence?.groups[probeGroup];
  if (!group || group.total === 0) {
    const wasDiscarded =
      evidence?.discardedControlGroups.some((d) => d.probeGroup === probeGroup) ?? false;
    return {
      state: wasDiscarded ? 'probe_error' : 'untested',
      avgRttMs: null,
      minRttMs: null,
      successRatePct: null,
      sampleCount: 0,
    };
  }

  const rawV4 = group.byIpVersion?.v4;
  const rawV6 = group.byIpVersion?.v6;
  const byIpVersion: IspLatencyCell['byIpVersion'] =
    rawV4 || rawV6
      ? {
          ...(rawV4
            ? {
                v4: {
                  state: rawV4.state === 'group_ok' ? 'ok' : 'fail',
                  avgRttMs: rawV4.avgRttMs,
                },
              }
            : {}),
          ...(rawV6
            ? {
                v6: {
                  state: rawV6.state === 'group_ok' ? 'ok' : 'fail',
                  avgRttMs: rawV6.avgRttMs,
                },
              }
            : {}),
        }
      : undefined;

  let state: IspCellState;
  const hasDualSplit =
    rawV4 !== undefined &&
    rawV6 !== undefined &&
    ((rawV4.state === 'group_ok' && rawV6.state === 'group_failed') ||
      (rawV4.state === 'group_failed' && rawV6.state === 'group_ok'));

  if (hasDualSplit) {
    state = 'degraded';
  } else if (group.state === 'group_ok') {
    state = 'ok';
  } else {
    state = 'fail';
  }

  return {
    state,
    avgRttMs: group.avgRttMs,
    minRttMs: group.minRttMs,
    successRatePct: group.successRatePct,
    sampleCount: group.total,
    ...(byIpVersion ? { byIpVersion } : {}),
  };
}

const MATRIX_STATUS_SORT_RANK: Readonly<Record<NodeStatus | 'unchecked', number>> = {
  endpoint_unreachable: 6,
  gfw_blocked: 5,
  partial_degraded: 4,
  check_error_indeterminate: 3,
  unsupported_protocol: 2,
  unchecked: 1,
  healthy: 0,
};

export function createDashboardRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  app.get('/summary', async (c) => {
    const db = c.get('db');
    const nowMs = Date.now();

    const [allNodes, currentStates, allProviders, latestBatchRows, pendingDlqRow] =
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
      ]);

    // Reuse already-fetched nodes & providers -> zero extra SQL queries for matrix or quota!
    const quotaRes = await computeLiveQuotaEstimate(db, { allNodes, allProviders });

    const stateByNodeId = new Map(currentStates.map((s) => [s.nodeId, s]));

    const byStatus: Record<NodeStatus, number> = {
      healthy: 0,
      partial_degraded: 0,
      gfw_blocked: 0,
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
      gfwBlockScope: GfwBlockScope;
      remediationHint: string | null;
      explanationText: string | null;
      lastCheckedAt: number | null;
      lastStatusChangedAt: number | null;
      sourcePlanId: string | null;
      lastBatchId: string | null;
    }

    const abnormalNodes: AbnormalNodeItem[] = [];
    const nodeLatencyMatrix: DashboardNodeLatencyItem[] = [];

    for (const node of allNodes) {
      const isEnabledActive = node.enabled === 1 && node.sourceStatus === 'active';
      if (isEnabledActive) {
        enabledNodes += 1;
      }

      const state = stateByNodeId.get(node.id);
      const rawTags = parseJsonSafe<unknown>(node.tagsJson, []);
      const tags = Array.isArray(rawTags)
        ? rawTags.filter((t): t is string => typeof t === 'string')
        : [];

      if (!state) {
        if (isEnabledActive) {
          uncheckedNodes += 1;
          nodeLatencyMatrix.push({
            nodeId: node.id,
            name: node.name,
            host: node.host,
            port: node.port,
            groupName: node.groupName,
            tags,
            ipProtocol: normalizeIpProtocol(node.detectedIpProtocol),
            status: 'unchecked',
            gfwBlockScope: 'none',
            remediationHint: null,
            explanationText: null,
            cnCt: buildIspCell(null, 'cn_ct'),
            cnCu: buildIspCell(null, 'cn_cu'),
            cnCm: buildIspCell(null, 'cn_cm'),
            overseas: buildIspCell(null, 'overseas'),
            lastCheckedAt: null,
          });
        }
        continue;
      }

      const status = normalizeNodeStatus(state.status);
      byStatus[status] += 1;

      const allowScope = canCarryGfwScope(status);
      const gfwBlockScope: GfwBlockScope = allowScope
        ? normalizeGfwBlockScope(state.gfwBlockScope)
        : 'none';
      const remediationHint = allowScope ? (state.remediationHint ?? null) : null;

      if (isAbnormalNodeStatus(status)) {
        abnormalNodes.push({
          nodeId: node.id,
          name: node.name,
          host: node.host,
          port: node.port,
          groupName: node.groupName,
          status,
          gfwBlockScope,
          remediationHint,
          explanationText: state.explanationText ?? null,
          lastCheckedAt: state.lastCheckedAt ?? null,
          lastStatusChangedAt: state.lastStatusChangedAt ?? null,
          sourcePlanId: state.sourcePlanId ?? null,
          lastBatchId: state.lastBatchId ?? null,
        });
      }

      if (isEnabledActive) {
        const evidence = normalizeEvidenceSummary(parseJsonSafe(state.evidenceSummaryJson, null));
        nodeLatencyMatrix.push({
          nodeId: node.id,
          name: node.name,
          host: node.host,
          port: node.port,
          groupName: node.groupName,
          tags,
          ipProtocol: normalizeIpProtocol(node.detectedIpProtocol),
          status,
          gfwBlockScope,
          remediationHint,
          explanationText: state.explanationText ?? null,
          cnCt: buildIspCell(evidence, 'cn_ct'),
          cnCu: buildIspCell(evidence, 'cn_cu'),
          cnCm: buildIspCell(evidence, 'cn_cm'),
          overseas: buildIspCell(evidence, 'overseas'),
          lastCheckedAt: state.lastCheckedAt ?? null,
        });
      }
    }

    abnormalNodes.sort((a, b) => {
      const sevDiff = NODE_STATUS_SEVERITY[b.status] - NODE_STATUS_SEVERITY[a.status];
      if (sevDiff !== 0) return sevDiff;
      const scopeDiff =
        GFW_BLOCK_SCOPE_SEVERITY[b.gfwBlockScope] - GFW_BLOCK_SCOPE_SEVERITY[a.gfwBlockScope];
      if (scopeDiff !== 0) return scopeDiff;
      return (b.lastCheckedAt ?? 0) - (a.lastCheckedAt ?? 0);
    });

    nodeLatencyMatrix.sort((a, b) => {
      const rankDiff = MATRIX_STATUS_SORT_RANK[b.status] - MATRIX_STATUS_SORT_RANK[a.status];
      if (rankDiff !== 0) return rankDiff;
      const scopeDiff =
        GFW_BLOCK_SCOPE_SEVERITY[b.gfwBlockScope] - GFW_BLOCK_SCOPE_SEVERITY[a.gfwBlockScope];
      if (scopeDiff !== 0) return scopeDiff;
      return a.name.localeCompare(b.name, 'zh-CN');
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
      nodeLatencyMatrix,
      providers,
      latestBatches,
      dlqPendingCount: Number(pendingDlqRow?.count ?? 0),
      quotaEstimate: quotaRes.estimate,
    });
  });

  return app;
}
