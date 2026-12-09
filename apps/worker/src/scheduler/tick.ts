import {
  CheckTypeSchema,
  IpProtocolSchema,
  IpProtocolSourceSchema,
  IpVersionOverrideSchema,
  PollingConfigSchema,
  StagesConfigSchema,
  ThresholdsSchema,
  type CheckType,
  type DualStackPolicy,
  type PollingConfig,
  type ProbeSelection,
  type StageProviderEntry,
  type StagesConfig,
  type Thresholds,
} from '@nodecheck/shared';
import { and, asc, eq, gte, inArray, isNotNull, isNull, lt, lte, sql } from 'drizzle-orm';
import { createDb, type AppDb } from '../db/client';
import {
  appSettings,
  auditLogs,
  checkBatches,
  checkPlans,
  checkTasks,
  nodes,
  outboxEvents,
  providerAccounts,
} from '../db/schema';
import { SubrequestBudget } from '../dns/doh';
import { RULE_VERSION } from '../engine/rollup';
import {
  checkProviderBudgetAndCircuit,
  formatUtcDate,
  type ProviderAccountRow,
} from '../providers/registry';
import {
  buildTargetSpec,
  canonicalizeProbeSelection,
  chunkArray,
  chunkTasksBySubrequestBudget,
  dispatchOutboxRows,
  estimateTaskSubrequests,
  handleFinalizeBatch,
  intersectIpVersions,
  isSubrequestLimitError,
  loadIpv6RoutingContext,
  loadRuntimeSettings,
  MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK,
  mergeAndFilterStageEntries,
  OUTBOX_CLAIM_LEASE_MS,
  parseBatchSnapshot,
  POLL_DUE_TOLERANCE_MS,
  pollTaskItems,
  refreshNodesDoh,
  resolveEffectiveDualStackPolicy,
  resolveNodeEffectiveIpVersionsForBatch,
  resolveNodeTargetIpForVersion,
  routeTaskForIpVersion,
  sanitizeErrorMessage,
  type BatchNodeSnapshot,
  type BatchSnapshot,
  type CheckTaskInsert,
  type ChunkableTask,
  type EngineExecutionOptions,
  type OutboxEventInsert,
  type PollBatchTaskItem,
  type QueueFinalizeBatchPayload,
  type QueueSubmitChunkPayload,
  type TargetSpec,
} from '../queue/handlers';
import { sha256Hex } from '../security/crypto';
import { createLogger } from '../security/redact';
import { computeNextRunUtc } from './cron';
import {
  runDueSubscriptionAutoSync,
  runQuietHoursMorningDigests,
  runSystemAlertChecks,
  triggerSystemAlertOncePerUtcDay,
} from './cron-workflows';
import {
  runDailyMaintenance,
  type MaintenancePreDeleteHook,
  type MaintenanceSummary,
} from './maintenance';

const D1_TASK_INSERT_CHUNK_SIZE = 4; // 4 * 24 cols = 96 (< 100 D1 param limit)
const D1_OUTBOX_INSERT_CHUNK_SIZE = 10; // 10 * 9 cols = 90 (< 100 D1 param limit)
const D1_IN_CHUNK_SIZE = 50;
const OUTBOX_DISPATCH_LIMIT = 50;
const QUEUE_SAVER_SCAN_LIMIT = 60;
const DEADLINE_BATCH_SCAN_LIMIT = 20;

// Spec §2: Shared 32-subrequest budget across every single Cron minute tick invocation
export const CRON_SHARED_SUBREQUEST_LIMIT = 32;
export const CRON_QUEUE_SAVER_POLL_MAX_SUBREQUESTS = 20;
export const CRON_PRE_BATCH_DOH_MAX_HOSTS = 6;
export const CRON_IDLE_DOH_MAX_HOSTS = 4;
export const CRON_IDLE_DOH_BUDGET_THRESHOLD = 24;
export const CRON_SUBSCRIPTION_SYNC_BUDGET_THRESHOLD = 26;

const defaultLogger = createLogger('scheduler.tick');

export interface TickExecutionOptions extends EngineExecutionOptions {
  skipMaintenance?: boolean;
  maintenanceBeforeDelete?: MaintenancePreDeleteHook;
}

export interface TickSummary {
  nowMs: number;
  providersResumed: number;
  providersRolledOver: number;
  batchesCreated: number;
  batchesCanceledOverlap: number;
  plansSkippedOverlap: number;
  plansSkippedPaused: number;
  outboxDispatched: number;
  outboxFailed: number;
  queueSaverPolled: number;
  batchesTimedOut: number;
  dohHostsRefreshed: number;
  subrequestsUsed: number;
  subscriptionsSynced: number;
  morningDigestsSent: number;
  systemAlertsSent: number;
  maintenanceRan: boolean;
  maintenance?: MaintenanceSummary;
  errors: string[];
}

export type ManualRunRequest =
  | {
      type: 'manual_node';
      nodeId?: string;
      nodeIds?: string[];
      planId?: string | null;
      stagesConfig?: StagesConfig;
      enabledCheckTypes?: CheckType[];
      checkStrategy?: 'full' | 'quota_saver';
      pollingConfig?: Partial<PollingConfig>;
      thresholds?: Partial<Thresholds>;
      mutateHysteresis?: boolean;
      sendNotifications?: boolean;
    }
  | {
      type: 'manual_plan';
      planId: string;
      mutateHysteresis?: boolean;
      sendNotifications?: boolean;
    };

type NodeRow = typeof nodes.$inferSelect;
type CheckPlanRow = typeof checkPlans.$inferSelect;

interface TargetSelector {
  mode: 'all' | 'group' | 'tags' | 'nodes';
  nodeIds?: string[];
  groups?: string[];
  tags?: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseStringArray(raw: unknown): string[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  return raw.filter((x): x is string => typeof x === 'string' && x.trim().length > 0);
}

function parseTargetSelector(rawJson: string): TargetSelector {
  try {
    const parsed = JSON.parse(rawJson);
    if (isPlainObject(parsed)) {
      const mode =
        parsed.mode === 'group' || parsed.mode === 'tags' || parsed.mode === 'nodes'
          ? parsed.mode
          : 'all';
      const groups = parseStringArray(parsed.groups);
      if (groups.length === 0 && typeof parsed.group === 'string' && parsed.group.trim().length > 0) {
        groups.push(parsed.group.trim());
      }
      return {
        mode,
        nodeIds: parseStringArray(parsed.nodeIds),
        groups,
        tags: parseStringArray(parsed.tags),
      };
    }
  } catch {
    // Fallback to 'all'
  }
  return { mode: 'all' };
}

function parseNodeTags(rawJson: string | null | undefined): string[] {
  if (!rawJson) {
    return [];
  }
  try {
    return parseStringArray(JSON.parse(rawJson));
  } catch {
    return [];
  }
}

function parsePortArray(rawJson: string | null | undefined): number[] {
  if (!rawJson) {
    return [];
  }
  try {
    const parsed = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(
      (p): p is number => typeof p === 'number' && Number.isInteger(p) && p >= 1 && p <= 65535,
    );
  } catch {
    return [];
  }
}

function nodeMatchesSelector(node: NodeRow, selector: TargetSelector): boolean {
  if (node.enabled !== 1 || node.sourceStatus !== 'active') {
    return false;
  }
  if (selector.mode === 'all') {
    return true;
  }
  if (selector.mode === 'nodes') {
    return Boolean(selector.nodeIds && selector.nodeIds.includes(node.id));
  }
  if (selector.mode === 'group') {
    return Boolean(
      node.groupName && selector.groups && selector.groups.includes(node.groupName),
    );
  }
  if (selector.mode === 'tags') {
    if (!selector.tags || selector.tags.length === 0) {
      return false;
    }
    const nodeTags = parseNodeTags(node.tagsJson);
    return selector.tags.some((t) => nodeTags.includes(t));
  }
  return true;
}

function toBatchNodeSnapshot(node: NodeRow): BatchNodeSnapshot {
  const parsedOverride = IpVersionOverrideSchema.safeParse(node.ipVersionOverride);
  const parsedProto = IpProtocolSchema.safeParse(node.detectedIpProtocol);
  const parsedSource = IpProtocolSourceSchema.safeParse(node.ipProtocolSource);
  return {
    id: node.id,
    name: node.name,
    host: node.host,
    port: node.port,
    sni: node.sni,
    endpointKey: node.endpointKey,
    probeCapability: node.probeCapability === 'udp_unsupported' ? 'udp_unsupported' : 'tcp_supported',
    tags: parseNodeTags(node.tagsJson),
    ipVersionOverride: parsedOverride.success ? parsedOverride.data : 'auto',
    detectedIpProtocol: parsedProto.success ? parsedProto.data : 'unknown',
    ipProtocolSource: parsedSource.success ? parsedSource.data : 'unknown',
    dnsResolvedIpv4: parseNodeTags(node.dnsResolvedIpv4Json),
    dnsResolvedIpv6: parseNodeTags(node.dnsResolvedIpv6Json),
    auxDiagnosticPorts: parsePortArray(node.auxDiagnosticPortsJson),
  };
}

function parseEnabledCheckTypes(rawJson: string | null | undefined): CheckType[] {
  const out: CheckType[] = [];
  if (rawJson) {
    try {
      const parsed = JSON.parse(rawJson);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          const res = CheckTypeSchema.safeParse(item);
          if (res.success && !out.includes(res.data)) {
            out.push(res.data);
          }
        }
      }
    } catch {
      // Fallback below
    }
  }
  return out.length > 0 ? out : ['tcping'];
}

function parseStagesConfigSafe(rawJson: string): StagesConfig {
  try {
    return StagesConfigSchema.parse(JSON.parse(rawJson));
  } catch {
    return StagesConfigSchema.parse({});
  }
}

function parsePollingConfigSafe(rawJson: string): PollingConfig {
  try {
    return PollingConfigSchema.parse(JSON.parse(rawJson));
  } catch {
    return PollingConfigSchema.parse({});
  }
}

function parseThresholdsSafe(rawJson: string): Thresholds {
  try {
    return ThresholdsSchema.parse(JSON.parse(rawJson));
  } catch {
    return ThresholdsSchema.parse({});
  }
}

async function selectActiveNodes(db: AppDb, selectorJson: string): Promise<NodeRow[]> {
  const selector = parseTargetSelector(selectorJson);
  const activeNodes = await db
    .select()
    .from(nodes)
    .where(and(eq(nodes.enabled, 1), eq(nodes.sourceStatus, 'active')))
    .all();

  return activeNodes.filter((n) => nodeMatchesSelector(n, selector));
}

async function loadProvidersByIds(
  db: AppDb,
  providerIds: readonly string[],
): Promise<Map<string, ProviderAccountRow>> {
  const uniqueIds = [...new Set(providerIds)];
  const map = new Map<string, ProviderAccountRow>();
  for (const chunk of chunkArray(uniqueIds, D1_IN_CHUNK_SIZE)) {
    const rows = await db
      .select()
      .from(providerAccounts)
      .where(inArray(providerAccounts.id, chunk))
      .all();
    for (const row of rows) {
      map.set(row.id, row);
    }
  }
  return map;
}

function createBudgetedFetch(
  budget: SubrequestBudget,
  baseFetch: typeof fetch = fetch,
): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    if (!budget.consume(1)) {
      throw new Error('Too many subrequests: Cron shared subrequest budget exhausted');
    }
    return await baseFetch(input, init);
  }) as typeof fetch;
}

interface BuiltBatchArtifacts {
  batchId: string;
  batchInsert: typeof checkBatches.$inferInsert;
  tasks: CheckTaskInsert[];
  outboxRows: OutboxEventInsert[];
  executableTaskCount: number;
}

async function buildBatchArtifacts(
  db: AppDb,
  params: {
    planId: string | null;
    planName: string | null;
    triggerType: 'schedule' | 'manual_plan' | 'manual_node';
    mutateHysteresis: boolean;
    sendNotifications: boolean;
    scheduledForUtc: number;
    nowMs: number;
    checkStrategy: 'full' | 'quota_saver';
    enabledCheckTypes: CheckType[];
    stagesConfig: StagesConfig;
    pollingConfig: PollingConfig;
    thresholds: Thresholds;
    notificationPolicyId: string | null;
    initialEntries: StageProviderEntry[];
    allowedProviderIds: ReadonlySet<string>;
    selectedNodes: BatchNodeSnapshot[];
    controlTargets: BatchSnapshot['controlTargets'];
    defaultDualStackPolicy: DualStackPolicy;
    ipv6FallbackProviderIds: readonly string[];
  },
): Promise<BuiltBatchArtifacts> {
  const batchId = `batch_${crypto.randomUUID()}`;
  const deadlineAt = params.nowMs + params.pollingConfig.deadlineSec * 1000;

  const mergedTemplates = mergeAndFilterStageEntries(
    params.initialEntries,
    params.enabledCheckTypes,
  );
  const effectiveDualStackPolicy = resolveEffectiveDualStackPolicy(
    params.thresholds.dualStackPolicy,
    params.defaultDualStackPolicy,
  );

  const tcpNodes = params.selectedNodes.filter((n) => n.probeCapability === 'tcp_supported');
  const effectiveVersionsByNodeId = new Map<string, Array<4 | 6>>();
  let hasAnyIpv6Node = false;
  for (const node of tcpNodes) {
    const versions = resolveNodeEffectiveIpVersionsForBatch(node, effectiveDualStackPolicy);
    effectiveVersionsByNodeId.set(node.id, versions);
    if (versions.includes(6)) {
      hasAnyIpv6Node = true;
    }
  }

  const primaryProviderIds = [...new Set(mergedTemplates.map((t) => t.providerAccountId))];
  const routingCtx = await loadIpv6RoutingContext(
    db,
    primaryProviderIds,
    params.ipv6FallbackProviderIds,
    params.nowMs,
    params.allowedProviderIds,
    { skipCatalogAndAgents: !hasAnyIpv6Node },
  );

  const tasks: CheckTaskInsert[] = [];
  const chunkables: ChunkableTask[] = [];
  const dedupSet = new Set<string>();
  const routedExecutableCountByNode = new Map<string, number>();
  const unroutableIpv6CandidateByNode = new Map<
    string,
    {
      providerAccountId: string;
      checkType: CheckType;
      spec: TargetSpec;
      probeSelection: ProbeSelection;
      resolvedTargetIp: string | null;
    }
  >();

  for (const tpl of mergedTemplates) {
    const primaryRoutingAcc = routingCtx.accountsById.get(tpl.providerAccountId);
    const primaryAllowed = params.allowedProviderIds.has(tpl.providerAccountId);

    for (const node of tcpNodes) {
      const nodeVersions = effectiveVersionsByNodeId.get(node.id) ?? [];
      if (nodeVersions.length === 0) {
        // Strict unknown protection (Spec §6.1): never silently probe IPv4
        continue;
      }

      const targetVersions = intersectIpVersions(nodeVersions, tpl.probeSelection.ipVersion);
      if (targetVersions.length === 0) {
        continue;
      }

      const spec = buildTargetSpec(node, tpl.checkType);
      for (const targetIpVersion of targetVersions) {
        if (targetIpVersion === 4 && !primaryAllowed) {
          continue;
        }
        const resolvedTargetIp = resolveNodeTargetIpForVersion(node, targetIpVersion);
        const routedSpecs = routeTaskForIpVersion(
          {
            providerAccountId: tpl.providerAccountId,
            checkType: tpl.checkType,
            targetHost: spec.targetHost,
            targetPort: spec.targetPort,
            targetSni: spec.targetSni,
            targetIpVersion,
            resolvedTargetIp,
            probeSelection: tpl.probeSelection,
          },
          primaryRoutingAcc,
          routingCtx.fallbackAccounts,
          routingCtx.probeCatalogByAccount,
          routingCtx.selfHostedAgentsByAccount,
        );

        if (routedSpecs.length === 0) {
          if (
            targetIpVersion === 6 &&
            primaryAllowed &&
            !unroutableIpv6CandidateByNode.has(node.id)
          ) {
            unroutableIpv6CandidateByNode.set(node.id, {
              providerAccountId: tpl.providerAccountId,
              checkType: tpl.checkType,
              spec,
              probeSelection: tpl.probeSelection,
              resolvedTargetIp,
            });
          }
          continue;
        }

        for (const routed of routedSpecs) {
          const routedAccount = routingCtx.rawAccountsById.get(routed.providerAccountId);
          if (!routedAccount) {
            continue;
          }
          const routedCanonical = canonicalizeProbeSelection(routed.probeSelection);
          const dedupKey = `${routed.providerAccountId}|${spec.targetKey}|${routed.checkType}|primary|${routed.targetIpVersion}|${routedCanonical}`;
          if (dedupSet.has(dedupKey)) {
            continue;
          }
          dedupSet.add(dedupKey);
          const idempotencyKey = await sha256Hex(`${batchId}|${dedupKey}`);
          const taskId = `task_${crypto.randomUUID()}`;

          tasks.push({
            id: taskId,
            batchId,
            providerAccountId: routed.providerAccountId,
            targetKey: spec.targetKey,
            checkType: routed.checkType,
            phase: 'primary',
            targetHost: spec.targetHost,
            targetPort: spec.targetPort,
            targetSni: spec.targetSni,
            targetIpVersion: routed.targetIpVersion,
            resolvedTargetIp: routed.resolvedTargetIp ?? null,
            probeSelectionJson: JSON.stringify(routed.probeSelection),
            idempotencyKey,
            stage: 'pending_submit',
            deadlineAt,
            updatedAt: params.nowMs,
          });

          chunkables.push({
            id: taskId,
            estimatedSubrequests: estimateTaskSubrequests(
              routedAccount.providerType,
              routed.probeSelection,
            ),
          });
          routedExecutableCountByNode.set(
            node.id,
            (routedExecutableCountByNode.get(node.id) ?? 0) + 1,
          );
        }
      }
    }
  }

  // Spec §6.2.3.4: For pure-IPv6 nodes where ALL candidates lack IPv6 capability, do NOT dispatch
  // upstream — emit a terminal PROBE_UNAVAILABLE task so finalize marks check_error_indeterminate.
  let preFailedTasks = 0;
  for (const node of tcpNodes) {
    const nodeVersions = effectiveVersionsByNodeId.get(node.id) ?? [];
    if (
      nodeVersions.length === 1 &&
      nodeVersions[0] === 6 &&
      (routedExecutableCountByNode.get(node.id) ?? 0) === 0
    ) {
      const candidate = unroutableIpv6CandidateByNode.get(node.id);
      if (candidate) {
        const canonical = canonicalizeProbeSelection(candidate.probeSelection);
        const dedupKey = `${candidate.providerAccountId}|${candidate.spec.targetKey}|${candidate.checkType}|primary|6|${canonical}|unavail`;
        if (!dedupSet.has(dedupKey)) {
          dedupSet.add(dedupKey);
          const idempotencyKey = await sha256Hex(`${batchId}|${dedupKey}`);
          tasks.push({
            id: `task_${crypto.randomUUID()}`,
            batchId,
            providerAccountId: candidate.providerAccountId,
            targetKey: candidate.spec.targetKey,
            checkType: candidate.checkType,
            phase: 'primary',
            targetHost: candidate.spec.targetHost,
            targetPort: candidate.spec.targetPort,
            targetSni: candidate.spec.targetSni,
            targetIpVersion: 6,
            resolvedTargetIp: candidate.resolvedTargetIp,
            probeSelectionJson: JSON.stringify(candidate.probeSelection),
            idempotencyKey,
            stage: 'provider_error',
            errorCode: 'PROBE_UNAVAILABLE',
            errorMessage:
              '该节点为 IPv6 节点，请配置支持 IPv6 的自建探针、Globalping 或在宝塔账号中标记 IPv6 探针',
            deadlineAt,
            updatedAt: params.nowMs,
          });
          preFailedTasks += 1;
        }
      }
    }
  }

  const outboxRows: OutboxEventInsert[] = [];
  if (chunkables.length > 0) {
    const submitChunks = chunkTasksBySubrequestBudget(
      chunkables,
      params.pollingConfig.chunkSize,
      MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK,
    );
    for (let idx = 0; idx < submitChunks.length; idx++) {
      const taskIds = submitChunks[idx]!;
      const payload: QueueSubmitChunkPayload = {
        type: 'queue_submit_chunk',
        batchId,
        taskIds,
      };
      outboxRows.push({
        id: `out_${crypto.randomUUID()}`,
        eventType: 'queue_submit_chunk',
        dedupKey: `submit:${batchId}:primary:${idx}`,
        payloadJson: JSON.stringify(payload),
        delaySec: 0,
        status: 'pending',
        attempts: 0,
        createdAt: params.nowMs,
      });
    }
  } else {
    // All selected nodes are udp_unsupported, unknown DoH-pending, or unroutable IPv6 -> finalize directly
    const payload: QueueFinalizeBatchPayload = {
      type: 'queue_finalize_batch',
      batchId,
    };
    outboxRows.push({
      id: `out_${crypto.randomUUID()}`,
      eventType: 'queue_finalize_batch',
      dedupKey: `finalize:${batchId}:primary`,
      payloadJson: JSON.stringify(payload),
      delaySec: 0,
      status: 'pending',
      attempts: 0,
      createdAt: params.nowMs,
    });
  }

  const snapshot: BatchSnapshot = {
    planName: params.planName,
    checkStrategy: params.checkStrategy,
    enabledCheckTypes: params.enabledCheckTypes,
    stagesConfig: params.stagesConfig,
    pollingConfig: params.pollingConfig,
    thresholds: params.thresholds,
    notificationPolicyId: params.notificationPolicyId,
    controlTargets: params.controlTargets,
    defaultDualStackPolicy: params.defaultDualStackPolicy,
    ipv6FallbackProviderIds: [...params.ipv6FallbackProviderIds],
    nodes: params.selectedNodes,
  };

  const batchInsert: typeof checkBatches.$inferInsert = {
    id: batchId,
    planId: params.planId,
    triggerType: params.triggerType,
    mutateHysteresis: params.mutateHysteresis ? 1 : 0,
    sendNotifications: params.sendNotifications ? 1 : 0,
    scheduledForUtc: params.scheduledForUtc,
    status: 'queued',
    currentStage: 'primary',
    ruleVersion: RULE_VERSION,
    snapshotJson: JSON.stringify(snapshot),
    totalTasks: tasks.length,
    completedTasks: 0,
    failedTasks: preFailedTasks,
    deadlineAt,
    startedAt: params.nowMs,
    finishedAt: null,
  };

  return {
    batchId,
    batchInsert,
    tasks,
    outboxRows,
    executableTaskCount: chunkables.length,
  };
}

function isUniqueConstraintError(err: unknown): boolean {
  let current: unknown = err;
  for (let depth = 0; depth < 6 && current !== null && current !== undefined; depth += 1) {
    const msg =
      current instanceof Error
        ? current.message
        : typeof current === 'object' &&
            'message' in current &&
            typeof (current as { message?: unknown }).message === 'string'
          ? (current as { message: string }).message
          : String(current);
    if (/UNIQUE\s+constraint\s+failed|SQLITE_CONSTRAINT_UNIQUE/i.test(msg)) {
      return true;
    }
    if (typeof current === 'object' && 'cause' in current) {
      current = (current as { cause?: unknown }).cause;
    } else {
      break;
    }
  }
  return false;
}

function utcDayStartMs(nowMs: number): number {
  const d = new Date(nowMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), 0, 0, 0, 0);
}

async function recordPausedBudgetAuditOncePerUtcDay(
  db: AppDb,
  plan: CheckPlanRow,
  unavailableProviders: ReadonlyArray<{ providerAccountId: string; reason: string }>,
  nowMs: number,
): Promise<void> {
  const dayStart = utcDayStartMs(nowMs);
  const existing = await db
    .select({ id: auditLogs.id })
    .from(auditLogs)
    .where(
      and(
        eq(auditLogs.action, 'paused_budget'),
        eq(auditLogs.targetType, 'check_plan'),
        eq(auditLogs.targetId, plan.id),
        gte(auditLogs.createdAt, dayStart),
      ),
    )
    .get();

  if (existing) {
    return;
  }

  await db.insert(auditLogs).values({
    id: `aud_${crypto.randomUUID()}`,
    action: 'paused_budget',
    actor: 'scheduler',
    targetType: 'check_plan',
    targetId: plan.id,
    detailJson: JSON.stringify({
      planId: plan.id,
      planName: plan.name,
      unavailableProviders,
    }),
    createdAt: nowMs,
  });
}

const DAILY_MAINTENANCE_STATE_KEY = 'daily_maintenance_state';

async function hasCompletedDailyMaintenanceForDate(
  db: AppDb,
  utcDateStr: string,
): Promise<boolean> {
  const row = await db
    .select({ valueJson: appSettings.valueJson })
    .from(appSettings)
    .where(eq(appSettings.key, DAILY_MAINTENANCE_STATE_KEY))
    .get();

  if (!row?.valueJson) {
    return false;
  }

  try {
    const parsed: unknown = JSON.parse(row.valueJson);
    return isPlainObject(parsed) && parsed.lastCompletedUtcDate === utcDateStr;
  } catch {
    return false;
  }
}

async function markDailyMaintenanceCompleted(
  db: AppDb,
  utcDateStr: string,
  nowMs: number,
): Promise<void> {
  const valueJson = JSON.stringify({
    lastCompletedUtcDate: utcDateStr,
    completedAt: nowMs,
  });

  await db
    .insert(appSettings)
    .values({
      key: DAILY_MAINTENANCE_STATE_KEY,
      valueJson,
      updatedAt: nowMs,
    })
    .onConflictDoUpdate({
      target: appSettings.key,
      set: {
        valueJson,
        updatedAt: nowMs,
      },
    });
}

/**
 * Single-Cron minute scheduler loop (`* * * * *`, Spec V0.2.1 Section 2 & 6):
 * Enforces a strict shared 32-subrequest budget across the entire invocation:
 * 1. Atomic provider recovery, Outbox dispatch & batch deadline enforcement (0 `fetch`).
 * 2. Queue-saver polling advancement (capped at <= 20 subrequests from shared budget).
 * 3. Due plan scan with pre-batch DoH refresh (<= 6 unique domain hosts = <= 12 `fetch`),
 *    per-node `paused_budget` IPv6 fallback rescue, and immediate outbox dispatch (0 `fetch`).
 * 4. Idle background DoH refresh (ONLY when `budget.used < 24`, <= 4 unique domain hosts).
 * 5. Daily UTC 03:00 rollup & tiered retention cleanup (0 `fetch`).
 * 6. Bounded background workflows: subscription auto-sync (ONLY when `budget.used < 26`),
 *    quiet-hours morning digest, and system alerts — all guarded by the shared 32-subrequest cap.
 */
export async function runMinuteTick(
  env: Cloudflare.Env,
  nowMs: number = Date.now(),
  opts?: TickExecutionOptions,
): Promise<TickSummary> {
  const db = createDb(env.DB);
  const logger = opts?.logger ?? defaultLogger;
  const effectiveOpts: EngineExecutionOptions = { ...opts, nowMs, logger };
  const budget = new SubrequestBudget(CRON_SHARED_SUBREQUEST_LIMIT);
  const budgetedFetch = createBudgetedFetch(budget, opts?.fetchImpl ?? fetch);

  const summary: TickSummary = {
    nowMs,
    providersResumed: 0,
    providersRolledOver: 0,
    batchesCreated: 0,
    batchesCanceledOverlap: 0,
    plansSkippedOverlap: 0,
    plansSkippedPaused: 0,
    outboxDispatched: 0,
    outboxFailed: 0,
    queueSaverPolled: 0,
    batchesTimedOut: 0,
    dohHostsRefreshed: 0,
    subrequestsUsed: 0,
    subscriptionsSynced: 0,
    morningDigestsSent: 0,
    systemAlertsSent: 0,
    maintenanceRan: false,
    errors: [],
  };

  const todayUtc = formatUtcDate(nowMs);

  // -------------------------------------------------------------------------
  // Step 1a: Atomic provider recovery & directional UTC daily rollover (0 fetch)
  // -------------------------------------------------------------------------
  try {
    const resumed = await db
      .update(providerAccounts)
      .set({
        pauseReason: null,
        pausedUntil: null,
        usedTodayCredits: sql`CASE
          WHEN ${providerAccounts.usedTodayDate} IS NOT NULL AND ${providerAccounts.usedTodayDate} < ${todayUtc} THEN 0
          WHEN ${providerAccounts.pauseReason} = 'daily_budget' AND ${providerAccounts.usedTodayDate} IS NULL THEN 0
          ELSE ${providerAccounts.usedTodayCredits}
        END`,
        usedTodayDate: sql`CASE
          WHEN ${providerAccounts.usedTodayDate} IS NULL OR ${providerAccounts.usedTodayDate} < ${todayUtc} THEN ${todayUtc}
          ELSE ${providerAccounts.usedTodayDate}
        END`,
        updatedAt: sql`CASE WHEN ${providerAccounts.updatedAt} > ${nowMs} THEN ${providerAccounts.updatedAt} ELSE ${nowMs} END`,
      })
      .where(
        and(
          inArray(providerAccounts.pauseReason, ['daily_budget', 'circuit_open']),
          isNotNull(providerAccounts.pausedUntil),
          lte(providerAccounts.pausedUntil, nowMs),
        ),
      )
      .returning({ id: providerAccounts.id })
      .all();

    summary.providersResumed = resumed.length;

    // Directional rollover for remaining rows (preserves quota_exhausted pause state & future dates)
    const rolled = await db
      .update(providerAccounts)
      .set({
        usedTodayCredits: 0,
        usedTodayDate: todayUtc,
        updatedAt: sql`CASE WHEN ${providerAccounts.updatedAt} > ${nowMs} THEN ${providerAccounts.updatedAt} ELSE ${nowMs} END`,
      })
      .where(
        and(
          isNotNull(providerAccounts.usedTodayDate),
          lt(providerAccounts.usedTodayDate, todayUtc),
        ),
      )
      .returning({ id: providerAccounts.id })
      .all();

    summary.providersRolledOver = rolled.length;
  } catch (err) {
    const msg = sanitizeErrorMessage(err);
    summary.errors.push(`step1_provider_recovery: ${msg}`);
    logger.error('Step 1 provider recovery failed', { error: msg });
  }

  // -------------------------------------------------------------------------
  // Step 1b: Pre-existing Outbox dispatch & batch deadline enforcement (0 fetch)
  // -------------------------------------------------------------------------
  const dispatchPendingOutbox = async (stepLabel: string): Promise<void> => {
    try {
      const staleBefore = nowMs - OUTBOX_CLAIM_LEASE_MS;
      const pendingOutbox = await db
        .select()
        .from(outboxEvents)
        .where(
          sql`(${outboxEvents.status} = 'pending' OR (${outboxEvents.status} = 'dispatching' AND (${outboxEvents.dispatchedAt} IS NULL OR ${outboxEvents.dispatchedAt} <= ${staleBefore})))`,
        )
        .orderBy(asc(outboxEvents.createdAt))
        .limit(OUTBOX_DISPATCH_LIMIT)
        .all();

      const dispatchRes = await dispatchOutboxRows(db, env, pendingOutbox, nowMs, logger);
      summary.outboxDispatched += dispatchRes.dispatched;
      summary.outboxFailed += dispatchRes.failed;
      summary.errors.push(...dispatchRes.errors);
    } catch (err) {
      const msg = sanitizeErrorMessage(err);
      summary.errors.push(`${stepLabel}: ${msg}`);
      logger.error(`${stepLabel} failed`, { error: msg });
    }
  };

  await dispatchPendingOutbox('step1b_outbox_dispatch');

  // -------------------------------------------------------------------------
  // Step 2: Queue-saver polling advancement (<= 20 subrequests from shared budget)
  // -------------------------------------------------------------------------
  try {
    const dueQueueSaverRows = await db
      .select({
        task: checkTasks,
        batch: checkBatches,
      })
      .from(checkTasks)
      .innerJoin(checkBatches, eq(checkBatches.id, checkTasks.batchId))
      .where(
        and(
          eq(checkTasks.stage, 'polling'),
          isNotNull(checkTasks.nextPollAt),
          lte(checkTasks.nextPollAt, nowMs + POLL_DUE_TOLERANCE_MS),
          sql`(${checkTasks.leaseExpiresAt} IS NULL OR ${checkTasks.leaseExpiresAt} <= ${nowMs})`,
          inArray(checkBatches.status, ['queued', 'running']),
          sql`json_valid(${checkBatches.snapshotJson}) = 1`,
          sql`json_extract(${checkBatches.snapshotJson}, '$.pollingConfig.queueSaverMode') = 1`,
        ),
      )
      .orderBy(asc(checkTasks.nextPollAt))
      .limit(QUEUE_SAVER_SCAN_LIMIT)
      .all();

    if (dueQueueSaverRows.length > 0 && budget.remaining() > 0) {
      const providerMap = await loadProvidersByIds(
        db,
        dueQueueSaverRows.map((r) => r.task.providerAccountId),
      );

      const snapshotCache = new Map<string, BatchSnapshot>();
      const budgetedItems: PollBatchTaskItem[] = [];
      let estimatedPollCost = 0;
      const pollBudgetCap = Math.min(CRON_QUEUE_SAVER_POLL_MAX_SUBREQUESTS, budget.remaining());

      for (const { task, batch } of dueQueueSaverRows) {
        let snapshot = snapshotCache.get(batch.id);
        if (!snapshot) {
          snapshot = parseBatchSnapshot(batch.snapshotJson);
          snapshotCache.set(batch.id, snapshot);
        }
        if (!snapshot.pollingConfig.queueSaverMode) {
          continue;
        }

        const provider = providerMap.get(task.providerAccountId);
        let probeSel = {};
        try {
          probeSel = JSON.parse(task.probeSelectionJson);
        } catch {
          probeSel = {};
        }
        const cost = estimateTaskSubrequests(provider?.providerType ?? 'globalping', probeSel);
        if (estimatedPollCost + cost > pollBudgetCap) {
          if (budgetedItems.length > 0) {
            break;
          }
          continue;
        }
        budgetedItems.push({ task, batch, snapshot });
        estimatedPollCost += cost;
      }

      if (budgetedItems.length > 0) {
        let step2RealFetches = 0;
        let step2OverrideCalls = 0;
        const basePollFetch = opts?.fetchImpl ?? fetch;

        const pollFetchImpl: typeof fetch = (async (
          input: RequestInfo | URL,
          init?: RequestInit,
        ): Promise<Response> => {
          if (step2RealFetches + step2OverrideCalls >= pollBudgetCap || !budget.consume(1)) {
            throw new Error('Too many subrequests: Step 2 queue-saver polling budget exhausted');
          }
          step2RealFetches += 1;
          return await basePollFetch(input, init);
        }) as typeof fetch;

        const wrappedAdapterOverride =
          opts?.adapterOverride && typeof opts.adapterOverride.pollResult === 'function'
            ? {
                ...opts.adapterOverride,
                pollResult: async (
                  ctx: Parameters<NonNullable<typeof opts.adapterOverride.pollResult>>[0],
                  externalTaskId: string,
                ) => {
                  if (step2RealFetches + step2OverrideCalls >= pollBudgetCap || !budget.consume(1)) {
                    throw new Error(
                      'Too many subrequests: Step 2 queue-saver polling budget exhausted',
                    );
                  }
                  step2OverrideCalls += 1;
                  return await opts.adapterOverride!.pollResult!(ctx, externalTaskId);
                },
              }
            : opts?.adapterOverride;

        const pollOpts: EngineExecutionOptions = {
          ...effectiveOpts,
          fetchImpl: pollFetchImpl,
          ...(wrappedAdapterOverride !== undefined ? { adapterOverride: wrappedAdapterOverride } : {}),
        };

        try {
          const pollRes = await pollTaskItems(env, budgetedItems, pollOpts);
          summary.queueSaverPolled = pollRes.polledCount;

          // Fallback charge only if a custom adapterFactory bypassed both fetchImpl and adapterOverride
          if (
            step2RealFetches === 0 &&
            step2OverrideCalls === 0 &&
            pollRes.polledCount > 0 &&
            opts?.adapterFactory
          ) {
            const fallbackCharge = Math.min(
              pollRes.polledCount,
              pollBudgetCap,
              budget.remaining(),
            );
            if (fallbackCharge > 0) {
              budget.consume(fallbackCharge);
            }
          }
        } catch (pollErr) {
          if (isSubrequestLimitError(pollErr)) {
            logger.info('Step 2 queue-saver polling stopped at shared subrequest cap', {
              step2RealFetches,
              step2OverrideCalls,
              pollBudgetCap,
              budgetUsed: budget.used,
            });
          } else {
            throw pollErr;
          }
        }
      }
    }
  } catch (err) {
    const msg = sanitizeErrorMessage(err);
    summary.errors.push(`step2_queue_saver_poll: ${msg}`);
    logger.error('Step 2 queue-saver polling failed', { error: msg });
  }

  // -------------------------------------------------------------------------
  // Step 3: Due plan scan + pre-batch DoH refresh (<= 6 unique hosts = <= 12 fetch)
  // -------------------------------------------------------------------------
  const runtimeSettings = await loadRuntimeSettings(db);
  let preBatchDohHostsRefreshed = 0;

  // Initialize any enabled plans missing next_run_at_utc
  try {
    const uninitializedPlans = await db
      .select()
      .from(checkPlans)
      .where(and(eq(checkPlans.enabled, 1), isNull(checkPlans.nextRunAtUtc)))
      .all();

    for (const plan of uninitializedPlans) {
      try {
        const computed = computeNextRunUtc(plan.cronExpr, plan.timezone, nowMs);
        await db
          .update(checkPlans)
          .set({ nextRunAtUtc: computed, updatedAt: nowMs })
          .where(and(eq(checkPlans.id, plan.id), isNull(checkPlans.nextRunAtUtc)));
      } catch (err) {
        summary.errors.push(`init_plan(${plan.id}): ${sanitizeErrorMessage(err)}`);
      }
    }
  } catch (err) {
    summary.errors.push(`step3_init_plans: ${sanitizeErrorMessage(err)}`);
  }

  const recordPausedPlanSkip = async (
    plan: CheckPlanRow,
    nextRunAtUtc: number,
    unavailableProviders: ReadonlyArray<{ providerAccountId: string; reason: string }>,
  ): Promise<void> => {
    await db
      .update(checkPlans)
      .set({ nextRunAtUtc, updatedAt: nowMs })
      .where(eq(checkPlans.id, plan.id));
    await recordPausedBudgetAuditOncePerUtcDay(db, plan, unavailableProviders, nowMs);
    if (budget.remaining() > 0) {
      try {
        const alertRes = await triggerSystemAlertOncePerUtcDay(
          db,
          env,
          {
            kind: 'provider_quota_exhausted',
            title: `巡检计划因配额/熔断暂停（${plan.name}）`,
            message: `计划「${plan.name}」配置的所有首轮探针供应商当前均不可用，本轮已跳过并进入 paused_budget 状态。`,
            severity: 'warning',
            sourceId: plan.id,
            details: {
              planId: plan.id,
              unavailableCount: unavailableProviders.length,
              reasons: unavailableProviders
                .map((p) => `${p.providerAccountId}:${p.reason}`)
                .join(', '),
            },
          },
          `paused_budget:${plan.id}`,
          nowMs,
          { fetchImpl: budgetedFetch, emailBinding: opts?.emailBinding, logger },
        );
        summary.systemAlertsSent += alertRes.sent;
        summary.errors.push(...alertRes.errors);
      } catch (alertErr) {
        summary.errors.push(`paused_budget_alert(${plan.id}): ${sanitizeErrorMessage(alertErr)}`);
      }
    }
    summary.plansSkippedPaused++;
  };

  try {
    const duePlans = await db
      .select()
      .from(checkPlans)
      .where(
        and(
          eq(checkPlans.enabled, 1),
          isNotNull(checkPlans.nextRunAtUtc),
          lte(checkPlans.nextRunAtUtc, nowMs),
        ),
      )
      .orderBy(asc(checkPlans.nextRunAtUtc))
      .all();

    for (const plan of duePlans) {
      try {
        const scheduledForUtc = plan.nextRunAtUtc ?? nowMs;
        const nextRunAtUtc = computeNextRunUtc(plan.cronExpr, plan.timezone, nowMs);

        // overlap_policy === 'skip': skip when an active batch already exists
        if (plan.overlapPolicy === 'skip') {
          const activeBatch = await db
            .select({ id: checkBatches.id })
            .from(checkBatches)
            .where(
              and(
                eq(checkBatches.planId, plan.id),
                inArray(checkBatches.status, ['queued', 'running']),
              ),
            )
            .get();

          if (activeBatch) {
            await db
              .update(checkPlans)
              .set({ nextRunAtUtc, updatedAt: nowMs })
              .where(eq(checkPlans.id, plan.id));
            summary.plansSkippedOverlap++;
            continue;
          }
        }

        // missed_run_policy === 'skip_missed': skip if overdue by more than 1 minute
        if (plan.missedRunPolicy === 'skip_missed' && nowMs - scheduledForUtc > 60_000) {
          await db
            .update(checkPlans)
            .set({ nextRunAtUtc, updatedAt: nowMs })
            .where(eq(checkPlans.id, plan.id));
          continue;
        }

        const checkStrategy = plan.checkStrategy === 'full' ? 'full' : 'quota_saver';
        const stagesConfig = parseStagesConfigSafe(plan.stagesConfigJson);
        const pollingConfig = parsePollingConfigSafe(plan.pollingConfigJson);
        const thresholds = parseThresholdsSafe(plan.thresholdsJson);
        const enabledCheckTypes = parseEnabledCheckTypes(plan.enabledCheckTypesJson);

        const rawInitialEntries: StageProviderEntry[] =
          checkStrategy === 'full'
            ? [...stagesConfig.primary, ...stagesConfig.review]
            : [...stagesConfig.primary];
        const enabledCheckTypeSet = new Set<CheckType>(enabledCheckTypes);
        const initialEntries: StageProviderEntry[] = rawInitialEntries
          .map((e) => ({
            ...e,
            checkTypes: e.checkTypes.filter((ct) => enabledCheckTypeSet.has(ct)),
          }))
          .filter((e) => e.checkTypes.length > 0);

        const uniqueProviderIds = [...new Set(initialEntries.map((e) => e.providerAccountId))];
        const allowedProviderIds = new Set<string>();
        const unavailableProviders: Array<{ providerAccountId: string; reason: string }> = [];

        for (const pid of uniqueProviderIds) {
          const guard = await checkProviderBudgetAndCircuit(db, pid, nowMs);
          if (guard.allowed) {
            allowedProviderIds.add(pid);
          } else {
            unavailableProviders.push({
              providerAccountId: pid,
              reason: guard.reason ?? 'unavailable',
            });
          }
        }

        const availableInitialEntries = initialEntries.filter((e) =>
          allowedProviderIds.has(e.providerAccountId),
        );

        const allPrimaryUnavailable =
          initialEntries.length > 0 && availableInitialEntries.length === 0;
        if (allPrimaryUnavailable && runtimeSettings.ipv6FallbackProviderIds.length === 0) {
          await recordPausedPlanSkip(plan, nextRunAtUtc, unavailableProviders);
          continue;
        }

        const matchingNodes = await selectActiveNodes(db, plan.targetSelectorJson);
        if (matchingNodes.length === 0) {
          if (allPrimaryUnavailable) {
            await recordPausedPlanSkip(plan, nextRunAtUtc, unavailableProviders);
          } else {
            await db
              .update(checkPlans)
              .set({ nextRunAtUtc, updatedAt: nowMs })
              .where(eq(checkPlans.id, plan.id));
          }
          continue;
        }

        // Spec §2 & §6.1: Pre-batch DoH refresh up to 6 unique domain hosts across due plans
        let effectiveMatchingNodes = matchingNodes;
        const remainingPreBatchHosts = CRON_PRE_BATCH_DOH_MAX_HOSTS - preBatchDohHostsRefreshed;
        if (remainingPreBatchHosts > 0 && budget.remaining() >= 2) {
          const dohRes = await refreshNodesDoh(db, matchingNodes, {
            budget,
            maxUniqueHosts: remainingPreBatchHosts,
            endpoints: runtimeSettings.dohEndpoints,
            defaultTtlSec: runtimeSettings.dnsCacheDefaultTtlSec,
            nowMs,
            fetchImpl: opts?.dohFetch ?? opts?.fetchImpl,
            logger,
          });
          preBatchDohHostsRefreshed += dohRes.refreshedHostCount;
          summary.dohHostsRefreshed += dohRes.refreshedHostCount;
          if (dohRes.updatedNodesById.size > 0) {
            effectiveMatchingNodes = matchingNodes.map(
              (n) => dohRes.updatedNodesById.get(n.id) ?? n,
            );
          }
        }

        const artifacts = await buildBatchArtifacts(db, {
          planId: plan.id,
          planName: plan.name,
          triggerType: 'schedule',
          mutateHysteresis: true,
          sendNotifications: true,
          scheduledForUtc,
          nowMs,
          checkStrategy,
          enabledCheckTypes,
          stagesConfig,
          pollingConfig,
          thresholds,
          notificationPolicyId: plan.notificationPolicyId ?? null,
          initialEntries,
          allowedProviderIds,
          selectedNodes: effectiveMatchingNodes.map(toBatchNodeSnapshot),
          controlTargets: runtimeSettings.controlTargets,
          defaultDualStackPolicy: runtimeSettings.defaultDualStackPolicy,
          ipv6FallbackProviderIds: runtimeSettings.ipv6FallbackProviderIds,
        });

        // Spec §6.2.3.3: If primary providers are paused and IPv6 fallback produced 0 executable tasks,
        // skip as paused_budget; if IPv6 fallback rescued executable tasks, proceed with the batch!
        if (allPrimaryUnavailable && artifacts.executableTaskCount === 0) {
          await recordPausedPlanSkip(plan, nextRunAtUtc, unavailableProviders);
          continue;
        }

        // overlap_policy === 'cancel_previous': find active batches to cancel atomically when spawning the new batch
        let activeBatchIdsToCancel: string[] = [];
        if (plan.overlapPolicy === 'cancel_previous') {
          const activeBatches = await db
            .select({ id: checkBatches.id })
            .from(checkBatches)
            .where(
              and(
                eq(checkBatches.planId, plan.id),
                inArray(checkBatches.status, ['queued', 'running', 'finalizing']),
              ),
            )
            .all();
          activeBatchIdsToCancel = activeBatches.map((b) => b.id);
        }

        const cancelStmts =
          activeBatchIdsToCancel.length > 0
            ? [
                db
                  .update(checkBatches)
                  .set({ status: 'failed', finishedAt: nowMs })
                  .where(
                    and(
                      inArray(checkBatches.id, activeBatchIdsToCancel),
                      inArray(checkBatches.status, ['queued', 'running', 'finalizing']),
                    ),
                  ),
                db
                  .update(checkTasks)
                  .set({
                    stage: 'timeout',
                    nextPollAt: null,
                    errorCode: 'CANCELED_OVERLAP',
                    errorMessage: 'Canceled by newer overlapping batch',
                    leaseOwner: null,
                    leaseExpiresAt: null,
                    updatedAt: nowMs,
                  })
                  .where(
                    and(
                      inArray(checkTasks.batchId, activeBatchIdsToCancel),
                      inArray(checkTasks.stage, ['pending_submit', 'polling']),
                    ),
                  ),
              ]
            : [];

        const batchStmts = [
          ...cancelStmts,
          db.insert(checkBatches).values(artifacts.batchInsert),
          ...chunkArray(artifacts.tasks, D1_TASK_INSERT_CHUNK_SIZE).map((chunk) =>
            db.insert(checkTasks).values(chunk),
          ),
          ...chunkArray(artifacts.outboxRows, D1_OUTBOX_INSERT_CHUNK_SIZE).map((chunk) =>
            db.insert(outboxEvents).values(chunk),
          ),
          db
            .update(checkPlans)
            .set({
              nextRunAtUtc,
              lastRunAtUtc: nowMs,
              updatedAt: nowMs,
            })
            .where(eq(checkPlans.id, plan.id)),
        ] as const;

        try {
          await db.batch([batchStmts[0]!, ...batchStmts.slice(1)]);
          summary.batchesCreated++;
          summary.batchesCanceledOverlap += activeBatchIdsToCancel.length;
        } catch (batchErr) {
          if (isUniqueConstraintError(batchErr)) {
            // Another tick already created this (plan_id, scheduled_for_utc) batch; ensure nextRunAtUtc moves forward
            await db
              .update(checkPlans)
              .set({ nextRunAtUtc, updatedAt: nowMs })
              .where(and(eq(checkPlans.id, plan.id), lte(checkPlans.nextRunAtUtc, nowMs)));
          } else {
            throw batchErr;
          }
        }
      } catch (planErr) {
        const msg = sanitizeErrorMessage(planErr);
        summary.errors.push(`plan(${plan.id}): ${msg}`);
        logger.error('Failed to schedule due plan', { planId: plan.id, error: msg });
      }
    }
  } catch (err) {
    const msg = sanitizeErrorMessage(err);
    summary.errors.push(`step3_due_plans: ${msg}`);
    logger.error('Step 3 due plan scan failed', { error: msg });
  }

  // Immediately dispatch any newly created batch outbox rows (0 external fetch)
  await dispatchPendingOutbox('step3b_outbox_dispatch');

  // -------------------------------------------------------------------------
  // Step 3c: Batch deadline enforcement -> timeout unfinished tasks & force-finalize (0 fetch)
  // -------------------------------------------------------------------------
  try {
    const expiredBatches = await db
      .select()
      .from(checkBatches)
      .where(
        and(
          inArray(checkBatches.status, ['queued', 'running']),
          lte(checkBatches.deadlineAt, nowMs),
        ),
      )
      .orderBy(asc(checkBatches.deadlineAt))
      .limit(DEADLINE_BATCH_SCAN_LIMIT)
      .all();

    for (const batch of expiredBatches) {
      try {
        await db
          .update(checkTasks)
          .set({
            stage: 'timeout',
            nextPollAt: null,
            errorCode: 'DEADLINE_EXCEEDED',
            errorMessage: 'Batch deadline exceeded',
            leaseOwner: null,
            leaseExpiresAt: null,
            updatedAt: nowMs,
          })
          .where(
            and(
              eq(checkTasks.batchId, batch.id),
              inArray(checkTasks.stage, ['pending_submit', 'polling']),
            ),
          );

        const finalized = await handleFinalizeBatch(
          env,
          { type: 'queue_finalize_batch', batchId: batch.id },
          effectiveOpts,
          { forceFinalize: true },
        );
        if (finalized) {
          summary.batchesTimedOut++;
        }
      } catch (batchErr) {
        const msg = sanitizeErrorMessage(batchErr);
        summary.errors.push(`deadline_batch(${batch.id}): ${msg}`);
        logger.error('Failed to force-finalize expired batch', {
          batchId: batch.id,
          error: msg,
        });
      }
    }
  } catch (err) {
    const msg = sanitizeErrorMessage(err);
    summary.errors.push(`step3c_deadline: ${msg}`);
    logger.error('Step 3c deadline enforcement failed', { error: msg });
  }

  // -------------------------------------------------------------------------
  // Step 4: Idle background DoH refresh (ONLY when budget.used < 24, max 4 unique hosts)
  // -------------------------------------------------------------------------
  if (budget.used < CRON_IDLE_DOH_BUDGET_THRESHOLD && budget.remaining() >= 2) {
    try {
      const candidateNodes = await db
        .select()
        .from(nodes)
        .where(
          and(
            eq(nodes.enabled, 1),
            eq(nodes.sourceStatus, 'active'),
            sql`(
              (${nodes.detectedIpProtocol} = 'unknown' AND (${nodes.ipProtocolSource} = 'literal' OR ${nodes.dnsCheckedAt} IS NULL OR ${nodes.dnsTtlExpiresAt} IS NULL OR ${nodes.dnsTtlExpiresAt} <= ${nowMs}))
              OR
              (${nodes.ipProtocolSource} != 'literal' AND (${nodes.dnsCheckedAt} IS NULL OR ${nodes.dnsTtlExpiresAt} IS NULL OR ${nodes.dnsTtlExpiresAt} <= ${nowMs}))
            )`,
          ),
        )
        .orderBy(
          sql`CASE WHEN ${nodes.detectedIpProtocol} = 'unknown' THEN 0 ELSE 1 END`,
          asc(sql`COALESCE(${nodes.dnsCheckedAt}, 0)`),
        )
        .limit(50)
        .all();

      if (candidateNodes.length > 0) {
        const idleDohRes = await refreshNodesDoh(db, candidateNodes, {
          budget,
          maxUniqueHosts: CRON_IDLE_DOH_MAX_HOSTS,
          endpoints: runtimeSettings.dohEndpoints,
          defaultTtlSec: runtimeSettings.dnsCacheDefaultTtlSec,
          nowMs,
          fetchImpl: opts?.dohFetch ?? opts?.fetchImpl,
          logger,
        });
        summary.dohHostsRefreshed += idleDohRes.refreshedHostCount;
      }
    } catch (err) {
      const msg = sanitizeErrorMessage(err);
      summary.errors.push(`step4_idle_doh_refresh: ${msg}`);
      logger.error('Step 4 idle DoH refresh failed', { error: msg });
    }
  }

  // -------------------------------------------------------------------------
  // Step 5: Daily maintenance at UTC 03:00 (at-most-once per UTC day, 0 fetch)
  // -------------------------------------------------------------------------
  const utcDate = new Date(nowMs);
  if (!opts?.skipMaintenance && utcDate.getUTCHours() === 3 && utcDate.getUTCMinutes() === 0) {
    try {
      const alreadyCompleted = await hasCompletedDailyMaintenanceForDate(db, todayUtc);
      if (!alreadyCompleted) {
        const maintenance = await runDailyMaintenance(env, nowMs, {
          logger,
          beforeDelete: opts?.maintenanceBeforeDelete,
        });
        await markDailyMaintenanceCompleted(db, todayUtc, nowMs);
        summary.maintenanceRan = true;
        summary.maintenance = maintenance;
      }
    } catch (err) {
      const msg = sanitizeErrorMessage(err);
      summary.errors.push(`step5_daily_maintenance: ${msg}`);
      logger.error('Step 5 daily maintenance failed', { error: msg });
    }
  }

  // -------------------------------------------------------------------------
  // Step 6: Bounded background Cron workflows (Subscription Auto-Sync only when
  // budget.used < 26, Quiet-Hours Morning Digest & System Alerts only when budget.remaining() > 0)
  // -------------------------------------------------------------------------
  const workflowOpts = {
    fetchImpl: budgetedFetch,
    emailBinding: opts?.emailBinding,
    logger,
  };

  if (budget.used < CRON_SUBSCRIPTION_SYNC_BUDGET_THRESHOLD && budget.remaining() > 0) {
    try {
      const syncRes = await runDueSubscriptionAutoSync(db, env, nowMs, workflowOpts);
      summary.subscriptionsSynced += syncRes.synced;
      summary.errors.push(...syncRes.errors);
    } catch (err) {
      const msg = sanitizeErrorMessage(err);
      summary.errors.push(`step6a_subscription_auto_sync: ${msg}`);
      logger.error('Step 6a subscription auto-sync failed', { error: msg });
    }
  }

  if (budget.remaining() > 0) {
    try {
      const digestRes = await runQuietHoursMorningDigests(db, env, nowMs, workflowOpts);
      summary.morningDigestsSent += digestRes.sent;
      summary.errors.push(...digestRes.errors);
    } catch (err) {
      const msg = sanitizeErrorMessage(err);
      summary.errors.push(`step6b_morning_digest: ${msg}`);
      logger.error('Step 6b quiet-hours morning digest failed', { error: msg });
    }
  }

  if (budget.remaining() > 0) {
    try {
      const sysRes = await runSystemAlertChecks(db, env, nowMs, workflowOpts);
      summary.systemAlertsSent += sysRes.sent;
      summary.errors.push(...sysRes.errors);
    } catch (err) {
      const msg = sanitizeErrorMessage(err);
      summary.errors.push(`step6c_system_alerts: ${msg}`);
      logger.error('Step 6c system alerts check failed', { error: msg });
    }
  }

  summary.subrequestsUsed = budget.used;
  return summary;
}

/**
 * Triggers an immediate manual check batch (Spec Section 9.3):
 * - `manual_node`: defaults to `mutateHysteresis = false, sendNotifications = false`.
 * - `manual_plan`: defaults to `mutateHysteresis = true, sendNotifications = false`.
 */
export async function triggerManualBatch(
  env: Cloudflare.Env,
  req: ManualRunRequest,
  opts?: EngineExecutionOptions,
): Promise<{ batchId: string }> {
  const db = createDb(env.DB);
  const logger = opts?.logger ?? defaultLogger;
  const nowMs = opts?.nowMs ?? Date.now();
  const runtimeSettings = await loadRuntimeSettings(db);

  let planId: string | null = null;
  let planName: string | null = null;
  let triggerType: 'manual_node' | 'manual_plan';
  let mutateHysteresis: boolean;
  let sendNotifications: boolean;
  let checkStrategy: 'full' | 'quota_saver';
  let enabledCheckTypes: CheckType[];
  let stagesConfig: StagesConfig;
  let pollingConfig: PollingConfig;
  let thresholds: Thresholds;
  let notificationPolicyId: string | null = null;
  let rawSelectedNodes: NodeRow[];

  if (req.type === 'manual_plan') {
    triggerType = 'manual_plan';
    mutateHysteresis = req.mutateHysteresis ?? true;
    sendNotifications = req.sendNotifications ?? false;

    const plan = await db.select().from(checkPlans).where(eq(checkPlans.id, req.planId)).get();
    if (!plan) {
      throw new Error(`Check plan not found: ${req.planId}`);
    }

    planId = plan.id;
    planName = plan.name;
    checkStrategy = plan.checkStrategy === 'full' ? 'full' : 'quota_saver';
    enabledCheckTypes = parseEnabledCheckTypes(plan.enabledCheckTypesJson);
    stagesConfig = parseStagesConfigSafe(plan.stagesConfigJson);
    pollingConfig = parsePollingConfigSafe(plan.pollingConfigJson);
    thresholds = parseThresholdsSafe(plan.thresholdsJson);
    notificationPolicyId = plan.notificationPolicyId ?? null;

    rawSelectedNodes = await selectActiveNodes(db, plan.targetSelectorJson);
  } else {
    triggerType = 'manual_node';
    mutateHysteresis = req.mutateHysteresis ?? false;
    sendNotifications = req.sendNotifications ?? false;

    const requestedIds = [
      ...new Set(
        [
          ...(Array.isArray(req.nodeIds) ? req.nodeIds : []),
          ...(typeof req.nodeId === 'string' ? [req.nodeId] : []),
        ]
          .map((id) => id.trim())
          .filter((id) => id.length > 0),
      ),
    ];
    if (requestedIds.length === 0) {
      throw new Error('Node not found: no nodeIds provided');
    }

    const foundById = new Map<string, NodeRow>();
    for (const idChunk of chunkArray(requestedIds, D1_IN_CHUNK_SIZE)) {
      const rows = await db.select().from(nodes).where(inArray(nodes.id, idChunk)).all();
      for (const row of rows) {
        foundById.set(row.id, row);
      }
    }
    const matchedNodes: NodeRow[] = [];
    for (const id of requestedIds) {
      const row = foundById.get(id);
      if (row) {
        matchedNodes.push(row);
      }
    }
    if (matchedNodes.length === 0) {
      throw new Error(`Node not found: ${requestedIds[0]}`);
    }
    const primaryNode = matchedNodes[0]!;

    let resolvedPlan: CheckPlanRow | undefined;
    let matchingPlans: CheckPlanRow[] = [];
    if (req.planId) {
      resolvedPlan = await db.select().from(checkPlans).where(eq(checkPlans.id, req.planId)).get();
      if (!resolvedPlan) {
        throw new Error(`Check plan not found: ${req.planId}`);
      }
      matchingPlans = [resolvedPlan];
    } else {
      const enabledPlans = await db
        .select()
        .from(checkPlans)
        .where(eq(checkPlans.enabled, 1))
        .orderBy(asc(checkPlans.createdAt))
        .all();
      matchingPlans = enabledPlans.filter((p) =>
        nodeMatchesSelector(primaryNode, parseTargetSelector(p.targetSelectorJson)),
      );
      resolvedPlan = matchingPlans[0];
    }

    planId = resolvedPlan?.id ?? null;
    planName = resolvedPlan?.name ?? null;
    notificationPolicyId = resolvedPlan?.notificationPolicyId ?? null;

    // Manual on-demand diagnostics default to 'full' so both primary and review providers
    // (e.g. Globalping + Baota) run unless the caller explicitly requests 'quota_saver'.
    checkStrategy = req.checkStrategy ?? 'full';

    const mergedPlanCheckTypes: CheckType[] = [];
    for (const mp of matchingPlans) {
      for (const ct of parseEnabledCheckTypes(mp.enabledCheckTypesJson)) {
        if (!mergedPlanCheckTypes.includes(ct)) {
          mergedPlanCheckTypes.push(ct);
        }
      }
    }
    const baseCheckTypes: CheckType[] =
      mergedPlanCheckTypes.length > 0 ? mergedPlanCheckTypes : ['tcping'];
    enabledCheckTypes =
      req.enabledCheckTypes && req.enabledCheckTypes.length > 0
        ? req.enabledCheckTypes
        : baseCheckTypes;

    const basePolling = resolvedPlan
      ? parsePollingConfigSafe(resolvedPlan.pollingConfigJson)
      : runtimeSettings.defaultPollingConfig;
    pollingConfig = PollingConfigSchema.parse({ ...basePolling, ...(req.pollingConfig ?? {}) });

    const baseThresholds = resolvedPlan
      ? parseThresholdsSafe(resolvedPlan.thresholdsJson)
      : ThresholdsSchema.parse({});
    thresholds = ThresholdsSchema.parse({ ...baseThresholds, ...(req.thresholds ?? {}) });

    if (req.stagesConfig) {
      stagesConfig = StagesConfigSchema.parse(req.stagesConfig);
    } else if (matchingPlans.length > 0) {
      const parsedStages = matchingPlans.map((p) => parseStagesConfigSafe(p.stagesConfigJson));
      stagesConfig = StagesConfigSchema.parse({
        primary: parsedStages.flatMap((s) => s.primary),
        review: parsedStages.flatMap((s) => s.review),
        enableControlCheckOnFailure: parsedStages.some((s) => s.enableControlCheckOnFailure),
      });
    } else {
      // Fallback when node belongs to no plan: include ALL enabled available providers
      // (ordered by priority) so e.g. Baota is not silently shadowed by Globalping.
      const allProviders = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.enabled, 1))
        .orderBy(asc(providerAccounts.priority))
        .all();
      const availableProviderIds: string[] = [];
      for (const p of allProviders) {
        const guard = await checkProviderBudgetAndCircuit(db, p.id, nowMs);
        if (guard.allowed) {
          availableProviderIds.push(p.id);
        }
      }
      stagesConfig = StagesConfigSchema.parse({
        primary: availableProviderIds.map((providerAccountId) => ({
          providerAccountId,
          checkTypes: enabledCheckTypes,
          probeSelection: { groups: ['overseas', 'cn_ct'], limitPerGroup: 1 },
        })),
        review: [],
        enableControlCheckOnFailure: true,
      });
    }

    rawSelectedNodes = matchedNodes;
  }

  const rawInitialEntries: StageProviderEntry[] =
    checkStrategy === 'full'
      ? [...stagesConfig.primary, ...stagesConfig.review]
      : [...stagesConfig.primary];
  const enabledCheckTypeSet = new Set<CheckType>(enabledCheckTypes);
  const initialEntries: StageProviderEntry[] = rawInitialEntries
    .map((e) => ({
      ...e,
      checkTypes: e.checkTypes.filter((ct) => enabledCheckTypeSet.has(ct)),
    }))
    .filter((e) => e.checkTypes.length > 0);

  const allowedProviderIds = new Set<string>();
  for (const pid of new Set(initialEntries.map((e) => e.providerAccountId))) {
    const guard = await checkProviderBudgetAndCircuit(db, pid, nowMs);
    if (guard.allowed) {
      allowedProviderIds.add(pid);
    }
  }

  const availableInitialEntries = initialEntries.filter((e) =>
    allowedProviderIds.has(e.providerAccountId),
  );

  const allPrimaryUnavailable =
    initialEntries.length > 0 && availableInitialEntries.length === 0;
  if (allPrimaryUnavailable && runtimeSettings.ipv6FallbackProviderIds.length === 0) {
    throw new Error('All configured primary providers are currently paused or unavailable');
  }

  // Pre-batch DoH refresh for unknown/expired domain nodes (max 6 unique hosts = 12 fetch)
  let effectiveRawNodes = rawSelectedNodes;
  if (rawSelectedNodes.length > 0) {
    const manualDohBudget = new SubrequestBudget(CRON_PRE_BATCH_DOH_MAX_HOSTS * 2);
    const dohRes = await refreshNodesDoh(db, rawSelectedNodes, {
      budget: manualDohBudget,
      maxUniqueHosts: CRON_PRE_BATCH_DOH_MAX_HOSTS,
      endpoints: runtimeSettings.dohEndpoints,
      defaultTtlSec: runtimeSettings.dnsCacheDefaultTtlSec,
      nowMs,
      fetchImpl: opts?.dohFetch ?? opts?.fetchImpl,
      logger,
    });
    if (dohRes.updatedNodesById.size > 0) {
      effectiveRawNodes = rawSelectedNodes.map((n) => dohRes.updatedNodesById.get(n.id) ?? n);
    }
  }
  const selectedNodes = effectiveRawNodes.map(toBatchNodeSnapshot);

  // Avoid UNIQUE(plan_id, scheduled_for_utc) collision when multiple manual runs fire at identical ms
  let scheduledForUtc = nowMs;
  if (planId !== null) {
    const existing = await db
      .select({ id: checkBatches.id })
      .from(checkBatches)
      .where(and(eq(checkBatches.planId, planId), eq(checkBatches.scheduledForUtc, scheduledForUtc)))
      .get();
    if (existing) {
      const maxRow = await db
        .select({ maxSched: sql<number>`MAX(${checkBatches.scheduledForUtc})` })
        .from(checkBatches)
        .where(eq(checkBatches.planId, planId))
        .get();
      scheduledForUtc = Math.max(nowMs, Number(maxRow?.maxSched ?? nowMs)) + 1;
    }
  }

  const artifacts = await buildBatchArtifacts(db, {
    planId,
    planName,
    triggerType,
    mutateHysteresis,
    sendNotifications,
    scheduledForUtc,
    nowMs,
    checkStrategy,
    enabledCheckTypes,
    stagesConfig,
    pollingConfig,
    thresholds,
    notificationPolicyId,
    initialEntries,
    allowedProviderIds,
    selectedNodes,
    controlTargets: runtimeSettings.controlTargets,
    defaultDualStackPolicy: runtimeSettings.defaultDualStackPolicy,
    ipv6FallbackProviderIds: runtimeSettings.ipv6FallbackProviderIds,
  });

  if (allPrimaryUnavailable && artifacts.executableTaskCount === 0) {
    throw new Error('All configured primary providers are currently paused or unavailable');
  }

  const batchStmts = [
    db.insert(checkBatches).values(artifacts.batchInsert),
    ...chunkArray(artifacts.tasks, D1_TASK_INSERT_CHUNK_SIZE).map((chunk) =>
      db.insert(checkTasks).values(chunk),
    ),
    ...chunkArray(artifacts.outboxRows, D1_OUTBOX_INSERT_CHUNK_SIZE).map((chunk) =>
      db.insert(outboxEvents).values(chunk),
    ),
  ] as const;

  await db.batch([batchStmts[0], ...batchStmts.slice(1)]);

  // Immediately dispatch newly persisted outbox events
  const createdOutboxIds = artifacts.outboxRows.map((r) => r.id);
  const createdOutbox: Array<typeof outboxEvents.$inferSelect> = [];
  for (const idChunk of chunkArray(createdOutboxIds, D1_IN_CHUNK_SIZE)) {
    const rows = await db
      .select()
      .from(outboxEvents)
      .where(and(eq(outboxEvents.status, 'pending'), inArray(outboxEvents.id, idChunk)))
      .all();
    createdOutbox.push(...rows);
  }

  if (createdOutbox.length > 0) {
    await dispatchOutboxRows(db, env, createdOutbox, nowMs, logger);
  }

  return { batchId: artifacts.batchId };
}
