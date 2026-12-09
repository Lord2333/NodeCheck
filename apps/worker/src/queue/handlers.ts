import {
  CheckTypeSchema,
  NodeStatusSchema,
  PollingConfigSchema,
  ProbeCapabilitySchema,
  ProbeGroupSchema,
  ProbeSelectionSchema,
  StagesConfigSchema,
  ThresholdsSchema,
  type CheckType,
  type NodeStatus,
  type NormalizedObservation,
  type ObservationErrorClass,
  type PollingConfig,
  type ProbeCapability,
  type ProbeGroup,
  type ProbeSelection,
  type StageProviderEntry,
  type StagesConfig,
  type Thresholds,
} from '@nodecheck/shared';
import { and, eq, gte, inArray, ne, sql } from 'drizzle-orm';
import { createDb, type AppDb } from '../db/client';
import {
  appSettings,
  checkBatches,
  checkPlans,
  checkTasks,
  nodeBatchSummaries,
  nodeCurrentStates,
  nodePlanStates,
  nodes,
  notificationChannels,
  notificationLogs,
  notificationPolicies,
  probeCatalogCache,
  probeObservations,
  providerAccounts,
  outboxEvents,
} from '../db/schema';
import {
  RULE_VERSION,
  isAbnormalNodeStatus,
  rollupNodeCurrentState,
  type NodePlanStateRow,
} from '../engine/rollup';
import {
  evaluateNodeVerdict,
  type ControlHealthMap,
  type NodePlanHysteresisState,
  type VerdictObservationInput,
} from '../engine/verdict';
import {
  estimateChannelMessageSubrequests,
  sendNotificationToChannel,
  type ChannelDeliveryResult,
  type EmailBindingLike,
} from '../notifications/channels';
import {
  evaluateNotificationPolicyDetailed,
  type AggregationMode,
  type BatchNodeResultInput,
  type ContentMode,
  type NotificationAlertType,
  type NotificationDispatchPlan,
  type NotificationPolicyInput,
  type QuietHoursConfig,
  type RecentNotificationLogInput,
  type TriggerMode,
} from '../notifications/policy';
import {
  checkProviderBudgetAndCircuit,
  extractBtProbeDefaultNodeIds,
  getProviderAdapter,
  recordProviderError,
  recordProviderSuccess,
  type ProviderAccountRow,
  type ProviderAdapterDeps,
} from '../providers/registry';
import {
  isProviderError,
  ProviderError,
  type PollCheckResult,
  type ProbeProviderAdapter,
  type ProviderCapabilities,
  type ProviderErrorCode,
  type ProviderType,
  type SubmitCheckRequest,
  type SubmitCheckResult,
} from '../providers/types';
import { decryptSecret, sha256Hex } from '../security/crypto';
import { createLogger, redactSensitive, type Logger } from '../security/redact';

export const MAX_ADAPTER_CONCURRENCY = 4;
export const MAX_TASKS_PER_CHUNK = 15;
export const MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK = 30;
export const LEASE_DURATION_MS = 45_000;
export const POLL_DUE_TOLERANCE_MS = 2_000;
export const MIN_POLL_DELAY_SEC = 10;
export const MAX_POLL_DELAY_SEC = 300;
export const DEFAULT_SUBMIT_TIMEOUT_MS = 10_000;

const D1_TASK_INSERT_CHUNK_SIZE = 4; // 4 * 22 cols = 88 (< 100 D1 param limit)
const D1_OBS_INSERT_CHUNK_SIZE = 4; // 4 * 22 cols = 88 (< 100 D1 param limit)
const D1_SUMMARY_INSERT_CHUNK_SIZE = 7; // 7 * 12 cols = 84 (< 100 D1 param limit)
const D1_OUTBOX_INSERT_CHUNK_SIZE = 10; // 10 * 9 cols = 90 (< 100 D1 param limit)
const D1_NLOG_INSERT_CHUNK_SIZE = 9; // 9 * 10 cols = 90 (< 100 D1 param limit)
const D1_IN_CHUNK_SIZE = 50;
const MAX_ERROR_MESSAGE_LEN = 500;

const defaultLogger = createLogger('queue.handlers');

export const TERMINAL_BATCH_STATUSES: ReadonlySet<string> = new Set([
  'completed',
  'partial_completed',
  'paused_budget',
  'failed',
]);

export const TERMINAL_TASK_STAGES: ReadonlySet<string> = new Set([
  'completed',
  'timeout',
  'provider_error',
  'submit_uncertain',
]);

export function isTerminalBatchStatus(status: string): boolean {
  return TERMINAL_BATCH_STATUSES.has(status);
}

export interface ControlTarget {
  host: string;
  port: number;
}

export interface ControlTargetsConfig {
  domestic: ControlTarget[];
  overseas: ControlTarget[];
}

export const DEFAULT_CONTROL_TARGETS: ControlTargetsConfig = {
  domestic: [
    { host: '223.5.5.5', port: 443 },
    { host: '119.29.29.29', port: 443 },
  ],
  overseas: [
    { host: '1.1.1.1', port: 443 },
    { host: '8.8.8.8', port: 443 },
  ],
};

export interface RuntimeSettings {
  defaultTimezone: string;
  defaultPollingConfig: PollingConfig;
  controlTargets: ControlTargetsConfig;
}

export interface BatchNodeSnapshot {
  id: string;
  name: string;
  host: string;
  port: number;
  sni: string | null;
  endpointKey: string;
  probeCapability: ProbeCapability;
}

export interface BatchSnapshot {
  planName: string | null;
  checkStrategy: 'full' | 'quota_saver';
  enabledCheckTypes: CheckType[];
  stagesConfig: StagesConfig;
  pollingConfig: PollingConfig;
  thresholds: Thresholds;
  notificationPolicyId: string | null;
  controlTargets: ControlTargetsConfig;
  nodes: BatchNodeSnapshot[];
}

export interface QueueSubmitChunkPayload {
  type: 'queue_submit_chunk';
  batchId: string;
  taskIds: string[];
}

export interface QueuePollChunkPayload {
  type: 'queue_poll_chunk';
  batchId: string;
  taskIds: string[];
}

export interface QueueFinalizeBatchPayload {
  type: 'queue_finalize_batch';
  batchId: string;
}

export interface QueueNotifyPayload {
  type: 'queue_notify';
  batchId: string;
  planId?: string | null;
  notificationPolicyId?: string | null;
  triggerType?: string;
  reason?: string;
}

export type QueuePayload =
  | QueueSubmitChunkPayload
  | QueuePollChunkPayload
  | QueueFinalizeBatchPayload
  | QueueNotifyPayload;

export type AdapterFactoryOverride = (
  account: ProviderAccountRow,
  deps: ProviderAdapterDeps,
) => ProbeProviderAdapter | Promise<ProbeProviderAdapter>;

export type NotificationDeliverer = (
  env: Cloudflare.Env,
  payload: QueueNotifyPayload,
  ctx: { nowMs: number; logger: Logger },
) => Promise<void>;

export interface EngineExecutionOptions {
  adapterOverride?: Partial<ProbeProviderAdapter>;
  adapterFactory?: AdapterFactoryOverride;
  notificationDeliverer?: NotificationDeliverer;
  emailBinding?: EmailBindingLike;
  nowMs?: number;
  fetchImpl?: typeof fetch;
  logger?: Logger;
  leaseOwner?: string;
}

export type CheckBatchRow = typeof checkBatches.$inferSelect;
export type CheckTaskRow = typeof checkTasks.$inferSelect;
export type CheckTaskInsert = typeof checkTasks.$inferInsert;
export type OutboxEventInsert = typeof outboxEvents.$inferInsert;

export function chunkArray<T>(items: readonly T[], size: number): T[][] {
  const step = Math.max(1, Math.floor(size));
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += step) {
    out.push(items.slice(i, i + step));
  }
  return out;
}

export function clampPollDelaySec(seconds: number): number {
  if (!Number.isFinite(seconds)) {
    return 15;
  }
  return Math.max(MIN_POLL_DELAY_SEC, Math.min(MAX_POLL_DELAY_SEC, Math.round(seconds)));
}

/**
 * Computes the next poll timestamp. In `queueSaverMode` with `>= 60s` intervals, aligns
 * polls to the minute Cron boundary (while keeping at least `MIN_POLL_DELAY_SEC` after
 * `nowMs`) so tasks submitted a few seconds past `:00` do not slip by a full extra minute.
 */
export function computeNextPollAtMs(
  nowMs: number,
  delaySec: number,
  queueSaverMode: boolean,
): number {
  const rawNext = nowMs + delaySec * 1000;
  if (!queueSaverMode || delaySec < 60) {
    return rawNext;
  }
  const minuteAligned = Math.floor(rawNext / 60_000) * 60_000;
  return Math.max(nowMs + MIN_POLL_DELAY_SEC * 1000, minuteAligned);
}

export function sanitizeErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const redacted = String(redactSensitive(raw)).trim();
  const safe = redacted.length > 0 ? redacted : 'Unknown error';
  return safe.length > MAX_ERROR_MESSAGE_LEN
    ? `${safe.slice(0, MAX_ERROR_MESSAGE_LEN - 3)}...`
    : safe;
}

export async function runWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) {
    return [];
  }
  const limit = Math.max(1, Math.min(MAX_ADAPTER_CONCURRENCY, Math.floor(concurrency), items.length));
  const results = new Array<R>(items.length);
  let nextIndex = 0;
  let stop = false;
  let hasError = false;
  let firstError: unknown;

  async function runWorker(): Promise<void> {
    while (!stop) {
      const idx = nextIndex++;
      if (idx >= items.length) {
        break;
      }
      try {
        results[idx] = await worker(items[idx]!, idx);
      } catch (err) {
        if (!hasError) {
          hasError = true;
          firstError = err;
        }
        stop = true;
        return;
      }
    }
  }

  const workers: Promise<void>[] = [];
  for (let i = 0; i < limit; i++) {
    workers.push(runWorker());
  }
  await Promise.allSettled(workers);
  if (hasError) {
    throw firstError;
  }
  return results;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseControlTargetList(raw: unknown, fallback: ControlTarget[]): ControlTarget[] {
  if (!Array.isArray(raw)) {
    return fallback;
  }
  const valid: ControlTarget[] = [];
  for (const item of raw) {
    if (
      isPlainObject(item) &&
      typeof item.host === 'string' &&
      item.host.trim().length > 0 &&
      typeof item.port === 'number' &&
      Number.isInteger(item.port) &&
      item.port >= 1 &&
      item.port <= 65535
    ) {
      valid.push({ host: item.host.trim(), port: item.port });
    }
  }
  return valid.length > 0 ? valid : fallback;
}

export function parseControlTargets(raw: unknown): ControlTargetsConfig {
  if (!isPlainObject(raw)) {
    return {
      domestic: [...DEFAULT_CONTROL_TARGETS.domestic],
      overseas: [...DEFAULT_CONTROL_TARGETS.overseas],
    };
  }
  return {
    domestic: parseControlTargetList(raw.domestic, [...DEFAULT_CONTROL_TARGETS.domestic]),
    overseas: parseControlTargetList(raw.overseas, [...DEFAULT_CONTROL_TARGETS.overseas]),
  };
}

export async function loadRuntimeSettings(db: AppDb): Promise<RuntimeSettings> {
  const row = await db.select().from(appSettings).where(eq(appSettings.key, 'runtime')).get();
  let parsed: Record<string, unknown> = {};
  if (row?.valueJson) {
    try {
      const raw = JSON.parse(row.valueJson);
      if (isPlainObject(raw)) {
        parsed = raw;
      }
    } catch {
      parsed = {};
    }
  }

  const defaultTimezone =
    typeof parsed.defaultTimezone === 'string' && parsed.defaultTimezone.trim().length > 0
      ? parsed.defaultTimezone.trim()
      : 'Asia/Shanghai';

  const pollingRaw: Record<string, unknown> = {};
  if (typeof parsed.defaultPollIntervalSec === 'number') {
    pollingRaw.pollIntervalSec = parsed.defaultPollIntervalSec;
  }
  if (typeof parsed.defaultMaxPollAttempts === 'number') {
    pollingRaw.maxPollAttempts = parsed.defaultMaxPollAttempts;
  }
  if (typeof parsed.defaultDeadlineSec === 'number') {
    pollingRaw.deadlineSec = parsed.defaultDeadlineSec;
  }
  if (typeof parsed.defaultChunkSize === 'number') {
    pollingRaw.chunkSize = parsed.defaultChunkSize;
  }
  if (typeof parsed.queueSaverMode === 'boolean') {
    pollingRaw.queueSaverMode = parsed.queueSaverMode;
  }

  const pollingParsed = PollingConfigSchema.safeParse(pollingRaw);
  const defaultPollingConfig = pollingParsed.success
    ? pollingParsed.data
    : PollingConfigSchema.parse({});

  return {
    defaultTimezone,
    defaultPollingConfig,
    controlTargets: parseControlTargets(parsed.controlTargets),
  };
}

export function parseBatchSnapshot(rawJson: string | null | undefined): BatchSnapshot {
  let obj: Record<string, unknown> = {};
  if (rawJson && rawJson.trim().length > 0) {
    try {
      const parsed = JSON.parse(rawJson);
      if (isPlainObject(parsed)) {
        obj = parsed;
      }
    } catch {
      obj = {};
    }
  }

  const stagesParsed = StagesConfigSchema.safeParse(obj.stagesConfig ?? {});
  const pollingParsed = PollingConfigSchema.safeParse(obj.pollingConfig ?? {});
  const thresholdsParsed = ThresholdsSchema.safeParse(obj.thresholds ?? {});

  const enabledCheckTypes: CheckType[] = [];
  if (Array.isArray(obj.enabledCheckTypes)) {
    for (const item of obj.enabledCheckTypes) {
      const res = CheckTypeSchema.safeParse(item);
      if (res.success && !enabledCheckTypes.includes(res.data)) {
        enabledCheckTypes.push(res.data);
      }
    }
  }
  if (enabledCheckTypes.length === 0) {
    enabledCheckTypes.push('tcping');
  }

  const nodesList: BatchNodeSnapshot[] = [];
  if (Array.isArray(obj.nodes)) {
    for (const n of obj.nodes) {
      if (
        isPlainObject(n) &&
        typeof n.id === 'string' &&
        typeof n.host === 'string' &&
        typeof n.port === 'number' &&
        typeof n.endpointKey === 'string'
      ) {
        const cap = ProbeCapabilitySchema.safeParse(n.probeCapability);
        nodesList.push({
          id: n.id,
          name: typeof n.name === 'string' ? n.name : n.id,
          host: n.host,
          port: n.port,
          sni: typeof n.sni === 'string' ? n.sni : null,
          endpointKey: n.endpointKey,
          probeCapability: cap.success ? cap.data : 'tcp_supported',
        });
      }
    }
  }

  return {
    planName: typeof obj.planName === 'string' ? obj.planName : null,
    checkStrategy: obj.checkStrategy === 'full' ? 'full' : 'quota_saver',
    enabledCheckTypes,
    stagesConfig: stagesParsed.success ? stagesParsed.data : StagesConfigSchema.parse({}),
    pollingConfig: pollingParsed.success ? pollingParsed.data : PollingConfigSchema.parse({}),
    thresholds: thresholdsParsed.success ? thresholdsParsed.data : ThresholdsSchema.parse({}),
    notificationPolicyId:
      typeof obj.notificationPolicyId === 'string' ? obj.notificationPolicyId : null,
    controlTargets: parseControlTargets(obj.controlTargets),
    nodes: nodesList,
  };
}

export function parseQueuePayload(raw: unknown): QueuePayload | null {
  if (!isPlainObject(raw) || typeof raw.type !== 'string') {
    return null;
  }
  const batchId = raw.batchId;
  if (typeof batchId !== 'string' || batchId.trim().length === 0) {
    return null;
  }

  switch (raw.type) {
    case 'queue_submit_chunk': {
      if (!Array.isArray(raw.taskIds) || !raw.taskIds.every((id) => typeof id === 'string')) {
        return null;
      }
      return { type: 'queue_submit_chunk', batchId, taskIds: raw.taskIds };
    }
    case 'queue_poll_chunk': {
      if (!Array.isArray(raw.taskIds) || !raw.taskIds.every((id) => typeof id === 'string')) {
        return null;
      }
      return { type: 'queue_poll_chunk', batchId, taskIds: raw.taskIds };
    }
    case 'queue_finalize_batch': {
      return { type: 'queue_finalize_batch', batchId };
    }
    case 'queue_notify': {
      const out: QueueNotifyPayload = { type: 'queue_notify', batchId };
      if (typeof raw.planId === 'string' || raw.planId === null) {
        out.planId = raw.planId;
      }
      if (typeof raw.notificationPolicyId === 'string' || raw.notificationPolicyId === null) {
        out.notificationPolicyId = raw.notificationPolicyId;
      }
      if (typeof raw.triggerType === 'string') {
        out.triggerType = raw.triggerType;
      }
      if (typeof raw.reason === 'string') {
        out.reason = raw.reason;
      }
      return out;
    }
    default:
      return null;
  }
}

export interface TargetSpec {
  targetKey: string;
  targetHost: string;
  targetPort: number | null;
  targetSni: string | null;
}

export function buildTargetSpec(node: BatchNodeSnapshot, checkType: CheckType): TargetSpec {
  if (checkType === 'tcping') {
    return {
      targetKey: node.endpointKey,
      targetHost: node.host,
      targetPort: node.port,
      targetSni: null,
    };
  }
  if (checkType === 'icmp_ping') {
    return {
      targetKey: node.host.toLowerCase(),
      targetHost: node.host,
      targetPort: null,
      targetSni: null,
    };
  }
  // dns & tls_sni deduplicate by endpoint_key|sni
  const normalizedSni = (node.sni ?? '').toLowerCase();
  return {
    targetKey: `${node.endpointKey}|${normalizedSni}`,
    targetHost: node.host,
    targetPort: node.port,
    targetSni: node.sni,
  };
}

export interface MergedStageTaskTemplate {
  providerAccountId: string;
  checkType: CheckType;
  probeSelection: ProbeSelection;
  canonicalSelection: string;
}

export function canonicalizeProbeSelection(sel: ProbeSelection): string {
  const probeCodes = [
    ...new Set((sel.probeCodes ?? []).map((c) => c.trim()).filter((c) => c.length > 0)),
  ].sort();
  const groups = [...new Set(sel.groups ?? [])].sort();
  const ipVersion = sel.ipVersion ?? 'auto';
  if (probeCodes.length > 0) {
    return JSON.stringify({ mode: 'codes', probeCodes, ipVersion });
  }
  return JSON.stringify({
    mode: 'groups',
    groups,
    limitPerGroup: sel.limitPerGroup ?? null,
    ipVersion,
  });
}

/**
 * Filters stage provider entries against `enabledCheckTypes` (Spec Section 6.3) and merges
 * entries sharing `(providerAccountId, checkType, ipVersion, selectionMode)` so multi-entry
 * configs and `full` mode (`primary + review`) never drop probe groups, probe codes, higher
 * `limitPerGroup`, or distinct IPv4/IPv6 selections.
 */
export function mergeAndFilterStageEntries(
  entries: readonly StageProviderEntry[],
  enabledCheckTypes: readonly CheckType[],
): MergedStageTaskTemplate[] {
  const enabledSet = new Set<CheckType>(enabledCheckTypes);
  const mergedMap = new Map<
    string,
    {
      providerAccountId: string;
      checkType: CheckType;
      mode: 'codes' | 'groups';
      groups: ProbeGroup[];
      groupSet: Set<ProbeGroup>;
      probeCodes: string[];
      probeCodeSet: Set<string>;
      limitPerGroup?: number;
      ipVersion?: 4 | 6 | 'auto';
    }
  >();

  for (const entry of entries) {
    const cleanedCodes = (entry.probeSelection.probeCodes ?? [])
      .map((c) => c.trim())
      .filter((c) => c.length > 0);
    const mode: 'codes' | 'groups' = cleanedCodes.length > 0 ? 'codes' : 'groups';
    const ipBucket =
      entry.probeSelection.ipVersion === 4
        ? '4'
        : entry.probeSelection.ipVersion === 6
          ? '6'
          : 'auto';

    for (const checkType of entry.checkTypes) {
      if (!enabledSet.has(checkType)) {
        continue;
      }
      const mergeKey = `${entry.providerAccountId}|${checkType}|${ipBucket}|${mode}`;
      let acc = mergedMap.get(mergeKey);
      if (!acc) {
        acc = {
          providerAccountId: entry.providerAccountId,
          checkType,
          mode,
          groups: [],
          groupSet: new Set(),
          probeCodes: [],
          probeCodeSet: new Set(),
          limitPerGroup: undefined,
          ipVersion: entry.probeSelection.ipVersion,
        };
        mergedMap.set(mergeKey, acc);
      }

      if (entry.probeSelection.ipVersion === 'auto' && acc.ipVersion === undefined) {
        acc.ipVersion = 'auto';
      }

      if (mode === 'codes') {
        for (const code of cleanedCodes) {
          if (!acc.probeCodeSet.has(code)) {
            acc.probeCodeSet.add(code);
            acc.probeCodes.push(code);
          }
        }
      } else {
        for (const group of entry.probeSelection.groups ?? []) {
          if (!acc.groupSet.has(group)) {
            acc.groupSet.add(group);
            acc.groups.push(group);
          }
        }
        if (typeof entry.probeSelection.limitPerGroup === 'number') {
          acc.limitPerGroup =
            acc.limitPerGroup === undefined
              ? entry.probeSelection.limitPerGroup
              : Math.max(acc.limitPerGroup, entry.probeSelection.limitPerGroup);
        }
      }
    }
  }

  const out: MergedStageTaskTemplate[] = [];
  for (const acc of mergedMap.values()) {
    const probeSelection: ProbeSelection = {};
    if (acc.mode === 'codes') {
      probeSelection.probeCodes = acc.probeCodes;
    } else {
      if (acc.groups.length > 0) {
        probeSelection.groups = acc.groups;
      }
      if (acc.limitPerGroup !== undefined) {
        probeSelection.limitPerGroup = acc.limitPerGroup;
      }
    }
    if (acc.ipVersion !== undefined) {
      probeSelection.ipVersion = acc.ipVersion;
    }
    out.push({
      providerAccountId: acc.providerAccountId,
      checkType: acc.checkType,
      probeSelection,
      canonicalSelection: canonicalizeProbeSelection(probeSelection),
    });
  }
  return out;
}

/**
 * Detects Cloudflare Workers runtime subrequest ceiling errors (direct or wrapped in
 * `ProviderError` via `message` / `cause`) so they trigger deferred queue retry instead of
 * permanently failing tasks or tripping upstream provider circuit breakers.
 */
export function isSubrequestLimitError(err: unknown): boolean {
  const seen = new Set<unknown>();
  let current: unknown = err;
  let depth = 0;
  while (current !== undefined && current !== null && depth < 6 && !seen.has(current)) {
    seen.add(current);
    const msg =
      current instanceof Error
        ? current.message
        : typeof current === 'string'
          ? current
          : typeof current === 'object' &&
              'message' in current &&
              typeof (current as { message?: unknown }).message === 'string'
            ? (current as { message: string }).message
            : '';
    if (/too\s+many\s+subrequests|subrequest\s+limit/i.test(msg)) {
      return true;
    }
    if (typeof current === 'object' && 'cause' in current) {
      current = (current as { cause?: unknown }).cause;
      depth++;
    } else {
      break;
    }
  }
  return false;
}

export function estimateTaskSubrequests(
  providerType: string,
  probeSelection: ProbeSelection,
): number {
  if (providerType === 'self_hosted') {
    if (probeSelection.probeCodes && probeSelection.probeCodes.length > 0) {
      return Math.max(1, probeSelection.probeCodes.length);
    }
    const groupCount = Math.max(1, probeSelection.groups?.length ?? 1);
    const perGroup = Math.max(1, probeSelection.limitPerGroup ?? 1);
    return Math.max(1, groupCount * perGroup);
  }
  return 1;
}

export interface ChunkableTask {
  id: string;
  estimatedSubrequests: number;
}

export function chunkTasksBySubrequestBudget(
  tasks: readonly ChunkableTask[],
  configuredChunkSize: number,
  maxSubrequests: number = MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK,
): string[][] {
  const taskCap = Math.max(1, Math.min(MAX_TASKS_PER_CHUNK, Math.floor(configuredChunkSize)));
  const subreqCap = Math.max(1, Math.floor(maxSubrequests));

  const chunks: string[][] = [];
  let currentIds: string[] = [];
  let currentSubreqs = 0;

  for (const task of tasks) {
    const cost = Math.max(1, Math.floor(task.estimatedSubrequests));
    if (
      currentIds.length > 0 &&
      (currentIds.length >= taskCap || currentSubreqs + cost > subreqCap)
    ) {
      chunks.push(currentIds);
      currentIds = [];
      currentSubreqs = 0;
    }
    currentIds.push(task.id);
    currentSubreqs += cost;
  }

  if (currentIds.length > 0) {
    chunks.push(currentIds);
  }
  return chunks;
}

export async function estimateQueueMessageSubrequests(
  db: AppDb,
  payload: QueuePayload,
  nowMs: number,
): Promise<number> {
  if (payload.type === 'queue_finalize_batch') {
    return 0;
  }
  if (payload.type === 'queue_notify') {
    const batch = await db
      .select({
        id: checkBatches.id,
        planId: checkBatches.planId,
        sendNotifications: checkBatches.sendNotifications,
        snapshotJson: checkBatches.snapshotJson,
      })
      .from(checkBatches)
      .where(eq(checkBatches.id, payload.batchId))
      .get();

    if (!batch || batch.sendNotifications === 0) {
      return 0;
    }

    const snapshot = parseBatchSnapshot(batch.snapshotJson);
    const effectivePlanId = payload.planId ?? batch.planId ?? null;
    let policyId = payload.notificationPolicyId ?? snapshot.notificationPolicyId ?? null;
    if (!policyId && effectivePlanId) {
      const planRow = await db
        .select({ notificationPolicyId: checkPlans.notificationPolicyId })
        .from(checkPlans)
        .where(eq(checkPlans.id, effectivePlanId))
        .get();
      policyId = planRow?.notificationPolicyId ?? null;
    }
    if (!policyId) {
      return 0;
    }

    const policyRow = await db
      .select({
        channelIdsJson: notificationPolicies.channelIdsJson,
        aggregationMode: notificationPolicies.aggregationMode,
      })
      .from(notificationPolicies)
      .where(eq(notificationPolicies.id, policyId))
      .get();
    if (!policyRow) {
      return 0;
    }

    const configuredChannelIds = [...new Set(parseStringArrayJson(policyRow.channelIdsJson))];
    if (configuredChannelIds.length === 0) {
      return 0;
    }

    const enabledHttpChannels: Array<{ id: string; channelType: string }> = [];
    for (const chunk of chunkArray(configuredChannelIds, D1_IN_CHUNK_SIZE)) {
      const rows = await db
        .select({
          id: notificationChannels.id,
          channelType: notificationChannels.channelType,
        })
        .from(notificationChannels)
        .where(and(inArray(notificationChannels.id, chunk), eq(notificationChannels.enabled, 1)))
        .all();
      for (const ch of rows) {
        if (ch.channelType !== 'email_cf') {
          enabledHttpChannels.push(ch);
        }
      }
    }
    if (enabledHttpChannels.length === 0) {
      return 0;
    }

    const summaryCountRow = await db
      .select({ cnt: sql<number>`count(*)` })
      .from(nodeBatchSummaries)
      .where(eq(nodeBatchSummaries.batchId, batch.id))
      .get();
    const summaryCount = Number(summaryCountRow?.cnt ?? 0);
    if (summaryCount <= 0) {
      return 0;
    }

    const sentLogs = await db
      .select({ channelId: notificationLogs.channelId })
      .from(notificationLogs)
      .where(
        and(eq(notificationLogs.batchId, batch.id), eq(notificationLogs.status, 'sent')),
      )
      .all();

    const enabledHttpChannelIds = new Set(enabledHttpChannels.map((c) => c.id));
    const httpSentLogs = sentLogs.filter((r) => enabledHttpChannelIds.has(r.channelId));

    if (parseAggregationMode(policyRow.aggregationMode) === 'per_node') {
      const remaining = Math.max(0, summaryCount * enabledHttpChannels.length - httpSentLogs.length);
      return remaining === 0 ? 0 : Math.min(MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK, remaining);
    }

    const sentChannelSet = new Set(httpSentLogs.map((r) => r.channelId));
    let estimated = 0;
    for (const ch of enabledHttpChannels) {
      if (sentChannelSet.has(ch.id)) {
        continue;
      }
      const isChunkedChannel = ch.channelType === 'telegram' || ch.channelType === 'wecom';
      estimated += isChunkedChannel ? Math.max(1, Math.ceil(summaryCount / 30)) : 1;
    }
    return Math.min(MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK, estimated);
  }

  const uniqueTaskIds = [...new Set(payload.taskIds)];
  if (uniqueTaskIds.length === 0) {
    return 0;
  }

  const batch = await db
    .select({
      id: checkBatches.id,
      status: checkBatches.status,
      deadlineAt: checkBatches.deadlineAt,
    })
    .from(checkBatches)
    .where(eq(checkBatches.id, payload.batchId))
    .get();
  if (!batch || isTerminalBatchStatus(batch.status)) {
    return 0;
  }

  const expectedStage = payload.type === 'queue_submit_chunk' ? 'pending_submit' : 'polling';
  const eligibleTasks: CheckTaskRow[] = [];

  for (const chunk of chunkArray(uniqueTaskIds, D1_IN_CHUNK_SIZE)) {
    const found = await db
      .select()
      .from(checkTasks)
      .where(
        and(
          eq(checkTasks.batchId, payload.batchId),
          eq(checkTasks.stage, expectedStage),
          inArray(checkTasks.id, chunk),
        ),
      )
      .all();

    for (const task of found) {
      if (task.leaseExpiresAt !== null && task.leaseExpiresAt > nowMs) {
        continue;
      }
      if (nowMs >= Math.min(task.deadlineAt, batch.deadlineAt)) {
        continue;
      }
      if (
        expectedStage === 'polling' &&
        task.nextPollAt !== null &&
        task.nextPollAt > nowMs + POLL_DUE_TOLERANCE_MS
      ) {
        continue;
      }
      eligibleTasks.push(task);
    }
  }

  if (eligibleTasks.length === 0) {
    return 0;
  }

  const providerMap = await loadProviderAccountsMap(
    db,
    eligibleTasks.map((t) => t.providerAccountId),
  );

  let total = 0;
  for (const task of eligibleTasks) {
    const account = providerMap.get(task.providerAccountId);
    const probeSelection = parseProbeSelectionSafe(task.probeSelectionJson);
    total += estimateTaskSubrequests(account?.providerType ?? 'globalping', probeSelection);
  }
  return total;
}

function defaultCapabilitiesForProviderType(providerType: string): ProviderCapabilities {
  if (providerType === 'bt_probe' || providerType === 'tcptest') {
    return {
      supportsTcpPing: true,
      supportsIcmpPing: true,
      supportsDns: true,
      supportsCustomSniTls: false,
      supportsIpv6: false,
      returnsConnectedIp: true,
      supportsIdempotencyKey: providerType === 'bt_probe',
      billingModel: 'per_probe_credit',
      resultTtlSec: 1800,
      recommendedMinPollSec: 10,
    };
  }
  if (providerType === 'self_hosted') {
    return {
      supportsTcpPing: true,
      supportsIcmpPing: true,
      supportsDns: true,
      supportsCustomSniTls: true,
      supportsIpv6: true,
      returnsConnectedIp: true,
      supportsIdempotencyKey: true,
      billingModel: 'self_hosted_zero',
      resultTtlSec: null,
      recommendedMinPollSec: 10,
    };
  }
  return {
    supportsTcpPing: true,
    supportsIcmpPing: true,
    supportsDns: true,
    supportsCustomSniTls: false,
    supportsIpv6: true,
    returnsConnectedIp: true,
    supportsIdempotencyKey: false,
    billingModel: 'free_rate_limited',
    resultTtlSec: 3600,
    recommendedMinPollSec: 10,
  };
}

function parseAccountCapabilities(account: ProviderAccountRow): ProviderCapabilities {
  const defaults = defaultCapabilitiesForProviderType(account.providerType);
  try {
    const parsed = JSON.parse(account.capabilitiesJson);
    if (isPlainObject(parsed)) {
      return {
        supportsTcpPing:
          typeof parsed.supportsTcpPing === 'boolean'
            ? parsed.supportsTcpPing
            : defaults.supportsTcpPing,
        supportsIcmpPing:
          typeof parsed.supportsIcmpPing === 'boolean'
            ? parsed.supportsIcmpPing
            : defaults.supportsIcmpPing,
        supportsDns:
          typeof parsed.supportsDns === 'boolean' ? parsed.supportsDns : defaults.supportsDns,
        supportsCustomSniTls:
          typeof parsed.supportsCustomSniTls === 'boolean'
            ? parsed.supportsCustomSniTls
            : defaults.supportsCustomSniTls,
        supportsIpv6:
          typeof parsed.supportsIpv6 === 'boolean' ? parsed.supportsIpv6 : defaults.supportsIpv6,
        returnsConnectedIp:
          typeof parsed.returnsConnectedIp === 'boolean'
            ? parsed.returnsConnectedIp
            : defaults.returnsConnectedIp,
        supportsIdempotencyKey:
          typeof parsed.supportsIdempotencyKey === 'boolean'
            ? parsed.supportsIdempotencyKey
            : defaults.supportsIdempotencyKey,
        billingModel:
          parsed.billingModel === 'free_rate_limited' ||
          parsed.billingModel === 'self_hosted_zero' ||
          parsed.billingModel === 'per_probe_credit'
            ? parsed.billingModel
            : defaults.billingModel,
        resultTtlSec:
          typeof parsed.resultTtlSec === 'number' || parsed.resultTtlSec === null
            ? parsed.resultTtlSec
            : defaults.resultTtlSec,
        recommendedMinPollSec:
          typeof parsed.recommendedMinPollSec === 'number'
            ? parsed.recommendedMinPollSec
            : defaults.recommendedMinPollSec,
      };
    }
  } catch {
    // Fallback to provider defaults
  }
  return defaults;
}

async function resolveProviderAdapter(
  account: ProviderAccountRow,
  db: AppDb,
  env: Cloudflare.Env,
  opts: EngineExecutionOptions | undefined,
  logger: Logger,
): Promise<ProbeProviderAdapter> {
  const deps: ProviderAdapterDeps = {
    masterKey: env.APP_MASTER_KEY,
    fetchImpl: opts?.fetchImpl,
    logger,
    db,
  };

  if (opts?.adapterFactory) {
    return await opts.adapterFactory(account, deps);
  }

  if (opts?.adapterOverride) {
    const override = opts.adapterOverride;
    const fallbackCaps = parseAccountCapabilities(account);
    return {
      type: override.type ?? (account.providerType as ProviderType),
      getCapabilities: override.getCapabilities ?? (() => fallbackCaps),
      listProbes: override.listProbes ?? (async () => []),
      getQuota: override.getQuota ?? (async () => null),
      submitCheck:
        override.submitCheck ??
        (async () => {
          throw new ProviderError(
            'PROBE_UNAVAILABLE',
            'submitCheck not provided in adapterOverride',
          );
        }),
      pollResult:
        override.pollResult ??
        (async () => {
          throw new ProviderError(
            'PROBE_UNAVAILABLE',
            'pollResult not provided in adapterOverride',
          );
        }),
    };
  }

  return await getProviderAdapter(account, deps);
}

function parseProbeSelectionSafe(rawJson: string): ProbeSelection {
  try {
    const parsed = JSON.parse(rawJson);
    const res = ProbeSelectionSchema.safeParse(parsed);
    if (res.success) {
      return res.data;
    }
  } catch {
    // Fallback to empty selection
  }
  return {};
}

function buildObservationInsertStatements(
  db: AppDb,
  task: CheckTaskRow,
  providerType: string,
  observations: readonly NormalizedObservation[],
  nowMs: number,
) {
  if (observations.length === 0) {
    return [];
  }
  const rows: Array<typeof probeObservations.$inferInsert> = observations.map((obs) => ({
    id: `obs_${crypto.randomUUID()}`,
    batchId: task.batchId,
    taskId: task.id,
    targetKey: task.targetKey,
    providerAccountId: task.providerAccountId,
    providerType,
    checkType: task.checkType,
    probeCode: obs.probeCode,
    probeGroup: obs.probeGroup,
    probeLabel: obs.probeLabel ?? null,
    ipVersion: obs.ipVersion ?? null,
    resolvedIp: obs.resolvedIp ?? null,
    connectedIpKnown: obs.connectedIpKnown === false ? 0 : 1,
    success: obs.success ? 1 : 0,
    lossPct: obs.lossPct ?? null,
    rttMinMs: obs.rttMinMs ?? null,
    rttAvgMs: obs.rttAvgMs ?? null,
    rttMaxMs: obs.rttMaxMs ?? null,
    tlsCertSubject: obs.tlsCertSubject ?? null,
    errorClass: obs.errorClass ?? 'none',
    errorDetail: obs.errorDetail ? sanitizeErrorMessage(obs.errorDetail) : null,
    observedAt: obs.observedAt ?? nowMs,
  }));

  return chunkArray(rows, D1_OBS_INSERT_CHUNK_SIZE).map((chunk) =>
    db.insert(probeObservations).values(chunk),
  );
}

/**
 * Atomically persists normalized observations and transitions the task to its terminal stage
 * inside a single D1 `db.batch()` so a partial failure cannot leave duplicate observations on retry.
 */
async function persistObservationsAndUpdateTask(
  db: AppDb,
  task: CheckTaskRow,
  providerType: string,
  observations: readonly NormalizedObservation[],
  nowMs: number,
  taskUpdateSet: Partial<typeof checkTasks.$inferInsert>,
): Promise<void> {
  const obsStmts = buildObservationInsertStatements(db, task, providerType, observations, nowMs);
  const taskUpdateStmt = db.update(checkTasks).set(taskUpdateSet).where(eq(checkTasks.id, task.id));

  if (obsStmts.length === 0) {
    await taskUpdateStmt;
    return;
  }

  await db.batch([obsStmts[0]!, ...obsStmts.slice(1), taskUpdateStmt]);
}

async function refreshBatchTaskCounters(db: AppDb, batchId: string): Promise<{
  totalTasks: number;
  completedTasks: number;
  failedTasks: number;
  pendingTasks: number;
}> {
  const row = await db
    .select({
      totalTasks: sql<number>`COUNT(*)`,
      completedTasks: sql<number>`COALESCE(SUM(CASE WHEN ${checkTasks.stage} = 'completed' THEN 1 ELSE 0 END), 0)`,
      failedTasks: sql<number>`COALESCE(SUM(CASE WHEN ${checkTasks.stage} IN ('timeout', 'provider_error', 'submit_uncertain') THEN 1 ELSE 0 END), 0)`,
      pendingTasks: sql<number>`COALESCE(SUM(CASE WHEN ${checkTasks.stage} IN ('pending_submit', 'polling') THEN 1 ELSE 0 END), 0)`,
    })
    .from(checkTasks)
    .where(eq(checkTasks.batchId, batchId))
    .get();

  const totalTasks = Number(row?.totalTasks ?? 0);
  const completedTasks = Number(row?.completedTasks ?? 0);
  const failedTasks = Number(row?.failedTasks ?? 0);
  const pendingTasks = Number(row?.pendingTasks ?? 0);

  await db
    .update(checkBatches)
    .set({ totalTasks, completedTasks, failedTasks })
    .where(eq(checkBatches.id, batchId));

  return { totalTasks, completedTasks, failedTasks, pendingTasks };
}

export const OUTBOX_CLAIM_LEASE_MS = 60_000;

export async function dispatchOutboxRows(
  db: AppDb,
  env: Cloudflare.Env,
  events: ReadonlyArray<typeof outboxEvents.$inferSelect>,
  nowMs: number,
  logger: Logger = defaultLogger,
): Promise<{ dispatched: number; failed: number; errors: string[] }> {
  let dispatched = 0;
  let failed = 0;
  const errors: string[] = [];
  const staleBefore = nowMs - OUTBOX_CLAIM_LEASE_MS;

  for (const event of events) {
    // Atomically claim the outbox event before sending to CHECK_QUEUE so concurrent Workers
    // never double-send the same message. Stale 'dispatching' leases (>60s) recover automatically.
    const claimed = await db
      .update(outboxEvents)
      .set({
        status: 'dispatching',
        dispatchedAt: nowMs,
      })
      .where(
        and(
          eq(outboxEvents.id, event.id),
          sql`(${outboxEvents.status} = 'pending' OR (${outboxEvents.status} = 'dispatching' AND (${outboxEvents.dispatchedAt} IS NULL OR ${outboxEvents.dispatchedAt} <= ${staleBefore})))`,
        ),
      )
      .returning({ id: outboxEvents.id, attempts: outboxEvents.attempts })
      .get();

    if (!claimed) {
      continue;
    }

    try {
      const payload = JSON.parse(event.payloadJson) as QueuePayload;
      if (event.delaySec > 0) {
        await env.CHECK_QUEUE.send(payload, {
          delaySeconds: Math.min(43_200, Math.round(event.delaySec)),
        });
      } else {
        await env.CHECK_QUEUE.send(payload);
      }

      await db
        .update(outboxEvents)
        .set({
          status: 'dispatched',
          attempts: sql`${outboxEvents.attempts} + 1`,
          dispatchedAt: nowMs,
        })
        .where(and(eq(outboxEvents.id, event.id), eq(outboxEvents.status, 'dispatching')));

      dispatched++;
    } catch (err) {
      failed++;
      const msg = sanitizeErrorMessage(err);
      errors.push(`outbox(${event.id}): ${msg}`);
      logger.warn('Failed to dispatch outbox event', {
        outboxId: event.id,
        eventType: event.eventType,
        error: msg,
      });

      const nextAttempts = claimed.attempts + 1;
      await db
        .update(outboxEvents)
        .set({
          attempts: nextAttempts,
          status: nextAttempts >= 5 ? 'dead_letter' : 'pending',
          dispatchedAt: null,
        })
        .where(and(eq(outboxEvents.id, event.id), eq(outboxEvents.status, 'dispatching')));
    }
  }

  return { dispatched, failed, errors };
}

async function insertAndDispatchOutbox(
  db: AppDb,
  env: Cloudflare.Env,
  rows: readonly OutboxEventInsert[],
  nowMs: number,
  logger: Logger,
): Promise<number> {
  if (rows.length === 0) {
    return 0;
  }
  const inserted: Array<typeof outboxEvents.$inferSelect> = [];
  for (const chunk of chunkArray(rows, D1_OUTBOX_INSERT_CHUNK_SIZE)) {
    const res = await db
      .insert(outboxEvents)
      .values(chunk)
      .onConflictDoNothing()
      .returning()
      .all();
    inserted.push(...res);
  }
  if (inserted.length === 0) {
    return 0;
  }
  const dispatchRes = await dispatchOutboxRows(db, env, inserted, nowMs, logger);
  return dispatchRes.dispatched;
}

export async function maybeEnqueueFinalize(
  db: AppDb,
  env: Cloudflare.Env,
  batchId: string,
  nowMs: number,
  logger: Logger = defaultLogger,
): Promise<boolean> {
  const batch = await db.select().from(checkBatches).where(eq(checkBatches.id, batchId)).get();
  if (!batch || isTerminalBatchStatus(batch.status)) {
    return false;
  }

  const counters = await refreshBatchTaskCounters(db, batchId);
  if (counters.pendingTasks > 0) {
    return false;
  }

  const payload: QueueFinalizeBatchPayload = {
    type: 'queue_finalize_batch',
    batchId,
  };

  const dispatched = await insertAndDispatchOutbox(
    db,
    env,
    [
      {
        id: `out_${crypto.randomUUID()}`,
        eventType: 'queue_finalize_batch',
        dedupKey: `finalize:${batchId}:${batch.currentStage}`,
        payloadJson: JSON.stringify(payload),
        delaySec: 0,
        status: 'pending',
        attempts: 0,
        createdAt: nowMs,
      },
    ],
    nowMs,
    logger,
  );
  return dispatched > 0;
}

function guardReasonToErrorCode(reason: string | undefined): ProviderErrorCode {
  if (reason === 'quota_exhausted' || reason === 'daily_budget') {
    return 'PROVIDER_QUOTA_EXHAUSTED';
  }
  if (reason === 'circuit_open') {
    return 'PROVIDER_OUTAGE';
  }
  return 'PROBE_UNAVAILABLE';
}

async function claimTaskLease(
  db: AppDb,
  batchId: string,
  taskId: string,
  expectedStage: 'pending_submit' | 'polling',
  leaseOwner: string,
  nowMs: number,
): Promise<CheckTaskRow | null> {
  const conditions = [
    eq(checkTasks.id, taskId),
    eq(checkTasks.batchId, batchId),
    eq(checkTasks.stage, expectedStage),
    sql`(${checkTasks.leaseExpiresAt} IS NULL OR ${checkTasks.leaseExpiresAt} <= ${nowMs})`,
  ];

  // Prevent duplicate queue_poll_chunk redeliveries from double-polling immediately after lease release
  if (expectedStage === 'polling') {
    conditions.push(
      sql`(${checkTasks.nextPollAt} IS NULL OR ${checkTasks.nextPollAt} <= ${nowMs + POLL_DUE_TOLERANCE_MS})`,
    );
  }

  const claimed = await db
    .update(checkTasks)
    .set({
      leaseOwner,
      leaseExpiresAt: nowMs + LEASE_DURATION_MS,
      updatedAt: nowMs,
    })
    .where(and(...conditions))
    .returning()
    .get();

  return claimed ?? null;
}

async function releaseTaskLease(
  db: AppDb,
  taskId: string,
  leaseOwner: string,
  expectedStage: 'pending_submit' | 'polling',
  nowMs: number,
): Promise<void> {
  try {
    await db
      .update(checkTasks)
      .set({
        leaseOwner: null,
        leaseExpiresAt: null,
        updatedAt: nowMs,
      })
      .where(
        and(
          eq(checkTasks.id, taskId),
          eq(checkTasks.stage, expectedStage),
          eq(checkTasks.leaseOwner, leaseOwner),
        ),
      );
  } catch {
    // Best-effort lease release; 45s lease TTL remains as a backstop
  }
}

async function loadProviderAccountsMap(
  db: AppDb,
  ids: readonly string[],
): Promise<Map<string, ProviderAccountRow>> {
  const uniqueIds = [...new Set(ids)];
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

export async function handleSubmitChunk(
  env: Cloudflare.Env,
  payload: QueueSubmitChunkPayload,
  opts?: EngineExecutionOptions,
): Promise<void> {
  const db = createDb(env.DB);
  const logger = opts?.logger ?? defaultLogger;
  const nowMs = opts?.nowMs ?? Date.now();
  const leaseOwner = opts?.leaseOwner ?? `worker_${crypto.randomUUID()}`;

  const batch = await db
    .select()
    .from(checkBatches)
    .where(eq(checkBatches.id, payload.batchId))
    .get();
  if (!batch || isTerminalBatchStatus(batch.status)) {
    return;
  }

  if (batch.status === 'queued') {
    await db
      .update(checkBatches)
      .set({ status: 'running' })
      .where(and(eq(checkBatches.id, batch.id), eq(checkBatches.status, 'queued')));
  }

  const snapshot = parseBatchSnapshot(batch.snapshotJson);
  const uniqueTaskIds = [...new Set(payload.taskIds)];
  if (uniqueTaskIds.length === 0) {
    await maybeEnqueueFinalize(db, env, batch.id, nowMs, logger);
    return;
  }

  // Preload provider accounts for tasks in this chunk without acquiring task leases upfront
  const taskProviderRows: Array<{ id: string; providerAccountId: string }> = [];
  for (const chunk of chunkArray(uniqueTaskIds, D1_IN_CHUNK_SIZE)) {
    const rows = await db
      .select({ id: checkTasks.id, providerAccountId: checkTasks.providerAccountId })
      .from(checkTasks)
      .where(and(eq(checkTasks.batchId, batch.id), inArray(checkTasks.id, chunk)))
      .all();
    taskProviderRows.push(...rows);
  }

  const accountsMap = await loadProviderAccountsMap(
    db,
    taskProviderRows.map((t) => t.providerAccountId),
  );

  const taskProviderById = new Map(taskProviderRows.map((r) => [r.id, r.providerAccountId]));
  const selfHostedTaskIds: string[] = [];
  const singleTaskIds: string[] = [];
  for (const taskId of uniqueTaskIds) {
    const provId = taskProviderById.get(taskId);
    const acc = provId ? accountsMap.get(provId) : undefined;
    if (acc?.providerType === 'self_hosted') {
      selfHostedTaskIds.push(taskId);
    } else {
      singleTaskIds.push(taskId);
    }
  }

  const asyncSubmittedTasks: Array<{ id: string; estimatedSubrequests: number }> = [];
  const adapterCache = new Map<string, Promise<ProbeProviderAdapter>>();
  const getChunkAdapter = (account: ProviderAccountRow): Promise<ProbeProviderAdapter> => {
    if (opts?.adapterFactory || opts?.adapterOverride) {
      return resolveProviderAdapter(account, db, env, opts, logger);
    }
    let cached = adapterCache.get(account.id);
    if (!cached) {
      cached = resolveProviderAdapter(account, db, env, opts, logger).catch((err) => {
        adapterCache.delete(account.id);
        throw err;
      });
      adapterCache.set(account.id, cached);
    }
    return cached;
  };
  let runError: unknown = null;
  let hasRunError = false;

  const processSingleLeasedTask = async (task: CheckTaskRow): Promise<void> => {
    let upstreamSubmitAttempted = false;
    let isSyncPersistPending = false;

    try {
      const effectiveDeadline = Math.min(task.deadlineAt, batch.deadlineAt);
      if (nowMs >= effectiveDeadline) {
        await db
          .update(checkTasks)
          .set({
            stage: 'timeout',
            errorCode: 'DEADLINE_EXCEEDED',
            errorMessage: 'Batch or task deadline exceeded before submit',
            leaseOwner: null,
            leaseExpiresAt: null,
            updatedAt: nowMs,
          })
          .where(eq(checkTasks.id, task.id));
        return;
      }

      const account = accountsMap.get(task.providerAccountId);
      if (!account) {
        await db
          .update(checkTasks)
          .set({
            stage: 'provider_error',
            errorCode: 'PROBE_UNAVAILABLE',
            errorMessage: `Provider account not found: ${task.providerAccountId}`,
            leaseOwner: null,
            leaseExpiresAt: null,
            updatedAt: nowMs,
          })
          .where(eq(checkTasks.id, task.id));
        return;
      }

      const guard = await checkProviderBudgetAndCircuit(db, account.id, nowMs);
      if (!guard.allowed) {
        await db
          .update(checkTasks)
          .set({
            stage: 'provider_error',
            errorCode: guardReasonToErrorCode(guard.reason),
            errorMessage: `Provider unavailable (${guard.reason ?? 'paused'})`,
            leaseOwner: null,
            leaseExpiresAt: null,
            updatedAt: nowMs,
          })
          .where(eq(checkTasks.id, task.id));
        return;
      }

      let adapter: ProbeProviderAdapter;
      let capabilities: ProviderCapabilities;
      try {
        adapter = await getChunkAdapter(account);
        capabilities = adapter.getCapabilities();
      } catch (resolveErr) {
        if (isSubrequestLimitError(resolveErr)) {
          throw resolveErr;
        }
        await handleSubmitFailure(
          db,
          task,
          account.id,
          parseAccountCapabilities(account),
          resolveErr,
          nowMs,
        );
        return;
      }

      const probeSelection = parseProbeSelectionSafe(task.probeSelectionJson);

      const submitReq: SubmitCheckRequest = {
        idempotencyKey: task.idempotencyKey,
        checkType: task.checkType as CheckType,
        targetHost: task.targetHost,
        targetPort: task.targetPort ?? undefined,
        targetSni: task.targetSni ?? undefined,
        ipVersion: probeSelection.ipVersion,
        probeSelection,
        timeoutMs: DEFAULT_SUBMIT_TIMEOUT_MS,
      };

      const runSubmit = () =>
        adapter.submitCheck({ nowMs, logger, requestId: task.id }, submitReq);

      let result: SubmitCheckResult;
      upstreamSubmitAttempted = true;
      try {
        result = await runSubmit();
      } catch (firstErr) {
        if (isSubrequestLimitError(firstErr)) {
          throw firstErr;
        }

        const firstCode: ProviderErrorCode = isProviderError(firstErr)
          ? firstErr.code
          : 'PROVIDER_OUTAGE';

        // Spec 6.5: providers supporting idempotency keys may retry once with the exact same key
        // (t.bt.cn /tasks/ssl does not accept X-Idempotency-Key, so never blind-retry bt_probe tls_sni)
        const canRetryIdempotently =
          capabilities.supportsIdempotencyKey &&
          !(account.providerType === 'bt_probe' && task.checkType === 'tls_sni');
        if (firstCode === 'SUBMIT_TIMEOUT_UNCERTAIN' && canRetryIdempotently) {
          try {
            result = await runSubmit();
          } catch (retryErr) {
            if (isSubrequestLimitError(retryErr)) {
              throw retryErr;
            }
            await handleSubmitFailure(db, task, account.id, capabilities, retryErr, nowMs);
            return;
          }
        } else {
          await handleSubmitFailure(db, task, account.id, capabilities, firstErr, nowMs);
          return;
        }
      }

      if (result.mode === 'sync') {
        isSyncPersistPending = true;
        await persistObservationsAndUpdateTask(
          db,
          task,
          account.providerType,
          result.immediateObservations ?? [],
          nowMs,
          {
            stage: 'completed',
            externalTaskId: result.externalTaskId ?? null,
            costUnits: result.estimatedCredits ?? 0,
            leaseOwner: null,
            leaseExpiresAt: null,
            errorCode: null,
            errorMessage: null,
            updatedAt: nowMs,
          },
        );
        isSyncPersistPending = false;
        await recordProviderSuccess(db, account.id, nowMs, result.estimatedCredits ?? 0);
        return;
      }

      // Async mode
      if (!result.externalTaskId) {
        await recordProviderError(db, account.id, 'PROVIDER_OUTAGE', nowMs);
        await db
          .update(checkTasks)
          .set({
            stage: 'provider_error',
            errorCode: 'PROVIDER_OUTAGE',
            errorMessage: 'Async adapter returned no externalTaskId',
            leaseOwner: null,
            leaseExpiresAt: null,
            updatedAt: nowMs,
          })
          .where(eq(checkTasks.id, task.id));
        return;
      }

      const delaySec = snapshot.pollingConfig.queueSaverMode
        ? Math.max(1, Math.round(snapshot.pollingConfig.pollIntervalSec))
        : clampPollDelaySec(snapshot.pollingConfig.pollIntervalSec);

      await db
        .update(checkTasks)
        .set({
          stage: 'polling',
          externalTaskId: result.externalTaskId,
          nextPollAt: computeNextPollAtMs(nowMs, delaySec, snapshot.pollingConfig.queueSaverMode),
          costUnits: result.estimatedCredits ?? 0,
          leaseOwner: null,
          leaseExpiresAt: null,
          errorCode: null,
          errorMessage: null,
          updatedAt: nowMs,
        })
        .where(eq(checkTasks.id, task.id));

      // Register immediately after transitioning to 'polling' so finally always flushes its poll outbox
      asyncSubmittedTasks.push({
        id: task.id,
        estimatedSubrequests: estimateTaskSubrequests(account.providerType, probeSelection),
      });

      // Reset circuit errors on successful submit; actual credits charged on poll completion
      await recordProviderSuccess(db, account.id, nowMs, 0);
    } catch (workerErr) {
      // Release lease when safe to re-execute immediately (pre-submit, Workers subrequest limit, or
      // rolled-back sync persist); preserve 45s lease on uncertain post-submit async D1 errors.
      if (!upstreamSubmitAttempted || isSyncPersistPending || isSubrequestLimitError(workerErr)) {
        await releaseTaskLease(db, task.id, leaseOwner, 'pending_submit', nowMs);
      }
      throw workerErr;
    }
  };

  try {
    // Self-hosted batch path (I5): group leased self-hosted tasks by
    // (providerAccountId, checkType, probeSelectionJson) into batches of up to 10 targets
    // so SelfHostedFleetAdapter.submitBatch() issues a single HTTP POST per agent.
    const fallbackLeasedTasks: CheckTaskRow[] = [];
    if (selfHostedTaskIds.length > 0) {
      const groupedSelfHosted = new Map<string, CheckTaskRow[]>();
      for (const taskId of selfHostedTaskIds) {
        const task = await claimTaskLease(
          db,
          batch.id,
          taskId,
          'pending_submit',
          leaseOwner,
          nowMs,
        );
        if (!task) {
          continue;
        }
        const effectiveDeadline = Math.min(task.deadlineAt, batch.deadlineAt);
        if (nowMs >= effectiveDeadline) {
          await db
            .update(checkTasks)
            .set({
              stage: 'timeout',
              errorCode: 'DEADLINE_EXCEEDED',
              errorMessage: 'Batch or task deadline exceeded before submit',
              leaseOwner: null,
              leaseExpiresAt: null,
              updatedAt: nowMs,
            })
            .where(eq(checkTasks.id, task.id));
          continue;
        }
        const groupKey = `${task.providerAccountId}\u0000${task.checkType}\u0000${task.probeSelectionJson}`;
        const list = groupedSelfHosted.get(groupKey) ?? [];
        list.push(task);
        groupedSelfHosted.set(groupKey, list);
      }

      const selfHostedBatches: CheckTaskRow[][] = [];
      for (const tasksInGroup of groupedSelfHosted.values()) {
        for (const slice of chunkArray(tasksInGroup, 10)) {
          selfHostedBatches.push(slice);
        }
      }

      await runWithConcurrency(selfHostedBatches, MAX_ADAPTER_CONCURRENCY, async (taskSlice) => {
        const firstTask = taskSlice[0]!;
        const account = accountsMap.get(firstTask.providerAccountId);
        if (!account) {
          for (const t of taskSlice) {
            await db
              .update(checkTasks)
              .set({
                stage: 'provider_error',
                errorCode: 'PROBE_UNAVAILABLE',
                errorMessage: `Provider account not found: ${t.providerAccountId}`,
                leaseOwner: null,
                leaseExpiresAt: null,
                updatedAt: nowMs,
              })
              .where(eq(checkTasks.id, t.id));
          }
          return;
        }

        const guard = await checkProviderBudgetAndCircuit(db, account.id, nowMs);
        if (!guard.allowed) {
          for (const t of taskSlice) {
            await db
              .update(checkTasks)
              .set({
                stage: 'provider_error',
                errorCode: guardReasonToErrorCode(guard.reason),
                errorMessage: `Provider unavailable (${guard.reason ?? 'paused'})`,
                leaseOwner: null,
                leaseExpiresAt: null,
                updatedAt: nowMs,
              })
              .where(eq(checkTasks.id, t.id));
          }
          return;
        }

        let adapter: ProbeProviderAdapter;
        let capabilities: ProviderCapabilities;
        try {
          adapter = await resolveProviderAdapter(account, db, env, opts, logger);
          capabilities = adapter.getCapabilities();
        } catch (resolveErr) {
          if (isSubrequestLimitError(resolveErr)) {
            for (const t of taskSlice) {
              await releaseTaskLease(db, t.id, leaseOwner, 'pending_submit', nowMs);
            }
            throw resolveErr;
          }
          const fallbackCaps = parseAccountCapabilities(account);
          for (let i = 0; i < taskSlice.length; i += 1) {
            await handleSubmitFailure(db, taskSlice[i]!, account.id, fallbackCaps, resolveErr, nowMs, {
              skipProviderErrorRecord: i > 0,
            });
          }
          return;
        }

        const batchAdapter = adapter as ProbeProviderAdapter & {
          submitBatch?: (
            ctx: { nowMs?: number; logger?: Logger; requestId?: string },
            requests: ReadonlyArray<SubmitCheckRequest>,
          ) => Promise<SubmitCheckResult[]>;
        };
        if (typeof batchAdapter.submitBatch !== 'function') {
          fallbackLeasedTasks.push(...taskSlice);
          return;
        }

        const submitReqs: SubmitCheckRequest[] = taskSlice.map((t) => {
          const probeSelection = parseProbeSelectionSafe(t.probeSelectionJson);
          return {
            idempotencyKey: t.idempotencyKey,
            checkType: t.checkType as CheckType,
            targetHost: t.targetHost,
            targetPort: t.targetPort ?? undefined,
            targetSni: t.targetSni ?? undefined,
            ipVersion: probeSelection.ipVersion,
            probeSelection,
            timeoutMs: DEFAULT_SUBMIT_TIMEOUT_MS,
          };
        });

        const runBatchSubmit = () =>
          batchAdapter.submitBatch!(
            { nowMs, logger, requestId: `${batch.id}:${firstTask.id}` },
            submitReqs,
          );

        let results: SubmitCheckResult[];
        try {
          results = await runBatchSubmit();
        } catch (firstErr) {
          if (isSubrequestLimitError(firstErr)) {
            for (const t of taskSlice) {
              await releaseTaskLease(db, t.id, leaseOwner, 'pending_submit', nowMs);
            }
            throw firstErr;
          }
          const firstCode: ProviderErrorCode = isProviderError(firstErr)
            ? firstErr.code
            : 'PROVIDER_OUTAGE';
          if (firstCode === 'SUBMIT_TIMEOUT_UNCERTAIN' && capabilities.supportsIdempotencyKey) {
            try {
              results = await runBatchSubmit();
            } catch (retryErr) {
              if (isSubrequestLimitError(retryErr)) {
                for (const t of taskSlice) {
                  await releaseTaskLease(db, t.id, leaseOwner, 'pending_submit', nowMs);
                }
                throw retryErr;
              }
              for (let i = 0; i < taskSlice.length; i += 1) {
                await handleSubmitFailure(db, taskSlice[i]!, account.id, capabilities, retryErr, nowMs, {
                  skipProviderErrorRecord: i > 0,
                });
              }
              return;
            }
          } else {
            for (let i = 0; i < taskSlice.length; i += 1) {
              await handleSubmitFailure(db, taskSlice[i]!, account.id, capabilities, firstErr, nowMs, {
                skipProviderErrorRecord: i > 0,
              });
            }
            return;
          }
        }

        let totalCredits = 0;
        let persistedIdx = 0;
        try {
          for (persistedIdx = 0; persistedIdx < taskSlice.length; persistedIdx += 1) {
            const task = taskSlice[persistedIdx]!;
            const res = results[persistedIdx];
            if (!res) {
              await handleSubmitFailure(
                db,
                task,
                account.id,
                capabilities,
                new ProviderError('PROVIDER_OUTAGE', 'Self-hosted batch returned missing result'),
                nowMs,
                { skipProviderErrorRecord: true },
              );
              continue;
            }
            totalCredits += res.estimatedCredits ?? 0;
            await persistObservationsAndUpdateTask(
              db,
              task,
              account.providerType,
              res.immediateObservations ?? [],
              nowMs,
              {
                stage: 'completed',
                externalTaskId: res.externalTaskId ?? null,
                costUnits: res.estimatedCredits ?? 0,
                leaseOwner: null,
                leaseExpiresAt: null,
                errorCode: null,
                errorMessage: null,
                updatedAt: nowMs,
              },
            );
          }
        } catch (persistErr) {
          for (let j = persistedIdx; j < taskSlice.length; j += 1) {
            await releaseTaskLease(db, taskSlice[j]!.id, leaseOwner, 'pending_submit', nowMs);
          }
          throw persistErr;
        }

        await recordProviderSuccess(db, account.id, nowMs, totalCredits);
      });
    }

    if (fallbackLeasedTasks.length > 0) {
      await runWithConcurrency(fallbackLeasedTasks, MAX_ADAPTER_CONCURRENCY, processSingleLeasedTask);
    }

    await runWithConcurrency(singleTaskIds, MAX_ADAPTER_CONCURRENCY, async (taskId) => {
      // Acquire atomic 45s lease right before processing so unstarted tasks are never leased on early stop
      const task = await claimTaskLease(
        db,
        batch.id,
        taskId,
        'pending_submit',
        leaseOwner,
        nowMs,
      );
      if (!task) {
        return;
      }
      await processSingleLeasedTask(task);
    });
  } catch (err) {
    runError = err;
    hasRunError = true;
  } finally {
    try {
      if (asyncSubmittedTasks.length > 0 && !snapshot.pollingConfig.queueSaverMode) {
        const delaySeconds = clampPollDelaySec(snapshot.pollingConfig.pollIntervalSec);
        const pollChunks = chunkTasksBySubrequestBudget(
          asyncSubmittedTasks,
          snapshot.pollingConfig.chunkSize,
        );
        const pollOutboxRows: OutboxEventInsert[] = [];
        for (const chunkTaskIds of pollChunks) {
          const pollPayload: QueuePollChunkPayload = {
            type: 'queue_poll_chunk',
            batchId: batch.id,
            taskIds: chunkTaskIds,
          };
          const keyHash = await sha256Hex(chunkTaskIds.join(','));
          pollOutboxRows.push({
            id: `outbox_${crypto.randomUUID()}`,
            eventType: 'queue_poll_chunk',
            dedupKey: `poll:${batch.id}:0:${keyHash}`,
            payloadJson: JSON.stringify(pollPayload),
            delaySec: delaySeconds,
            status: 'pending',
            attempts: 0,
            createdAt: nowMs,
          });
        }
        await insertAndDispatchOutbox(db, env, pollOutboxRows, nowMs, logger);
      }

      await maybeEnqueueFinalize(db, env, batch.id, nowMs, logger);
    } catch (flushErr) {
      if (!hasRunError) {
        throw flushErr;
      }
      logger.error('Failed to flush submit poll outbox/finalize after sibling task error', {
        batchId: batch.id,
        error: sanitizeErrorMessage(flushErr),
      });
    }
  }

  if (hasRunError) {
    throw runError;
  }
}

async function handleSubmitFailure(
  db: AppDb,
  task: CheckTaskRow,
  providerAccountId: string,
  capabilities: ProviderCapabilities,
  err: unknown,
  nowMs: number,
  opts?: { skipProviderErrorRecord?: boolean },
): Promise<void> {
  const errCode: ProviderErrorCode = isProviderError(err) ? err.code : 'PROVIDER_OUTAGE';
  const errMessage = sanitizeErrorMessage(err);

  if (!opts?.skipProviderErrorRecord) {
    await recordProviderError(db, providerAccountId, errCode, nowMs);
  }

  // Spec 6.5 & Review Focus #2: NEVER retry paid SUBMIT_TIMEOUT_UNCERTAIN without idempotency key
  if (errCode === 'SUBMIT_TIMEOUT_UNCERTAIN') {
    const isPaidNonIdempotent =
      capabilities.billingModel === 'per_probe_credit' && !capabilities.supportsIdempotencyKey;
    await db
      .update(checkTasks)
      .set({
        stage: 'submit_uncertain',
        errorCode: 'SUBMIT_TIMEOUT_UNCERTAIN',
        errorMessage: isPaidNonIdempotent
          ? `${errMessage} (terminal: paid provider without idempotency key)`
          : errMessage,
        leaseOwner: null,
        leaseExpiresAt: null,
        updatedAt: nowMs,
      })
      .where(eq(checkTasks.id, task.id));
    return;
  }

  await db
    .update(checkTasks)
    .set({
      stage: 'provider_error',
      errorCode: errCode,
      errorMessage: errMessage,
      leaseOwner: null,
      leaseExpiresAt: null,
      updatedAt: nowMs,
    })
    .where(eq(checkTasks.id, task.id));
}

export interface PollBatchTaskItem {
  task: CheckTaskRow;
  batch: CheckBatchRow;
  snapshot: BatchSnapshot;
}

export async function pollTaskItems(
  env: Cloudflare.Env,
  items: readonly PollBatchTaskItem[],
  opts?: EngineExecutionOptions,
): Promise<{ polledCount: number; affectedBatchIds: string[] }> {
  if (items.length === 0) {
    return { polledCount: 0, affectedBatchIds: [] };
  }

  const db = createDb(env.DB);
  const logger = opts?.logger ?? defaultLogger;
  const nowMs = opts?.nowMs ?? Date.now();
  const leaseOwner = opts?.leaseOwner ?? `worker_${crypto.randomUUID()}`;

  const activeItems = items.filter((item) => !isTerminalBatchStatus(item.batch.status));
  if (activeItems.length === 0) {
    return { polledCount: 0, affectedBatchIds: [] };
  }

  const accountsMap = await loadProviderAccountsMap(
    db,
    activeItems.map((i) => i.task.providerAccountId),
  );

  // Track tasks that still need queue re-enqueue per batch (only for !queueSaverMode)
  const reenqueueByBatch = new Map<
    string,
    {
      chunkSize: number;
      maxDelaySec: number;
      tasks: Array<ChunkableTask & { nextPollCount: number }>;
    }
  >();
  const affectedBatchSet = new Set<string>();
  let polledCount = 0;
  let runError: unknown = null;
  let hasRunError = false;

  try {
    await runWithConcurrency(activeItems, MAX_ADAPTER_CONCURRENCY, async ({ task: itemTask, batch, snapshot }) => {
      // Acquire atomic 45s lease right before polling so unstarted tasks are never leased on early stop
      const task = await claimTaskLease(
        db,
        batch.id,
        itemTask.id,
        'polling',
        leaseOwner,
        nowMs,
      );
      if (!task) {
        return;
      }

      polledCount++;
      affectedBatchSet.add(batch.id);

      try {
        const effectiveDeadline = Math.min(task.deadlineAt, batch.deadlineAt);

        if (nowMs >= effectiveDeadline) {
          await db
            .update(checkTasks)
            .set({
              stage: 'timeout',
              nextPollAt: null,
              errorCode: 'DEADLINE_EXCEEDED',
              errorMessage: 'Polling deadline exceeded',
              leaseOwner: null,
              leaseExpiresAt: null,
              updatedAt: nowMs,
            })
            .where(eq(checkTasks.id, task.id));
          return;
        }

        if (!task.externalTaskId) {
          await db
            .update(checkTasks)
            .set({
              stage: 'provider_error',
              nextPollAt: null,
              errorCode: 'PROVIDER_OUTAGE',
              errorMessage: 'Missing externalTaskId for polling task',
              leaseOwner: null,
              leaseExpiresAt: null,
              updatedAt: nowMs,
            })
            .where(eq(checkTasks.id, task.id));
          return;
        }

        const account = accountsMap.get(task.providerAccountId);
        if (!account) {
          await db
            .update(checkTasks)
            .set({
              stage: 'provider_error',
              nextPollAt: null,
              errorCode: 'PROBE_UNAVAILABLE',
              errorMessage: `Provider account not found: ${task.providerAccountId}`,
              leaseOwner: null,
              leaseExpiresAt: null,
              updatedAt: nowMs,
            })
            .where(eq(checkTasks.id, task.id));
          return;
        }

        const probeSelection = parseProbeSelectionSafe(task.probeSelectionJson);
        const nextPollCount = task.pollCount + 1;

        let adapter: ProbeProviderAdapter;
        try {
          adapter = await resolveProviderAdapter(account, db, env, opts, logger);
        } catch (resolveErr) {
          if (isSubrequestLimitError(resolveErr)) {
            throw resolveErr;
          }
          const errCode: ProviderErrorCode = isProviderError(resolveErr)
            ? resolveErr.code
            : 'PROVIDER_OUTAGE';
          const errMsg = sanitizeErrorMessage(resolveErr);
          await recordProviderError(db, account.id, errCode, nowMs);
          await db
            .update(checkTasks)
            .set({
              stage: 'provider_error',
              pollCount: nextPollCount,
              nextPollAt: null,
              errorCode: errCode,
              errorMessage: errMsg,
              leaseOwner: null,
              leaseExpiresAt: null,
              updatedAt: nowMs,
            })
            .where(eq(checkTasks.id, task.id));
          return;
        }

        let pollRes: PollCheckResult;
        try {
          pollRes = await adapter.pollResult(
            { nowMs, logger, requestId: task.id },
            task.externalTaskId,
          );
        } catch (err) {
          if (isSubrequestLimitError(err)) {
            throw err;
          }

          const errCode: ProviderErrorCode = isProviderError(err) ? err.code : 'PROVIDER_OUTAGE';
          const errMsg = sanitizeErrorMessage(err);
          await recordProviderError(db, account.id, errCode, nowMs);

          if (
            errCode === 'PROVIDER_QUOTA_EXHAUSTED' ||
            errCode === 'PROBE_UNAVAILABLE' ||
            nextPollCount >= snapshot.pollingConfig.maxPollAttempts ||
            nowMs >= effectiveDeadline
          ) {
            await db
              .update(checkTasks)
              .set({
                stage: 'provider_error',
                pollCount: nextPollCount,
                nextPollAt: null,
                errorCode: errCode,
                errorMessage: errMsg,
                leaseOwner: null,
                leaseExpiresAt: null,
                updatedAt: nowMs,
              })
              .where(eq(checkTasks.id, task.id));
            return;
          }

          const retrySec =
            isProviderError(err) && typeof err.retryAfterSec === 'number'
              ? err.retryAfterSec
              : snapshot.pollingConfig.pollIntervalSec;
          const delaySec = snapshot.pollingConfig.queueSaverMode
            ? Math.max(1, Math.round(retrySec))
            : clampPollDelaySec(retrySec);

          await db
            .update(checkTasks)
            .set({
              pollCount: nextPollCount,
              nextPollAt: computeNextPollAtMs(nowMs, delaySec, snapshot.pollingConfig.queueSaverMode),
              leaseOwner: null,
              leaseExpiresAt: null,
              updatedAt: nowMs,
            })
            .where(eq(checkTasks.id, task.id));

          if (!snapshot.pollingConfig.queueSaverMode) {
            const entry = reenqueueByBatch.get(batch.id) ?? {
              chunkSize: snapshot.pollingConfig.chunkSize,
              maxDelaySec: delaySec,
              tasks: [],
            };
            entry.maxDelaySec = Math.max(entry.maxDelaySec, delaySec);
            entry.tasks.push({
              id: task.id,
              estimatedSubrequests: estimateTaskSubrequests(account.providerType, probeSelection),
              nextPollCount,
            });
            reenqueueByBatch.set(batch.id, entry);
          }
          return;
        }

        if (pollRes.status === 'completed' || pollRes.status === 'partial') {
          const credits = pollRes.actualCredits ?? task.costUnits ?? 0;
          await persistObservationsAndUpdateTask(
            db,
            task,
            account.providerType,
            pollRes.observations,
            nowMs,
            {
              stage: 'completed',
              pollCount: nextPollCount,
              nextPollAt: null,
              costUnits: credits,
              leaseOwner: null,
              leaseExpiresAt: null,
              errorCode: null,
              errorMessage: null,
              updatedAt: nowMs,
            },
          );
          await recordProviderSuccess(db, account.id, nowMs, credits);
          return;
        }

        if (pollRes.status === 'expired') {
          await persistObservationsAndUpdateTask(
            db,
            task,
            account.providerType,
            pollRes.observations,
            nowMs,
            {
              stage: 'timeout',
              pollCount: nextPollCount,
              nextPollAt: null,
              errorCode: 'TASK_EXPIRED',
              errorMessage: 'Upstream provider task expired before completion',
              leaseOwner: null,
              leaseExpiresAt: null,
              updatedAt: nowMs,
            },
          );
          return;
        }

        if (pollRes.status === 'failed') {
          await persistObservationsAndUpdateTask(
            db,
            task,
            account.providerType,
            pollRes.observations,
            nowMs,
            {
              stage: 'provider_error',
              pollCount: nextPollCount,
              nextPollAt: null,
              errorCode: 'PROVIDER_OUTAGE',
              errorMessage: 'Upstream provider task reported failed status',
              leaseOwner: null,
              leaseExpiresAt: null,
              updatedAt: nowMs,
            },
          );
          return;
        }

        // Still in_progress
        if (
          nextPollCount >= snapshot.pollingConfig.maxPollAttempts ||
          nowMs >= effectiveDeadline
        ) {
          await persistObservationsAndUpdateTask(
            db,
            task,
            account.providerType,
            pollRes.observations,
            nowMs,
            {
              stage: 'timeout',
              pollCount: nextPollCount,
              nextPollAt: null,
              errorCode: 'MAX_POLL_ATTEMPTS',
              errorMessage: 'Reached max poll attempts before task completion',
              leaseOwner: null,
              leaseExpiresAt: null,
              updatedAt: nowMs,
            },
          );
          return;
        }

        const rawIntervalSec = pollRes.retryAfterSec ?? snapshot.pollingConfig.pollIntervalSec;
        const delaySec = snapshot.pollingConfig.queueSaverMode
          ? Math.max(1, Math.round(rawIntervalSec))
          : clampPollDelaySec(rawIntervalSec);

        await db
          .update(checkTasks)
          .set({
            pollCount: nextPollCount,
            nextPollAt: computeNextPollAtMs(nowMs, delaySec, snapshot.pollingConfig.queueSaverMode),
            leaseOwner: null,
            leaseExpiresAt: null,
            updatedAt: nowMs,
          })
          .where(eq(checkTasks.id, task.id));

        if (!snapshot.pollingConfig.queueSaverMode) {
          const entry = reenqueueByBatch.get(batch.id) ?? {
            chunkSize: snapshot.pollingConfig.chunkSize,
            maxDelaySec: delaySec,
            tasks: [],
          };
          entry.maxDelaySec = Math.max(entry.maxDelaySec, delaySec);
          entry.tasks.push({
            id: task.id,
            estimatedSubrequests: estimateTaskSubrequests(account.providerType, probeSelection),
            nextPollCount,
          });
          reenqueueByBatch.set(batch.id, entry);
        }
      } catch (workerErr) {
        // Polling is read-only/idempotent upstream -> always release lease if task is still in 'polling'
        await releaseTaskLease(db, task.id, leaseOwner, 'polling', nowMs);
        throw workerErr;
      }
    });
  } catch (err) {
    runError = err;
    hasRunError = true;
  } finally {
    try {
      // Schedule next queue_poll_chunk for non-queue-saver batches via transactional outbox
      for (const [batchId, entry] of reenqueueByBatch.entries()) {
        const delaySeconds = clampPollDelaySec(entry.maxDelaySec);
        const pollCountByTaskId = new Map(entry.tasks.map((t) => [t.id, t.nextPollCount]));
        const pollChunks = chunkTasksBySubrequestBudget(entry.tasks, entry.chunkSize);
        const pollOutboxRows: OutboxEventInsert[] = [];
        for (const chunkTaskIds of pollChunks) {
          const payload: QueuePollChunkPayload = {
            type: 'queue_poll_chunk',
            batchId,
            taskIds: chunkTaskIds,
          };
          const roundSig = chunkTaskIds
            .map((id) => `${id}:${pollCountByTaskId.get(id) ?? 0}`)
            .join(',');
          const keyHash = await sha256Hex(roundSig);
          pollOutboxRows.push({
            id: `out_${crypto.randomUUID()}`,
            eventType: 'queue_poll_chunk',
            dedupKey: `poll:${batchId}:${keyHash}`,
            payloadJson: JSON.stringify(payload),
            delaySec: delaySeconds,
            status: 'pending',
            attempts: 0,
            createdAt: nowMs,
          });
        }
        await insertAndDispatchOutbox(db, env, pollOutboxRows, nowMs, logger);
      }

      // Trigger finalize for any affected batch whose current phase tasks are all terminal
      for (const batchId of affectedBatchSet) {
        await maybeEnqueueFinalize(db, env, batchId, nowMs, logger);
      }
    } catch (flushErr) {
      if (!hasRunError) {
        throw flushErr;
      }
      logger.error('Failed to flush poll re-enqueue outbox/finalize after sibling task error', {
        error: sanitizeErrorMessage(flushErr),
      });
    }
  }

  if (hasRunError) {
    throw runError;
  }

  return {
    polledCount,
    affectedBatchIds: [...affectedBatchSet],
  };
}

export async function handlePollChunk(
  env: Cloudflare.Env,
  payload: QueuePollChunkPayload,
  opts?: EngineExecutionOptions,
): Promise<void> {
  const db = createDb(env.DB);
  const logger = opts?.logger ?? defaultLogger;
  const nowMs = opts?.nowMs ?? Date.now();

  const batch = await db
    .select()
    .from(checkBatches)
    .where(eq(checkBatches.id, payload.batchId))
    .get();
  if (!batch || isTerminalBatchStatus(batch.status)) {
    return;
  }

  const snapshot = parseBatchSnapshot(batch.snapshotJson);
  const uniqueTaskIds = [...new Set(payload.taskIds)];
  if (uniqueTaskIds.length === 0) {
    await maybeEnqueueFinalize(db, env, batch.id, nowMs, logger);
    return;
  }

  const rows: CheckTaskRow[] = [];
  for (const chunk of chunkArray(uniqueTaskIds, D1_IN_CHUNK_SIZE)) {
    const found = await db
      .select()
      .from(checkTasks)
      .where(and(eq(checkTasks.batchId, batch.id), inArray(checkTasks.id, chunk)))
      .all();
    rows.push(...found);
  }

  // Only poll tasks whose nextPollAt is due (within tolerance) so duplicate redeliveries do not double-poll
  const items: PollBatchTaskItem[] = rows
    .filter(
      (task) =>
        task.stage === 'polling' &&
        (task.nextPollAt === null || task.nextPollAt <= nowMs + POLL_DUE_TOLERANCE_MS),
    )
    .map((task) => ({ task, batch, snapshot }));

  if (items.length === 0) {
    await maybeEnqueueFinalize(db, env, batch.id, nowMs, logger);
    return;
  }

  const pollRes = await pollTaskItems(env, items, opts);
  if (pollRes.polledCount === 0) {
    await maybeEnqueueFinalize(db, env, batch.id, nowMs, logger);
  }
}

function isDomesticProbeGroup(group: ProbeGroup): boolean {
  return group === 'cn_ct' || group === 'cn_cu' || group === 'cn_cm';
}

function observationMatchesNode(
  obs: typeof probeObservations.$inferSelect,
  node: BatchNodeSnapshot,
): boolean {
  if (obs.checkType === 'tcping') {
    return obs.targetKey === node.endpointKey;
  }
  if (obs.checkType === 'icmp_ping') {
    return obs.targetKey === node.host.toLowerCase();
  }
  if (obs.checkType === 'dns' || obs.checkType === 'tls_sni') {
    return obs.targetKey === `${node.endpointKey}|${(node.sni ?? '').toLowerCase()}`;
  }
  return false;
}

function taskMatchesNode(task: CheckTaskRow, node: BatchNodeSnapshot): boolean {
  if (task.phase === 'control') {
    return false;
  }
  if (task.checkType === 'tcping') {
    return task.targetKey === node.endpointKey;
  }
  if (task.checkType === 'icmp_ping') {
    return task.targetKey === node.host.toLowerCase();
  }
  if (task.checkType === 'dns' || task.checkType === 'tls_sni') {
    return task.targetKey === `${node.endpointKey}|${(node.sni ?? '').toLowerCase()}`;
  }
  return false;
}

async function buildControlTasksForFailedGroups(
  db: AppDb,
  batch: CheckBatchRow,
  snapshot: BatchSnapshot,
  failedPairs: ReadonlyArray<{ providerAccountId: string; probeGroup: ProbeGroup }>,
  existingControlKeys: ReadonlySet<string>,
  nowMs: number,
): Promise<{ tasks: CheckTaskInsert[]; chunkables: ChunkableTask[] }> {
  const uniquePairs = new Map<string, { providerAccountId: string; probeGroup: ProbeGroup }>();
  for (const pair of failedPairs) {
    const key = `${pair.providerAccountId}:${pair.probeGroup}`;
    if (!existingControlKeys.has(key) && !uniquePairs.has(key)) {
      uniquePairs.set(key, pair);
    }
  }

  if (uniquePairs.size === 0) {
    return { tasks: [], chunkables: [] };
  }

  const providerIds = [...new Set([...uniquePairs.values()].map((p) => p.providerAccountId))];
  const accountsMap = await loadProviderAccountsMap(db, providerIds);
  const allowedProviderIds = new Set<string>();
  for (const pid of providerIds) {
    const guard = await checkProviderBudgetAndCircuit(db, pid, nowMs);
    if (guard.allowed) {
      allowedProviderIds.add(pid);
    }
  }

  // For bt_probe accounts with explicit account-level selectedNodeIds, resolve 1 matching
  // selected node ID per failed probeGroup from probe_catalog_cache so control checks do
  // not re-run the entire selectedNodeIds list once per ISP (burning 3x-6x credits).
  const btSelectedIdsByAccount = new Map<string, string[]>();
  for (const pid of allowedProviderIds) {
    const account = accountsMap.get(pid);
    if (!account || account.providerType !== 'bt_probe') {
      continue;
    }
    try {
      const parsedCfg = JSON.parse(account.configJson);
      if (isPlainObject(parsedCfg)) {
        const ids = extractBtProbeDefaultNodeIds(parsedCfg);
        if (ids.length > 0) {
          btSelectedIdsByAccount.set(pid, ids);
        }
      }
    } catch {
      // Ignore malformed configJson; adapter resolution handles it cleanly.
    }
  }

  const btControlNodeByAccountGroup = new Map<string, string>();
  if (btSelectedIdsByAccount.size > 0) {
    const btIds = [...btSelectedIdsByAccount.keys()];
    const catalogByAccount = new Map<string, Map<string, ProbeGroup>>();
    for (const chunk of chunkArray(btIds, D1_IN_CHUNK_SIZE)) {
      const rows = await db
        .select({
          providerAccountId: probeCatalogCache.providerAccountId,
          probeCode: probeCatalogCache.probeCode,
          probeGroup: probeCatalogCache.probeGroup,
          online: probeCatalogCache.online,
        })
        .from(probeCatalogCache)
        .where(inArray(probeCatalogCache.providerAccountId, chunk))
        .all();
      for (const row of rows) {
        if (row.online === 0) continue;
        const parsedGroup = ProbeGroupSchema.safeParse(row.probeGroup);
        if (!parsedGroup.success) continue;
        const code = row.probeCode.trim().toLowerCase().startsWith('bt:')
          ? row.probeCode.trim().slice(3).trim()
          : row.probeCode.trim();
        if (!code) continue;
        let accMap = catalogByAccount.get(row.providerAccountId);
        if (!accMap) {
          accMap = new Map();
          catalogByAccount.set(row.providerAccountId, accMap);
        }
        accMap.set(code, parsedGroup.data);
      }
    }

    for (const [accId, selectedIds] of btSelectedIdsByAccount.entries()) {
      const accMap = catalogByAccount.get(accId);
      if (!accMap) continue;
      for (const nodeId of selectedIds) {
        const grp = accMap.get(nodeId);
        if (!grp) continue;
        const key = `${accId}:${grp}`;
        if (!btControlNodeByAccountGroup.has(key)) {
          btControlNodeByAccountGroup.set(key, nodeId);
        }
      }
    }
  }

  const tasks: CheckTaskInsert[] = [];
  const chunkables: ChunkableTask[] = [];
  const unmatchedBtByZone = new Map<
    string,
    { providerAccountId: string; zone: 'domestic' | 'overseas'; groups: ProbeGroup[] }
  >();

  for (const { providerAccountId, probeGroup } of uniquePairs.values()) {
    if (!allowedProviderIds.has(providerAccountId)) {
      continue;
    }
    const account = accountsMap.get(providerAccountId);
    if (!account) {
      continue;
    }

    const zone: 'domestic' | 'overseas' = isDomesticProbeGroup(probeGroup)
      ? 'domestic'
      : 'overseas';
    const hasBtSelected = btSelectedIdsByAccount.has(providerAccountId);
    const matchedBtNodeId = hasBtSelected
      ? btControlNodeByAccountGroup.get(`${providerAccountId}:${probeGroup}`)
      : undefined;

    if (hasBtSelected && !matchedBtNodeId) {
      const zoneKey = `${providerAccountId}:${zone}`;
      let entry = unmatchedBtByZone.get(zoneKey);
      if (!entry) {
        entry = { providerAccountId, zone, groups: [] };
        unmatchedBtByZone.set(zoneKey, entry);
      }
      if (!entry.groups.includes(probeGroup)) {
        entry.groups.push(probeGroup);
      }
      continue;
    }

    const targetList = snapshot.controlTargets[zone];
    const target =
      targetList[0] ??
      (zone === 'domestic'
        ? DEFAULT_CONTROL_TARGETS.domestic[0]!
        : DEFAULT_CONTROL_TARGETS.overseas[0]!);

    const targetKey = `control:${zone}:${probeGroup}:${target.host.toLowerCase()}:${target.port}`;
    const probeSelection: ProbeSelection = matchedBtNodeId
      ? {
          groups: [probeGroup],
          probeCodes: [matchedBtNodeId],
          limitPerGroup: 1,
        }
      : {
          groups: [probeGroup],
          limitPerGroup: 1,
        };
    const idempotencyKey = await sha256Hex(
      `${batch.id}|${providerAccountId}|${targetKey}|tcping|control`,
    );
    const taskId = `task_${crypto.randomUUID()}`;

    tasks.push({
      id: taskId,
      batchId: batch.id,
      providerAccountId,
      targetKey,
      checkType: 'tcping',
      phase: 'control',
      targetHost: target.host,
      targetPort: target.port,
      targetSni: null,
      probeSelectionJson: JSON.stringify(probeSelection),
      idempotencyKey,
      stage: 'pending_submit',
      deadlineAt: batch.deadlineAt,
      updatedAt: nowMs,
    });
    chunkables.push({
      id: taskId,
      estimatedSubrequests: estimateTaskSubrequests(account.providerType, probeSelection),
    });
  }

  for (const { providerAccountId, zone, groups } of unmatchedBtByZone.values()) {
    const account = accountsMap.get(providerAccountId);
    if (!account) {
      continue;
    }
    const targetList = snapshot.controlTargets[zone];
    const target =
      targetList[0] ??
      (zone === 'domestic'
        ? DEFAULT_CONTROL_TARGETS.domestic[0]!
        : DEFAULT_CONTROL_TARGETS.overseas[0]!);
    const targetKey = `control:${zone}:${groups.join('+')}:${target.host.toLowerCase()}:${target.port}`;
    const probeSelection: ProbeSelection = {
      groups,
      limitPerGroup: 1,
    };
    const idempotencyKey = await sha256Hex(
      `${batch.id}|${providerAccountId}|${targetKey}|tcping|control`,
    );
    const taskId = `task_${crypto.randomUUID()}`;

    tasks.push({
      id: taskId,
      batchId: batch.id,
      providerAccountId,
      targetKey,
      checkType: 'tcping',
      phase: 'control',
      targetHost: target.host,
      targetPort: target.port,
      targetSni: null,
      probeSelectionJson: JSON.stringify(probeSelection),
      idempotencyKey,
      stage: 'pending_submit',
      deadlineAt: batch.deadlineAt,
      updatedAt: nowMs,
    });
    chunkables.push({
      id: taskId,
      estimatedSubrequests: estimateTaskSubrequests(account.providerType, probeSelection),
    });
  }

  return { tasks, chunkables };
}

async function commitFanoutStage(
  db: AppDb,
  env: Cloudflare.Env,
  batch: CheckBatchRow,
  expectedCurrentStage: string,
  nextStage: 'review' | 'control',
  fanoutTasks: readonly CheckTaskInsert[],
  fanoutChunkables: readonly ChunkableTask[],
  chunkSize: number,
  nowMs: number,
  logger: Logger,
): Promise<boolean> {
  const transitioned = await db
    .update(checkBatches)
    .set({
      currentStage: nextStage,
      status: 'running',
      totalTasks: sql`${checkBatches.totalTasks} + ${fanoutTasks.length}`,
    })
    .where(
      and(
        eq(checkBatches.id, batch.id),
        eq(checkBatches.currentStage, expectedCurrentStage),
        inArray(checkBatches.status, ['queued', 'running']),
      ),
    )
    .returning({ id: checkBatches.id })
    .get();

  if (!transitioned) {
    return false;
  }

  const taskStmts = chunkArray(fanoutTasks, D1_TASK_INSERT_CHUNK_SIZE).map((chunk) =>
    db.insert(checkTasks).values(chunk).onConflictDoNothing(),
  );
  const submitChunks = chunkTasksBySubrequestBudget(fanoutChunkables, chunkSize);
  const outboxRows: OutboxEventInsert[] = submitChunks.map((taskIds, idx) => ({
    id: `out_${crypto.randomUUID()}`,
    eventType: 'queue_submit_chunk',
    dedupKey: `submit:${batch.id}:${nextStage}:${idx}`,
    payloadJson: JSON.stringify({
      type: 'queue_submit_chunk',
      batchId: batch.id,
      taskIds,
    } satisfies QueueSubmitChunkPayload),
    delaySec: 0,
    status: 'pending',
    attempts: 0,
    createdAt: nowMs,
  }));
  const outboxStmts = chunkArray(outboxRows, D1_OUTBOX_INSERT_CHUNK_SIZE).map((chunk) =>
    db.insert(outboxEvents).values(chunk).onConflictDoNothing().returning(),
  );

  const insertedOutbox: Array<typeof outboxEvents.$inferSelect> = [];
  try {
    const allStmts = [...taskStmts, ...outboxStmts];
    const [firstStmt, ...restStmts] = allStmts;
    if (firstStmt) {
      const batchResults = await db.batch([firstStmt, ...restStmts]);
      for (let i = taskStmts.length; i < batchResults.length; i++) {
        const resRows = batchResults[i];
        if (Array.isArray(resRows)) {
          insertedOutbox.push(...(resRows as Array<typeof outboxEvents.$inferSelect>));
        }
      }
    }
  } catch (err) {
    // Atomic db.batch() rolled back check_tasks & outbox_events -> revert check_batches stage & count
    try {
      await db
        .update(checkBatches)
        .set({
          currentStage: expectedCurrentStage,
          status: batch.status,
          totalTasks: sql`MAX(0, ${checkBatches.totalTasks} - ${fanoutTasks.length})`,
        })
        .where(
          and(
            eq(checkBatches.id, batch.id),
            eq(checkBatches.currentStage, nextStage),
            inArray(checkBatches.status, ['queued', 'running']),
          ),
        );
    } catch (revertErr) {
      logger.error('Failed to revert check_batches stage after fan-out batch failure', {
        batchId: batch.id,
        expectedCurrentStage,
        nextStage,
        error: sanitizeErrorMessage(revertErr),
      });
    }
    throw err;
  }

  if (insertedOutbox.length > 0) {
    await dispatchOutboxRows(db, env, insertedOutbox, nowMs, logger);
  }
  return false;
}

export interface FinalizeInternalOptions {
  forceFinalize?: boolean;
}

export async function handleFinalizeBatch(
  env: Cloudflare.Env,
  payload: QueueFinalizeBatchPayload,
  opts?: EngineExecutionOptions,
  internalOpts?: FinalizeInternalOptions,
): Promise<boolean> {
  const db = createDb(env.DB);
  const logger = opts?.logger ?? defaultLogger;
  const nowMs = opts?.nowMs ?? Date.now();
  const forceFinalize = internalOpts?.forceFinalize === true;

  const batch = await db
    .select()
    .from(checkBatches)
    .where(eq(checkBatches.id, payload.batchId))
    .get();
  if (!batch || isTerminalBatchStatus(batch.status)) {
    return false;
  }

  const allTasks = await db
    .select()
    .from(checkTasks)
    .where(eq(checkTasks.batchId, batch.id))
    .all();

  if (!forceFinalize) {
    const hasPending = allTasks.some((t) => !TERMINAL_TASK_STAGES.has(t.stage));
    if (hasPending) {
      return false;
    }
  }

  const snapshot = parseBatchSnapshot(batch.snapshotJson);
  const allObs = await db
    .select()
    .from(probeObservations)
    .where(eq(probeObservations.batchId, batch.id))
    .all();

  const controlTasks = allTasks.filter((t) => t.phase === 'control');
  const controlTaskIds = new Set(controlTasks.map((t) => t.id));
  const controlObs = allObs.filter((o) => controlTaskIds.has(o.taskId));
  const nodeObs = allObs.filter((o) => !controlTaskIds.has(o.taskId));

  // Track (providerAccountId:probeGroup) pairs that already have control tasks
  const existingControlKeys = new Set<string>();
  for (const ct of controlTasks) {
    const sel = parseProbeSelectionSafe(ct.probeSelectionJson);
    for (const g of sel.groups ?? []) {
      existingControlKeys.add(`${ct.providerAccountId}:${g}`);
    }
  }
  for (const co of controlObs) {
    existingControlKeys.add(`${co.providerAccountId}:${co.probeGroup}`);
  }

  // Two-stage quota_saver fan-out & failure-only control fan-out (skip when force-finalizing past deadline)
  if (!forceFinalize && nowMs < batch.deadlineAt) {
    // Only TCPing failures trigger review/control fan-out (icmp_ping/dns/tls_sni are diagnostic-only)
    const failedPairs: Array<{ providerAccountId: string; probeGroup: ProbeGroup }> = [];
    for (const obs of nodeObs) {
      if (obs.checkType === 'tcping' && obs.success === 0) {
        const parsedGroup = ProbeGroupSchema.safeParse(obs.probeGroup);
        if (parsedGroup.success) {
          failedPairs.push({
            providerAccountId: obs.providerAccountId,
            probeGroup: parsedGroup.data,
          });
        }
      }
    }

    if (batch.currentStage === 'primary' && snapshot.checkStrategy === 'quota_saver') {
      const primaryTasks = allTasks.filter((t) => t.phase === 'primary');
      const failedNodes: BatchNodeSnapshot[] = [];

      for (const node of snapshot.nodes) {
        if (node.probeCapability !== 'tcp_supported') {
          continue;
        }
        const tcpObsForNode = nodeObs.filter(
          (o) => o.checkType === 'tcping' && observationMatchesNode(o, node),
        );
        const tcpTasksForNode = primaryTasks.filter(
          (t) => t.checkType === 'tcping' && taskMatchesNode(t, node),
        );
        const anyObsFailed = tcpObsForNode.some((o) => o.success === 0);
        const anyTaskFailed = tcpTasksForNode.some(
          (t) =>
            t.stage === 'timeout' ||
            t.stage === 'provider_error' ||
            t.stage === 'submit_uncertain',
        );
        if (anyObsFailed || anyTaskFailed) {
          failedNodes.push(node);
        }
      }

      if (failedNodes.length > 0) {
        const reviewTasks: CheckTaskInsert[] = [];
        const reviewChunkables: ChunkableTask[] = [];

        const reviewEntries = snapshot.stagesConfig.review;
        if (reviewEntries.length > 0) {
          const mergedReviewTemplates = mergeAndFilterStageEntries(
            reviewEntries,
            snapshot.enabledCheckTypes,
          );
          const reviewProviderIds = [
            ...new Set(mergedReviewTemplates.map((t) => t.providerAccountId)),
          ];
          const accountsMap = await loadProviderAccountsMap(db, reviewProviderIds);
          const allowedReviewProviders = new Set<string>();
          for (const pid of reviewProviderIds) {
            const guard = await checkProviderBudgetAndCircuit(db, pid, nowMs);
            if (guard.allowed) {
              allowedReviewProviders.add(pid);
            }
          }

          const dedupSet = new Set<string>();
          for (const tpl of mergedReviewTemplates) {
            if (!allowedReviewProviders.has(tpl.providerAccountId)) {
              continue;
            }
            const account = accountsMap.get(tpl.providerAccountId);
            if (!account) {
              continue;
            }
            for (const node of failedNodes) {
              const spec = buildTargetSpec(node, tpl.checkType);
              const dedupKey = `${tpl.providerAccountId}|${spec.targetKey}|${tpl.checkType}|review|${tpl.canonicalSelection}`;
              if (dedupSet.has(dedupKey)) {
                continue;
              }
              dedupSet.add(dedupKey);
              const idempotencyKey = await sha256Hex(`${batch.id}|${dedupKey}`);
              const taskId = `task_${crypto.randomUUID()}`;
              reviewTasks.push({
                id: taskId,
                batchId: batch.id,
                providerAccountId: tpl.providerAccountId,
                targetKey: spec.targetKey,
                checkType: tpl.checkType,
                phase: 'review',
                targetHost: spec.targetHost,
                targetPort: spec.targetPort,
                targetSni: spec.targetSni,
                probeSelectionJson: JSON.stringify(tpl.probeSelection),
                idempotencyKey,
                stage: 'pending_submit',
                deadlineAt: batch.deadlineAt,
                updatedAt: nowMs,
              });
              reviewChunkables.push({
                id: taskId,
                estimatedSubrequests: estimateTaskSubrequests(
                  account.providerType,
                  tpl.probeSelection,
                ),
              });
            }
          }
        }

        const controlGen = snapshot.stagesConfig.enableControlCheckOnFailure
          ? await buildControlTasksForFailedGroups(
              db,
              batch,
              snapshot,
              failedPairs,
              existingControlKeys,
              nowMs,
            )
          : { tasks: [], chunkables: [] };

        const fanoutTasks = [...reviewTasks, ...controlGen.tasks];
        const fanoutChunkables = [...reviewChunkables, ...controlGen.chunkables];

        if (fanoutTasks.length > 0) {
          const nextStage = reviewTasks.length > 0 ? 'review' : 'control';
          return await commitFanoutStage(
            db,
            env,
            batch,
            'primary',
            nextStage,
            fanoutTasks,
            fanoutChunkables,
            snapshot.pollingConfig.chunkSize,
            nowMs,
            logger,
          );
        }
      }
    } else if (
      (batch.currentStage === 'review' ||
        (batch.currentStage === 'primary' && snapshot.checkStrategy === 'full')) &&
      snapshot.stagesConfig.enableControlCheckOnFailure &&
      failedPairs.length > 0
    ) {
      const controlGen = await buildControlTasksForFailedGroups(
        db,
        batch,
        snapshot,
        failedPairs,
        existingControlKeys,
        nowMs,
      );

      if (controlGen.tasks.length > 0) {
        return await commitFanoutStage(
          db,
          env,
          batch,
          batch.currentStage,
          'control',
          controlGen.tasks,
          controlGen.chunkables,
          snapshot.pollingConfig.chunkSize,
          nowMs,
          logger,
        );
      }
    }
  }

  // Atomically claim terminal finalization; forceFinalize past deadlineAt may reclaim stale finalizing rows
  const canReclaimFinalizing = forceFinalize && nowMs >= batch.deadlineAt;
  const stageGuard = canReclaimFinalizing
    ? ne(checkBatches.currentStage, 'done')
    : and(ne(checkBatches.currentStage, 'finalizing'), ne(checkBatches.currentStage, 'done'));

  const claimedFinalize = await db
    .update(checkBatches)
    .set({ currentStage: 'finalizing' })
    .where(
      and(
        eq(checkBatches.id, batch.id),
        stageGuard,
        inArray(checkBatches.status, ['queued', 'running']),
      ),
    )
    .returning({ id: checkBatches.id })
    .get();

  if (!claimedFinalize) {
    return false;
  }

  try {
    // Compute controlHealthByGroup from phase = 'control' observations
    const controlObsByKey = new Map<string, Array<typeof probeObservations.$inferSelect>>();
    for (const obs of controlObs) {
      const key = `${obs.providerAccountId}:${obs.probeGroup}`;
      const list = controlObsByKey.get(key) ?? [];
      list.push(obs);
      controlObsByKey.set(key, list);
    }

    const controlHealthRecord: Record<string, boolean> = {};
    for (const [key, list] of controlObsByKey.entries()) {
      controlHealthRecord[key] = list.some((o) => o.success === 1 && o.errorClass !== 'probe_error');
    }
    for (const ct of controlTasks) {
      if (ct.errorCode === 'PROBE_UNAVAILABLE') {
        const sel = parseProbeSelectionSafe(ct.probeSelectionJson);
        for (const g of sel.groups ?? []) {
          const key = `${ct.providerAccountId}:${g}`;
          if (!Object.prototype.hasOwnProperty.call(controlHealthRecord, key)) {
            controlHealthRecord[key] = false;
          }
        }
      }
    }
    const controlHealthByGroup: ControlHealthMap = controlHealthRecord;

    // Idempotency: load already-persisted summaries for this batch so retries never insert duplicates
    const existingSummaries = await db
      .select({ nodeId: nodeBatchSummaries.nodeId })
      .from(nodeBatchSummaries)
      .where(eq(nodeBatchSummaries.batchId, batch.id))
      .all();
    const existingSummaryNodeIds = new Set(existingSummaries.map((r) => r.nodeId));

    const shouldMutateHysteresis = batch.mutateHysteresis === 1 && batch.planId !== null;
    const existingPlanStatesMap = new Map<string, typeof nodePlanStates.$inferSelect>();

    if (shouldMutateHysteresis && batch.planId && snapshot.nodes.length > 0) {
      const nodeIds = snapshot.nodes.map((n) => n.id);
      for (const chunk of chunkArray(nodeIds, D1_IN_CHUNK_SIZE)) {
        const rows = await db
          .select()
          .from(nodePlanStates)
          .where(and(eq(nodePlanStates.planId, batch.planId), inArray(nodePlanStates.nodeId, chunk)))
          .all();
        for (const row of rows) {
          existingPlanStatesMap.set(row.nodeId, row);
        }
      }
    }

    const summaryRows: Array<typeof nodeBatchSummaries.$inferInsert> = [];
    const planStateUpserts: Array<typeof nodePlanStates.$inferInsert> = [];

    for (const node of snapshot.nodes) {
      const alreadySummarized = existingSummaryNodeIds.has(node.id);
      const prevRow = shouldMutateHysteresis ? existingPlanStatesMap.get(node.id) : undefined;
      const alreadyMutatedPlanState = Boolean(
        shouldMutateHysteresis && prevRow && prevRow.lastBatchId === batch.id,
      );

      if (alreadySummarized && (!shouldMutateHysteresis || alreadyMutatedPlanState)) {
        continue;
      }

      const matchedObs = nodeObs.filter((o) => observationMatchesNode(o, node));
      const verdictObs: VerdictObservationInput[] = matchedObs.map((o) => ({
        probeCode: o.probeCode,
        probeGroup: (ProbeGroupSchema.safeParse(o.probeGroup).success
          ? o.probeGroup
          : 'other') as ProbeGroup,
        probeLabel: o.probeLabel,
        ipVersion: o.ipVersion === 4 || o.ipVersion === 6 ? o.ipVersion : null,
        resolvedIp: o.resolvedIp,
        connectedIpKnown: o.connectedIpKnown !== 0,
        success: o.success === 1,
        lossPct: o.lossPct,
        rttMinMs: o.rttMinMs,
        rttAvgMs: o.rttAvgMs,
        rttMaxMs: o.rttMaxMs,
        tlsCertSubject: o.tlsCertSubject,
        errorClass: (o.errorClass ?? 'none') as ObservationErrorClass,
        errorDetail: o.errorDetail,
        observedAt: o.observedAt,
        checkType: (CheckTypeSchema.safeParse(o.checkType).success
          ? o.checkType
          : 'tcping') as CheckType,
        providerAccountId: o.providerAccountId,
      }));

      const prevState: NodePlanHysteresisState | null = prevRow
        ? {
            status: prevRow.status as NodePlanHysteresisState['status'],
            rawCandidateStatus:
              (prevRow.rawCandidateStatus as NodePlanHysteresisState['rawCandidateStatus']) ?? null,
            consecutiveAbnormalRounds: prevRow.consecutiveAbnormalRounds,
            consecutiveHealthyRounds: prevRow.consecutiveHealthyRounds,
          }
        : null;

      const effectiveThresholds: Thresholds = shouldMutateHysteresis
        ? snapshot.thresholds
        : {
            ...snapshot.thresholds,
            failConfirmRounds: 1,
            recoverConfirmRounds: 1,
          };

      const verdict = evaluateNodeVerdict({
        probeCapability: node.probeCapability,
        observations: verdictObs,
        controlHealthByGroup,
        prevState,
        thresholds: effectiveThresholds,
      });

      const summaryStatus = shouldMutateHysteresis
        ? verdict.confirmedStatus
        : verdict.candidateStatus;
      const evidenceJson = JSON.stringify(verdict.evidenceSummary);

      if (!alreadySummarized) {
        summaryRows.push({
          id: `nbs_${crypto.randomUUID()}`,
          batchId: batch.id,
          planId: batch.planId,
          nodeId: node.id,
          status: alreadyMutatedPlanState && prevRow ? prevRow.status : summaryStatus,
          ruleVersion: verdict.ruleVersion,
          cnTcpSuccessRate: verdict.evidenceSummary.cnTcpSuccessRatePct,
          overseasTcpSuccessRate: verdict.evidenceSummary.overseasTcpSuccessRatePct,
          avgRttMs: verdict.evidenceSummary.avgRttMs,
          explanationText: verdict.explanationText,
          evidenceSummaryJson: evidenceJson,
          createdAt: nowMs,
        });
      }

      if (shouldMutateHysteresis && batch.planId && !alreadyMutatedPlanState) {
        const isValidCheck = verdict.candidateStatus !== 'check_error_indeterminate';
        planStateUpserts.push({
          nodeId: node.id,
          planId: batch.planId,
          status: verdict.confirmedStatus,
          rawCandidateStatus: verdict.candidateStatus,
          consecutiveAbnormalRounds: verdict.consecutiveAbnormalRounds,
          consecutiveHealthyRounds: verdict.consecutiveHealthyRounds,
          lastBatchId: batch.id,
          lastCheckedAt: nowMs,
          lastValidCheckAt: isValidCheck ? nowMs : (prevRow?.lastValidCheckAt ?? null),
          lastStatusChangedAt: verdict.statusChanged
            ? nowMs
            : (prevRow?.lastStatusChangedAt ?? (prevRow ? null : nowMs)),
          ruleVersion: verdict.ruleVersion,
          explanationText: verdict.explanationText,
          evidenceSummaryJson: evidenceJson,
        });
      }
    }

    // Persist node_batch_summaries (skipping already-summarized nodes)
    if (summaryRows.length > 0) {
      const stmts = chunkArray(summaryRows, D1_SUMMARY_INSERT_CHUNK_SIZE).map((chunk) =>
        db.insert(nodeBatchSummaries).values(chunk),
      );
      const [first, ...rest] = stmts;
      if (first) {
        await db.batch([first, ...rest]);
      }
    }

    // Persist node_plan_states & recompute node_current_states ONLY when mutateHysteresis === 1 && planId
    if (shouldMutateHysteresis && batch.planId && snapshot.nodes.length > 0) {
      if (planStateUpserts.length > 0) {
        const upsertStmts = planStateUpserts.map((row) =>
          db
            .insert(nodePlanStates)
            .values(row)
            .onConflictDoUpdate({
              target: [nodePlanStates.nodeId, nodePlanStates.planId],
              set: {
                status: row.status,
                rawCandidateStatus: row.rawCandidateStatus,
                consecutiveAbnormalRounds: row.consecutiveAbnormalRounds,
                consecutiveHealthyRounds: row.consecutiveHealthyRounds,
                lastBatchId: row.lastBatchId,
                lastCheckedAt: row.lastCheckedAt,
                lastValidCheckAt: row.lastValidCheckAt,
                lastStatusChangedAt: row.lastStatusChangedAt,
                ruleVersion: row.ruleVersion,
                explanationText: row.explanationText,
                evidenceSummaryJson: row.evidenceSummaryJson,
              },
            }),
        );
        for (const stmtChunk of chunkArray(upsertStmts, 50)) {
          const [first, ...rest] = stmtChunk;
          if (first) {
            await db.batch([first, ...rest]);
          }
        }
      }

      // Idempotently recompute node_current_states from all enabled plans' node_plan_states
      const rollupNodeIds = [...new Set(snapshot.nodes.map((n) => n.id))];
      const statesByNode = new Map<string, NodePlanStateRow[]>();

      for (const chunk of chunkArray(rollupNodeIds, D1_IN_CHUNK_SIZE)) {
        const rows = await db
          .select({
            nodeId: nodePlanStates.nodeId,
            planId: nodePlanStates.planId,
            status: nodePlanStates.status,
            lastBatchId: nodePlanStates.lastBatchId,
            lastCheckedAt: nodePlanStates.lastCheckedAt,
            lastValidCheckAt: nodePlanStates.lastValidCheckAt,
            lastStatusChangedAt: nodePlanStates.lastStatusChangedAt,
            ruleVersion: nodePlanStates.ruleVersion,
            explanationText: nodePlanStates.explanationText,
            evidenceSummaryJson: nodePlanStates.evidenceSummaryJson,
          })
          .from(nodePlanStates)
          .innerJoin(checkPlans, eq(checkPlans.id, nodePlanStates.planId))
          .where(and(inArray(nodePlanStates.nodeId, chunk), eq(checkPlans.enabled, 1)))
          .all();

        for (const r of rows) {
          const list = statesByNode.get(r.nodeId) ?? [];
          list.push({
            planId: r.planId,
            status: r.status as NodePlanStateRow['status'],
            lastBatchId: r.lastBatchId,
            lastCheckedAt: r.lastCheckedAt,
            lastValidCheckAt: r.lastValidCheckAt,
            lastStatusChangedAt: r.lastStatusChangedAt,
            ruleVersion: r.ruleVersion,
            explanationText: r.explanationText,
            evidenceSummaryJson: r.evidenceSummaryJson,
          });
          statesByNode.set(r.nodeId, list);
        }
      }

      const currentStateStmts = rollupNodeIds.map((nodeId) => {
        const rolled = rollupNodeCurrentState(statesByNode.get(nodeId) ?? []);
        return db
          .insert(nodeCurrentStates)
          .values({
            nodeId,
            status: rolled.status,
            sourcePlanId: rolled.sourcePlanId,
            lastBatchId: rolled.lastBatchId,
            lastCheckedAt: rolled.lastCheckedAt,
            lastValidCheckAt: rolled.lastValidCheckAt,
            lastStatusChangedAt: rolled.lastStatusChangedAt,
            ruleVersion: rolled.ruleVersion ?? RULE_VERSION,
            explanationText: rolled.explanationText,
            evidenceSummaryJson: rolled.evidenceSummaryJson,
          })
          .onConflictDoUpdate({
            target: nodeCurrentStates.nodeId,
            set: {
              status: rolled.status,
              sourcePlanId: rolled.sourcePlanId,
              lastBatchId: rolled.lastBatchId,
              lastCheckedAt: rolled.lastCheckedAt,
              lastValidCheckAt: rolled.lastValidCheckAt,
              lastStatusChangedAt: rolled.lastStatusChangedAt,
              ruleVersion: rolled.ruleVersion ?? RULE_VERSION,
              explanationText: rolled.explanationText,
              evidenceSummaryJson: rolled.evidenceSummaryJson,
            },
          });
      });

      for (const stmtChunk of chunkArray(currentStateStmts, 50)) {
        const [first, ...rest] = stmtChunk;
        if (first) {
          await db.batch([first, ...rest]);
        }
      }
    }

    // Finalize batch row atomically
    const finalCounts = await refreshBatchTaskCounters(db, batch.id);
    const finalStatus =
      forceFinalize || finalCounts.failedTasks > 0 ? 'partial_completed' : 'completed';

    await db
      .update(checkBatches)
      .set({
        status: finalStatus,
        currentStage: 'done',
        totalTasks: finalCounts.totalTasks,
        completedTasks: finalCounts.completedTasks,
        failedTasks: finalCounts.failedTasks,
        finishedAt: nowMs,
      })
      .where(
        and(
          eq(checkBatches.id, batch.id),
          inArray(checkBatches.status, ['queued', 'running']),
        ),
      );
  } catch (finalizeErr) {
    // Restore previous stage so queue retries and deadline force-finalize do not deadlock in 'finalizing'
    try {
      await db
        .update(checkBatches)
        .set({ currentStage: batch.currentStage })
        .where(
          and(
            eq(checkBatches.id, batch.id),
            eq(checkBatches.currentStage, 'finalizing'),
            inArray(checkBatches.status, ['queued', 'running']),
          ),
        );
    } catch (rollbackErr) {
      logger.error('Failed to rollback finalizing stage after finalization error', {
        batchId: batch.id,
        previousStage: batch.currentStage,
        error: sanitizeErrorMessage(rollbackErr),
      });
    }
    throw finalizeErr;
  }

  if (batch.sendNotifications === 1) {
    const notifyPayload: QueueNotifyPayload = {
      type: 'queue_notify',
      batchId: batch.id,
      planId: batch.planId,
      notificationPolicyId: snapshot.notificationPolicyId,
      triggerType: batch.triggerType,
    };
    await insertAndDispatchOutbox(
      db,
      env,
      [
        {
          id: `out_${crypto.randomUUID()}`,
          eventType: 'queue_notify',
          dedupKey: `notify:${batch.id}`,
          payloadJson: JSON.stringify(notifyPayload),
          delaySec: 0,
          status: 'pending',
          attempts: 0,
          createdAt: nowMs,
        },
      ],
      nowMs,
      logger,
    );
  }

  return true;
}

function parseStringArrayJson(raw: string | null | undefined): string[] {
  if (!raw || raw.trim().length === 0) {
    return [];
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed
      .filter((item): item is string => typeof item === 'string')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  } catch {
    return [];
  }
}

function parseQuietHoursJson(raw: string | null | undefined): QuietHoursConfig | null {
  if (!raw || raw.trim().length === 0) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isPlainObject(parsed)) {
      return null;
    }
    const enabled = parsed.enabled === true;
    const start = typeof parsed.start === 'string' ? parsed.start : '';
    const end = typeof parsed.end === 'string' ? parsed.end : '';
    const timezone = typeof parsed.timezone === 'string' ? parsed.timezone : undefined;
    const morningDigest =
      typeof parsed.morningDigest === 'boolean' ? parsed.morningDigest : undefined;
    return { enabled, start, end, timezone, morningDigest };
  } catch {
    return null;
  }
}

function parseContentMode(raw: string): ContentMode {
  return raw === 'all_nodes' ? 'all_nodes' : 'abnormal_only';
}

function parseAggregationMode(raw: string): AggregationMode {
  return raw === 'per_node' ? 'per_node' : 'batch_summary';
}

function parseTriggerMode(raw: string): TriggerMode {
  if (raw === 'every_run' || raw === 'state_change_only' || raw === 'incident_and_recovery') {
    return raw;
  }
  return 'incident_and_recovery';
}

const D1_PRIOR_SUMMARY_NODE_CHUNK_SIZE = 40; // 40 * 2 + 2 = 82 (< 100 D1 param limit)

function getDispatchLogTargets(
  plan: NotificationDispatchPlan,
): Array<{ nodeId: string | null; alertType: NotificationAlertType }> {
  if (plan.aggregationMode === 'batch_summary') {
    // Only log per-node rows for actually triggered abnormal/recovery candidates so neither
    // healthy context bystanders nor cooldown-suppressed/non-triggered abnormal nodes get
    // bogus 'sent' rows that corrupt cooldown or repeat timers.
    const triggeredById = new Map(plan.triggeredNodes.map((node) => [node.nodeId, node]));
    const significantTargets = plan.triggeredTargets
      .filter((target) => {
        const node = triggeredById.get(target.nodeId);
        return (
          target.alertType === 'recovery' ||
          (node !== undefined && isAbnormalNodeStatus(node.status))
        );
      })
      .map((target) => ({
        nodeId: target.nodeId,
        alertType: target.alertType,
      }));
    if (significantTargets.length > 0) {
      return significantTargets;
    }
    return [{ nodeId: null, alertType: plan.alertType }];
  }
  return [{ nodeId: plan.nodeId, alertType: plan.alertType }];
}

async function loadLatestPriorSummaries(
  d1: D1Database,
  nodeTargets: ReadonlyArray<{ nodeId: string; maxCreatedAt: number }>,
  currentBatchId: string,
  effectivePlanId: string | null,
  requireMutateHysteresis: boolean,
): Promise<Map<string, { status: string; createdAt: number }>> {
  const result = new Map<string, { status: string; createdAt: number }>();
  if (nodeTargets.length === 0) {
    return result;
  }

  for (const chunk of chunkArray(nodeTargets, D1_PRIOR_SUMMARY_NODE_CHUNK_SIZE)) {
    const valuesSql = chunk.map(() => '(?, ?)').join(', ');
    const params: Array<string | number> = [];
    for (const item of chunk) {
      params.push(item.nodeId, item.maxCreatedAt);
    }

    let query: string;
    if (effectivePlanId !== null && requireMutateHysteresis) {
      params.push(currentBatchId, effectivePlanId);
      query = `
        WITH target_nodes(node_id, max_created_at) AS (VALUES ${valuesSql})
        SELECT
          nbs.node_id AS node_id,
          nbs.status AS status,
          nbs.created_at AS created_at
        FROM target_nodes tn
        JOIN node_batch_summaries nbs
          ON nbs.id = (
            SELECT s.id
            FROM node_batch_summaries s
            INNER JOIN check_batches cb ON cb.id = s.batch_id
            WHERE s.node_id = tn.node_id
              AND s.batch_id != ?
              AND s.created_at <= tn.max_created_at
              AND s.plan_id = ?
              AND cb.mutate_hysteresis = 1
            ORDER BY s.created_at DESC, s.id DESC
            LIMIT 1
          )
      `;
    } else if (effectivePlanId !== null) {
      params.push(currentBatchId, effectivePlanId);
      query = `
        WITH target_nodes(node_id, max_created_at) AS (VALUES ${valuesSql})
        SELECT
          nbs.node_id AS node_id,
          nbs.status AS status,
          nbs.created_at AS created_at
        FROM target_nodes tn
        JOIN node_batch_summaries nbs
          ON nbs.id = (
            SELECT s.id
            FROM node_batch_summaries s
            WHERE s.node_id = tn.node_id
              AND s.batch_id != ?
              AND s.created_at <= tn.max_created_at
              AND s.plan_id = ?
            ORDER BY s.created_at DESC, s.id DESC
            LIMIT 1
          )
      `;
    } else {
      params.push(currentBatchId);
      query = `
        WITH target_nodes(node_id, max_created_at) AS (VALUES ${valuesSql})
        SELECT
          nbs.node_id AS node_id,
          nbs.status AS status,
          nbs.created_at AS created_at
        FROM target_nodes tn
        JOIN node_batch_summaries nbs
          ON nbs.id = (
            SELECT s.id
            FROM node_batch_summaries s
            WHERE s.node_id = tn.node_id
              AND s.batch_id != ?
              AND s.created_at <= tn.max_created_at
              AND s.plan_id IS NULL
            ORDER BY s.created_at DESC, s.id DESC
            LIMIT 1
          )
      `;
    }

    const queryResult = await d1
      .prepare(query)
      .bind(...params)
      .all<{ node_id: string; status: string; created_at: number }>();

    for (const row of queryResult.results ?? []) {
      result.set(row.node_id, { status: row.status, createdAt: row.created_at });
    }
  }

  return result;
}

async function persistNotificationLogRows(
  db: AppDb,
  rows: ReadonlyArray<typeof notificationLogs.$inferInsert>,
): Promise<void> {
  if (rows.length === 0) {
    return;
  }
  const stmts = chunkArray(rows, D1_NLOG_INSERT_CHUNK_SIZE).map((chunk) =>
    db.insert(notificationLogs).values(chunk),
  );
  for (const stmtBatch of chunkArray(stmts, 50)) {
    const [first, ...rest] = stmtBatch;
    if (first) {
      await db.batch([first, ...rest]);
    }
  }
}

export async function handleNotifyMessage(
  env: Cloudflare.Env,
  payload: QueueNotifyPayload,
  opts?: EngineExecutionOptions,
): Promise<void> {
  const logger = opts?.logger ?? defaultLogger;
  const nowMs = opts?.nowMs ?? Date.now();

  if (opts?.notificationDeliverer) {
    await opts.notificationDeliverer(env, payload, { nowMs, logger });
    return;
  }

  const db = createDb(env.DB);
  const batch = await db
    .select()
    .from(checkBatches)
    .where(eq(checkBatches.id, payload.batchId))
    .get();

  if (!batch) {
    logger.warn('queue_notify skipped: batch not found', { batchId: payload.batchId });
    return;
  }

  if (batch.sendNotifications === 0) {
    logger.info('queue_notify skipped: send_notifications=0 on batch', { batchId: batch.id });
    return;
  }

  const snapshot = parseBatchSnapshot(batch.snapshotJson);
  const effectivePlanId = payload.planId ?? batch.planId ?? null;
  let policyId = payload.notificationPolicyId ?? snapshot.notificationPolicyId ?? null;
  let planName = snapshot.planName;

  if (effectivePlanId && (!policyId || !planName)) {
    const planRow = await db
      .select({
        name: checkPlans.name,
        notificationPolicyId: checkPlans.notificationPolicyId,
      })
      .from(checkPlans)
      .where(eq(checkPlans.id, effectivePlanId))
      .get();
    if (planRow) {
      if (!policyId && planRow.notificationPolicyId) {
        policyId = planRow.notificationPolicyId;
      }
      if (!planName) {
        planName = planRow.name;
      }
    }
  }

  if (!policyId) {
    logger.info('queue_notify skipped: no notification policy linked', {
      batchId: batch.id,
      planId: effectivePlanId,
    });
    return;
  }

  const policyRow = await db
    .select()
    .from(notificationPolicies)
    .where(eq(notificationPolicies.id, policyId))
    .get();

  if (!policyRow) {
    logger.warn('queue_notify skipped: notification policy not found', {
      batchId: batch.id,
      notificationPolicyId: policyId,
    });
    return;
  }

  const configuredChannelIds = parseStringArrayJson(policyRow.channelIdsJson);
  if (configuredChannelIds.length === 0) {
    return;
  }

  // Load enabled notification channels
  const enabledChannelMap = new Map<string, typeof notificationChannels.$inferSelect>();
  for (const chunk of chunkArray(configuredChannelIds, D1_IN_CHUNK_SIZE)) {
    const found = await db
      .select()
      .from(notificationChannels)
      .where(and(inArray(notificationChannels.id, chunk), eq(notificationChannels.enabled, 1)))
      .all();
    for (const ch of found) {
      enabledChannelMap.set(ch.id, ch);
    }
  }

  const enabledChannelIds = configuredChannelIds.filter((id) => enabledChannelMap.has(id));
  if (enabledChannelIds.length === 0) {
    logger.info('queue_notify skipped: no enabled channels for policy', {
      batchId: batch.id,
      notificationPolicyId: policyRow.id,
    });
    return;
  }

  // Load node_batch_summaries joined with nodes for display metadata
  const summaryRows = await db
    .select({
      summary: nodeBatchSummaries,
      nodeName: nodes.name,
      nodeHost: nodes.host,
      nodePort: nodes.port,
    })
    .from(nodeBatchSummaries)
    .leftJoin(nodes, eq(nodes.id, nodeBatchSummaries.nodeId))
    .where(eq(nodeBatchSummaries.batchId, batch.id))
    .all();

  if (summaryRows.length === 0) {
    return;
  }

  const snapshotNodeById = new Map(snapshot.nodes.map((n) => [n.id, n]));
  const priorNodeTargetsMap = new Map<string, number>();
  for (const row of summaryRows) {
    const existing = priorNodeTargetsMap.get(row.summary.nodeId);
    if (existing === undefined || row.summary.createdAt < existing) {
      priorNodeTargetsMap.set(row.summary.nodeId, row.summary.createdAt);
    }
  }
  const priorNodeTargets = [...priorNodeTargetsMap.entries()].map(([nodeId, maxCreatedAt]) => ({
    nodeId,
    maxCreatedAt,
  }));

  // Resolve strictly top-1 prior summary per node in SQL (utilizing idx_nbs_node_time).
  // When batch.mutateHysteresis === 1 && effectivePlanId !== null, exclude mutate_hysteresis=0
  // diagnostic manual_node batches so they never pollute scheduled prevStatus / statusChanged.
  const priorSummaryByNode = await loadLatestPriorSummaries(
    env.DB,
    priorNodeTargets,
    batch.id,
    effectivePlanId,
    batch.mutateHysteresis === 1 && effectivePlanId !== null,
  );

  const batchResults: BatchNodeResultInput[] = [];
  for (const row of summaryRows) {
    const parsedStatus = NodeStatusSchema.safeParse(row.summary.status);
    if (!parsedStatus.success) {
      continue;
    }
    const status: NodeStatus = parsedStatus.data;
    const priorEntry = priorSummaryByNode.get(row.summary.nodeId);
    const parsedPrev = priorEntry ? NodeStatusSchema.safeParse(priorEntry.status) : null;
    const prevStatus: NodeStatus | null = parsedPrev?.success ? parsedPrev.data : null;
    const statusChanged =
      prevStatus !== null ? status !== prevStatus : isAbnormalNodeStatus(status);
    const snapNode = snapshotNodeById.get(row.summary.nodeId);

    batchResults.push({
      nodeId: row.summary.nodeId,
      nodeName: row.nodeName ?? snapNode?.name ?? row.summary.nodeId,
      host: row.nodeHost ?? snapNode?.host,
      port: row.nodePort ?? snapNode?.port,
      status,
      prevStatus,
      statusChanged,
      explanationText: row.summary.explanationText,
      cnTcpSuccessRate: row.summary.cnTcpSuccessRate,
      overseasTcpSuccessRate: row.summary.overseasTcpSuccessRate,
      avgRttMs: row.summary.avgRttMs,
      batchId: batch.id,
      planId: effectivePlanId,
      planName,
    });
  }

  if (batchResults.length === 0) {
    return;
  }

  // Load existing logs for this batch (idempotency) & recent logs across enabled channels (cooldown/repeat)
  const batchExistingLogs = await db
    .select()
    .from(notificationLogs)
    .where(eq(notificationLogs.batchId, batch.id))
    .all();

  const lookbackMs = Math.max(
    Math.max(0, policyRow.cooldownMin) * 60_000,
    Math.max(0, policyRow.repeatIntervalHr) * 3_600_000,
    24 * 3_600_000,
  );
  const recentHistoryLogs: RecentNotificationLogInput[] = [];
  for (const chunk of chunkArray(enabledChannelIds, D1_IN_CHUNK_SIZE)) {
    const rows = await db
      .select({
        channelId: notificationLogs.channelId,
        nodeId: notificationLogs.nodeId,
        batchId: notificationLogs.batchId,
        planId: notificationLogs.planId,
        alertType: notificationLogs.alertType,
        status: notificationLogs.status,
        sentAt: notificationLogs.sentAt,
      })
      .from(notificationLogs)
      .where(
        and(
          inArray(notificationLogs.channelId, chunk),
          gte(notificationLogs.sentAt, nowMs - lookbackMs),
        ),
      )
      .all();

    for (const r of rows) {
      // Exclude logs belonging to this same batch so partial retries never self-trigger cooldown
      if (r.batchId === batch.id) {
        continue;
      }
      recentHistoryLogs.push(r);
    }
  }

  const policyInput: NotificationPolicyInput = {
    id: policyRow.id,
    name: policyRow.name,
    contentMode: parseContentMode(policyRow.contentMode),
    aggregationMode: parseAggregationMode(policyRow.aggregationMode),
    triggerMode: parseTriggerMode(policyRow.triggerMode),
    cooldownMin: policyRow.cooldownMin,
    repeatIntervalHr: policyRow.repeatIntervalHr,
    quietHours: parseQuietHoursJson(policyRow.quietHoursJson),
    systemAlertsEnabled: policyRow.systemAlertsEnabled !== 0,
    channelIds: enabledChannelIds,
  };

  const evaluation = evaluateNotificationPolicyDetailed(
    policyInput,
    batchResults,
    recentHistoryLogs,
    nowMs,
  );

  // Build idempotency sets from existing batch logs
  const alreadySentKeys = new Set<string>();
  const alreadySentChannelNodeKeys = new Set<string>();
  const alreadySuppressedKeys = new Set<string>();

  for (const log of batchExistingLogs) {
    const key = `${log.channelId}|${log.nodeId ?? ''}|${log.alertType}`;
    if (log.status === 'sent') {
      alreadySentKeys.add(key);
      alreadySentChannelNodeKeys.add(`${log.channelId}|${log.nodeId ?? ''}`);
    } else if (log.status === 'suppressed_cooldown' || log.status === 'suppressed_quiet') {
      alreadySuppressedKeys.add(`${key}|${log.status}`);
    }
  }

  const logRowsToInsert: Array<typeof notificationLogs.$inferInsert> = [];

  for (const s of evaluation.suppressed) {
    const cnKey = `${s.channelId}|${s.nodeId ?? ''}`;
    const supKey = `${s.channelId}|${s.nodeId ?? ''}|${s.alertType}|${s.reason}`;
    if (alreadySentChannelNodeKeys.has(cnKey) || alreadySuppressedKeys.has(supKey)) {
      continue;
    }
    alreadySuppressedKeys.add(supKey);
    logRowsToInsert.push({
      id: `nlog_${crypto.randomUUID()}`,
      batchId: batch.id,
      planId: effectivePlanId,
      nodeId: s.nodeId,
      channelId: s.channelId,
      alertType: s.alertType,
      status: s.reason,
      attempts: 0,
      errorMessage: null,
      sentAt: nowMs,
    });
  }

  // Filter out dispatches that are already marked 'sent' for this batch
  const pendingDispatches = evaluation.dispatches.filter((plan) => {
    const targets = getDispatchLogTargets(plan);
    const wholeSummarySent = alreadySentKeys.has(`${plan.channelId}||${plan.alertType}`);
    if (wholeSummarySent) {
      return false;
    }
    return !targets.every((t) =>
      alreadySentKeys.has(`${plan.channelId}|${t.nodeId ?? ''}|${t.alertType}`),
    );
  });

  if (pendingDispatches.length === 0) {
    await persistNotificationLogRows(db, logRowsToInsert);
    return;
  }

  // Decrypt each referenced channel config once using record-scoped AAD
  const decryptedConfigs = new Map<string, Record<string, unknown>>();
  const decryptErrors = new Map<string, string>();
  const uniquePendingChannelIds = [...new Set(pendingDispatches.map((d) => d.channelId))];

  for (const chId of uniquePendingChannelIds) {
    const ch = enabledChannelMap.get(chId);
    if (!ch) {
      continue;
    }
    try {
      const plaintext = await decryptSecret(
        env.APP_MASTER_KEY,
        ch.configEncrypted,
        `notification_channels:${ch.id}:config`,
      );
      const parsed: unknown = JSON.parse(plaintext);
      if (!isPlainObject(parsed)) {
        throw new Error('Decrypted channel config must be a JSON object');
      }
      decryptedConfigs.set(ch.id, parsed);
    } catch (err) {
      decryptErrors.set(ch.id, sanitizeErrorMessage(err));
      logger.error('Failed to decrypt notification channel config', {
        batchId: batch.id,
        channelId: ch.id,
        error: sanitizeErrorMessage(err),
      });
    }
  }

  // Pre-reserve estimated multi-chunk subrequests synchronously before await across concurrent
  // workers so total external subrequests stay strictly within MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK.
  let deferredForBudget = false;
  const emailBinding = opts?.emailBinding ?? env.SEND_EMAIL;
  let hitSubrequestLimit = false;
  let subrequestsReserved = 0;

  const deliveryOutcomes = await runWithConcurrency(
    pendingDispatches,
    MAX_ADAPTER_CONCURRENCY,
    async (plan): Promise<{ plan: NotificationDispatchPlan; result: ChannelDeliveryResult | null }> => {
      if (hitSubrequestLimit) {
        deferredForBudget = true;
        return { plan, result: null };
      }

      const ch = enabledChannelMap.get(plan.channelId);
      if (!ch) {
        return { plan, result: null };
      }

      const decErr = decryptErrors.get(ch.id);
      if (decErr !== undefined) {
        return {
          plan,
          result: {
            ok: false,
            channelId: ch.id,
            channelType: ch.channelType,
            chunksSent: 0,
            errorCode: 'DECRYPT_ERROR',
            errorMessage: decErr,
          },
        };
      }

      const estimatedCost = estimateChannelMessageSubrequests(ch.channelType, {
        title: plan.title,
        content: plan.content,
      });
      if (
        estimatedCost > 0 &&
        subrequestsReserved > 0 &&
        subrequestsReserved + estimatedCost > MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK
      ) {
        deferredForBudget = true;
        return { plan, result: null };
      }
      subrequestsReserved += estimatedCost;

      const config = decryptedConfigs.get(ch.id) ?? {};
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
        },
        {
          fetchImpl: opts?.fetchImpl,
          emailBinding,
          nowMs,
        },
      );

      // Reconcile reserved budget against actual external HTTP calls made
      const actualCost =
        ch.channelType === 'email_cf'
          ? 0
          : result.ok
            ? Math.max(1, result.chunksSent)
            : result.errorCode === 'INVALID_CONFIG' || result.errorCode === 'SSRF_BLOCKED'
              ? 0
              : Math.max(1, result.chunksSent + 1);
      subrequestsReserved = Math.max(0, subrequestsReserved + (actualCost - estimatedCost));

      if (!result.ok && result.errorCode === 'SUBREQUEST_LIMIT') {
        hitSubrequestLimit = true;
        return { plan, result: null };
      }

      return { plan, result };
    },
  );

  for (const outcome of deliveryOutcomes) {
    if (!outcome.result) {
      continue;
    }
    const { plan, result } = outcome;
    const targets = getDispatchLogTargets(plan);
    const status = result.ok ? 'sent' : 'failed';
    const errorMessage = result.ok
      ? null
      : sanitizeErrorMessage(result.errorMessage ?? result.errorCode ?? 'Notification delivery failed');

    for (const target of targets) {
      logRowsToInsert.push({
        id: `nlog_${crypto.randomUUID()}`,
        batchId: batch.id,
        planId: effectivePlanId,
        nodeId: target.nodeId,
        channelId: plan.channelId,
        alertType: target.alertType,
        status,
        attempts: 1,
        errorMessage,
        sentAt: nowMs,
      });
    }
  }

  await persistNotificationLogRows(db, logRowsToInsert);

  if (hitSubrequestLimit || deferredForBudget) {
    throw new Error('Too many subrequests while dispatching notifications; deferring remaining deliveries');
  }
}

export async function dispatchQueueMessage(
  env: Cloudflare.Env,
  payload: QueuePayload,
  opts?: EngineExecutionOptions,
): Promise<void> {
  switch (payload.type) {
    case 'queue_submit_chunk':
      await handleSubmitChunk(env, payload, opts);
      return;
    case 'queue_poll_chunk':
      await handlePollChunk(env, payload, opts);
      return;
    case 'queue_finalize_batch':
      await handleFinalizeBatch(env, payload, opts);
      return;
    case 'queue_notify':
      await handleNotifyMessage(env, payload, opts);
      return;
  }
}
