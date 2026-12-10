import {
  CheckTypeSchema,
  DualStackPolicySchema,
  IpProtocolSchema,
  IpProtocolSourceSchema,
  IpVersionOverrideSchema,
  NodeStatusSchema,
  PollingConfigSchema,
  ProbeCapabilitySchema,
  ProbeGroupSchema,
  ProbeSelectionSchema,
  StagesConfigSchema,
  ThresholdsSchema,
  isValidIpv4,
  isValidIpv6,
  normalizeHost,
  normalizeNodeStatus,
  type CheckType,
  type DualStackPolicy,
  type GfwBlockScope,
  type IpProtocol,
  type IpProtocolSource,
  type IpVersionOverride,
  type NodeStatus,
  type NormalizedObservation,
  type ObservationErrorClass,
  type PlanDualStackPolicy,
  type PollingConfig,
  type ProbeCapability,
  type ProbeGroup,
  type ProbeSelection,
  type StageProviderEntry,
  type StagesConfig,
  type Thresholds,
} from '@nodecheck/shared';
import { and, eq, gte, inArray, isNull, lte, ne, or, sql } from 'drizzle-orm';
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
  outboxEvents,
  probeCatalogCache,
  probeObservations,
  providerAccounts,
  selfHostedAgents,
} from '../db/schema';
import {
  DEFAULT_DNS_CACHE_TTL_SEC,
  DEFAULT_DOH_ENDPOINTS,
  SubrequestBudget,
  clampDnsCacheTtlSec,
  queryDohRecords,
  resolveEffectiveIpVersions,
  resolveNodeIpProtocolFromDoh,
} from '../dns/doh';
import {
  RULE_VERSION,
  isAbnormalNodeStatus,
  normalizeEvidenceSummary,
  normalizeGfwBlockScope,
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
  formatCnLatencySummary,
  maskGfwBlockScopeForStatus,
  maskRemediationHintForStatus,
  resolveBlockScopeEscalationKind,
  type AggregationMode,
  type BatchNodeResultInput,
  type ContentMode,
  type NotificationAlertType,
  type NotificationBatchMetadata,
  type NotificationDispatchPlan,
  type NotificationPolicyInput,
  type QuietHoursConfig,
  type RecentNotificationLogInput,
  type TriggerMode,
} from '../notifications/policy';
import {
  formatProviderTypeLabel,
  formatQuotaUsageSummary,
  type NotificationQuotaProviderUsage,
  type NotificationQuotaSummary,
} from '../notifications/rich-format';
import {
  checkProviderBudgetAndCircuit,
  extractBtProbeDefaultNodeIds,
  extractProviderIpv6Mode,
  extractProviderIpv6SupportedProbeCodes,
  getProviderAdapter,
  recordProviderError,
  recordProviderSuccess,
  type ProviderAccountRow,
  type ProviderAdapterDeps,
} from '../providers/registry';
import { hasSelfHostedIpv6AgentForGroup } from '../providers/self-hosted';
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
export const MAX_DNS_REFRESH_HOSTS_PER_CHUNK = 10;
export const MAX_DNS_REFRESH_SUBREQUESTS_PER_CHUNK = 20;
export const REVIEW_DOH_STALE_MS = 900_000; // 15 minutes
export const REVIEW_DOH_MAX_HOSTS = 6;

const D1_TASK_INSERT_CHUNK_SIZE = 4; // 4 * 24 cols = 96 (< 100 D1 param limit)
const D1_OBS_INSERT_CHUNK_SIZE = 4; // 4 * 22 cols = 88 (< 100 D1 param limit)
const D1_SUMMARY_INSERT_CHUNK_SIZE = 6; // 6 * 14 cols = 84 (< 100 D1 param limit)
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
  domesticV6: ControlTarget[];
  overseasV6: ControlTarget[];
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
  domesticV6: [
    { host: '2400:3200::1', port: 443 },
    { host: '2402:4e00::1', port: 443 },
  ],
  overseasV6: [
    { host: '2606:4700:4700::1111', port: 443 },
    { host: '2001:4860:4860::8888', port: 443 },
  ],
};

export interface RuntimeSettings {
  defaultTimezone: string;
  defaultPollingConfig: PollingConfig;
  controlTargets: ControlTargetsConfig;
  dohEndpoints: string[];
  dnsCacheDefaultTtlSec: number;
  defaultDualStackPolicy: DualStackPolicy;
  globalAuxDiagnosticPorts: number[];
  ipv6FallbackProviderIds: string[];
}

export interface BatchNodeSnapshot {
  id: string;
  name: string;
  host: string;
  port: number;
  sni: string | null;
  endpointKey: string;
  probeCapability: ProbeCapability;
  tags?: string[];
  ipVersionOverride?: IpVersionOverride;
  detectedIpProtocol?: IpProtocol;
  ipProtocolSource?: IpProtocolSource;
  dnsResolvedIpv4?: string[];
  dnsResolvedIpv6?: string[];
  auxDiagnosticPorts?: number[];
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
  defaultDualStackPolicy?: DualStackPolicy;
  ipv6FallbackProviderIds?: string[];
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

export interface QueueDnsRefreshPayload {
  type: 'queue_dns_refresh';
  nodeIds?: string[];
  hosts?: string[];
  force?: boolean;
}

export type QueuePayload =
  | QueueSubmitChunkPayload
  | QueuePollChunkPayload
  | QueueFinalizeBatchPayload
  | QueueNotifyPayload
  | QueueDnsRefreshPayload;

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
  dohFetch?: typeof fetch;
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
      domesticV6: [...DEFAULT_CONTROL_TARGETS.domesticV6],
      overseasV6: [...DEFAULT_CONTROL_TARGETS.overseasV6],
    };
  }
  return {
    domestic: parseControlTargetList(raw.domestic, [...DEFAULT_CONTROL_TARGETS.domestic]),
    overseas: parseControlTargetList(raw.overseas, [...DEFAULT_CONTROL_TARGETS.overseas]),
    domesticV6: parseControlTargetList(raw.domesticV6, [...DEFAULT_CONTROL_TARGETS.domesticV6]),
    overseasV6: parseControlTargetList(raw.overseasV6, [...DEFAULT_CONTROL_TARGETS.overseasV6]),
  };
}

function parseUniqueStringList(raw: unknown): string[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

function parseAuxPortList(raw: unknown): number[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const out: number[] = [];
  const seen = new Set<number>();
  for (const item of raw) {
    if (typeof item === 'number' && Number.isInteger(item) && item >= 1 && item <= 65535) {
      if (!seen.has(item)) {
        seen.add(item);
        out.push(item);
      }
    }
  }
  return out;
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

  const parsedDohEndpoints = parseUniqueStringList(parsed.dohEndpoints).filter((u) =>
    /^https:\/\//i.test(u),
  );
  const dohEndpoints =
    parsedDohEndpoints.length > 0 ? parsedDohEndpoints : [...DEFAULT_DOH_ENDPOINTS];

  const dnsCacheDefaultTtlSec = clampDnsCacheTtlSec(
    typeof parsed.dnsCacheDefaultTtlSec === 'number' ? parsed.dnsCacheDefaultTtlSec : undefined,
    DEFAULT_DNS_CACHE_TTL_SEC,
  );

  const dualStackParsed = DualStackPolicySchema.safeParse(parsed.defaultDualStackPolicy);
  const defaultDualStackPolicy: DualStackPolicy = dualStackParsed.success
    ? dualStackParsed.data
    : 'dual_both';

  const globalAuxDiagnosticPorts = parseAuxPortList(parsed.globalAuxDiagnosticPorts);
  const ipv6FallbackProviderIds = parseUniqueStringList(parsed.ipv6FallbackProviderIds);

  return {
    defaultTimezone,
    defaultPollingConfig,
    controlTargets: parseControlTargets(parsed.controlTargets),
    dohEndpoints,
    dnsCacheDefaultTtlSec,
    defaultDualStackPolicy,
    globalAuxDiagnosticPorts,
    ipv6FallbackProviderIds,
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
        const overrideRes = IpVersionOverrideSchema.safeParse(n.ipVersionOverride);
        const detectedRes = IpProtocolSchema.safeParse(n.detectedIpProtocol);
        const sourceRes = IpProtocolSourceSchema.safeParse(n.ipProtocolSource);
        nodesList.push({
          id: n.id,
          name: typeof n.name === 'string' ? n.name : n.id,
          host: n.host,
          port: n.port,
          sni: typeof n.sni === 'string' ? n.sni : null,
          endpointKey: n.endpointKey,
          probeCapability: cap.success ? cap.data : 'tcp_supported',
          ...(Array.isArray(n.tags) ? { tags: parseUniqueStringList(n.tags) } : {}),
          ...(overrideRes.success ? { ipVersionOverride: overrideRes.data } : {}),
          ...(detectedRes.success ? { detectedIpProtocol: detectedRes.data } : {}),
          ...(sourceRes.success ? { ipProtocolSource: sourceRes.data } : {}),
          ...(Array.isArray(n.dnsResolvedIpv4)
            ? { dnsResolvedIpv4: parseUniqueStringList(n.dnsResolvedIpv4) }
            : {}),
          ...(Array.isArray(n.dnsResolvedIpv6)
            ? { dnsResolvedIpv6: parseUniqueStringList(n.dnsResolvedIpv6) }
            : {}),
          ...(Array.isArray(n.auxDiagnosticPorts)
            ? { auxDiagnosticPorts: parseAuxPortList(n.auxDiagnosticPorts) }
            : {}),
        });
      }
    }
  }

  const dualStackRes = DualStackPolicySchema.safeParse(obj.defaultDualStackPolicy);
  const fallbackIds = Array.isArray(obj.ipv6FallbackProviderIds)
    ? parseUniqueStringList(obj.ipv6FallbackProviderIds)
    : undefined;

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
    ...(dualStackRes.success ? { defaultDualStackPolicy: dualStackRes.data } : {}),
    ...(fallbackIds !== undefined ? { ipv6FallbackProviderIds: fallbackIds } : {}),
    nodes: nodesList,
  };
}

export function parseQueuePayload(raw: unknown): QueuePayload | null {
  if (!isPlainObject(raw) || typeof raw.type !== 'string') {
    return null;
  }

  if (raw.type === 'queue_dns_refresh') {
    if (
      raw.nodeIds !== undefined &&
      (!Array.isArray(raw.nodeIds) || !raw.nodeIds.every((id) => typeof id === 'string'))
    ) {
      return null;
    }
    if (
      raw.hosts !== undefined &&
      (!Array.isArray(raw.hosts) || !raw.hosts.every((h) => typeof h === 'string'))
    ) {
      return null;
    }
    const nodeIds = raw.nodeIds ? parseUniqueStringList(raw.nodeIds) : undefined;
    const hosts = raw.hosts ? parseUniqueStringList(raw.hosts) : undefined;
    if ((!nodeIds || nodeIds.length === 0) && (!hosts || hosts.length === 0)) {
      return null;
    }
    return {
      type: 'queue_dns_refresh',
      ...(nodeIds && nodeIds.length > 0 ? { nodeIds } : {}),
      ...(hosts && hosts.length > 0 ? { hosts } : {}),
      ...(typeof raw.force === 'boolean' ? { force: raw.force } : {}),
    };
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

export interface RoutingTaskSpec {
  providerAccountId: string;
  checkType: CheckType;
  targetHost: string;
  targetPort?: number | null;
  targetSni?: string | null;
  targetIpVersion: 4 | 6;
  resolvedTargetIp?: string | null;
  probeSelection: ProbeSelection;
}

export interface RoutedTaskSpec extends RoutingTaskSpec {
  routedFromPrimary: boolean;
}

export interface RoutingProviderAccount {
  id: string;
  providerType: string;
  enabled: number | boolean;
  configJson?: string | null;
  capabilitiesJson?: string | null;
  pauseReason?: string | null;
  pausedUntil?: number | null;
  /** Optional pre-checked guard allowance (overrides enabled/pause checks when provided). */
  available?: boolean;
}

export interface RoutingProbeCatalogEntry {
  probeCode: string;
  probeGroup: ProbeGroup;
  supportsIpv6?: boolean | number;
  online?: boolean | number;
}

export interface RoutingSelfHostedAgent {
  id: string;
  probeGroup: ProbeGroup;
  supportsIpv6: boolean | number;
  supportsIcmp?: boolean | number;
  supportsCustomSniTls?: boolean | number;
  enabled?: boolean | number;
  online: boolean | number;
}

export function resolveEffectiveDualStackPolicy(
  planPolicy: PlanDualStackPolicy | undefined,
  runtimeDefault: DualStackPolicy,
): DualStackPolicy {
  if (planPolicy && planPolicy !== 'inherit') {
    return planPolicy;
  }
  return runtimeDefault;
}

export function resolveNodeEffectiveIpVersionsForBatch(
  node: Pick<
    BatchNodeSnapshot,
    'host' | 'name' | 'tags' | 'ipVersionOverride' | 'detectedIpProtocol' | 'ipProtocolSource'
  >,
  dualStackPolicy: DualStackPolicy,
): Array<4 | 6> {
  const override: IpVersionOverride = node.ipVersionOverride ?? 'auto';
  let detected: IpProtocol = node.detectedIpProtocol ?? 'unknown';
  let source: IpProtocolSource = node.ipProtocolSource ?? 'unknown';

  // Layer 1 literal IP resolution is always zero-network and authoritative when auto + unknown
  if (override === 'auto' && detected === 'unknown') {
    const normalized = normalizeHost(node.host);
    if (isValidIpv6(normalized)) {
      detected = 'ipv6';
      source = 'literal';
    } else if (isValidIpv4(normalized)) {
      detected = 'ipv4';
      source = 'literal';
    }
  }

  return resolveEffectiveIpVersions(
    {
      ipVersionOverride: override,
      detectedIpProtocol: detected,
      ipProtocolSource: source,
      name: node.name,
      host: node.host,
      tags: node.tags,
    },
    dualStackPolicy,
  );
}

export function resolveNodeTargetIpForVersion(
  node: Pick<BatchNodeSnapshot, 'host' | 'dnsResolvedIpv4' | 'dnsResolvedIpv6'>,
  targetIpVersion: 4 | 6,
): string | null {
  const normalized = normalizeHost(node.host);
  if (targetIpVersion === 6) {
    if (isValidIpv6(normalized)) {
      return normalized;
    }
    const candidate = node.dnsResolvedIpv6?.[0];
    if (candidate) {
      const normCand = normalizeHost(candidate);
      if (isValidIpv6(normCand)) {
        return normCand;
      }
    }
    return null;
  }

  if (isValidIpv4(normalized)) {
    return normalized;
  }
  const candidate = node.dnsResolvedIpv4?.[0];
  if (candidate) {
    const normCand = normalizeHost(candidate);
    if (isValidIpv4(normCand)) {
      return normCand;
    }
  }
  return null;
}

export function intersectIpVersions(
  nodeIpVersions: ReadonlyArray<4 | 6>,
  selectionIpVersion: 4 | 6 | 'auto' | undefined,
): Array<4 | 6> {
  if (selectionIpVersion === 4 || selectionIpVersion === 6) {
    return nodeIpVersions.includes(selectionIpVersion) ? [selectionIpVersion] : [];
  }
  return [...nodeIpVersions];
}

function normalizeCodeForProvider(providerType: string, rawCode: string): string {
  const trimmed = rawCode.trim();
  if (providerType === 'bt_probe' && trimmed.toLowerCase().startsWith('bt:')) {
    return trimmed.slice(3).trim();
  }
  if (providerType === 'tcptest' && trimmed.toLowerCase().startsWith('tcpt:')) {
    return trimmed.slice(5).trim();
  }
  return trimmed;
}

function isRoutingAccountAvailable(account: RoutingProviderAccount, nowMs: number): boolean {
  if (account.available !== undefined) {
    return account.available;
  }
  if (account.enabled === false || account.enabled === 0) {
    return false;
  }
  if (account.pauseReason === 'quota_exhausted' || account.pauseReason === 'daily_budget') {
    if (account.pausedUntil === null || account.pausedUntil === undefined || account.pausedUntil > nowMs) {
      return false;
    }
  } else if (account.pauseReason === 'circuit_open') {
    if (account.pausedUntil === null || account.pausedUntil === undefined || account.pausedUntil > nowMs) {
      return false;
    }
  }
  return true;
}

function parseAccountConfigSafe(raw: string | null | undefined): Record<string, unknown> {
  if (!raw || raw.trim().length === 0) {
    return {};
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    return isPlainObject(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/**
 * Per-group IPv6 capability routing (Spec §6.2.3):
 * - For `targetIpVersion === 4`: keeps primary account untouched when available.
 * - For `targetIpVersion === 6`: maps `probeCodes` -> `groups` via `probeCatalogByAccount`,
 *   checks primary provider IPv6 capability per group, and greedily routes unsupported groups
 *   to the first available fallback in `fallbackAccounts` (stripping provider-specific `probeCodes`).
 * - NEVER silently downgrades IPv6 to IPv4.
 */
export function routeTaskForIpVersion(
  taskSpec: RoutingTaskSpec,
  primaryAccount: RoutingProviderAccount | null | undefined,
  fallbackAccounts: ReadonlyArray<RoutingProviderAccount>,
  probeCatalogByAccount: ReadonlyMap<string, ReadonlyArray<RoutingProbeCatalogEntry>>,
  selfHostedAgentsByAccount: ReadonlyMap<string, ReadonlyArray<RoutingSelfHostedAgent>>,
  nowMs: number = Date.now(),
): RoutedTaskSpec[] {
  if (taskSpec.targetIpVersion === 4) {
    if (!primaryAccount || !isRoutingAccountAvailable(primaryAccount, nowMs)) {
      return [];
    }
    return [
      {
        ...taskSpec,
        providerAccountId: primaryAccount.id,
        routedFromPrimary: false,
      },
    ];
  }

  const hasValidIpv6Target =
    (typeof taskSpec.resolvedTargetIp === 'string' &&
      isValidIpv6(normalizeHost(taskSpec.resolvedTargetIp))) ||
    isValidIpv6(normalizeHost(taskSpec.targetHost));

  const accountSupportsGroup = (
    account: RoutingProviderAccount,
    group: ProbeGroup,
    isPrimary: boolean,
    requestedNormCodes?: ReadonlySet<string>,
  ): boolean => {
    if (!isRoutingAccountAvailable(account, nowMs)) {
      return false;
    }

    const cfg = parseAccountConfigSafe(account.configJson);
    const ipv6Mode = extractProviderIpv6Mode(cfg, account.providerType);
    if (ipv6Mode === 'disabled') {
      return false;
    }

    if (account.providerType === 'globalping') {
      if (taskSpec.checkType === 'tls_sni') {
        return false;
      }
      return true;
    }

    if (account.providerType === 'self_hosted') {
      const agents = selfHostedAgentsByAccount.get(account.id) ?? [];
      const filteredAgents =
        isPrimary && requestedNormCodes && requestedNormCodes.size > 0
          ? agents.filter((a) => requestedNormCodes.has(a.id))
          : agents;
      return hasSelfHostedIpv6AgentForGroup(filteredAgents, group, taskSpec.checkType);
    }

    if (account.providerType === 'bt_probe' || account.providerType === 'tcptest') {
      const explicitV6Codes = new Set(
        extractProviderIpv6SupportedProbeCodes(cfg, account.providerType),
      );
      const catalog = probeCatalogByAccount.get(account.id) ?? [];

      if (ipv6Mode === 'literal_pass_through') {
        if (taskSpec.checkType === 'tls_sni') {
          return false;
        }
        if (taskSpec.checkType !== 'dns' && !hasValidIpv6Target) {
          return false;
        }
        const matchingCatalog = catalog.filter((entry) => {
          const isOnline = entry.online === undefined ? true : entry.online === true || entry.online === 1;
          if (!isOnline || entry.probeGroup !== group) {
            return false;
          }
          const normCode = normalizeCodeForProvider(account.providerType, entry.probeCode);
          const supportsV6 =
            entry.supportsIpv6 === true ||
            entry.supportsIpv6 === 1 ||
            explicitV6Codes.has(normCode);
          if (!supportsV6) {
            return false;
          }
          if (isPrimary && requestedNormCodes && requestedNormCodes.size > 0) {
            return requestedNormCodes.has(normCode);
          }
          return true;
        });
        return matchingCatalog.length > 0;
      }

      // native_param: mirror AsyncCreditProviderAdapter — inspect catalog whenever
      // explicitV6Codes are configured OR any online catalog entry declares supportsIpv6
      const hasCatalogOrExplicitV6 =
        catalog.length > 0 &&
        (explicitV6Codes.size > 0 ||
          catalog.some((e) => {
            const isOnline = e.online === undefined ? true : e.online === true || e.online === 1;
            return isOnline && (e.supportsIpv6 === true || e.supportsIpv6 === 1);
          }));
      if (hasCatalogOrExplicitV6) {
        return catalog.some((entry) => {
          const isOnline =
            entry.online === undefined ? true : entry.online === true || entry.online === 1;
          if (!isOnline || entry.probeGroup !== group) {
            return false;
          }
          const normCode = normalizeCodeForProvider(account.providerType, entry.probeCode);
          const supportsV6 =
            entry.supportsIpv6 === true ||
            entry.supportsIpv6 === 1 ||
            explicitV6Codes.has(normCode);
          if (!supportsV6) {
            return false;
          }
          if (isPrimary && requestedNormCodes && requestedNormCodes.size > 0) {
            return requestedNormCodes.has(normCode);
          }
          return true;
        });
      }
      return true;
    }

    return false;
  };

  const rawCodes = (taskSpec.probeSelection.probeCodes ?? [])
    .map((c) => c.trim())
    .filter((c) => c.length > 0);
  const primaryProviderType = primaryAccount?.providerType ?? 'globalping';
  const primaryNormCodes =
    rawCodes.length > 0
      ? new Set(rawCodes.map((c) => normalizeCodeForProvider(primaryProviderType, c)))
      : undefined;

  // Map primary probeCodes -> groups via probeCatalogByAccount & selfHostedAgentsByAccount
  const primaryCodeToGroup = new Map<string, ProbeGroup>();
  if (primaryAccount) {
    for (const entry of probeCatalogByAccount.get(primaryAccount.id) ?? []) {
      const raw = entry.probeCode.trim();
      const norm = normalizeCodeForProvider(primaryAccount.providerType, raw);
      if (raw) primaryCodeToGroup.set(raw, entry.probeGroup);
      if (norm) primaryCodeToGroup.set(norm, entry.probeGroup);
    }
    for (const agent of selfHostedAgentsByAccount.get(primaryAccount.id) ?? []) {
      primaryCodeToGroup.set(agent.id, agent.probeGroup);
    }
  }

  const derivedGroups: ProbeGroup[] = [];
  const seenDerivedGroups = new Set<ProbeGroup>();
  const addGroup = (g: ProbeGroup) => {
    if (!seenDerivedGroups.has(g)) {
      seenDerivedGroups.add(g);
      derivedGroups.push(g);
    }
  };

  if (rawCodes.length > 0) {
    for (const code of rawCodes) {
      const norm = normalizeCodeForProvider(primaryProviderType, code);
      const mapped = primaryCodeToGroup.get(code) ?? primaryCodeToGroup.get(norm);
      if (mapped) {
        addGroup(mapped);
      } else if (primaryProviderType === 'bt_probe' && /^-\d+$/.test(norm)) {
        addGroup('overseas');
      }
    }
    for (const g of taskSpec.probeSelection.groups ?? []) {
      addGroup(g);
    }
    if (derivedGroups.length === 0) {
      addGroup('other');
    }
  } else if (taskSpec.probeSelection.groups && taskSpec.probeSelection.groups.length > 0) {
    for (const g of taskSpec.probeSelection.groups) {
      addGroup(g);
    }
  } else {
    addGroup('other');
  }

  if (derivedGroups.length === 0) {
    return [];
  }

  const buckets = new Map<
    string,
    { account: RoutingProviderAccount; groups: ProbeGroup[]; isPrimary: boolean }
  >();

  const assignGroup = (account: RoutingProviderAccount, group: ProbeGroup, isPrimary: boolean) => {
    let bucket = buckets.get(account.id);
    if (!bucket) {
      bucket = { account, groups: [], isPrimary };
      buckets.set(account.id, bucket);
    }
    if (!bucket.groups.includes(group)) {
      bucket.groups.push(group);
    }
  };

  for (const group of derivedGroups) {
    if (primaryAccount && accountSupportsGroup(primaryAccount, group, true, primaryNormCodes)) {
      assignGroup(primaryAccount, group, true);
      continue;
    }

    for (const fb of fallbackAccounts) {
      if (primaryAccount && fb.id === primaryAccount.id) {
        continue;
      }
      if (accountSupportsGroup(fb, group, false, undefined)) {
        assignGroup(fb, group, false);
        break;
      }
    }
  }

  const routed: RoutedTaskSpec[] = [];
  for (const { account, groups, isPrimary } of buckets.values()) {
    if (isPrimary && rawCodes.length > 0) {
      // Preserve matching primary probeCodes only when staying on primary
      const keptCodes = rawCodes.filter((code) => {
        const norm = normalizeCodeForProvider(account.providerType, code);
        const mapped = primaryCodeToGroup.get(code) ?? primaryCodeToGroup.get(norm);
        return mapped ? groups.includes(mapped) : false;
      });
      const selection: ProbeSelection =
        keptCodes.length > 0
          ? {
              probeCodes: keptCodes,
              ...(taskSpec.probeSelection.limitPerGroup !== undefined
                ? { limitPerGroup: taskSpec.probeSelection.limitPerGroup }
                : {}),
              ...(taskSpec.probeSelection.ipVersion !== undefined
                ? { ipVersion: taskSpec.probeSelection.ipVersion }
                : {}),
            }
          : {
              groups,
              ...(taskSpec.probeSelection.limitPerGroup !== undefined
                ? { limitPerGroup: taskSpec.probeSelection.limitPerGroup }
                : {}),
              ...(taskSpec.probeSelection.ipVersion !== undefined
                ? { ipVersion: taskSpec.probeSelection.ipVersion }
                : {}),
            };
      routed.push({
        ...taskSpec,
        providerAccountId: account.id,
        probeSelection: selection,
        routedFromPrimary: false,
      });
    } else {
      // Strip provider-specific probeCodes when falling back or using group selection
      const selection: ProbeSelection = {
        groups,
        ...(taskSpec.probeSelection.limitPerGroup !== undefined
          ? { limitPerGroup: taskSpec.probeSelection.limitPerGroup }
          : !isPrimary
            ? { limitPerGroup: 1 }
            : {}),
        ...(!isPrimary
          ? { ipVersion: 6 }
          : taskSpec.probeSelection.ipVersion !== undefined
            ? { ipVersion: taskSpec.probeSelection.ipVersion }
            : {}),
      };
      routed.push({
        ...taskSpec,
        providerAccountId: account.id,
        probeSelection: selection,
        routedFromPrimary: !isPrimary,
      });
    }
  }

  return routed;
}

export interface Ipv6RoutingContext {
  accountsById: Map<string, RoutingProviderAccount>;
  rawAccountsById: Map<string, ProviderAccountRow>;
  fallbackAccounts: RoutingProviderAccount[];
  probeCatalogByAccount: Map<string, RoutingProbeCatalogEntry[]>;
  selfHostedAgentsByAccount: Map<string, RoutingSelfHostedAgent[]>;
}

export async function loadIpv6RoutingContext(
  db: AppDb,
  primaryProviderIds: readonly string[],
  ipv6FallbackProviderIds: readonly string[],
  nowMs: number,
  precheckedAllowedIds?: ReadonlySet<string>,
  opts?: { skipCatalogAndAgents?: boolean },
): Promise<Ipv6RoutingContext> {
  const allIds = [...new Set([...primaryProviderIds, ...ipv6FallbackProviderIds])];
  const rawAccountsById = await loadProviderAccountsMap(db, allIds);
  const accountsById = new Map<string, RoutingProviderAccount>();

  for (const id of allIds) {
    const row = rawAccountsById.get(id);
    if (!row) continue;
    let available: boolean;
    if (precheckedAllowedIds && primaryProviderIds.includes(id)) {
      available = precheckedAllowedIds.has(id);
    } else {
      const guard = await checkProviderBudgetAndCircuit(db, id, nowMs);
      available = guard.allowed;
    }
    accountsById.set(id, {
      id: row.id,
      providerType: row.providerType,
      enabled: row.enabled,
      configJson: row.configJson,
      capabilitiesJson: row.capabilitiesJson,
      pauseReason: row.pauseReason,
      pausedUntil: row.pausedUntil,
      available,
    });
  }

  const fallbackAccounts: RoutingProviderAccount[] = [];
  for (const fbId of ipv6FallbackProviderIds) {
    const acc = accountsById.get(fbId);
    if (acc) {
      fallbackAccounts.push(acc);
    }
  }

  const probeCatalogByAccount = new Map<string, RoutingProbeCatalogEntry[]>();
  const selfHostedAgentsByAccount = new Map<string, RoutingSelfHostedAgent[]>();

  if (!opts?.skipCatalogAndAgents && allIds.length > 0) {
    for (const chunk of chunkArray(allIds, D1_IN_CHUNK_SIZE)) {
      const rows = await db
        .select({
          providerAccountId: probeCatalogCache.providerAccountId,
          probeCode: probeCatalogCache.probeCode,
          probeGroup: probeCatalogCache.probeGroup,
          supportsIpv6: probeCatalogCache.supportsIpv6,
          online: probeCatalogCache.online,
        })
        .from(probeCatalogCache)
        .where(inArray(probeCatalogCache.providerAccountId, chunk))
        .all();
      for (const r of rows) {
        const parsedGroup = ProbeGroupSchema.safeParse(r.probeGroup);
        if (!parsedGroup.success) continue;
        let list = probeCatalogByAccount.get(r.providerAccountId);
        if (!list) {
          list = [];
          probeCatalogByAccount.set(r.providerAccountId, list);
        }
        list.push({
          probeCode: r.probeCode,
          probeGroup: parsedGroup.data,
          supportsIpv6: r.supportsIpv6 === 1,
          online: r.online !== 0,
        });
      }
    }

    const selfHostedIds = allIds.filter(
      (id) => rawAccountsById.get(id)?.providerType === 'self_hosted',
    );
    for (const chunk of chunkArray(selfHostedIds, D1_IN_CHUNK_SIZE)) {
      const rows = await db
        .select({
          id: selfHostedAgents.id,
          providerAccountId: selfHostedAgents.providerAccountId,
          probeGroup: selfHostedAgents.probeGroup,
          supportsIpv6: selfHostedAgents.supportsIpv6,
          supportsIcmp: selfHostedAgents.supportsIcmp,
          supportsCustomSniTls: selfHostedAgents.supportsCustomSniTls,
          enabled: selfHostedAgents.enabled,
          online: selfHostedAgents.online,
        })
        .from(selfHostedAgents)
        .where(inArray(selfHostedAgents.providerAccountId, chunk))
        .all();
      for (const r of rows) {
        const parsedGroup = ProbeGroupSchema.safeParse(r.probeGroup);
        if (!parsedGroup.success) continue;
        let list = selfHostedAgentsByAccount.get(r.providerAccountId);
        if (!list) {
          list = [];
          selfHostedAgentsByAccount.set(r.providerAccountId, list);
        }
        list.push({
          id: r.id,
          probeGroup: parsedGroup.data,
          supportsIpv6: r.supportsIpv6,
          supportsIcmp: r.supportsIcmp,
          supportsCustomSniTls: r.supportsCustomSniTls,
          enabled: r.enabled,
          online: r.online,
        });
      }
    }
  }

  return {
    accountsById,
    rawAccountsById,
    fallbackAccounts,
    probeCatalogByAccount,
    selfHostedAgentsByAccount,
  };
}

export interface RefreshNodesDohOptions {
  budget: SubrequestBudget;
  maxUniqueHosts: number;
  endpoints: readonly string[];
  defaultTtlSec: number;
  nowMs: number;
  force?: boolean;
  staleBeforeMs?: number;
  fetchImpl?: typeof fetch;
  logger?: Logger;
}

export interface RefreshNodesDohResult {
  refreshedHostCount: number;
  updatedNodeCount: number;
  updatedNodesById: Map<string, typeof nodes.$inferSelect>;
  skippedDueToBudget: number;
}

function parseNodeOverrideSafe(raw: string | null | undefined): IpVersionOverride {
  const parsed = IpVersionOverrideSchema.safeParse(raw);
  return parsed.success ? parsed.data : 'auto';
}

export async function refreshNodesDoh(
  db: AppDb,
  targetNodes: ReadonlyArray<typeof nodes.$inferSelect>,
  opts: RefreshNodesDohOptions,
): Promise<RefreshNodesDohResult> {
  const updatedNodesById = new Map<string, typeof nodes.$inferSelect>();
  let refreshedHostCount = 0;
  let updatedNodeCount = 0;
  let skippedDueToBudget = 0;

  if (targetNodes.length === 0) {
    return { refreshedHostCount, updatedNodeCount, updatedNodesById, skippedDueToBudget };
  }

  // 1. Handle literal IP nodes synchronously (0 fetch!)
  const domainNodesByHost = new Map<string, Array<typeof nodes.$inferSelect>>();
  for (const node of targetNodes) {
    const normHost = normalizeHost(node.host);
    if (isValidIpv4(normHost) || isValidIpv6(normHost)) {
      if (node.detectedIpProtocol === 'unknown' || opts.force) {
        const res = resolveNodeIpProtocolFromDoh(
          {
            host: node.host,
            name: node.name,
            tags: parseStringArrayJson(node.tagsJson),
            ipVersionOverride: parseNodeOverrideSafe(node.ipVersionOverride),
          },
          { ok: true, ipv4: [], ipv6: [], minTtlSec: null },
          opts.nowMs,
          opts.defaultTtlSec,
        );
        const nextV4 = JSON.stringify(res.ipv4Addresses);
        const nextV6 = JSON.stringify(res.ipv6Addresses);
        const changed =
          node.detectedIpProtocol !== res.detectedIpProtocol ||
          node.ipProtocolSource !== res.ipProtocolSource ||
          node.dnsResolvedIpv4Json !== nextV4 ||
          node.dnsResolvedIpv6Json !== nextV6 ||
          node.dnsConflictWarning !== res.conflictWarning;
        if (changed) {
          await db
            .update(nodes)
            .set({
              detectedIpProtocol: res.detectedIpProtocol,
              ipProtocolSource: res.ipProtocolSource,
              dnsResolvedIpv4Json: nextV4,
              dnsResolvedIpv6Json: nextV6,
              dnsCheckedAt: res.checkedAt,
              dnsTtlExpiresAt: res.ttlExpiresAt,
              dnsConflictWarning: res.conflictWarning,
              updatedAt: opts.nowMs,
            })
            .where(eq(nodes.id, node.id));
          updatedNodeCount += 1;
          updatedNodesById.set(node.id, {
            ...node,
            detectedIpProtocol: res.detectedIpProtocol,
            ipProtocolSource: res.ipProtocolSource,
            dnsResolvedIpv4Json: nextV4,
            dnsResolvedIpv6Json: nextV6,
            dnsCheckedAt: res.checkedAt,
            dnsTtlExpiresAt: res.ttlExpiresAt,
            dnsConflictWarning: res.conflictWarning,
            updatedAt: opts.nowMs,
          });
        }
      }
      continue;
    }

    if (!normHost) continue;
    let bucket = domainNodesByHost.get(normHost);
    if (!bucket) {
      bucket = [];
      domainNodesByHost.set(normHost, bucket);
    }
    bucket.push(node);
  }

  if (domainNodesByHost.size === 0 || opts.maxUniqueHosts <= 0) {
    return { refreshedHostCount, updatedNodeCount, updatedNodesById, skippedDueToBudget };
  }

  // 2. Select domain hosts needing DoH refresh, prioritizing 'unknown' then oldest dnsCheckedAt
  const candidates: Array<{
    host: string;
    nodes: Array<typeof nodes.$inferSelect>;
    hasUnknown: boolean;
    oldestCheckedAt: number;
  }> = [];

  for (const [host, hostNodes] of domainNodesByHost.entries()) {
    let needsRefresh = false;
    let hasUnknown = false;
    let oldestCheckedAt = Number.MAX_SAFE_INTEGER;

    for (const n of hostNodes) {
      if (n.detectedIpProtocol === 'unknown') {
        hasUnknown = true;
      }
      const checkedAt = n.dnsCheckedAt ?? 0;
      if (checkedAt < oldestCheckedAt) {
        oldestCheckedAt = checkedAt;
      }
      if (opts.force) {
        needsRefresh = true;
      } else if (opts.staleBeforeMs !== undefined) {
        if (n.dnsCheckedAt === null || n.dnsCheckedAt < opts.staleBeforeMs) {
          needsRefresh = true;
        }
      } else {
        if (
          n.dnsCheckedAt === null ||
          n.dnsTtlExpiresAt === null ||
          n.dnsTtlExpiresAt <= opts.nowMs
        ) {
          needsRefresh = true;
        }
      }
    }

    if (needsRefresh) {
      candidates.push({ host, nodes: hostNodes, hasUnknown, oldestCheckedAt });
    }
  }

  if (candidates.length === 0) {
    return { refreshedHostCount, updatedNodeCount, updatedNodesById, skippedDueToBudget };
  }

  candidates.sort((a, b) => {
    if (a.hasUnknown !== b.hasUnknown) {
      return a.hasUnknown ? -1 : 1;
    }
    if (a.oldestCheckedAt !== b.oldestCheckedAt) {
      return a.oldestCheckedAt - b.oldestCheckedAt;
    }
    return a.host < b.host ? -1 : a.host > b.host ? 1 : 0;
  });

  const capped = candidates.slice(0, Math.max(0, Math.floor(opts.maxUniqueHosts)));

  await runWithConcurrency(capped, MAX_ADAPTER_CONCURRENCY, async (entry) => {
    if (opts.budget.remaining() < 2) {
      skippedDueToBudget += 1;
      return;
    }

    const doh = await queryDohRecords(entry.host, {
      endpoints: opts.endpoints,
      budget: opts.budget,
      fetchImpl: opts.fetchImpl,
    });

    if (doh.budgetExhausted && doh.error === 'Subrequest budget exhausted') {
      skippedDueToBudget += 1;
      return;
    }

    refreshedHostCount += 1;

    for (const node of entry.nodes) {
      // Preserve last known good protocol/IPs when a periodic/review DoH refresh hits a transient
      // DoH failure (!doh.ok), while keeping 'unknown' strictly protected and forced refreshes authoritative.
      if (!doh.ok && !opts.force && node.detectedIpProtocol !== 'unknown') {
        const warnMsg = `DoH 刷新失败（${doh.error ?? 'unknown error'}），已保留上次有效解析缓存`;
        const retryAt = opts.nowMs + 300_000;
        await db
          .update(nodes)
          .set({
            dnsCheckedAt: opts.nowMs,
            dnsTtlExpiresAt: retryAt,
            dnsConflictWarning: warnMsg,
            updatedAt: opts.nowMs,
          })
          .where(eq(nodes.id, node.id));
        updatedNodeCount += 1;
        updatedNodesById.set(node.id, {
          ...node,
          dnsCheckedAt: opts.nowMs,
          dnsTtlExpiresAt: retryAt,
          dnsConflictWarning: warnMsg,
          updatedAt: opts.nowMs,
        });
        continue;
      }

      const resolved = resolveNodeIpProtocolFromDoh(
        {
          host: node.host,
          name: node.name,
          tags: parseStringArrayJson(node.tagsJson),
          ipVersionOverride: parseNodeOverrideSafe(node.ipVersionOverride),
        },
        doh,
        opts.nowMs,
        opts.defaultTtlSec,
      );

      const nextV4 = JSON.stringify(resolved.ipv4Addresses);
      const nextV6 = JSON.stringify(resolved.ipv6Addresses);
      const changed =
        node.detectedIpProtocol !== resolved.detectedIpProtocol ||
        node.ipProtocolSource !== resolved.ipProtocolSource ||
        node.dnsResolvedIpv4Json !== nextV4 ||
        node.dnsResolvedIpv6Json !== nextV6 ||
        node.dnsConflictWarning !== resolved.conflictWarning;
      const expiredOrForced =
        opts.force === true ||
        opts.staleBeforeMs !== undefined ||
        node.dnsCheckedAt === null ||
        node.dnsTtlExpiresAt === null ||
        node.dnsTtlExpiresAt <= opts.nowMs;

      if (changed || expiredOrForced) {
        await db
          .update(nodes)
          .set({
            detectedIpProtocol: resolved.detectedIpProtocol,
            ipProtocolSource: resolved.ipProtocolSource,
            dnsResolvedIpv4Json: nextV4,
            dnsResolvedIpv6Json: nextV6,
            dnsCheckedAt: resolved.checkedAt,
            dnsTtlExpiresAt: resolved.ttlExpiresAt,
            dnsConflictWarning: resolved.conflictWarning,
            updatedAt: opts.nowMs,
          })
          .where(eq(nodes.id, node.id));

        updatedNodeCount += 1;
        updatedNodesById.set(node.id, {
          ...node,
          detectedIpProtocol: resolved.detectedIpProtocol,
          ipProtocolSource: resolved.ipProtocolSource,
          dnsResolvedIpv4Json: nextV4,
          dnsResolvedIpv6Json: nextV6,
          dnsCheckedAt: resolved.checkedAt,
          dnsTtlExpiresAt: resolved.ttlExpiresAt,
          dnsConflictWarning: resolved.conflictWarning,
          updatedAt: opts.nowMs,
        });
      }
    }
  });

  return { refreshedHostCount, updatedNodeCount, updatedNodesById, skippedDueToBudget };
}

export async function enqueueDnsRefreshChunks(
  queue: Queue,
  targetNodes: ReadonlyArray<{ id: string; host: string }>,
  opts?: { force?: boolean },
): Promise<number> {
  const uniqueDomainHosts: string[] = [];
  const seenHosts = new Set<string>();
  const nodeIdsByHost = new Map<string, string[]>();

  for (const n of targetNodes) {
    const norm = normalizeHost(n.host);
    if (!norm || isValidIpv4(norm) || isValidIpv6(norm)) {
      continue;
    }
    if (!seenHosts.has(norm)) {
      seenHosts.add(norm);
      uniqueDomainHosts.push(norm);
    }
    const ids = nodeIdsByHost.get(norm) ?? [];
    ids.push(n.id);
    nodeIdsByHost.set(norm, ids);
  }

  if (uniqueDomainHosts.length === 0) {
    return 0;
  }

  const hostChunks = chunkArray(uniqueDomainHosts, MAX_DNS_REFRESH_HOSTS_PER_CHUNK);
  const payloads: QueueDnsRefreshPayload[] = hostChunks.map((hostChunk) => ({
    type: 'queue_dns_refresh',
    nodeIds: hostChunk.flatMap((h) => nodeIdsByHost.get(h) ?? []),
    hosts: hostChunk,
    ...(opts?.force ? { force: true } : {}),
  }));

  let sentCount = 0;
  if (typeof queue.sendBatch === 'function') {
    for (const msgChunk of chunkArray(payloads, 100)) {
      await queue.sendBatch(msgChunk.map((body) => ({ body })));
      sentCount += msgChunk.length;
    }
  } else {
    for (const payload of payloads) {
      await queue.send(payload);
      sentCount += 1;
    }
  }
  return sentCount;
}

export async function handleDnsRefresh(
  env: Cloudflare.Env,
  payload: QueueDnsRefreshPayload,
  opts?: EngineExecutionOptions,
): Promise<RefreshNodesDohResult> {
  const db = createDb(env.DB);
  const logger = opts?.logger ?? defaultLogger;
  const nowMs = opts?.nowMs ?? Date.now();
  const runtime = await loadRuntimeSettings(db);

  const matchedById = new Map<string, typeof nodes.$inferSelect>();

  if (payload.nodeIds && payload.nodeIds.length > 0) {
    for (const chunk of chunkArray(payload.nodeIds, D1_IN_CHUNK_SIZE)) {
      const rows = await db.select().from(nodes).where(inArray(nodes.id, chunk)).all();
      for (const r of rows) {
        matchedById.set(r.id, r);
      }
    }
  }

  if (payload.hosts && payload.hosts.length > 0) {
    const normHosts = [...new Set(payload.hosts.map((h) => normalizeHost(h)).filter(Boolean))];
    for (const chunk of chunkArray(normHosts, D1_IN_CHUNK_SIZE)) {
      const rows = await db
        .select()
        .from(nodes)
        .where(and(eq(nodes.sourceStatus, 'active'), inArray(nodes.host, chunk)))
        .all();
      for (const r of rows) {
        matchedById.set(r.id, r);
      }
    }
  }

  const budget = new SubrequestBudget(MAX_DNS_REFRESH_SUBREQUESTS_PER_CHUNK);
  return await refreshNodesDoh(db, [...matchedById.values()], {
    budget,
    maxUniqueHosts: MAX_DNS_REFRESH_HOSTS_PER_CHUNK,
    endpoints: runtime.dohEndpoints,
    defaultTtlSec: runtime.dnsCacheDefaultTtlSec,
    nowMs,
    force: payload.force === true,
    fetchImpl: opts?.dohFetch ?? opts?.fetchImpl,
    logger,
  });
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
    const batch = await db
      .select({
        id: checkBatches.id,
        status: checkBatches.status,
        currentStage: checkBatches.currentStage,
        deadlineAt: checkBatches.deadlineAt,
        snapshotJson: checkBatches.snapshotJson,
      })
      .from(checkBatches)
      .where(eq(checkBatches.id, payload.batchId))
      .get();
    if (!batch || isTerminalBatchStatus(batch.status) || nowMs >= batch.deadlineAt) {
      return 0;
    }
    if (batch.currentStage === 'primary') {
      const snapshot = parseBatchSnapshot(batch.snapshotJson);
      if (snapshot.checkStrategy === 'quota_saver' && snapshot.stagesConfig.review.length > 0) {
        return REVIEW_DOH_MAX_HOSTS * 2;
      }
    }
    return 0;
  }
  if (payload.type === 'queue_dns_refresh') {
    const hostCount =
      payload.hosts && payload.hosts.length > 0
        ? new Set(payload.hosts.map((h) => normalizeHost(h)).filter(Boolean)).size
        : payload.nodeIds && payload.nodeIds.length > 0
          ? Math.min(MAX_DNS_REFRESH_HOSTS_PER_CHUNK, new Set(payload.nodeIds).size)
          : 0;
    return Math.min(MAX_DNS_REFRESH_SUBREQUESTS_PER_CHUNK, hostCount * 2);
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
  const fallbackIpVersion: 4 | 6 = task.targetIpVersion === 6 ? 6 : 4;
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
    ipVersion: obs.ipVersion === 4 || obs.ipVersion === 6 ? obs.ipVersion : fallbackIpVersion,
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
      const targetIpVersion: 4 | 6 = task.targetIpVersion === 6 ? 6 : 4;

      const submitReq: SubmitCheckRequest = {
        idempotencyKey: task.idempotencyKey,
        checkType: task.checkType as CheckType,
        targetHost: task.targetHost,
        targetPort: task.targetPort ?? undefined,
        targetSni: task.targetSni ?? undefined,
        ipVersion: targetIpVersion,
        resolvedTargetIp: task.resolvedTargetIp ?? null,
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
        const groupKey = `${task.providerAccountId}\u0000${task.checkType}\u0000${task.targetIpVersion === 6 ? 6 : 4}\u0000${task.probeSelectionJson}`;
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
          const targetIpVersion: 4 | 6 = t.targetIpVersion === 6 ? 6 : 4;
          return {
            idempotencyKey: t.idempotencyKey,
            checkType: t.checkType as CheckType,
            targetHost: t.targetHost,
            targetPort: t.targetPort ?? undefined,
            targetSni: t.targetSni ?? undefined,
            ipVersion: targetIpVersion,
            resolvedTargetIp: t.resolvedTargetIp ?? null,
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
  failedPairs: ReadonlyArray<{
    providerAccountId: string;
    probeGroup: ProbeGroup;
    ipFamily: 4 | 6;
  }>,
  existingControlKeys: ReadonlySet<string>,
  ipv6FallbackProviderIds: readonly string[],
  nowMs: number,
): Promise<{ tasks: CheckTaskInsert[]; chunkables: ChunkableTask[] }> {
  const uniquePairs = new Map<
    string,
    { providerAccountId: string; probeGroup: ProbeGroup; ipFamily: 4 | 6 }
  >();
  for (const pair of failedPairs) {
    const key = `${pair.providerAccountId}:${pair.probeGroup}:v${pair.ipFamily}`;
    if (!existingControlKeys.has(key) && !uniquePairs.has(key)) {
      uniquePairs.set(key, pair);
    }
  }

  if (uniquePairs.size === 0) {
    return { tasks: [], chunkables: [] };
  }

  const v4Pairs: Array<{ providerAccountId: string; probeGroup: ProbeGroup }> = [];
  const v6Pairs: Array<{ providerAccountId: string; probeGroup: ProbeGroup }> = [];
  for (const pair of uniquePairs.values()) {
    if (pair.ipFamily === 6) {
      v6Pairs.push({ providerAccountId: pair.providerAccountId, probeGroup: pair.probeGroup });
    } else {
      v4Pairs.push({ providerAccountId: pair.providerAccountId, probeGroup: pair.probeGroup });
    }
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
  // selected node ID per failed probeGroup from probe_catalog_cache so IPv4 control checks do
  // not re-run the entire selectedNodeIds list once per ISP (burning 3x-6x credits).
  const btSelectedIdsByAccount = new Map<string, string[]>();
  if (v4Pairs.length > 0) {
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

  for (const { providerAccountId, probeGroup } of v4Pairs) {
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
      `${batch.id}|${providerAccountId}|${targetKey}|tcping|control|4`,
    );
    const taskId = `task_${crypto.randomUUID()}`;
    const normControlHost = normalizeHost(target.host);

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
      targetIpVersion: 4,
      resolvedTargetIp: isValidIpv4(normControlHost) ? normControlHost : null,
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
      `${batch.id}|${providerAccountId}|${targetKey}|tcping|control|4`,
    );
    const taskId = `task_${crypto.randomUUID()}`;
    const normControlHost = normalizeHost(target.host);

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
      targetIpVersion: 4,
      resolvedTargetIp: isValidIpv4(normControlHost) ? normControlHost : null,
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

  // IPv6 control targets (Spec §6.2.5): domesticV6 / overseasV6 + per-group IPv6 fallback routing
  if (v6Pairs.length > 0) {
    const v6PrimaryIds = [...new Set(v6Pairs.map((p) => p.providerAccountId))];
    const ipv6Ctx = await loadIpv6RoutingContext(
      db,
      v6PrimaryIds,
      ipv6FallbackProviderIds,
      nowMs,
      allowedProviderIds,
    );

    // Precompute single IPv6 probe node per (bt_probe account, probeGroup) to avoid multi-node credit burn
    const btV6ControlNodeByAccountGroup = new Map<string, string>();
    for (const [accId, rawAcc] of ipv6Ctx.rawAccountsById.entries()) {
      if (rawAcc.providerType !== 'bt_probe') {
        continue;
      }
      let cfg: Record<string, unknown> = {};
      try {
        const parsed = JSON.parse(rawAcc.configJson);
        if (isPlainObject(parsed)) {
          cfg = parsed;
        }
      } catch {
        cfg = {};
      }
      const explicitV6Set = new Set(extractProviderIpv6SupportedProbeCodes(cfg, 'bt_probe'));
      const catalogEntries = ipv6Ctx.probeCatalogByAccount.get(accId) ?? [];
      for (const entry of catalogEntries) {
        if (entry.online === false || entry.online === 0) {
          continue;
        }
        const normCode = entry.probeCode.trim().toLowerCase().startsWith('bt:')
          ? entry.probeCode.trim().slice(3).trim()
          : entry.probeCode.trim();
        if (!normCode) continue;
        const isV6Capable =
          entry.supportsIpv6 === true ||
          entry.supportsIpv6 === 1 ||
          explicitV6Set.has(normCode);
        if (!isV6Capable) continue;
        const k = `${accId}:${entry.probeGroup}`;
        if (!btV6ControlNodeByAccountGroup.has(k)) {
          btV6ControlNodeByAccountGroup.set(k, normCode);
        }
      }
    }

    const createdV6ControlKeys = new Set<string>();
    for (const { providerAccountId, probeGroup } of v6Pairs) {
      const zone: 'domestic' | 'overseas' = isDomesticProbeGroup(probeGroup)
        ? 'domestic'
        : 'overseas';
      const targetList =
        zone === 'domestic'
          ? snapshot.controlTargets.domesticV6
          : snapshot.controlTargets.overseasV6;
      const target =
        targetList[0] ??
        (zone === 'domestic'
          ? DEFAULT_CONTROL_TARGETS.domesticV6[0]!
          : DEFAULT_CONTROL_TARGETS.overseasV6[0]!);
      const normControlHost = normalizeHost(target.host);
      const resolvedTargetIp = isValidIpv6(normControlHost) ? normControlHost : null;

      const routedList = routeTaskForIpVersion(
        {
          providerAccountId,
          checkType: 'tcping',
          targetHost: target.host,
          targetPort: target.port,
          targetSni: null,
          targetIpVersion: 6,
          resolvedTargetIp,
          probeSelection: {
            groups: [probeGroup],
            limitPerGroup: 1,
            ipVersion: 6,
          },
        },
        ipv6Ctx.accountsById.get(providerAccountId),
        [],
        ipv6Ctx.probeCatalogByAccount,
        ipv6Ctx.selfHostedAgentsByAccount,
        nowMs,
      );

      for (const routed of routedList) {
        const routedKey = `${routed.providerAccountId}:${probeGroup}:v6`;
        if (existingControlKeys.has(routedKey) || createdV6ControlKeys.has(routedKey)) {
          continue;
        }
        createdV6ControlKeys.add(routedKey);

        const routedAccount = ipv6Ctx.rawAccountsById.get(routed.providerAccountId);
        if (!routedAccount) {
          continue;
        }

        const matchedBtV6NodeId =
          routedAccount.providerType === 'bt_probe'
            ? btV6ControlNodeByAccountGroup.get(`${routed.providerAccountId}:${probeGroup}`)
            : undefined;
        const probeSelection: ProbeSelection = matchedBtV6NodeId
          ? {
              groups: [probeGroup],
              probeCodes: [matchedBtV6NodeId],
              limitPerGroup: 1,
              ipVersion: 6,
            }
          : {
              groups: [probeGroup],
              limitPerGroup: 1,
              ipVersion: 6,
            };

        const targetKey = `control:${zone}:v6:${probeGroup}:${target.host.toLowerCase()}:${target.port}`;
        const idempotencyKey = await sha256Hex(
          `${batch.id}|${routed.providerAccountId}|${targetKey}|tcping|control|6`,
        );
        const taskId = `task_${crypto.randomUUID()}`;

        tasks.push({
          id: taskId,
          batchId: batch.id,
          providerAccountId: routed.providerAccountId,
          targetKey,
          checkType: 'tcping',
          phase: 'control',
          targetHost: target.host,
          targetPort: target.port,
          targetSni: null,
          targetIpVersion: 6,
          resolvedTargetIp,
          probeSelectionJson: JSON.stringify(probeSelection),
          idempotencyKey,
          stage: 'pending_submit',
          deadlineAt: batch.deadlineAt,
          updatedAt: nowMs,
        });
        chunkables.push({
          id: taskId,
          estimatedSubrequests: estimateTaskSubrequests(routedAccount.providerType, probeSelection),
        });
      }
    }
  }

  return { tasks, chunkables };
}

function auxObservationMatchesNode(
  obs: typeof probeObservations.$inferSelect,
  node: BatchNodeSnapshot,
): boolean {
  return obs.checkType === 'tcping' && obs.targetKey.startsWith(`aux:${node.endpointKey}|p:`);
}

function toVerdictObservationInput(
  obs: typeof probeObservations.$inferSelect,
  taskById: ReadonlyMap<string, CheckTaskRow>,
): VerdictObservationInput {
  const parentTask = taskById.get(obs.taskId);
  const ipVersion: 4 | 6 | null =
    obs.ipVersion === 4 || obs.ipVersion === 6
      ? obs.ipVersion
      : parentTask?.targetIpVersion === 6
        ? 6
        : parentTask?.targetIpVersion === 4
          ? 4
          : null;
  return {
    probeCode: obs.probeCode,
    probeGroup: (ProbeGroupSchema.safeParse(obs.probeGroup).success
      ? obs.probeGroup
      : 'other') as ProbeGroup,
    probeLabel: obs.probeLabel,
    ipVersion,
    resolvedIp: obs.resolvedIp,
    connectedIpKnown: obs.connectedIpKnown !== 0,
    success: obs.success === 1,
    lossPct: obs.lossPct,
    rttMinMs: obs.rttMinMs,
    rttAvgMs: obs.rttAvgMs,
    rttMaxMs: obs.rttMaxMs,
    tlsCertSubject: obs.tlsCertSubject,
    errorClass: (obs.errorClass ?? 'none') as ObservationErrorClass,
    errorDetail: obs.errorDetail,
    observedAt: obs.observedAt,
    checkType: (CheckTypeSchema.safeParse(obs.checkType).success
      ? obs.checkType
      : 'tcping') as CheckType,
    providerAccountId: obs.providerAccountId,
    targetKey: obs.targetKey,
    targetPort: parentTask?.targetPort ?? null,
    phase: parentTask?.phase ?? null,
  };
}

function computeControlHealthByGroup(
  controlTasks: ReadonlyArray<CheckTaskRow>,
  controlObs: ReadonlyArray<typeof probeObservations.$inferSelect>,
  taskById: ReadonlyMap<string, CheckTaskRow>,
): ControlHealthMap {
  // Compute controlHealthByGroup from phase = 'control' observations using IP-family-qualified keys
  // (`${provider}:${group}:v4` / `:v6`) plus legacy unversioned keys for backwards compatibility.
  const controlObsByFamilyKey = new Map<string, Array<typeof probeObservations.$inferSelect>>();
  const legacyControlObsByKey = new Map<
    string,
    {
      v4: Array<typeof probeObservations.$inferSelect>;
      v6: Array<typeof probeObservations.$inferSelect>;
    }
  >();

  for (const obs of controlObs) {
    const parentTask = taskById.get(obs.taskId);
    const ipFamily: 4 | 6 =
      obs.ipVersion === 6 || (obs.ipVersion === null && parentTask?.targetIpVersion === 6)
        ? 6
        : 4;
    const familyKey = `${obs.providerAccountId}:${obs.probeGroup}:v${ipFamily}`;
    const list = controlObsByFamilyKey.get(familyKey) ?? [];
    list.push(obs);
    controlObsByFamilyKey.set(familyKey, list);

    const legacyKey = `${obs.providerAccountId}:${obs.probeGroup}`;
    let legacyBucket = legacyControlObsByKey.get(legacyKey);
    if (!legacyBucket) {
      legacyBucket = { v4: [], v6: [] };
      legacyControlObsByKey.set(legacyKey, legacyBucket);
    }
    if (ipFamily === 6) {
      legacyBucket.v6.push(obs);
    } else {
      legacyBucket.v4.push(obs);
    }
  }

  const controlHealthRecord: Record<string, boolean> = {};
  for (const [key, list] of controlObsByFamilyKey.entries()) {
    controlHealthRecord[key] = list.some((o) => o.success === 1 && o.errorClass !== 'probe_error');
  }
  for (const [legacyKey, bucket] of legacyControlObsByKey.entries()) {
    const preferredList = bucket.v4.length > 0 ? bucket.v4 : bucket.v6;
    controlHealthRecord[legacyKey] = preferredList.some(
      (o) => o.success === 1 && o.errorClass !== 'probe_error',
    );
  }
  for (const ct of controlTasks) {
    if (ct.errorCode === 'PROBE_UNAVAILABLE') {
      const ipFamily: 4 | 6 = ct.targetIpVersion === 6 ? 6 : 4;
      const sel = parseProbeSelectionSafe(ct.probeSelectionJson);
      for (const g of sel.groups ?? []) {
        const familyKey = `${ct.providerAccountId}:${g}:v${ipFamily}`;
        if (!Object.prototype.hasOwnProperty.call(controlHealthRecord, familyKey)) {
          controlHealthRecord[familyKey] = false;
        }
        const legacyKey = `${ct.providerAccountId}:${g}`;
        if (!Object.prototype.hasOwnProperty.call(controlHealthRecord, legacyKey)) {
          controlHealthRecord[legacyKey] = false;
        }
      }
    }
  }
  return controlHealthRecord;
}

function isControlFailedForObs(
  controlHealthByGroup: ControlHealthMap,
  providerAccountId: string,
  probeGroup: string,
  ipFamily: 4 | 6,
): boolean {
  const legacyKey = `${providerAccountId}:${probeGroup}`;
  const familyKey = `${legacyKey}:v${ipFamily}`;
  if (Object.prototype.hasOwnProperty.call(controlHealthByGroup, familyKey)) {
    return controlHealthByGroup[familyKey] === false;
  }
  const oppositeKey = `${legacyKey}:v${ipFamily === 4 ? 6 : 4}`;
  if (Object.prototype.hasOwnProperty.call(controlHealthByGroup, oppositeKey)) {
    return false;
  }
  return controlHealthByGroup[legacyKey] === false;
}

function resolveNodeExpectedIpFamilies(
  node: BatchNodeSnapshot,
  nodeTasks: ReadonlyArray<CheckTaskRow>,
  snapshot: BatchSnapshot,
  effectiveDualStackPolicy: DualStackPolicy,
): Array<4 | 6> | undefined {
  const families = new Set<4 | 6>();
  for (const t of nodeTasks) {
    if (t.checkType === 'tcping' && (t.phase === 'primary' || t.phase === 'review')) {
      families.add(t.targetIpVersion === 6 ? 6 : 4);
    }
  }

  if (node.detectedIpProtocol !== undefined || node.ipVersionOverride !== undefined) {
    const nodeVersions = resolveNodeEffectiveIpVersionsForBatch(node, effectiveDualStackPolicy);
    const activeEntries =
      snapshot.checkStrategy === 'full' || nodeTasks.some((t) => t.phase === 'review')
        ? [...snapshot.stagesConfig.primary, ...snapshot.stagesConfig.review]
        : [...snapshot.stagesConfig.primary];
    const tcpEntries = activeEntries.filter((e) => e.checkTypes.includes('tcping'));
    if (tcpEntries.length > 0) {
      for (const entry of tcpEntries) {
        for (const v of intersectIpVersions(nodeVersions, entry.probeSelection.ipVersion)) {
          families.add(v);
        }
      }
    } else if (families.size === 0) {
      for (const v of nodeVersions) {
        families.add(v);
      }
    }
  }

  if (families.size === 0) {
    return undefined;
  }
  const out: Array<4 | 6> = [];
  if (families.has(4)) out.push(4);
  if (families.has(6)) out.push(6);
  return out;
}

function isBtDomesticNodeId(code: string): boolean {
  const norm = normalizeCodeForProvider('bt_probe', code);
  return /^[1-9]\d*$/.test(norm);
}

function isBtOverseasNodeId(code: string): boolean {
  const norm = normalizeCodeForProvider('bt_probe', code);
  return /^-[1-9]\d*$/.test(norm);
}

function isBtValidQueryNodeId(code: string): boolean {
  const norm = normalizeCodeForProvider('bt_probe', code);
  return /^-?[1-9]\d*$/.test(norm);
}

interface MainlandProbeLookupContext {
  accountsById: Map<string, ProviderAccountRow>;
  probeCatalogByAccount: Map<string, RoutingProbeCatalogEntry[]>;
  selfHostedAgentsByAccount: Map<string, RoutingSelfHostedAgent[]>;
}

async function loadMainlandProbeLookupContext(
  db: AppDb,
  snapshot: BatchSnapshot,
  allTasks: ReadonlyArray<CheckTaskRow>,
): Promise<MainlandProbeLookupContext> {
  const accountIdSet = new Set<string>();
  const stageEntries = [...snapshot.stagesConfig.primary, ...snapshot.stagesConfig.review];
  let anyUsesProbeCodes = false;

  for (const entry of stageEntries) {
    if (!entry.checkTypes.includes('tcping')) continue;
    accountIdSet.add(entry.providerAccountId);
    if (entry.probeSelection.probeCodes && entry.probeSelection.probeCodes.length > 0) {
      anyUsesProbeCodes = true;
    }
  }
  for (const t of allTasks) {
    if (t.checkType !== 'tcping' || (t.phase !== 'primary' && t.phase !== 'review')) continue;
    accountIdSet.add(t.providerAccountId);
    const sel = parseProbeSelectionSafe(t.probeSelectionJson);
    if (sel.probeCodes && sel.probeCodes.length > 0) {
      anyUsesProbeCodes = true;
    }
  }

  const accountIds = [...accountIdSet];
  const accountsById =
    accountIds.length > 0 ? await loadProviderAccountsMap(db, accountIds) : new Map();
  const probeCatalogByAccount = new Map<string, RoutingProbeCatalogEntry[]>();
  const selfHostedAgentsByAccount = new Map<string, RoutingSelfHostedAgent[]>();

  const selfHostedIds: string[] = [];
  const catalogIds: string[] = [];
  for (const [id, acc] of accountsById.entries()) {
    if (acc.providerType === 'self_hosted') {
      selfHostedIds.push(id);
    } else if (acc.providerType === 'bt_probe' || acc.providerType === 'tcptest') {
      catalogIds.push(id);
    }
  }

  if (selfHostedIds.length > 0) {
    for (const chunk of chunkArray(selfHostedIds, D1_IN_CHUNK_SIZE)) {
      const rows = await db
        .select({
          id: selfHostedAgents.id,
          providerAccountId: selfHostedAgents.providerAccountId,
          probeGroup: selfHostedAgents.probeGroup,
          supportsIpv6: selfHostedAgents.supportsIpv6,
          supportsIcmp: selfHostedAgents.supportsIcmp,
          supportsCustomSniTls: selfHostedAgents.supportsCustomSniTls,
          enabled: selfHostedAgents.enabled,
          online: selfHostedAgents.online,
        })
        .from(selfHostedAgents)
        .where(inArray(selfHostedAgents.providerAccountId, chunk))
        .all();
      for (const row of rows) {
        const parsedGroup = ProbeGroupSchema.safeParse(row.probeGroup);
        if (!parsedGroup.success) continue;
        const list = selfHostedAgentsByAccount.get(row.providerAccountId) ?? [];
        list.push({
          id: row.id,
          probeGroup: parsedGroup.data,
          supportsIpv6: row.supportsIpv6,
          supportsIcmp: row.supportsIcmp,
          supportsCustomSniTls: row.supportsCustomSniTls,
          enabled: row.enabled,
          online: row.online,
        });
        selfHostedAgentsByAccount.set(row.providerAccountId, list);
      }
    }
  }

  if (catalogIds.length > 0 && (anyUsesProbeCodes || stageEntries.some((e) => !e.probeSelection.groups?.length))) {
    for (const chunk of chunkArray(catalogIds, D1_IN_CHUNK_SIZE)) {
      const rows = await db
        .select({
          providerAccountId: probeCatalogCache.providerAccountId,
          probeCode: probeCatalogCache.probeCode,
          probeGroup: probeCatalogCache.probeGroup,
          supportsIpv6: probeCatalogCache.supportsIpv6,
          online: probeCatalogCache.online,
        })
        .from(probeCatalogCache)
        .where(inArray(probeCatalogCache.providerAccountId, chunk))
        .all();
      for (const row of rows) {
        const parsedGroup = ProbeGroupSchema.safeParse(row.probeGroup);
        if (!parsedGroup.success) continue;
        const list = probeCatalogByAccount.get(row.providerAccountId) ?? [];
        list.push({
          probeCode: row.probeCode,
          probeGroup: parsedGroup.data,
          supportsIpv6: row.supportsIpv6,
          online: row.online,
        });
        probeCatalogByAccount.set(row.providerAccountId, list);
      }
    }
  }

  return { accountsById, probeCatalogByAccount, selfHostedAgentsByAccount };
}

function classifySelectionForMainlandProbes(
  providerAccountId: string,
  sel: ProbeSelection,
  lookupCtx: MainlandProbeLookupContext,
): 'yes' | 'no' | 'ambiguous' {
  const groups = sel.groups ?? [];
  const rawCodes = (sel.probeCodes ?? []).map((c) => c.trim()).filter((c) => c.length > 0);

  if (groups.some(isDomesticProbeGroup)) {
    return 'yes';
  }

  const acc = lookupCtx.accountsById.get(providerAccountId);
  const pType = acc?.providerType ?? '';

  if (rawCodes.length > 0) {
    const codeToGroup = new Map<string, ProbeGroup>();
    for (const entry of lookupCtx.probeCatalogByAccount.get(providerAccountId) ?? []) {
      const raw = entry.probeCode.trim();
      const norm = normalizeCodeForProvider(pType, raw);
      if (raw) codeToGroup.set(raw, entry.probeGroup);
      if (norm) codeToGroup.set(norm, entry.probeGroup);
    }
    for (const agent of lookupCtx.selfHostedAgentsByAccount.get(providerAccountId) ?? []) {
      codeToGroup.set(agent.id, agent.probeGroup);
    }

    let allMappedNonDomestic = true;
    for (const rawCode of rawCodes) {
      const norm = normalizeCodeForProvider(pType, rawCode);
      const mapped = codeToGroup.get(rawCode) ?? codeToGroup.get(norm);
      if (mapped) {
        if (isDomesticProbeGroup(mapped)) {
          return 'yes';
        }
        continue;
      }
      if (pType === 'bt_probe') {
        if (isBtDomesticNodeId(norm)) {
          return 'yes';
        }
        if (isBtOverseasNodeId(norm)) {
          continue;
        }
      }
      allMappedNonDomestic = false;
    }

    if (allMappedNonDomestic) {
      return 'no';
    }
    return 'ambiguous';
  }

  if (groups.length > 0) {
    return 'no';
  }

  // Neither groups nor probeCodes specified: inspect provider defaults
  if (pType === 'bt_probe' && acc) {
    const selectedIds = extractBtProbeDefaultNodeIds(parseAccountConfigSafe(acc.configJson));
    if (selectedIds.some(isBtDomesticNodeId)) {
      return 'yes';
    }
    if (selectedIds.length > 0 && selectedIds.every(isBtOverseasNodeId)) {
      return 'no';
    }
    const catalog = lookupCtx.probeCatalogByAccount.get(providerAccountId) ?? [];
    if (catalog.length > 0) {
      return catalog.some((c) => isDomesticProbeGroup(c.probeGroup)) ? 'yes' : 'no';
    }
    // bt_probe defaults to CN probes (['cn_ct']) when groups/selectedNodeIds are omitted
    return 'yes';
  }

  if (pType === 'tcptest') {
    const catalog = lookupCtx.probeCatalogByAccount.get(providerAccountId) ?? [];
    if (catalog.length > 0) {
      return catalog.some((c) => isDomesticProbeGroup(c.probeGroup)) ? 'yes' : 'no';
    }
    return 'yes';
  }

  if (pType === 'self_hosted') {
    const agents = lookupCtx.selfHostedAgentsByAccount.get(providerAccountId) ?? [];
    if (agents.length > 0) {
      return agents.some((a) => isDomesticProbeGroup(a.probeGroup)) ? 'yes' : 'no';
    }
  }

  return 'ambiguous';
}

function resolveNodeConfiguredMainlandProbes(
  node: BatchNodeSnapshot,
  nodeTasks: ReadonlyArray<CheckTaskRow>,
  matchedObs: ReadonlyArray<typeof probeObservations.$inferSelect>,
  snapshot: BatchSnapshot,
  effectiveDualStackPolicy: DualStackPolicy,
  lookupCtx: MainlandProbeLookupContext,
): boolean | undefined {
  for (const o of matchedObs) {
    if (o.checkType === 'tcping') {
      const parsed = ProbeGroupSchema.safeParse(o.probeGroup);
      if (parsed.success && isDomesticProbeGroup(parsed.data)) {
        return true;
      }
    }
  }

  const nodeTcpTasks = nodeTasks.filter(
    (t) => t.checkType === 'tcping' && (t.phase === 'primary' || t.phase === 'review'),
  );
  const reviewActiveForNode =
    snapshot.checkStrategy === 'full' || nodeTasks.some((t) => t.phase === 'review');

  const rawStageEntries = snapshot.enabledCheckTypes.includes('tcping')
    ? (reviewActiveForNode
        ? [...snapshot.stagesConfig.primary, ...snapshot.stagesConfig.review]
        : [...snapshot.stagesConfig.primary]
      ).filter((e) => e.checkTypes.includes('tcping'))
    : [];

  let activeStageEntries = rawStageEntries;
  if (
    rawStageEntries.length > 0 &&
    (node.detectedIpProtocol !== undefined || node.ipVersionOverride !== undefined)
  ) {
    const nodeVersions = resolveNodeEffectiveIpVersionsForBatch(node, effectiveDualStackPolicy);
    if (nodeVersions.length > 0) {
      activeStageEntries = rawStageEntries.filter(
        (e) => intersectIpVersions(nodeVersions, e.probeSelection.ipVersion).length > 0,
      );
    }
  }

  if (nodeTcpTasks.length === 0 && activeStageEntries.length === 0) {
    return undefined;
  }

  let sawAmbiguous = false;

  for (const entry of activeStageEntries) {
    const cls = classifySelectionForMainlandProbes(
      entry.providerAccountId,
      entry.probeSelection,
      lookupCtx,
    );
    if (cls === 'yes') {
      return true;
    }
    if (cls === 'ambiguous') {
      sawAmbiguous = true;
    }
  }

  for (const t of nodeTcpTasks) {
    const sel = parseProbeSelectionSafe(t.probeSelectionJson);
    const cls = classifySelectionForMainlandProbes(t.providerAccountId, sel, lookupCtx);
    if (cls === 'yes') {
      return true;
    }
    if (cls === 'ambiguous') {
      sawAmbiguous = true;
    }
  }

  return sawAmbiguous ? undefined : false;
}

/**
 * Same-IP pinning priority per (node, targetIpVersion) (Spec §5.4.2):
 * 1) resolvedIp from a successful overseas TCPing observation in this batch
 * 2) node DoH cache first IP for that family (or literal host IP)
 * 3) node.host
 */
function resolvePinnedIpForBlockDiagnose(
  node: BatchNodeSnapshot,
  targetIpVersion: 4 | 6,
  nodeObs: ReadonlyArray<typeof probeObservations.$inferSelect>,
  taskById: ReadonlyMap<string, CheckTaskRow>,
): string {
  for (const obs of nodeObs) {
    if (
      obs.checkType !== 'tcping' ||
      obs.targetKey !== node.endpointKey ||
      obs.probeGroup !== 'overseas' ||
      obs.success !== 1 ||
      obs.errorClass === 'probe_error' ||
      !obs.resolvedIp
    ) {
      continue;
    }
    const parentTask = taskById.get(obs.taskId);
    const obsFamily: 4 | 6 =
      obs.ipVersion === 6 || (obs.ipVersion === null && parentTask?.targetIpVersion === 6)
        ? 6
        : 4;
    if (obsFamily !== targetIpVersion) {
      continue;
    }
    const normIp = normalizeHost(obs.resolvedIp);
    if (targetIpVersion === 6 ? isValidIpv6(normIp) : isValidIpv4(normIp)) {
      return normIp;
    }
  }

  const cachedOrLiteral = resolveNodeTargetIpForVersion(node, targetIpVersion);
  if (cachedOrLiteral) {
    return cachedOrLiteral;
  }

  return node.host;
}

function getBatchIcmpStatsForNodeFamily(
  node: BatchNodeSnapshot,
  targetIpVersion: 4 | 6,
  nodeObs: ReadonlyArray<typeof probeObservations.$inferSelect>,
  taskById: ReadonlyMap<string, CheckTaskRow>,
  controlHealthByGroup: ControlHealthMap,
): { cnTotal: number; cnSuccess: number; osTotal: number; osSuccess: number } {
  const icmpTargetKey = node.host.toLowerCase();
  let cnTotal = 0;
  let cnSuccess = 0;
  let osTotal = 0;
  let osSuccess = 0;

  for (const obs of nodeObs) {
    if (
      obs.checkType !== 'icmp_ping' ||
      obs.targetKey !== icmpTargetKey ||
      obs.errorClass === 'probe_error'
    ) {
      continue;
    }
    const parentTask = taskById.get(obs.taskId);
    const obsFamily: 4 | 6 =
      obs.ipVersion === 6 || (obs.ipVersion === null && parentTask?.targetIpVersion === 6)
        ? 6
        : 4;
    if (obsFamily !== targetIpVersion) {
      continue;
    }
    if (isControlFailedForObs(controlHealthByGroup, obs.providerAccountId, obs.probeGroup, obsFamily)) {
      continue;
    }
    const parsedGroup = ProbeGroupSchema.safeParse(obs.probeGroup);
    if (!parsedGroup.success) {
      continue;
    }
    if (isDomesticProbeGroup(parsedGroup.data)) {
      cnTotal += 1;
      if (obs.success === 1) {
        cnSuccess += 1;
      }
    } else if (parsedGroup.data === 'overseas') {
      osTotal += 1;
      if (obs.success === 1) {
        osSuccess += 1;
      }
    }
  }

  return { cnTotal, cnSuccess, osTotal, osSuccess };
}

function getBatchAuxStatsForTargetKey(
  targetKey: string,
  targetIpVersion: 4 | 6,
  nodeObs: ReadonlyArray<typeof probeObservations.$inferSelect>,
  taskById: ReadonlyMap<string, CheckTaskRow>,
  controlHealthByGroup: ControlHealthMap,
): { cnTotal: number; osTotal: number } {
  let cnTotal = 0;
  let osTotal = 0;

  for (const obs of nodeObs) {
    if (
      obs.checkType !== 'tcping' ||
      obs.targetKey !== targetKey ||
      obs.errorClass === 'probe_error'
    ) {
      continue;
    }
    const parentTask = taskById.get(obs.taskId);
    const obsFamily: 4 | 6 =
      obs.ipVersion === 6 || (obs.ipVersion === null && parentTask?.targetIpVersion === 6)
        ? 6
        : 4;
    if (obsFamily !== targetIpVersion) {
      continue;
    }
    if (isControlFailedForObs(controlHealthByGroup, obs.providerAccountId, obs.probeGroup, obsFamily)) {
      continue;
    }
    const parsedGroup = ProbeGroupSchema.safeParse(obs.probeGroup);
    if (!parsedGroup.success) {
      continue;
    }
    if (isDomesticProbeGroup(parsedGroup.data)) {
      cnTotal += 1;
    } else if (parsedGroup.data === 'overseas') {
      osTotal += 1;
    }
  }

  return { cnTotal, osTotal };
}

function getEligibleSelfHostedAgentsForGroup(
  agents: ReadonlyArray<RoutingSelfHostedAgent>,
  group: ProbeGroup,
  checkType: 'icmp_ping' | 'tcping',
  targetIpVersion: 4 | 6,
): RoutingSelfHostedAgent[] {
  return agents.filter((agent) => {
    const isEnabled =
      agent.enabled === undefined ? true : agent.enabled === true || agent.enabled === 1;
    const isOnline = agent.online === true || agent.online === 1;
    if (!isEnabled || !isOnline || agent.probeGroup !== group) {
      return false;
    }
    if (checkType === 'icmp_ping' && !(agent.supportsIcmp === true || agent.supportsIcmp === 1)) {
      return false;
    }
    if (targetIpVersion === 6 && !(agent.supportsIpv6 === true || agent.supportsIpv6 === 1)) {
      return false;
    }
    return true;
  });
}

function accountSupportsDiagnosticGroup(
  accountId: string,
  group: ProbeGroup,
  checkType: 'icmp_ping' | 'tcping',
  targetIpVersion: 4 | 6,
  targetHost: string,
  resolvedTargetIp: string,
  routingCtx: Ipv6RoutingContext,
  nowMs: number,
): boolean {
  const acc = routingCtx.accountsById.get(accountId);
  const rawAcc = routingCtx.rawAccountsById.get(accountId);
  if (!acc || !rawAcc || !isRoutingAccountAvailable(acc, nowMs)) {
    return false;
  }

  const caps = parseAccountCapabilities(rawAcc);
  if (checkType === 'icmp_ping' && !caps.supportsIcmpPing) {
    return false;
  }
  if (checkType === 'tcping' && !caps.supportsTcpPing) {
    return false;
  }

  if (rawAcc.providerType === 'self_hosted') {
    const agents = routingCtx.selfHostedAgentsByAccount.get(accountId) ?? [];
    return (
      getEligibleSelfHostedAgentsForGroup(agents, group, checkType, targetIpVersion).length > 0
    );
  }

  // For bt_probe with empty probe_catalog_cache and configured selectedNodeIds, enforce sign-based
  // region matching (negative = overseas, positive = domestic CN) across both IPv4 & IPv6 so a
  // CN-only bt_probe account is never picked as an overseas fallback (or vice versa).
  if (rawAcc.providerType === 'bt_probe') {
    const catalog = routingCtx.probeCatalogByAccount.get(accountId) ?? [];
    if (catalog.length === 0) {
      const selectedIds = extractBtProbeDefaultNodeIds(parseAccountConfigSafe(rawAcc.configJson));
      if (selectedIds.length > 0) {
        if (group === 'overseas' && !selectedIds.some(isBtOverseasNodeId)) {
          return false;
        }
        if (isDomesticProbeGroup(group) && !selectedIds.some(isBtDomesticNodeId)) {
          return false;
        }
      }
    }
  }

  if (targetIpVersion === 6) {
    const routed = routeTaskForIpVersion(
      {
        providerAccountId: accountId,
        checkType,
        targetHost,
        targetPort: null,
        targetSni: null,
        targetIpVersion: 6,
        resolvedTargetIp,
        probeSelection: { groups: [group], limitPerGroup: 1, ipVersion: 6 },
      },
      acc,
      [],
      routingCtx.probeCatalogByAccount,
      routingCtx.selfHostedAgentsByAccount,
      nowMs,
    );
    return routed.length > 0;
  }

  if (rawAcc.providerType === 'bt_probe' || rawAcc.providerType === 'tcptest') {
    const catalog = routingCtx.probeCatalogByAccount.get(accountId) ?? [];
    if (catalog.length > 0) {
      return catalog.some(
        (entry) =>
          (entry.online === undefined || entry.online === true || entry.online === 1) &&
          entry.probeGroup === group,
      );
    }
  }

  return true;
}

function pinDiagnosticProbeSelection(
  accountId: string,
  groups: readonly ProbeGroup[],
  checkType: 'icmp_ping' | 'tcping',
  targetIpVersion: 4 | 6,
  routingCtx: Ipv6RoutingContext,
  observedProbeCodesByAccountGroup?: ReadonlyMap<string, string[]>,
): ProbeSelection {
  const uniqueGroups = [...new Set(groups)];
  const rawAcc = routingCtx.rawAccountsById.get(accountId);
  if (!rawAcc) {
    return { groups: uniqueGroups, limitPerGroup: 1, ipVersion: targetIpVersion };
  }

  if (rawAcc.providerType === 'self_hosted') {
    const agents = routingCtx.selfHostedAgentsByAccount.get(accountId) ?? [];
    const pinnedAgentIds: string[] = [];
    const matchedGroups: ProbeGroup[] = [];
    for (const group of uniqueGroups) {
      const eligible = getEligibleSelfHostedAgentsForGroup(
        agents,
        group,
        checkType,
        targetIpVersion,
      );
      if (eligible.length > 0) {
        matchedGroups.push(group);
        if (!pinnedAgentIds.includes(eligible[0]!.id)) {
          pinnedAgentIds.push(eligible[0]!.id);
        }
      }
    }
    return pinnedAgentIds.length > 0
      ? {
          groups: matchedGroups,
          probeCodes: pinnedAgentIds,
          limitPerGroup: 1,
          ipVersion: targetIpVersion,
        }
      : { groups: uniqueGroups, limitPerGroup: 1, ipVersion: targetIpVersion };
  }

  if (rawAcc.providerType === 'bt_probe' || rawAcc.providerType === 'tcptest') {
    const cfg = parseAccountConfigSafe(rawAcc.configJson);
    const selectedIds =
      rawAcc.providerType === 'bt_probe' ? extractBtProbeDefaultNodeIds(cfg) : [];
    const explicitV6Codes = new Set(
      extractProviderIpv6SupportedProbeCodes(cfg, rawAcc.providerType),
    );
    const catalog = routingCtx.probeCatalogByAccount.get(accountId) ?? [];
    const isOverseasSelection = uniqueGroups.every((g) => g === 'overseas');
    const domesticGroupCount = uniqueGroups.filter(isDomesticProbeGroup).length;
    const maxPins = isOverseasSelection ? 1 : Math.min(2, Math.max(1, domesticGroupCount));

    const pinnedCodes: string[] = [];
    for (const group of uniqueGroups) {
      if (pinnedCodes.length >= maxPins) break;
      const matchingCodes: string[] = [];
      for (const entry of catalog) {
        const isOnline = entry.online === undefined ? true : entry.online === true || entry.online === 1;
        if (!isOnline || entry.probeGroup !== group) {
          continue;
        }
        const normCode = normalizeCodeForProvider(rawAcc.providerType, entry.probeCode);
        if (!normCode) continue;
        if (targetIpVersion === 6) {
          const v6Ok =
            entry.supportsIpv6 === true ||
            entry.supportsIpv6 === 1 ||
            explicitV6Codes.has(normCode);
          if (!v6Ok) continue;
        }
        matchingCodes.push(normCode);
      }

      if (matchingCodes.length > 0) {
        const matchingSet = new Set(matchingCodes);
        const preferred = selectedIds.find((id) => matchingSet.has(id)) ?? matchingCodes[0]!;
        if (!pinnedCodes.includes(preferred)) {
          pinnedCodes.push(preferred);
        }
      }
    }

    // Empty-catalog fallback 1: pin same-batch observed probeCodes matching this account & group
    if (pinnedCodes.length === 0 && observedProbeCodesByAccountGroup) {
      const selectedSet = new Set(selectedIds);
      for (const group of uniqueGroups) {
        if (pinnedCodes.length >= maxPins) break;
        const rawObsCodes = observedProbeCodesByAccountGroup.get(`${accountId}|${group}`) ?? [];
        const validObsCodes: string[] = [];
        for (const rawCode of rawObsCodes) {
          const normCode = normalizeCodeForProvider(rawAcc.providerType, rawCode);
          if (!normCode) continue;
          if (rawAcc.providerType === 'bt_probe') {
            if (!isBtValidQueryNodeId(normCode)) continue;
            if (group === 'overseas' && !isBtOverseasNodeId(normCode)) continue;
            if (isDomesticProbeGroup(group) && !isBtDomesticNodeId(normCode)) continue;
          }
          if (targetIpVersion === 6 && explicitV6Codes.size > 0 && !explicitV6Codes.has(normCode)) {
            continue;
          }
          if (!validObsCodes.includes(normCode)) {
            validObsCodes.push(normCode);
          }
        }
        if (validObsCodes.length > 0) {
          const preferred =
            selectedSet.size > 0
              ? (validObsCodes.find((c) => selectedSet.has(c)) ?? validObsCodes[0]!)
              : validObsCodes[0]!;
          if (!pinnedCodes.includes(preferred)) {
            pinnedCodes.push(preferred);
          }
        }
      }
    }

    // Empty-catalog fallback 2 (bt_probe with selectedNodeIds): pin sign-filtered selectedNodeIds
    // so AsyncCreditProviderAdapter never falls through to billing all default selectedNodeIds!
    if (pinnedCodes.length === 0 && rawAcc.providerType === 'bt_probe' && selectedIds.length > 0) {
      const regionFiltered = selectedIds.filter((id) => {
        if (targetIpVersion === 6 && explicitV6Codes.size > 0 && !explicitV6Codes.has(id)) {
          return false;
        }
        return isOverseasSelection ? isBtOverseasNodeId(id) : isBtDomesticNodeId(id);
      });
      for (const id of regionFiltered) {
        if (pinnedCodes.length >= maxPins) break;
        if (!pinnedCodes.includes(id)) {
          pinnedCodes.push(id);
        }
      }
    }

    if (pinnedCodes.length > 0) {
      return {
        groups: uniqueGroups,
        probeCodes: pinnedCodes,
        limitPerGroup: 1,
        ipVersion: targetIpVersion,
      };
    }
  }

  return { groups: uniqueGroups, limitPerGroup: 1, ipVersion: targetIpVersion };
}

interface DiagnosticProbePlan {
  providerAccountId: string;
  probeSelection: ProbeSelection;
}

function selectDiagnosticProbePlans(params: {
  checkType: 'icmp_ping' | 'tcping';
  targetIpVersion: 4 | 6;
  targetHost: string;
  resolvedTargetIp: string;
  failedCnGroups: readonly ProbeGroup[];
  needCn: boolean;
  needOverseas: boolean;
  poolEntries: readonly StageProviderEntry[];
  observedProvidersByGroup: ReadonlyMap<ProbeGroup, string[]>;
  observedProbeCodesByAccountGroup?: ReadonlyMap<string, string[]>;
  routingCtx: Ipv6RoutingContext;
  nowMs: number;
}): DiagnosticProbePlan[] {
  const {
    checkType,
    targetIpVersion,
    targetHost,
    resolvedTargetIp,
    failedCnGroups,
    needCn,
    needOverseas,
    poolEntries,
    observedProvidersByGroup,
    observedProbeCodesByAccountGroup,
    routingCtx,
    nowMs,
  } = params;

  const plans: DiagnosticProbePlan[] = [];

  // Map pool entries by configured groups (including catalog/agent probeCode mapping)
  const allPoolIds: string[] = [];
  const poolIdSet = new Set<string>();
  const addPoolId = (pid: string) => {
    if (!poolIdSet.has(pid)) {
      poolIdSet.add(pid);
      allPoolIds.push(pid);
    }
  };
  const poolProvidersByGroup = new Map<ProbeGroup, string[]>();
  const addPoolGroupProvider = (g: ProbeGroup, pid: string) => {
    const list = poolProvidersByGroup.get(g) ?? [];
    if (!list.includes(pid)) {
      list.push(pid);
      poolProvidersByGroup.set(g, list);
    }
  };

  for (const entry of poolEntries) {
    addPoolId(entry.providerAccountId);
    const rawAcc = routingCtx.rawAccountsById.get(entry.providerAccountId);
    const pType = rawAcc?.providerType ?? 'globalping';
    for (const g of entry.probeSelection.groups ?? []) {
      addPoolGroupProvider(g, entry.providerAccountId);
    }
    if (entry.probeSelection.probeCodes && entry.probeSelection.probeCodes.length > 0) {
      const codeMap = new Map<string, ProbeGroup>();
      for (const c of routingCtx.probeCatalogByAccount.get(entry.providerAccountId) ?? []) {
        const norm = normalizeCodeForProvider(pType, c.probeCode);
        codeMap.set(c.probeCode.trim(), c.probeGroup);
        if (norm) codeMap.set(norm, c.probeGroup);
      }
      for (const a of routingCtx.selfHostedAgentsByAccount.get(entry.providerAccountId) ?? []) {
        codeMap.set(a.id, a.probeGroup);
      }
      for (const rawCode of entry.probeSelection.probeCodes) {
        const norm = normalizeCodeForProvider(pType, rawCode);
        const mapped = codeMap.get(rawCode.trim()) ?? codeMap.get(norm);
        if (mapped) {
          addPoolGroupProvider(mapped, entry.providerAccountId);
        } else if (pType === 'bt_probe' && isBtOverseasNodeId(norm)) {
          addPoolGroupProvider('overseas', entry.providerAccountId);
        }
      }
    }
  }
  for (const [g, pids] of observedProvidersByGroup.entries()) {
    for (const pid of pids) {
      addPoolId(pid);
      addPoolGroupProvider(g, pid);
    }
  }

  const eligibleV6Fallbacks =
    targetIpVersion === 6
      ? routingCtx.fallbackAccounts.filter((fb) => {
          const raw = routingCtx.rawAccountsById.get(fb.id);
          if (!raw) return false;
          const caps = parseAccountCapabilities(raw);
          return checkType === 'icmp_ping' ? caps.supportsIcmpPing : caps.supportsTcpPing;
        })
      : [];

  const pickProviderForGroup = (
    group: ProbeGroup,
    directCandidates: readonly string[],
    lastResortCandidates: readonly string[],
  ): string | null => {
    // 1. Try group-matched pool/observed providers first
    for (const pid of directCandidates) {
      if (
        accountSupportsDiagnosticGroup(
          pid,
          group,
          checkType,
          targetIpVersion,
          targetHost,
          resolvedTargetIp,
          routingCtx,
          nowMs,
        )
      ) {
        return pid;
      }
    }

    // 2. For IPv6, route via routeTaskForIpVersion using capability-filtered ipv6FallbackProviderIds
    if (targetIpVersion === 6 && eligibleV6Fallbacks.length > 0) {
      const anchorId = directCandidates[0] ?? lastResortCandidates[0] ?? allPoolIds[0];
      const routed = routeTaskForIpVersion(
        {
          providerAccountId: anchorId ?? '__v6_fallback__',
          checkType,
          targetHost,
          targetPort: null,
          targetSni: null,
          targetIpVersion: 6,
          resolvedTargetIp,
          probeSelection: { groups: [group], limitPerGroup: 1, ipVersion: 6 },
        },
        anchorId ? routingCtx.accountsById.get(anchorId) : undefined,
        eligibleV6Fallbacks,
        routingCtx.probeCatalogByAccount,
        routingCtx.selfHostedAgentsByAccount,
        nowMs,
      );
      for (const r of routed) {
        if (
          accountSupportsDiagnosticGroup(
            r.providerAccountId,
            group,
            checkType,
            6,
            targetHost,
            resolvedTargetIp,
            routingCtx,
            nowMs,
          )
        ) {
          return r.providerAccountId;
        }
      }
    }

    // 3. Last resort: try any remaining pool provider capable of serving this group
    for (const pid of lastResortCandidates) {
      if (directCandidates.includes(pid)) continue;
      if (
        accountSupportsDiagnosticGroup(
          pid,
          group,
          checkType,
          targetIpVersion,
          targetHost,
          resolvedTargetIp,
          routingCtx,
          nowMs,
        )
      ) {
        return pid;
      }
    }

    return null;
  };

  // 1. CN diagnostic probes: strictly capped at <= 2 probes (at most 1 per verified failed CN ISP group),
  // iterating all unique domestic failedCnGroups before stopping so a capable 3rd ISP (e.g. cn_cm) is not dropped.
  if (needCn) {
    const candidateCnGroups = [...new Set(failedCnGroups.filter(isDomesticProbeGroup))];
    const cnGroupsByProvider = new Map<string, ProbeGroup[]>();
    let pickedCnCount = 0;
    for (const cnGroup of candidateCnGroups) {
      if (pickedCnCount >= 2) {
        break;
      }
      const directCandidates = [
        ...new Set([
          ...(observedProvidersByGroup.get(cnGroup) ?? []),
          ...(poolProvidersByGroup.get(cnGroup) ?? []),
        ]),
      ];
      const chosenId = pickProviderForGroup(cnGroup, directCandidates, allPoolIds);
      if (chosenId) {
        const list = cnGroupsByProvider.get(chosenId) ?? [];
        if (!list.includes(cnGroup)) {
          list.push(cnGroup);
          cnGroupsByProvider.set(chosenId, list);
          pickedCnCount += 1;
        }
      }
    }
    for (const [providerAccountId, groups] of cnGroupsByProvider.entries()) {
      plans.push({
        providerAccountId,
        probeSelection: pinDiagnosticProbeSelection(
          providerAccountId,
          groups,
          checkType,
          targetIpVersion,
          routingCtx,
          observedProbeCodesByAccountGroup,
        ),
      });
    }
  }

  // 2. Overseas diagnostic probe: strictly 1 probe, preferring zero-cost globalping or overseas self_hosted
  if (needOverseas) {
    const overseasPoolIds = [
      ...new Set([
        ...(observedProvidersByGroup.get('overseas') ?? []),
        ...(poolProvidersByGroup.get('overseas') ?? []),
        ...allPoolIds,
      ]),
    ];
    const rankedOverseasCandidates = [
      ...overseasPoolIds.filter(
        (id) => routingCtx.rawAccountsById.get(id)?.providerType === 'globalping',
      ),
      ...overseasPoolIds.filter(
        (id) => routingCtx.rawAccountsById.get(id)?.providerType === 'self_hosted',
      ),
      ...overseasPoolIds.filter((id) => {
        const pt = routingCtx.rawAccountsById.get(id)?.providerType;
        return pt !== 'globalping' && pt !== 'self_hosted';
      }),
    ];
    const chosenOverseasId = pickProviderForGroup('overseas', rankedOverseasCandidates, []);
    if (chosenOverseasId) {
      plans.push({
        providerAccountId: chosenOverseasId,
        probeSelection: pinDiagnosticProbeSelection(
          chosenOverseasId,
          ['overseas'],
          checkType,
          targetIpVersion,
          routingCtx,
          observedProbeCodesByAccountGroup,
        ),
      });
    }
  }

  return plans;
}

interface BlockDiagnoseCandidate {
  node: BatchNodeSnapshot;
  targetIpVersion: 4 | 6;
  failedCnGroups: ProbeGroup[];
  observedProvidersByGroup: Map<ProbeGroup, string[]>;
  observedProbeCodesByAccountGroup: Map<string, string[]>;
}

async function collectBlockDiagnoseCandidates(
  db: AppDb,
  batch: CheckBatchRow,
  snapshot: BatchSnapshot,
  allTasks: ReadonlyArray<CheckTaskRow>,
  nodeObs: ReadonlyArray<typeof probeObservations.$inferSelect>,
  taskById: ReadonlyMap<string, CheckTaskRow>,
  controlHealthByGroup: ControlHealthMap,
  runtime: RuntimeSettings,
  mainlandLookupCtx?: MainlandProbeLookupContext,
): Promise<BlockDiagnoseCandidate[]> {
  if (!snapshot.thresholds.enableGfwBlockScopeDiagnosis || snapshot.nodes.length === 0) {
    return [];
  }

  // Fast zero-cost short-circuit: if zero CN TCP observations failed, no node can be gfw_blocked
  const hasAnyCnTcpFailure = nodeObs.some((obs) => {
    if (obs.checkType !== 'tcping' || obs.success !== 0 || obs.targetKey.startsWith('aux:')) {
      return false;
    }
    const g = ProbeGroupSchema.safeParse(obs.probeGroup);
    return g.success && isDomesticProbeGroup(g.data);
  });
  if (!hasAnyCnTcpFailure) {
    return [];
  }

  const effectiveMainlandLookupCtx =
    mainlandLookupCtx ?? (await loadMainlandProbeLookupContext(db, snapshot, allTasks));

  const shouldMutateHysteresis = batch.mutateHysteresis === 1 && batch.planId !== null;
  const existingPlanStatesMap = new Map<string, typeof nodePlanStates.$inferSelect>();
  if (shouldMutateHysteresis && batch.planId) {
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

  // Load live node rows (for fresh DoH IPs from review stage or auxDiagnosticPorts)
  const liveNodeById = new Map<string, typeof nodes.$inferSelect>();
  const allNodeIds = [...new Set(snapshot.nodes.map((n) => n.id))];
  for (const chunk of chunkArray(allNodeIds, D1_IN_CHUNK_SIZE)) {
    const rows = await db.select().from(nodes).where(inArray(nodes.id, chunk)).all();
    for (const row of rows) {
      liveNodeById.set(row.id, row);
    }
  }

  const effectiveDualStackPolicy = resolveEffectiveDualStackPolicy(
    snapshot.thresholds.dualStackPolicy,
    snapshot.defaultDualStackPolicy ?? runtime.defaultDualStackPolicy,
  );
  const effectiveThresholds: Thresholds = shouldMutateHysteresis
    ? snapshot.thresholds
    : {
        ...snapshot.thresholds,
        failConfirmRounds: 1,
        recoverConfirmRounds: 1,
      };
  const immediateThresholds: Thresholds = {
    ...snapshot.thresholds,
    failConfirmRounds: 1,
    recoverConfirmRounds: 1,
  };

  const candidates: BlockDiagnoseCandidate[] = [];

  for (const snapNode of snapshot.nodes) {
    if (snapNode.probeCapability !== 'tcp_supported') {
      continue;
    }

    const liveRow = liveNodeById.get(snapNode.id);
    const liveV4 = liveRow ? parseStringArrayJson(liveRow.dnsResolvedIpv4Json) : [];
    const liveV6 = liveRow ? parseStringArrayJson(liveRow.dnsResolvedIpv6Json) : [];
    const liveAuxPorts = liveRow
      ? (() => {
          try {
            return parseAuxPortList(JSON.parse(liveRow.auxDiagnosticPortsJson));
          } catch {
            return [];
          }
        })()
      : [];
    const enrichedNode: BatchNodeSnapshot = {
      ...snapNode,
      ...(liveV4.length > 0 ? { dnsResolvedIpv4: liveV4 } : {}),
      ...(liveV6.length > 0 ? { dnsResolvedIpv6: liveV6 } : {}),
      ...((snapNode.auxDiagnosticPorts && snapNode.auxDiagnosticPorts.length > 0)
        ? {}
        : liveAuxPorts.length > 0
          ? { auxDiagnosticPorts: liveAuxPorts }
          : {}),
    };

    const matchedObs = nodeObs.filter((o) => observationMatchesNode(o, enrichedNode));
    if (matchedObs.length === 0) {
      continue;
    }
    const verdictObs = matchedObs.map((o) => toVerdictObservationInput(o, taskById));
    const nodeTasks = allTasks.filter((t) => taskMatchesNode(t, enrichedNode));
    const expectedIpFamilies = resolveNodeExpectedIpFamilies(
      enrichedNode,
      nodeTasks,
      snapshot,
      effectiveDualStackPolicy,
    );
    const configuredMainlandProbes = resolveNodeConfiguredMainlandProbes(
      enrichedNode,
      nodeTasks,
      matchedObs,
      snapshot,
      effectiveDualStackPolicy,
      effectiveMainlandLookupCtx,
    );

    const prevRow = shouldMutateHysteresis ? existingPlanStatesMap.get(enrichedNode.id) : undefined;
    const prevState: NodePlanHysteresisState | null = prevRow
      ? {
          status: normalizeNodeStatus(prevRow.status),
          rawCandidateStatus: prevRow.rawCandidateStatus
            ? normalizeNodeStatus(prevRow.rawCandidateStatus)
            : null,
          consecutiveAbnormalRounds: prevRow.consecutiveAbnormalRounds,
          consecutiveHealthyRounds: prevRow.consecutiveHealthyRounds,
          gfwBlockScope: normalizeGfwBlockScope(prevRow.gfwBlockScope),
          remediationHint: prevRow.remediationHint ?? null,
        }
      : null;

    const fullVerdict = evaluateNodeVerdict({
      probeCapability: enrichedNode.probeCapability,
      observations: verdictObs,
      auxObservations: [],
      controlHealthByGroup,
      prevState,
      thresholds: effectiveThresholds,
      expectedIpFamilies,
      configuredMainlandProbes,
      enableControlCheckOnFailure: snapshot.stagesConfig.enableControlCheckOnFailure,
    });

    // Spec §5.4.1 hysteresis gate: skip Round-1 observing (confirmedStatus still healthy / non-abnormal)
    if (!isAbnormalNodeStatus(fullVerdict.confirmedStatus)) {
      continue;
    }

    const activeFamilies = new Set<4 | 6>();
    for (const fam of expectedIpFamilies ?? []) {
      activeFamilies.add(fam);
    }
    for (const o of verdictObs) {
      if (o.checkType === 'tcping' && (o.ipVersion === 4 || o.ipVersion === 6)) {
        activeFamilies.add(o.ipVersion);
      }
    }

    const buildObservedProvidersByGroup = (fam: 4 | 6): Map<ProbeGroup, string[]> => {
      const map = new Map<ProbeGroup, string[]>();
      for (const o of verdictObs) {
        if (o.checkType !== 'tcping' || o.errorClass === 'probe_error') continue;
        if (o.ipVersion !== null && o.ipVersion !== undefined && o.ipVersion !== fam) continue;
        const list = map.get(o.probeGroup) ?? [];
        if (!list.includes(o.providerAccountId)) {
          list.push(o.providerAccountId);
          map.set(o.probeGroup, list);
        }
      }
      return map;
    };

    const buildObservedProbeCodesByAccountGroup = (fam: 4 | 6): Map<string, string[]> => {
      const map = new Map<string, string[]>();
      for (const o of matchedObs) {
        if (o.checkType !== 'tcping' || o.errorClass === 'probe_error') continue;
        const parentTask = taskById.get(o.taskId);
        const obsFam: 4 | 6 =
          o.ipVersion === 6 || (o.ipVersion === null && parentTask?.targetIpVersion === 6) ? 6 : 4;
        if (obsFam !== fam) continue;
        const parsedGroup = ProbeGroupSchema.safeParse(o.probeGroup);
        if (!parsedGroup.success) continue;
        const code = o.probeCode?.trim();
        if (!code) continue;
        const key = `${o.providerAccountId}|${parsedGroup.data}`;
        const list = map.get(key) ?? [];
        if (!list.includes(code)) {
          list.push(code);
          map.set(key, list);
        }
      }
      return map;
    };

    if (activeFamilies.has(4) && activeFamilies.has(6)) {
      for (const fam of [4, 6] as const) {
        const famObs = verdictObs.filter((o) => o.ipVersion === fam);
        if (famObs.length === 0) continue;
        const famVerdict = evaluateNodeVerdict({
          probeCapability: enrichedNode.probeCapability,
          observations: famObs,
          auxObservations: [],
          controlHealthByGroup,
          prevState: null,
          thresholds: immediateThresholds,
          expectedIpFamilies: [fam],
          configuredMainlandProbes,
          enableControlCheckOnFailure: snapshot.stagesConfig.enableControlCheckOnFailure,
        });
        if (famVerdict.candidateStatus === 'gfw_blocked') {
          const failedCnGroups =
            famVerdict.evidenceSummary.verifiedFailedCnIspGroups.length > 0
              ? famVerdict.evidenceSummary.verifiedFailedCnIspGroups
              : famVerdict.evidenceSummary.failedCnIspGroups;
          candidates.push({
            node: enrichedNode,
            targetIpVersion: fam,
            failedCnGroups,
            observedProvidersByGroup: buildObservedProvidersByGroup(fam),
            observedProbeCodesByAccountGroup: buildObservedProbeCodesByAccountGroup(fam),
          });
        }
      }
    } else if (fullVerdict.candidateStatus === 'gfw_blocked') {
      const fam: 4 | 6 = activeFamilies.has(6) ? 6 : 4;
      const failedCnGroups =
        fullVerdict.evidenceSummary.verifiedFailedCnIspGroups.length > 0
          ? fullVerdict.evidenceSummary.verifiedFailedCnIspGroups
          : fullVerdict.evidenceSummary.failedCnIspGroups;
      candidates.push({
        node: enrichedNode,
        targetIpVersion: fam,
        failedCnGroups,
        observedProvidersByGroup: buildObservedProvidersByGroup(fam),
        observedProbeCodesByAccountGroup: buildObservedProbeCodesByAccountGroup(fam),
      });
    }
  }

  return candidates;
}

async function buildBlockDiagnoseIcmpTasks(
  db: AppDb,
  batch: CheckBatchRow,
  snapshot: BatchSnapshot,
  candidates: ReadonlyArray<BlockDiagnoseCandidate>,
  nodeObs: ReadonlyArray<typeof probeObservations.$inferSelect>,
  taskById: ReadonlyMap<string, CheckTaskRow>,
  controlHealthByGroup: ControlHealthMap,
  runtime: RuntimeSettings,
  nowMs: number,
): Promise<{ tasks: CheckTaskInsert[]; chunkables: ChunkableTask[] }> {
  if (candidates.length === 0) {
    return { tasks: [], chunkables: [] };
  }

  const poolEntries = [...snapshot.stagesConfig.primary, ...snapshot.stagesConfig.review];
  const poolProviderIds = [
    ...new Set([
      ...poolEntries.map((e) => e.providerAccountId),
      ...candidates.flatMap((c) => [...c.observedProvidersByGroup.values()].flat()),
    ]),
  ];
  const effectiveFallbackIds =
    snapshot.ipv6FallbackProviderIds ?? runtime.ipv6FallbackProviderIds;

  const routingCtx = await loadIpv6RoutingContext(
    db,
    poolProviderIds,
    effectiveFallbackIds,
    nowMs,
    undefined,
    { skipCatalogAndAgents: false },
  );

  const tasks: CheckTaskInsert[] = [];
  const chunkables: ChunkableTask[] = [];
  const dedupSet = new Set<string>();

  for (const cand of candidates) {
    const icmpStats = getBatchIcmpStatsForNodeFamily(
      cand.node,
      cand.targetIpVersion,
      nodeObs,
      taskById,
      controlHealthByGroup,
    );

    // Spec §5.4.2: reuse existing same-batch valid icmp_ping observations (zero duplicate billing)
    if (icmpStats.cnSuccess > 0 || (icmpStats.cnTotal > 0 && icmpStats.osTotal > 0)) {
      continue;
    }

    const needCn = icmpStats.cnTotal === 0;
    const needOverseas = icmpStats.osTotal === 0;
    const pinnedIp = resolvePinnedIpForBlockDiagnose(
      cand.node,
      cand.targetIpVersion,
      nodeObs,
      taskById,
    );

    const probePlans = selectDiagnosticProbePlans({
      checkType: 'icmp_ping',
      targetIpVersion: cand.targetIpVersion,
      targetHost: pinnedIp,
      resolvedTargetIp: pinnedIp,
      failedCnGroups: cand.failedCnGroups,
      needCn,
      needOverseas,
      poolEntries,
      observedProvidersByGroup: cand.observedProvidersByGroup,
      observedProbeCodesByAccountGroup: cand.observedProbeCodesByAccountGroup,
      routingCtx,
      nowMs,
    });

    const targetKey = cand.node.host.toLowerCase();
    for (const plan of probePlans) {
      const rawAcc = routingCtx.rawAccountsById.get(plan.providerAccountId);
      if (!rawAcc) continue;
      const canonical = canonicalizeProbeSelection(plan.probeSelection);
      const dedupKey = `${plan.providerAccountId}|${targetKey}|icmp_ping|block_diagnose_icmp|${cand.targetIpVersion}|${canonical}`;
      if (dedupSet.has(dedupKey)) {
        continue;
      }
      dedupSet.add(dedupKey);
      const idempotencyKey = await sha256Hex(`${batch.id}|${dedupKey}`);
      const taskId = `task_${crypto.randomUUID()}`;

      tasks.push({
        id: taskId,
        batchId: batch.id,
        providerAccountId: plan.providerAccountId,
        targetKey,
        checkType: 'icmp_ping',
        phase: 'block_diagnose_icmp',
        targetHost: pinnedIp,
        targetPort: null,
        targetSni: null,
        targetIpVersion: cand.targetIpVersion,
        resolvedTargetIp: pinnedIp,
        probeSelectionJson: JSON.stringify(plan.probeSelection),
        idempotencyKey,
        stage: 'pending_submit',
        deadlineAt: batch.deadlineAt,
        updatedAt: nowMs,
      });
      chunkables.push({
        id: taskId,
        estimatedSubrequests: estimateTaskSubrequests(rawAcc.providerType, plan.probeSelection),
      });
    }
  }

  return { tasks, chunkables };
}

async function buildBlockDiagnoseAuxTasks(
  db: AppDb,
  batch: CheckBatchRow,
  snapshot: BatchSnapshot,
  candidates: ReadonlyArray<BlockDiagnoseCandidate>,
  nodeObs: ReadonlyArray<typeof probeObservations.$inferSelect>,
  taskById: ReadonlyMap<string, CheckTaskRow>,
  controlHealthByGroup: ControlHealthMap,
  runtime: RuntimeSettings,
  nowMs: number,
): Promise<{ tasks: CheckTaskInsert[]; chunkables: ChunkableTask[] }> {
  if (candidates.length === 0) {
    return { tasks: [], chunkables: [] };
  }

  // Filter strictly to candidates with confirmed ICMP-disabled server (CN ICMP all failed AND OS ICMP all failed) + usable aux ports
  const eligibleAuxCandidates: Array<{ cand: BlockDiagnoseCandidate; auxPorts: number[] }> = [];
  for (const cand of candidates) {
    const icmpStats = getBatchIcmpStatsForNodeFamily(
      cand.node,
      cand.targetIpVersion,
      nodeObs,
      taskById,
      controlHealthByGroup,
    );
    if (
      !(
        icmpStats.cnTotal > 0 &&
        icmpStats.cnSuccess === 0 &&
        icmpStats.osTotal > 0 &&
        icmpStats.osSuccess === 0
      )
    ) {
      continue;
    }

    const nodeAuxPorts = cand.node.auxDiagnosticPorts ?? [];
    const baseAuxPorts =
      nodeAuxPorts.length > 0 ? nodeAuxPorts : runtime.globalAuxDiagnosticPorts;
    const auxPorts = [...new Set(baseAuxPorts)]
      .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535 && p !== cand.node.port)
      .slice(0, 2);

    if (auxPorts.length > 0) {
      eligibleAuxCandidates.push({ cand, auxPorts });
    }
  }

  if (eligibleAuxCandidates.length === 0) {
    return { tasks: [], chunkables: [] };
  }

  const poolEntries = [...snapshot.stagesConfig.primary, ...snapshot.stagesConfig.review];
  const poolProviderIds = [
    ...new Set([
      ...poolEntries.map((e) => e.providerAccountId),
      ...eligibleAuxCandidates.flatMap(({ cand }) => [
        ...cand.observedProvidersByGroup.values(),
      ].flat()),
    ]),
  ];
  const effectiveFallbackIds =
    snapshot.ipv6FallbackProviderIds ?? runtime.ipv6FallbackProviderIds;

  const routingCtx = await loadIpv6RoutingContext(
    db,
    poolProviderIds,
    effectiveFallbackIds,
    nowMs,
    undefined,
    { skipCatalogAndAgents: false },
  );

  const tasks: CheckTaskInsert[] = [];
  const chunkables: ChunkableTask[] = [];
  const dedupSet = new Set<string>();

  for (const { cand, auxPorts } of eligibleAuxCandidates) {
    const pinnedIp = resolvePinnedIpForBlockDiagnose(
      cand.node,
      cand.targetIpVersion,
      nodeObs,
      taskById,
    );

    for (const auxPort of auxPorts) {
      const targetKey = `aux:${cand.node.endpointKey}|p:${auxPort}|v${cand.targetIpVersion}`;
      const existingAux = getBatchAuxStatsForTargetKey(
        targetKey,
        cand.targetIpVersion,
        nodeObs,
        taskById,
        controlHealthByGroup,
      );
      const needCn = existingAux.cnTotal === 0;
      const needOverseas = existingAux.osTotal === 0;
      if (!needCn && !needOverseas) {
        continue;
      }

      const probePlans = selectDiagnosticProbePlans({
        checkType: 'tcping',
        targetIpVersion: cand.targetIpVersion,
        targetHost: pinnedIp,
        resolvedTargetIp: pinnedIp,
        failedCnGroups: cand.failedCnGroups,
        needCn,
        needOverseas,
        poolEntries,
        observedProvidersByGroup: cand.observedProvidersByGroup,
        observedProbeCodesByAccountGroup: cand.observedProbeCodesByAccountGroup,
        routingCtx,
        nowMs,
      });

      for (const plan of probePlans) {
        const rawAcc = routingCtx.rawAccountsById.get(plan.providerAccountId);
        if (!rawAcc) continue;
        const canonical = canonicalizeProbeSelection(plan.probeSelection);
        const dedupKey = `${plan.providerAccountId}|${targetKey}|tcping|block_diagnose_aux|${cand.targetIpVersion}|${canonical}`;
        if (dedupSet.has(dedupKey)) {
          continue;
        }
        dedupSet.add(dedupKey);
        const idempotencyKey = await sha256Hex(`${batch.id}|${dedupKey}`);
        const taskId = `task_${crypto.randomUUID()}`;

        tasks.push({
          id: taskId,
          batchId: batch.id,
          providerAccountId: plan.providerAccountId,
          targetKey,
          checkType: 'tcping',
          phase: 'block_diagnose_aux',
          targetHost: pinnedIp,
          targetPort: auxPort,
          targetSni: null,
          targetIpVersion: cand.targetIpVersion,
          resolvedTargetIp: pinnedIp,
          probeSelectionJson: JSON.stringify(plan.probeSelection),
          idempotencyKey,
          stage: 'pending_submit',
          deadlineAt: batch.deadlineAt,
          updatedAt: nowMs,
        });
        chunkables.push({
          id: taskId,
          estimatedSubrequests: estimateTaskSubrequests(rawAcc.providerType, plan.probeSelection),
        });
      }
    }
  }

  return { tasks, chunkables };
}

async function commitFanoutStage(
  db: AppDb,
  env: Cloudflare.Env,
  batch: CheckBatchRow,
  expectedCurrentStage: string,
  nextStage: 'review' | 'control' | 'block_diagnose_icmp' | 'block_diagnose_aux',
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

  const taskById = new Map(allTasks.map((t) => [t.id, t]));
  const controlTasks = allTasks.filter((t) => t.phase === 'control');
  const controlTaskIds = new Set(controlTasks.map((t) => t.id));
  const controlObs = allObs.filter((o) => controlTaskIds.has(o.taskId));
  const nodeObs = allObs.filter((o) => !controlTaskIds.has(o.taskId));

  // Track (providerAccountId:probeGroup:v{4|6}) tuples that already have control tasks
  const existingControlKeys = new Set<string>();
  for (const ct of controlTasks) {
    const ipFamily: 4 | 6 = ct.targetIpVersion === 6 ? 6 : 4;
    const sel = parseProbeSelectionSafe(ct.probeSelectionJson);
    for (const g of sel.groups ?? []) {
      existingControlKeys.add(`${ct.providerAccountId}:${g}:v${ipFamily}`);
    }
  }
  for (const co of controlObs) {
    const parentTask = taskById.get(co.taskId);
    const ipFamily: 4 | 6 =
      co.ipVersion === 6 || (co.ipVersion === null && parentTask?.targetIpVersion === 6) ? 6 : 4;
    existingControlKeys.add(`${co.providerAccountId}:${co.probeGroup}:v${ipFamily}`);
  }

  const controlHealthByGroup = computeControlHealthByGroup(controlTasks, controlObs, taskById);

  // Explicit stage pipeline (Spec §3 & §5.4):
  // primary -> review -> control -> block_diagnose_icmp -> block_diagnose_aux -> finalizing -> done
  // Each optional stage zero-cost-skips directly to the next when it has 0 tasks to emit.
  if (!forceFinalize && nowMs < batch.deadlineAt) {
    // Only primary/review TCPing failures trigger review/control fan-out (icmp_ping/dns/tls_sni/aux are excluded)
    const failedPairs: Array<{
      providerAccountId: string;
      probeGroup: ProbeGroup;
      ipFamily: 4 | 6;
    }> = [];
    for (const obs of nodeObs) {
      if (obs.checkType === 'tcping' && obs.success === 0 && !obs.targetKey.startsWith('aux:')) {
        const parsedGroup = ProbeGroupSchema.safeParse(obs.probeGroup);
        if (parsedGroup.success) {
          const parentTask = taskById.get(obs.taskId);
          const ipFamily: 4 | 6 =
            obs.ipVersion === 6 || (obs.ipVersion === null && parentTask?.targetIpVersion === 6)
              ? 6
              : 4;
          failedPairs.push({
            providerAccountId: obs.providerAccountId,
            probeGroup: parsedGroup.data,
            ipFamily,
          });
        }
      }
    }

    let cachedRuntime: RuntimeSettings | null = null;
    const getRuntime = async (): Promise<RuntimeSettings> => {
      if (!cachedRuntime) {
        cachedRuntime = await loadRuntimeSettings(db);
      }
      return cachedRuntime;
    };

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
        const runtime = await getRuntime();
        const effectiveFallbackIds =
          snapshot.ipv6FallbackProviderIds ?? runtime.ipv6FallbackProviderIds;
        const effectiveDualStackPolicy = resolveEffectiveDualStackPolicy(
          snapshot.thresholds.dualStackPolicy,
          snapshot.defaultDualStackPolicy ?? runtime.defaultDualStackPolicy,
        );

        const reviewTasks: CheckTaskInsert[] = [];
        const reviewChunkables: ChunkableTask[] = [];

        const reviewEntries = snapshot.stagesConfig.review;
        if (reviewEntries.length > 0) {
          // Spec §6.1: Before review fan-out, force-refresh DoH for up to 6 unique failed domain hosts
          // whose dns_checked_at is older than 15 minutes (without mutating check_batches.snapshot_json).
          const liveFailedNodeById = new Map<string, typeof nodes.$inferSelect>();
          const failedNodeIds = [...new Set(failedNodes.map((n) => n.id))];
          for (const idChunk of chunkArray(failedNodeIds, D1_IN_CHUNK_SIZE)) {
            const rows = await db.select().from(nodes).where(inArray(nodes.id, idChunk)).all();
            for (const row of rows) {
              liveFailedNodeById.set(row.id, row);
            }
          }

          const dohRefreshRes =
            liveFailedNodeById.size > 0
              ? await refreshNodesDoh(db, [...liveFailedNodeById.values()], {
                  budget: new SubrequestBudget(REVIEW_DOH_MAX_HOSTS * 2),
                  maxUniqueHosts: REVIEW_DOH_MAX_HOSTS,
                  endpoints: runtime.dohEndpoints,
                  defaultTtlSec: runtime.dnsCacheDefaultTtlSec,
                  nowMs,
                  staleBeforeMs: nowMs - REVIEW_DOH_STALE_MS,
                  fetchImpl: opts?.dohFetch ?? opts?.fetchImpl,
                  logger,
                })
              : null;

          const effectiveFailedNodes: BatchNodeSnapshot[] = failedNodes.map((node) => {
            const liveRow =
              dohRefreshRes?.updatedNodesById.get(node.id) ?? liveFailedNodeById.get(node.id);
            if (liveRow) {
              const parsedProto = IpProtocolSchema.safeParse(liveRow.detectedIpProtocol);
              const parsedSrc = IpProtocolSourceSchema.safeParse(liveRow.ipProtocolSource);
              const parsedOverride = IpVersionOverrideSchema.safeParse(liveRow.ipVersionOverride);
              return {
                ...node,
                tags: parseStringArrayJson(liveRow.tagsJson),
                ipVersionOverride: parsedOverride.success ? parsedOverride.data : 'auto',
                detectedIpProtocol: parsedProto.success ? parsedProto.data : 'unknown',
                ipProtocolSource: parsedSrc.success ? parsedSrc.data : 'unknown',
                dnsResolvedIpv4: parseStringArrayJson(liveRow.dnsResolvedIpv4Json),
                dnsResolvedIpv6: parseStringArrayJson(liveRow.dnsResolvedIpv6Json),
              };
            }
            // Legacy pre-V0.2.1 snapshot row without live D1 node record
            if (node.detectedIpProtocol === undefined) {
              return {
                ...node,
                detectedIpProtocol: 'ipv4',
                ipProtocolSource: 'dns_a_only',
              };
            }
            return node;
          });

          const mergedReviewTemplates = mergeAndFilterStageEntries(
            reviewEntries,
            snapshot.enabledCheckTypes,
          );
          const reviewProviderIds = [
            ...new Set(mergedReviewTemplates.map((t) => t.providerAccountId)),
          ];
          const allowedReviewProviders = new Set<string>();
          for (const pid of reviewProviderIds) {
            const guard = await checkProviderBudgetAndCircuit(db, pid, nowMs);
            if (guard.allowed) {
              allowedReviewProviders.add(pid);
            }
          }

          const effectiveVersionsByNodeId = new Map<string, Array<4 | 6>>();
          let anyIpv6InReview = false;
          for (const efNode of effectiveFailedNodes) {
            const versions = resolveNodeEffectiveIpVersionsForBatch(
              efNode,
              effectiveDualStackPolicy,
            );
            effectiveVersionsByNodeId.set(efNode.id, versions);
            if (versions.includes(6)) {
              anyIpv6InReview = true;
            }
          }

          const reviewIpv6Ctx = await loadIpv6RoutingContext(
            db,
            reviewProviderIds,
            effectiveFallbackIds,
            nowMs,
            allowedReviewProviders,
            { skipCatalogAndAgents: !anyIpv6InReview },
          );

          const dedupSet = new Set<string>();
          for (const tpl of mergedReviewTemplates) {
            const primaryRoutingAcc = reviewIpv6Ctx.accountsById.get(tpl.providerAccountId);
            for (const efNode of effectiveFailedNodes) {
              const nodeVersions = effectiveVersionsByNodeId.get(efNode.id) ?? [];
              const targetVersions = intersectIpVersions(
                nodeVersions,
                tpl.probeSelection.ipVersion,
              );
              if (targetVersions.length === 0) {
                continue;
              }

              const spec = buildTargetSpec(efNode, tpl.checkType);
              for (const targetIpVersion of targetVersions) {
                if (targetIpVersion === 4 && !allowedReviewProviders.has(tpl.providerAccountId)) {
                  continue;
                }
                const resolvedTargetIp = resolveNodeTargetIpForVersion(efNode, targetIpVersion);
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
                  reviewIpv6Ctx.fallbackAccounts,
                  reviewIpv6Ctx.probeCatalogByAccount,
                  reviewIpv6Ctx.selfHostedAgentsByAccount,
                );

                for (const routed of routedSpecs) {
                  const routedAccount = reviewIpv6Ctx.rawAccountsById.get(routed.providerAccountId);
                  if (!routedAccount) {
                    continue;
                  }
                  const routedCanonical = canonicalizeProbeSelection(routed.probeSelection);
                  const dedupKey = `${routed.providerAccountId}|${spec.targetKey}|${routed.checkType}|review|${routed.targetIpVersion}|${routedCanonical}`;
                  if (dedupSet.has(dedupKey)) {
                    continue;
                  }
                  dedupSet.add(dedupKey);
                  const idempotencyKey = await sha256Hex(`${batch.id}|${dedupKey}`);
                  const taskId = `task_${crypto.randomUUID()}`;
                  reviewTasks.push({
                    id: taskId,
                    batchId: batch.id,
                    providerAccountId: routed.providerAccountId,
                    targetKey: spec.targetKey,
                    checkType: routed.checkType,
                    phase: 'review',
                    targetHost: spec.targetHost,
                    targetPort: spec.targetPort,
                    targetSni: spec.targetSni,
                    targetIpVersion: routed.targetIpVersion,
                    resolvedTargetIp: routed.resolvedTargetIp ?? null,
                    probeSelectionJson: JSON.stringify(routed.probeSelection),
                    idempotencyKey,
                    stage: 'pending_submit',
                    deadlineAt: batch.deadlineAt,
                    updatedAt: nowMs,
                  });
                  reviewChunkables.push({
                    id: taskId,
                    estimatedSubrequests: estimateTaskSubrequests(
                      routedAccount.providerType,
                      routed.probeSelection,
                    ),
                  });
                }
              }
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
              effectiveFallbackIds,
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
      const effectiveFallbackIds =
        snapshot.ipv6FallbackProviderIds ?? (await getRuntime()).ipv6FallbackProviderIds;
      const controlGen = await buildControlTasksForFailedGroups(
        db,
        batch,
        snapshot,
        failedPairs,
        existingControlKeys,
        effectiveFallbackIds,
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

    // Two-stage GFW secondary diagnosis: block_diagnose_icmp -> block_diagnose_aux (Spec §5.4)
    const canRunBlockDiagnoseIcmp =
      batch.currentStage === 'primary' ||
      batch.currentStage === 'review' ||
      batch.currentStage === 'control';
    const canRunBlockDiagnoseAux =
      canRunBlockDiagnoseIcmp || batch.currentStage === 'block_diagnose_icmp';

    if (canRunBlockDiagnoseAux && snapshot.thresholds.enableGfwBlockScopeDiagnosis) {
      const hasAnyCnFailure = nodeObs.some((obs) => {
        if (obs.checkType !== 'tcping' || obs.success !== 0 || obs.targetKey.startsWith('aux:')) {
          return false;
        }
        const g = ProbeGroupSchema.safeParse(obs.probeGroup);
        return g.success && isDomesticProbeGroup(g.data);
      });

      if (hasAnyCnFailure) {
        const runtime = await getRuntime();
        const diagCandidates = await collectBlockDiagnoseCandidates(
          db,
          batch,
          snapshot,
          allTasks,
          nodeObs,
          taskById,
          controlHealthByGroup,
          runtime,
        );

        if (diagCandidates.length > 0) {
          if (canRunBlockDiagnoseIcmp) {
            const icmpGen = await buildBlockDiagnoseIcmpTasks(
              db,
              batch,
              snapshot,
              diagCandidates,
              nodeObs,
              taskById,
              controlHealthByGroup,
              runtime,
              nowMs,
            );
            if (icmpGen.tasks.length > 0) {
              return await commitFanoutStage(
                db,
                env,
                batch,
                batch.currentStage,
                'block_diagnose_icmp',
                icmpGen.tasks,
                icmpGen.chunkables,
                snapshot.pollingConfig.chunkSize,
                nowMs,
                logger,
              );
            }
          }

          // Zero-cost fall-through if ICMP already existed (or after block_diagnose_icmp completed)
          const auxGen = await buildBlockDiagnoseAuxTasks(
            db,
            batch,
            snapshot,
            diagCandidates,
            nodeObs,
            taskById,
            controlHealthByGroup,
            runtime,
            nowMs,
          );
          if (auxGen.tasks.length > 0) {
            return await commitFanoutStage(
              db,
              env,
              batch,
              batch.currentStage,
              'block_diagnose_aux',
              auxGen.tasks,
              auxGen.chunkables,
              snapshot.pollingConfig.chunkSize,
              nowMs,
              logger,
            );
          }
        }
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
    // Idempotency: load already-persisted summaries for this batch so retries never insert duplicates
    const existingSummaries = await db
      .select({ nodeId: nodeBatchSummaries.nodeId })
      .from(nodeBatchSummaries)
      .where(eq(nodeBatchSummaries.batchId, batch.id))
      .all();
    const existingSummaryNodeIds = new Set(existingSummaries.map((r) => r.nodeId));

    const shouldMutateHysteresis = batch.mutateHysteresis === 1 && batch.planId !== null;
    const shouldLightUpManualCurrentState =
      !shouldMutateHysteresis &&
      (batch.triggerType === 'manual_node' || batch.triggerType === 'manual_plan');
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

    const effectiveDualStackPolicy = resolveEffectiveDualStackPolicy(
      snapshot.thresholds.dualStackPolicy,
      snapshot.defaultDualStackPolicy ?? 'dual_both',
    );
    const mainlandLookupCtx =
      snapshot.nodes.length > 0
        ? await loadMainlandProbeLookupContext(db, snapshot, allTasks)
        : {
            accountsById: new Map(),
            probeCatalogByAccount: new Map(),
            selfHostedAgentsByAccount: new Map(),
          };

    const summaryRows: Array<typeof nodeBatchSummaries.$inferInsert> = [];
    const planStateUpserts: Array<typeof nodePlanStates.$inferInsert> = [];
    const manualCurrentStateCandidates: Array<{
      nodeId: string;
      status: NodeStatus;
      gfwBlockScope: GfwBlockScope;
      remediationHint: string | null;
      ruleVersion: string;
      explanationText: string;
      evidenceSummaryJson: string;
      isValidCheck: boolean;
    }> = [];

    for (const node of snapshot.nodes) {
      const alreadySummarized = existingSummaryNodeIds.has(node.id);
      const prevRow = shouldMutateHysteresis ? existingPlanStatesMap.get(node.id) : undefined;
      const alreadyMutatedPlanState = Boolean(
        shouldMutateHysteresis && prevRow && prevRow.lastBatchId === batch.id,
      );

      if (
        alreadySummarized &&
        (!shouldMutateHysteresis || alreadyMutatedPlanState) &&
        !shouldLightUpManualCurrentState
      ) {
        continue;
      }

      const matchedObs = nodeObs.filter((o) => observationMatchesNode(o, node));
      const matchedAuxObs = nodeObs.filter((o) => auxObservationMatchesNode(o, node));
      const verdictObs: VerdictObservationInput[] = matchedObs.map((o) =>
        toVerdictObservationInput(o, taskById),
      );
      const verdictAuxObs: VerdictObservationInput[] = matchedAuxObs.map((o) =>
        toVerdictObservationInput(o, taskById),
      );
      const nodeTasks = allTasks.filter((t) => taskMatchesNode(t, node));
      const expectedIpFamilies = resolveNodeExpectedIpFamilies(
        node,
        nodeTasks,
        snapshot,
        effectiveDualStackPolicy,
      );
      const configuredMainlandProbes = resolveNodeConfiguredMainlandProbes(
        node,
        nodeTasks,
        matchedObs,
        snapshot,
        effectiveDualStackPolicy,
        mainlandLookupCtx,
      );

      const prevState: NodePlanHysteresisState | null = prevRow
        ? {
            status: normalizeNodeStatus(prevRow.status),
            rawCandidateStatus: prevRow.rawCandidateStatus
              ? normalizeNodeStatus(prevRow.rawCandidateStatus)
              : null,
            consecutiveAbnormalRounds: prevRow.consecutiveAbnormalRounds,
            consecutiveHealthyRounds: prevRow.consecutiveHealthyRounds,
            gfwBlockScope: normalizeGfwBlockScope(prevRow.gfwBlockScope),
            remediationHint: prevRow.remediationHint ?? null,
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
        auxObservations: verdictAuxObs,
        controlHealthByGroup,
        prevState,
        thresholds: effectiveThresholds,
        expectedIpFamilies,
        configuredMainlandProbes,
        enableControlCheckOnFailure: snapshot.stagesConfig.enableControlCheckOnFailure,
      });

      let explanationText = verdict.explanationText;
      if (verdict.candidateStatus === 'check_error_indeterminate' && matchedObs.length === 0) {
        const normHost = normalizeHost(node.host);
        const isDomainHost = normHost.length > 0 && !isValidIpv4(normHost) && !isValidIpv6(normHost);
        if (
          nodeTasks.length === 0 &&
          node.detectedIpProtocol === 'unknown' &&
          (node.ipVersionOverride ?? 'auto') === 'auto' &&
          isDomainHost
        ) {
          explanationText = '【无法判断】域名协议识别中，等待 DoH 解析完成后自动检测。';
        } else if (
          nodeTasks.some((t) => t.targetIpVersion === 6 && t.errorCode === 'PROBE_UNAVAILABLE')
        ) {
          explanationText =
            '【无法判断】该节点为 IPv6 节点，请配置支持 IPv6 的自建探针、Globalping 或在宝塔账号中标记 IPv6 探针。';
        }
      }

      const summaryStatus = shouldMutateHysteresis
        ? verdict.confirmedStatus
        : verdict.candidateStatus;
      const summaryGfwBlockScope: GfwBlockScope = shouldMutateHysteresis
        ? verdict.gfwBlockScope
        : verdict.candidateGfwBlockScope;
      const summaryRemediationHint = shouldMutateHysteresis
        ? verdict.remediationHint
        : verdict.candidateRemediationHint;
      const evidenceJson = JSON.stringify(verdict.evidenceSummary);

      if (!alreadySummarized) {
        summaryRows.push({
          id: `nbs_${crypto.randomUUID()}`,
          batchId: batch.id,
          planId: batch.planId,
          nodeId: node.id,
          status:
            alreadyMutatedPlanState && prevRow
              ? normalizeNodeStatus(prevRow.status)
              : summaryStatus,
          gfwBlockScope:
            alreadyMutatedPlanState && prevRow
              ? normalizeGfwBlockScope(prevRow.gfwBlockScope)
              : summaryGfwBlockScope,
          remediationHint:
            alreadyMutatedPlanState && prevRow
              ? (prevRow.remediationHint ?? summaryRemediationHint)
              : summaryRemediationHint,
          ruleVersion: verdict.ruleVersion,
          cnTcpSuccessRate: verdict.evidenceSummary.cnTcpSuccessRatePct,
          overseasTcpSuccessRate: verdict.evidenceSummary.overseasTcpSuccessRatePct,
          avgRttMs: verdict.evidenceSummary.avgRttMs,
          explanationText,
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
          gfwBlockScope: verdict.gfwBlockScope,
          remediationHint: verdict.remediationHint,
          consecutiveAbnormalRounds: verdict.consecutiveAbnormalRounds,
          consecutiveHealthyRounds: verdict.consecutiveHealthyRounds,
          lastBatchId: batch.id,
          lastCheckedAt: nowMs,
          lastValidCheckAt: isValidCheck ? nowMs : (prevRow?.lastValidCheckAt ?? null),
          lastStatusChangedAt: verdict.statusChanged
            ? nowMs
            : (prevRow?.lastStatusChangedAt ?? (prevRow ? null : nowMs)),
          ruleVersion: verdict.ruleVersion,
          explanationText,
          evidenceSummaryJson: evidenceJson,
        });
      }

      if (shouldLightUpManualCurrentState) {
        manualCurrentStateCandidates.push({
          nodeId: node.id,
          status: verdict.candidateStatus,
          gfwBlockScope: verdict.candidateGfwBlockScope,
          remediationHint: verdict.candidateRemediationHint,
          ruleVersion: verdict.ruleVersion,
          explanationText,
          evidenceSummaryJson: evidenceJson,
          isValidCheck: verdict.candidateStatus !== 'check_error_indeterminate',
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
                gfwBlockScope: row.gfwBlockScope,
                remediationHint: row.remediationHint,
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
            gfwBlockScope: nodePlanStates.gfwBlockScope,
            remediationHint: nodePlanStates.remediationHint,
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
            status: normalizeNodeStatus(r.status),
            gfwBlockScope: normalizeGfwBlockScope(r.gfwBlockScope),
            remediationHint: r.remediationHint ?? null,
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
            gfwBlockScope: rolled.gfwBlockScope,
            remediationHint: rolled.remediationHint,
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
              gfwBlockScope: rolled.gfwBlockScope,
              remediationHint: rolled.remediationHint,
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
    } else if (shouldLightUpManualCurrentState && manualCurrentStateCandidates.length > 0) {
      // For manual checks that do not mutate node_plan_states (mutateHysteresis = 0 or planId = null),
      // keep scheduled hysteresis counters in node_plan_states untouched, while updating
      // node_current_states (sourcePlanId = null) for enabled active nodes so Dashboard, Nodes list,
      // and Node detail header all display the latest manual probe result immediately.
      // Guarded monotonically by lastCheckedAt <= nowMs so delayed manual batches never overwrite newer states.
      const candidateIds = [...new Set(manualCurrentStateCandidates.map((c) => c.nodeId))];
      const enabledActiveNodeIds = new Set<string>();
      for (const chunk of chunkArray(candidateIds, D1_IN_CHUNK_SIZE)) {
        const activeRows = await db
          .select({ id: nodes.id })
          .from(nodes)
          .where(
            and(
              inArray(nodes.id, chunk),
              eq(nodes.enabled, 1),
              eq(nodes.sourceStatus, 'active'),
            ),
          )
          .all();
        for (const r of activeRows) {
          enabledActiveNodeIds.add(r.id);
        }
      }

      if (enabledActiveNodeIds.size > 0) {
        const existingCurByNodeId = new Map<string, typeof nodeCurrentStates.$inferSelect>();
        const activeIdList = [...enabledActiveNodeIds];
        for (const chunk of chunkArray(activeIdList, D1_IN_CHUNK_SIZE)) {
          const curRows = await db
            .select()
            .from(nodeCurrentStates)
            .where(inArray(nodeCurrentStates.nodeId, chunk))
            .all();
          for (const r of curRows) {
            existingCurByNodeId.set(r.nodeId, r);
          }
        }

        const manualUpsertStmts = [];
        for (const item of manualCurrentStateCandidates) {
          if (!enabledActiveNodeIds.has(item.nodeId)) {
            continue;
          }
          const existingCur = existingCurByNodeId.get(item.nodeId);
          if (
            existingCur &&
            (existingCur.lastBatchId === batch.id ||
              (existingCur.lastCheckedAt !== null && existingCur.lastCheckedAt > nowMs))
          ) {
            // Skip duplicate retry or stale out-of-order manual batch
            continue;
          }

          if (!existingCur) {
            manualUpsertStmts.push(
              db
                .insert(nodeCurrentStates)
                .values({
                  nodeId: item.nodeId,
                  status: item.status,
                  gfwBlockScope: item.gfwBlockScope,
                  remediationHint: item.remediationHint,
                  sourcePlanId: null,
                  lastBatchId: batch.id,
                  lastCheckedAt: nowMs,
                  lastValidCheckAt: item.isValidCheck ? nowMs : null,
                  lastStatusChangedAt: nowMs,
                  ruleVersion: item.ruleVersion,
                  explanationText: item.explanationText,
                  evidenceSummaryJson: item.evidenceSummaryJson,
                })
                .onConflictDoNothing(),
            );
          } else {
            const prevStatus = normalizeNodeStatus(existingCur.status);
            manualUpsertStmts.push(
              db
                .update(nodeCurrentStates)
                .set({
                  status: item.status,
                  gfwBlockScope: item.gfwBlockScope,
                  remediationHint: item.remediationHint,
                  sourcePlanId: null,
                  lastBatchId: batch.id,
                  lastCheckedAt: nowMs,
                  lastValidCheckAt: item.isValidCheck
                    ? nowMs
                    : (existingCur.lastValidCheckAt ?? null),
                  lastStatusChangedAt:
                    prevStatus !== item.status
                      ? nowMs
                      : (existingCur.lastStatusChangedAt ?? nowMs),
                  ruleVersion: item.ruleVersion,
                  explanationText: item.explanationText,
                  evidenceSummaryJson: item.evidenceSummaryJson,
                })
                .where(
                  and(
                    eq(nodeCurrentStates.nodeId, item.nodeId),
                    or(
                      isNull(nodeCurrentStates.lastCheckedAt),
                      lte(nodeCurrentStates.lastCheckedAt, nowMs),
                    ),
                  ),
                ),
            );
          }
        }

        for (const stmtChunk of chunkArray(manualUpsertStmts, 50)) {
          const [first, ...rest] = stmtChunk;
          if (first) {
            await db.batch([first, ...rest]);
          }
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
): Promise<Map<string, { status: string; gfwBlockScope: string; createdAt: number }>> {
  const result = new Map<string, { status: string; gfwBlockScope: string; createdAt: number }>();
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
          nbs.gfw_block_scope AS gfw_block_scope,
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
          nbs.gfw_block_scope AS gfw_block_scope,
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
          nbs.gfw_block_scope AS gfw_block_scope,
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
      .all<{ node_id: string; status: string; gfw_block_scope: string | null; created_at: number }>();

    for (const row of queryResult.results ?? []) {
      result.set(row.node_id, {
        status: row.status,
        gfwBlockScope: row.gfw_block_scope ?? 'none',
        createdAt: row.created_at,
      });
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
  let planTimezone: string | null = null;

  if (effectivePlanId) {
    const planRow = await db
      .select({
        name: checkPlans.name,
        notificationPolicyId: checkPlans.notificationPolicyId,
        timezone: checkPlans.timezone,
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
      if (planRow.timezone && planRow.timezone.trim().length > 0) {
        planTimezone = planRow.timezone.trim();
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
      nodeDetectedIpProtocol: nodes.detectedIpProtocol,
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
    const gfwBlockScope = maskGfwBlockScopeForStatus(status, row.summary.gfwBlockScope);
    const prevGfwBlockScope = priorEntry
      ? maskGfwBlockScopeForStatus(prevStatus, priorEntry.gfwBlockScope)
      : null;
    const remediationHint = maskRemediationHintForStatus(status, row.summary.remediationHint);
    const blockScopeEscalationKind = resolveBlockScopeEscalationKind({
      status,
      prevStatus,
      gfwBlockScope,
      prevGfwBlockScope,
    });

    const parsedIpProto = IpProtocolSchema.safeParse(
      row.nodeDetectedIpProtocol ?? snapNode?.detectedIpProtocol,
    );
    const ipProtocol: IpProtocol | null = parsedIpProto.success ? parsedIpProto.data : null;

    let cnLatencySummary: string | null = null;
    if (row.summary.evidenceSummaryJson) {
      try {
        const parsedEvidence = normalizeEvidenceSummary(JSON.parse(row.summary.evidenceSummaryJson));
        cnLatencySummary = formatCnLatencySummary(parsedEvidence);
      } catch {
        cnLatencySummary = null;
      }
    }

    batchResults.push({
      nodeId: row.summary.nodeId,
      nodeName: row.nodeName ?? snapNode?.name ?? row.summary.nodeId,
      host: row.nodeHost ?? snapNode?.host,
      port: row.nodePort ?? snapNode?.port,
      status,
      prevStatus,
      statusChanged,
      gfwBlockScope,
      prevGfwBlockScope,
      remediationHint,
      ipProtocol,
      blockScopeEscalationKind,
      cnLatencySummary,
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

  const resolvedTimezone =
    planTimezone ?? (await loadRuntimeSettings(db)).defaultTimezone ?? 'Asia/Shanghai';

  const batchTaskRows = await db
    .select({
      providerAccountId: checkTasks.providerAccountId,
      costUnits: checkTasks.costUnits,
    })
    .from(checkTasks)
    .where(eq(checkTasks.batchId, batch.id))
    .all();

  const usageByProviderId = new Map<string, { costUnits: number; taskCount: number }>();
  let totalCostUnits = 0;
  let totalTasks = 0;
  for (const t of batchTaskRows) {
    const cost = Math.max(0, Math.round(Number(t.costUnits) || 0));
    totalCostUnits += cost;
    totalTasks += 1;
    const existing = usageByProviderId.get(t.providerAccountId);
    if (existing) {
      existing.costUnits += cost;
      existing.taskCount += 1;
    } else {
      usageByProviderId.set(t.providerAccountId, { costUnits: cost, taskCount: 1 });
    }
  }

  const uniqueProviderIds = [...usageByProviderId.keys()];
  const providerInfoMap = new Map<string, { name: string; providerType: string }>();
  for (const chunk of chunkArray(uniqueProviderIds, D1_IN_CHUNK_SIZE)) {
    const provRows = await db
      .select({
        id: providerAccounts.id,
        name: providerAccounts.name,
        providerType: providerAccounts.providerType,
      })
      .from(providerAccounts)
      .where(inArray(providerAccounts.id, chunk))
      .all();
    for (const p of provRows) {
      providerInfoMap.set(p.id, { name: p.name, providerType: p.providerType });
    }
  }

  const byProvider: NotificationQuotaProviderUsage[] = [...usageByProviderId.entries()]
    .map(([providerAccountId, agg]) => {
      const info = providerInfoMap.get(providerAccountId);
      const providerType = info?.providerType ?? 'unknown';
      const providerName = info?.name?.trim() || formatProviderTypeLabel(providerType);
      return {
        providerAccountId,
        providerName,
        providerType,
        costUnits: agg.costUnits,
        taskCount: agg.taskCount,
      };
    })
    .sort((a, b) => {
      if (b.costUnits !== a.costUnits) return b.costUnits - a.costUnits;
      if (b.taskCount !== a.taskCount) return b.taskCount - a.taskCount;
      return a.providerName.localeCompare(b.providerName);
    });

  const quotaUsage: NotificationQuotaSummary = {
    totalCostUnits,
    totalTasks,
    byProvider,
    summaryText: formatQuotaUsageSummary({ totalCostUnits, totalTasks, byProvider }),
  };

  const batchMeta: NotificationBatchMetadata = {
    testedAtMs: batch.finishedAt ?? nowMs,
    startedAtMs: batch.startedAt ?? null,
    finishedAtMs: batch.finishedAt ?? nowMs,
    timezone: resolvedTimezone,
    triggerType: payload.triggerType ?? batch.triggerType ?? null,
    quotaUsage,
  };

  const evaluation = evaluateNotificationPolicyDetailed(
    policyInput,
    batchResults,
    recentHistoryLogs,
    nowMs,
    batchMeta,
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

      const config = decryptedConfigs.get(ch.id) ?? {};
      const estimatedCost = estimateChannelMessageSubrequests(
        ch.channelType,
        {
          title: plan.title,
          content: plan.content,
          alertType: plan.alertType,
          severity: plan.severity,
          richReport: plan.richReport,
        },
        {
          channelConfig: config,
          nowMs,
        },
      );
      if (
        estimatedCost > 0 &&
        subrequestsReserved > 0 &&
        subrequestsReserved + estimatedCost > MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK
      ) {
        deferredForBudget = true;
        return { plan, result: null };
      }
      subrequestsReserved += estimatedCost;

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
    case 'queue_dns_refresh':
      await handleDnsRefresh(env, payload, opts);
      return;
  }
}
