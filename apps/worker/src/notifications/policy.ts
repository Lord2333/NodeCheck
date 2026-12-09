import type { NodeStatus } from '@nodecheck/shared';
import {
  NODE_STATUS_LABELS,
  NODE_STATUS_SEVERITY,
  isAbnormalNodeStatus,
} from '../engine/rollup';

export type ContentMode = 'abnormal_only' | 'all_nodes';
export type AggregationMode = 'batch_summary' | 'per_node';
export type TriggerMode = 'every_run' | 'state_change_only' | 'incident_and_recovery';
export type NotificationAlertType = 'node_result' | 'recovery' | 'system_alert' | 'test';
export type NotificationLogStatus =
  | 'sent'
  | 'failed'
  | 'suppressed_cooldown'
  | 'suppressed_quiet';
export type SuppressionReason = 'suppressed_cooldown' | 'suppressed_quiet';
export type NotificationSeverity = 'info' | 'warning' | 'critical';

export interface QuietHoursConfig {
  enabled: boolean;
  start: string; // 'HH:MM'
  end: string; // 'HH:MM'
  timezone?: string; // IANA timezone, default 'Asia/Shanghai'
  morningDigest?: boolean;
}

export interface NotificationPolicyInput {
  id?: string;
  name?: string;
  contentMode: ContentMode;
  aggregationMode: AggregationMode;
  triggerMode: TriggerMode;
  cooldownMin?: number;
  repeatIntervalHr?: number;
  quietHours?: QuietHoursConfig | null;
  systemAlertsEnabled?: boolean;
  channelIds: readonly string[];
}

export interface BatchNodeResultInput {
  nodeId: string;
  nodeName?: string;
  host?: string;
  port?: number;
  status: NodeStatus;
  prevStatus?: NodeStatus | null;
  statusChanged: boolean;
  explanationText?: string | null;
  cnTcpSuccessRate?: number | null;
  overseasTcpSuccessRate?: number | null;
  avgRttMs?: number | null;
  batchId?: string | null;
  planId?: string | null;
  planName?: string | null;
  consecutiveAbnormalRounds?: number | null;
}

export interface RecentNotificationLogInput {
  channelId: string;
  nodeId?: string | null;
  batchId?: string | null;
  planId?: string | null;
  alertType: NotificationAlertType | string;
  status: NotificationLogStatus | string;
  sentAt: number;
}

export interface DispatchLogTarget {
  nodeId: string;
  alertType: NotificationAlertType;
}

export interface NotificationDispatchPlan {
  channelId: string;
  alertType: NotificationAlertType;
  aggregationMode: AggregationMode;
  nodeId: string | null;
  nodeIds: string[];
  nodes: BatchNodeResultInput[];
  triggeredNodes: BatchNodeResultInput[];
  triggeredTargets: DispatchLogTarget[];
  title: string;
  content: string;
  severity: NotificationSeverity;
  templateVars: Record<string, string | number | boolean | null>;
  createdAt: number;
}

export interface SuppressedNotificationEntry {
  channelId: string;
  nodeId: string | null;
  alertType: NotificationAlertType;
  reason: SuppressionReason;
  node?: BatchNodeResultInput;
  suppressedAt: number;
  morningDigestEligible: boolean;
}

export interface PolicyEvaluationResult {
  dispatches: NotificationDispatchPlan[];
  suppressed: SuppressedNotificationEntry[];
}

export type SystemAlertKind =
  | 'provider_circuit_open'
  | 'provider_quota_exhausted'
  | 'cf_free_quota_warning'
  | 'system_error';

export interface SystemAlertInput {
  kind: SystemAlertKind;
  title: string;
  message: string;
  severity?: 'warning' | 'critical';
  sourceId?: string;
  details?: Record<string, string | number | boolean | null | undefined>;
}

export interface MorningDigestSourceEntry {
  channelId?: string;
  nodeId: string | null;
  alertType?: NotificationAlertType;
  reason?: SuppressionReason;
  node?: BatchNodeResultInput;
  nodeName?: string;
  host?: string;
  port?: number;
  status?: NodeStatus;
  prevStatus?: NodeStatus | null;
  explanationText?: string | null;
  suppressedAt: number;
  morningDigestEligible?: boolean;
}

export interface MorningDigestMessage {
  title: string;
  content: string;
  alertType: 'node_result';
  severity: NotificationSeverity;
  nodeIds: string[];
  totalSuppressedEvents: number;
  templateVars: Record<string, string | number | boolean | null>;
}

const DEFAULT_COOLDOWN_MIN = 60;
const DEFAULT_TIMEZONE = 'Asia/Shanghai';
const MS_PER_MINUTE = 60_000;
const MS_PER_HOUR = 3_600_000;

const QUIET_HOURS_FORMATTER_CACHE = new Map<string, Intl.DateTimeFormat>();

export function isNonAlertNodeStatus(status: NodeStatus): boolean {
  return status === 'check_error_indeterminate' || status === 'unsupported_protocol';
}

function getQuietHoursFormatter(timezone: string): Intl.DateTimeFormat {
  const tz = timezone.trim() || DEFAULT_TIMEZONE;
  let fmt = QUIET_HOURS_FORMATTER_CACHE.get(tz);
  if (!fmt) {
    try {
      fmt = new Intl.DateTimeFormat('en-US', {
        timeZone: tz,
        hour: '2-digit',
        minute: '2-digit',
        hourCycle: 'h23',
      });
    } catch {
      return getQuietHoursFormatter('UTC');
    }
    QUIET_HOURS_FORMATTER_CACHE.set(tz, fmt);
  }
  return fmt;
}

function parseHhMmToMinutes(value: string): number | null {
  const match = /^(\d{1,2}):(\d{2})$/.exec(value.trim());
  if (!match) {
    return null;
  }
  const hour = Number.parseInt(match[1]!, 10);
  const minute = Number.parseInt(match[2]!, 10);
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59) {
    return null;
  }
  return hour * 60 + minute;
}

/**
 * Evaluates whether `nowMs` falls within `[start, end)` local wall-clock time in `quietHours.timezone`,
 * cleanly handling overnight windows such as `23:00`–`08:00`.
 */
export function isInQuietHours(
  quietHours: QuietHoursConfig | null | undefined,
  nowMs: number,
): boolean {
  if (!quietHours || !quietHours.enabled) {
    return false;
  }
  const startMin = parseHhMmToMinutes(quietHours.start);
  const endMin = parseHhMmToMinutes(quietHours.end);
  if (startMin === null || endMin === null || startMin === endMin) {
    return false;
  }

  const fmt = getQuietHoursFormatter(quietHours.timezone ?? DEFAULT_TIMEZONE);
  const parts = fmt.formatToParts(new Date(nowMs));
  let hour = 0;
  let minute = 0;
  for (const part of parts) {
    if (part.type === 'hour') {
      hour = Number.parseInt(part.value, 10);
    } else if (part.type === 'minute') {
      minute = Number.parseInt(part.value, 10);
    }
  }
  if (hour === 24) {
    hour = 0;
  }
  const currentMin = hour * 60 + minute;

  if (startMin < endMin) {
    return currentMin >= startMin && currentMin < endMin;
  }
  // Overnight window (e.g. 23:00 -> 08:00)
  return currentMin >= startMin || currentMin < endMin;
}

function normalizeNonNegativeNumber(value: number | undefined, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(0, value);
}

function deduplicateChannelIds(channelIds: readonly string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of channelIds) {
    const id = raw.trim();
    if (id.length > 0 && !seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

function isRecoveryTransition(node: BatchNodeResultInput): boolean {
  if (node.status !== 'healthy') {
    return false;
  }
  if (node.prevStatus != null) {
    return isAbnormalNodeStatus(node.prevStatus);
  }
  return node.statusChanged === true;
}

function isSeverityEscalation(node: BatchNodeResultInput): boolean {
  if (!isAbnormalNodeStatus(node.status)) {
    return false;
  }
  if (node.prevStatus == null || !isAbnormalNodeStatus(node.prevStatus)) {
    return false;
  }
  return NODE_STATUS_SEVERITY[node.status] > NODE_STATUS_SEVERITY[node.prevStatus];
}

function isNewIncident(node: BatchNodeResultInput): boolean {
  if (!isAbnormalNodeStatus(node.status)) {
    return false;
  }
  if (node.prevStatus != null) {
    return !isAbnormalNodeStatus(node.prevStatus);
  }
  return node.statusChanged === true;
}

function indexLatestSentFaultLogs(
  recentLogs: readonly RecentNotificationLogInput[],
  nowMs: number,
): Map<string, number> {
  const latestByKey = new Map<string, number>();
  for (const log of recentLogs) {
    if (
      log.status !== 'sent' ||
      log.alertType !== 'node_result' ||
      !log.nodeId ||
      !Number.isFinite(log.sentAt) ||
      log.sentAt > nowMs
    ) {
      continue;
    }
    const key = `${log.channelId}|${log.nodeId}`;
    const prev = latestByKey.get(key);
    if (prev === undefined || log.sentAt > prev) {
      latestByKey.set(key, log.sentAt);
    }
  }
  return latestByKey;
}

function formatNodeDisplayName(node: BatchNodeResultInput): string {
  const base = node.nodeName?.trim() || node.nodeId;
  if (node.host && node.port != null) {
    return `${base} (${node.host}:${node.port})`;
  }
  if (node.host) {
    return `${base} (${node.host})`;
  }
  return base;
}

function formatNodeLine(node: BatchNodeResultInput): string {
  const name = formatNodeDisplayName(node);
  const statusLabel = NODE_STATUS_LABELS[node.status];
  const transition =
    node.statusChanged && node.prevStatus != null && node.prevStatus !== node.status
      ? `${NODE_STATUS_LABELS[node.prevStatus]} -> ${statusLabel}`
      : statusLabel;
  const parts = [`- ${name}: ${transition}`];
  if (node.explanationText && node.explanationText.trim().length > 0) {
    parts.push(node.explanationText.trim());
  }
  return parts.join(' | ');
}

function computeSeverity(nodes: readonly BatchNodeResultInput[]): NotificationSeverity {
  let maxSev: NotificationSeverity = 'info';
  for (const node of nodes) {
    if (
      node.status === 'endpoint_unreachable' ||
      node.status === 'suspected_cross_border_restricted'
    ) {
      return 'critical';
    }
    if (node.status === 'partial_degraded') {
      maxSev = 'warning';
    }
  }
  return maxSev;
}

function computeHighestStatus(nodes: readonly BatchNodeResultInput[]): NodeStatus {
  let winner: NodeStatus = 'healthy';
  for (const node of nodes) {
    if (NODE_STATUS_SEVERITY[node.status] > NODE_STATUS_SEVERITY[winner]) {
      winner = node.status;
    }
  }
  return winner;
}

function buildPerNodeDispatch(
  channelId: string,
  node: BatchNodeResultInput,
  alertType: NotificationAlertType,
  nowMs: number,
): NotificationDispatchPlan {
  const displayName = formatNodeDisplayName(node);
  const statusLabel = NODE_STATUS_LABELS[node.status];
  const isRecovery = alertType === 'recovery';
  const title = isRecovery
    ? `NodeCheck 节点恢复：${node.nodeName?.trim() || node.nodeId}`
    : isAbnormalNodeStatus(node.status)
      ? `NodeCheck 节点告警：${node.nodeName?.trim() || node.nodeId} (${statusLabel})`
      : `NodeCheck 节点巡检：${node.nodeName?.trim() || node.nodeId} (${statusLabel})`;

  const lines = [formatNodeLine(node)];
  if (node.planName) {
    lines.push(`检测计划：${node.planName}`);
  }
  const content = lines.join('\n');
  const severity: NotificationSeverity = isRecovery ? 'info' : computeSeverity([node]);

  return {
    channelId,
    alertType,
    aggregationMode: 'per_node',
    nodeId: node.nodeId,
    nodeIds: [node.nodeId],
    nodes: [node],
    triggeredNodes: [node],
    triggeredTargets: [{ nodeId: node.nodeId, alertType }],
    title,
    content,
    severity,
    templateVars: {
      title,
      content,
      message: content,
      alertType,
      severity,
      timestamp: Math.floor(nowMs / 1000),
      isoTime: new Date(nowMs).toISOString(),
      batchId: node.batchId ?? null,
      planId: node.planId ?? null,
      planName: node.planName ?? null,
      nodeId: node.nodeId,
      nodeName: node.nodeName ?? node.nodeId,
      nodeDisplayName: displayName,
      host: node.host ?? null,
      port: node.port ?? null,
      status: node.status,
      statusLabel,
      prevStatus: node.prevStatus ?? null,
      explanation: node.explanationText ?? '',
      nodeCount: 1,
      abnormalCount: isAbnormalNodeStatus(node.status) ? 1 : 0,
      healthyCount: node.status === 'healthy' ? 1 : 0,
      recoveryCount: isRecovery ? 1 : 0,
    },
    createdAt: nowMs,
  };
}

function buildBatchSummaryDispatch(
  channelId: string,
  nodes: readonly BatchNodeResultInput[],
  triggeredCandidates: readonly TriggeredNodeCandidate[],
  alertType: NotificationAlertType,
  nowMs: number,
): NotificationDispatchPlan {
  let abnormalCount = 0;
  let healthyCount = 0;
  let recoveryCount = 0;
  for (const node of nodes) {
    if (isAbnormalNodeStatus(node.status)) {
      abnormalCount += 1;
    } else if (node.status === 'healthy') {
      healthyCount += 1;
      if (isRecoveryTransition(node)) {
        recoveryCount += 1;
      }
    }
  }

  const first = nodes[0];
  const planName = first?.planName ?? null;
  const planPrefix = planName ? `[${planName}] ` : '';
  const title =
    alertType === 'recovery'
      ? `${planPrefix}NodeCheck 恢复通知（${recoveryCount} 个节点已恢复）`
      : abnormalCount > 0
        ? `${planPrefix}NodeCheck 巡检告警（异常 ${abnormalCount} / 共 ${nodes.length}）`
        : `${planPrefix}NodeCheck 巡检汇报（全部正常，共 ${nodes.length} 个节点）`;

  const lines = nodes.map((n) => formatNodeLine(n));
  const content = lines.join('\n');
  const severity: NotificationSeverity =
    alertType === 'recovery' ? 'info' : computeSeverity(nodes);
  const highestStatus = computeHighestStatus(nodes);

  return {
    channelId,
    alertType,
    aggregationMode: 'batch_summary',
    nodeId: null,
    nodeIds: nodes.map((n) => n.nodeId),
    nodes: [...nodes],
    triggeredNodes: triggeredCandidates.map((c) => c.node),
    triggeredTargets: triggeredCandidates.map((c) => ({
      nodeId: c.node.nodeId,
      alertType: c.alertType,
    })),
    title,
    content,
    severity,
    templateVars: {
      title,
      content,
      message: content,
      alertType,
      severity,
      timestamp: Math.floor(nowMs / 1000),
      isoTime: new Date(nowMs).toISOString(),
      batchId: first?.batchId ?? null,
      planId: first?.planId ?? null,
      planName,
      nodeId: '',
      nodeName: '',
      status: highestStatus,
      statusLabel: NODE_STATUS_LABELS[highestStatus],
      nodeCount: nodes.length,
      abnormalCount,
      healthyCount,
      recoveryCount,
    },
    createdAt: nowMs,
  };
}

interface TriggeredNodeCandidate {
  node: BatchNodeResultInput;
  alertType: NotificationAlertType;
  recovery: boolean;
  escalation: boolean;
  repeatReminderDue: boolean;
}

/**
 * Detailed 3D orthogonal policy evaluation returning both actionable dispatches and
 * suppressed entries (`suppressed_cooldown` / `suppressed_quiet`) for `notification_logs`.
 */
export function evaluateNotificationPolicyDetailed(
  policy: NotificationPolicyInput,
  batchResults: readonly BatchNodeResultInput[],
  recentLogs: readonly RecentNotificationLogInput[],
  nowMs: number,
): PolicyEvaluationResult {
  const channelIds = deduplicateChannelIds(policy.channelIds);
  if (channelIds.length === 0 || batchResults.length === 0) {
    return { dispatches: [], suppressed: [] };
  }

  // Spec Section 7.3: check_error_indeterminate and unsupported_protocol NEVER trigger node alerts.
  const alertableNodes = batchResults.filter((n) => !isNonAlertNodeStatus(n.status));
  if (alertableNodes.length === 0) {
    return { dispatches: [], suppressed: [] };
  }

  const cooldownMin = normalizeNonNegativeNumber(policy.cooldownMin, DEFAULT_COOLDOWN_MIN);
  const cooldownMs = cooldownMin * MS_PER_MINUTE;
  const repeatIntervalHr = normalizeNonNegativeNumber(policy.repeatIntervalHr, 0);
  const repeatMs = repeatIntervalHr > 0 ? repeatIntervalHr * MS_PER_HOUR : Infinity;
  const quietNow = isInQuietHours(policy.quietHours, nowMs);
  const morningDigestEligible = policy.quietHours?.morningDigest !== false;
  const latestFaultSentByKey = indexLatestSentFaultLogs(recentLogs, nowMs);

  const isAllNodesPeriodicReport =
    policy.contentMode === 'all_nodes' && policy.triggerMode === 'every_run';

  const dispatches: NotificationDispatchPlan[] = [];
  const suppressed: SuppressedNotificationEntry[] = [];

  for (const channelId of channelIds) {
    const eligibleCandidates: TriggeredNodeCandidate[] = [];

    for (const node of alertableNodes) {
      const abnormal = isAbnormalNodeStatus(node.status);
      const recovery = isRecoveryTransition(node);
      const escalation = isSeverityEscalation(node);
      const incident = isNewIncident(node);
      const lastFaultSentAt = latestFaultSentByKey.get(`${channelId}|${node.nodeId}`);
      const elapsedSinceLastFaultMs =
        lastFaultSentAt !== undefined ? nowMs - lastFaultSentAt : Infinity;
      const repeatReminderDue =
        abnormal &&
        repeatIntervalHr > 0 &&
        !incident &&
        !escalation &&
        elapsedSinceLastFaultMs >= repeatMs;

      // Step 1: Determine trigger eligibility per (contentMode × triggerMode)
      let triggered = false;
      let alertType: NotificationAlertType = 'node_result';

      if (policy.triggerMode === 'every_run') {
        if (policy.contentMode === 'all_nodes') {
          triggered = true;
          alertType = recovery ? 'recovery' : 'node_result';
        } else {
          // abnormal_only + every_run
          if (abnormal) {
            triggered = true;
            alertType = 'node_result';
          }
        }
      } else if (policy.triggerMode === 'state_change_only') {
        if (recovery) {
          triggered = true;
          alertType = 'recovery';
        } else if (abnormal && node.statusChanged) {
          triggered = true;
          alertType = 'node_result';
        } else if (repeatReminderDue) {
          triggered = true;
          alertType = 'node_result';
        } else if (policy.contentMode === 'all_nodes' && node.statusChanged) {
          triggered = true;
          alertType = 'node_result';
        }
      } else {
        // incident_and_recovery
        if (recovery) {
          triggered = true;
          alertType = 'recovery';
        } else if (incident || escalation || repeatReminderDue) {
          triggered = true;
          alertType = 'node_result';
        }
      }

      if (!triggered) {
        continue;
      }

      // Step 2: Per-(nodeId, channelId) fault cooldown check
      // Recovery, severity escalation, repeat reminders, and all_nodes+every_run periodic reports bypass fault cooldown.
      if (
        !isAllNodesPeriodicReport &&
        abnormal &&
        !recovery &&
        !escalation &&
        !repeatReminderDue &&
        cooldownMs > 0 &&
        lastFaultSentAt !== undefined &&
        elapsedSinceLastFaultMs < cooldownMs &&
        elapsedSinceLastFaultMs < repeatMs
      ) {
        suppressed.push({
          channelId,
          nodeId: node.nodeId,
          alertType,
          reason: 'suppressed_cooldown',
          node,
          suppressedAt: nowMs,
          morningDigestEligible: false,
        });
        continue;
      }

      eligibleCandidates.push({
        node,
        alertType,
        recovery,
        escalation,
        repeatReminderDue,
      });
    }

    if (eligibleCandidates.length === 0) {
      continue;
    }

    // Step 3: Quiet hours suppression
    if (quietNow) {
      for (const candidate of eligibleCandidates) {
        suppressed.push({
          channelId,
          nodeId: candidate.node.nodeId,
          alertType: candidate.alertType,
          reason: 'suppressed_quiet',
          node: candidate.node,
          suppressedAt: nowMs,
          morningDigestEligible,
        });
      }
      continue;
    }

    // Step 4: Aggregation (batch_summary vs per_node)
    if (policy.aggregationMode === 'per_node') {
      for (const candidate of eligibleCandidates) {
        dispatches.push(
          buildPerNodeDispatch(channelId, candidate.node, candidate.alertType, nowMs),
        );
      }
    } else {
      const summaryNodes =
        policy.contentMode === 'all_nodes'
          ? alertableNodes
          : eligibleCandidates.map((c) => c.node);
      const allRecoveries = eligibleCandidates.every((c) => c.recovery);
      const summaryAlertType: NotificationAlertType = allRecoveries ? 'recovery' : 'node_result';
      dispatches.push(
        buildBatchSummaryDispatch(
          channelId,
          summaryNodes,
          eligibleCandidates,
          summaryAlertType,
          nowMs,
        ),
      );
    }
  }

  return { dispatches, suppressed };
}

/**
 * Evaluates a 3D notification policy (`contentMode × aggregationMode × triggerMode`) with
 * cooldown and quiet-hours guards, returning only actionable dispatch plans (`[]` when silent or suppressed).
 */
export function evaluateNotificationPolicy(
  policy: NotificationPolicyInput,
  batchResults: readonly BatchNodeResultInput[],
  recentLogs: readonly RecentNotificationLogInput[],
  nowMs: number,
): NotificationDispatchPlan[] {
  return evaluateNotificationPolicyDetailed(policy, batchResults, recentLogs, nowMs).dispatches;
}

/**
 * Builds a morning digest message summarizing alerts suppressed during quiet hours.
 * Returns `null` when there are no eligible quiet-hours suppressed entries.
 */
export function buildMorningDigest(
  suppressedEntries: readonly MorningDigestSourceEntry[],
  opts?: { timezone?: string; nowMs?: number },
): MorningDigestMessage | null {
  const quietEntries = suppressedEntries.filter(
    (entry) =>
      entry.reason !== 'suppressed_cooldown' && entry.morningDigestEligible !== false,
  );
  if (quietEntries.length === 0) {
    return null;
  }

  interface GroupedQuietNode {
    key: string;
    nodeId: string | null;
    nodeName: string;
    host?: string;
    port?: number;
    status: NodeStatus;
    explanationText?: string | null;
    count: number;
    latestAt: number;
  }

  const grouped = new Map<string, GroupedQuietNode>();
  for (const entry of quietEntries) {
    const node = entry.node;
    const nodeId = entry.nodeId ?? node?.nodeId ?? null;
    const key = nodeId ?? `unknown_${grouped.size}`;
    const status: NodeStatus = node?.status ?? entry.status ?? 'endpoint_unreachable';
    const nodeName = node?.nodeName ?? entry.nodeName ?? nodeId ?? '未知节点';
    const host = node?.host ?? entry.host;
    const port = node?.port ?? entry.port;
    const explanationText = node?.explanationText ?? entry.explanationText ?? null;

    const existing = grouped.get(key);
    if (!existing) {
      grouped.set(key, {
        key,
        nodeId,
        nodeName,
        host,
        port,
        status,
        explanationText,
        count: 1,
        latestAt: entry.suppressedAt,
      });
    } else {
      existing.count += 1;
      if (entry.suppressedAt >= existing.latestAt) {
        existing.latestAt = entry.suppressedAt;
        existing.status = status;
        existing.nodeName = nodeName;
        existing.host = host;
        existing.port = port;
        existing.explanationText = explanationText;
      }
    }
  }

  const items = [...grouped.values()].sort(
    (a, b) => NODE_STATUS_SEVERITY[b.status] - NODE_STATUS_SEVERITY[a.status],
  );
  const nowMs = opts?.nowMs ?? Math.max(...items.map((i) => i.latestAt));
  const title = `NodeCheck 早间汇总（夜间共抑制 ${quietEntries.length} 条，涉及 ${items.length} 个节点）`;
  const lines = items.map((item) => {
    const endpoint =
      item.host && item.port != null
        ? `${item.nodeName} (${item.host}:${item.port})`
        : item.host
          ? `${item.nodeName} (${item.host})`
          : item.nodeName;
    const label = NODE_STATUS_LABELS[item.status];
    const parts = [`- ${endpoint}: ${label}（夜间触发 ${item.count} 次）`];
    if (item.explanationText && item.explanationText.trim().length > 0) {
      parts.push(item.explanationText.trim());
    }
    return parts.join(' | ');
  });

  const content = lines.join('\n');
  const severity: NotificationSeverity = items.some(
    (i) =>
      i.status === 'endpoint_unreachable' || i.status === 'suspected_cross_border_restricted',
  )
    ? 'critical'
    : items.some((i) => i.status === 'partial_degraded')
      ? 'warning'
      : 'info';

  const nodeIds = items.map((i) => i.nodeId).filter((id): id is string => id !== null);

  return {
    title,
    content,
    alertType: 'node_result',
    severity,
    nodeIds,
    totalSuppressedEvents: quietEntries.length,
    templateVars: {
      title,
      content,
      message: content,
      alertType: 'node_result',
      severity,
      timestamp: Math.floor(nowMs / 1000),
      isoTime: new Date(nowMs).toISOString(),
      nodeCount: items.length,
      totalSuppressedEvents: quietEntries.length,
      timezone: opts?.timezone ?? DEFAULT_TIMEZONE,
    },
  };
}

/**
 * Builds independent system-alert dispatch plans (provider outage / circuit open, quota exhausted,
 * Cloudflare Free quota > 85%) whenever `policy.systemAlertsEnabled !== false`.
 */
export function buildSystemAlertDispatch(
  policy: NotificationPolicyInput,
  alert: SystemAlertInput,
  nowMs: number,
  opts?: { respectQuietHours?: boolean },
): NotificationDispatchPlan[] {
  if (policy.systemAlertsEnabled === false) {
    return [];
  }
  if (opts?.respectQuietHours === true && isInQuietHours(policy.quietHours, nowMs)) {
    return [];
  }

  const channelIds = deduplicateChannelIds(policy.channelIds);
  if (channelIds.length === 0) {
    return [];
  }

  const severity: NotificationSeverity = alert.severity ?? 'warning';
  const title = `NodeCheck 系统告警：${alert.title}`;
  const detailLines: string[] = [alert.message];
  if (alert.details) {
    for (const [k, v] of Object.entries(alert.details)) {
      if (v !== undefined && v !== null) {
        detailLines.push(`- ${k}: ${String(v)}`);
      }
    }
  }
  const content = detailLines.join('\n');

  const baseVars: Record<string, string | number | boolean | null> = {
    title,
    content,
    message: content,
    alertType: 'system_alert',
    severity,
    alertKind: alert.kind,
    sourceId: alert.sourceId ?? null,
    timestamp: Math.floor(nowMs / 1000),
    isoTime: new Date(nowMs).toISOString(),
  };
  if (alert.details) {
    for (const [k, v] of Object.entries(alert.details)) {
      if (v !== undefined) {
        baseVars[k] = v;
      }
    }
  }

  return channelIds.map((channelId) => ({
    channelId,
    alertType: 'system_alert',
    aggregationMode: 'batch_summary',
    nodeId: null,
    nodeIds: [],
    nodes: [],
    triggeredNodes: [],
    triggeredTargets: [],
    title,
    content,
    severity,
    templateVars: { ...baseVars },
    createdAt: nowMs,
  }));
}
