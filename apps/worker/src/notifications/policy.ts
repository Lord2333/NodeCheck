import {
  APP_VERSION,
  normalizeNodeStatus,
  type GfwBlockScope,
  type IpProtocol,
  type NodeStatus,
} from '@nodecheck/shared';
import {
  GFW_BLOCK_SCOPE_LABELS,
  NODE_STATUS_LABELS,
  NODE_STATUS_SEVERITY,
  PROBE_GROUP_LABELS,
  getGfwBlockScopeSeverity,
  isAbnormalNodeStatus,
  normalizeGfwBlockScope,
  type VerdictEvidenceSummary,
} from '../engine/rollup';
import type { BlockScopeEscalationKind } from '../engine/verdict';
import {
  formatDurationLabel,
  formatRichTestTimestamp,
  formatTriggerTypeLabel,
  type NotificationAbnormalAnalysisItem,
  type NotificationNodeResultItem,
  type NotificationQuotaSummary,
  type NotificationRichReport,
} from './rich-format';

export const IP_PROTOCOL_LABELS: Readonly<Record<IpProtocol, string>> = {
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  dual_stack: '双栈',
  unknown: '未知',
};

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

export interface NotificationBatchMetadata {
  testedAtMs?: number;
  startedAtMs?: number | null;
  finishedAtMs?: number | null;
  timezone?: string;
  triggerType?: string | null;
  quotaUsage?: NotificationQuotaSummary | null;
}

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
  gfwBlockScope?: GfwBlockScope;
  prevGfwBlockScope?: GfwBlockScope | null;
  remediationHint?: string | null;
  ipProtocol?: IpProtocol | null;
  blockScopeEscalationKind?: BlockScopeEscalationKind;
  cnLatencySummary?: string | null;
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
  richReport?: NotificationRichReport;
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
  gfwBlockScope?: GfwBlockScope;
  remediationHint?: string | null;
  ipProtocol?: IpProtocol | null;
  cnLatencySummary?: string | null;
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
  richReport?: NotificationRichReport;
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
  const status = normalizeNodeStatus(node.status);
  if (status !== 'healthy') {
    return false;
  }
  if (node.prevStatus != null) {
    return isAbnormalNodeStatus(normalizeNodeStatus(node.prevStatus));
  }
  return node.statusChanged === true;
}

function isSeverityEscalation(node: BatchNodeResultInput): boolean {
  const status = normalizeNodeStatus(node.status);
  if (!isAbnormalNodeStatus(status)) {
    return false;
  }
  if (node.prevStatus == null) {
    return false;
  }
  const prevStatus = normalizeNodeStatus(node.prevStatus);
  if (!isAbnormalNodeStatus(prevStatus)) {
    return false;
  }
  return NODE_STATUS_SEVERITY[status] > NODE_STATUS_SEVERITY[prevStatus];
}

export function canStatusCarryGfwBlockScope(status: NodeStatus | string | null | undefined): boolean {
  if (!status) {
    return false;
  }
  return isAbnormalNodeStatus(normalizeNodeStatus(status));
}

export function maskGfwBlockScopeForStatus(
  status: NodeStatus | string | null | undefined,
  scope: GfwBlockScope | string | null | undefined,
): GfwBlockScope {
  return canStatusCarryGfwBlockScope(status) ? normalizeGfwBlockScope(scope) : 'none';
}

export function maskRemediationHintForStatus(
  status: NodeStatus | string | null | undefined,
  hint: string | null | undefined,
): string | null {
  if (!canStatusCarryGfwBlockScope(status)) {
    return null;
  }
  const trimmed = hint?.trim() ?? '';
  return trimmed.length > 0 ? trimmed : null;
}

function formatStatusLabelWithScope(status: NodeStatus, scope: GfwBlockScope): string {
  if (scope === 'none') {
    return NODE_STATUS_LABELS[status];
  }
  if (status === 'gfw_blocked') {
    return GFW_BLOCK_SCOPE_LABELS[scope];
  }
  return `${NODE_STATUS_LABELS[status]}（${GFW_BLOCK_SCOPE_LABELS[scope]}）`;
}

export function resolveBlockScopeEscalationKind(
  node: Pick<
    BatchNodeResultInput,
    'status' | 'prevStatus' | 'gfwBlockScope' | 'prevGfwBlockScope' | 'blockScopeEscalationKind'
  >,
): BlockScopeEscalationKind {
  const status = normalizeNodeStatus(node.status);
  if (!canStatusCarryGfwBlockScope(status)) {
    return 'none';
  }
  if (node.blockScopeEscalationKind && node.blockScopeEscalationKind !== 'none') {
    return node.blockScopeEscalationKind;
  }
  const prevStatus = node.prevStatus != null ? normalizeNodeStatus(node.prevStatus) : null;
  if (prevStatus === status && node.prevGfwBlockScope != null) {
    const prevScope = maskGfwBlockScopeForStatus(prevStatus, node.prevGfwBlockScope);
    const currScope = maskGfwBlockScopeForStatus(status, node.gfwBlockScope);
    if (prevScope === 'port_blocked' && currScope === 'ip_blocked') {
      return 'port_to_ip';
    }
    if (
      (prevScope === 'indeterminate_icmp_disabled' || prevScope === 'none') &&
      (currScope === 'port_blocked' || currScope === 'ip_blocked')
    ) {
      return 'indeterminate_to_resolved';
    }
  }
  return 'none';
}

function isNewIncident(node: BatchNodeResultInput): boolean {
  const status = normalizeNodeStatus(node.status);
  if (!isAbnormalNodeStatus(status)) {
    return false;
  }
  if (node.prevStatus != null) {
    return !isAbnormalNodeStatus(normalizeNodeStatus(node.prevStatus));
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

/**
 * Formats CN 3-ISP (电信 / 联通 / 移动) TCP latency summary from normalized `VerdictEvidenceSummary`.
 */
export function formatCnLatencySummary(
  evidence: VerdictEvidenceSummary | null | undefined,
): string | null {
  if (!evidence?.groups) {
    return null;
  }
  const parts: string[] = [];
  for (const group of ['cn_ct', 'cn_cu', 'cn_cm'] as const) {
    const stats = evidence.groups[group];
    if (!stats || stats.total <= 0) {
      continue;
    }
    const label = PROBE_GROUP_LABELS[group];
    const v4 = stats.byIpVersion?.v4;
    const v6 = stats.byIpVersion?.v6;
    if (v4 && v6 && v4.state !== v6.state) {
      const v4Text =
        v4.state === 'group_ok'
          ? v4.avgRttMs !== null
            ? `v4 ${Math.round(v4.avgRttMs)}ms`
            : 'v4正常'
          : 'v4断';
      const v6Text =
        v6.state === 'group_ok'
          ? v6.avgRttMs !== null
            ? `v6 ${Math.round(v6.avgRttMs)}ms`
            : 'v6正常'
          : 'v6断';
      parts.push(`${label} ${v4Text}/${v6Text}`);
    } else if (stats.state === 'group_ok') {
      parts.push(stats.avgRttMs !== null ? `${label} ${Math.round(stats.avgRttMs)}ms` : `${label} 正常`);
    } else {
      parts.push(`${label} 超时`);
    }
  }
  return parts.length > 0 ? parts.join(' / ') : null;
}

function formatGfwBlockScopeLabel(scope: GfwBlockScope | null | undefined): string {
  const normalized = normalizeGfwBlockScope(scope);
  return normalized === 'none' ? '' : GFW_BLOCK_SCOPE_LABELS[normalized];
}

function formatNodeDisplayName(node: BatchNodeResultInput): string {
  const base = node.nodeName?.trim() || node.nodeId;
  const protoSuffix =
    node.ipProtocol && node.ipProtocol !== 'unknown'
      ? ` [${IP_PROTOCOL_LABELS[node.ipProtocol]}]`
      : '';
  if (node.host && node.port != null) {
    return `${base} (${node.host}:${node.port})${protoSuffix}`;
  }
  if (node.host) {
    return `${base} (${node.host})${protoSuffix}`;
  }
  return `${base}${protoSuffix}`;
}

function formatNodeLine(node: BatchNodeResultInput): string {
  const name = formatNodeDisplayName(node);
  const status = normalizeNodeStatus(node.status);
  const prevStatus = node.prevStatus != null ? normalizeNodeStatus(node.prevStatus) : null;
  const currScope = maskGfwBlockScopeForStatus(status, node.gfwBlockScope);
  const prevScope = maskGfwBlockScopeForStatus(prevStatus, node.prevGfwBlockScope);
  const currLabel = formatStatusLabelWithScope(status, currScope);

  let transition: string;
  if (node.statusChanged && prevStatus != null && prevStatus !== status) {
    const prevLabel = formatStatusLabelWithScope(prevStatus, prevScope);
    transition = `${prevLabel} -> ${currLabel}`;
  } else if (prevScope !== 'none' && currScope !== 'none' && prevScope !== currScope) {
    transition = `${formatStatusLabelWithScope(status, prevScope)} -> ${currLabel}`;
  } else {
    transition = currLabel;
  }

  const parts = [`- ${name}: ${transition}`];
  if (node.cnLatencySummary && node.cnLatencySummary.trim().length > 0) {
    parts.push(`三网延迟：${node.cnLatencySummary.trim()}`);
  }
  const explanation = node.explanationText?.trim() ?? '';
  if (explanation.length > 0) {
    parts.push(explanation);
  }
  const hint = maskRemediationHintForStatus(status, node.remediationHint) ?? '';
  if (hint.length > 0 && !explanation.includes(hint)) {
    parts.push(`建议：${hint}`);
  }
  return parts.join(' | ');
}

function computeSeverity(nodes: readonly BatchNodeResultInput[]): NotificationSeverity {
  let maxSev: NotificationSeverity = 'info';
  for (const node of nodes) {
    const status = normalizeNodeStatus(node.status);
    if (status === 'endpoint_unreachable' || status === 'gfw_blocked') {
      return 'critical';
    }
    if (status === 'partial_degraded') {
      maxSev = 'warning';
    }
  }
  return maxSev;
}

function computeHighestStatus(nodes: readonly BatchNodeResultInput[]): NodeStatus {
  let winner: NodeStatus = 'healthy';
  for (const node of nodes) {
    const status = normalizeNodeStatus(node.status);
    if (NODE_STATUS_SEVERITY[status] > NODE_STATUS_SEVERITY[winner]) {
      winner = status;
    }
  }
  return winner;
}

function pickLeadNode(nodes: readonly BatchNodeResultInput[]): BatchNodeResultInput | undefined {
  let winner: BatchNodeResultInput | undefined;
  for (const node of nodes) {
    if (!winner) {
      winner = node;
      continue;
    }
    const sevDiff =
      NODE_STATUS_SEVERITY[normalizeNodeStatus(node.status)] -
      NODE_STATUS_SEVERITY[normalizeNodeStatus(winner.status)];
    if (sevDiff > 0) {
      winner = node;
    } else if (
      sevDiff === 0 &&
      getGfwBlockScopeSeverity(maskGfwBlockScopeForStatus(node.status, node.gfwBlockScope)) >
        getGfwBlockScopeSeverity(maskGfwBlockScopeForStatus(winner.status, winner.gfwBlockScope))
    ) {
      winner = node;
    }
  }
  return winner;
}

function buildNodeTemplateVarFields(
  node: BatchNodeResultInput | undefined,
): Record<string, string | number | boolean | null> {
  if (!node) {
    return {
      gfwBlockScope: 'none',
      gfwBlockScopeLabel: '',
      remediationHint: '',
      ipProtocol: '',
      ipProtocolLabel: '',
      cnLatencySummary: '',
      'node.id': '',
      'node.name': '',
      'node.host': '',
      'node.port': null,
      'node.status': '',
      'node.statusLabel': '',
      'node.gfwBlockScope': 'none',
      'node.gfwBlockScopeLabel': '',
      'node.remediationHint': '',
      'node.ipProtocol': '',
      'node.ipProtocolLabel': '',
      'node.cnLatencySummary': '',
      'node.explanation': '',
    };
  }
  const status = normalizeNodeStatus(node.status);
  const statusLabel = NODE_STATUS_LABELS[status];
  const scope = maskGfwBlockScopeForStatus(status, node.gfwBlockScope);
  const scopeLabel = formatGfwBlockScopeLabel(scope);
  const remediationHint = maskRemediationHintForStatus(status, node.remediationHint) ?? '';
  const ipProtocol = node.ipProtocol ?? '';
  const ipProtocolLabel = node.ipProtocol ? IP_PROTOCOL_LABELS[node.ipProtocol] : '';
  const cnLatencySummary = node.cnLatencySummary?.trim() ?? '';
  const explanation = node.explanationText ?? '';

  return {
    gfwBlockScope: scope,
    gfwBlockScopeLabel: scopeLabel,
    remediationHint,
    ipProtocol,
    ipProtocolLabel,
    cnLatencySummary,
    'node.id': node.nodeId,
    'node.name': node.nodeName ?? node.nodeId,
    'node.host': node.host ?? '',
    'node.port': node.port ?? null,
    'node.status': status,
    'node.statusLabel': statusLabel,
    'node.gfwBlockScope': scope,
    'node.gfwBlockScopeLabel': scopeLabel,
    'node.remediationHint': remediationHint,
    'node.ipProtocol': ipProtocol,
    'node.ipProtocolLabel': ipProtocolLabel,
    'node.cnLatencySummary': cnLatencySummary,
    'node.explanation': explanation,
  };
}

function formatCleanNodeDisplayName(
  node: Pick<BatchNodeResultInput, 'nodeId' | 'nodeName' | 'host' | 'port'>,
): string {
  const base = node.nodeName?.trim() || node.nodeId;
  if (node.host && node.port != null) {
    return `${base} (${node.host}:${node.port})`;
  }
  if (node.host) {
    return `${base} (${node.host})`;
  }
  return base;
}

function resolveBatchTiming(
  nowMs: number,
  batchMeta?: NotificationBatchMetadata,
): {
  timezone: string;
  testedAtMs: number;
  testedAtFormatted: string;
  durationSec: number | null;
  triggerLabel: string | null;
} {
  const timezone = batchMeta?.timezone?.trim() || DEFAULT_TIMEZONE;
  const testedAtMs = batchMeta?.finishedAtMs ?? batchMeta?.testedAtMs ?? nowMs;
  const testedAtFormatted = formatRichTestTimestamp(testedAtMs, timezone);
  const durationSec =
    batchMeta?.startedAtMs != null &&
    batchMeta?.finishedAtMs != null &&
    Number.isFinite(batchMeta.startedAtMs) &&
    Number.isFinite(batchMeta.finishedAtMs) &&
    batchMeta.finishedAtMs >= batchMeta.startedAtMs
      ? Math.round((batchMeta.finishedAtMs - batchMeta.startedAtMs) / 1000)
      : null;
  const triggerLabel = formatTriggerTypeLabel(batchMeta?.triggerType);
  return { timezone, testedAtMs, testedAtFormatted, durationSec, triggerLabel };
}

function buildNodesRichReport(params: {
  kind: 'batch_summary' | 'per_node';
  headerTitle: string;
  severity: NotificationSeverity;
  alertType: NotificationAlertType;
  planName: string | null;
  batchId: string | null;
  nodes: readonly BatchNodeResultInput[];
  nowMs: number;
  batchMeta?: NotificationBatchMetadata;
}): NotificationRichReport {
  const timing = resolveBatchTiming(params.nowMs, params.batchMeta);
  let healthy = 0;
  let abnormal = 0;
  let gfwBlocked = 0;
  let unreachable = 0;
  let degraded = 0;
  let indeterminate = 0;
  let recovered = 0;

  const nodeResults: NotificationNodeResultItem[] = [];
  const abnormalAnalysis: NotificationAbnormalAnalysisItem[] = [];

  for (const node of params.nodes) {
    const status = normalizeNodeStatus(node.status);
    const prevStatus = node.prevStatus != null ? normalizeNodeStatus(node.prevStatus) : null;
    const currScope = maskGfwBlockScopeForStatus(status, node.gfwBlockScope);
    const prevScope = maskGfwBlockScopeForStatus(prevStatus, node.prevGfwBlockScope);
    const statusLabel = formatStatusLabelWithScope(status, currScope);
    const prevStatusLabel =
      prevStatus != null ? formatStatusLabelWithScope(prevStatus, prevScope) : null;
    const ipProtocolLabel =
      node.ipProtocol && node.ipProtocol !== 'unknown'
        ? IP_PROTOCOL_LABELS[node.ipProtocol]
        : null;
    const nodeDisplayName = formatCleanNodeDisplayName(node);
    const cnLatencySummary = node.cnLatencySummary?.trim() || null;
    const avgRttMs =
      typeof node.avgRttMs === 'number' && Number.isFinite(node.avgRttMs) ? node.avgRttMs : null;

    let statusTransition: string | null = null;
    if (node.statusChanged && prevStatus != null && prevStatus !== status && prevStatusLabel) {
      statusTransition = `${prevStatusLabel} → ${statusLabel}`;
    } else if (prevScope !== 'none' && currScope !== 'none' && prevScope !== currScope) {
      statusTransition = `${formatStatusLabelWithScope(status, prevScope)} → ${statusLabel}`;
    }

    if (status === 'healthy') {
      healthy += 1;
      if (isRecoveryTransition(node)) {
        recovered += 1;
      }
    } else if (isAbnormalNodeStatus(status)) {
      abnormal += 1;
      if (status === 'gfw_blocked') gfwBlocked += 1;
      else if (status === 'endpoint_unreachable') unreachable += 1;
      else if (status === 'partial_degraded') degraded += 1;
    } else {
      indeterminate += 1;
    }

    nodeResults.push({
      nodeDisplayName,
      ipProtocolLabel,
      status,
      statusLabel,
      prevStatusLabel,
      cnLatencySummary,
      avgRttMs,
      statusTransition,
    });

    if (isAbnormalNodeStatus(status)) {
      const gfwBlockScopeLabel = currScope !== 'none' ? GFW_BLOCK_SCOPE_LABELS[currScope] : null;
      const explanationText = node.explanationText?.trim() || null;
      const remediationHint = maskRemediationHintForStatus(status, node.remediationHint);
      abnormalAnalysis.push({
        nodeDisplayName,
        ipProtocolLabel,
        status,
        statusLabel,
        prevStatusLabel,
        gfwBlockScopeLabel,
        cnLatencySummary,
        avgRttMs,
        explanationText,
        remediationHint,
      });
    }
  }

  return {
    kind: params.kind,
    headerTitle: params.headerTitle,
    severity: params.severity,
    alertType: params.alertType,
    appVersion: APP_VERSION,
    planName: params.planName,
    triggerLabel: timing.triggerLabel,
    batchId: params.batchId,
    testedAtMs: timing.testedAtMs,
    testedAtFormatted: timing.testedAtFormatted,
    timezone: timing.timezone,
    durationSec: timing.durationSec,
    counts: {
      total: params.nodes.length,
      healthy,
      abnormal,
      gfwBlocked,
      unreachable,
      degraded,
      indeterminate,
      recovered,
    },
    quotaUsage: params.batchMeta?.quotaUsage ?? null,
    nodeResults,
    abnormalAnalysis,
  };
}

function appendBatchMetaPlainLines(
  lines: string[],
  batchMeta: NotificationBatchMetadata | undefined,
  timing: ReturnType<typeof resolveBatchTiming>,
): void {
  if (!batchMeta) {
    return;
  }
  const durationLabel = formatDurationLabel(timing.durationSec);
  lines.push(
    `测试时间：${timing.testedAtFormatted}${durationLabel ? `（耗时 ${durationLabel}）` : ''}`,
  );
  if (batchMeta.quotaUsage) {
    lines.push(`消耗额度：${batchMeta.quotaUsage.summaryText}`);
  }
}

function buildPerNodeDispatch(
  channelId: string,
  node: BatchNodeResultInput,
  alertType: NotificationAlertType,
  nowMs: number,
  batchMeta?: NotificationBatchMetadata,
): NotificationDispatchPlan {
  const displayName = formatNodeDisplayName(node);
  const status = normalizeNodeStatus(node.status);
  const statusLabel = NODE_STATUS_LABELS[status];
  const scope = maskGfwBlockScopeForStatus(status, node.gfwBlockScope);
  const titleStatusLabel = formatStatusLabelWithScope(status, scope);
  const isRecovery = alertType === 'recovery';
  const title = isRecovery
    ? `NodeCheck 节点恢复：${node.nodeName?.trim() || node.nodeId}`
    : isAbnormalNodeStatus(status)
      ? `NodeCheck 节点告警：${node.nodeName?.trim() || node.nodeId} (${titleStatusLabel})`
      : `NodeCheck 节点巡检：${node.nodeName?.trim() || node.nodeId} (${statusLabel})`;

  const timing = resolveBatchTiming(nowMs, batchMeta);
  const lines = [formatNodeLine(node)];
  if (node.planName) {
    lines.push(`检测计划：${node.planName}`);
  }
  appendBatchMetaPlainLines(lines, batchMeta, timing);
  const content = lines.join('\n');
  const severity: NotificationSeverity = isRecovery ? 'info' : computeSeverity([node]);

  const richReport = buildNodesRichReport({
    kind: 'per_node',
    headerTitle: title,
    severity,
    alertType,
    planName: node.planName ?? null,
    batchId: node.batchId ?? null,
    nodes: [node],
    nowMs,
    batchMeta,
  });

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
      testedAt: timing.testedAtFormatted,
      quotaUsage: batchMeta?.quotaUsage?.summaryText ?? '',
      totalCostUnits: batchMeta?.quotaUsage?.totalCostUnits ?? 0,
      appVersion: APP_VERSION,
      batchId: node.batchId ?? null,
      planId: node.planId ?? null,
      planName: node.planName ?? null,
      nodeId: node.nodeId,
      nodeName: node.nodeName ?? node.nodeId,
      nodeDisplayName: displayName,
      host: node.host ?? null,
      port: node.port ?? null,
      status,
      statusLabel,
      prevStatus: node.prevStatus ?? null,
      explanation: node.explanationText ?? '',
      nodeCount: 1,
      abnormalCount: isAbnormalNodeStatus(status) ? 1 : 0,
      healthyCount: status === 'healthy' ? 1 : 0,
      recoveryCount: isRecovery ? 1 : 0,
      ...buildNodeTemplateVarFields(node),
    },
    richReport,
    createdAt: nowMs,
  };
}

function buildBatchSummaryDispatch(
  channelId: string,
  nodes: readonly BatchNodeResultInput[],
  triggeredCandidates: readonly TriggeredNodeCandidate[],
  alertType: NotificationAlertType,
  nowMs: number,
  batchMeta?: NotificationBatchMetadata,
): NotificationDispatchPlan {
  let abnormalCount = 0;
  let healthyCount = 0;
  let recoveryCount = 0;
  for (const node of nodes) {
    const status = normalizeNodeStatus(node.status);
    if (isAbnormalNodeStatus(status)) {
      abnormalCount += 1;
    } else if (status === 'healthy') {
      healthyCount += 1;
      if (isRecoveryTransition(node)) {
        recoveryCount += 1;
      }
    }
  }

  const first = nodes[0];
  const leadNode =
    pickLeadNode(triggeredCandidates.map((c) => c.node)) ?? pickLeadNode(nodes);
  const planName = first?.planName ?? null;
  const planPrefix = planName ? `[${planName}] ` : '';
  const title =
    alertType === 'recovery'
      ? `${planPrefix}NodeCheck 恢复通知（${recoveryCount} 个节点已恢复）`
      : abnormalCount > 0
        ? `${planPrefix}NodeCheck 巡检告警（异常 ${abnormalCount} / 共 ${nodes.length}）`
        : `${planPrefix}NodeCheck 巡检汇报（全部正常，共 ${nodes.length} 个节点）`;

  const timing = resolveBatchTiming(nowMs, batchMeta);
  const lines = nodes.map((n) => formatNodeLine(n));
  appendBatchMetaPlainLines(lines, batchMeta, timing);
  const content = lines.join('\n');
  const severity: NotificationSeverity =
    alertType === 'recovery' ? 'info' : computeSeverity(nodes);
  const highestStatus = computeHighestStatus(nodes);

  const richReport = buildNodesRichReport({
    kind: 'batch_summary',
    headerTitle: title,
    severity,
    alertType,
    planName,
    batchId: first?.batchId ?? null,
    nodes,
    nowMs,
    batchMeta,
  });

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
      testedAt: timing.testedAtFormatted,
      quotaUsage: batchMeta?.quotaUsage?.summaryText ?? '',
      totalCostUnits: batchMeta?.quotaUsage?.totalCostUnits ?? 0,
      appVersion: APP_VERSION,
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
      ...buildNodeTemplateVarFields(leadNode),
    },
    richReport,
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
  batchMeta?: NotificationBatchMetadata,
): PolicyEvaluationResult {
  const channelIds = deduplicateChannelIds(policy.channelIds);
  if (channelIds.length === 0 || batchResults.length === 0) {
    return { dispatches: [], suppressed: [] };
  }

  // Spec Section 7.3: check_error_indeterminate and unsupported_protocol NEVER trigger node alerts.
  const alertableNodes = batchResults.filter(
    (n) => !isNonAlertNodeStatus(normalizeNodeStatus(n.status)),
  );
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
      const normalizedStatus = normalizeNodeStatus(node.status);
      const abnormal = isAbnormalNodeStatus(normalizedStatus);
      const recovery = isRecoveryTransition(node);
      const scopeEscalationKind = resolveBlockScopeEscalationKind(node);
      const isPortToIpEscalation = scopeEscalationKind === 'port_to_ip';
      const isIndeterminateToResolved = scopeEscalationKind === 'indeterminate_to_resolved';
      const escalation = isSeverityEscalation(node) || isPortToIpEscalation;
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
        } else if (
          abnormal &&
          (node.statusChanged || isPortToIpEscalation || isIndeterminateToResolved)
        ) {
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
        // incident_and_recovery: port_blocked -> ip_blocked is a severity escalation!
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
      // Recovery, severity escalation (including port_blocked -> ip_blocked), repeat reminders,
      // and all_nodes+every_run periodic reports bypass fault cooldown;
      // indeterminate_icmp_disabled -> resolved respects cooldownMin.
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
          buildPerNodeDispatch(channelId, candidate.node, candidate.alertType, nowMs, batchMeta),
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
          batchMeta,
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
  batchMeta?: NotificationBatchMetadata,
): NotificationDispatchPlan[] {
  return evaluateNotificationPolicyDetailed(
    policy,
    batchResults,
    recentLogs,
    nowMs,
    batchMeta,
  ).dispatches;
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
    gfwBlockScope: GfwBlockScope;
    remediationHint?: string | null;
    ipProtocol?: IpProtocol | null;
    cnLatencySummary?: string | null;
    explanationText?: string | null;
    count: number;
    latestAt: number;
  }

  const grouped = new Map<string, GroupedQuietNode>();
  for (const entry of quietEntries) {
    const node = entry.node;
    const nodeId = entry.nodeId ?? node?.nodeId ?? null;
    const key = nodeId ?? `unknown_${grouped.size}`;
    const status: NodeStatus = normalizeNodeStatus(
      node?.status ?? entry.status ?? 'endpoint_unreachable',
    );
    const gfwBlockScope = maskGfwBlockScopeForStatus(
      status,
      node?.gfwBlockScope ?? entry.gfwBlockScope,
    );
    const remediationHint = maskRemediationHintForStatus(
      status,
      node?.remediationHint ?? entry.remediationHint,
    );
    const ipProtocol = node?.ipProtocol ?? entry.ipProtocol ?? null;
    const cnLatencySummary = node?.cnLatencySummary ?? entry.cnLatencySummary ?? null;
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
        gfwBlockScope,
        remediationHint,
        ipProtocol,
        cnLatencySummary,
        explanationText,
        count: 1,
        latestAt: entry.suppressedAt,
      });
    } else {
      existing.count += 1;
      if (entry.suppressedAt >= existing.latestAt) {
        existing.latestAt = entry.suppressedAt;
        existing.status = status;
        existing.gfwBlockScope = gfwBlockScope;
        existing.remediationHint = remediationHint;
        existing.ipProtocol = ipProtocol;
        existing.cnLatencySummary = cnLatencySummary;
        existing.nodeName = nodeName;
        existing.host = host;
        existing.port = port;
        existing.explanationText = explanationText;
      }
    }
  }

  const items = [...grouped.values()].sort((a, b) => {
    const sevDiff = NODE_STATUS_SEVERITY[b.status] - NODE_STATUS_SEVERITY[a.status];
    if (sevDiff !== 0) return sevDiff;
    return getGfwBlockScopeSeverity(b.gfwBlockScope) - getGfwBlockScopeSeverity(a.gfwBlockScope);
  });
  const nowMs = opts?.nowMs ?? Math.max(...items.map((i) => i.latestAt));
  const timezone = opts?.timezone?.trim() || DEFAULT_TIMEZONE;
  const testedAtFormatted = formatRichTestTimestamp(nowMs, timezone);
  const title = `NodeCheck 早间汇总（夜间共抑制 ${quietEntries.length} 条，涉及 ${items.length} 个节点）`;
  const lines = items.map((item) => {
    const protoSuffix =
      item.ipProtocol && item.ipProtocol !== 'unknown'
        ? ` [${IP_PROTOCOL_LABELS[item.ipProtocol]}]`
        : '';
    const endpoint =
      item.host && item.port != null
        ? `${item.nodeName} (${item.host}:${item.port})${protoSuffix}`
        : item.host
          ? `${item.nodeName} (${item.host})${protoSuffix}`
          : `${item.nodeName}${protoSuffix}`;
    const maskedScope = maskGfwBlockScopeForStatus(item.status, item.gfwBlockScope);
    const label = formatStatusLabelWithScope(item.status, maskedScope);
    const parts = [`- ${endpoint}: ${label}（夜间触发 ${item.count} 次）`];
    if (item.cnLatencySummary && item.cnLatencySummary.trim().length > 0) {
      parts.push(`三网延迟：${item.cnLatencySummary.trim()}`);
    }
    const explanation = item.explanationText?.trim() ?? '';
    if (explanation.length > 0) {
      parts.push(explanation);
    }
    const hint = maskRemediationHintForStatus(item.status, item.remediationHint) ?? '';
    if (hint.length > 0 && !explanation.includes(hint)) {
      parts.push(`建议：${hint}`);
    }
    return parts.join(' | ');
  });

  const content = lines.join('\n');
  const severity: NotificationSeverity = items.some(
    (i) => i.status === 'endpoint_unreachable' || i.status === 'gfw_blocked',
  )
    ? 'critical'
    : items.some((i) => i.status === 'partial_degraded')
      ? 'warning'
      : 'info';

  const nodeIds = items.map((i) => i.nodeId).filter((id): id is string => id !== null);

  let healthy = 0;
  let abnormal = 0;
  let gfwBlocked = 0;
  let unreachable = 0;
  let degraded = 0;
  let indeterminate = 0;
  const nodeResults: NotificationNodeResultItem[] = [];
  const abnormalAnalysis: NotificationAbnormalAnalysisItem[] = [];

  for (const item of items) {
    const maskedScope = maskGfwBlockScopeForStatus(item.status, item.gfwBlockScope);
    const statusLabel = formatStatusLabelWithScope(item.status, maskedScope);
    const ipProtocolLabel =
      item.ipProtocol && item.ipProtocol !== 'unknown'
        ? IP_PROTOCOL_LABELS[item.ipProtocol]
        : null;
    const nodeDisplayName =
      item.host && item.port != null
        ? `${item.nodeName} (${item.host}:${item.port})`
        : item.host
          ? `${item.nodeName} (${item.host})`
          : item.nodeName;
    const cnLatencySummary = item.cnLatencySummary?.trim() || null;

    if (item.status === 'healthy') healthy += 1;
    else if (isAbnormalNodeStatus(item.status)) {
      abnormal += 1;
      if (item.status === 'gfw_blocked') gfwBlocked += 1;
      else if (item.status === 'endpoint_unreachable') unreachable += 1;
      else if (item.status === 'partial_degraded') degraded += 1;
    } else {
      indeterminate += 1;
    }

    nodeResults.push({
      nodeDisplayName,
      ipProtocolLabel,
      status: item.status,
      statusLabel: `${statusLabel}（夜间 ${item.count} 次）`,
      prevStatusLabel: null,
      cnLatencySummary,
      avgRttMs: null,
      statusTransition: null,
    });

    if (isAbnormalNodeStatus(item.status)) {
      abnormalAnalysis.push({
        nodeDisplayName,
        ipProtocolLabel,
        status: item.status,
        statusLabel,
        prevStatusLabel: null,
        gfwBlockScopeLabel: maskedScope !== 'none' ? GFW_BLOCK_SCOPE_LABELS[maskedScope] : null,
        cnLatencySummary,
        avgRttMs: null,
        explanationText: item.explanationText?.trim() || null,
        remediationHint: maskRemediationHintForStatus(item.status, item.remediationHint),
      });
    }
  }

  const richReport: NotificationRichReport = {
    kind: 'morning_digest',
    headerTitle: title,
    severity,
    alertType: 'node_result',
    appVersion: APP_VERSION,
    planName: '静默时段早间汇总',
    triggerLabel: '静默时段早间汇总',
    batchId: null,
    testedAtMs: nowMs,
    testedAtFormatted,
    timezone,
    durationSec: null,
    counts: {
      total: items.length,
      healthy,
      abnormal,
      gfwBlocked,
      unreachable,
      degraded,
      indeterminate,
      recovered: 0,
    },
    quotaUsage: null,
    nodeResults,
    abnormalAnalysis,
  };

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
      testedAt: testedAtFormatted,
      quotaUsage: '',
      totalCostUnits: 0,
      appVersion: APP_VERSION,
      nodeCount: items.length,
      totalSuppressedEvents: quietEntries.length,
      timezone,
    },
    richReport,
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
  opts?: { respectQuietHours?: boolean; timezone?: string },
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
  const timezone = opts?.timezone?.trim() || policy.quietHours?.timezone?.trim() || DEFAULT_TIMEZONE;
  const testedAtFormatted = formatRichTestTimestamp(nowMs, timezone);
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

  const richReport: NotificationRichReport = {
    kind: 'system_alert',
    headerTitle: title,
    severity,
    alertType: 'system_alert',
    appVersion: APP_VERSION,
    planName: '系统运行监控',
    triggerLabel: '系统监控告警',
    batchId: null,
    testedAtMs: nowMs,
    testedAtFormatted,
    timezone,
    durationSec: null,
    counts: {
      total: 0,
      healthy: 0,
      abnormal: 0,
      gfwBlocked: 0,
      unreachable: 0,
      degraded: 0,
      indeterminate: 0,
      recovered: 0,
    },
    quotaUsage: null,
    nodeResults: [],
    abnormalAnalysis: [],
    plainSummary: content,
  };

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
    testedAt: testedAtFormatted,
    quotaUsage: '',
    totalCostUnits: 0,
    appVersion: APP_VERSION,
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
    richReport,
    createdAt: nowMs,
  }));
}
