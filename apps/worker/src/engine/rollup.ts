import {
  GfwBlockScopeSchema,
  ThresholdsSchema,
  normalizeNodeStatus,
  type GfwBlockScope,
  type NodeStatus,
  type ProbeCapability,
  type ProbeGroup,
  type Thresholds,
} from '@nodecheck/shared';

export const RULE_VERSION = 'v2.0' as const;

export const NODE_STATUS_SEVERITY: Readonly<Record<NodeStatus, number>> = {
  endpoint_unreachable: 5,
  gfw_blocked: 4,
  partial_degraded: 3,
  healthy: 2,
  check_error_indeterminate: 1,
  unsupported_protocol: 0,
};

export const NODE_STATUS_LABELS: Readonly<Record<NodeStatus, string>> = {
  healthy: '正常',
  partial_degraded: '部分线路异常',
  gfw_blocked: '被墙',
  endpoint_unreachable: '端点连接失败',
  check_error_indeterminate: '无法判断',
  unsupported_protocol: '协议不支持',
};

export const GFW_BLOCK_SCOPE_SEVERITY: Readonly<Record<GfwBlockScope, number>> = {
  ip_blocked: 3,
  port_blocked: 2,
  indeterminate_icmp_disabled: 1,
  none: 0,
};

export const GFW_BLOCK_SCOPE_LABELS: Readonly<Record<GfwBlockScope, string>> = {
  none: '无',
  port_blocked: '被墙 · 端口',
  ip_blocked: '被墙 · IP',
  indeterminate_icmp_disabled: '被墙 · 禁Ping待定',
};

export const PROBE_GROUP_LABELS: Readonly<Record<ProbeGroup, string>> = {
  cn_ct: '电信',
  cn_cu: '联通',
  cn_cm: '移动',
  overseas: '海外',
  other: '其他',
};

export const SINGLE_REGION_NO_OVERSEAS_DISCLAIMER =
  '本计划未配置海外对照探针，无法区分机器故障与被墙';

export const NO_MAINLAND_PROBES_DISCLAIMER = '本计划未配置大陆探针，无法判断是否被墙';

export function getNodeStatusSeverity(status: NodeStatus): number {
  return NODE_STATUS_SEVERITY[status];
}

export function normalizeGfwBlockScope(raw: unknown): GfwBlockScope {
  if (typeof raw === 'string') {
    const parsed = GfwBlockScopeSchema.safeParse(raw);
    if (parsed.success) {
      return parsed.data;
    }
  }
  return 'none';
}

export function getGfwBlockScopeSeverity(scope: GfwBlockScope | null | undefined): number {
  return GFW_BLOCK_SCOPE_SEVERITY[normalizeGfwBlockScope(scope)];
}

export function compareGfwBlockScopeSeverity(a: GfwBlockScope, b: GfwBlockScope): number {
  return GFW_BLOCK_SCOPE_SEVERITY[a] - GFW_BLOCK_SCOPE_SEVERITY[b];
}

export function isAbnormalNodeStatus(status: NodeStatus): boolean {
  return (
    status === 'endpoint_unreachable' ||
    status === 'gfw_blocked' ||
    status === 'partial_degraded'
  );
}

export function compareNodeStatusSeverity(a: NodeStatus, b: NodeStatus): number {
  return NODE_STATUS_SEVERITY[a] - NODE_STATUS_SEVERITY[b];
}

export interface NodePlanStateRow {
  planId: string;
  status: NodeStatus;
  gfwBlockScope?: GfwBlockScope | null;
  remediationHint?: string | null;
  lastBatchId?: string | null;
  lastCheckedAt?: number | null;
  lastValidCheckAt?: number | null;
  lastStatusChangedAt?: number | null;
  ruleVersion?: string | null;
  explanationText?: string | null;
  evidenceSummaryJson?: string | null;
}

export interface NodeCurrentStateSummary {
  status: NodeStatus;
  gfwBlockScope: GfwBlockScope;
  remediationHint: string | null;
  sourcePlanId: string | null;
  lastBatchId: string | null;
  lastCheckedAt: number | null;
  lastValidCheckAt: number | null;
  lastStatusChangedAt: number | null;
  ruleVersion: string | null;
  explanationText: string | null;
  evidenceSummaryJson: string | null;
}

function normalizeTimestamp(ts: number | null | undefined): number {
  return typeof ts === 'number' && Number.isFinite(ts) ? ts : -Infinity;
}

/**
 * Returns true if `candidate` should replace `current` as the highest-priority plan state.
 * Order (Spec §5.5): status severity -> gfwBlockScope severity -> later lastCheckedAt -> lexicographically smaller planId.
 */
function isHigherPriorityPlanState(
  candidate: NodePlanStateRow,
  current: NodePlanStateRow,
): boolean {
  const candidateStatus = normalizeNodeStatus(candidate.status);
  const currentStatus = normalizeNodeStatus(current.status);
  const severityDiff =
    NODE_STATUS_SEVERITY[candidateStatus] - NODE_STATUS_SEVERITY[currentStatus];
  if (severityDiff !== 0) {
    return severityDiff > 0;
  }

  const scopeDiff =
    getGfwBlockScopeSeverity(candidate.gfwBlockScope) -
    getGfwBlockScopeSeverity(current.gfwBlockScope);
  if (scopeDiff !== 0) {
    return scopeDiff > 0;
  }

  const candidateTs = normalizeTimestamp(candidate.lastCheckedAt);
  const currentTs = normalizeTimestamp(current.lastCheckedAt);
  if (candidateTs !== currentTs) {
    return candidateTs > currentTs;
  }

  return candidate.planId < current.planId;
}

/**
 * Roll up per-plan confirmed states (`node_plan_states`) into a single global node state
 * (`node_current_states`) per Spec Section 5.5 severity & block-scope precedence.
 */
export function rollupNodeCurrentState(
  planStates: readonly NodePlanStateRow[],
): NodeCurrentStateSummary {
  if (planStates.length === 0) {
    return {
      status: 'check_error_indeterminate',
      gfwBlockScope: 'none',
      remediationHint: null,
      sourcePlanId: null,
      lastBatchId: null,
      lastCheckedAt: null,
      lastValidCheckAt: null,
      lastStatusChangedAt: null,
      ruleVersion: null,
      explanationText: '暂无关联检测计划的状态记录',
      evidenceSummaryJson: null,
    };
  }

  let winner = planStates[0]!;
  for (let i = 1; i < planStates.length; i++) {
    const candidate = planStates[i]!;
    if (isHigherPriorityPlanState(candidate, winner)) {
      winner = candidate;
    }
  }

  return {
    status: normalizeNodeStatus(winner.status),
    gfwBlockScope: normalizeGfwBlockScope(winner.gfwBlockScope),
    remediationHint: winner.remediationHint ?? null,
    sourcePlanId: winner.planId,
    lastBatchId: winner.lastBatchId ?? null,
    lastCheckedAt: winner.lastCheckedAt ?? null,
    lastValidCheckAt: winner.lastValidCheckAt ?? null,
    lastStatusChangedAt: winner.lastStatusChangedAt ?? null,
    ruleVersion: winner.ruleVersion ?? null,
    explanationText: winner.explanationText ?? null,
    evidenceSummaryJson: winner.evidenceSummaryJson ?? null,
  };
}

export type GroupVerdictState = 'group_ok' | 'group_failed';

export interface GroupIpVersionEvidence {
  total: number;
  success: number;
  avgRttMs: number | null;
  state: GroupVerdictState;
}

export interface GroupEvidence {
  total: number;
  success: number;
  failed: number;
  successRatePct: number;
  avgRttMs: number | null;
  minRttMs: number | null;
  maxRttMs: number | null;
  state: GroupVerdictState;
  failedProviderAccountIds: string[];
  controlConfirmedHealthy: boolean | null;
  byIpVersion?: {
    v4?: GroupIpVersionEvidence;
    v6?: GroupIpVersionEvidence;
  };
}

export interface DiscardedControlGroup {
  key: string;
  providerAccountId: string;
  probeGroup: ProbeGroup;
  discardedObservations: number;
}

export interface DualStackSideStats {
  total: number;
  success: number;
  failed: number;
  successRatePct: number;
  ok: boolean;
}

export type DualStackAnomaly = 'ipv4_failed_ipv6_ok' | 'ipv6_failed_ipv4_ok';

export interface DualStackEvidence {
  ipv4: DualStackSideStats | null;
  ipv6: DualStackSideStats | null;
  anomaly: DualStackAnomaly | null;
}

export interface NonTcpCheckStats {
  total: number;
  success: number;
  failed: number;
}

export interface DiagnosticWarning {
  checkType: 'dns' | 'tls_sni';
  failedCount: number;
  totalCount: number;
  failedGroups: ProbeGroup[];
  message: string;
}

export interface VerdictEvidenceSummary {
  ruleVersion: typeof RULE_VERSION;
  probeCapability: ProbeCapability;
  totalObservations: number;
  validTcpCount: number;
  successTcpCount: number;
  totalTcpSuccessRatePct: number | null;
  cnTcpSuccessRatePct: number | null;
  overseasTcpSuccessRatePct: number | null;
  avgRttMs: number | null;
  probeErrorObservationCount: number;
  discardedControlGroups: DiscardedControlGroup[];
  groups: Partial<Record<ProbeGroup, GroupEvidence>>;
  failedGroups: ProbeGroup[];
  failedCnIspGroups: ProbeGroup[];
  verifiedFailedCnIspGroups: ProbeGroup[];
  unverifiedFailedCnIspGroups: ProbeGroup[];
  hasValidOverseasTcp: boolean;
  singleRegionNoOverseas: boolean;
  dualStack: DualStackEvidence;
  hasUnknownConnectedIp: boolean;
  unknownConnectedIpCount: number;
  diagnostics: {
    icmpPing: NonTcpCheckStats;
    dns: NonTcpCheckStats;
    tlsSni: NonTcpCheckStats;
  };
  diagnosticWarnings: DiagnosticWarning[];
  thresholds: Thresholds;
}

export type IndeterminateReason =
  | 'insufficient_probes'
  | 'missing_mainland_probes'
  | 'unverified_cn_control'
  | null;

export interface VerdictExplanationInput {
  candidateStatus: NodeStatus;
  confirmedStatus: NodeStatus;
  consecutiveAbnormalRounds: number;
  consecutiveHealthyRounds: number;
  evidenceSummary: VerdictEvidenceSummary;
  candidateGfwBlockScope?: GfwBlockScope;
  candidateRemediationHint?: string | null;
  indeterminateReason?: IndeterminateReason;
  overseasFailedWhileMainlandOk?: boolean;
  singleCnIspWarning?: boolean;
  dualStackNotes?: readonly string[];
}

function formatPct(pct: number): string {
  return Number.isInteger(pct) ? String(pct) : pct.toFixed(2).replace(/\.?0+$/, '');
}

function formatDualStackAnomalyLabel(anomaly: DualStackAnomaly): string {
  return anomaly === 'ipv4_failed_ipv6_ok' ? 'IPv4 失败 / IPv6 正常' : 'IPv6 失败 / IPv4 正常';
}

function formatGroupList(groups: readonly ProbeGroup[]): string {
  return groups.map((group) => PROBE_GROUP_LABELS[group]).join('、');
}

function countValidCnIspGroups(groups: Partial<Record<ProbeGroup, GroupEvidence>>): number {
  let count = 0;
  if (groups.cn_ct) count++;
  if (groups.cn_cu) count++;
  if (groups.cn_cm) count++;
  return count;
}

/**
 * Build deterministic, human-readable Chinese explanation text from structured verdict evidence.
 */
export function buildVerdictExplanation(input: VerdictExplanationInput): string {
  const {
    candidateStatus,
    confirmedStatus,
    consecutiveAbnormalRounds,
    consecutiveHealthyRounds,
    evidenceSummary: ev,
    candidateGfwBlockScope = 'none',
    candidateRemediationHint = null,
    indeterminateReason = null,
    overseasFailedWhileMainlandOk = false,
    singleCnIspWarning = false,
    dualStackNotes = [],
  } = input;

  const parts: string[] = [];
  const validCnGroupCount = countValidCnIspGroups(ev.groups);

  switch (candidateStatus) {
    case 'unsupported_protocol': {
      parts.push('协议不支持：该节点为 UDP 协议（udp_unsupported），不支持 TCP 连通性检测');
      break;
    }

    case 'check_error_indeterminate': {
      if (indeterminateReason === 'unverified_cn_control') {
        parts.push('无法判断：海外正常但大陆全部失败，因国内对照未完成校验，暂不判定被墙或宕机');
      } else if (indeterminateReason === 'missing_mainland_probes') {
        parts.push('无法判断：计划已配置大陆探针，但未获取到有效大陆运营商观测');
      } else {
        parts.push(
          `无法判断：有效 TCP 探针数不足（${ev.validTcpCount}/${ev.thresholds.minValidProbes}）`,
        );
      }
      break;
    }

    case 'gfw_blocked': {
      const overseas = ev.groups.overseas;
      const overseasText = overseas
        ? `${overseas.success}/${overseas.total}，${formatPct(overseas.successRatePct)}%`
        : '正常';
      if (ev.verifiedFailedCnIspGroups.length > 0) {
        parts.push(
          `被墙：海外探针正常（${overseasText}），大陆 ${ev.verifiedFailedCnIspGroups.length} 个运营商组失败（${formatGroupList(ev.verifiedFailedCnIspGroups)}）且国内对照目标正常`,
        );
      } else {
        const failedList =
          ev.failedCnIspGroups.length > 0 ? ev.failedCnIspGroups : ev.failedGroups;
        if (failedList.length > 0) {
          parts.push(
            `被墙：海外探针正常（${overseasText}），大陆 ${failedList.length} 个运营商组失败（${formatGroupList(failedList)}）`,
          );
        } else {
          parts.push(`被墙：海外探针正常（${overseasText}），大陆探针不可达`);
        }
      }
      if (singleCnIspWarning) {
        parts.push('仅测得 1 个大陆运营商，建议配置三网复核');
      }
      if (candidateRemediationHint) {
        parts.push(candidateRemediationHint);
      }
      break;
    }

    case 'endpoint_unreachable': {
      const rateText = formatPct(ev.totalTcpSuccessRatePct ?? 0);
      parts.push(
        `端点连接失败：有效 TCP 探针总成功率 ${rateText}%（${ev.successTcpCount}/${ev.validTcpCount}，阈值 <= ${formatPct(ev.thresholds.tcpUnreachableMaxSuccessRatePct)}%）`,
      );
      if (ev.singleRegionNoOverseas) {
        parts.push(SINGLE_REGION_NO_OVERSEAS_DISCLAIMER);
      }
      if (candidateRemediationHint) {
        parts.push(candidateRemediationHint);
      }
      break;
    }

    case 'partial_degraded': {
      const reasons: string[] = [];
      if (ev.dualStack.anomaly !== null) {
        reasons.push(formatDualStackAnomalyLabel(ev.dualStack.anomaly));
      }
      const relevantFailedGroups =
        validCnGroupCount > 0 && ev.thresholds.mainlandFirstAvailability
          ? ev.failedCnIspGroups
          : ev.failedGroups;
      if (relevantFailedGroups.length > 0) {
        const groupDetails = relevantFailedGroups
          .map((g) => {
            const stats = ev.groups[g];
            return stats
              ? `${PROBE_GROUP_LABELS[g]}(${stats.success}/${stats.total})`
              : PROBE_GROUP_LABELS[g];
          })
          .join('、');
        reasons.push(`失败分组：${groupDetails}`);
      }
      if (validCnGroupCount > 0 && ev.cnTcpSuccessRatePct !== null) {
        if (ev.cnTcpSuccessRatePct < ev.thresholds.tcpMinSuccessRatePct) {
          reasons.push(
            `大陆 TCP 成功率 ${formatPct(ev.cnTcpSuccessRatePct)}%（低于阈值 ${formatPct(ev.thresholds.tcpMinSuccessRatePct)}%）`,
          );
        }
      } else if (
        ev.totalTcpSuccessRatePct !== null &&
        ev.validTcpCount > 0 &&
        ev.successTcpCount * 100 < ev.thresholds.tcpMinSuccessRatePct * ev.validTcpCount
      ) {
        reasons.push(
          `总 TCP 成功率 ${formatPct(ev.totalTcpSuccessRatePct)}%（${ev.successTcpCount}/${ev.validTcpCount}，低于阈值 ${formatPct(ev.thresholds.tcpMinSuccessRatePct)}%）`,
        );
      }
      parts.push(`部分线路异常：${reasons.length > 0 ? reasons.join('，') : '部分探针连通性下降'}`);

      if (validCnGroupCount === 0) {
        parts.push(NO_MAINLAND_PROBES_DISCLAIMER);
      }
      if (candidateRemediationHint) {
        parts.push(candidateRemediationHint);
      }
      break;
    }

    case 'healthy': {
      const rateText = formatPct(ev.totalTcpSuccessRatePct ?? 100);
      if (validCnGroupCount > 0 && ev.cnTcpSuccessRatePct !== null) {
        parts.push(
          `节点正常：大陆 TCP 成功率 ${formatPct(ev.cnTcpSuccessRatePct)}%（有效 TCP 探针总成功率 ${rateText}%，${ev.successTcpCount}/${ev.validTcpCount}）`,
        );
      } else {
        parts.push(
          `节点正常：有效 TCP 探针总成功率 ${rateText}%（${ev.successTcpCount}/${ev.validTcpCount}）`,
        );
      }
      if (overseasFailedWhileMainlandOk) {
        parts.push('注：大陆三网连通正常，仅海外对照探针异常，请检查海外探针状态');
      }
      break;
    }
  }

  for (const note of dualStackNotes) {
    if (note.trim().length > 0) {
      parts.push(note.trim());
    }
  }

  if (candidateStatus !== 'partial_degraded' && ev.dualStack.anomaly !== null) {
    parts.push(`双栈状态：${formatDualStackAnomalyLabel(ev.dualStack.anomaly)}`);
  }

  if (ev.discardedControlGroups.length > 0) {
    const discardedText = ev.discardedControlGroups
      .map((d) => `${d.key}(${d.discardedObservations}条)`)
      .join('、');
    parts.push(`已剔除对照目标异常分组：${discardedText}`);
  }

  for (const warning of ev.diagnosticWarnings) {
    parts.push(warning.message);
  }

  if (ev.diagnostics.icmpPing.failed > 0 && candidateGfwBlockScope === 'none') {
    parts.push(
      `参考信息：ICMP 探测失败（${ev.diagnostics.icmpPing.failed}/${ev.diagnostics.icmpPing.total}），不单独判定节点失效`,
    );
  }

  if (ev.hasUnknownConnectedIp) {
    parts.push(
      `注：部分上游探针未返回真实连接 IP（${ev.unknownConnectedIpCount} 条观测 connected_ip_known=0）`,
    );
  }

  if (confirmedStatus !== candidateStatus) {
    const confirmedLabel = NODE_STATUS_LABELS[confirmedStatus];
    if (candidateStatus === 'check_error_indeterminate') {
      parts.push(
        `维持原确认态「${confirmedLabel}」（连续计数保持不变：异常 ${consecutiveAbnormalRounds} 轮 / 正常 ${consecutiveHealthyRounds} 轮）`,
      );
    } else if (isAbnormalNodeStatus(candidateStatus)) {
      const prefix = isAbnormalNodeStatus(confirmedStatus) ? '滞回防抖' : '滞回观察中';
      parts.push(
        `${prefix}：连续异常 ${consecutiveAbnormalRounds}/${ev.thresholds.failConfirmRounds} 轮，暂维持「${confirmedLabel}」`,
      );
    } else if (candidateStatus === 'healthy' && isAbnormalNodeStatus(confirmedStatus)) {
      parts.push(
        `恢复观察中：连续正常 ${consecutiveHealthyRounds}/${ev.thresholds.recoverConfirmRounds} 轮，暂维持「${confirmedLabel}」`,
      );
    }
  }

  return parts.join('；');
}

const VALID_PROBE_GROUPS = new Set<ProbeGroup>([
  'cn_ct',
  'cn_cu',
  'cn_cm',
  'overseas',
  'other',
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asFiniteNum(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function asNonNegInt(value: unknown, fallback = 0): number {
  const n = asFiniteNum(value);
  return n !== null && n >= 0 ? Math.trunc(n) : fallback;
}

function asProbeGroupArray(value: unknown): ProbeGroup[] {
  if (!Array.isArray(value)) return [];
  const out: ProbeGroup[] = [];
  for (const item of value) {
    if (typeof item === 'string' && VALID_PROBE_GROUPS.has(item as ProbeGroup)) {
      out.push(item as ProbeGroup);
    }
  }
  return out;
}

function normalizeNonTcpStats(value: unknown): NonTcpCheckStats {
  if (!isPlainRecord(value)) {
    return { total: 0, success: 0, failed: 0 };
  }
  const total = asNonNegInt(value.total);
  const success = asNonNegInt(value.success);
  const failed = asNonNegInt(value.failed, Math.max(0, total - success));
  return { total, success, failed };
}

function normalizeDualStackSide(value: unknown): DualStackSideStats | null {
  if (!isPlainRecord(value)) return null;
  const total = asNonNegInt(value.total);
  const success = asNonNegInt(value.success);
  const failed = asNonNegInt(value.failed, Math.max(0, total - success));
  const successRatePct =
    asFiniteNum(value.successRatePct) ??
    asFiniteNum(value.successRate) ??
    (total > 0 ? Math.round((success * 10000) / total) / 100 : 0);
  const ok = typeof value.ok === 'boolean' ? value.ok : success > 0 && successRatePct >= 50;
  return { total, success, failed, successRatePct, ok };
}

function normalizeGroupIpVersionEvidence(value: unknown): GroupIpVersionEvidence | undefined {
  if (!isPlainRecord(value)) return undefined;
  const total = asNonNegInt(value.total);
  const success = asNonNegInt(value.success);
  const avgRttMs = asFiniteNum(value.avgRttMs) ?? asFiniteNum(value.avgRtt);
  const state: GroupVerdictState =
    value.state === 'group_ok' || value.state === 'group_failed'
      ? value.state
      : total > 0 && success * 2 >= total
        ? 'group_ok'
        : 'group_failed';
  return { total, success, avgRttMs, state };
}

/**
 * Normalizes any persisted `evidence_summary_json` object (current v2.0 or legacy v1.0/partial D1 rows)
 * into a complete `VerdictEvidenceSummary` so API consumers never crash on missing nested fields.
 */
export function normalizeEvidenceSummary(raw: unknown): VerdictEvidenceSummary | null {
  if (!isPlainRecord(raw)) {
    return null;
  }

  const rawGroups = isPlainRecord(raw.groups)
    ? raw.groups
    : isPlainRecord(raw.groupStats)
      ? raw.groupStats
      : isPlainRecord(raw.byGroup)
        ? raw.byGroup
        : {};
  const groups: Partial<Record<ProbeGroup, GroupEvidence>> = {};
  for (const [k, v] of Object.entries(rawGroups)) {
    if (!VALID_PROBE_GROUPS.has(k as ProbeGroup) || !isPlainRecord(v)) {
      continue;
    }
    const total = asNonNegInt(v.total);
    const success = asNonNegInt(v.success);
    const failed = asNonNegInt(v.failed, Math.max(0, total - success));
    const successRatePct =
      asFiniteNum(v.successRatePct) ??
      asFiniteNum(v.successRate) ??
      (total > 0 ? Math.round((success * 10000) / total) / 100 : 0);
    const avgRttMs = asFiniteNum(v.avgRttMs) ?? asFiniteNum(v.avgRtt);
    const minRttMs = asFiniteNum(v.minRttMs) ?? asFiniteNum(v.minRtt);
    const maxRttMs = asFiniteNum(v.maxRttMs) ?? asFiniteNum(v.maxRtt);
    const state: GroupVerdictState =
      v.state === 'group_ok' || v.state === 'group_failed'
        ? v.state
        : success > 0 && successRatePct >= 50
          ? 'group_ok'
          : 'group_failed';
    const failedProviderAccountIds = Array.isArray(v.failedProviderAccountIds)
      ? v.failedProviderAccountIds.filter((x): x is string => typeof x === 'string')
      : [];
    const controlConfirmedHealthy =
      typeof v.controlConfirmedHealthy === 'boolean' ? v.controlConfirmedHealthy : null;

    let byIpVersion: GroupEvidence['byIpVersion'];
    if (isPlainRecord(v.byIpVersion)) {
      const v4 = normalizeGroupIpVersionEvidence(v.byIpVersion.v4);
      const v6 = normalizeGroupIpVersionEvidence(v.byIpVersion.v6);
      if (v4 || v6) {
        byIpVersion = {
          ...(v4 ? { v4 } : {}),
          ...(v6 ? { v6 } : {}),
        };
      }
    }

    groups[k as ProbeGroup] = {
      total,
      success,
      failed,
      successRatePct,
      avgRttMs,
      minRttMs,
      maxRttMs,
      state,
      failedProviderAccountIds,
      controlConfirmedHealthy,
      ...(byIpVersion ? { byIpVersion } : {}),
    };
  }

  const rawDiscarded = Array.isArray(raw.discardedControlGroups)
    ? raw.discardedControlGroups
    : Array.isArray(raw.discardedGroups)
      ? raw.discardedGroups
      : [];
  const discardedControlGroups: DiscardedControlGroup[] = [];
  for (const item of rawDiscarded) {
    if (!isPlainRecord(item)) continue;
    const pg = item.probeGroup;
    if (typeof pg !== 'string' || !VALID_PROBE_GROUPS.has(pg as ProbeGroup)) continue;
    discardedControlGroups.push({
      key: typeof item.key === 'string' ? item.key : pg,
      providerAccountId: typeof item.providerAccountId === 'string' ? item.providerAccountId : '',
      probeGroup: pg as ProbeGroup,
      discardedObservations: asNonNegInt(item.discardedObservations),
    });
  }

  const rawDiag = isPlainRecord(raw.diagnostics) ? raw.diagnostics : {};
  const diagnostics = {
    icmpPing: normalizeNonTcpStats(rawDiag.icmpPing ?? rawDiag.icmp_ping ?? rawDiag.icmp),
    dns: normalizeNonTcpStats(rawDiag.dns),
    tlsSni: normalizeNonTcpStats(rawDiag.tlsSni ?? rawDiag.tls_sni ?? rawDiag.tls),
  };

  const rawDual = isPlainRecord(raw.dualStack)
    ? raw.dualStack
    : isPlainRecord(raw.dual_stack)
      ? raw.dual_stack
      : {};
  const rawAnomaly = rawDual.anomaly;
  const dualStack: DualStackEvidence = {
    ipv4: normalizeDualStackSide(rawDual.ipv4),
    ipv6: normalizeDualStackSide(rawDual.ipv6),
    anomaly:
      rawAnomaly === 'ipv4_failed_ipv6_ok' || rawAnomaly === 'ipv6_failed_ipv4_ok'
        ? rawAnomaly
        : null,
  };

  const rawWarnings = Array.isArray(raw.diagnosticWarnings)
    ? raw.diagnosticWarnings
    : Array.isArray(raw.warnings)
      ? raw.warnings
      : [];
  const diagnosticWarnings: DiagnosticWarning[] = [];
  for (const item of rawWarnings) {
    if (typeof item === 'string' && item.trim().length > 0) {
      diagnosticWarnings.push({
        checkType: 'dns',
        failedCount: 0,
        totalCount: 0,
        failedGroups: [],
        message: item.trim(),
      });
    } else if (isPlainRecord(item) && typeof item.message === 'string') {
      diagnosticWarnings.push({
        checkType: item.checkType === 'tls_sni' ? 'tls_sni' : 'dns',
        failedCount: asNonNegInt(item.failedCount),
        totalCount: asNonNegInt(item.totalCount),
        failedGroups: asProbeGroupArray(item.failedGroups),
        message: item.message,
      });
    }
  }

  const thresholdsParsed = ThresholdsSchema.safeParse(isPlainRecord(raw.thresholds) ? raw.thresholds : {});
  const validTcpCount = asNonNegInt(raw.validTcpCount ?? raw.validTcpProbes ?? raw.tcpTotal);
  const successTcpCount = asNonNegInt(raw.successTcpCount ?? raw.successTcpProbes ?? raw.tcpSuccess);
  const unknownConnectedIpCount = asNonNegInt(raw.unknownConnectedIpCount);

  return {
    ruleVersion: RULE_VERSION,
    probeCapability: raw.probeCapability === 'udp_unsupported' ? 'udp_unsupported' : 'tcp_supported',
    totalObservations: asNonNegInt(raw.totalObservations, validTcpCount),
    validTcpCount,
    successTcpCount,
    totalTcpSuccessRatePct:
      asFiniteNum(raw.totalTcpSuccessRatePct) ?? asFiniteNum(raw.totalTcpSuccessRate),
    cnTcpSuccessRatePct: asFiniteNum(raw.cnTcpSuccessRatePct) ?? asFiniteNum(raw.cnTcpSuccessRate),
    overseasTcpSuccessRatePct:
      asFiniteNum(raw.overseasTcpSuccessRatePct) ?? asFiniteNum(raw.overseasTcpSuccessRate),
    avgRttMs: asFiniteNum(raw.avgRttMs) ?? asFiniteNum(raw.avgRtt),
    probeErrorObservationCount: asNonNegInt(raw.probeErrorObservationCount),
    discardedControlGroups,
    groups,
    failedGroups: asProbeGroupArray(raw.failedGroups),
    failedCnIspGroups: asProbeGroupArray(raw.failedCnIspGroups),
    verifiedFailedCnIspGroups: asProbeGroupArray(raw.verifiedFailedCnIspGroups),
    unverifiedFailedCnIspGroups: asProbeGroupArray(raw.unverifiedFailedCnIspGroups),
    hasValidOverseasTcp: raw.hasValidOverseasTcp === true || Boolean(groups.overseas),
    singleRegionNoOverseas: raw.singleRegionNoOverseas === true,
    dualStack,
    hasUnknownConnectedIp:
      typeof raw.hasUnknownConnectedIp === 'boolean'
        ? raw.hasUnknownConnectedIp
        : unknownConnectedIpCount > 0,
    unknownConnectedIpCount,
    diagnostics,
    diagnosticWarnings,
    thresholds: thresholdsParsed.success ? thresholdsParsed.data : ThresholdsSchema.parse({}),
  };
}


