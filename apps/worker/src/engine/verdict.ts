import {
  ThresholdsSchema,
  normalizeNodeStatus,
  type GfwBlockScope,
  type NodeStatus,
  type ProbeCapability,
  type ProbeGroup,
  type Thresholds,
  type VerdictObservation,
} from '@nodecheck/shared';
import {
  GFW_BLOCK_SCOPE_LABELS,
  GFW_BLOCK_SCOPE_SEVERITY,
  NODE_STATUS_LABELS,
  NODE_STATUS_SEVERITY,
  PROBE_GROUP_LABELS,
  RULE_VERSION,
  buildVerdictExplanation,
  compareGfwBlockScopeSeverity,
  getGfwBlockScopeSeverity,
  getNodeStatusSeverity,
  isAbnormalNodeStatus,
  normalizeGfwBlockScope,
  type DiagnosticWarning,
  type DiscardedControlGroup,
  type DualStackAnomaly,
  type DualStackEvidence,
  type DualStackSideStats,
  type GroupEvidence,
  type GroupIpVersionEvidence,
  type GroupVerdictState,
  type IndeterminateReason,
  type NonTcpCheckStats,
  type VerdictEvidenceSummary,
} from './rollup';

export {
  GFW_BLOCK_SCOPE_LABELS,
  GFW_BLOCK_SCOPE_SEVERITY,
  NODE_STATUS_SEVERITY,
  RULE_VERSION,
  compareGfwBlockScopeSeverity,
  getGfwBlockScopeSeverity,
  getNodeStatusSeverity,
  isAbnormalNodeStatus,
  normalizeGfwBlockScope,
  type DiagnosticWarning,
  type DiscardedControlGroup,
  type DualStackAnomaly,
  type DualStackEvidence,
  type DualStackSideStats,
  type GroupEvidence,
  type GroupIpVersionEvidence,
  type IndeterminateReason,
  type NonTcpCheckStats,
  type VerdictEvidenceSummary,
};

export type VerdictObservationInput = Omit<VerdictObservation, 'probeCode'> & {
  probeCode?: string;
  targetKey?: string | null;
  targetPort?: number | null;
  auxPort?: number | null;
  phase?: string | null;
};

export type ControlHealthMap = Readonly<Record<string, boolean | undefined>>;

export interface NodePlanHysteresisState {
  status: NodeStatus;
  rawCandidateStatus: NodeStatus | null;
  consecutiveAbnormalRounds: number;
  consecutiveHealthyRounds: number;
  gfwBlockScope?: GfwBlockScope;
  remediationHint?: string | null;
}

export type BlockScopeEscalationKind = 'none' | 'indeterminate_to_resolved' | 'port_to_ip';

export interface GfwBlockScopeResult {
  scope: GfwBlockScope;
  remediationHint: string | null;
  auxPortUsed: number | null;
  cnIcmpTotal: number;
  cnIcmpSuccess: number;
  overseasIcmpTotal: number;
  overseasIcmpSuccess: number;
}

export interface DualStackFamilyVerdict {
  ipFamily: 4 | 6;
  candidateStatus: NodeStatus;
  gfwBlockScope: GfwBlockScope;
  remediationHint: string | null;
  validTcpCount?: number;
  cnGroupCount?: number;
  overseasFailedWhileMainlandOk?: boolean;
  indeterminateReason?: IndeterminateReason;
}

export interface CombinedDualStackVerdict {
  candidateStatus: NodeStatus;
  gfwBlockScope: GfwBlockScope;
  remediationHint: string | null;
  anomaly: DualStackAnomaly | null;
  notes: string[];
}

export interface VerdictInput {
  probeCapability: ProbeCapability;
  observations: readonly VerdictObservationInput[];
  auxObservations?: readonly VerdictObservationInput[];
  controlHealthByGroup: ControlHealthMap;
  prevState: NodePlanHysteresisState | null;
  thresholds?: Partial<Thresholds>;
  expectedIpFamilies?: ReadonlyArray<4 | 6>;
  configuredMainlandProbes?: boolean;
  enableControlCheckOnFailure?: boolean;
}

export interface VerdictOutput {
  ruleVersion: typeof RULE_VERSION;
  candidateStatus: NodeStatus;
  confirmedStatus: NodeStatus;
  candidateGfwBlockScope: GfwBlockScope;
  candidateRemediationHint: string | null;
  gfwBlockScope: GfwBlockScope;
  remediationHint: string | null;
  blockScopeEscalated: boolean;
  blockScopeEscalationKind: BlockScopeEscalationKind;
  consecutiveAbnormalRounds: number;
  consecutiveHealthyRounds: number;
  statusChanged: boolean;
  nextState: NodePlanHysteresisState;
  explanationText: string;
  evidenceSummary: VerdictEvidenceSummary;
}

const PROBE_GROUP_ORDER: readonly ProbeGroup[] = [
  'cn_ct',
  'cn_cu',
  'cn_cm',
  'overseas',
  'other',
];

const CN_ISP_GROUPS: readonly ProbeGroup[] = ['cn_ct', 'cn_cu', 'cn_cm'];

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function isCnIspGroup(group: ProbeGroup): boolean {
  return group === 'cn_ct' || group === 'cn_cu' || group === 'cn_cm';
}

function isAuxObservation(obs: VerdictObservationInput): boolean {
  return (
    obs.phase === 'block_diagnose_aux' ||
    (typeof obs.targetKey === 'string' && obs.targetKey.startsWith('aux:'))
  );
}

function extractAuxPort(obs: VerdictObservationInput): number | null {
  if (
    typeof obs.auxPort === 'number' &&
    Number.isInteger(obs.auxPort) &&
    obs.auxPort > 0 &&
    obs.auxPort <= 65535
  ) {
    return obs.auxPort;
  }
  if (
    typeof obs.targetPort === 'number' &&
    Number.isInteger(obs.targetPort) &&
    obs.targetPort > 0 &&
    obs.targetPort <= 65535
  ) {
    return obs.targetPort;
  }
  if (typeof obs.targetKey === 'string') {
    const match = /\|p:(\d+)(?:\|v[46])?$/i.exec(obs.targetKey);
    if (match) {
      const parsed = Number.parseInt(match[1]!, 10);
      if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
        return parsed;
      }
    }
  }
  return null;
}

function extractObsIpFamily(obs: VerdictObservationInput): 4 | 6 | null {
  if (obs.ipVersion === 4 || obs.ipVersion === 6) {
    return obs.ipVersion;
  }
  if (typeof obs.targetKey === 'string') {
    const match = /\|v([46])$/i.exec(obs.targetKey);
    if (match) {
      return match[1] === '6' ? 6 : 4;
    }
  }
  return null;
}

interface ControlHealthLookup {
  value: boolean | undefined;
  matchedKey: string | null;
}

/**
 * IP-family-scoped control lookup (Spec §5.2, Review Focus #1):
 * Checks `${provider}:${group}:v${ipFamily}` first. Falls back to legacy unversioned
 * `${provider}:${group}` ONLY when neither `:v4` nor `:v6` exists for that `(provider, group)`,
 * preventing IPv4 control health from ever validating or invalidating an IPv6 observation.
 */
function lookupControlHealth(
  controlHealthByGroup: ControlHealthMap,
  providerAccountId: string,
  probeGroup: ProbeGroup,
  ipFamily: 4 | 6 | null | undefined,
): ControlHealthLookup {
  const legacyKey = `${providerAccountId}:${probeGroup}`;
  if (ipFamily === 4 || ipFamily === 6) {
    const familyKey = `${legacyKey}:v${ipFamily}`;
    if (Object.prototype.hasOwnProperty.call(controlHealthByGroup, familyKey)) {
      return { value: controlHealthByGroup[familyKey], matchedKey: familyKey };
    }
    const oppositeFamily = ipFamily === 4 ? 6 : 4;
    const oppositeKey = `${legacyKey}:v${oppositeFamily}`;
    if (Object.prototype.hasOwnProperty.call(controlHealthByGroup, oppositeKey)) {
      return { value: undefined, matchedKey: null };
    }
  }
  if (Object.prototype.hasOwnProperty.call(controlHealthByGroup, legacyKey)) {
    return { value: controlHealthByGroup[legacyKey], matchedKey: legacyKey };
  }
  return { value: undefined, matchedKey: null };
}

interface RttAggregate {
  avgRttMs: number | null;
  minRttMs: number | null;
  maxRttMs: number | null;
}

function computeRttAggregate(obsList: readonly VerdictObservationInput[]): RttAggregate {
  let avgSum = 0;
  let avgCount = 0;
  let minRtt: number | null = null;
  let maxRtt: number | null = null;

  for (const obs of obsList) {
    if (!obs.success) {
      continue;
    }
    const avgCandidate =
      typeof obs.rttAvgMs === 'number' && Number.isFinite(obs.rttAvgMs) ? obs.rttAvgMs : null;
    if (avgCandidate !== null) {
      avgSum += avgCandidate;
      avgCount++;
    }
    const minCandidate =
      typeof obs.rttMinMs === 'number' && Number.isFinite(obs.rttMinMs)
        ? obs.rttMinMs
        : avgCandidate;
    if (minCandidate !== null && (minRtt === null || minCandidate < minRtt)) {
      minRtt = minCandidate;
    }
    const maxCandidate =
      typeof obs.rttMaxMs === 'number' && Number.isFinite(obs.rttMaxMs)
        ? obs.rttMaxMs
        : avgCandidate;
    if (maxCandidate !== null && (maxRtt === null || maxCandidate > maxRtt)) {
      maxRtt = maxCandidate;
    }
  }

  return {
    avgRttMs: avgCount > 0 ? round2(avgSum / avgCount) : null,
    minRttMs: minRtt !== null ? round2(minRtt) : null,
    maxRttMs: maxRtt !== null ? round2(maxRtt) : null,
  };
}

function computeGroupIpVersionEvidence(
  obsList: readonly VerdictObservationInput[],
  groupMinSuccessRatePct: number,
): GroupIpVersionEvidence | undefined {
  if (obsList.length === 0) {
    return undefined;
  }
  let success = 0;
  for (const obs of obsList) {
    if (obs.success) {
      success++;
    }
  }
  const total = obsList.length;
  const rtt = computeRttAggregate(obsList);
  const state: GroupVerdictState =
    success * 100 >= groupMinSuccessRatePct * total ? 'group_ok' : 'group_failed';
  return {
    total,
    success,
    avgRttMs: rtt.avgRttMs,
    state,
  };
}

function computeDualStackSideStats(
  obs: readonly VerdictObservationInput[],
  groupMinSuccessRatePct: number,
  okOverride?: boolean,
): DualStackSideStats | null {
  if (obs.length === 0) {
    return null;
  }
  let success = 0;
  for (const item of obs) {
    if (item.success) {
      success++;
    }
  }
  const total = obs.length;
  const failed = total - success;
  return {
    total,
    success,
    failed,
    successRatePct: round2((success * 100) / total),
    ok:
      typeof okOverride === 'boolean'
        ? okOverride
        : success > 0 && success * 100 >= groupMinSuccessRatePct * total,
  };
}

function buildDiagnosticWarning(
  checkType: 'dns' | 'tls_sni',
  stats: NonTcpCheckStats,
  failedGroups: ProbeGroup[],
  tcpHealthy: boolean,
): DiagnosticWarning {
  const label = checkType === 'dns' ? 'DNS 解析失败' : 'TLS SNI 握手失败';
  const groupSuffix =
    failedGroups.length > 0
      ? `，涉及分组：${failedGroups.map((g) => PROBE_GROUP_LABELS[g]).join('、')}`
      : '';
  const healthySuffix = tcpHealthy ? '，不影响 TCP 健康判定' : '';
  return {
    checkType,
    failedCount: stats.failed,
    totalCount: stats.total,
    failedGroups,
    message: `诊断告警：${label}（${stats.failed}/${stats.total}${groupSuffix}）${healthySuffix}`,
  };
}

/**
 * Evaluates the 5-row GFW Block Scope Decision Matrix (Spec §5.4) from valid same-family
 * ICMP and optional auxiliary-port TCPing observations.
 */
export function evaluateGfwBlockScope(input: {
  icmpObservations: readonly VerdictObservationInput[];
  auxObservations?: readonly VerdictObservationInput[];
  enableGfwBlockScopeDiagnosis?: boolean;
}): GfwBlockScopeResult {
  if (input.enableGfwBlockScopeDiagnosis === false) {
    return {
      scope: 'none',
      remediationHint: null,
      auxPortUsed: null,
      cnIcmpTotal: 0,
      cnIcmpSuccess: 0,
      overseasIcmpTotal: 0,
      overseasIcmpSuccess: 0,
    };
  }

  let cnIcmpTotal = 0;
  let cnIcmpSuccess = 0;
  let overseasIcmpTotal = 0;
  let overseasIcmpSuccess = 0;

  for (const obs of input.icmpObservations) {
    if (obs.checkType !== 'icmp_ping' || obs.errorClass === 'probe_error') {
      continue;
    }
    if (isCnIspGroup(obs.probeGroup)) {
      cnIcmpTotal++;
      if (obs.success) {
        cnIcmpSuccess++;
      }
    } else if (obs.probeGroup === 'overseas') {
      overseasIcmpTotal++;
      if (obs.success) {
        overseasIcmpSuccess++;
      }
    }
  }

  // Row 1: CN ICMP reachable (>= 1 success) -> port_blocked
  if (cnIcmpSuccess > 0) {
    return {
      scope: 'port_blocked',
      remediationHint:
        '端口被墙：大陆 ICMP 可达但目标端口 TCP 不通（海外正常），建议尝试切换服务端口。',
      auxPortUsed: null,
      cnIcmpTotal,
      cnIcmpSuccess,
      overseasIcmpTotal,
      overseasIcmpSuccess,
    };
  }

  // Row 2: CN ICMP all failed + overseas ICMP reachable -> ip_blocked
  if (cnIcmpTotal > 0 && cnIcmpSuccess === 0 && overseasIcmpSuccess > 0) {
    return {
      scope: 'ip_blocked',
      remediationHint:
        'IP 被墙：海外 TCP 与 ICMP 均正常，但大陆 TCP 与 ICMP 均不可达，建议尝试更换服务器 IP。',
      auxPortUsed: null,
      cnIcmpTotal,
      cnIcmpSuccess,
      overseasIcmpTotal,
      overseasIcmpSuccess,
    };
  }

  // Rows 3–5: CN ICMP all failed AND overseas ICMP all failed (server disables ping),
  // or CN ICMP all failed without overseas ICMP confirmation (never misclassify as ip_blocked).
  if (cnIcmpTotal > 0 && cnIcmpSuccess === 0) {
    const auxByPort = new Map<
      number,
      { cnTotal: number; cnSuccess: number; osTotal: number; osSuccess: number }
    >();
    for (const aux of input.auxObservations ?? []) {
      if (aux.checkType !== 'tcping' || aux.errorClass === 'probe_error') {
        continue;
      }
      const port = extractAuxPort(aux) ?? -1;
      let stats = auxByPort.get(port);
      if (!stats) {
        stats = { cnTotal: 0, cnSuccess: 0, osTotal: 0, osSuccess: 0 };
        auxByPort.set(port, stats);
      }
      if (isCnIspGroup(aux.probeGroup)) {
        stats.cnTotal++;
        if (aux.success) {
          stats.cnSuccess++;
        }
      } else if (aux.probeGroup === 'overseas') {
        stats.osTotal++;
        if (aux.success) {
          stats.osSuccess++;
        }
      }
    }

    const sortedPorts = [...auxByPort.keys()].sort((a, b) => {
      if (a > 0 && b > 0) return a - b;
      if (a > 0) return -1;
      if (b > 0) return 1;
      return 0;
    });

    // Row 3: Any auxiliary port reachable from CN -> port_blocked
    for (const port of sortedPorts) {
      const stats = auxByPort.get(port)!;
      if (stats.cnSuccess > 0) {
        const portSuffix = port > 0 ? ` :${port}` : '';
        return {
          scope: 'port_blocked',
          remediationHint: `端口被墙：服务器禁 Ping，但大陆可连辅助端口${portSuffix} 而目标端口不通，建议尝试切换服务端口。`,
          auxPortUsed: port > 0 ? port : null,
          cnIcmpTotal,
          cnIcmpSuccess,
          overseasIcmpTotal,
          overseasIcmpSuccess,
        };
      }
    }

    // Row 4: Both ICMP disabled AND any auxiliary port overseas-reachable while CN-unreachable -> ip_blocked
    if (overseasIcmpTotal > 0 && overseasIcmpSuccess === 0) {
      for (const port of sortedPorts) {
        const stats = auxByPort.get(port)!;
        if (stats.osSuccess > 0 && stats.cnTotal > 0 && stats.cnSuccess === 0) {
          const portSuffix = port > 0 ? ` :${port}` : '';
          return {
            scope: 'ip_blocked',
            remediationHint: `IP 被墙：服务器禁 Ping，且目标端口与辅助端口${portSuffix} 均为海外通、大陆不通，建议尝试更换服务器 IP。`,
            auxPortUsed: port > 0 ? port : null,
            cnIcmpTotal,
            cnIcmpSuccess,
            overseasIcmpTotal,
            overseasIcmpSuccess,
          };
        }
      }

      // Row 5: Both ICMP disabled and no usable auxiliary port -> indeterminate_icmp_disabled
      return {
        scope: 'indeterminate_icmp_disabled',
        remediationHint:
          '已被墙（无法区分端口/IP）：服务器禁 Ping 且无可用辅助开放端口，建议先尝试切换端口测试，若仍不通再尝试更换 IP（也可放行 ICMP 或配置辅助端口以自动细分）。',
        auxPortUsed: null,
        cnIcmpTotal,
        cnIcmpSuccess,
        overseasIcmpTotal,
        overseasIcmpSuccess,
      };
    }

    // CN ICMP failed without overseas ICMP confirmation: never guess ip_blocked
    return {
      scope: 'indeterminate_icmp_disabled',
      remediationHint:
        '已被墙（无法区分端口/IP）：大陆 ICMP 不可达且缺少有效海外 ICMP 对照，建议先尝试切换端口测试，若仍不通再尝试更换 IP（也可放行 ICMP 或配置辅助端口以自动细分）。',
      auxPortUsed: null,
      cnIcmpTotal,
      cnIcmpSuccess,
      overseasIcmpTotal,
      overseasIcmpSuccess,
    };
  }

  // No CN ICMP diagnosis evidence collected yet
  return {
    scope: 'none',
    remediationHint: null,
    auxPortUsed: null,
    cnIcmpTotal,
    cnIcmpSuccess,
    overseasIcmpTotal,
    overseasIcmpSuccess,
  };
}

function buildSingleSideDualStackGfwHint(
  blockedFamily: 4 | 6,
  scope: GfwBlockScope,
): string | null {
  if (scope === 'none') {
    return null;
  }
  const blockedLabel = blockedFamily === 4 ? 'IPv4' : 'IPv6';
  const okLabel = blockedFamily === 4 ? 'IPv6' : 'IPv4';
  if (scope === 'port_blocked') {
    return `${blockedLabel} 已被墙（端口被墙，建议尝试切换服务端口），${okLabel} 大陆连通正常。`;
  }
  if (scope === 'ip_blocked') {
    return `${blockedLabel} 已被墙（IP 被墙，建议尝试更换服务器 IP），${okLabel} 大陆连通正常。`;
  }
  return `${blockedLabel} 已被墙（服务器禁 Ping，建议先尝试切换端口测试，若仍不通再尝试更换 IP），${okLabel} 大陆连通正常。`;
}

/**
 * Total, unambiguous 6-row Dual-Stack Combination Matrix (Spec §5.3).
 */
export function combineDualStackVerdicts(
  v4: DualStackFamilyVerdict,
  v6: DualStackFamilyVerdict,
): CombinedDualStackVerdict {
  const s4 = normalizeNodeStatus(v4.candidateStatus);
  const s6 = normalizeNodeStatus(v6.candidateStatus);

  if (s4 === 'unsupported_protocol' || s6 === 'unsupported_protocol') {
    return {
      candidateStatus: 'unsupported_protocol',
      gfwBlockScope: 'none',
      remediationHint: null,
      anomaly: null,
      notes: [],
    };
  }

  // Row 2: Both check_error_indeterminate
  if (s4 === 'check_error_indeterminate' && s6 === 'check_error_indeterminate') {
    return {
      candidateStatus: 'check_error_indeterminate',
      gfwBlockScope: 'none',
      remediationHint: null,
      anomaly: null,
      notes: [],
    };
  }

  // Row 1a: IPv4 valid + IPv6 indeterminate -> adopt IPv4 with non-blocking IPv6 warning
  if (s6 === 'check_error_indeterminate') {
    const note =
      v6.indeterminateReason === 'unverified_cn_control'
        ? '注：IPv6 无法判断（国内对照未完成校验），当前状态基于 IPv4 观测'
        : '注：IPv6 暂无可用探针（无法判断），当前状态基于 IPv4 观测';
    return {
      candidateStatus: s4,
      gfwBlockScope: v4.gfwBlockScope,
      remediationHint: v4.remediationHint,
      anomaly: null,
      notes: [note],
    };
  }

  // Row 1b: IPv6 valid + IPv4 indeterminate -> adopt IPv6 with non-blocking IPv4 warning
  if (s4 === 'check_error_indeterminate') {
    const note =
      v4.indeterminateReason === 'unverified_cn_control'
        ? '注：IPv4 无法判断（国内对照未完成校验），当前状态基于 IPv6 观测'
        : '注：IPv4 暂无可用探针（无法判断），当前状态基于 IPv6 观测';
    return {
      candidateStatus: s6,
      gfwBlockScope: v6.gfwBlockScope,
      remediationHint: v6.remediationHint,
      anomaly: null,
      notes: [note],
    };
  }

  // Row 3: Both healthy
  if (s4 === 'healthy' && s6 === 'healthy') {
    return {
      candidateStatus: 'healthy',
      gfwBlockScope: 'none',
      remediationHint: null,
      anomaly: null,
      notes: [],
    };
  }

  // Row 4a: IPv4 abnormal + IPv6 healthy -> partial_degraded
  if (s6 === 'healthy' && isAbnormalNodeStatus(s4)) {
    const scope = s4 === 'gfw_blocked' ? v4.gfwBlockScope : 'none';
    const hint =
      s4 === 'gfw_blocked' ? buildSingleSideDualStackGfwHint(4, v4.gfwBlockScope) : null;
    return {
      candidateStatus: 'partial_degraded',
      gfwBlockScope: scope,
      remediationHint: hint,
      anomaly: 'ipv4_failed_ipv6_ok',
      notes: [],
    };
  }

  // Row 4b: IPv6 abnormal + IPv4 healthy -> partial_degraded
  if (s4 === 'healthy' && isAbnormalNodeStatus(s6)) {
    const scope = s6 === 'gfw_blocked' ? v6.gfwBlockScope : 'none';
    const hint =
      s6 === 'gfw_blocked' ? buildSingleSideDualStackGfwHint(6, v6.gfwBlockScope) : null;
    return {
      candidateStatus: 'partial_degraded',
      gfwBlockScope: scope,
      remediationHint: hint,
      anomaly: 'ipv6_failed_ipv4_ok',
      notes: [],
    };
  }

  // Row 5: Both gfw_blocked -> pick higher-severity gfwBlockScope and list both stacks
  if (s4 === 'gfw_blocked' && s6 === 'gfw_blocked') {
    const v4Sev = getGfwBlockScopeSeverity(v4.gfwBlockScope);
    const v6Sev = getGfwBlockScopeSeverity(v6.gfwBlockScope);
    const scope = v6Sev > v4Sev ? v6.gfwBlockScope : v4.gfwBlockScope;
    const primaryHint = v6Sev > v4Sev ? v6.remediationHint : v4.remediationHint;
    const v4Label =
      v4.gfwBlockScope !== 'none' ? GFW_BLOCK_SCOPE_LABELS[v4.gfwBlockScope] : '被墙';
    const v6Label =
      v6.gfwBlockScope !== 'none' ? GFW_BLOCK_SCOPE_LABELS[v6.gfwBlockScope] : '被墙';
    return {
      candidateStatus: 'gfw_blocked',
      gfwBlockScope: scope,
      remediationHint: primaryHint ?? v4.remediationHint ?? v6.remediationHint ?? null,
      anomaly: null,
      notes: [`IPv4：${v4Label}；IPv6：${v6Label}`],
    };
  }

  // Row 6: Both abnormal and not both gfw_blocked -> pick higher-severity status, retain gfw side scope/hint
  const candidateStatus =
    NODE_STATUS_SEVERITY[s6] > NODE_STATUS_SEVERITY[s4] ? s6 : s4;
  let scope: GfwBlockScope = 'none';
  let remediationHint: string | null = null;
  const notes: string[] = [];

  if (s4 === 'gfw_blocked') {
    scope = v4.gfwBlockScope;
    remediationHint = v4.remediationHint;
    const v4ScopeText =
      v4.gfwBlockScope !== 'none' ? `（${GFW_BLOCK_SCOPE_LABELS[v4.gfwBlockScope]}）` : '';
    notes.push(`IPv4：${NODE_STATUS_LABELS[s4]}${v4ScopeText}；IPv6：${NODE_STATUS_LABELS[s6]}`);
  } else if (s6 === 'gfw_blocked') {
    scope = v6.gfwBlockScope;
    remediationHint = v6.remediationHint;
    const v6ScopeText =
      v6.gfwBlockScope !== 'none' ? `（${GFW_BLOCK_SCOPE_LABELS[v6.gfwBlockScope]}）` : '';
    notes.push(`IPv4：${NODE_STATUS_LABELS[s4]}；IPv6：${NODE_STATUS_LABELS[s6]}${v6ScopeText}`);
  }

  return {
    candidateStatus,
    gfwBlockScope: scope,
    remediationHint,
    anomaly: null,
    notes,
  };
}

interface GroupAggregationResult {
  groups: Partial<Record<ProbeGroup, GroupEvidence>>;
  failedGroups: ProbeGroup[];
  failedCnIspGroups: ProbeGroup[];
  verifiedFailedCnIspGroups: ProbeGroup[];
  unverifiedFailedCnIspGroups: ProbeGroup[];
  validTcpCount: number;
  successTcpCount: number;
  cnGroupCount: number;
  cnTcpTotal: number;
  cnTcpSuccess: number;
  hasValidOverseasTcp: boolean;
}

function aggregateTcpGroups(
  validTcpObs: readonly VerdictObservationInput[],
  controlHealthByGroup: ControlHealthMap,
  thresholds: Thresholds,
  forcedIpFamily?: 4 | 6 | null,
): GroupAggregationResult {
  const tcpByGroup = new Map<ProbeGroup, VerdictObservationInput[]>();
  let successTcpCount = 0;
  let cnTcpTotal = 0;
  let cnTcpSuccess = 0;

  for (const obs of validTcpObs) {
    let bucket = tcpByGroup.get(obs.probeGroup);
    if (!bucket) {
      bucket = [];
      tcpByGroup.set(obs.probeGroup, bucket);
    }
    bucket.push(obs);

    if (obs.success) {
      successTcpCount++;
    }
    if (isCnIspGroup(obs.probeGroup)) {
      cnTcpTotal++;
      if (obs.success) {
        cnTcpSuccess++;
      }
    }
  }

  const groups: Partial<Record<ProbeGroup, GroupEvidence>> = {};
  const failedGroups: ProbeGroup[] = [];
  const failedCnIspGroups: ProbeGroup[] = [];
  const verifiedFailedCnIspGroups: ProbeGroup[] = [];
  const unverifiedFailedCnIspGroups: ProbeGroup[] = [];
  let cnGroupCount = 0;

  for (const group of PROBE_GROUP_ORDER) {
    const bucket = tcpByGroup.get(group);
    if (!bucket || bucket.length === 0) {
      continue;
    }

    if (isCnIspGroup(group)) {
      cnGroupCount++;
    }

    let success = 0;
    const failedProviderSet = new Set<string>();
    const failedProviderFamilyPairs = new Map<
      string,
      { providerAccountId: string; ipFamily: 4 | 6 | null }
    >();
    const v4Bucket: VerdictObservationInput[] = [];
    const v6Bucket: VerdictObservationInput[] = [];

    for (const obs of bucket) {
      const obsFamily = forcedIpFamily ?? extractObsIpFamily(obs);
      if (obsFamily === 4) {
        v4Bucket.push(obs);
      } else if (obsFamily === 6) {
        v6Bucket.push(obs);
      }

      if (obs.success) {
        success++;
      } else {
        failedProviderSet.add(obs.providerAccountId);
        const pairKey = `${obs.providerAccountId}:${obsFamily ?? 'any'}`;
        if (!failedProviderFamilyPairs.has(pairKey)) {
          failedProviderFamilyPairs.set(pairKey, {
            providerAccountId: obs.providerAccountId,
            ipFamily: obsFamily,
          });
        }
      }
    }

    const total = bucket.length;
    const failed = total - success;
    const successRatePct = round2((success * 100) / total);
    const state: GroupVerdictState =
      success * 100 >= thresholds.groupMinSuccessRatePct * total ? 'group_ok' : 'group_failed';
    const rtt = computeRttAggregate(bucket);
    const failedProviderAccountIds = [...failedProviderSet].sort((a, b) =>
      a < b ? -1 : a > b ? 1 : 0,
    );
    const controlConfirmedHealthy =
      failedProviderFamilyPairs.size === 0
        ? null
        : [...failedProviderFamilyPairs.values()].every(
            ({ providerAccountId, ipFamily }) =>
              lookupControlHealth(controlHealthByGroup, providerAccountId, group, ipFamily)
                .value === true,
          );

    const v4Evidence = computeGroupIpVersionEvidence(v4Bucket, thresholds.groupMinSuccessRatePct);
    const v6Evidence = computeGroupIpVersionEvidence(v6Bucket, thresholds.groupMinSuccessRatePct);
    const byIpVersion =
      v4Evidence || v6Evidence
        ? {
            ...(v4Evidence ? { v4: v4Evidence } : {}),
            ...(v6Evidence ? { v6: v6Evidence } : {}),
          }
        : undefined;

    groups[group] = {
      total,
      success,
      failed,
      successRatePct,
      avgRttMs: rtt.avgRttMs,
      minRttMs: rtt.minRttMs,
      maxRttMs: rtt.maxRttMs,
      state,
      failedProviderAccountIds,
      controlConfirmedHealthy,
      ...(byIpVersion ? { byIpVersion } : {}),
    };

    if (state === 'group_failed') {
      failedGroups.push(group);
      if (isCnIspGroup(group)) {
        failedCnIspGroups.push(group);
        if (controlConfirmedHealthy === true) {
          verifiedFailedCnIspGroups.push(group);
        } else {
          unverifiedFailedCnIspGroups.push(group);
        }
      }
    }
  }

  return {
    groups,
    failedGroups,
    failedCnIspGroups,
    verifiedFailedCnIspGroups,
    unverifiedFailedCnIspGroups,
    validTcpCount: validTcpObs.length,
    successTcpCount,
    cnGroupCount,
    cnTcpTotal,
    cnTcpSuccess,
    hasValidOverseasTcp: (groups.overseas?.total ?? 0) > 0,
  };
}

interface SingleFamilyEvaluation {
  ipFamily: 4 | 6 | null;
  candidateStatus: NodeStatus;
  gfwBlockScope: GfwBlockScope;
  remediationHint: string | null;
  indeterminateReason: IndeterminateReason;
  overseasFailedWhileMainlandOk: boolean;
  singleCnIspWarning: boolean;
  agg: GroupAggregationResult;
}

/**
 * Deterministic Single-Family S0–S5 Verdict Evaluator (Spec §5.2).
 */
function evaluateSingleFamily(input: {
  ipFamily: 4 | 6 | null;
  probeCapability: ProbeCapability;
  validTcpObs: readonly VerdictObservationInput[];
  validIcmpObs: readonly VerdictObservationInput[];
  validAuxObs: readonly VerdictObservationInput[];
  controlHealthByGroup: ControlHealthMap;
  thresholds: Thresholds;
  hasConfiguredMainlandProbes: boolean;
  enableControlCheckOnFailure: boolean;
}): SingleFamilyEvaluation {
  const {
    ipFamily,
    probeCapability,
    validTcpObs,
    validIcmpObs,
    validAuxObs,
    controlHealthByGroup,
    thresholds,
    hasConfiguredMainlandProbes,
    enableControlCheckOnFailure,
  } = input;

  const agg = aggregateTcpGroups(validTcpObs, controlHealthByGroup, thresholds, ipFamily);
  const {
    groups,
    failedGroups,
    failedCnIspGroups,
    verifiedFailedCnIspGroups,
    validTcpCount,
    successTcpCount,
    cnGroupCount,
    cnTcpTotal,
    cnTcpSuccess,
  } = agg;

  const requiredCnFailed = Math.min(cnGroupCount, thresholds.crossBorderMinFailedCnIsps);
  const cnRateBelowOrEqBlocked =
    cnTcpTotal > 0 && cnTcpSuccess * 100 <= thresholds.cnBlockedMaxSuccessRatePct * cnTcpTotal;
  const cnRateBelowHealthy =
    cnTcpTotal > 0 && cnTcpSuccess * 100 < thresholds.tcpMinSuccessRatePct * cnTcpTotal;
  const totalRateBelowOrEqUnreachable =
    validTcpCount > 0 &&
    successTcpCount * 100 <= thresholds.tcpUnreachableMaxSuccessRatePct * validTcpCount;
  const totalRateBelowHealthy =
    validTcpCount > 0 &&
    successTcpCount * 100 < thresholds.tcpMinSuccessRatePct * validTcpCount;
  const cnAllHealthy =
    cnGroupCount > 0 && failedCnIspGroups.length === 0 && !cnRateBelowHealthy;
  const controlCheckRequired =
    thresholds.requireControlForGfwBlocked && enableControlCheckOnFailure;

  let candidateStatus: NodeStatus;
  let indeterminateReason: IndeterminateReason = null;
  let overseasFailedWhileMainlandOk = false;
  let singleCnIspWarning = false;

  // S0: Protocol unsupported
  if (probeCapability === 'udp_unsupported') {
    candidateStatus = 'unsupported_protocol';
  }
  // S1: Insufficient valid TCP probes OR configured mainland probes yielded 0 valid CN ISP groups
  else if (validTcpCount < thresholds.minValidProbes) {
    candidateStatus = 'check_error_indeterminate';
    indeterminateReason = 'insufficient_probes';
  } else if (hasConfiguredMainlandProbes && cnGroupCount === 0) {
    candidateStatus = 'check_error_indeterminate';
    indeterminateReason = 'missing_mainland_probes';
  }
  // S2: GFW Blocked (with S2 -> S3 non-fallthrough guard — Review Focus #2)
  else if (
    cnGroupCount > 0 &&
    groups.overseas?.state === 'group_ok' &&
    failedCnIspGroups.length >= requiredCnFailed &&
    cnRateBelowOrEqBlocked
  ) {
    if (controlCheckRequired) {
      if (verifiedFailedCnIspGroups.length >= requiredCnFailed) {
        candidateStatus = 'gfw_blocked';
        singleCnIspWarning = cnGroupCount === 1;
      } else {
        // Guard: NEVER fall into S3 endpoint_unreachable when overseas is OK and CN control is unverified
        candidateStatus = 'check_error_indeterminate';
        indeterminateReason = 'unverified_cn_control';
      }
    } else {
      candidateStatus = 'gfw_blocked';
      singleCnIspWarning = cnGroupCount === 1;
    }
  }
  // S3: Endpoint Unreachable — strictly forbidden when overseas is group_ok or CN is 100% healthy
  else if (
    groups.overseas?.state !== 'group_ok' &&
    !cnAllHealthy &&
    (totalRateBelowOrEqUnreachable ||
      (cnGroupCount > 0 && cnRateBelowOrEqBlocked && groups.overseas?.state === 'group_failed'))
  ) {
    candidateStatus = 'endpoint_unreachable';
  }
  // S4: Partial Degraded — differentiates N_cn > 0 vs pure overseas plan (N_cn === 0)
  else if (cnGroupCount > 0) {
    if (failedCnIspGroups.length > 0 || cnRateBelowHealthy) {
      candidateStatus = 'partial_degraded';
    } else if (groups.overseas?.state === 'group_failed') {
      if (thresholds.mainlandFirstAvailability) {
        candidateStatus = 'healthy';
        overseasFailedWhileMainlandOk = true;
      } else {
        candidateStatus = 'partial_degraded';
      }
    } else if (
      !thresholds.mainlandFirstAvailability &&
      (failedGroups.length > 0 || totalRateBelowHealthy)
    ) {
      candidateStatus = 'partial_degraded';
    } else {
      candidateStatus = 'healthy';
    }
  } else {
    // Pure overseas / non-CN plan (N_cn === 0)
    if (failedGroups.length > 0 || totalRateBelowHealthy) {
      candidateStatus = 'partial_degraded';
    } else {
      candidateStatus = 'healthy';
    }
  }

  let gfwBlockScope: GfwBlockScope = 'none';
  let remediationHint: string | null = null;
  if (candidateStatus === 'gfw_blocked') {
    const scopeRes = evaluateGfwBlockScope({
      icmpObservations: validIcmpObs,
      auxObservations: validAuxObs,
      enableGfwBlockScopeDiagnosis: thresholds.enableGfwBlockScopeDiagnosis,
    });
    gfwBlockScope = scopeRes.scope;
    remediationHint = scopeRes.remediationHint;
  }

  return {
    ipFamily,
    candidateStatus,
    gfwBlockScope,
    remediationHint,
    indeterminateReason,
    overseasFailedWhileMainlandOk,
    singleCnIspWarning,
    agg,
  };
}

interface HysteresisResult {
  confirmedStatus: NodeStatus;
  gfwBlockScope: GfwBlockScope;
  remediationHint: string | null;
  blockScopeEscalated: boolean;
  blockScopeEscalationKind: BlockScopeEscalationKind;
  consecutiveAbnormalRounds: number;
  consecutiveHealthyRounds: number;
  statusChanged: boolean;
  nextState: NodePlanHysteresisState;
}

function normalizeCounter(value: number | undefined): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    return 0;
  }
  return Math.floor(value);
}

function applyHysteresis(
  candidateStatus: NodeStatus,
  candidateGfwBlockScope: GfwBlockScope,
  candidateRemediationHint: string | null,
  prevState: NodePlanHysteresisState | null,
  thresholds: Thresholds,
): HysteresisResult {
  const prevStatus = prevState ? normalizeNodeStatus(prevState.status) : null;
  const prevScope = normalizeGfwBlockScope(prevState?.gfwBlockScope);
  const prevHint = prevState?.remediationHint ?? null;
  const prevAbnormal = normalizeCounter(prevState?.consecutiveAbnormalRounds);
  const prevHealthy = normalizeCounter(prevState?.consecutiveHealthyRounds);

  let confirmedStatus: NodeStatus;
  let consecutiveAbnormalRounds: number;
  let consecutiveHealthyRounds: number;

  if (candidateStatus === 'unsupported_protocol') {
    confirmedStatus = 'unsupported_protocol';
    consecutiveAbnormalRounds = 0;
    consecutiveHealthyRounds = 0;
  } else if (candidateStatus === 'check_error_indeterminate') {
    confirmedStatus = prevStatus ?? 'check_error_indeterminate';
    consecutiveAbnormalRounds = prevAbnormal;
    consecutiveHealthyRounds = prevHealthy;
  } else if (isAbnormalNodeStatus(candidateStatus)) {
    consecutiveAbnormalRounds = prevAbnormal + 1;
    consecutiveHealthyRounds = 0;

    if (prevStatus !== null && isAbnormalNodeStatus(prevStatus)) {
      if (NODE_STATUS_SEVERITY[candidateStatus] > NODE_STATUS_SEVERITY[prevStatus]) {
        confirmedStatus = candidateStatus;
      } else if (consecutiveAbnormalRounds >= thresholds.failConfirmRounds) {
        confirmedStatus = candidateStatus;
      } else {
        confirmedStatus = prevStatus;
      }
    } else if (consecutiveAbnormalRounds >= thresholds.failConfirmRounds) {
      confirmedStatus = candidateStatus;
    } else {
      confirmedStatus = prevStatus ?? 'healthy';
    }
  } else {
    // candidateStatus === 'healthy'
    consecutiveHealthyRounds = prevHealthy + 1;
    consecutiveAbnormalRounds = 0;

    if (prevStatus !== null && isAbnormalNodeStatus(prevStatus)) {
      confirmedStatus =
        consecutiveHealthyRounds >= thresholds.recoverConfirmRounds ? 'healthy' : prevStatus;
    } else {
      confirmedStatus = 'healthy';
    }
  }

  const statusChanged =
    prevStatus !== null
      ? confirmedStatus !== prevStatus
      : isAbnormalNodeStatus(confirmedStatus);

  // Hysteresis alignment for gfwBlockScope & remediationHint (Spec §5.5, Review Focus #5)
  let confirmedGfwBlockScope: GfwBlockScope = 'none';
  let confirmedRemediationHint: string | null = null;
  let blockScopeEscalated = false;
  let blockScopeEscalationKind: BlockScopeEscalationKind = 'none';

  if (!isAbnormalNodeStatus(confirmedStatus)) {
    // Healthy (including Round 1 observing), unsupported_protocol, or initial check_error_indeterminate
    confirmedGfwBlockScope = 'none';
    confirmedRemediationHint = null;
  } else if (
    candidateStatus === 'check_error_indeterminate' ||
    candidateStatus === 'healthy' ||
    confirmedStatus !== candidateStatus
  ) {
    // Maintenance period (indeterminate, recovery observing, or 1-round lower-severity blip): preserve previous scope & hint
    confirmedGfwBlockScope = prevScope;
    confirmedRemediationHint = prevHint;
  } else if (prevStatus !== confirmedStatus) {
    // Newly confirmed into this abnormal status (e.g., Round 2 observing -> gfw_blocked, or status upgrade)
    confirmedGfwBlockScope = candidateGfwBlockScope;
    confirmedRemediationHint = candidateRemediationHint;
  } else {
    // Staying in the same confirmed abnormal status (e.g. gfw_blocked -> gfw_blocked or dual-stack partial_degraded)
    const prevSev = getGfwBlockScopeSeverity(prevScope);
    const candSev = getGfwBlockScopeSeverity(candidateGfwBlockScope);

    if (candidateGfwBlockScope !== 'none' && candSev > prevSev) {
      // Immediate 1-round scope upgrade!
      confirmedGfwBlockScope = candidateGfwBlockScope;
      confirmedRemediationHint = candidateRemediationHint;
      if (prevScope === 'port_blocked' && candidateGfwBlockScope === 'ip_blocked') {
        blockScopeEscalated = true;
        blockScopeEscalationKind = 'port_to_ip';
      } else if (
        (prevScope === 'indeterminate_icmp_disabled' || prevScope === 'none') &&
        (candidateGfwBlockScope === 'port_blocked' || candidateGfwBlockScope === 'ip_blocked')
      ) {
        blockScopeEscalated = true;
        blockScopeEscalationKind = 'indeterminate_to_resolved';
      }
    } else if (
      candidateGfwBlockScope === 'none' &&
      prevScope !== 'none' &&
      thresholds.enableGfwBlockScopeDiagnosis &&
      isAbnormalNodeStatus(confirmedStatus)
    ) {
      // No fresh secondary diagnosis this round: preserve previously confirmed scope & hint
      confirmedGfwBlockScope = prevScope;
      confirmedRemediationHint = prevHint;
    } else if (candidateGfwBlockScope === prevScope) {
      confirmedGfwBlockScope = candidateGfwBlockScope;
      confirmedRemediationHint = candidateRemediationHint ?? prevHint;
    } else if (consecutiveAbnormalRounds >= thresholds.failConfirmRounds) {
      // Confirmed scope downgrade with fresh diagnosis (e.g., ip_blocked -> port_blocked)
      confirmedGfwBlockScope = candidateGfwBlockScope;
      confirmedRemediationHint = candidateRemediationHint;
    } else {
      confirmedGfwBlockScope = prevScope;
      confirmedRemediationHint = prevHint;
    }
  }

  const nextState: NodePlanHysteresisState = {
    status: confirmedStatus,
    rawCandidateStatus: candidateStatus,
    consecutiveAbnormalRounds,
    consecutiveHealthyRounds,
    gfwBlockScope: confirmedGfwBlockScope,
    remediationHint: confirmedRemediationHint,
  };

  return {
    confirmedStatus,
    gfwBlockScope: confirmedGfwBlockScope,
    remediationHint: confirmedRemediationHint,
    blockScopeEscalated,
    blockScopeEscalationKind,
    consecutiveAbnormalRounds,
    consecutiveHealthyRounds,
    statusChanged,
    nextState,
  };
}

/**
 * Pure deterministic v2.0 mainland-first 6-state verdict engine with GFW port/IP scope diagnosis,
 * dual-stack synthesis, IP-family-scoped control health, and per-group RTT aggregation (Spec §§5.1–5.5, §7.1).
 */
export function evaluateNodeVerdict(input: VerdictInput): VerdictOutput {
  const thresholds = ThresholdsSchema.parse(input.thresholds ?? {});
  const enableControlCheckOnFailure = input.enableControlCheckOnFailure ?? true;

  // Separate primary observations from any inline auxiliary-port observations defensively
  const primaryObservations: VerdictObservationInput[] = [];
  const rawAuxObservations: VerdictObservationInput[] = [...(input.auxObservations ?? [])];
  for (const obs of input.observations) {
    if (isAuxObservation(obs)) {
      rawAuxObservations.push(obs);
    } else {
      primaryObservations.push(obs);
    }
  }

  const discardedMap = new Map<string, DiscardedControlGroup>();
  let probeErrorObservationCount = 0;
  const validTcpObservations: VerdictObservationInput[] = [];
  const validDiagnosticObservations: VerdictObservationInput[] = [];
  const observedTcpFamilies = new Set<4 | 6>();

  for (const obs of primaryObservations) {
    const obsFamily = extractObsIpFamily(obs);
    if (obs.checkType === 'tcping' && (obsFamily === 4 || obsFamily === 6)) {
      observedTcpFamilies.add(obsFamily);
    }

    const controlLookup = lookupControlHealth(
      input.controlHealthByGroup,
      obs.providerAccountId,
      obs.probeGroup,
      obsFamily,
    );

    if (controlLookup.value === false) {
      probeErrorObservationCount++;
      const key = controlLookup.matchedKey ?? `${obs.providerAccountId}:${obs.probeGroup}`;
      const existing = discardedMap.get(key);
      if (existing) {
        existing.discardedObservations++;
      } else {
        discardedMap.set(key, {
          key,
          providerAccountId: obs.providerAccountId,
          probeGroup: obs.probeGroup,
          discardedObservations: 1,
        });
      }
      continue;
    }

    if (obs.errorClass === 'probe_error') {
      probeErrorObservationCount++;
      continue;
    }

    if (obs.checkType === 'tcping') {
      validTcpObservations.push(obs);
    } else {
      validDiagnosticObservations.push(obs);
    }
  }

  // Filter auxiliary observations against control health and probe errors (without affecting primary stats)
  const validAuxObservations: VerdictObservationInput[] = [];
  for (const aux of rawAuxObservations) {
    const auxFamily = extractObsIpFamily(aux);
    const controlLookup = lookupControlHealth(
      input.controlHealthByGroup,
      aux.providerAccountId,
      aux.probeGroup,
      auxFamily,
    );
    if (controlLookup.value === false || aux.errorClass === 'probe_error') {
      continue;
    }
    validAuxObservations.push(aux);
  }

  const discardedControlGroups = [...discardedMap.values()].sort((a, b) =>
    a.key < b.key ? -1 : a.key > b.key ? 1 : 0,
  );

  // Count unknown connected IP across all valid primary observations (TCP + non-TCP)
  let unknownConnectedIpCount = 0;
  for (const obs of validTcpObservations) {
    if (obs.connectedIpKnown === false) {
      unknownConnectedIpCount++;
    }
  }
  for (const obs of validDiagnosticObservations) {
    if (obs.connectedIpKnown === false) {
      unknownConnectedIpCount++;
    }
  }

  // Aggregate non-TCP diagnostics
  const icmpPing: NonTcpCheckStats = { total: 0, success: 0, failed: 0 };
  const dns: NonTcpCheckStats = { total: 0, success: 0, failed: 0 };
  const tlsSni: NonTcpCheckStats = { total: 0, success: 0, failed: 0 };
  const dnsFailedGroupSet = new Set<ProbeGroup>();
  const tlsFailedGroupSet = new Set<ProbeGroup>();
  const validIcmpObservations: VerdictObservationInput[] = [];

  for (const obs of validDiagnosticObservations) {
    if (obs.checkType === 'icmp_ping') {
      validIcmpObservations.push(obs);
      icmpPing.total++;
      if (obs.success) {
        icmpPing.success++;
      } else {
        icmpPing.failed++;
      }
    } else if (obs.checkType === 'dns') {
      dns.total++;
      if (obs.success) {
        dns.success++;
      } else {
        dns.failed++;
        dnsFailedGroupSet.add(obs.probeGroup);
      }
    } else if (obs.checkType === 'tls_sni') {
      tlsSni.total++;
      if (obs.success) {
        tlsSni.success++;
      } else {
        tlsSni.failed++;
        tlsFailedGroupSet.add(obs.probeGroup);
      }
    }
  }

  // Determine whether mainland probes were configured for this plan/batch
  const hasConfiguredMainlandProbes =
    input.configuredMainlandProbes ??
    primaryObservations.some((obs) => obs.checkType === 'tcping' && isCnIspGroup(obs.probeGroup));

  // Determine active IP families (single-family vs dual-stack)
  const activeFamilies = new Set<4 | 6>(observedTcpFamilies);
  for (const fam of input.expectedIpFamilies ?? []) {
    if (fam === 4 || fam === 6) {
      activeFamilies.add(fam);
    }
  }

  // Overall TCP aggregation (for merged GroupEvidence, per-group RTT + byIpVersion, and overall summary stats)
  const overallAgg = aggregateTcpGroups(
    validTcpObservations,
    input.controlHealthByGroup,
    thresholds,
  );
  const overallRtt = computeRttAggregate(validTcpObservations);

  const ipv4TcpObs = validTcpObservations.filter((o) => extractObsIpFamily(o) === 4);
  const ipv6TcpObs = validTcpObservations.filter((o) => extractObsIpFamily(o) === 6);

  let candidateStatus: NodeStatus;
  let candidateGfwBlockScope: GfwBlockScope = 'none';
  let candidateRemediationHint: string | null = null;
  let indeterminateReason: IndeterminateReason = null;
  let overseasFailedWhileMainlandOk = false;
  let singleCnIspWarning = false;
  let dualStackNotes: string[] = [];
  let dualStackAnomaly: DualStackAnomaly | null = null;
  let ipv4OkOverride: boolean | undefined;
  let ipv6OkOverride: boolean | undefined;

  let summaryFailedGroups = overallAgg.failedGroups;
  let summaryFailedCnIspGroups = overallAgg.failedCnIspGroups;
  let summaryVerifiedFailedCnIspGroups = overallAgg.verifiedFailedCnIspGroups;
  let summaryUnverifiedFailedCnIspGroups = overallAgg.unverifiedFailedCnIspGroups;

  if (activeFamilies.has(4) && activeFamilies.has(6)) {
    const v4Eval = evaluateSingleFamily({
      ipFamily: 4,
      probeCapability: input.probeCapability,
      validTcpObs: ipv4TcpObs,
      validIcmpObs: validIcmpObservations.filter((o) => extractObsIpFamily(o) === 4),
      validAuxObs: validAuxObservations.filter((o) => extractObsIpFamily(o) === 4),
      controlHealthByGroup: input.controlHealthByGroup,
      thresholds,
      hasConfiguredMainlandProbes,
      enableControlCheckOnFailure,
    });
    const v6Eval = evaluateSingleFamily({
      ipFamily: 6,
      probeCapability: input.probeCapability,
      validTcpObs: ipv6TcpObs,
      validIcmpObs: validIcmpObservations.filter((o) => extractObsIpFamily(o) === 6),
      validAuxObs: validAuxObservations.filter((o) => extractObsIpFamily(o) === 6),
      controlHealthByGroup: input.controlHealthByGroup,
      thresholds,
      hasConfiguredMainlandProbes,
      enableControlCheckOnFailure,
    });

    const combined = combineDualStackVerdicts(
      {
        ipFamily: 4,
        candidateStatus: v4Eval.candidateStatus,
        gfwBlockScope: v4Eval.gfwBlockScope,
        remediationHint: v4Eval.remediationHint,
        validTcpCount: v4Eval.agg.validTcpCount,
        cnGroupCount: v4Eval.agg.cnGroupCount,
        overseasFailedWhileMainlandOk: v4Eval.overseasFailedWhileMainlandOk,
        indeterminateReason: v4Eval.indeterminateReason,
      },
      {
        ipFamily: 6,
        candidateStatus: v6Eval.candidateStatus,
        gfwBlockScope: v6Eval.gfwBlockScope,
        remediationHint: v6Eval.remediationHint,
        validTcpCount: v6Eval.agg.validTcpCount,
        cnGroupCount: v6Eval.agg.cnGroupCount,
        overseasFailedWhileMainlandOk: v6Eval.overseasFailedWhileMainlandOk,
        indeterminateReason: v6Eval.indeterminateReason,
      },
    );

    candidateStatus = combined.candidateStatus;
    candidateGfwBlockScope = combined.gfwBlockScope;
    candidateRemediationHint = combined.remediationHint;
    dualStackAnomaly = combined.anomaly;
    dualStackNotes = combined.notes;
    ipv4OkOverride = v4Eval.candidateStatus === 'healthy';
    ipv6OkOverride = v6Eval.candidateStatus === 'healthy';

    // When one IP family is indeterminate and the other is authoritative, report the authoritative side's failed/verified groups
    if (
      v4Eval.candidateStatus !== 'check_error_indeterminate' &&
      v6Eval.candidateStatus === 'check_error_indeterminate'
    ) {
      summaryFailedGroups = v4Eval.agg.failedGroups;
      summaryFailedCnIspGroups = v4Eval.agg.failedCnIspGroups;
      summaryVerifiedFailedCnIspGroups = v4Eval.agg.verifiedFailedCnIspGroups;
      summaryUnverifiedFailedCnIspGroups = v4Eval.agg.unverifiedFailedCnIspGroups;
    } else if (
      v6Eval.candidateStatus !== 'check_error_indeterminate' &&
      v4Eval.candidateStatus === 'check_error_indeterminate'
    ) {
      summaryFailedGroups = v6Eval.agg.failedGroups;
      summaryFailedCnIspGroups = v6Eval.agg.failedCnIspGroups;
      summaryVerifiedFailedCnIspGroups = v6Eval.agg.verifiedFailedCnIspGroups;
      summaryUnverifiedFailedCnIspGroups = v6Eval.agg.unverifiedFailedCnIspGroups;
    }

    if (candidateStatus === 'check_error_indeterminate') {
      if (
        v4Eval.indeterminateReason === 'unverified_cn_control' ||
        v6Eval.indeterminateReason === 'unverified_cn_control'
      ) {
        indeterminateReason = 'unverified_cn_control';
      } else if (
        v4Eval.indeterminateReason === 'missing_mainland_probes' ||
        v6Eval.indeterminateReason === 'missing_mainland_probes'
      ) {
        indeterminateReason = 'missing_mainland_probes';
      } else {
        indeterminateReason = 'insufficient_probes';
      }
    }

    if (candidateStatus === 'healthy') {
      const v4Valid = v4Eval.candidateStatus !== 'check_error_indeterminate';
      const v6Valid = v6Eval.candidateStatus !== 'check_error_indeterminate';
      overseasFailedWhileMainlandOk =
        (v4Valid && v4Eval.overseasFailedWhileMainlandOk) ||
        (v6Valid && v6Eval.overseasFailedWhileMainlandOk);
    }

    if (candidateStatus === 'gfw_blocked') {
      singleCnIspWarning =
        (v4Eval.candidateStatus === 'gfw_blocked' && v4Eval.singleCnIspWarning) ||
        (v6Eval.candidateStatus === 'gfw_blocked' && v6Eval.singleCnIspWarning);
    }
  } else {
    const singleFamily: 4 | 6 | null = activeFamilies.has(6)
      ? 6
      : activeFamilies.has(4)
        ? 4
        : null;
    const matchesSingleFamily = (obs: VerdictObservationInput): boolean => {
      if (singleFamily === null) {
        return true;
      }
      const obsFamily = extractObsIpFamily(obs);
      return obsFamily === null || obsFamily === singleFamily;
    };
    const singleEval = evaluateSingleFamily({
      ipFamily: singleFamily,
      probeCapability: input.probeCapability,
      validTcpObs: validTcpObservations,
      validIcmpObs: validIcmpObservations.filter(matchesSingleFamily),
      validAuxObs: validAuxObservations.filter(matchesSingleFamily),
      controlHealthByGroup: input.controlHealthByGroup,
      thresholds,
      hasConfiguredMainlandProbes,
      enableControlCheckOnFailure,
    });

    candidateStatus = singleEval.candidateStatus;
    candidateGfwBlockScope = singleEval.gfwBlockScope;
    candidateRemediationHint = singleEval.remediationHint;
    indeterminateReason = singleEval.indeterminateReason;
    overseasFailedWhileMainlandOk = singleEval.overseasFailedWhileMainlandOk;
    singleCnIspWarning = singleEval.singleCnIspWarning;
    if (singleFamily === 4) {
      ipv4OkOverride = singleEval.candidateStatus === 'healthy';
    } else if (singleFamily === 6) {
      ipv6OkOverride = singleEval.candidateStatus === 'healthy';
    }
  }

  const dualStack: DualStackEvidence = {
    ipv4: computeDualStackSideStats(
      ipv4TcpObs,
      thresholds.groupMinSuccessRatePct,
      ipv4OkOverride,
    ),
    ipv6: computeDualStackSideStats(
      ipv6TcpObs,
      thresholds.groupMinSuccessRatePct,
      ipv6OkOverride,
    ),
    anomaly: dualStackAnomaly,
  };

  const validTcpCount = overallAgg.validTcpCount;
  const successTcpCount = overallAgg.successTcpCount;
  const totalTcpSuccessRatePct =
    validTcpCount > 0 ? round2((successTcpCount * 100) / validTcpCount) : null;
  const cnTcpSuccessRatePct =
    overallAgg.cnTcpTotal > 0
      ? round2((overallAgg.cnTcpSuccess * 100) / overallAgg.cnTcpTotal)
      : null;
  const overseasTcpSuccessRatePct = overallAgg.groups.overseas
    ? overallAgg.groups.overseas.successRatePct
    : null;
  const avgRttMs = overallRtt.avgRttMs;
  const hasValidOverseasTcp = overallAgg.hasValidOverseasTcp;
  const singleRegionNoOverseas =
    candidateStatus === 'endpoint_unreachable' && !hasValidOverseasTcp;

  const diagnosticWarnings: DiagnosticWarning[] = [];
  const tcpHealthy = candidateStatus === 'healthy';
  if (dns.failed > 0) {
    diagnosticWarnings.push(
      buildDiagnosticWarning(
        'dns',
        dns,
        PROBE_GROUP_ORDER.filter((g) => dnsFailedGroupSet.has(g)),
        tcpHealthy,
      ),
    );
  }
  if (tlsSni.failed > 0) {
    diagnosticWarnings.push(
      buildDiagnosticWarning(
        'tls_sni',
        tlsSni,
        PROBE_GROUP_ORDER.filter((g) => tlsFailedGroupSet.has(g)),
        tcpHealthy,
      ),
    );
  }

  const hysteresis = applyHysteresis(
    candidateStatus,
    candidateGfwBlockScope,
    candidateRemediationHint,
    input.prevState,
    thresholds,
  );

  // Ensure CN ISP groups listed in verified/unverified stay ordered cleanly
  const evidenceSummary: VerdictEvidenceSummary = {
    ruleVersion: RULE_VERSION,
    probeCapability: input.probeCapability,
    totalObservations: primaryObservations.length,
    validTcpCount,
    successTcpCount,
    totalTcpSuccessRatePct,
    cnTcpSuccessRatePct,
    overseasTcpSuccessRatePct,
    avgRttMs,
    probeErrorObservationCount,
    discardedControlGroups,
    groups: overallAgg.groups,
    failedGroups: summaryFailedGroups,
    failedCnIspGroups: CN_ISP_GROUPS.filter((g) => summaryFailedCnIspGroups.includes(g)),
    verifiedFailedCnIspGroups: CN_ISP_GROUPS.filter((g) =>
      summaryVerifiedFailedCnIspGroups.includes(g),
    ),
    unverifiedFailedCnIspGroups: CN_ISP_GROUPS.filter((g) =>
      summaryUnverifiedFailedCnIspGroups.includes(g),
    ),
    hasValidOverseasTcp,
    singleRegionNoOverseas,
    dualStack,
    hasUnknownConnectedIp: unknownConnectedIpCount > 0,
    unknownConnectedIpCount,
    diagnostics: {
      icmpPing,
      dns,
      tlsSni,
    },
    diagnosticWarnings,
    thresholds,
  };

  const explanationText = buildVerdictExplanation({
    candidateStatus,
    confirmedStatus: hysteresis.confirmedStatus,
    consecutiveAbnormalRounds: hysteresis.consecutiveAbnormalRounds,
    consecutiveHealthyRounds: hysteresis.consecutiveHealthyRounds,
    evidenceSummary,
    candidateGfwBlockScope,
    candidateRemediationHint,
    indeterminateReason,
    overseasFailedWhileMainlandOk,
    singleCnIspWarning,
    dualStackNotes,
  });

  return {
    ruleVersion: RULE_VERSION,
    candidateStatus,
    confirmedStatus: hysteresis.confirmedStatus,
    candidateGfwBlockScope,
    candidateRemediationHint,
    gfwBlockScope: hysteresis.gfwBlockScope,
    remediationHint: hysteresis.remediationHint,
    blockScopeEscalated: hysteresis.blockScopeEscalated,
    blockScopeEscalationKind: hysteresis.blockScopeEscalationKind,
    consecutiveAbnormalRounds: hysteresis.consecutiveAbnormalRounds,
    consecutiveHealthyRounds: hysteresis.consecutiveHealthyRounds,
    statusChanged: hysteresis.statusChanged,
    nextState: hysteresis.nextState,
    explanationText,
    evidenceSummary,
  };
}

