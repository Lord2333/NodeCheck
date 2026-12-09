import {
  ThresholdsSchema,
  type NodeStatus,
  type ProbeCapability,
  type ProbeGroup,
  type Thresholds,
  type VerdictObservation,
} from '@nodecheck/shared';
import {
  NODE_STATUS_SEVERITY,
  PROBE_GROUP_LABELS,
  RULE_VERSION,
  buildVerdictExplanation,
  getNodeStatusSeverity,
  isAbnormalNodeStatus,
  type DiagnosticWarning,
  type DiscardedControlGroup,
  type DualStackAnomaly,
  type DualStackEvidence,
  type DualStackSideStats,
  type GroupEvidence,
  type NonTcpCheckStats,
  type VerdictEvidenceSummary,
} from './rollup';

export {
  NODE_STATUS_SEVERITY,
  RULE_VERSION,
  getNodeStatusSeverity,
  isAbnormalNodeStatus,
  type DiagnosticWarning,
  type DiscardedControlGroup,
  type DualStackAnomaly,
  type DualStackEvidence,
  type DualStackSideStats,
  type GroupEvidence,
  type NonTcpCheckStats,
  type VerdictEvidenceSummary,
};

export type VerdictObservationInput = Omit<VerdictObservation, 'probeCode'> & {
  probeCode?: string;
};

export type ControlHealthMap = Readonly<Record<string, boolean | undefined>>;

export interface NodePlanHysteresisState {
  status: NodeStatus;
  rawCandidateStatus: NodeStatus | null;
  consecutiveAbnormalRounds: number;
  consecutiveHealthyRounds: number;
}

export interface VerdictInput {
  probeCapability: ProbeCapability;
  observations: readonly VerdictObservationInput[];
  controlHealthByGroup: ControlHealthMap;
  prevState: NodePlanHysteresisState | null;
  thresholds?: Partial<Thresholds>;
}

export interface VerdictOutput {
  ruleVersion: typeof RULE_VERSION;
  candidateStatus: NodeStatus;
  confirmedStatus: NodeStatus;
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

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function getControlHealth(
  controlHealthByGroup: ControlHealthMap,
  providerAccountId: string,
  probeGroup: ProbeGroup,
): boolean | undefined {
  const key = `${providerAccountId}:${probeGroup}`;
  return Object.prototype.hasOwnProperty.call(controlHealthByGroup, key)
    ? controlHealthByGroup[key]
    : undefined;
}

function isCnIspGroup(group: ProbeGroup): boolean {
  return group === 'cn_ct' || group === 'cn_cu' || group === 'cn_cm';
}

function computeDualStackSideStats(
  obs: readonly VerdictObservationInput[],
  groupMinSuccessRatePct: number,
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
    ok: success > 0 && success * 100 >= groupMinSuccessRatePct * total,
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

interface HysteresisResult {
  confirmedStatus: NodeStatus;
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
  prevState: NodePlanHysteresisState | null,
  thresholds: Thresholds,
): HysteresisResult {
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
    confirmedStatus = prevState ? prevState.status : 'check_error_indeterminate';
    consecutiveAbnormalRounds = prevAbnormal;
    consecutiveHealthyRounds = prevHealthy;
  } else if (isAbnormalNodeStatus(candidateStatus)) {
    consecutiveAbnormalRounds = prevAbnormal + 1;
    consecutiveHealthyRounds = 0;

    if (prevState !== null && isAbnormalNodeStatus(prevState.status)) {
      if (NODE_STATUS_SEVERITY[candidateStatus] > NODE_STATUS_SEVERITY[prevState.status]) {
        confirmedStatus = candidateStatus;
      } else if (consecutiveAbnormalRounds >= thresholds.failConfirmRounds) {
        confirmedStatus = candidateStatus;
      } else {
        confirmedStatus = prevState.status;
      }
    } else if (consecutiveAbnormalRounds >= thresholds.failConfirmRounds) {
      confirmedStatus = candidateStatus;
    } else {
      confirmedStatus = prevState ? prevState.status : 'healthy';
    }
  } else {
    // candidateStatus === 'healthy'
    consecutiveHealthyRounds = prevHealthy + 1;
    consecutiveAbnormalRounds = 0;

    if (prevState !== null && isAbnormalNodeStatus(prevState.status)) {
      confirmedStatus =
        consecutiveHealthyRounds >= thresholds.recoverConfirmRounds ? 'healthy' : prevState.status;
    } else {
      confirmedStatus = 'healthy';
    }
  }

  const statusChanged =
    prevState !== null
      ? confirmedStatus !== prevState.status
      : isAbnormalNodeStatus(confirmedStatus);

  const nextState: NodePlanHysteresisState = {
    status: confirmedStatus,
    rawCandidateStatus: candidateStatus,
    consecutiveAbnormalRounds,
    consecutiveHealthyRounds,
  };

  return {
    confirmedStatus,
    consecutiveAbnormalRounds,
    consecutiveHealthyRounds,
    statusChanged,
    nextState,
  };
}

/**
 * Pure deterministic v1.0 6-state verdict engine (Spec Section 7.1–7.3, PF-4 & PF-5).
 */
export function evaluateNodeVerdict(input: VerdictInput): VerdictOutput {
  const thresholds = ThresholdsSchema.parse(input.thresholds ?? {});

  const discardedMap = new Map<string, DiscardedControlGroup>();
  let probeErrorObservationCount = 0;
  const validTcpObservations: VerdictObservationInput[] = [];
  const validDiagnosticObservations: VerdictObservationInput[] = [];

  for (const obs of input.observations) {
    const controlHealth = getControlHealth(
      input.controlHealthByGroup,
      obs.providerAccountId,
      obs.probeGroup,
    );

    if (controlHealth === false) {
      probeErrorObservationCount++;
      const key = `${obs.providerAccountId}:${obs.probeGroup}`;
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

  const discardedControlGroups = [...discardedMap.values()].sort((a, b) =>
    a.key < b.key ? -1 : a.key > b.key ? 1 : 0,
  );

  // Count unknown connected IP across all valid observations (TCP + non-TCP)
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

  for (const obs of validDiagnosticObservations) {
    if (obs.checkType === 'icmp_ping') {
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

  // Group valid TCP observations by ProbeGroup
  const tcpByGroup = new Map<ProbeGroup, VerdictObservationInput[]>();
  let successTcpCount = 0;
  let cnTcpTotal = 0;
  let cnTcpSuccess = 0;
  let rttSum = 0;
  let rttCount = 0;
  const ipv4TcpObs: VerdictObservationInput[] = [];
  const ipv6TcpObs: VerdictObservationInput[] = [];

  for (const obs of validTcpObservations) {
    let bucket = tcpByGroup.get(obs.probeGroup);
    if (!bucket) {
      bucket = [];
      tcpByGroup.set(obs.probeGroup, bucket);
    }
    bucket.push(obs);

    if (obs.success) {
      successTcpCount++;
      if (typeof obs.rttAvgMs === 'number' && Number.isFinite(obs.rttAvgMs)) {
        rttSum += obs.rttAvgMs;
        rttCount++;
      }
    }

    if (isCnIspGroup(obs.probeGroup)) {
      cnTcpTotal++;
      if (obs.success) {
        cnTcpSuccess++;
      }
    }

    if (obs.ipVersion === 4) {
      ipv4TcpObs.push(obs);
    } else if (obs.ipVersion === 6) {
      ipv6TcpObs.push(obs);
    }
  }

  const groups: Partial<Record<ProbeGroup, GroupEvidence>> = {};
  const failedGroups: ProbeGroup[] = [];
  const failedCnIspGroups: ProbeGroup[] = [];
  const verifiedFailedCnIspGroups: ProbeGroup[] = [];
  const unverifiedFailedCnIspGroups: ProbeGroup[] = [];

  for (const group of PROBE_GROUP_ORDER) {
    const bucket = tcpByGroup.get(group);
    if (!bucket || bucket.length === 0) {
      continue;
    }

    let success = 0;
    const failedProviderSet = new Set<string>();
    for (const obs of bucket) {
      if (obs.success) {
        success++;
      } else {
        failedProviderSet.add(obs.providerAccountId);
      }
    }

    const total = bucket.length;
    const failed = total - success;
    const successRatePct = round2((success * 100) / total);
    const state =
      success * 100 >= thresholds.groupMinSuccessRatePct * total ? 'group_ok' : 'group_failed';
    const failedProviderAccountIds = [...failedProviderSet].sort((a, b) =>
      a < b ? -1 : a > b ? 1 : 0,
    );
    const controlConfirmedHealthy =
      failedProviderAccountIds.length === 0
        ? null
        : failedProviderAccountIds.every(
            (providerId) => getControlHealth(input.controlHealthByGroup, providerId, group) === true,
          );

    groups[group] = {
      total,
      success,
      failed,
      successRatePct,
      state,
      failedProviderAccountIds,
      controlConfirmedHealthy,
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

  // Dual-stack split statistics
  const ipv4Stats = computeDualStackSideStats(ipv4TcpObs, thresholds.groupMinSuccessRatePct);
  const ipv6Stats = computeDualStackSideStats(ipv6TcpObs, thresholds.groupMinSuccessRatePct);
  let dualStackAnomaly: DualStackAnomaly | null = null;
  if (ipv4Stats !== null && ipv6Stats !== null) {
    if (!ipv4Stats.ok && ipv6Stats.ok) {
      dualStackAnomaly = 'ipv4_failed_ipv6_ok';
    } else if (ipv4Stats.ok && !ipv6Stats.ok) {
      dualStackAnomaly = 'ipv6_failed_ipv4_ok';
    }
  }
  const dualStack: DualStackEvidence = {
    ipv4: ipv4Stats,
    ipv6: ipv6Stats,
    anomaly: dualStackAnomaly,
  };

  const validTcpCount = validTcpObservations.length;
  const totalTcpSuccessRatePct =
    validTcpCount > 0 ? round2((successTcpCount * 100) / validTcpCount) : null;
  const cnTcpSuccessRatePct = cnTcpTotal > 0 ? round2((cnTcpSuccess * 100) / cnTcpTotal) : null;
  const overseasTcpSuccessRatePct = groups.overseas ? groups.overseas.successRatePct : null;
  const avgRttMs = rttCount > 0 ? round2(rttSum / rttCount) : null;
  const hasValidOverseasTcp = (groups.overseas?.total ?? 0) > 0;

  // Deterministic S0 -> S1 -> S3 (PF-5 before S2) -> S2 -> S4 -> S5 candidate evaluation
  let candidateStatus: NodeStatus;
  if (input.probeCapability === 'udp_unsupported') {
    candidateStatus = 'unsupported_protocol';
  } else if (validTcpCount < thresholds.minValidProbes) {
    candidateStatus = 'check_error_indeterminate';
  } else if (
    groups.overseas?.state === 'group_ok' &&
    verifiedFailedCnIspGroups.length >= thresholds.crossBorderMinFailedCnIsps
  ) {
    candidateStatus = 'suspected_cross_border_restricted';
  } else if (successTcpCount * 100 <= thresholds.tcpUnreachableMaxSuccessRatePct * validTcpCount) {
    candidateStatus = 'endpoint_unreachable';
  } else if (
    failedGroups.length > 0 ||
    successTcpCount * 100 < thresholds.tcpMinSuccessRatePct * validTcpCount ||
    dualStackAnomaly !== null
  ) {
    candidateStatus = 'partial_degraded';
  } else {
    candidateStatus = 'healthy';
  }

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

  const hysteresis = applyHysteresis(candidateStatus, input.prevState, thresholds);

  const evidenceSummary: VerdictEvidenceSummary = {
    ruleVersion: RULE_VERSION,
    probeCapability: input.probeCapability,
    totalObservations: input.observations.length,
    validTcpCount,
    successTcpCount,
    totalTcpSuccessRatePct,
    cnTcpSuccessRatePct,
    overseasTcpSuccessRatePct,
    avgRttMs,
    probeErrorObservationCount,
    discardedControlGroups,
    groups,
    failedGroups,
    failedCnIspGroups,
    verifiedFailedCnIspGroups,
    unverifiedFailedCnIspGroups,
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
  });

  return {
    ruleVersion: RULE_VERSION,
    candidateStatus,
    confirmedStatus: hysteresis.confirmedStatus,
    consecutiveAbnormalRounds: hysteresis.consecutiveAbnormalRounds,
    consecutiveHealthyRounds: hysteresis.consecutiveHealthyRounds,
    statusChanged: hysteresis.statusChanged,
    nextState: hysteresis.nextState,
    explanationText,
    evidenceSummary,
  };
}
