import { describe, it, expect } from 'vitest';
import type { Thresholds, VerdictObservation } from '@nodecheck/shared';
import {
  combineDualStackVerdicts,
  evaluateNodeVerdict,
  type NodePlanHysteresisState,
  type VerdictObservationInput,
} from '../src/engine/verdict';
import {
  GFW_BLOCK_SCOPE_LABELS,
  GFW_BLOCK_SCOPE_SEVERITY,
  NODE_STATUS_SEVERITY,
  RULE_VERSION,
  getGfwBlockScopeSeverity,
  normalizeEvidenceSummary,
  rollupNodeCurrentState,
  type NodePlanStateRow,
} from '../src/engine/rollup';

describe('evaluateNodeVerdict core 6-state & hysteresis', () => {
  const baseThresholds: Thresholds = {
    failConfirmRounds: 2,
    recoverConfirmRounds: 2,
    minValidProbes: 2,
    tcpMinSuccessRatePct: 80,
    tcpUnreachableMaxSuccessRatePct: 20,
    groupMinSuccessRatePct: 50,
    crossBorderMinFailedCnIsps: 2,
    mainlandFirstAvailability: true,
    cnBlockedMaxSuccessRatePct: 20,
    enableGfwBlockScopeDiagnosis: true,
    dualStackPolicy: 'inherit',
    requireControlForGfwBlocked: true,
  };

  it('outputs gfw_blocked after 2 consecutive rounds when overseas ok, >=2 CN ISPs fail, and domestic controls ok', () => {
    const obs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 30,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_cu',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'icmp_ping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
    ];
    const controls = { 'bt:cn_ct': true, 'bt:cn_cu': true, 'gp:overseas': true };

    const r1 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: obs,
      controlHealthByGroup: controls,
      prevState: null,
      thresholds: baseThresholds,
    });
    expect(r1.ruleVersion).toBe('v2.0');
    expect(r1.candidateStatus).toBe('gfw_blocked');
    expect(r1.confirmedStatus).toBe('healthy'); // round 1/2 observing
    expect(r1.consecutiveAbnormalRounds).toBe(1);
    expect(r1.consecutiveHealthyRounds).toBe(0);
    expect(r1.statusChanged).toBe(false);
    expect(r1.nextState).toEqual({
      status: 'healthy',
      rawCandidateStatus: 'gfw_blocked',
      consecutiveAbnormalRounds: 1,
      consecutiveHealthyRounds: 0,
      gfwBlockScope: 'none',
      remediationHint: null,
    });

    const r2 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: obs,
      controlHealthByGroup: controls,
      prevState: r1.nextState,
      thresholds: baseThresholds,
    });
    expect(r2.confirmedStatus).toBe('gfw_blocked');
    expect(r2.consecutiveAbnormalRounds).toBe(2);
    expect(r2.statusChanged).toBe(true);
    expect(r2.explanationText).toContain('对照目标正常');
    expect(r2.nextState).toEqual({
      status: 'gfw_blocked',
      rawCandidateStatus: 'gfw_blocked',
      consecutiveAbnormalRounds: 2,
      consecutiveHealthyRounds: 0,
      gfwBlockScope: 'none',
      remediationHint: null,
    });
  });

  it('discards only the failed control group (cn_cm), preserves streak on check_error_indeterminate, and isolates overlapping plans via rollup', () => {
    const obs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 25,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_cm',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
    ];
    // cn_cm domestic control failed -> only 1 valid probe left (< minValidProbes=2) -> check_error_indeterminate
    const prev: NodePlanHysteresisState = {
      status: 'healthy',
      rawCandidateStatus: 'endpoint_unreachable',
      consecutiveAbnormalRounds: 1,
      consecutiveHealthyRounds: 0,
    };
    const r = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: obs,
      controlHealthByGroup: { 'bt:cn_cm': false, 'gp:overseas': true },
      prevState: prev,
      thresholds: baseThresholds,
    });
    expect(r.candidateStatus).toBe('check_error_indeterminate');
    expect(r.confirmedStatus).toBe('healthy');
    expect(r.consecutiveAbnormalRounds).toBe(1); // preserved, not reset
    expect(r.consecutiveHealthyRounds).toBe(0);
    expect(r.statusChanged).toBe(false);
    expect(r.evidenceSummary.validTcpCount).toBe(1);
    expect(r.evidenceSummary.discardedControlGroups).toEqual([
      {
        key: 'bt:cn_cm',
        providerAccountId: 'bt',
        probeGroup: 'cn_cm',
        discardedObservations: 1,
      },
    ]);

    const rolled = rollupNodeCurrentState([
      { planId: 'p_overseas', status: 'healthy', lastCheckedAt: 200 },
      {
        planId: 'p_cross_border',
        status: 'gfw_blocked',
        lastCheckedAt: 100,
      },
    ]);
    expect(rolled.status).toBe('gfw_blocked');
    expect(rolled.sourcePlanId).toBe('p_cross_border');
  });

  it('discards only the failed control group while keeping other healthy groups intact', () => {
    const obs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 20,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: true,
        rttAvgMs: 40,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_cm',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'dns',
        probeGroup: 'cn_cm',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
      },
    ];
    const r = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: obs,
      controlHealthByGroup: { 'bt:cn_cm': false, 'bt:cn_ct': true, 'gp:overseas': true },
      prevState: null,
      thresholds: baseThresholds,
    });
    expect(r.candidateStatus).toBe('healthy');
    expect(r.confirmedStatus).toBe('healthy');
    expect(r.evidenceSummary.validTcpCount).toBe(2);
    expect(r.evidenceSummary.totalTcpSuccessRatePct).toBe(100);
    expect(r.evidenceSummary.diagnosticWarnings).toHaveLength(0);
    expect(r.evidenceSummary.discardedControlGroups).toEqual([
      {
        key: 'bt:cn_cm',
        providerAccountId: 'bt',
        probeGroup: 'cn_cm',
        discardedObservations: 2,
      },
    ]);
  });

  it('returns unsupported_protocol for UDP nodes immediately and appends single-region disclaimer when no overseas probes exist', () => {
    const udp = evaluateNodeVerdict({
      probeCapability: 'udp_unsupported',
      observations: [],
      controlHealthByGroup: {},
      prevState: null,
      thresholds: baseThresholds,
    });
    expect(udp.candidateStatus).toBe('unsupported_protocol');
    expect(udp.confirmedStatus).toBe('unsupported_protocol');
    expect(udp.consecutiveAbnormalRounds).toBe(0);
    expect(udp.consecutiveHealthyRounds).toBe(0);
    expect(udp.statusChanged).toBe(false);

    const cnOnly = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'target_unreachable',
          ipVersion: 4,
        },
        {
          checkType: 'tcping',
          probeGroup: 'cn_cu',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'target_unreachable',
          ipVersion: 4,
        },
      ],
      controlHealthByGroup: { 'bt:cn_ct': true, 'bt:cn_cu': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(cnOnly.confirmedStatus).toBe('endpoint_unreachable');
    expect(cnOnly.statusChanged).toBe(true);
    expect(cnOnly.evidenceSummary.singleRegionNoOverseas).toBe(true);
    expect(cnOnly.explanationText).toContain(
      '本计划未配置海外对照探针，无法区分机器故障与被墙',
    );
  });

  it('does not append single-region disclaimer when valid overseas TCP probes also failed', () => {
    const r = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        {
          checkType: 'tcping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: false,
          errorClass: 'target_unreachable',
          ipVersion: 4,
        },
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'target_unreachable',
          ipVersion: 4,
        },
        {
          checkType: 'tcping',
          probeGroup: 'cn_cu',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'target_unreachable',
          ipVersion: 4,
        },
      ],
      controlHealthByGroup: { 'gp:overseas': true, 'bt:cn_ct': true, 'bt:cn_cu': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(r.confirmedStatus).toBe('endpoint_unreachable');
    expect(r.evidenceSummary.hasValidOverseasTcp).toBe(true);
    expect(r.evidenceSummary.singleRegionNoOverseas).toBe(false);
    expect(r.explanationText).not.toContain('未配置海外对照探针');
  });

  it('PF-5: evaluates S3 before S2 when 1 overseas probe succeeds and 4 CN probes fail (20% total <= 20%)', () => {
    const obs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 22,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_cu',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_cu',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
    ];
    const r = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: obs,
      controlHealthByGroup: { 'bt:cn_ct': true, 'bt:cn_cu': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(r.evidenceSummary.totalTcpSuccessRatePct).toBe(20);
    expect(r.candidateStatus).toBe('gfw_blocked');
    expect(r.confirmedStatus).toBe('gfw_blocked');
    expect(r.explanationText).toContain('对照目标正常');
  });

  it('guards S2 when domestic control is missing or unverified, and handles multi-provider CN ISP controls cleanly', () => {
    const baseCrossBorderObs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 25,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_cu',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
    ];

    // Missing domestic controls -> v2.0 S2 guard returns check_error_indeterminate (never falls into S3)
    const missingControls = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: baseCrossBorderObs,
      controlHealthByGroup: { 'gp:overseas': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(missingControls.candidateStatus).toBe('check_error_indeterminate');
    expect(missingControls.evidenceSummary.verifiedFailedCnIspGroups).toEqual([]);
    expect(missingControls.evidenceSummary.unverifiedFailedCnIspGroups).toEqual(['cn_ct', 'cn_cu']);

    // One CN ISP control false -> bt:cn_cu discarded, 1 verified failed CN ISP remains (requiredCnFailed = Math.min(1, 2) = 1) -> gfw_blocked with N_cn=1 note
    const oneFalseControl = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: baseCrossBorderObs,
      controlHealthByGroup: { 'bt:cn_ct': true, 'bt:cn_cu': false, 'gp:overseas': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(oneFalseControl.candidateStatus).toBe('gfw_blocked');
    expect(oneFalseControl.evidenceSummary.verifiedFailedCnIspGroups).toEqual(['cn_ct']);
    expect(oneFalseControl.explanationText).toContain('仅测得 1 个大陆运营商');

    // Multi-provider: bt fails in cn_ct with control=true, sh also fails in cn_ct with missing control -> unverified -> S2 guard check_error_indeterminate
    const multiProviderUnverified = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseCrossBorderObs,
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'sh',
          success: false,
          errorClass: 'target_unreachable',
          ipVersion: 4,
        },
      ],
      controlHealthByGroup: { 'bt:cn_ct': true, 'bt:cn_cu': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(multiProviderUnverified.candidateStatus).toBe('check_error_indeterminate');
    expect(multiProviderUnverified.evidenceSummary.verifiedFailedCnIspGroups).toEqual(['cn_cu']);

    // Multi-provider: bt fails in cn_ct (2 probes, control=true), sh succeeds in cn_ct (1 probe, no control run), bt fails in cn_cu (2 probes, control=true) -> CN 1/5 = 20% <= 20% and failing provider bt IS control-verified -> gfw_blocked!
    const multiProviderFailingVerified = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseCrossBorderObs,
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'target_unreachable',
          ipVersion: 4,
        },
        {
          checkType: 'tcping',
          probeGroup: 'cn_cu',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'target_unreachable',
          ipVersion: 4,
        },
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'sh',
          success: true,
          rttAvgMs: 45,
          errorClass: 'none',
          ipVersion: 4,
        },
      ],
      controlHealthByGroup: { 'bt:cn_ct': true, 'bt:cn_cu': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(multiProviderFailingVerified.candidateStatus).toBe('gfw_blocked');
    expect(multiProviderFailingVerified.evidenceSummary.verifiedFailedCnIspGroups).toEqual([
      'cn_ct',
      'cn_cu',
    ]);
  });

  it('classifies dual-stack single-side failures as partial_degraded with explicit IPv4/IPv6 Chinese labels', () => {
    // IPv4 failed (0/2, >= minValidProbes=2) while IPv6 succeeded (4/4) -> partial_degraded due to dual-stack split!
    const ipv4FailObs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 20,
        errorClass: 'none',
        ipVersion: 6,
      },
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 22,
        errorClass: 'none',
        ipVersion: 6,
      },
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 24,
        errorClass: 'none',
        ipVersion: 6,
      },
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 26,
        errorClass: 'none',
        ipVersion: 6,
      },
    ];
    const r4Fail = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: ipv4FailObs,
      controlHealthByGroup: {},
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(r4Fail.candidateStatus).toBe('partial_degraded');
    expect(r4Fail.confirmedStatus).toBe('partial_degraded');
    expect(r4Fail.evidenceSummary.dualStack.anomaly).toBe('ipv4_failed_ipv6_ok');
    expect(r4Fail.explanationText).toContain('IPv4 失败 / IPv6 正常');

    // IPv6 failed (0/2) while IPv4 succeeded (2/2)
    const ipv6FailObs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 18,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 20,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'timeout',
        ipVersion: 6,
      },
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'timeout',
        ipVersion: 6,
      },
    ];
    const r6Fail = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: ipv6FailObs,
      controlHealthByGroup: {},
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(r6Fail.candidateStatus).toBe('partial_degraded');
    expect(r6Fail.confirmedStatus).toBe('partial_degraded');
    expect(r6Fail.evidenceSummary.dualStack.anomaly).toBe('ipv6_failed_ipv4_ok');
    expect(r6Fail.explanationText).toContain('IPv6 失败 / IPv4 正常');
  });

  it('records ICMP, DNS, TLS SNI failures and connectedIpKnown=false without overriding TCP healthy', () => {
    const obs: VerdictObservation[] = [
      {
        probeCode: 'gp-hk-1',
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 15,
        errorClass: 'none',
        ipVersion: 4,
        connectedIpKnown: false,
      },
      {
        probeCode: 'bt-sh-ct',
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: true,
        rttAvgMs: 35,
        errorClass: 'none',
        ipVersion: 4,
        connectedIpKnown: true,
      },
      {
        probeCode: 'gp-hk-1',
        checkType: 'icmp_ping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        probeCode: 'gp-hk-1',
        checkType: 'dns',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'timeout',
      },
      {
        probeCode: 'sh-tokyo-1',
        checkType: 'tls_sni',
        probeGroup: 'overseas',
        providerAccountId: 'sh',
        success: false,
        errorClass: 'target_unreachable',
        errorDetail: 'certificate mismatch',
      },
    ];

    const r = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: obs,
      controlHealthByGroup: {},
      prevState: null,
      thresholds: baseThresholds,
    });
    expect(r.candidateStatus).toBe('healthy');
    expect(r.confirmedStatus).toBe('healthy');
    expect(r.evidenceSummary.avgRttMs).toBe(25);
    expect(r.evidenceSummary.cnTcpSuccessRatePct).toBe(100);
    expect(r.evidenceSummary.overseasTcpSuccessRatePct).toBe(100);
    expect(r.evidenceSummary.hasUnknownConnectedIp).toBe(true);
    expect(r.evidenceSummary.unknownConnectedIpCount).toBe(1);
    expect(r.evidenceSummary.diagnostics.icmpPing).toEqual({ total: 1, success: 0, failed: 1 });
    expect(r.evidenceSummary.diagnostics.dns).toEqual({ total: 1, success: 0, failed: 1 });
    expect(r.evidenceSummary.diagnostics.tlsSni).toEqual({ total: 1, success: 0, failed: 1 });
    expect(r.evidenceSummary.diagnosticWarnings.map((w) => w.checkType)).toEqual([
      'dns',
      'tls_sni',
    ]);
    expect(r.explanationText).toContain('DNS');
    expect(r.explanationText).toContain('TLS SNI');
    expect(r.explanationText).toContain('ICMP');
    expect(r.explanationText).toContain('未返回真实连接 IP');
  });

  it('excludes probe_error TCP observations from valid TCP count and yields check_error_indeterminate when prevState is null', () => {
    const r = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        {
          checkType: 'tcping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: true,
          errorClass: 'none',
          ipVersion: 4,
        },
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'probe_error',
          ipVersion: 4,
        },
      ],
      controlHealthByGroup: {},
      prevState: null,
      thresholds: baseThresholds,
    });
    expect(r.candidateStatus).toBe('check_error_indeterminate');
    expect(r.confirmedStatus).toBe('check_error_indeterminate');
    expect(r.statusChanged).toBe(false);
    expect(r.evidenceSummary.validTcpCount).toBe(1);
    expect(r.evidenceSummary.probeErrorObservationCount).toBe(1);
  });

  it('handles abnormal-to-abnormal immediate severity upgrade, recovery hysteresis, and indeterminate streak preservation during recovery', () => {
    const healthyObs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 20,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: true,
        rttAvgMs: 30,
        errorClass: 'none',
        ipVersion: 4,
      },
    ];
    const unreachableObs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
    ];
    const partialObs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 20,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_cu',
        providerAccountId: 'bt',
        success: true,
        rttAvgMs: 35,
        errorClass: 'none',
        ipVersion: 4,
      },
    ];

    // Confirmed partial_degraded -> immediate upgrade to endpoint_unreachable even with prevAbnormal=0 (after 1 healthy round)
    const afterOneHealthy = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: healthyObs,
      controlHealthByGroup: {},
      prevState: {
        status: 'partial_degraded',
        rawCandidateStatus: 'partial_degraded',
        consecutiveAbnormalRounds: 2,
        consecutiveHealthyRounds: 0,
      },
      thresholds: baseThresholds,
    });
    expect(afterOneHealthy.confirmedStatus).toBe('partial_degraded'); // recovery round 1/2
    expect(afterOneHealthy.consecutiveHealthyRounds).toBe(1);
    expect(afterOneHealthy.consecutiveAbnormalRounds).toBe(0);
    expect(afterOneHealthy.statusChanged).toBe(false);

    const upgraded = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: unreachableObs,
      controlHealthByGroup: {},
      prevState: afterOneHealthy.nextState,
      thresholds: baseThresholds,
    });
    expect(upgraded.candidateStatus).toBe('endpoint_unreachable');
    expect(upgraded.confirmedStatus).toBe('endpoint_unreachable'); // immediate upgrade despite abnormal=1 < 2
    expect(upgraded.statusChanged).toBe(true);
    expect(upgraded.consecutiveAbnormalRounds).toBe(1);
    expect(upgraded.consecutiveHealthyRounds).toBe(0);

    // Recovery round 1/2
    const rec1 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: healthyObs,
      controlHealthByGroup: {},
      prevState: upgraded.nextState,
      thresholds: baseThresholds,
    });
    expect(rec1.candidateStatus).toBe('healthy');
    expect(rec1.confirmedStatus).toBe('endpoint_unreachable');
    expect(rec1.consecutiveHealthyRounds).toBe(1);
    expect(rec1.statusChanged).toBe(false);

    // Indeterminate round during recovery -> preserves consecutiveHealthyRounds=1 and confirmedStatus
    const indet = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [],
      controlHealthByGroup: {},
      prevState: rec1.nextState,
      thresholds: baseThresholds,
    });
    expect(indet.candidateStatus).toBe('check_error_indeterminate');
    expect(indet.confirmedStatus).toBe('endpoint_unreachable');
    expect(indet.consecutiveHealthyRounds).toBe(1);
    expect(indet.consecutiveAbnormalRounds).toBe(0);
    expect(indet.statusChanged).toBe(false);

    // Single-round fluctuation to lower-severity partial_degraded after 1 healthy round retains endpoint_unreachable
    const lowerFluct = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: partialObs,
      controlHealthByGroup: {},
      prevState: rec1.nextState,
      thresholds: baseThresholds,
    });
    expect(lowerFluct.candidateStatus).toBe('partial_degraded');
    expect(lowerFluct.confirmedStatus).toBe('endpoint_unreachable');
    expect(lowerFluct.consecutiveAbnormalRounds).toBe(1);
    expect(lowerFluct.statusChanged).toBe(false);

    // Second consecutive partial_degraded round reaches failConfirmRounds=2 -> updates confirmedStatus
    const lowerConfirmed = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: partialObs,
      controlHealthByGroup: {},
      prevState: lowerFluct.nextState,
      thresholds: baseThresholds,
    });
    expect(lowerConfirmed.confirmedStatus).toBe('partial_degraded');
    expect(lowerConfirmed.consecutiveAbnormalRounds).toBe(2);
    expect(lowerConfirmed.statusChanged).toBe(true);

    // Recovery round 2/2 after indeterminate -> recovers to healthy
    const rec2 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: healthyObs,
      controlHealthByGroup: {},
      prevState: indet.nextState,
      thresholds: baseThresholds,
    });
    expect(rec2.candidateStatus).toBe('healthy');
    expect(rec2.confirmedStatus).toBe('healthy');
    expect(rec2.consecutiveHealthyRounds).toBe(2);
    expect(rec2.statusChanged).toBe(true);
  });

  it('classifies total TCP < tcpMinSuccessRatePct as partial_degraded even when every group is group_ok', () => {
    // 3/4 = 75% in overseas (>= 50% group_ok, but < 80% tcpMinSuccessRatePct)
    const obs: VerdictObservationInput[] = [
      { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
      { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
      { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
      { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'timeout', ipVersion: 4 },
    ];
    const r = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: obs,
      controlHealthByGroup: {},
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(r.candidateStatus).toBe('partial_degraded');
    expect(r.confirmedStatus).toBe('partial_degraded');
    expect(r.evidenceSummary.totalTcpSuccessRatePct).toBe(75);
    expect(r.evidenceSummary.failedGroups).toEqual([]);
  });

  it('appends single-region disclaimer when overseas probes were only ICMP or discarded by failed control', () => {
    const overseasControlFailed = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      ],
      controlHealthByGroup: { 'gp:overseas': false, 'bt:cn_ct': true, 'bt:cn_cu': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(overseasControlFailed.confirmedStatus).toBe('endpoint_unreachable');
    expect(overseasControlFailed.evidenceSummary.hasValidOverseasTcp).toBe(false);
    expect(overseasControlFailed.evidenceSummary.singleRegionNoOverseas).toBe(true);
    expect(overseasControlFailed.explanationText).toContain(
      '本计划未配置海外对照探针，无法区分机器故障与被墙',
    );

    const overseasIcmpOnly = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'icmp_ping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      ],
      controlHealthByGroup: { 'bt:cn_ct': true, 'bt:cn_cu': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(overseasIcmpOnly.confirmedStatus).toBe('endpoint_unreachable');
    expect(overseasIcmpOnly.evidenceSummary.hasValidOverseasTcp).toBe(false);
    expect(overseasIcmpOnly.explanationText).toContain(
      '本计划未配置海外对照探针，无法区分机器故障与被墙',
    );
  });

  it('honors exact boundary thresholds (80% healthy, 50% group_ok, minValidProbes=1) and does not treat other as CN ISP', () => {
    // 4/5 = 80% total in overseas -> exact boundary healthy
    const healthy80 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'timeout', ipVersion: 4 },
      ],
      controlHealthByGroup: {},
      prevState: null,
    });
    expect(healthy80.candidateStatus).toBe('healthy');
    expect(healthy80.evidenceSummary.totalTcpSuccessRatePct).toBe(80);
    expect(healthy80.evidenceSummary.hasUnknownConnectedIp).toBe(false);
    expect(healthy80.explanationText).not.toContain('未返回真实连接 IP');

    // minValidProbes=1 with 1 healthy probe -> healthy
    const singleProbe = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
      ],
      controlHealthByGroup: {},
      prevState: null,
      thresholds: { minValidProbes: 1 },
    });
    expect(singleProbe.candidateStatus).toBe('healthy');

    // 1 overseas OK + 1 cn_ct fail + 1 cn_cu ok + 1 other fail -> 'other' is NOT a CN ISP -> S4 partial_degraded, not S2 gfw_blocked
    const otherNotCn = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: true, rttAvgMs: 32, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'other', providerAccountId: 'sh', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      ],
      controlHealthByGroup: { 'bt:cn_ct': true, 'sh:other': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(otherNotCn.candidateStatus).toBe('partial_degraded');
    expect(otherNotCn.evidenceSummary.failedGroups).toEqual(['cn_ct', 'other']);
    expect(otherNotCn.evidenceSummary.failedCnIspGroups).toEqual(['cn_ct']);
  });

  it('handles udp_unsupported transitions, ignores discarded connectedIpKnown=false, escalates partial -> cross_border -> unreachable, and preserves input immutability', () => {
    const toUdp = evaluateNodeVerdict({
      probeCapability: 'udp_unsupported',
      observations: [],
      controlHealthByGroup: {},
      prevState: {
        status: 'healthy',
        rawCandidateStatus: 'healthy',
        consecutiveAbnormalRounds: 0,
        consecutiveHealthyRounds: 3,
      },
      thresholds: baseThresholds,
    });
    expect(toUdp.confirmedStatus).toBe('unsupported_protocol');
    expect(toUdp.statusChanged).toBe(true);
    expect(toUdp.consecutiveHealthyRounds).toBe(0);

    // Discarded observation with connectedIpKnown=false should not trigger unknown IP note
    const frozenObs: readonly VerdictObservationInput[] = Object.freeze([
      Object.freeze({
        checkType: 'tcping' as const,
        probeGroup: 'overseas' as const,
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 12,
        errorClass: 'none' as const,
        ipVersion: 4 as const,
        connectedIpKnown: true,
      }),
      Object.freeze({
        checkType: 'tcping' as const,
        probeGroup: 'cn_ct' as const,
        providerAccountId: 'bt',
        success: true,
        rttAvgMs: 28,
        errorClass: 'none' as const,
        ipVersion: 4 as const,
      }),
      Object.freeze({
        checkType: 'tcping' as const,
        probeGroup: 'cn_cm' as const,
        providerAccountId: 'bt',
        success: false,
        errorClass: 'target_unreachable' as const,
        ipVersion: 4 as const,
        connectedIpKnown: false,
      }),
    ]);
    const frozenControls = Object.freeze({ 'bt:cn_cm': false });
    const recoveredFromUdp = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: frozenObs,
      controlHealthByGroup: frozenControls,
      prevState: Object.freeze({ ...toUdp.nextState }),
      thresholds: Object.freeze({ ...baseThresholds }),
    });
    expect(recoveredFromUdp.confirmedStatus).toBe('healthy');
    expect(recoveredFromUdp.statusChanged).toBe(true);
    expect(recoveredFromUdp.evidenceSummary.hasUnknownConnectedIp).toBe(false);
    expect(recoveredFromUdp.explanationText).not.toContain('未返回真实连接 IP');
    // JSON round-trip check
    expect(JSON.parse(JSON.stringify(recoveredFromUdp.evidenceSummary))).toEqual(
      recoveredFromUdp.evidenceSummary,
    );

    // Escalation chain: partial_degraded -> gfw_blocked -> endpoint_unreachable
    const crossBorderUpgrade = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      ],
      controlHealthByGroup: { 'bt:cn_ct': true, 'bt:cn_cu': true },
      prevState: {
        status: 'partial_degraded',
        rawCandidateStatus: 'partial_degraded',
        consecutiveAbnormalRounds: 0,
        consecutiveHealthyRounds: 1,
      },
      thresholds: baseThresholds,
    });
    expect(crossBorderUpgrade.confirmedStatus).toBe('gfw_blocked');
    expect(crossBorderUpgrade.statusChanged).toBe(true);

    const unreachableUpgrade = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      ],
      controlHealthByGroup: { 'gp:overseas': true, 'bt:cn_ct': true },
      prevState: crossBorderUpgrade.nextState,
      thresholds: baseThresholds,
    });
    expect(unreachableUpgrade.confirmedStatus).toBe('endpoint_unreachable');
    expect(unreachableUpgrade.statusChanged).toBe(true);
  });
});

describe('rollupNodeCurrentState', () => {
  it('enforces exact Spec 7.3 severity ordering across all 6 states', () => {
    expect(NODE_STATUS_SEVERITY).toEqual({
      endpoint_unreachable: 5,
      gfw_blocked: 4,
      partial_degraded: 3,
      healthy: 2,
      check_error_indeterminate: 1,
      unsupported_protocol: 0,
    });

    const orderedDesc: NodePlanStateRow['status'][] = [
      'endpoint_unreachable',
      'gfw_blocked',
      'partial_degraded',
      'healthy',
      'check_error_indeterminate',
      'unsupported_protocol',
    ];

    for (let i = 0; i < orderedDesc.length - 1; i++) {
      const higher = orderedDesc[i]!;
      const lower = orderedDesc[i + 1]!;
      const rolled = rollupNodeCurrentState([
        { planId: 'plan_newer_lower', status: lower, lastCheckedAt: 9999 },
        { planId: 'plan_older_higher', status: higher, lastCheckedAt: 1000 },
      ]);
      expect(rolled.status).toBe(higher);
      expect(rolled.sourcePlanId).toBe('plan_older_higher');
    }
  });

  it('tie-breaks equal severity by latest lastCheckedAt and deterministically by planId', () => {
    const byTime = rollupNodeCurrentState([
      {
        planId: 'plan_a',
        status: 'partial_degraded',
        lastBatchId: 'b_old',
        lastCheckedAt: 100,
        explanationText: 'old',
      },
      {
        planId: 'plan_b',
        status: 'partial_degraded',
        lastBatchId: 'b_new',
        lastCheckedAt: 500,
        explanationText: 'new',
      },
      {
        planId: 'plan_c',
        status: 'partial_degraded',
        lastBatchId: 'b_null',
        lastCheckedAt: null,
      },
    ]);
    expect(byTime.sourcePlanId).toBe('plan_b');
    expect(byTime.lastBatchId).toBe('b_new');
    expect(byTime.lastCheckedAt).toBe(500);
    expect(byTime.explanationText).toBe('new');

    // Equal severity & equal timestamp -> permutation-invariant deterministic planId tie-break
    const row1: NodePlanStateRow = { planId: 'plan_alpha', status: 'healthy', lastCheckedAt: 300 };
    const row2: NodePlanStateRow = { planId: 'plan_beta', status: 'healthy', lastCheckedAt: 300 };
    const ab = rollupNodeCurrentState([row1, row2]);
    const ba = rollupNodeCurrentState([row2, row1]);
    expect(ab.sourcePlanId).toBe('plan_alpha');
    expect(ba.sourcePlanId).toBe('plan_alpha');
  });

  it('handles empty planStates safely', () => {
    const empty = rollupNodeCurrentState([]);
    expect(empty.status).toBe('check_error_indeterminate');
    expect(empty.sourcePlanId).toBeNull();
    expect(empty.lastBatchId).toBeNull();
    expect(empty.lastCheckedAt).toBeNull();
    expect(empty.explanationText).toBeTruthy();
  });

  it('tie-breaks equal status severity by gfwBlockScope severity (ip_blocked > port_blocked > indeterminate_icmp_disabled > none) before lastCheckedAt and planId', () => {
    const ipVsPort = rollupNodeCurrentState([
      {
        planId: 'plan_port_newer',
        status: 'gfw_blocked',
        gfwBlockScope: 'port_blocked',
        remediationHint: '建议尝试切换服务端口',
        lastCheckedAt: 9000,
      },
      {
        planId: 'plan_ip_older',
        status: 'gfw_blocked',
        gfwBlockScope: 'ip_blocked',
        remediationHint: '建议尝试更换服务器 IP',
        lastCheckedAt: 1000,
      },
    ]);
    expect(ipVsPort.status).toBe('gfw_blocked');
    expect(ipVsPort.sourcePlanId).toBe('plan_ip_older');
    expect(ipVsPort.gfwBlockScope).toBe('ip_blocked');
    expect(ipVsPort.remediationHint).toBe('建议尝试更换服务器 IP');

    const portVsIndet = rollupNodeCurrentState([
      {
        planId: 'plan_indet',
        status: 'gfw_blocked',
        gfwBlockScope: 'indeterminate_icmp_disabled',
        lastCheckedAt: 9000,
      },
      {
        planId: 'plan_port',
        status: 'gfw_blocked',
        gfwBlockScope: 'port_blocked',
        remediationHint: '换端口',
        lastCheckedAt: 1000,
      },
    ]);
    expect(portVsIndet.sourcePlanId).toBe('plan_port');
    expect(portVsIndet.gfwBlockScope).toBe('port_blocked');

    const indetVsNone = rollupNodeCurrentState([
      {
        planId: 'plan_none',
        status: 'gfw_blocked',
        gfwBlockScope: 'none',
        lastCheckedAt: 9000,
      },
      {
        planId: 'plan_indet',
        status: 'gfw_blocked',
        gfwBlockScope: 'indeterminate_icmp_disabled',
        remediationHint: '先换端口再换 IP',
        lastCheckedAt: 1000,
      },
    ]);
    expect(indetVsNone.sourcePlanId).toBe('plan_indet');
    expect(indetVsNone.gfwBlockScope).toBe('indeterminate_icmp_disabled');

    // Equal status + equal gfwBlockScope -> falls through to latest lastCheckedAt then planId
    const equalScopeByTime = rollupNodeCurrentState([
      {
        planId: 'plan_a',
        status: 'gfw_blocked',
        gfwBlockScope: 'port_blocked',
        lastCheckedAt: 100,
      },
      {
        planId: 'plan_b',
        status: 'gfw_blocked',
        gfwBlockScope: 'port_blocked',
        lastCheckedAt: 500,
      },
    ]);
    expect(equalScopeByTime.sourcePlanId).toBe('plan_b');
    expect(equalScopeByTime.gfwBlockScope).toBe('port_blocked');

    const empty = rollupNodeCurrentState([]);
    expect(empty.gfwBlockScope).toBe('none');
    expect(empty.remediationHint).toBeNull();
  });
});

describe('evaluateNodeVerdict v2.0 (mainland-first + GFW port/IP scope + dual-stack + per-ISP RTT)', () => {
  const v2Thresholds: Thresholds = {
    failConfirmRounds: 2,
    recoverConfirmRounds: 2,
    minValidProbes: 2,
    tcpMinSuccessRatePct: 80,
    tcpUnreachableMaxSuccessRatePct: 20,
    groupMinSuccessRatePct: 50,
    crossBorderMinFailedCnIsps: 2,
    mainlandFirstAvailability: true,
    cnBlockedMaxSuccessRatePct: 20,
    enableGfwBlockScopeDiagnosis: true,
    dualStackPolicy: 'inherit',
    requireControlForGfwBlocked: true,
  };

  const baseGfwBlockedTcpObs: VerdictObservationInput[] = [
    {
      checkType: 'tcping',
      probeGroup: 'overseas',
      providerAccountId: 'gp',
      success: true,
      rttAvgMs: 18,
      errorClass: 'none',
      ipVersion: 4,
    },
    {
      checkType: 'tcping',
      probeGroup: 'cn_ct',
      providerAccountId: 'bt',
      success: false,
      errorClass: 'target_unreachable',
      ipVersion: 4,
    },
    {
      checkType: 'tcping',
      probeGroup: 'cn_cu',
      providerAccountId: 'bt',
      success: false,
      errorClass: 'target_unreachable',
      ipVersion: 4,
    },
    {
      checkType: 'tcping',
      probeGroup: 'cn_cm',
      providerAccountId: 'bt',
      success: false,
      errorClass: 'target_unreachable',
      ipVersion: 4,
    },
  ];
  const baseV4Controls = {
    'bt:cn_ct:v4': true,
    'bt:cn_cu:v4': true,
    'bt:cn_cm:v4': true,
    'gp:overseas:v4': true,
  };

  it('exports v2.0 RULE_VERSION, GFW_BLOCK_SCOPE_SEVERITY, GFW_BLOCK_SCOPE_LABELS, and getGfwBlockScopeSeverity', () => {
    expect(RULE_VERSION).toBe('v2.0');
    expect(GFW_BLOCK_SCOPE_SEVERITY).toEqual({
      ip_blocked: 3,
      port_blocked: 2,
      indeterminate_icmp_disabled: 1,
      none: 0,
    });
    expect(GFW_BLOCK_SCOPE_LABELS).toEqual({
      none: '无',
      port_blocked: '被墙 · 端口',
      ip_blocked: '被墙 · IP',
      indeterminate_icmp_disabled: '被墙 · 禁Ping待定',
    });
    expect(getGfwBlockScopeSeverity('ip_blocked')).toBe(3);
    expect(getGfwBlockScopeSeverity('port_blocked')).toBe(2);
    expect(getGfwBlockScopeSeverity('indeterminate_icmp_disabled')).toBe(1);
    expect(getGfwBlockScopeSeverity('none')).toBe(0);
  });

  it('classifies CN-fail + overseas-ok as gfw_blocked across all 5 Spec §5.4 block-scope decision matrix rows', () => {
    // Row 1: CN ICMP ok (any OS ICMP) -> port_blocked
    const row1 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseGfwBlockedTcpObs,
        {
          checkType: 'icmp_ping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: true,
          rttAvgMs: 40,
          errorClass: 'none',
          ipVersion: 4,
        },
        {
          checkType: 'icmp_ping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
        },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(row1.ruleVersion).toBe('v2.0');
    expect(row1.confirmedStatus).toBe('gfw_blocked');
    expect(row1.candidateGfwBlockScope).toBe('port_blocked');
    expect(row1.gfwBlockScope).toBe('port_blocked');
    expect(row1.remediationHint).toContain('端口被墙');
    expect(row1.remediationHint).toContain('切换服务端口');

    // Row 2: CN ICMP fail + OS ICMP ok -> ip_blocked
    const row2 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseGfwBlockedTcpObs,
        {
          checkType: 'icmp_ping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
        },
        {
          checkType: 'icmp_ping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: true,
          rttAvgMs: 12,
          errorClass: 'none',
          ipVersion: 4,
        },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(row2.confirmedStatus).toBe('gfw_blocked');
    expect(row2.gfwBlockScope).toBe('ip_blocked');
    expect(row2.remediationHint).toContain('IP 被墙');
    expect(row2.remediationHint).toContain('更换服务器 IP');

    // Row 3: Both ICMP fail (ICMP disabled) + aux port :22 CN ok (parsed from targetKey) -> port_blocked
    const row3 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseGfwBlockedTcpObs,
        {
          checkType: 'icmp_ping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
        },
        {
          checkType: 'icmp_ping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
        },
      ],
      auxObservations: [
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: true,
          rttAvgMs: 44,
          errorClass: 'none',
          ipVersion: 4,
          targetKey: 'aux:203.0.113.5:443|p:22|v4',
        },
        {
          checkType: 'tcping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: true,
          rttAvgMs: 14,
          errorClass: 'none',
          ipVersion: 4,
          targetKey: 'aux:203.0.113.5:443|p:22|v4',
        },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(row3.confirmedStatus).toBe('gfw_blocked');
    expect(row3.gfwBlockScope).toBe('port_blocked');
    expect(row3.remediationHint).toContain('禁 Ping');
    expect(row3.remediationHint).toContain(':22');
    expect(row3.remediationHint).toContain('切换服务端口');
    // Aux TCP observations must NEVER pollute primary target TCP counts
    expect(row3.evidenceSummary.validTcpCount).toBe(4);
    expect(row3.evidenceSummary.groups.cn_ct?.success).toBe(0);

    // Row 4: Both ICMP fail + aux port :80 OS ok & CN fail -> ip_blocked
    const row4 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseGfwBlockedTcpObs,
        {
          checkType: 'icmp_ping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
        },
        {
          checkType: 'icmp_ping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
        },
      ],
      auxObservations: [
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
          auxPort: 80,
        },
        {
          checkType: 'tcping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: true,
          rttAvgMs: 11,
          errorClass: 'none',
          ipVersion: 4,
          auxPort: 80,
        },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(row4.confirmedStatus).toBe('gfw_blocked');
    expect(row4.gfwBlockScope).toBe('ip_blocked');
    expect(row4.remediationHint).toContain('禁 Ping');
    expect(row4.remediationHint).toContain(':80');
    expect(row4.remediationHint).toContain('更换服务器 IP');

    // Row 5: Both ICMP fail + no usable aux port -> indeterminate_icmp_disabled
    const row5NoAux = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseGfwBlockedTcpObs,
        {
          checkType: 'icmp_ping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
        },
        {
          checkType: 'icmp_ping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
        },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(row5NoAux.confirmedStatus).toBe('gfw_blocked');
    expect(row5NoAux.gfwBlockScope).toBe('indeterminate_icmp_disabled');
    expect(row5NoAux.remediationHint).toContain('先尝试切换端口');
    expect(row5NoAux.remediationHint).toContain('更换 IP');

    // Row 5b: Both ICMP fail + aux port fails both CN and OS -> indeterminate_icmp_disabled
    const row5AuxAllFail = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseGfwBlockedTcpObs,
        {
          checkType: 'icmp_ping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
        },
        {
          checkType: 'icmp_ping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
        },
      ],
      auxObservations: [
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
          targetKey: 'aux:[2001:db8::1]:443|p:22|v4',
        },
        {
          checkType: 'tcping',
          probeGroup: 'overseas',
          providerAccountId: 'gp',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
          targetKey: 'aux:[2001:db8::1]:443|p:22|v4',
        },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(row5AuxAllFail.gfwBlockScope).toBe('indeterminate_icmp_disabled');
  });

  it('keeps node healthy when all CN ISPs succeed even if overseas fails (mainlandFirstAvailability=true), records per-group avg/min/max RTT, and degrades when mainlandFirstAvailability=false', () => {
    const obs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: true,
        rttMinMs: 28,
        rttAvgMs: 30,
        rttMaxMs: 34,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: true,
        rttMinMs: 39,
        rttAvgMs: 42,
        rttMaxMs: 48,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_cu',
        providerAccountId: 'bt',
        success: true,
        rttAvgMs: 45,
        errorClass: 'none',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_cm',
        providerAccountId: 'bt',
        success: true,
        rttAvgMs: 52,
        errorClass: 'none',
        ipVersion: 4,
      },
      // Overseas fails heavily
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'timeout',
        ipVersion: 4,
      },
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'timeout',
        ipVersion: 4,
      },
    ];

    const mainlandFirst = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: obs,
      controlHealthByGroup: { 'gp:overseas:v4': true },
      prevState: null,
      thresholds: { ...v2Thresholds, mainlandFirstAvailability: true, failConfirmRounds: 1 },
    });
    expect(mainlandFirst.candidateStatus).toBe('healthy');
    expect(mainlandFirst.confirmedStatus).toBe('healthy');
    expect(mainlandFirst.evidenceSummary.groups.cn_ct?.avgRttMs).toBe(36);
    expect(mainlandFirst.evidenceSummary.groups.cn_ct?.minRttMs).toBe(28);
    expect(mainlandFirst.evidenceSummary.groups.cn_ct?.maxRttMs).toBe(48);
    expect(mainlandFirst.evidenceSummary.groups.cn_cu?.avgRttMs).toBe(45);
    expect(mainlandFirst.evidenceSummary.groups.cn_cu?.minRttMs).toBe(45);
    expect(mainlandFirst.evidenceSummary.groups.cn_cu?.maxRttMs).toBe(45);
    expect(mainlandFirst.evidenceSummary.groups.overseas?.avgRttMs).toBeNull();
    expect(mainlandFirst.evidenceSummary.groups.overseas?.minRttMs).toBeNull();
    expect(mainlandFirst.evidenceSummary.groups.overseas?.maxRttMs).toBeNull();
    expect(mainlandFirst.explanationText).toContain('大陆三网连通正常');
    expect(mainlandFirst.explanationText).toContain('海外对照探针异常');

    // When mainlandFirstAvailability=false, overseas failure causes partial_degraded (never endpoint_unreachable)
    const strictGlobal = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: obs,
      controlHealthByGroup: { 'gp:overseas:v4': true },
      prevState: null,
      thresholds: { ...v2Thresholds, mainlandFirstAvailability: false, failConfirmRounds: 1 },
    });
    expect(strictGlobal.candidateStatus).toBe('partial_degraded');
    expect(strictGlobal.confirmedStatus).toBe('partial_degraded');
  });

  it('Review Focus #1: isolates IPv4 and IPv6 controlHealthByGroup keys so v4 control health never validates v6 failures', () => {
    const ipv6BlockedObs: VerdictObservationInput[] = [
      {
        checkType: 'tcping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 20,
        errorClass: 'none',
        ipVersion: 6,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_ct',
        providerAccountId: 'sh',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 6,
      },
      {
        checkType: 'tcping',
        probeGroup: 'cn_cu',
        providerAccountId: 'sh',
        success: false,
        errorClass: 'target_unreachable',
        ipVersion: 6,
      },
    ];

    // Only IPv4 control keys present (even alongside legacy unversioned keys from handlers.ts) -> MUST NOT validate IPv6!
    const v4ControlsOnly = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: ipv6BlockedObs,
      controlHealthByGroup: {
        'sh:cn_ct:v4': true,
        'sh:cn_cu:v4': true,
        'sh:cn_ct': true,
        'sh:cn_cu': true,
        'gp:overseas:v6': true,
      },
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(v4ControlsOnly.candidateStatus).toBe('check_error_indeterminate');
    expect(v4ControlsOnly.confirmedStatus).toBe('check_error_indeterminate');
    expect(v4ControlsOnly.evidenceSummary.verifiedFailedCnIspGroups).toEqual([]);

    // Explicit IPv6 control keys -> validates IPv6 failure as gfw_blocked!
    const v6ControlsOk = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: ipv6BlockedObs,
      controlHealthByGroup: {
        'sh:cn_ct:v6': true,
        'sh:cn_cu:v6': true,
        'gp:overseas:v6': true,
      },
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(v6ControlsOk.candidateStatus).toBe('gfw_blocked');
    expect(v6ControlsOk.confirmedStatus).toBe('gfw_blocked');

    // Dual-stack: v6 control fails while v4 control succeeds -> discards ONLY v6 cn_ct observations, keeping v4 healthy!
    const mixedControlDiscard = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: true, rttAvgMs: 32, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'sh', success: true, rttAvgMs: 38, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 12, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: false, errorClass: 'target_unreachable', ipVersion: 6 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 14, errorClass: 'none', ipVersion: 6 },
      ],
      controlHealthByGroup: {
        'sh:cn_ct:v4': true,
        'sh:cn_cu:v4': true,
        'sh:cn_ct:v6': false,
        'gp:overseas:v4': true,
        'gp:overseas:v6': true,
      },
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(mixedControlDiscard.candidateStatus).toBe('healthy');
    expect(mixedControlDiscard.evidenceSummary.discardedControlGroups).toEqual([
      {
        key: 'sh:cn_ct:v6',
        providerAccountId: 'sh',
        probeGroup: 'cn_ct',
        discardedObservations: 1,
      },
    ]);
  });

  it('Review Focus #2: never falls through from unverified S2 into S3 endpoint_unreachable, and covers all 6 dual-stack combination matrix rows', () => {
    // 1 overseas OK + 4 CN fail => total TCP 20% <= 20%, but domestic controls missing -> MUST be check_error_indeterminate (NEVER endpoint_unreachable!)
    const unverifiedS2 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 15, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      ],
      controlHealthByGroup: { 'gp:overseas:v4': true },
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1, requireControlForGfwBlocked: true },
      enableControlCheckOnFailure: true,
    });
    expect(unverifiedS2.candidateStatus).toBe('check_error_indeterminate');
    expect(unverifiedS2.confirmedStatus).toBe('check_error_indeterminate');
    expect(unverifiedS2.explanationText).toContain('国内对照未完成校验');
    expect(unverifiedS2.explanationText).toContain('暂不判定被墙或宕机');

    // When requireControlForGfwBlocked=false (or enableControlCheckOnFailure=false), S2 classifies directly as gfw_blocked
    const noControlRequired = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 15, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      ],
      controlHealthByGroup: {},
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1, requireControlForGfwBlocked: false },
    });
    expect(noControlRequired.candidateStatus).toBe('gfw_blocked');
    expect(noControlRequired.explanationText).toContain('仅测得 1 个大陆运营商');

    // Dual-stack Row 1: v4 healthy + v6 0 probes (expectedIpFamilies: [4, 6]) -> stays healthy with non-blocking IPv6 warning!
    const dualHealthyWithNoV6 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: true, rttAvgMs: 36, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: true, rttAvgMs: 42, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 14, errorClass: 'none', ipVersion: 4 },
      ],
      expectedIpFamilies: [4, 6],
      controlHealthByGroup: {},
      prevState: null,
      thresholds: v2Thresholds,
    });
    expect(dualHealthyWithNoV6.candidateStatus).toBe('healthy');
    expect(dualHealthyWithNoV6.confirmedStatus).toBe('healthy');
    expect(dualHealthyWithNoV6.gfwBlockScope).toBe('none');
    expect(dualHealthyWithNoV6.explanationText).toContain('IPv6 暂无可用探针');
    expect(dualHealthyWithNoV6.explanationText).toContain('当前状态基于 IPv4 观测');

    // Dual-stack Row 4: v4 gfw_blocked (port_blocked) + v6 healthy -> partial_degraded, retains port_blocked + dual-stack hint + per-IP-version GroupEvidence!
    const dualV4BlockedV6Healthy = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        // v4: CN fail, OS ok, CN ICMP ok -> port_blocked
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 15, errorClass: 'none', ipVersion: 4 },
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: true, rttAvgMs: 35, errorClass: 'none', ipVersion: 4 },
        // v6: CN ok (64ms / 71ms), OS ok
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: true, rttAvgMs: 64, errorClass: 'none', ipVersion: 6 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'sh', success: true, rttAvgMs: 71, errorClass: 'none', ipVersion: 6 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 16, errorClass: 'none', ipVersion: 6 },
      ],
      controlHealthByGroup: {
        'bt:cn_ct:v4': true,
        'bt:cn_cu:v4': true,
        'gp:overseas:v4': true,
        'sh:cn_ct:v6': true,
        'sh:cn_cu:v6': true,
        'gp:overseas:v6': true,
      },
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(dualV4BlockedV6Healthy.candidateStatus).toBe('partial_degraded');
    expect(dualV4BlockedV6Healthy.confirmedStatus).toBe('partial_degraded');
    expect(dualV4BlockedV6Healthy.gfwBlockScope).toBe('port_blocked');
    expect(dualV4BlockedV6Healthy.remediationHint).toContain('IPv4 已被墙');
    expect(dualV4BlockedV6Healthy.remediationHint).toContain('IPv6 大陆连通正常');
    expect(dualV4BlockedV6Healthy.evidenceSummary.groups.cn_ct?.byIpVersion).toEqual({
      v4: { total: 1, success: 0, avgRttMs: null, state: 'group_failed' },
      v6: { total: 1, success: 1, avgRttMs: 64, state: 'group_ok' },
    });

    // Direct unit checks of all 6 rows of combineDualStackVerdicts
    const bothIndet = combineDualStackVerdicts(
      { ipFamily: 4, candidateStatus: 'check_error_indeterminate', gfwBlockScope: 'none', remediationHint: null },
      { ipFamily: 6, candidateStatus: 'check_error_indeterminate', gfwBlockScope: 'none', remediationHint: null },
    );
    expect(bothIndet.candidateStatus).toBe('check_error_indeterminate');
    expect(bothIndet.gfwBlockScope).toBe('none');

    const bothHealthy = combineDualStackVerdicts(
      { ipFamily: 4, candidateStatus: 'healthy', gfwBlockScope: 'none', remediationHint: null },
      { ipFamily: 6, candidateStatus: 'healthy', gfwBlockScope: 'none', remediationHint: null },
    );
    expect(bothHealthy.candidateStatus).toBe('healthy');
    expect(bothHealthy.gfwBlockScope).toBe('none');

    const bothBlocked = combineDualStackVerdicts(
      { ipFamily: 4, candidateStatus: 'gfw_blocked', gfwBlockScope: 'port_blocked', remediationHint: 'v4换端口' },
      { ipFamily: 6, candidateStatus: 'gfw_blocked', gfwBlockScope: 'ip_blocked', remediationHint: 'v6换IP' },
    );
    expect(bothBlocked.candidateStatus).toBe('gfw_blocked');
    expect(bothBlocked.gfwBlockScope).toBe('ip_blocked');

    const mixedAbnormal = combineDualStackVerdicts(
      { ipFamily: 4, candidateStatus: 'gfw_blocked', gfwBlockScope: 'port_blocked', remediationHint: '换端口' },
      { ipFamily: 6, candidateStatus: 'endpoint_unreachable', gfwBlockScope: 'none', remediationHint: null },
    );
    expect(mixedAbnormal.candidateStatus).toBe('endpoint_unreachable');
    expect(mixedAbnormal.gfwBlockScope).toBe('port_blocked');
    expect(mixedAbnormal.remediationHint).toBe('换端口');
  });

  it('Review Focus #5: holds gfwBlockScope=none during Round 1 observing, preserves scope across indeterminate & recovery Round 1, and escalates scope immediately within gfw_blocked', () => {
    const portBlockedObs: VerdictObservationInput[] = [
      ...baseGfwBlockedTcpObs,
      {
        checkType: 'icmp_ping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: true,
        rttAvgMs: 38,
        errorClass: 'none',
        ipVersion: 4,
      },
    ];
    const ipBlockedObs: VerdictObservationInput[] = [
      ...baseGfwBlockedTcpObs,
      {
        checkType: 'icmp_ping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'timeout',
        ipVersion: 4,
      },
      {
        checkType: 'icmp_ping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: true,
        rttAvgMs: 12,
        errorClass: 'none',
        ipVersion: 4,
      },
    ];
    const indetIcmpObs: VerdictObservationInput[] = [
      ...baseGfwBlockedTcpObs,
      {
        checkType: 'icmp_ping',
        probeGroup: 'cn_ct',
        providerAccountId: 'bt',
        success: false,
        errorClass: 'timeout',
        ipVersion: 4,
      },
      {
        checkType: 'icmp_ping',
        probeGroup: 'overseas',
        providerAccountId: 'gp',
        success: false,
        errorClass: 'timeout',
        ipVersion: 4,
      },
    ];
    const healthyObs: VerdictObservationInput[] = [
      { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: true, rttAvgMs: 32, errorClass: 'none', ipVersion: 4 },
      { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: true, rttAvgMs: 38, errorClass: 'none', ipVersion: 4 },
      { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 15, errorClass: 'none', ipVersion: 4 },
    ];

    // Round 1/2 observing: candidate is gfw_blocked + port_blocked, but confirmed MUST remain healthy + gfwBlockScope='none' + remediationHint=null!
    const round1 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: portBlockedObs,
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: v2Thresholds,
    });
    expect(round1.candidateStatus).toBe('gfw_blocked');
    expect(round1.candidateGfwBlockScope).toBe('port_blocked');
    expect(round1.candidateRemediationHint).toContain('切换服务端口');
    expect(round1.confirmedStatus).toBe('healthy');
    expect(round1.gfwBlockScope).toBe('none');
    expect(round1.remediationHint).toBeNull();
    expect(round1.blockScopeEscalated).toBe(false);
    expect(round1.blockScopeEscalationKind).toBe('none');
    expect(round1.nextState.gfwBlockScope).toBe('none');
    expect(round1.nextState.remediationHint).toBeNull();

    // Round 2/2 confirmed: now adopts port_blocked + hint
    const round2 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: portBlockedObs,
      controlHealthByGroup: baseV4Controls,
      prevState: round1.nextState,
      thresholds: v2Thresholds,
    });
    expect(round2.confirmedStatus).toBe('gfw_blocked');
    expect(round2.statusChanged).toBe(true);
    expect(round2.gfwBlockScope).toBe('port_blocked');
    expect(round2.remediationHint).toContain('切换服务端口');
    expect(round2.blockScopeEscalated).toBe(false);

    // Indeterminate round while confirmed gfw_blocked -> preserves gfwBlockScope & remediationHint!
    const indeterminateRound = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [],
      controlHealthByGroup: {},
      prevState: round2.nextState,
      thresholds: v2Thresholds,
    });
    expect(indeterminateRound.candidateStatus).toBe('check_error_indeterminate');
    expect(indeterminateRound.confirmedStatus).toBe('gfw_blocked');
    expect(indeterminateRound.gfwBlockScope).toBe('port_blocked');
    expect(indeterminateRound.remediationHint).toBe(round2.remediationHint);
    expect(indeterminateRound.blockScopeEscalated).toBe(false);

    // Recovery Round 1/2 while confirmed gfw_blocked -> preserves gfwBlockScope & remediationHint!
    const recoveryRound1 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: healthyObs,
      controlHealthByGroup: baseV4Controls,
      prevState: indeterminateRound.nextState,
      thresholds: v2Thresholds,
    });
    expect(recoveryRound1.candidateStatus).toBe('healthy');
    expect(recoveryRound1.confirmedStatus).toBe('gfw_blocked');
    expect(recoveryRound1.gfwBlockScope).toBe('port_blocked');
    expect(recoveryRound1.remediationHint).toBe(round2.remediationHint);
    expect(recoveryRound1.blockScopeEscalated).toBe(false);

    // Immediate 1-round scope escalation: port_blocked -> ip_blocked (even after 1 healthy round reset abnormal streak to 0!)
    const escalatedPortToIp = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: ipBlockedObs,
      controlHealthByGroup: baseV4Controls,
      prevState: recoveryRound1.nextState,
      thresholds: v2Thresholds,
    });
    expect(escalatedPortToIp.confirmedStatus).toBe('gfw_blocked');
    expect(escalatedPortToIp.gfwBlockScope).toBe('ip_blocked');
    expect(escalatedPortToIp.remediationHint).toContain('更换服务器 IP');
    expect(escalatedPortToIp.blockScopeEscalated).toBe(true);
    expect(escalatedPortToIp.blockScopeEscalationKind).toBe('port_to_ip');

    // Immediate 1-round scope escalation: indeterminate_icmp_disabled -> port_blocked
    const indetConfirmed = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: indetIcmpObs,
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(indetConfirmed.gfwBlockScope).toBe('indeterminate_icmp_disabled');

    const resolvedFromIndet = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: portBlockedObs,
      controlHealthByGroup: baseV4Controls,
      prevState: indetConfirmed.nextState,
      thresholds: v2Thresholds,
    });
    expect(resolvedFromIndet.confirmedStatus).toBe('gfw_blocked');
    expect(resolvedFromIndet.gfwBlockScope).toBe('port_blocked');
    expect(resolvedFromIndet.blockScopeEscalated).toBe(true);
    expect(resolvedFromIndet.blockScopeEscalationKind).toBe('indeterminate_to_resolved');

    // Recovery Round 2/2 -> fully clears gfwBlockScope and remediationHint
    const recoveryRound2 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: healthyObs,
      controlHealthByGroup: baseV4Controls,
      prevState: recoveryRound1.nextState,
      thresholds: v2Thresholds,
    });
    expect(recoveryRound2.confirmedStatus).toBe('healthy');
    expect(recoveryRound2.statusChanged).toBe(true);
    expect(recoveryRound2.gfwBlockScope).toBe('none');
    expect(recoveryRound2.remediationHint).toBeNull();
  });

  it('normalizeEvidenceSummary backfills avgRttMs/minRttMs/maxRttMs=null and byIpVersion=undefined on legacy v1.0 JSON without throwing', () => {
    const legacyV1Json = {
      ruleVersion: 'v1.0',
      probeCapability: 'tcp_supported',
      totalObservations: 2,
      validTcpCount: 2,
      successTcpCount: 2,
      totalTcpSuccessRatePct: 100,
      cnTcpSuccessRatePct: 100,
      overseasTcpSuccessRatePct: 100,
      avgRttMs: 25,
      probeErrorObservationCount: 0,
      discardedControlGroups: [],
      groups: {
        cn_ct: {
          total: 1,
          success: 1,
          failed: 0,
          successRatePct: 100,
          state: 'group_ok',
          failedProviderAccountIds: [],
          controlConfirmedHealthy: null,
        },
      },
      failedGroups: [],
      failedCnIspGroups: [],
      verifiedFailedCnIspGroups: [],
      unverifiedFailedCnIspGroups: [],
      hasValidOverseasTcp: true,
      singleRegionNoOverseas: false,
      dualStack: { ipv4: null, ipv6: null, anomaly: null },
      hasUnknownConnectedIp: false,
      unknownConnectedIpCount: 0,
      diagnostics: {
        icmpPing: { total: 0, success: 0, failed: 0 },
        dns: { total: 0, success: 0, failed: 0 },
        tlsSni: { total: 0, success: 0, failed: 0 },
      },
      diagnosticWarnings: [],
      thresholds: {},
    };

    const normalized = normalizeEvidenceSummary(legacyV1Json);
    expect(normalized).not.toBeNull();
    expect(normalized?.groups.cn_ct).toEqual({
      total: 1,
      success: 1,
      failed: 0,
      successRatePct: 100,
      avgRttMs: null,
      minRttMs: null,
      maxRttMs: null,
      state: 'group_ok',
      failedProviderAccountIds: [],
      controlConfirmedHealthy: null,
    });
    expect(normalized?.groups.cn_ct?.byIpVersion).toBeUndefined();
    expect(JSON.parse(JSON.stringify(normalized))).toEqual(normalized);

    // Also verifies v2.0 RTT + byIpVersion survive normalizeEvidenceSummary round-trip intact
    const v2Json = {
      ...legacyV1Json,
      ruleVersion: 'v2.0',
      groups: {
        cn_ct: {
          total: 2,
          success: 1,
          failed: 1,
          successRatePct: 50,
          avgRttMs: 64,
          minRttMs: 60,
          maxRttMs: 68,
          state: 'group_ok',
          failedProviderAccountIds: ['bt'],
          controlConfirmedHealthy: true,
          byIpVersion: {
            v4: { total: 1, success: 0, avgRttMs: null, state: 'group_failed' },
            v6: { total: 1, success: 1, avgRttMs: 64, state: 'group_ok' },
          },
        },
      },
    };
    const normalizedV2 = normalizeEvidenceSummary(v2Json);
    expect(normalizedV2?.groups.cn_ct).toEqual(v2Json.groups.cn_ct);
    expect(JSON.parse(JSON.stringify(normalizedV2))).toEqual(normalizedV2);
  });

  it('covers S1 missing mainland probes, S2 enableControlCheckOnFailure=false, S3 CN+OS failure guard vs CN-healthy protection, and S4 pure-overseas disclaimer', () => {
    // S1: configuredMainlandProbes=true with 0 valid CN probes (all CN failed control, 2 overseas survived) -> check_error_indeterminate
    const allCnDiscarded = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 12, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 14, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      ],
      controlHealthByGroup: { 'bt:cn_ct:v4': false, 'gp:overseas:v4': true },
      prevState: null,
      thresholds: v2Thresholds,
    });
    expect(allCnDiscarded.candidateStatus).toBe('check_error_indeterminate');
    expect(allCnDiscarded.explanationText).toContain('有效大陆运营商观测');

    // S2: enableControlCheckOnFailure=false skips control gate even when requireControlForGfwBlocked=true
    const controlDisabled = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: baseGfwBlockedTcpObs,
      controlHealthByGroup: {},
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1, requireControlForGfwBlocked: true },
      enableControlCheckOnFailure: false,
    });
    expect(controlDisabled.candidateStatus).toBe('gfw_blocked');
    expect(controlDisabled.confirmedStatus).toBe('gfw_blocked');

    // S3: CN 0% (<=20%) + overseas 2/5 (40% group_failed) => total 2/7 = 28.57% (> 20%), STILL endpoint_unreachable!
    const cnAndOsBothFailed = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 10, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 12, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'timeout', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'timeout', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'timeout', ipVersion: 4 },
      ],
      controlHealthByGroup: {},
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(cnAndOsBothFailed.candidateStatus).toBe('endpoint_unreachable');

    // S3 protection: CN 1/1 = 100% healthy while 5 overseas probes fail (total 1/6 = 16.67% <= 20%) -> MUST NOT be endpoint_unreachable!
    const cnHealthyHeavyOsFailObs: VerdictObservationInput[] = [
      { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: true, rttAvgMs: 30, errorClass: 'none', ipVersion: 4 },
      ...Array.from({ length: 5 }, () => ({
        checkType: 'tcping' as const,
        probeGroup: 'overseas' as const,
        providerAccountId: 'gp',
        success: false,
        errorClass: 'timeout' as const,
        ipVersion: 4 as const,
      })),
    ];
    const cnHealthyMainlandFirst = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: cnHealthyHeavyOsFailObs,
      controlHealthByGroup: {},
      prevState: null,
      thresholds: { ...v2Thresholds, mainlandFirstAvailability: true, failConfirmRounds: 1 },
    });
    expect(cnHealthyMainlandFirst.candidateStatus).toBe('healthy');

    const cnHealthyStrictGlobal = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: cnHealthyHeavyOsFailObs,
      controlHealthByGroup: {},
      prevState: null,
      thresholds: { ...v2Thresholds, mainlandFirstAvailability: false, failConfirmRounds: 1 },
    });
    expect(cnHealthyStrictGlobal.candidateStatus).toBe('partial_degraded');

    // S4 pure overseas plan disclaimer
    const pureOverseasDegraded = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 12, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 14, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'timeout', ipVersion: 4 },
      ],
      controlHealthByGroup: {},
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(pureOverseasDegraded.candidateStatus).toBe('partial_degraded');
    expect(pureOverseasDegraded.explanationText).toContain('本计划未配置大陆探针，无法判断是否被墙');
  });

  it('evaluates dual-stack per-family ICMP independently, supports multi-aux-port fallback, preserves confirmed scope when a round has no ICMP, and respects enableGfwBlockScopeDiagnosis=false', () => {
    // End-to-end dual-stack both gfw_blocked: v4 has CN ICMP ok (port_blocked), v6 has CN ICMP fail + OS ICMP ok (ip_blocked) -> combined ip_blocked!
    const bothBlockedDual = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        // v4 TCP + ICMP (port_blocked)
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 14, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: true, rttAvgMs: 36, errorClass: 'none', ipVersion: 4 },
        // v6 TCP + ICMP (ip_blocked)
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 16, errorClass: 'none', ipVersion: 6 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: false, errorClass: 'target_unreachable', ipVersion: 6 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'sh', success: false, errorClass: 'target_unreachable', ipVersion: 6 },
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: false, errorClass: 'timeout', ipVersion: 6 },
        { checkType: 'icmp_ping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 15, errorClass: 'none', ipVersion: 6 },
      ],
      controlHealthByGroup: {
        'bt:cn_ct:v4': true,
        'bt:cn_cu:v4': true,
        'gp:overseas:v4': true,
        'sh:cn_ct:v6': true,
        'sh:cn_cu:v6': true,
        'gp:overseas:v6': true,
      },
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(bothBlockedDual.confirmedStatus).toBe('gfw_blocked');
    expect(bothBlockedDual.gfwBlockScope).toBe('ip_blocked');
    expect(bothBlockedDual.explanationText).toContain('IPv4：被墙 · 端口');
    expect(bothBlockedDual.explanationText).toContain('IPv6：被墙 · IP');

    // Confirmed gfw_blocked with port_blocked preserves scope on a subsequent TCP-only gfw_blocked round (no ICMP re-run)
    const noIcmpFollowup = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: baseGfwBlockedTcpObs,
      controlHealthByGroup: baseV4Controls,
      prevState: {
        status: 'gfw_blocked',
        rawCandidateStatus: 'gfw_blocked',
        consecutiveAbnormalRounds: 2,
        consecutiveHealthyRounds: 0,
        gfwBlockScope: 'port_blocked',
        remediationHint: '端口被墙：建议尝试切换服务端口。',
      },
      thresholds: v2Thresholds,
    });
    expect(noIcmpFollowup.confirmedStatus).toBe('gfw_blocked');
    expect(noIcmpFollowup.candidateGfwBlockScope).toBe('none');
    expect(noIcmpFollowup.gfwBlockScope).toBe('port_blocked');
    expect(noIcmpFollowup.remediationHint).toBe('端口被墙：建议尝试切换服务端口。');
    expect(noIcmpFollowup.blockScopeEscalated).toBe(false);

    // Multiple aux ports (port 22 closed both sides, port 80 reachable from CN) + inline aux observation via targetKey -> port_blocked on :80
    const multiAux = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseGfwBlockedTcpObs,
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'timeout', ipVersion: 4 },
        { checkType: 'icmp_ping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'timeout', ipVersion: 4 },
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: false,
          errorClass: 'timeout',
          ipVersion: 4,
          targetKey: 'aux:203.0.113.5:443|p:22|v4',
          phase: 'block_diagnose_aux',
        },
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: true,
          rttAvgMs: 41,
          errorClass: 'none',
          ipVersion: 4,
          targetKey: 'aux:203.0.113.5:443|p:80|v4',
          phase: 'block_diagnose_aux',
        },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(multiAux.gfwBlockScope).toBe('port_blocked');
    expect(multiAux.remediationHint).toContain(':80');
    expect(multiAux.evidenceSummary.validTcpCount).toBe(4); // inline aux obs excluded from primary TCP stats

    // enableGfwBlockScopeDiagnosis=false disables scope output
    const diagDisabled = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseGfwBlockedTcpObs,
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: true, rttAvgMs: 36, errorClass: 'none', ipVersion: 4 },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1, enableGfwBlockScopeDiagnosis: false },
    });
    expect(diagDisabled.confirmedStatus).toBe('gfw_blocked');
    expect(diagDisabled.candidateGfwBlockScope).toBe('none');
    expect(diagDisabled.gfwBlockScope).toBe('none');
    expect(diagDisabled.remediationHint).toBeNull();

    // Dual-stack Row 1: v4 is gfw_blocked (cn_ct + cn_cu verified failed), v6 has only 1 stray cn_ct success (< minValidProbes -> indeterminate)
    // Authoritative v4 failed/verified CN groups MUST NOT be masked by the indeterminate v6 probe!
    const v4BlockedWithStrayV6 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 14, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: true, rttAvgMs: 60, errorClass: 'none', ipVersion: 6 },
      ],
      controlHealthByGroup: { 'bt:cn_ct:v4': true, 'bt:cn_cu:v4': true, 'gp:overseas:v4': true },
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(v4BlockedWithStrayV6.confirmedStatus).toBe('gfw_blocked');
    expect(v4BlockedWithStrayV6.evidenceSummary.verifiedFailedCnIspGroups).toEqual([
      'cn_ct',
      'cn_cu',
    ]);
    expect(v4BlockedWithStrayV6.explanationText).toContain('大陆 2 个运营商组失败');
    expect(v4BlockedWithStrayV6.explanationText).toContain('IPv6 暂无可用探针');
  });

  it('excludes opposite-IP-family ICMP and aux observations on single-family nodes (shared dual-stack hostname isolation)', () => {
    const ipv6GfwTcpObs: VerdictObservationInput[] = [
      { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 18, errorClass: 'none', ipVersion: 6 },
      { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: false, errorClass: 'target_unreachable', ipVersion: 6 },
      { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'sh', success: false, errorClass: 'target_unreachable', ipVersion: 6 },
    ];
    const v6Controls = {
      'sh:cn_ct:v6': true,
      'sh:cn_cu:v6': true,
      'gp:overseas:v6': true,
    };

    // Case 1: IPv6-only node is ip_blocked (v6 CN ICMP fail + v6 OS ICMP ok), while a co-batched IPv4 node on the same hostname produced a v4 CN ICMP success.
    // MUST ignore v4 ICMP and classify as ip_blocked (NOT port_blocked)!
    const v6IgnoringV4Icmp = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...ipv6GfwTcpObs,
        // Opposite-family IPv4 CN ICMP success from shared hostname in the same batch
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: true, rttAvgMs: 32, errorClass: 'none', ipVersion: 4 },
        // Same-family IPv6 ICMP diagnosis -> ip_blocked
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: false, errorClass: 'timeout', ipVersion: 6 },
        { checkType: 'icmp_ping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 14, errorClass: 'none', ipVersion: 6 },
      ],
      controlHealthByGroup: v6Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(v6IgnoringV4Icmp.confirmedStatus).toBe('gfw_blocked');
    expect(v6IgnoringV4Icmp.gfwBlockScope).toBe('ip_blocked');
    expect(v6IgnoringV4Icmp.remediationHint).toContain('更换服务器 IP');

    // Case 2: IPv6-only node has ICMP disabled (both v6 CN & OS ICMP fail) and an opposite-family v4 aux TCP success is present -> MUST ignore v4 aux and stay indeterminate_icmp_disabled!
    const v6IgnoringV4Aux = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...ipv6GfwTcpObs,
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: false, errorClass: 'timeout', ipVersion: 6 },
        { checkType: 'icmp_ping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'timeout', ipVersion: 6 },
      ],
      auxObservations: [
        {
          checkType: 'tcping',
          probeGroup: 'cn_ct',
          providerAccountId: 'bt',
          success: true,
          rttAvgMs: 40,
          errorClass: 'none',
          ipVersion: 4,
          targetKey: 'aux:dual.example.com:443|p:22|v4',
        },
      ],
      controlHealthByGroup: v6Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(v6IgnoringV4Aux.confirmedStatus).toBe('gfw_blocked');
    expect(v6IgnoringV4Aux.gfwBlockScope).toBe('indeterminate_icmp_disabled');

    // Case 3: Symmetric IPv4-only node ignores opposite-family IPv6 CN ICMP success
    const v4IgnoringV6Icmp = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseGfwBlockedTcpObs,
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: true, rttAvgMs: 55, errorClass: 'none', ipVersion: 6 },
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'timeout', ipVersion: 4 },
        { checkType: 'icmp_ping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 12, errorClass: 'none', ipVersion: 4 },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(v4IgnoringV6Icmp.confirmedStatus).toBe('gfw_blocked');
    expect(v4IgnoringV6Icmp.gfwBlockScope).toBe('ip_blocked');

    // Case 4: Legacy unversioned ICMP (ipVersion: null/undefined) remains accepted on single-family nodes for backward compatibility
    const legacyUnversionedIcmp = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...baseGfwBlockedTcpObs,
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: true, rttAvgMs: 36, errorClass: 'none', ipVersion: null },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(legacyUnversionedIcmp.confirmedStatus).toBe('gfw_blocked');
    expect(legacyUnversionedIcmp.gfwBlockScope).toBe('port_blocked');
  });

  it('Final Fix Wave (#6): preserves Dual-Stack Row 6 (endpoint_unreachable + gfw_blocked) gfwBlockScope & remediationHint across subsequent TCP-only rounds while clearing scope on single-stack transition to endpoint_unreachable', () => {
    const dualRow6TcpObs: VerdictObservationInput[] = [
      // IPv4: gfw_blocked (CN fail, overseas ok)
      { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, rttAvgMs: 18, errorClass: 'none', ipVersion: 4 },
      { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      // IPv6: endpoint_unreachable (both CN and overseas fail)
      { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'target_unreachable', ipVersion: 6 },
      { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'sh', success: false, errorClass: 'target_unreachable', ipVersion: 6 },
      { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'sh', success: false, errorClass: 'target_unreachable', ipVersion: 6 },
    ];
    const dualControls = {
      'bt:cn_ct:v4': true,
      'bt:cn_cu:v4': true,
      'gp:overseas:v4': true,
      'sh:cn_ct:v6': true,
      'sh:cn_cu:v6': true,
      'gp:overseas:v6': true,
    };

    // Round 1 (failConfirmRounds=1): Dual-Stack Row 6 with IPv4 CN ICMP success -> endpoint_unreachable + port_blocked
    const round1 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        ...dualRow6TcpObs,
        { checkType: 'icmp_ping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: true, rttAvgMs: 35, errorClass: 'none', ipVersion: 4 },
      ],
      controlHealthByGroup: dualControls,
      prevState: null,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
      expectedIpFamilies: [4, 6],
    });
    expect(round1.confirmedStatus).toBe('endpoint_unreachable');
    expect(round1.gfwBlockScope).toBe('port_blocked');
    expect(round1.remediationHint).toBeTruthy();

    // Round 2: TCP-only round (no fresh ICMP observations) staying in Dual-Stack Row 6 endpoint_unreachable
    // MUST preserve previously confirmed gfwBlockScope='port_blocked' and remediationHint!
    const round2TcpOnly = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: dualRow6TcpObs,
      controlHealthByGroup: dualControls,
      prevState: round1.nextState,
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
      expectedIpFamilies: [4, 6],
    });
    expect(round2TcpOnly.confirmedStatus).toBe('endpoint_unreachable');
    expect(round2TcpOnly.gfwBlockScope).toBe('port_blocked');
    expect(round2TcpOnly.remediationHint).toBe(round1.remediationHint);

    // Single-stack control check: gfw_blocked (port_blocked) transitioning to confirmed single-stack endpoint_unreachable MUST clear scope & hint!
    const singleTransition = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_cu', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
      ],
      controlHealthByGroup: baseV4Controls,
      prevState: {
        status: 'gfw_blocked',
        rawCandidateStatus: 'gfw_blocked',
        consecutiveAbnormalRounds: 2,
        consecutiveHealthyRounds: 0,
        gfwBlockScope: 'port_blocked',
        remediationHint: '端口被墙：建议尝试切换服务端口。',
      },
      thresholds: { ...v2Thresholds, failConfirmRounds: 1 },
    });
    expect(singleTransition.confirmedStatus).toBe('endpoint_unreachable');
    expect(singleTransition.gfwBlockScope).toBe('none');
    expect(singleTransition.remediationHint).toBeNull();
  });
});



