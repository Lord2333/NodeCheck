import { describe, it, expect } from 'vitest';
import type { Thresholds, VerdictObservation } from '@nodecheck/shared';
import {
  evaluateNodeVerdict,
  type NodePlanHysteresisState,
  type VerdictObservationInput,
} from '../src/engine/verdict';
import {
  NODE_STATUS_SEVERITY,
  rollupNodeCurrentState,
  type NodePlanStateRow,
} from '../src/engine/rollup';

describe('evaluateNodeVerdict v1.0', () => {
  const baseThresholds: Thresholds = {
    failConfirmRounds: 2,
    recoverConfirmRounds: 2,
    minValidProbes: 2,
    tcpMinSuccessRatePct: 80,
    tcpUnreachableMaxSuccessRatePct: 20,
    groupMinSuccessRatePct: 50,
    crossBorderMinFailedCnIsps: 2,
  };

  it('outputs suspected_cross_border_restricted after 2 consecutive rounds when overseas ok, >=2 CN ISPs fail, and domestic controls ok', () => {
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
    expect(r1.ruleVersion).toBe('v1.0');
    expect(r1.candidateStatus).toBe('suspected_cross_border_restricted');
    expect(r1.confirmedStatus).toBe('healthy'); // round 1/2 observing
    expect(r1.consecutiveAbnormalRounds).toBe(1);
    expect(r1.consecutiveHealthyRounds).toBe(0);
    expect(r1.statusChanged).toBe(false);
    expect(r1.nextState).toEqual({
      status: 'healthy',
      rawCandidateStatus: 'suspected_cross_border_restricted',
      consecutiveAbnormalRounds: 1,
      consecutiveHealthyRounds: 0,
    });

    const r2 = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: obs,
      controlHealthByGroup: controls,
      prevState: r1.nextState,
      thresholds: baseThresholds,
    });
    expect(r2.confirmedStatus).toBe('suspected_cross_border_restricted');
    expect(r2.consecutiveAbnormalRounds).toBe(2);
    expect(r2.statusChanged).toBe(true);
    expect(r2.explanationText).toContain('对照目标正常');
    expect(r2.nextState).toEqual({
      status: 'suspected_cross_border_restricted',
      rawCandidateStatus: 'suspected_cross_border_restricted',
      consecutiveAbnormalRounds: 2,
      consecutiveHealthyRounds: 0,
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
        status: 'suspected_cross_border_restricted',
        lastCheckedAt: 100,
      },
    ]);
    expect(rolled.status).toBe('suspected_cross_border_restricted');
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
      '本计划未配置海外对照探针，无法区分机器故障与跨境受限',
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
    expect(r.candidateStatus).toBe('suspected_cross_border_restricted');
    expect(r.confirmedStatus).toBe('suspected_cross_border_restricted');
    expect(r.explanationText).toContain('对照目标正常');
  });

  it('blocks S3 when domestic control is missing or false, and handles multi-provider CN ISP controls cleanly', () => {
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

    // Missing domestic controls -> cannot classify as S3 (falls back to S4 partial_degraded at 33.33%)
    const missingControls = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: baseCrossBorderObs,
      controlHealthByGroup: { 'gp:overseas': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(missingControls.candidateStatus).toBe('partial_degraded');
    expect(missingControls.evidenceSummary.verifiedFailedCnIspGroups).toEqual([]);
    expect(missingControls.evidenceSummary.unverifiedFailedCnIspGroups).toEqual(['cn_ct', 'cn_cu']);

    // One CN ISP control false -> bt:cn_cu discarded, only 1 failed CN ISP left -> S4 partial_degraded
    const oneFalseControl = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: baseCrossBorderObs,
      controlHealthByGroup: { 'bt:cn_ct': true, 'bt:cn_cu': false, 'gp:overseas': true },
      prevState: null,
      thresholds: { ...baseThresholds, failConfirmRounds: 1 },
    });
    expect(oneFalseControl.candidateStatus).toBe('partial_degraded');
    expect(oneFalseControl.evidenceSummary.verifiedFailedCnIspGroups).toEqual(['cn_ct']);

    // Multi-provider: bt fails in cn_ct with control=true, sh also fails in cn_ct with missing control -> unverified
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
    expect(multiProviderUnverified.candidateStatus).toBe('partial_degraded');
    expect(multiProviderUnverified.evidenceSummary.verifiedFailedCnIspGroups).toEqual(['cn_cu']);

    // Multi-provider: bt fails in cn_ct (2 probes, control=true) and sh succeeds in cn_ct (1 probe, no control run) -> cn_ct is 33.33% group_failed and failing provider bt IS control-verified -> S3!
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
    expect(multiProviderFailingVerified.candidateStatus).toBe('suspected_cross_border_restricted');
    expect(multiProviderFailingVerified.evidenceSummary.verifiedFailedCnIspGroups).toEqual([
      'cn_ct',
      'cn_cu',
    ]);
  });

  it('classifies dual-stack single-side failures as partial_degraded with explicit IPv4/IPv6 Chinese labels', () => {
    // IPv4 failed (0/1) while IPv6 succeeded (4/4) -> overall 80% & group 80%, still partial_degraded due to dual-stack split!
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

    // IPv6 failed (0/1) while IPv4 succeeded (1/1)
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
      '本计划未配置海外对照探针，无法区分机器故障与跨境受限',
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
      '本计划未配置海外对照探针，无法区分机器故障与跨境受限',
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

    // 1 overseas OK + 1 cn_ct fail + 1 other fail -> 'other' is NOT a CN ISP -> S4 partial_degraded, not S3
    const otherNotCn = evaluateNodeVerdict({
      probeCapability: 'tcp_supported',
      observations: [
        { checkType: 'tcping', probeGroup: 'overseas', providerAccountId: 'gp', success: true, errorClass: 'none', ipVersion: 4 },
        { checkType: 'tcping', probeGroup: 'cn_ct', providerAccountId: 'bt', success: false, errorClass: 'target_unreachable', ipVersion: 4 },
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

    // Escalation chain: partial_degraded -> suspected_cross_border_restricted -> endpoint_unreachable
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
    expect(crossBorderUpgrade.confirmedStatus).toBe('suspected_cross_border_restricted');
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
      suspected_cross_border_restricted: 4,
      partial_degraded: 3,
      healthy: 2,
      check_error_indeterminate: 1,
      unsupported_protocol: 0,
    });

    const orderedDesc: NodePlanStateRow['status'][] = [
      'endpoint_unreachable',
      'suspected_cross_border_restricted',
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
});
