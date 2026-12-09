import { describe, expect, it } from 'vitest';
import {
  BillingModelSchema,
  CheckTypeSchema,
  DualStackPolicySchema,
  GfwBlockScopeSchema,
  IpProtocolSchema,
  IpProtocolSourceSchema,
  IpVersionOverrideSchema,
  Ipv6ModeSchema,
  NodeStatusSchema,
  NodeStatusValues,
  NormalizedObservationSchema,
  ObservationErrorClassSchema,
  PlanDualStackPolicySchema,
  PollingConfigSchema,
  ProbeCapabilitySchema,
  ProbeGroupSchema,
  StagesConfigSchema,
  ThresholdsSchema,
  TransportFamilySchema,
  VerdictObservationSchema,
  normalizeNodeStatus,
  type BillingModel,
  type CheckType,
  type DualStackPolicy,
  type GfwBlockScope,
  type IpProtocol,
  type IpProtocolSource,
  type IpVersionOverride,
  type Ipv6Mode,
  type NodeStatus,
  type NormalizedObservation,
  type ObservationErrorClass,
  type PlanDualStackPolicy,
  type ProbeCapability,
  type ProbeGroup,
  type TransportFamily,
  type VerdictObservation,
} from '../src/index';

describe('shared domain schemas and defaults', () => {
  it('applies exact spec defaults for ThresholdsSchema (including V0.2.1 fields)', () => {
    expect(ThresholdsSchema.parse({})).toEqual({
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
    });

    expect(
      ThresholdsSchema.safeParse({ cnBlockedMaxSuccessRatePct: 101 }).success,
    ).toBe(false);
    expect(
      ThresholdsSchema.safeParse({ dualStackPolicy: 'invalid_policy' }).success,
    ).toBe(false);
  });

  it('applies exact defaults for PollingConfigSchema', () => {
    expect(PollingConfigSchema.parse({})).toEqual({
      pollIntervalSec: 15,
      maxPollAttempts: 10,
      deadlineSec: 300,
      chunkSize: 8,
      queueSaverMode: false,
    });
  });

  it('validates StagesConfigSchema primary and review pipelines', () => {
    expect(StagesConfigSchema.parse({})).toEqual({
      primary: [],
      review: [],
      enableControlCheckOnFailure: true,
    });

    const parsed = StagesConfigSchema.parse({
      primary: [
        {
          providerAccountId: 'prov_globalping',
          checkTypes: ['tcping'],
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
        },
      ],
      review: [
        {
          providerAccountId: 'prov_bt',
          checkTypes: ['tcping', 'icmp_ping'],
          probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 1 },
        },
      ],
      enableControlCheckOnFailure: true,
    });

    expect(parsed.primary).toHaveLength(1);
    expect(parsed.review).toHaveLength(1);
  });

  it('validates canonical domain enums, normalizes legacy suspected_cross_border_restricted to gfw_blocked, and validates V0.2.1 enums', () => {
    expect(NodeStatusValues).toContain('gfw_blocked');
    expect(NodeStatusValues as readonly string[]).not.toContain(
      'suspected_cross_border_restricted',
    );

    const status: NodeStatus = NodeStatusSchema.parse('gfw_blocked');
    const legacyParsed: NodeStatus = NodeStatusSchema.parse('suspected_cross_border_restricted');
    expect(legacyParsed).toBe('gfw_blocked');
    expect(normalizeNodeStatus('suspected_cross_border_restricted')).toBe('gfw_blocked');
    expect(normalizeNodeStatus('gfw_blocked')).toBe('gfw_blocked');
    expect(normalizeNodeStatus('healthy')).toBe('healthy');
    expect(normalizeNodeStatus('nonexistent_status')).toBe('check_error_indeterminate');
    expect(NodeStatusSchema.safeParse('nonexistent_status').success).toBe(false);

    const checkType: CheckType = CheckTypeSchema.parse('tls_sni');
    const billingModel: BillingModel = BillingModelSchema.parse('free_rate_limited');
    const probeGroup: ProbeGroup = ProbeGroupSchema.parse('cn_ct');
    const errorClass: ObservationErrorClass = ObservationErrorClassSchema.parse('target_unreachable');
    const capability: ProbeCapability = ProbeCapabilitySchema.parse('tcp_supported');
    const family: TransportFamily = TransportFamilySchema.parse('tcp');

    const gfwScope: GfwBlockScope = GfwBlockScopeSchema.parse('port_blocked');
    const ipProtocol: IpProtocol = IpProtocolSchema.parse('dual_stack');
    const ipSource: IpProtocolSource = IpProtocolSourceSchema.parse('dns_aaaa_only');
    const ipOverride: IpVersionOverride = IpVersionOverrideSchema.parse('dual');
    const dualPolicy: DualStackPolicy = DualStackPolicySchema.parse('dual_both');
    const planDualPolicy: PlanDualStackPolicy = PlanDualStackPolicySchema.parse('inherit');
    const ipv6Mode: Ipv6Mode = Ipv6ModeSchema.parse('literal_pass_through');

    expect([
      status,
      checkType,
      billingModel,
      probeGroup,
      errorClass,
      capability,
      family,
      gfwScope,
      ipProtocol,
      ipSource,
      ipOverride,
      dualPolicy,
      planDualPolicy,
      ipv6Mode,
    ]).toEqual([
      'gfw_blocked',
      'tls_sni',
      'free_rate_limited',
      'cn_ct',
      'target_unreachable',
      'tcp_supported',
      'tcp',
      'port_blocked',
      'dual_stack',
      'dns_aaaa_only',
      'dual',
      'dual_both',
      'inherit',
      'literal_pass_through',
    ]);

    expect(GfwBlockScopeSchema.options).toEqual([
      'none',
      'port_blocked',
      'ip_blocked',
      'indeterminate_icmp_disabled',
    ]);
    expect(IpProtocolSchema.options).toEqual(['ipv4', 'ipv6', 'dual_stack', 'unknown']);
    expect(IpProtocolSourceSchema.options).toEqual([
      'literal',
      'dns_a_only',
      'dns_aaaa_only',
      'dns_dual_stack',
      'heuristic_v6',
      'heuristic_v4',
      'manual_override',
      'unknown',
    ]);
    expect(IpVersionOverrideSchema.options).toEqual(['auto', 'ipv4', 'ipv6', 'dual']);
    expect(DualStackPolicySchema.options).toEqual(['dual_both', 'prefer_ipv4', 'prefer_ipv6']);
    expect(Ipv6ModeSchema.options).toEqual(['disabled', 'literal_pass_through', 'native_param']);

    const normalized: NormalizedObservation = NormalizedObservationSchema.parse({
      probeCode: 'gp-1',
      probeGroup: 'overseas',
      success: true,
      errorClass: 'none',
    });
    expect(normalized.connectedIpKnown).toBe(true);

    const verdictObs: VerdictObservation = VerdictObservationSchema.parse({
      probeCode: 'gp-1',
      probeGroup: 'overseas',
      success: true,
      errorClass: 'none',
      checkType: 'tcping',
      providerAccountId: 'prov_globalping',
    });
    expect(verdictObs.checkType).toBe('tcping');
    expect(verdictObs.providerAccountId).toBe('prov_globalping');
  });
});

