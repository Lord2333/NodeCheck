import { describe, expect, it } from 'vitest';
import {
  BillingModelSchema,
  CheckTypeSchema,
  NodeStatusSchema,
  NormalizedObservationSchema,
  ObservationErrorClassSchema,
  PollingConfigSchema,
  ProbeCapabilitySchema,
  ProbeGroupSchema,
  StagesConfigSchema,
  ThresholdsSchema,
  TransportFamilySchema,
  VerdictObservationSchema,
  type BillingModel,
  type CheckType,
  type NodeStatus,
  type NormalizedObservation,
  type ObservationErrorClass,
  type ProbeCapability,
  type ProbeGroup,
  type TransportFamily,
  type VerdictObservation,
} from '../src/index';

describe('shared domain schemas and defaults', () => {
  it('applies exact spec defaults for ThresholdsSchema', () => {
    expect(ThresholdsSchema.parse({})).toEqual({
      failConfirmRounds: 2,
      recoverConfirmRounds: 2,
      minValidProbes: 2,
      tcpMinSuccessRatePct: 80,
      tcpUnreachableMaxSuccessRatePct: 20,
      groupMinSuccessRatePct: 50,
      crossBorderMinFailedCnIsps: 2,
    });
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

  it('validates canonical domain enums and observation types', () => {
    const status: NodeStatus = NodeStatusSchema.parse('suspected_cross_border_restricted');
    const checkType: CheckType = CheckTypeSchema.parse('tls_sni');
    const billingModel: BillingModel = BillingModelSchema.parse('free_rate_limited');
    const probeGroup: ProbeGroup = ProbeGroupSchema.parse('cn_ct');
    const errorClass: ObservationErrorClass = ObservationErrorClassSchema.parse('target_unreachable');
    const capability: ProbeCapability = ProbeCapabilitySchema.parse('tcp_supported');
    const family: TransportFamily = TransportFamilySchema.parse('tcp');

    expect([status, checkType, billingModel, probeGroup, errorClass, capability, family]).toEqual([
      'suspected_cross_border_restricted',
      'tls_sni',
      'free_rate_limited',
      'cn_ct',
      'target_unreachable',
      'tcp_supported',
      'tcp',
    ]);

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
