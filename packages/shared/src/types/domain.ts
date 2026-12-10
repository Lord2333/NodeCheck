import { z } from 'zod';

export const APP_SEMVER = '1.0.3' as const;
export const APP_VERSION = `V${APP_SEMVER}` as const;

export const NodeStatusValues = [
  'healthy',
  'partial_degraded',
  'gfw_blocked',
  'endpoint_unreachable',
  'check_error_indeterminate',
  'unsupported_protocol',
] as const;

export type NodeStatus = (typeof NodeStatusValues)[number];

export const LEGACY_NODE_STATUS_MAP: Readonly<Record<string, NodeStatus>> = {
  suspected_cross_border_restricted: 'gfw_blocked',
};

export function normalizeNodeStatus(raw: string): NodeStatus {
  const mapped = LEGACY_NODE_STATUS_MAP[raw] ?? raw;
  if ((NodeStatusValues as readonly string[]).includes(mapped)) {
    return mapped as NodeStatus;
  }
  return 'check_error_indeterminate';
}

export const NodeStatusSchema = z
  .enum([...NodeStatusValues, 'suspected_cross_border_restricted'] as const)
  .transform((value): NodeStatus =>
    value === 'suspected_cross_border_restricted' ? 'gfw_blocked' : value,
  );

export const GfwBlockScopeValues = [
  'none',
  'port_blocked',
  'ip_blocked',
  'indeterminate_icmp_disabled',
] as const;
export const GfwBlockScopeSchema = z.enum(GfwBlockScopeValues);
export type GfwBlockScope = z.infer<typeof GfwBlockScopeSchema>;

export const IpProtocolValues = ['ipv4', 'ipv6', 'dual_stack', 'unknown'] as const;
export const IpProtocolSchema = z.enum(IpProtocolValues);
export type IpProtocol = z.infer<typeof IpProtocolSchema>;

export const IpProtocolSourceValues = [
  'literal',
  'dns_a_only',
  'dns_aaaa_only',
  'dns_dual_stack',
  'heuristic_v6',
  'heuristic_v4',
  'manual_override',
  'unknown',
] as const;
export const IpProtocolSourceSchema = z.enum(IpProtocolSourceValues);
export type IpProtocolSource = z.infer<typeof IpProtocolSourceSchema>;

export const IpVersionOverrideValues = ['auto', 'ipv4', 'ipv6', 'dual'] as const;
export const IpVersionOverrideSchema = z.enum(IpVersionOverrideValues);
export type IpVersionOverride = z.infer<typeof IpVersionOverrideSchema>;

export const DualStackPolicyValues = ['dual_both', 'prefer_ipv4', 'prefer_ipv6'] as const;
export const DualStackPolicySchema = z.enum(DualStackPolicyValues);
export type DualStackPolicy = z.infer<typeof DualStackPolicySchema>;

export const PlanDualStackPolicyValues = [
  'inherit',
  'dual_both',
  'prefer_ipv4',
  'prefer_ipv6',
] as const;
export const PlanDualStackPolicySchema = z.enum(PlanDualStackPolicyValues);
export type PlanDualStackPolicy = z.infer<typeof PlanDualStackPolicySchema>;

export const Ipv6ModeValues = ['disabled', 'literal_pass_through', 'native_param'] as const;
export const Ipv6ModeSchema = z.enum(Ipv6ModeValues);
export type Ipv6Mode = z.infer<typeof Ipv6ModeSchema>;

export const CheckTypeValues = ['tcping', 'icmp_ping', 'dns', 'tls_sni'] as const;
export const CheckTypeSchema = z.enum(CheckTypeValues);
export type CheckType = z.infer<typeof CheckTypeSchema>;

export const BillingModelValues = [
  'free_rate_limited',
  'self_hosted_zero',
  'per_probe_credit',
] as const;
export const BillingModelSchema = z.enum(BillingModelValues);
export type BillingModel = z.infer<typeof BillingModelSchema>;

export const ProviderTypeValues = ['globalping', 'self_hosted', 'bt_probe', 'tcptest'] as const;
export const ProviderTypeSchema = z.enum(ProviderTypeValues);
export type ProviderType = z.infer<typeof ProviderTypeSchema>;

export const CheckStrategyValues = ['quota_saver', 'full'] as const;
export const CheckStrategySchema = z.enum(CheckStrategyValues);
export type CheckStrategy = z.infer<typeof CheckStrategySchema>;

export const CfPlanValues = ['free', 'paid'] as const;
export const CfPlanSchema = z.enum(CfPlanValues);
export type CfPlan = z.infer<typeof CfPlanSchema>;

export const TrafficLightStatusValues = ['green', 'yellow', 'red'] as const;
export const TrafficLightStatusSchema = z.enum(TrafficLightStatusValues);
export type TrafficLightStatus = z.infer<typeof TrafficLightStatusSchema>;

export const ProbeGroupValues = ['cn_ct', 'cn_cu', 'cn_cm', 'overseas', 'other'] as const;
export const ProbeGroupSchema = z.enum(ProbeGroupValues);
export type ProbeGroup = z.infer<typeof ProbeGroupSchema>;

export const ObservationErrorClassValues = [
  'none',
  'target_unreachable',
  'probe_error',
  'timeout',
] as const;
export const ObservationErrorClassSchema = z.enum(ObservationErrorClassValues);
export type ObservationErrorClass = z.infer<typeof ObservationErrorClassSchema>;

export const ProbeCapabilityValues = ['tcp_supported', 'udp_unsupported'] as const;
export const ProbeCapabilitySchema = z.enum(ProbeCapabilityValues);
export type ProbeCapability = z.infer<typeof ProbeCapabilitySchema>;

export const TransportFamilyValues = ['tcp', 'udp', 'unknown'] as const;
export const TransportFamilySchema = z.enum(TransportFamilyValues);
export type TransportFamily = z.infer<typeof TransportFamilySchema>;

export const IpVersionSchema = z.union([z.literal(4), z.literal(6)]).nullable();
export type IpVersion = z.infer<typeof IpVersionSchema>;

export interface NormalizedObservation {
  probeCode: string;
  probeGroup: ProbeGroup;
  probeLabel?: string | null;
  ipVersion?: 4 | 6 | null;
  resolvedIp?: string | null;
  connectedIpKnown?: boolean;
  success: boolean;
  lossPct?: number | null;
  rttMinMs?: number | null;
  rttAvgMs?: number | null;
  rttMaxMs?: number | null;
  tlsCertSubject?: string | null;
  errorClass: ObservationErrorClass;
  errorDetail?: string | null;
  observedAt?: number;
}

export const NormalizedObservationSchema = z.object({
  probeCode: z.string().min(1),
  probeGroup: ProbeGroupSchema,
  probeLabel: z.string().nullable().optional(),
  ipVersion: IpVersionSchema.optional(),
  resolvedIp: z.string().nullable().optional(),
  connectedIpKnown: z.boolean().default(true),
  success: z.boolean(),
  lossPct: z.number().min(0).max(100).nullable().optional(),
  rttMinMs: z.number().nonnegative().nullable().optional(),
  rttAvgMs: z.number().nonnegative().nullable().optional(),
  rttMaxMs: z.number().nonnegative().nullable().optional(),
  tlsCertSubject: z.string().nullable().optional(),
  errorClass: ObservationErrorClassSchema,
  errorDetail: z.string().nullable().optional(),
  observedAt: z.number().int().nonnegative().optional(),
});

export interface VerdictObservation extends NormalizedObservation {
  checkType: CheckType;
  providerAccountId: string;
}

export const VerdictObservationSchema = NormalizedObservationSchema.extend({
  checkType: CheckTypeSchema,
  providerAccountId: z.string().min(1),
});

export const ThresholdsSchema = z.object({
  failConfirmRounds: z.number().int().min(1).max(20).default(2),
  recoverConfirmRounds: z.number().int().min(1).max(20).default(2),
  minValidProbes: z.number().int().min(1).max(50).default(2),
  tcpMinSuccessRatePct: z.number().min(0).max(100).default(80),
  tcpUnreachableMaxSuccessRatePct: z.number().min(0).max(100).default(20),
  groupMinSuccessRatePct: z.number().min(0).max(100).default(50),
  crossBorderMinFailedCnIsps: z.number().int().min(1).max(3).default(2),
  mainlandFirstAvailability: z.boolean().default(true),
  cnBlockedMaxSuccessRatePct: z.number().min(0).max(100).default(20),
  enableGfwBlockScopeDiagnosis: z.boolean().default(true),
  dualStackPolicy: PlanDualStackPolicySchema.default('inherit'),
  requireControlForGfwBlocked: z.boolean().default(true),
});
export type Thresholds = z.infer<typeof ThresholdsSchema>;

export const PollingConfigSchema = z.object({
  pollIntervalSec: z.number().int().min(1).max(300).default(15),
  maxPollAttempts: z.number().int().min(1).max(60).default(10),
  deadlineSec: z.number().int().min(10).max(1800).default(300),
  chunkSize: z.number().int().min(1).max(15).default(8),
  queueSaverMode: z.boolean().default(false),
});
export type PollingConfig = z.infer<typeof PollingConfigSchema>;

export const ProbeSelectionSchema = z.object({
  groups: z.array(ProbeGroupSchema).optional(),
  probeCodes: z.array(z.string().min(1)).optional(),
  limitPerGroup: z.number().int().min(1).max(20).optional(),
  ipVersion: z.union([z.literal(4), z.literal(6), z.literal('auto')]).optional(),
});
export type ProbeSelection = z.infer<typeof ProbeSelectionSchema>;

export const StageProviderEntrySchema = z.object({
  providerAccountId: z.string().min(1),
  checkTypes: z.array(CheckTypeSchema).min(1),
  probeSelection: ProbeSelectionSchema,
});
export type StageProviderEntry = z.infer<typeof StageProviderEntrySchema>;

export const StagesConfigSchema = z.object({
  primary: z.array(StageProviderEntrySchema).default([]),
  review: z.array(StageProviderEntrySchema).default([]),
  enableControlCheckOnFailure: z.boolean().default(true),
});
export type StagesConfig = z.infer<typeof StagesConfigSchema>;

export type IspCellState = 'ok' | 'degraded' | 'fail' | 'untested' | 'probe_error';

export interface IspLatencyCell {
  state: IspCellState;
  avgRttMs: number | null;
  minRttMs: number | null;
  successRatePct: number | null;
  sampleCount: number;
  byIpVersion?: {
    v4?: { state: 'ok' | 'fail'; avgRttMs: number | null };
    v6?: { state: 'ok' | 'fail'; avgRttMs: number | null };
  };
}

export interface DashboardNodeLatencyItem {
  nodeId: string;
  name: string;
  host: string;
  port: number;
  groupName: string | null;
  tags: string[];
  ipProtocol: IpProtocol;
  status: NodeStatus | 'unchecked';
  gfwBlockScope: GfwBlockScope;
  remediationHint: string | null;
  explanationText: string | null;
  cnCt: IspLatencyCell;
  cnCu: IspLatencyCell;
  cnCm: IspLatencyCell;
  overseas: IspLatencyCell;
  lastCheckedAt: number | null;
}

