import { z } from 'zod';
import {
  CfPlanSchema,
  CheckStrategySchema,
  DualStackPolicySchema,
  ProviderTypeSchema,
  type CfPlan,
  type DualStackPolicy,
  type ProviderType,
  type TrafficLightStatus,
} from '../types/domain';

const FLOAT_EPSILON = 1e-9;

export const QUEUE_OPS_PER_MESSAGE = 3;
export const CRON_REQUESTS_PER_DAY = 1440;
export const DAYS_PER_MONTH = 30;
export const MINUTES_PER_DAY = 1440;
export const DEFAULT_GFW_BLOCK_DIAGNOSE_RATIO = 0.05;
export const GFW_DIAGNOSE_CN_ICMP_PROBES = 2;
export const GFW_DIAGNOSE_OVERSEAS_ICMP_PROBES = 1;
export const GFW_DIAGNOSE_ICMP_PROBES_PER_TARGET =
  GFW_DIAGNOSE_CN_ICMP_PROBES + GFW_DIAGNOSE_OVERSEAS_ICMP_PROBES;
export const WORKER_DOH_ZERO_CREDITS_NOTE =
  'Worker DoH（Cloudflare / AliDNS）协议识别消耗 0 第三方拨测额度';

export const D1_WRITE_AMPLIFICATION = {
  /** probe_observations (table + 2 indexes) = 3 row writes per observation */
  observationRows: 3,
  /** check_tasks (table + 2 indexes) full lifecycle ≈ 12 row writes per task */
  taskLifecycleRows: 12,
  /** node_plan_states + node_current_states + node_batch_summaries ≈ 8 row writes per node/run */
  nodeSummaryRows: 8,
  /** Steady-state daily retention cleanup deletes yesterday's expired observations (3 rows/obs) */
  cleanupObservationRows: 3,
  /** Average D1 storage footprint per observation row including indexes (KB) */
  storageKbPerObservation: 0.45,
} as const;

export const CLOUDFLARE_LIMITS: Record<
  CfPlan,
  {
    queuesOpsDay: number;
    d1WritesDay: number;
    workersReqDay: number;
    d1StorageMb: number;
  }
> = {
  free: {
    queuesOpsDay: 10_000,
    d1WritesDay: 100_000,
    workersReqDay: 100_000,
    d1StorageMb: 500,
  },
  paid: {
    /** 1,000,000 included Queues ops/month averaged across 30 days */
    queuesOpsDay: Math.floor(1_000_000 / DAYS_PER_MONTH),
    /** 50,000,000 included D1 writes/month averaged across 30 days */
    d1WritesDay: Math.floor(50_000_000 / DAYS_PER_MONTH),
    /** 10,000,000 included Workers requests/month averaged across 30 days */
    workersReqDay: Math.floor(10_000_000 / DAYS_PER_MONTH),
    /** 5 GB (5,120 MB) included D1 storage */
    d1StorageMb: 5_120,
  },
};

export const GLOBALPING_HOURLY_LIMITS = {
  authenticated: 500,
  unauthenticated: 250,
} as const;

export const DEFAULT_PROVIDER_FINISH_SEC: Record<ProviderType, number> = {
  globalping: 8,
  bt_probe: 25,
  tcptest: 25,
  self_hosted: 0,
};

export const CostProviderEntrySchema = z.object({
  type: ProviderTypeSchema,
  probesPerRun: z.number().int().min(0).max(500).default(1),
  checkTypesCount: z.number().int().min(0).max(10).default(1),
  avgFinishSec: z.number().nonnegative().max(3600).optional(),
  authenticated: z.boolean().optional(),
  freeQuotaMonthly: z.number().nonnegative().optional(),
  unitPrice: z.number().nonnegative().optional(),
  currency: z.string().min(1).max(16).optional(),
});
export type CostProviderEntryInput = z.input<typeof CostProviderEntrySchema>;
export type CostProviderEntry = z.output<typeof CostProviderEntrySchema>;

export const CostPlanInputSchema = z.object({
  name: z.string().optional(),
  enabled: z.boolean().default(true),
  nodeCountOverride: z.number().int().min(0).optional(),
  runsPerDay: z.number().min(0).max(1440),
  strategy: CheckStrategySchema.default('quota_saver'),
  reviewTriggerRatio: z.number().min(0).max(1).default(0.1),
  chunkSize: z.number().int().min(1).max(100).default(8),
  pollIntervalSec: z.number().min(1).max(3600).default(15),
  maxPollAttempts: z.number().int().min(1).max(120).default(10),
  queueSaverMode: z.boolean().default(false),
  notifyMsgsPerRun: z.number().min(0).max(100).default(1),
  primaryProviders: z.array(CostProviderEntrySchema).default([]),
  reviewProviders: z.array(CostProviderEntrySchema).default([]),
});
export type CostPlanInput = z.input<typeof CostPlanInputSchema>;
export type ParsedCostPlanInput = z.output<typeof CostPlanInputSchema>;

function clampUnitRatio(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(1, Math.max(0, value));
}

export const CostEstimateInputSchema = z
  .object({
    nodeCount: z.number().int().min(0),
    dedupRatio: z.number().gt(0).max(1).default(1),
    cfPlan: CfPlanSchema.default('free'),
    retentionDays: z.number().int().min(1).max(365).default(14),
    avgUiReqDay: z.number().nonnegative().default(200),
    warnPct: z.number().min(1).max(100).default(60),
    dangerPct: z.number().min(1).max(100).default(85),
    dualStackNodeRatio: z.number().default(0).transform(clampUnitRatio),
    dualStackPolicy: DualStackPolicySchema.default('dual_both'),
    gfwBlockDiagnoseRatio: z.number().default(0).transform(clampUnitRatio),
    plans: z.array(CostPlanInputSchema).default([]),
  })
  .refine((v) => v.warnPct <= v.dangerPct, {
    message: 'warnPct must be less than or equal to dangerPct',
    path: ['warnPct'],
  });
export type CostEstimateInput = z.input<typeof CostEstimateInputSchema>;
export type ParsedCostEstimateInput = z.output<typeof CostEstimateInputSchema>;

export interface CloudflareQuotaEstimate {
  plan: CfPlan;
  effectiveTargets: number;
  submitMsgsDay: number;
  pollMsgsDay: number;
  finalizeMsgsDay: number;
  notifyMsgsDay: number;
  msgsDay: number;
  queuesOpsDay: number;
  queuesLimit: number;
  queuesPct: number;
  queuesStatus: TrafficLightStatus;
  dailyObs: number;
  dailyTasks: number;
  cleanupWritesDay: number;
  d1WritesDay: number;
  d1WritesLimit: number;
  d1WritesPct: number;
  d1WritesStatus: TrafficLightStatus;
  workersReqDay: number;
  workersReqLimit: number;
  workersReqPct: number;
  workersReqStatus: TrafficLightStatus;
  d1StorageMb: number;
  d1StorageLimitMb: number;
  d1StoragePct: number;
  d1StorageStatus: TrafficLightStatus;
  overallStatus: TrafficLightStatus;
}

export interface GlobalpingQuotaEstimate {
  authenticated: boolean;
  peakTestsPerRun: number;
  testsPerHour: number;
  hourlyLimit: number;
  hourlyUtilizationPct: number;
  peakUtilizationPct: number;
  utilizationPct: number;
  status: TrafficLightStatus;
}

export interface SelfHostedEstimate {
  apiCostMonthly: 0;
  dailyConnections: number;
  estimatedConnectionsPerMin: number;
}

export interface CreditProviderCostEstimate {
  primaryDailyCredits: number;
  reviewDailyCredits: number;
  diagnoseDailyCredits: number;
  dailyCredits: number;
  monthlyCredits: number;
  freeQuotaMonthly: number;
  billableCredits: number;
  unitPrice: number;
  monthlyCost: number;
  currency: string;
}

export interface ProvidersCostEstimate {
  globalping: GlobalpingQuotaEstimate;
  selfHosted: SelfHostedEstimate;
  btProbe: CreditProviderCostEstimate;
  tcptest: CreditProviderCostEstimate;
}

export interface DohCostSummary {
  thirdPartyCreditsPerDay: 0;
  thirdPartyCreditsMonthly: 0;
  note: string;
}

export interface CostDiagnosticsSummary {
  dualStackNodeRatio: number;
  dualStackPolicy: DualStackPolicy;
  dualStackMultiplier: number;
  gfwBlockDiagnoseRatio: number;
  gfwDiagnoseDailyIcmpProbes: number;
}

export interface CostEstimateOutput {
  cloudflare: CloudflareQuotaEstimate;
  providers: ProvidersCostEstimate;
  doh: DohCostSummary;
  diagnostics: CostDiagnosticsSummary;
  thresholds: {
    warnPct: number;
    dangerPct: number;
  };
  suggestions: string[];
}

/**
 * Recommended zero-cost preset ("一键套用：零成本推荐参数"):
 * - Cloudflare Workers Free tier
 * - Every 2 hours (12 runs/day), quota_saver strategy (10% review trigger)
 * - chunkSize=10, pollIntervalSec=60, queueSaverMode=true (0 polling queue ops)
 * - Globalping (free GitHub token 500/h) + Self-Hosted sentinel in primary, Self-Hosted 3-ISP review
 * - 14-day observation retention
 */
export const ZERO_COST_RECOMMENDED_PRESET: CostEstimateInput = {
  nodeCount: 50,
  dedupRatio: 1,
  cfPlan: 'free',
  retentionDays: 14,
  avgUiReqDay: 200,
  warnPct: 60,
  dangerPct: 85,
  dualStackNodeRatio: 0,
  dualStackPolicy: 'dual_both',
  gfwBlockDiagnoseRatio: DEFAULT_GFW_BLOCK_DIAGNOSE_RATIO,
  plans: [
    {
      name: '零成本推荐主计划（每 2 小时）',
      enabled: true,
      runsPerDay: 12,
      strategy: 'quota_saver',
      reviewTriggerRatio: 0.1,
      chunkSize: 10,
      pollIntervalSec: 60,
      maxPollAttempts: 5,
      queueSaverMode: true,
      notifyMsgsPerRun: 1,
      primaryProviders: [
        {
          type: 'globalping',
          probesPerRun: 1,
          checkTypesCount: 1,
          avgFinishSec: 8,
          authenticated: true,
        },
        {
          type: 'self_hosted',
          probesPerRun: 1,
          checkTypesCount: 1,
        },
      ],
      reviewProviders: [
        {
          type: 'self_hosted',
          probesPerRun: 3,
          checkTypesCount: 2,
        },
      ],
    },
  ],
};

function round4(value: number): number {
  if (!Number.isFinite(value) || value === 0) {
    return 0;
  }
  const rounded = Math.round(value * 10_000) / 10_000;
  return Object.is(rounded, -0) ? 0 : rounded;
}

function safeCeil(value: number): number {
  if (value <= 0) {
    return 0;
  }
  return Math.ceil(value - FLOAT_EPSILON);
}

function computeEffectiveTargets(nodeCount: number, dedupRatio: number): number {
  if (nodeCount <= 0) {
    return 0;
  }
  return Math.max(1, safeCeil(nodeCount * dedupRatio));
}

function computeUtilizationPct(value: number, limit: number): number {
  if (limit <= 0 || value <= 0) {
    return 0;
  }
  return (value * 100) / limit;
}

export function classifyTrafficLight(
  utilizationPct: number,
  warnPct = 60,
  dangerPct = 85,
): TrafficLightStatus {
  if (utilizationPct > dangerPct) {
    return 'red';
  }
  if (utilizationPct >= warnPct) {
    return 'yellow';
  }
  return 'green';
}

const TRAFFIC_LIGHT_SEVERITY: Record<TrafficLightStatus, number> = {
  green: 0,
  yellow: 1,
  red: 2,
};

export function worstTrafficLight(statuses: readonly TrafficLightStatus[]): TrafficLightStatus {
  let worst: TrafficLightStatus = 'green';
  for (const status of statuses) {
    if (TRAFFIC_LIGHT_SEVERITY[status] > TRAFFIC_LIGHT_SEVERITY[worst]) {
      worst = status;
    }
  }
  return worst;
}

export function estimateProviderPollCount(
  providerType: ProviderType,
  pollIntervalSec: number,
  maxPollAttempts: number,
  avgFinishSec?: number,
): number {
  if (providerType === 'self_hosted') {
    return 0;
  }
  const safeInterval = Math.max(1, pollIntervalSec);
  const safeMaxAttempts = Math.max(1, Math.floor(maxPollAttempts));
  const finishSec = avgFinishSec ?? DEFAULT_PROVIDER_FINISH_SEC[providerType];
  const estimated = Math.max(1, safeCeil(finishSec / safeInterval));
  return Math.min(safeMaxAttempts, estimated);
}

interface CreditAccumulator {
  primaryDailyCredits: number;
  reviewDailyCredits: number;
  diagnoseDailyCredits: number;
  freeQuotaMonthly?: number;
  unitPrice?: number;
  currency?: string;
}

function absorbCreditAccountMeta(acc: CreditAccumulator, entry: CostProviderEntry): void {
  if (entry.freeQuotaMonthly !== undefined) {
    acc.freeQuotaMonthly =
      acc.freeQuotaMonthly === undefined
        ? entry.freeQuotaMonthly
        : Math.max(acc.freeQuotaMonthly, entry.freeQuotaMonthly);
  }
  if (entry.unitPrice !== undefined) {
    acc.unitPrice =
      acc.unitPrice === undefined ? entry.unitPrice : Math.max(acc.unitPrice, entry.unitPrice);
  }
  if (entry.currency !== undefined && acc.currency === undefined) {
    acc.currency = entry.currency;
  }
}

function finalizeCreditEstimate(acc: CreditAccumulator): CreditProviderCostEstimate {
  const dailyCreditsRaw =
    acc.primaryDailyCredits + acc.reviewDailyCredits + acc.diagnoseDailyCredits;
  const monthlyCreditsRaw = dailyCreditsRaw * DAYS_PER_MONTH;
  const freeQuotaMonthly = acc.freeQuotaMonthly ?? 0;
  const unitPrice = acc.unitPrice ?? 0;
  const billableCreditsRaw = Math.max(0, monthlyCreditsRaw - freeQuotaMonthly);
  const monthlyCostRaw = billableCreditsRaw * unitPrice;

  return {
    primaryDailyCredits: round4(acc.primaryDailyCredits),
    reviewDailyCredits: round4(acc.reviewDailyCredits),
    diagnoseDailyCredits: round4(acc.diagnoseDailyCredits),
    dailyCredits: round4(dailyCreditsRaw),
    monthlyCredits: round4(monthlyCreditsRaw),
    freeQuotaMonthly: round4(freeQuotaMonthly),
    billableCredits: round4(billableCreditsRaw),
    unitPrice: round4(unitPrice),
    monthlyCost: round4(monthlyCostRaw),
    currency: acc.currency ?? 'CNY',
  };
}

function pickDiagnoseProvider(
  pool: readonly CostProviderEntry[],
  preferredOrder: readonly ProviderType[],
): CostProviderEntry | null {
  for (const type of preferredOrder) {
    const found = pool.find((entry) => entry.type === type);
    if (found) return found;
  }
  return pool[0] ?? null;
}

export function estimateSystemCost(input: CostEstimateInput): CostEstimateOutput {
  const parsed = CostEstimateInputSchema.parse(input);
  const limits = CLOUDFLARE_LIMITS[parsed.cfPlan];
  const topEffectiveTargets = computeEffectiveTargets(parsed.nodeCount, parsed.dedupRatio);
  const dualStackMultiplier =
    parsed.dualStackPolicy === 'dual_both' ? 1 + parsed.dualStackNodeRatio : 1;
  const gfwDiagnoseRatio = parsed.gfwBlockDiagnoseRatio;

  let submitMsgsDayRaw = 0;
  let pollMsgsDayRaw = 0;
  let finalizeMsgsDayRaw = 0;
  let notifyMsgsDayRaw = 0;

  let dailyObsRaw = 0;
  let dailyTasksRaw = 0;
  let dailyNodeUpdatesRaw = 0;
  let gfwDiagnoseDailyIcmpProbesRaw = 0;

  let globalpingDailyTestsRaw = 0;
  let globalpingPeakTestsPerRunRaw = 0;
  const activeGlobalpingEntries: CostProviderEntry[] = [];
  const enabledGlobalpingEntries: CostProviderEntry[] = [];

  let selfHostedDailyConnectionsRaw = 0;

  const btAcc: CreditAccumulator = {
    primaryDailyCredits: 0,
    reviewDailyCredits: 0,
    diagnoseDailyCredits: 0,
  };
  const tcptestAcc: CreditAccumulator = {
    primaryDailyCredits: 0,
    reviewDailyCredits: 0,
    diagnoseDailyCredits: 0,
  };
  const btDisabledMeta: CreditAccumulator = {
    primaryDailyCredits: 0,
    reviewDailyCredits: 0,
    diagnoseDailyCredits: 0,
  };
  const tcptestDisabledMeta: CreditAccumulator = {
    primaryDailyCredits: 0,
    reviewDailyCredits: 0,
    diagnoseDailyCredits: 0,
  };

  let hasEligibleQueueSaverPlan = false;
  let hasNonQueueSaverAsyncPlan = false;
  let hasSmallChunkPlan = false;
  let hasFullStrategyWithReview = false;

  for (const plan of parsed.plans) {
    const planEntries = [...plan.primaryProviders, ...plan.reviewProviders];
    for (const entry of planEntries) {
      if (entry.type === 'bt_probe') {
        absorbCreditAccountMeta(plan.enabled ? btAcc : btDisabledMeta, entry);
      } else if (entry.type === 'tcptest') {
        absorbCreditAccountMeta(plan.enabled ? tcptestAcc : tcptestDisabledMeta, entry);
      } else if (entry.type === 'globalping' && plan.enabled) {
        enabledGlobalpingEntries.push(entry);
      }
    }

    if (!plan.enabled || plan.runsPerDay <= 0) {
      continue;
    }

    const betaEff = plan.strategy === 'full' ? 1 : plan.reviewTriggerRatio;
    const activePrimary = plan.primaryProviders.filter(
      (p) => p.probesPerRun > 0 && p.checkTypesCount > 0,
    );
    const activeReview =
      betaEff > 0
        ? plan.reviewProviders.filter((p) => p.probesPerRun > 0 && p.checkTypesCount > 0)
        : [];

    if (activePrimary.length === 0 && activeReview.length === 0) {
      continue;
    }

    const planNodeCount = plan.nodeCountOverride ?? parsed.nodeCount;
    const effectiveTargets = computeEffectiveTargets(planNodeCount, parsed.dedupRatio);
    if (effectiveTargets <= 0) {
      continue;
    }
    const effectiveFamilyTargets = effectiveTargets * dualStackMultiplier;

    const qSave = plan.queueSaverMode ? 1 : 0;

    if (plan.chunkSize < 10) {
      hasSmallChunkPlan = true;
    }
    if (plan.strategy === 'full' && activeReview.length > 0) {
      hasFullStrategyWithReview = true;
    }

    let planPrimarySubmitPerRun = 0;
    let planPrimaryPollPerRun = 0;
    let planReviewSubmitPerRun = 0;
    let planReviewPollPerRun = 0;
    let planDiagnoseSubmitPerRun = 0;
    let planDiagnosePollPerRun = 0;

    let planPrimaryObsPerTarget = 0;
    let planReviewObsPerTarget = 0;
    let planPrimaryTasksPerTarget = 0;
    let planReviewTasksPerTarget = 0;

    let planGlobalpingPrimaryTests = 0;
    let planGlobalpingReviewTests = 0;
    let planGlobalpingDiagnoseDailyTests = 0;
    let planHasAsyncProvider = false;

    for (const provider of activePrimary) {
      const taskCount = effectiveFamilyTargets * provider.checkTypesCount;
      const chunks = safeCeil(taskCount / plan.chunkSize);
      const pollCount = estimateProviderPollCount(
        provider.type,
        plan.pollIntervalSec,
        plan.maxPollAttempts,
        provider.avgFinishSec,
      );
      if (pollCount > 0) {
        planHasAsyncProvider = true;
      }

      planPrimarySubmitPerRun += chunks;
      planPrimaryPollPerRun += chunks * (1 - qSave) * pollCount;

      const obsPerTarget = provider.probesPerRun * provider.checkTypesCount;
      planPrimaryObsPerTarget += obsPerTarget;
      planPrimaryTasksPerTarget += provider.checkTypesCount;

      const probeCallsPerRun = effectiveFamilyTargets * obsPerTarget;
      if (provider.type === 'globalping') {
        activeGlobalpingEntries.push(provider);
        planGlobalpingPrimaryTests += probeCallsPerRun;
      } else if (provider.type === 'self_hosted') {
        selfHostedDailyConnectionsRaw += plan.runsPerDay * probeCallsPerRun;
      } else if (provider.type === 'bt_probe') {
        btAcc.primaryDailyCredits += plan.runsPerDay * probeCallsPerRun;
      } else if (provider.type === 'tcptest') {
        tcptestAcc.primaryDailyCredits += plan.runsPerDay * probeCallsPerRun;
      }
    }

    for (const provider of activeReview) {
      const taskCount = effectiveFamilyTargets * provider.checkTypesCount;
      const chunks = safeCeil(taskCount / plan.chunkSize);
      const pollCount = estimateProviderPollCount(
        provider.type,
        plan.pollIntervalSec,
        plan.maxPollAttempts,
        provider.avgFinishSec,
      );
      if (pollCount > 0) {
        planHasAsyncProvider = true;
      }

      planReviewSubmitPerRun += betaEff * chunks;
      planReviewPollPerRun += betaEff * chunks * (1 - qSave) * pollCount;

      const obsPerTarget = provider.probesPerRun * provider.checkTypesCount;
      planReviewObsPerTarget += betaEff * obsPerTarget;
      planReviewTasksPerTarget += betaEff * provider.checkTypesCount;

      const probeCallsPerRun = effectiveFamilyTargets * obsPerTarget;
      if (provider.type === 'globalping') {
        activeGlobalpingEntries.push(provider);
        planGlobalpingReviewTests += probeCallsPerRun;
      } else if (provider.type === 'self_hosted') {
        selfHostedDailyConnectionsRaw += plan.runsPerDay * betaEff * probeCallsPerRun;
      } else if (provider.type === 'bt_probe') {
        btAcc.reviewDailyCredits += plan.runsPerDay * betaEff * probeCallsPerRun;
      } else if (provider.type === 'tcptest') {
        tcptestAcc.reviewDailyCredits += plan.runsPerDay * betaEff * probeCallsPerRun;
      }
    }

    // On-demand GFW block scope diagnosis (Spec §5.4 / §8.2):
    // 2 CN ICMP + 1 overseas ICMP = 3 probes on confirmed GFW-blocked targets only.
    let planDiagnoseDailyObs = 0;
    let planDiagnoseDailyTasks = 0;
    if (gfwDiagnoseRatio > 0) {
      const pool = [...activeReview, ...activePrimary];
      const cnDiagProvider = pickDiagnoseProvider(pool, [
        'self_hosted',
        'bt_probe',
        'tcptest',
        'globalping',
      ]);
      const overseasDiagProvider = pickDiagnoseProvider(pool, [
        'globalping',
        'self_hosted',
        'bt_probe',
        'tcptest',
      ]);

      if (cnDiagProvider && overseasDiagProvider) {
        const diagTargetsPerRun = effectiveFamilyTargets * gfwDiagnoseRatio;
        const diagTargetsDay = plan.runsPerDay * diagTargetsPerRun;
        const diagIcmpProbesDay = diagTargetsDay * GFW_DIAGNOSE_ICMP_PROBES_PER_TARGET;
        gfwDiagnoseDailyIcmpProbesRaw += diagIcmpProbesDay;
        planDiagnoseDailyObs = diagIcmpProbesDay;

        const legs: Array<{ provider: CostProviderEntry; probes: number }> =
          cnDiagProvider.type === overseasDiagProvider.type
            ? [{ provider: cnDiagProvider, probes: GFW_DIAGNOSE_ICMP_PROBES_PER_TARGET }]
            : [
                { provider: cnDiagProvider, probes: GFW_DIAGNOSE_CN_ICMP_PROBES },
                { provider: overseasDiagProvider, probes: GFW_DIAGNOSE_OVERSEAS_ICMP_PROBES },
              ];

        planDiagnoseDailyTasks = diagTargetsDay * legs.length;

        for (const leg of legs) {
          const chunks = safeCeil(effectiveFamilyTargets / plan.chunkSize);
          const pollCount = estimateProviderPollCount(
            leg.provider.type,
            plan.pollIntervalSec,
            plan.maxPollAttempts,
            leg.provider.avgFinishSec,
          );
          if (pollCount > 0) {
            planHasAsyncProvider = true;
          }
          planDiagnoseSubmitPerRun += gfwDiagnoseRatio * chunks;
          planDiagnosePollPerRun += gfwDiagnoseRatio * chunks * (1 - qSave) * pollCount;

          const legCallsDay = diagTargetsDay * leg.probes;
          if (leg.provider.type === 'globalping') {
            activeGlobalpingEntries.push(leg.provider);
            planGlobalpingDiagnoseDailyTests += legCallsDay;
          } else if (leg.provider.type === 'self_hosted') {
            selfHostedDailyConnectionsRaw += legCallsDay;
          } else if (leg.provider.type === 'bt_probe') {
            btAcc.diagnoseDailyCredits += legCallsDay;
          } else if (leg.provider.type === 'tcptest') {
            tcptestAcc.diagnoseDailyCredits += legCallsDay;
          }
        }
      }
    }

    if (planHasAsyncProvider && !plan.queueSaverMode) {
      hasNonQueueSaverAsyncPlan = true;
      if (plan.pollIntervalSec >= 60) {
        hasEligibleQueueSaverPlan = true;
      }
    }

    submitMsgsDayRaw +=
      plan.runsPerDay * (planPrimarySubmitPerRun + planReviewSubmitPerRun + planDiagnoseSubmitPerRun);
    pollMsgsDayRaw +=
      plan.runsPerDay * (planPrimaryPollPerRun + planReviewPollPerRun + planDiagnosePollPerRun);
    finalizeMsgsDayRaw += plan.runsPerDay * 1;
    notifyMsgsDayRaw += plan.runsPerDay * plan.notifyMsgsPerRun;

    dailyObsRaw +=
      plan.runsPerDay *
        effectiveFamilyTargets *
        (planPrimaryObsPerTarget + planReviewObsPerTarget) +
      planDiagnoseDailyObs;
    dailyTasksRaw +=
      plan.runsPerDay *
        effectiveFamilyTargets *
        (planPrimaryTasksPerTarget + planReviewTasksPerTarget) +
      planDiagnoseDailyTasks;
    dailyNodeUpdatesRaw += plan.runsPerDay * planNodeCount;

    globalpingDailyTestsRaw +=
      plan.runsPerDay * (planGlobalpingPrimaryTests + betaEff * planGlobalpingReviewTests) +
      planGlobalpingDiagnoseDailyTests;
    globalpingPeakTestsPerRunRaw += planGlobalpingPrimaryTests + planGlobalpingReviewTests;
  }

  // Fallback account metadata from disabled plans only when no enabled plan provided it
  if (btAcc.freeQuotaMonthly === undefined) {
    btAcc.freeQuotaMonthly = btDisabledMeta.freeQuotaMonthly;
  }
  if (btAcc.unitPrice === undefined) {
    btAcc.unitPrice = btDisabledMeta.unitPrice;
  }
  if (btAcc.currency === undefined) {
    btAcc.currency = btDisabledMeta.currency;
  }
  if (tcptestAcc.freeQuotaMonthly === undefined) {
    tcptestAcc.freeQuotaMonthly = tcptestDisabledMeta.freeQuotaMonthly;
  }
  if (tcptestAcc.unitPrice === undefined) {
    tcptestAcc.unitPrice = tcptestDisabledMeta.unitPrice;
  }
  if (tcptestAcc.currency === undefined) {
    tcptestAcc.currency = tcptestDisabledMeta.currency;
  }

  // Dimension 1: Cloudflare quota calculations
  const msgsDayRaw = submitMsgsDayRaw + pollMsgsDayRaw + finalizeMsgsDayRaw + notifyMsgsDayRaw;
  const queuesOpsDayRaw = msgsDayRaw * QUEUE_OPS_PER_MESSAGE;
  const cleanupWritesDayRaw = D1_WRITE_AMPLIFICATION.cleanupObservationRows * dailyObsRaw;
  const d1WritesDayRaw =
    D1_WRITE_AMPLIFICATION.observationRows * dailyObsRaw +
    D1_WRITE_AMPLIFICATION.taskLifecycleRows * dailyTasksRaw +
    D1_WRITE_AMPLIFICATION.nodeSummaryRows * dailyNodeUpdatesRaw +
    cleanupWritesDayRaw;
  const workersReqDayRaw = CRON_REQUESTS_PER_DAY + msgsDayRaw + parsed.avgUiReqDay;
  const d1StorageMbRaw =
    (dailyObsRaw * parsed.retentionDays * D1_WRITE_AMPLIFICATION.storageKbPerObservation) / 1024;

  const queuesPctRaw = computeUtilizationPct(queuesOpsDayRaw, limits.queuesOpsDay);
  const d1WritesPctRaw = computeUtilizationPct(d1WritesDayRaw, limits.d1WritesDay);
  const workersReqPctRaw = computeUtilizationPct(workersReqDayRaw, limits.workersReqDay);
  const d1StoragePctRaw = computeUtilizationPct(d1StorageMbRaw, limits.d1StorageMb);

  const queuesStatus = classifyTrafficLight(queuesPctRaw, parsed.warnPct, parsed.dangerPct);
  const d1WritesStatus = classifyTrafficLight(d1WritesPctRaw, parsed.warnPct, parsed.dangerPct);
  const workersReqStatus = classifyTrafficLight(workersReqPctRaw, parsed.warnPct, parsed.dangerPct);
  const d1StorageStatus = classifyTrafficLight(d1StoragePctRaw, parsed.warnPct, parsed.dangerPct);
  const overallStatus = worstTrafficLight([
    queuesStatus,
    d1WritesStatus,
    workersReqStatus,
    d1StorageStatus,
  ]);

  // Dimension 2: Globalping, Self-Hosted, BT Probe, TCPTest
  const gpMetaEntries =
    activeGlobalpingEntries.length > 0 ? activeGlobalpingEntries : enabledGlobalpingEntries;
  const globalpingAuthenticated =
    gpMetaEntries.length > 0 && gpMetaEntries.every((e) => e.authenticated === true);
  const globalpingHourlyLimit = globalpingAuthenticated
    ? GLOBALPING_HOURLY_LIMITS.authenticated
    : GLOBALPING_HOURLY_LIMITS.unauthenticated;
  const globalpingTestsPerHourRaw = globalpingDailyTestsRaw / 24;
  const globalpingHourlyPctRaw = computeUtilizationPct(
    globalpingTestsPerHourRaw,
    globalpingHourlyLimit,
  );
  const globalpingPeakPctRaw = computeUtilizationPct(
    globalpingPeakTestsPerRunRaw,
    globalpingHourlyLimit,
  );
  const globalpingUtilPctRaw = Math.max(globalpingHourlyPctRaw, globalpingPeakPctRaw);
  const globalpingStatus = classifyTrafficLight(
    globalpingUtilPctRaw,
    parsed.warnPct,
    parsed.dangerPct,
  );

  const btProbe = finalizeCreditEstimate(btAcc);
  const tcptest = finalizeCreditEstimate(tcptestAcc);

  // Actionable Chinese optimization suggestions for yellow/red metrics
  const suggestions: string[] = [];
  const addSuggestion = (msg: string) => {
    if (!suggestions.includes(msg)) {
      suggestions.push(msg);
    }
  };

  if (queuesStatus !== 'green') {
    const beforeQueueSuggestions = suggestions.length;
    if (hasEligibleQueueSaverPlan) {
      addSuggestion(
        '检测到轮询间隔 ≥ 60s，建议开启省队列模式（queueSaverMode），可将轮询 Queues 消息降至 0。',
      );
    } else if (hasNonQueueSaverAsyncPlan) {
      addSuggestion(
        'Queues 配额占用较高，建议拉长轮询/检测周期，或将轮询间隔调至 ≥ 60s 并开启省队列模式（queueSaverMode）。',
      );
    }
    if (hasSmallChunkPlan) {
      addSuggestion('当前分片大小（chunkSize）偏小，建议调大至 10–15 以减少 Queues 分片消息数。');
    }
    if (queuesStatus === 'red' && parsed.cfPlan === 'free') {
      addSuggestion(
        'Cloudflare Free Queues 每日配额（10,000 ops/天）存在超限风险，建议一键套用零成本推荐参数或升级至 Workers Paid（$5/月）。',
      );
    } else if (queuesStatus === 'red' && parsed.cfPlan === 'paid') {
      addSuggestion(
        'Queues 每日操作数已超过 Workers Paid 套餐内日均包含额度，超出部分将按量计费，建议调大 chunkSize 或开启省队列模式。',
      );
    }
    if (suggestions.length === beforeQueueSuggestions) {
      addSuggestion('Queues 每日配额占用偏高，建议拉长计划执行周期或合并相近检测计划以减少消息总数。');
    }
  }

  if (d1WritesStatus !== 'green') {
    if (hasFullStrategyWithReview) {
      addSuggestion(
        'D1 每日写入行数偏高，建议将计划策略从 full 切换为 quota_saver（仅异常触发复核）以大幅降低写入量。',
      );
    } else {
      addSuggestion('D1 每日写入行数占用较高，建议拉长检测周期或减少单轮探针数与复核检测类型数。');
    }
    if (d1WritesStatus === 'red' && parsed.cfPlan === 'free') {
      addSuggestion(
        'Cloudflare Free D1 每日写入（100,000 行/天）存在超限风险，建议降低频率、套用零成本推荐参数或升级至 Workers Paid（$5/月）。',
      );
    }
  }

  if (workersReqStatus !== 'green') {
    if (workersReqStatus === 'red' && parsed.cfPlan === 'free') {
      addSuggestion(
        'Workers 每日请求数接近或超过 Free 上限（100,000 次/天），建议减少高频计划与队列消费次数，或升级至 Workers Paid（$5/月）。',
      );
    } else {
      addSuggestion('Workers 每日请求数占用偏高，建议拉长检测周期或开启省队列模式减少队列回调次数。');
    }
  }

  if (d1StorageStatus !== 'green') {
    if (parsed.retentionDays > 7) {
      addSuggestion(
        `D1 存储预估占用较高（当前保留 ${parsed.retentionDays} 天），建议缩短观测明细保留天数（如降至 7 天）以控制体积。`,
      );
    } else {
      addSuggestion('D1 存储预估占用较高，建议减少检测频率或单轮探针数，或升级至 Workers Paid（5 GB 起）。');
    }
  }

  if (globalpingStatus !== 'green') {
    if (!globalpingAuthenticated) {
      addSuggestion(
        'Globalping 未认证免费额度仅 250 tests/h，建议绑定免费 GitHub Token 提升至 500 tests/h，或拉长计划周期。',
      );
    } else {
      addSuggestion(
        'Globalping 速率接近或超过 500 tests/h 免费上限，建议拉长检测周期、减少单轮探针数，或分流部分节点至自建探针。',
      );
    }
  }

  return {
    cloudflare: {
      plan: parsed.cfPlan,
      effectiveTargets: topEffectiveTargets,
      submitMsgsDay: round4(submitMsgsDayRaw),
      pollMsgsDay: round4(pollMsgsDayRaw),
      finalizeMsgsDay: round4(finalizeMsgsDayRaw),
      notifyMsgsDay: round4(notifyMsgsDayRaw),
      msgsDay: round4(msgsDayRaw),
      queuesOpsDay: round4(queuesOpsDayRaw),
      queuesLimit: limits.queuesOpsDay,
      queuesPct: round4(queuesPctRaw),
      queuesStatus,
      dailyObs: round4(dailyObsRaw),
      dailyTasks: round4(dailyTasksRaw),
      cleanupWritesDay: round4(cleanupWritesDayRaw),
      d1WritesDay: round4(d1WritesDayRaw),
      d1WritesLimit: limits.d1WritesDay,
      d1WritesPct: round4(d1WritesPctRaw),
      d1WritesStatus,
      workersReqDay: round4(workersReqDayRaw),
      workersReqLimit: limits.workersReqDay,
      workersReqPct: round4(workersReqPctRaw),
      workersReqStatus,
      d1StorageMb: round4(d1StorageMbRaw),
      d1StorageLimitMb: limits.d1StorageMb,
      d1StoragePct: round4(d1StoragePctRaw),
      d1StorageStatus,
      overallStatus,
    },
    providers: {
      globalping: {
        authenticated: globalpingAuthenticated,
        peakTestsPerRun: round4(globalpingPeakTestsPerRunRaw),
        testsPerHour: round4(globalpingTestsPerHourRaw),
        hourlyLimit: globalpingHourlyLimit,
        hourlyUtilizationPct: round4(globalpingHourlyPctRaw),
        peakUtilizationPct: round4(globalpingPeakPctRaw),
        utilizationPct: round4(globalpingUtilPctRaw),
        status: globalpingStatus,
      },
      selfHosted: {
        apiCostMonthly: 0,
        dailyConnections: round4(selfHostedDailyConnectionsRaw),
        estimatedConnectionsPerMin: round4(selfHostedDailyConnectionsRaw / MINUTES_PER_DAY),
      },
      btProbe,
      tcptest,
    },
    doh: {
      thirdPartyCreditsPerDay: 0,
      thirdPartyCreditsMonthly: 0,
      note: WORKER_DOH_ZERO_CREDITS_NOTE,
    },
    diagnostics: {
      dualStackNodeRatio: round4(parsed.dualStackNodeRatio),
      dualStackPolicy: parsed.dualStackPolicy,
      dualStackMultiplier: round4(dualStackMultiplier),
      gfwBlockDiagnoseRatio: round4(gfwDiagnoseRatio),
      gfwDiagnoseDailyIcmpProbes: round4(gfwDiagnoseDailyIcmpProbesRaw),
    },
    thresholds: {
      warnPct: parsed.warnPct,
      dangerPct: parsed.dangerPct,
    },
    suggestions,
  };
}
