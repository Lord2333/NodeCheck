import { describe, expect, it } from 'vitest';
import {
  CostEstimateInputSchema,
  ZERO_COST_RECOMMENDED_PRESET,
  classifyTrafficLight,
  estimateProviderPollCount,
  estimateSystemCost,
} from '../src/cost-calculator';
import * as sharedRoot from '../src/index';

describe('dual-dimension cost & quota calculator', () => {
  it('computes Cloudflare Free Queues ops (3x msgs), D1 indexed writes, Globalping hourly rate, and BT monthly cost', () => {
    const out = estimateSystemCost({
      nodeCount: 50,
      dedupRatio: 0.9,
      cfPlan: 'free',
      retentionDays: 14,
      avgUiReqDay: 200,
      plans: [
        {
          runsPerDay: 24,
          strategy: 'quota_saver',
          reviewTriggerRatio: 0.1,
          chunkSize: 8,
          pollIntervalSec: 15,
          maxPollAttempts: 10,
          queueSaverMode: false,
          primaryProviders: [
            {
              type: 'globalping',
              probesPerRun: 1,
              checkTypesCount: 1,
              avgFinishSec: 8,
              authenticated: true,
            },
            {
              type: 'bt_probe',
              probesPerRun: 1,
              checkTypesCount: 1,
              avgFinishSec: 25,
              freeQuotaMonthly: 2000,
              unitPrice: 0.005,
            },
          ],
          reviewProviders: [
            {
              type: 'bt_probe',
              probesPerRun: 3,
              checkTypesCount: 2,
              avgFinishSec: 25,
              freeQuotaMonthly: 2000,
              unitPrice: 0.005,
            },
          ],
        },
      ],
    });

    // effectiveTargets = ceil(50 * 0.9) = 45
    expect(out.cloudflare.effectiveTargets).toBe(45);

    // Primary chunks: globalping ceil(45/8)=6 with K=ceil(8/15)=1 => 12 msgs/run
    //                 bt_probe   ceil(45/8)=6 with K=ceil(25/15)=2 => 18 msgs/run
    // Review chunks:  bt_probe   ceil(45*2/8)=12 with K=2, beta=0.1 => 0.1*12*3 = 3.6 msgs/run
    // Finalize (1) + default notify (1) => 35.6 msgs/run * 24 = 854.4 msgs/day => 2563.2 ops/day
    expect(out.cloudflare.msgsDay).toBeCloseTo(854.4, 4);
    expect(out.cloudflare.queuesOpsDay).toBeCloseTo(2563.2, 4);
    expect(out.cloudflare.queuesOpsDay).toBeLessThan(10_000);
    expect(out.cloudflare.queuesStatus).toBe('green');

    // D1 writes:
    // obs/day = 24 * 45 * (1 + 1 + 0.1 * 6) = 2808
    // tasks/day = 24 * 45 * (1 + 1 + 0.1 * 2) = 2376
    // node summaries/day = 24 * 50 = 1200
    // writes = 3*2808 + 12*2376 + 8*1200 + 3*2808 (cleanup) = 54960
    expect(out.cloudflare.dailyObs).toBeCloseTo(2808, 4);
    expect(out.cloudflare.dailyTasks).toBeCloseTo(2376, 4);
    expect(out.cloudflare.cleanupWritesDay).toBeCloseTo(8424, 4);
    expect(out.cloudflare.d1WritesDay).toBeCloseTo(54_960, 4);
    expect(out.cloudflare.d1WritesDay).toBeLessThan(100_000);
    expect(out.cloudflare.d1WritesStatus).toBe('green');

    // Workers requests: 1440 + 854.4 + 200 = 2494.4
    expect(out.cloudflare.workersReqDay).toBeCloseTo(2494.4, 4);
    expect(out.cloudflare.workersReqStatus).toBe('green');

    // D1 storage: 2808 * 14 * 0.45 / 1024 = 17.27578125 MB
    expect(out.cloudflare.d1StorageMb).toBeCloseTo((2808 * 14 * 0.45) / 1024, 3);
    expect(out.cloudflare.d1StorageStatus).toBe('green');
    expect(out.cloudflare.overallStatus).toBe('green');

    // Globalping: 45 tests/run * 24 / 24 = 45 tests/h vs 500/h
    expect(out.providers.globalping.peakTestsPerRun).toBe(45);
    expect(out.providers.globalping.testsPerHour).toBeCloseTo(45, 0);
    expect(out.providers.globalping.hourlyLimit).toBe(500);
    expect(out.providers.globalping.status).toBe('green');

    // BT Probe: primary = 24*45*1 = 1080/day, review = 24*45*0.1*6 = 648/day => 1728/day, 51840/mo
    // freeQuotaMonthly is account-level (2000, not doubled across primary & review)
    expect(out.providers.btProbe.primaryDailyCredits).toBeCloseTo(1080, 4);
    expect(out.providers.btProbe.reviewDailyCredits).toBeCloseTo(648, 4);
    expect(out.providers.btProbe.dailyCredits).toBeCloseTo(1728, 4);
    expect(out.providers.btProbe.monthlyCredits).toBeCloseTo(51_840, 4);
    expect(out.providers.btProbe.monthlyCredits).toBeGreaterThan(0);
    expect(out.providers.btProbe.freeQuotaMonthly).toBe(2000);
    expect(out.providers.btProbe.billableCredits).toBeCloseTo(49_840, 4);
    expect(out.providers.btProbe.monthlyCost).toBeCloseTo(249.2, 4);
    expect(out.providers.btProbe.currency).toBe('CNY');

    // Recommended zero-cost preset produces all-green Cloudflare Free usage & zero API cost
    const saverOut = estimateSystemCost({
      ...ZERO_COST_RECOMMENDED_PRESET,
      nodeCount: 50,
      dedupRatio: 1,
    });
    expect(saverOut.cloudflare.overallStatus).toBe('green');
    expect(saverOut.providers.globalping.status).toBe('green');
    expect(saverOut.providers.selfHosted.apiCostMonthly).toBe(0);
    expect(saverOut.providers.btProbe.monthlyCost).toBe(0);
    expect(saverOut.suggestions).toEqual([]);
  });

  it('handles nodeCount: 0, disabled plans, and runsPerDay: 0 cleanly without phantom queue or D1 load', () => {
    const zeroNodes = estimateSystemCost({
      nodeCount: 0,
      dedupRatio: 1,
      cfPlan: 'free',
      retentionDays: 14,
      avgUiReqDay: 150,
      plans: [
        {
          runsPerDay: 24,
          strategy: 'full',
          chunkSize: 8,
          pollIntervalSec: 15,
          maxPollAttempts: 10,
          queueSaverMode: false,
          primaryProviders: [{ type: 'globalping', probesPerRun: 2, checkTypesCount: 1 }],
          reviewProviders: [
            { type: 'bt_probe', probesPerRun: 3, checkTypesCount: 2, unitPrice: 0.01 },
          ],
        },
      ],
    });

    expect(zeroNodes.cloudflare.effectiveTargets).toBe(0);
    expect(zeroNodes.cloudflare.msgsDay).toBe(0);
    expect(zeroNodes.cloudflare.queuesOpsDay).toBe(0);
    expect(zeroNodes.cloudflare.d1WritesDay).toBe(0);
    expect(zeroNodes.cloudflare.d1StorageMb).toBe(0);
    expect(zeroNodes.cloudflare.workersReqDay).toBe(1440 + 150);
    expect(zeroNodes.cloudflare.overallStatus).toBe('green');
    expect(zeroNodes.providers.globalping.peakTestsPerRun).toBe(0);
    expect(zeroNodes.providers.globalping.testsPerHour).toBe(0);
    expect(zeroNodes.providers.selfHosted.estimatedConnectionsPerMin).toBe(0);
    expect(zeroNodes.providers.btProbe.dailyCredits).toBe(0);
    expect(zeroNodes.providers.btProbe.monthlyCost).toBe(0);

    const disabledPlan = estimateSystemCost({
      nodeCount: 50,
      dedupRatio: 1,
      cfPlan: 'free',
      plans: [
        {
          enabled: false,
          runsPerDay: 48,
          strategy: 'full',
          primaryProviders: [{ type: 'globalping', probesPerRun: 2, checkTypesCount: 1 }],
          reviewProviders: [],
        },
        {
          enabled: true,
          runsPerDay: 0,
          strategy: 'full',
          primaryProviders: [{ type: 'bt_probe', probesPerRun: 3, checkTypesCount: 1 }],
          reviewProviders: [],
        },
      ],
    });
    expect(disabledPlan.cloudflare.queuesOpsDay).toBe(0);
    expect(disabledPlan.cloudflare.d1WritesDay).toBe(0);
    expect(disabledPlan.providers.globalping.testsPerHour).toBe(0);
    expect(disabledPlan.providers.btProbe.dailyCredits).toBe(0);
  });

  it('sets polling queue messages to 0 when queueSaverMode is true while keeping submit, finalize, and notify messages', () => {
    const basePlan = {
      runsPerDay: 24,
      strategy: 'quota_saver' as const,
      reviewTriggerRatio: 0.2,
      chunkSize: 10,
      pollIntervalSec: 10,
      maxPollAttempts: 10,
      notifyMsgsPerRun: 1,
      primaryProviders: [
        { type: 'bt_probe' as const, probesPerRun: 1, checkTypesCount: 1, avgFinishSec: 25 },
      ],
      reviewProviders: [
        { type: 'bt_probe' as const, probesPerRun: 3, checkTypesCount: 1, avgFinishSec: 25 },
      ],
    };

    const normal = estimateSystemCost({
      nodeCount: 50,
      dedupRatio: 1,
      cfPlan: 'free',
      plans: [{ ...basePlan, queueSaverMode: false }],
    });
    const saver = estimateSystemCost({
      nodeCount: 50,
      dedupRatio: 1,
      cfPlan: 'free',
      plans: [{ ...basePlan, queueSaverMode: true }],
    });

    // chunks = ceil(50/10) = 5; K = ceil(25/10) = 3
    // submit/run = 5 + 0.2*5 = 6; finalize = 1; notify = 1 => non-poll = 8 msgs/run => 192 msgs/day
    // poll/run (normal) = 5*3 + 0.2*5*3 = 18 msgs/run => 432 msgs/day
    expect(normal.cloudflare.pollMsgsDay).toBeCloseTo(432, 4);
    expect(normal.cloudflare.submitMsgsDay).toBeCloseTo(144, 4);
    expect(normal.cloudflare.finalizeMsgsDay).toBeCloseTo(24, 4);
    expect(normal.cloudflare.notifyMsgsDay).toBeCloseTo(24, 4);
    expect(normal.cloudflare.queuesOpsDay).toBeCloseTo((192 + 432) * 3, 4);

    expect(saver.cloudflare.pollMsgsDay).toBe(0);
    expect(saver.cloudflare.submitMsgsDay).toBeCloseTo(144, 4);
    expect(saver.cloudflare.finalizeMsgsDay).toBeCloseTo(24, 4);
    expect(saver.cloudflare.notifyMsgsDay).toBeCloseTo(24, 4);
    expect(saver.cloudflare.msgsDay).toBeCloseTo(192, 4);
    expect(saver.cloudflare.queuesOpsDay).toBeCloseTo(192 * 3, 4);
    expect(saver.cloudflare.queuesOpsDay).toBeLessThan(normal.cloudflare.queuesOpsDay);
  });

  it('scales review workload by betaEff (1 for full vs reviewTriggerRatio for quota_saver)', () => {
    const common = {
      nodeCount: 40,
      dedupRatio: 1,
      cfPlan: 'free' as const,
      plans: [
        {
          runsPerDay: 12,
          reviewTriggerRatio: 0.1,
          chunkSize: 8,
          pollIntervalSec: 15,
          maxPollAttempts: 10,
          queueSaverMode: false,
          primaryProviders: [{ type: 'globalping' as const, probesPerRun: 1, checkTypesCount: 1 }],
          reviewProviders: [
            {
              type: 'bt_probe' as const,
              probesPerRun: 3,
              checkTypesCount: 2,
              freeQuotaMonthly: 0,
              unitPrice: 0.01,
            },
          ],
        },
      ],
    };

    const quotaSaver = estimateSystemCost({
      ...common,
      plans: [{ ...common.plans[0]!, strategy: 'quota_saver' }],
    });
    const full = estimateSystemCost({
      ...common,
      plans: [{ ...common.plans[0]!, strategy: 'full' }],
    });
    const zeroTrigger = estimateSystemCost({
      ...common,
      plans: [{ ...common.plans[0]!, strategy: 'quota_saver', reviewTriggerRatio: 0 }],
    });

    // Review credits: 12 * 40 * 3 * 2 = 2880/day for full; 288/day for 0.1 quota_saver; 0 for 0
    expect(full.providers.btProbe.reviewDailyCredits).toBeCloseTo(2880, 4);
    expect(quotaSaver.providers.btProbe.reviewDailyCredits).toBeCloseTo(288, 4);
    expect(full.providers.btProbe.reviewDailyCredits).toBeCloseTo(
      quotaSaver.providers.btProbe.reviewDailyCredits * 10,
      4,
    );
    expect(zeroTrigger.providers.btProbe.reviewDailyCredits).toBe(0);
    expect(full.cloudflare.d1WritesDay).toBeGreaterThan(quotaSaver.cloudflare.d1WritesDay);
    expect(full.cloudflare.queuesOpsDay).toBeGreaterThan(quotaSaver.cloudflare.queuesOpsDay);
  });

  it('treats self_hosted as synchronous (K=0) with zero API cost and computes connections per minute', () => {
    expect(estimateProviderPollCount('self_hosted', 5, 10, 60)).toBe(0);
    expect(estimateProviderPollCount('globalping', 15, 10)).toBe(1);
    expect(estimateProviderPollCount('bt_probe', 15, 10)).toBe(2);
    expect(estimateProviderPollCount('tcptest', 10, 2, 100)).toBe(2);

    const plan = {
      runsPerDay: 24,
      strategy: 'quota_saver' as const,
      reviewTriggerRatio: 0.1,
      chunkSize: 10,
      pollIntervalSec: 5,
      maxPollAttempts: 10,
      notifyMsgsPerRun: 0,
      primaryProviders: [{ type: 'self_hosted' as const, probesPerRun: 2, checkTypesCount: 1 }],
      reviewProviders: [{ type: 'self_hosted' as const, probesPerRun: 3, checkTypesCount: 2 }],
    };

    const withQueuePoll = estimateSystemCost({
      nodeCount: 60,
      dedupRatio: 1,
      plans: [{ ...plan, queueSaverMode: false }],
    });
    const withQueueSaver = estimateSystemCost({
      nodeCount: 60,
      dedupRatio: 1,
      plans: [{ ...plan, queueSaverMode: true }],
    });

    // Self-hosted is sync => pollMsgsDay is always 0 regardless of queueSaverMode
    expect(withQueuePoll.cloudflare.pollMsgsDay).toBe(0);
    expect(withQueuePoll.cloudflare.queuesOpsDay).toBe(withQueueSaver.cloudflare.queuesOpsDay);
    expect(withQueuePoll.providers.selfHosted.apiCostMonthly).toBe(0);

    // Connections/day = 24 * 60 * (2*1 + 0.1*3*2) = 1440 * 2.6 = 3744 => 3744 / 1440 = 2.6 conn/min
    expect(withQueuePoll.providers.selfHosted.dailyConnections).toBeCloseTo(3744, 4);
    expect(withQueuePoll.providers.selfHosted.estimatedConnectionsPerMin).toBeCloseTo(2.6, 4);
  });

  it('enforces exact green (<60%), yellow (60%-85%), and red (>85%) boundaries and worst-of-4 overallStatus', () => {
    expect(classifyTrafficLight(0)).toBe('green');
    expect(classifyTrafficLight(59.999)).toBe('green');
    expect(classifyTrafficLight(60)).toBe('yellow');
    expect(classifyTrafficLight(75)).toBe('yellow');
    expect(classifyTrafficLight(85)).toBe('yellow');
    expect(classifyTrafficLight(85.001)).toBe('red');
    expect(classifyTrafficLight(120)).toBe('red');
    expect(classifyTrafficLight(49.9, 50, 80)).toBe('green');
    expect(classifyTrafficLight(50, 50, 80)).toBe('yellow');
    expect(classifyTrafficLight(80, 50, 80)).toBe('yellow');
    expect(classifyTrafficLight(80.1, 50, 80)).toBe('red');

    // Construct exact Queues ops boundaries on Free (limit 10,000 ops/day):
    // 100 nodes, chunkSize=10 => 10 chunks; self_hosted (K=0), notify=0, finalize=0?
    // finalize is 1/run => 10 + 1 = 11 msgs/run? Even simpler:
    // nodeCount=9, chunkSize=1 => 9 submit + 1 finalize = 10 msgs/run => 30 ops/run!
    // runsPerDay=199 => 5970 ops (59.7% -> green)
    // runsPerDay=200 => 6000 ops (60.0% -> yellow)
    // runsPerDay=283 => 8490 ops (84.9% -> yellow)
    // For exact 85.0%: nodeCount=4, chunkSize=1 => 4 submit + 1 finalize = 5 msgs/run => 15 ops/run;
    //   runsPerDay=566.666... or use notifyMsgsPerRun=0, nodeCount=19, chunkSize=1 => 20 msgs/run => 60 ops/run:
    //   runsPerDay=100 => 6000 ops (60% -> yellow)
    //   runsPerDay=99  => 5940 ops (59.4% -> green)
    //   runsPerDay=141 => 8460 ops (84.6% -> yellow)
    //   nodeCount=99, chunkSize=1 => 100 msgs/run => 300 ops/run (100/300):
    //   Even cleaner: nodeCount=49, chunkSize=1 => 49+1=50 msgs/run => 150 ops/run:
    //   Wait: nodeCount=24, chunkSize=1, notify=0 => 25 msgs/run => 75 ops/run:
    //   runsPerDay=80 => 6000 ops (60%)
    //   nodeCount=4, chunkSize=1, notify=0, self_hosted => 5 msgs/run => 15 ops/run
    //   For 8500 ops exact: 100 msgs/run? Wait 8500 / 3 = 2833.333... msgs/day -> exact with runsPerDay=1000?
    //   Use D1 storage or Workers req for exact integer 60% and 85% too!
    const mkWorkersReqCase = (avgUiReqDay: number) =>
      estimateSystemCost({
        nodeCount: 0,
        cfPlan: 'free',
        avgUiReqDay,
        plans: [],
      });

    // Workers limit = 100,000; cron = 1440
    const justBelowWarn = mkWorkersReqCase(59_999 - 1440);
    expect(justBelowWarn.cloudflare.workersReqDay).toBe(59_999);
    expect(justBelowWarn.cloudflare.workersReqStatus).toBe('green');
    expect(justBelowWarn.cloudflare.overallStatus).toBe('green');

    const exactWarn = mkWorkersReqCase(60_000 - 1440);
    expect(exactWarn.cloudflare.workersReqDay).toBe(60_000);
    expect(exactWarn.cloudflare.workersReqPct).toBe(60);
    expect(exactWarn.cloudflare.workersReqStatus).toBe('yellow');
    expect(exactWarn.cloudflare.overallStatus).toBe('yellow');
    expect(exactWarn.suggestions.length).toBeGreaterThan(0);

    const exactDanger = mkWorkersReqCase(85_000 - 1440);
    expect(exactDanger.cloudflare.workersReqDay).toBe(85_000);
    expect(exactDanger.cloudflare.workersReqPct).toBe(85);
    expect(exactDanger.cloudflare.workersReqStatus).toBe('yellow');
    expect(exactDanger.cloudflare.overallStatus).toBe('yellow');

    const justAboveDanger = mkWorkersReqCase(85_001 - 1440);
    expect(justAboveDanger.cloudflare.workersReqDay).toBe(85_001);
    expect(justAboveDanger.cloudflare.workersReqStatus).toBe('red');
    expect(justAboveDanger.cloudflare.overallStatus).toBe('red');
    expect(justAboveDanger.suggestions.some((s) => s.includes('Paid'))).toBe(true);

    // Worst-of-4 rollup: only D1 storage is red (long retentionDays + many probes), others stay green
    const storageRed = estimateSystemCost({
      nodeCount: 20,
      dedupRatio: 1,
      cfPlan: 'free',
      retentionDays: 365,
      avgUiReqDay: 100,
      plans: [
        {
          runsPerDay: 8,
          strategy: 'full',
          chunkSize: 10,
          pollIntervalSec: 60,
          queueSaverMode: true,
          primaryProviders: [{ type: 'self_hosted', probesPerRun: 25, checkTypesCount: 1 }],
          reviewProviders: [],
        },
      ],
    });
    // obs/day = 8 * 20 * 25 = 4000; d1StorageMb = 4000 * 365 * 0.45 / 1024 = 641.6 MB (> 500 MB => red)
    // d1WritesDay = 3*4000 + 12*160 + 8*160 + 3*4000 = 27200 (27.2% => green)
    // queuesOpsDay = 8 * (2 + 1 + 1) * 3 = 96 (0.96% => green)
    expect(storageRed.cloudflare.queuesStatus).toBe('green');
    expect(storageRed.cloudflare.d1WritesStatus).toBe('green');
    expect(storageRed.cloudflare.workersReqStatus).toBe('green');
    expect(storageRed.cloudflare.d1StorageStatus).toBe('red');
    expect(storageRed.cloudflare.overallStatus).toBe('red');
    expect(storageRed.suggestions.some((s) => s.includes('保留'))).toBe(true);
  });

  it('distinguishes Globalping unauthenticated (250/h) vs authenticated (500/h) limits and catches single-run burst spikes', () => {
    const unauth = estimateSystemCost({
      nodeCount: 220,
      dedupRatio: 1,
      cfPlan: 'free',
      plans: [
        {
          runsPerDay: 24,
          strategy: 'quota_saver',
          chunkSize: 10,
          pollIntervalSec: 60,
          queueSaverMode: true,
          primaryProviders: [
            { type: 'globalping', probesPerRun: 1, checkTypesCount: 1, authenticated: false },
          ],
          reviewProviders: [],
        },
      ],
    });
    expect(unauth.providers.globalping.hourlyLimit).toBe(250);
    expect(unauth.providers.globalping.testsPerHour).toBe(220);
    expect(unauth.providers.globalping.utilizationPct).toBe(88);
    expect(unauth.providers.globalping.status).toBe('red');
    expect(unauth.suggestions.some((s) => s.includes('GitHub Token'))).toBe(true);

    const auth = estimateSystemCost({
      nodeCount: 220,
      dedupRatio: 1,
      cfPlan: 'free',
      plans: [
        {
          runsPerDay: 24,
          strategy: 'quota_saver',
          chunkSize: 10,
          pollIntervalSec: 60,
          queueSaverMode: true,
          primaryProviders: [
            { type: 'globalping', probesPerRun: 1, checkTypesCount: 1, authenticated: true },
          ],
          reviewProviders: [],
        },
      ],
    });
    expect(auth.providers.globalping.hourlyLimit).toBe(500);
    expect(auth.providers.globalping.testsPerHour).toBe(220);
    expect(auth.providers.globalping.utilizationPct).toBe(44);
    expect(auth.providers.globalping.status).toBe('green');

    // Low daily frequency (2 runs/day) has tiny average testsPerHour (18.33/h),
    // yet a single run bursts 220 tests in 1 hour (> 85% of 250/h unauthenticated window!)
    const singleRunBurst = estimateSystemCost({
      nodeCount: 220,
      dedupRatio: 1,
      cfPlan: 'free',
      plans: [
        {
          runsPerDay: 2,
          strategy: 'quota_saver',
          chunkSize: 10,
          pollIntervalSec: 60,
          queueSaverMode: true,
          primaryProviders: [
            { type: 'globalping', probesPerRun: 1, checkTypesCount: 1, authenticated: false },
          ],
          reviewProviders: [],
        },
      ],
    });
    expect(singleRunBurst.providers.globalping.peakTestsPerRun).toBe(220);
    expect(singleRunBurst.providers.globalping.testsPerHour).toBeCloseTo(440 / 24, 3);
    expect(singleRunBurst.providers.globalping.peakUtilizationPct).toBe(88);
    expect(singleRunBurst.providers.globalping.utilizationPct).toBe(88);
    expect(singleRunBurst.providers.globalping.status).toBe('red');
  });

  it('subtracts free monthly quota before calculating BT Probe and TCPTest excess cost', () => {
    const withinFreeQuota = estimateSystemCost({
      nodeCount: 10,
      dedupRatio: 1,
      plans: [
        {
          runsPerDay: 4,
          strategy: 'quota_saver',
          reviewTriggerRatio: 0.1,
          primaryProviders: [
            {
              type: 'bt_probe',
              probesPerRun: 1,
              checkTypesCount: 1,
              freeQuotaMonthly: 2000,
              unitPrice: 0.01,
              currency: 'CNY',
            },
          ],
          reviewProviders: [
            {
              type: 'tcptest',
              probesPerRun: 2,
              checkTypesCount: 1,
              freeQuotaMonthly: 100,
              unitPrice: 0.02,
              currency: 'USD',
            },
          ],
        },
      ],
    });

    // BT: 4 * 10 * 1 = 40/day => 1200/mo <= 2000 free => 0 billable, 0 cost
    expect(withinFreeQuota.providers.btProbe.monthlyCredits).toBe(1200);
    expect(withinFreeQuota.providers.btProbe.billableCredits).toBe(0);
    expect(withinFreeQuota.providers.btProbe.monthlyCost).toBe(0);

    // TCPTest: 4 * 10 * 0.1 * 2 = 8/day => 240/mo - 100 free = 140 billable * 0.02 = 2.8 USD
    expect(withinFreeQuota.providers.tcptest.dailyCredits).toBeCloseTo(8, 4);
    expect(withinFreeQuota.providers.tcptest.monthlyCredits).toBeCloseTo(240, 4);
    expect(withinFreeQuota.providers.tcptest.freeQuotaMonthly).toBe(100);
    expect(withinFreeQuota.providers.tcptest.billableCredits).toBeCloseTo(140, 4);
    expect(withinFreeQuota.providers.tcptest.monthlyCost).toBeCloseTo(2.8, 4);
    expect(withinFreeQuota.providers.tcptest.currency).toBe('USD');
  });

  it('applies Paid tier limits and generates actionable suggestions on yellow/red Free workloads', () => {
    const heavyWorkload = {
      nodeCount: 120,
      dedupRatio: 1,
      retentionDays: 30,
      avgUiReqDay: 500,
      plans: [
        {
          runsPerDay: 48,
          strategy: 'full' as const,
          chunkSize: 6,
          pollIntervalSec: 60,
          maxPollAttempts: 10,
          queueSaverMode: false,
          primaryProviders: [
            { type: 'globalping' as const, probesPerRun: 1, checkTypesCount: 1, authenticated: true },
          ],
          reviewProviders: [
            { type: 'bt_probe' as const, probesPerRun: 3, checkTypesCount: 2, avgFinishSec: 25 },
          ],
        },
      ],
    };

    const freeOut = estimateSystemCost({ ...heavyWorkload, cfPlan: 'free' });
    expect(freeOut.cloudflare.queuesStatus).toBe('red');
    expect(freeOut.cloudflare.d1WritesStatus).toBe('red');
    expect(freeOut.cloudflare.overallStatus).toBe('red');
    // Should recommend queueSaverMode (pollIntervalSec >= 60), quota_saver (strategy === full), chunkSize, and Paid
    expect(freeOut.suggestions.some((s) => s.includes('queueSaverMode') || s.includes('省队列'))).toBe(true);
    expect(freeOut.suggestions.some((s) => s.includes('quota_saver'))).toBe(true);
    expect(freeOut.suggestions.some((s) => s.includes('chunkSize'))).toBe(true);
    expect(freeOut.suggestions.some((s) => s.includes('Paid'))).toBe(true);

    const paidOut = estimateSystemCost({ ...heavyWorkload, cfPlan: 'paid' });
    expect(paidOut.cloudflare.queuesLimit).toBe(Math.floor(1_000_000 / 30));
    expect(paidOut.cloudflare.d1WritesLimit).toBe(Math.floor(50_000_000 / 30));
    expect(paidOut.cloudflare.d1StorageLimitMb).toBe(5120);
    expect(paidOut.cloudflare.queuesStatus).toBe('green');
    expect(paidOut.cloudflare.d1WritesStatus).toBe('green');
    expect(paidOut.cloudflare.d1StorageStatus).toBe('green');
    expect(paidOut.cloudflare.workersReqStatus).toBe('green');
    expect(paidOut.cloudflare.overallStatus).toBe('green');
  });

  it('aggregates multiple plans, isolates disabled plan pricing metadata, preserves Globalping auth on zero nodes, and emits suggestions on yellow self-hosted queues', () => {
    // Zero-node run with authenticated Globalping keeps 500/h limit
    const zeroNodeAuth = estimateSystemCost({
      nodeCount: 0,
      plans: [
        {
          runsPerDay: 24,
          primaryProviders: [
            { type: 'globalping', probesPerRun: 1, checkTypesCount: 1, authenticated: true },
          ],
          reviewProviders: [],
        },
      ],
    });
    expect(zeroNodeAuth.providers.globalping.authenticated).toBe(true);
    expect(zeroNodeAuth.providers.globalping.hourlyLimit).toBe(500);

    // Disabled plan freeQuotaMonthly does not override enabled plan freeQuotaMonthly
    const isolatedMeta = estimateSystemCost({
      nodeCount: 20,
      dedupRatio: 1,
      plans: [
        {
          enabled: false,
          runsPerDay: 24,
          primaryProviders: [
            {
              type: 'bt_probe',
              probesPerRun: 1,
              checkTypesCount: 1,
              freeQuotaMonthly: 99_999,
              unitPrice: 0.5,
            },
          ],
          reviewProviders: [],
        },
        {
          enabled: true,
          runsPerDay: 10,
          strategy: 'quota_saver',
          reviewTriggerRatio: 0.1,
          primaryProviders: [
            {
              type: 'bt_probe',
              probesPerRun: 1,
              checkTypesCount: 1,
              freeQuotaMonthly: 1000,
              unitPrice: 0.01,
            },
          ],
          reviewProviders: [],
        },
      ],
    });
    // 10 * 20 * 30 = 6000 credits/mo - 1000 free = 5000 billable * 0.01 = 50
    expect(isolatedMeta.providers.btProbe.freeQuotaMonthly).toBe(1000);
    expect(isolatedMeta.providers.btProbe.billableCredits).toBe(5000);
    expect(isolatedMeta.providers.btProbe.monthlyCost).toBe(50);

    // Multi-plan aggregation combines queue ops, D1 writes, and providers across plans
    const multiPlan = estimateSystemCost({
      nodeCount: 30,
      dedupRatio: 1,
      plans: [
        {
          runsPerDay: 24,
          chunkSize: 10,
          pollIntervalSec: 15,
          queueSaverMode: false,
          notifyMsgsPerRun: 0,
          primaryProviders: [
            { type: 'globalping', probesPerRun: 1, checkTypesCount: 1, authenticated: true },
          ],
          reviewProviders: [],
        },
        {
          runsPerDay: 12,
          chunkSize: 10,
          pollIntervalSec: 60,
          queueSaverMode: true,
          notifyMsgsPerRun: 0,
          primaryProviders: [{ type: 'self_hosted', probesPerRun: 2, checkTypesCount: 1 }],
          reviewProviders: [],
        },
      ],
    });
    // Plan 1: 24 * (3 submit + 3 poll + 1 finalize) = 168 msgs/day
    // Plan 2: 12 * (3 submit + 0 poll + 1 finalize) = 48 msgs/day
    // Total: 216 msgs/day => 648 ops/day
    expect(multiPlan.cloudflare.msgsDay).toBe(216);
    expect(multiPlan.cloudflare.queuesOpsDay).toBe(648);
    expect(multiPlan.providers.globalping.testsPerHour).toBe(30);
    expect(multiPlan.providers.selfHosted.dailyConnections).toBe(720);

    // Yellow queuesStatus on pure self_hosted with large chunkSize still emits suggestion
    const yellowSelfHostedQueues = estimateSystemCost({
      nodeCount: 100,
      dedupRatio: 1,
      cfPlan: 'free',
      plans: [
        {
          runsPerDay: 200,
          chunkSize: 10,
          notifyMsgsPerRun: 0,
          primaryProviders: [{ type: 'self_hosted', probesPerRun: 1, checkTypesCount: 1 }],
          reviewProviders: [],
        },
      ],
    });
    // 200 * (10 submit + 1 finalize) = 2200 msgs/day => 6600 ops/day (66% => yellow)
    expect(yellowSelfHostedQueues.cloudflare.queuesOpsDay).toBe(6600);
    expect(yellowSelfHostedQueues.cloudflare.queuesStatus).toBe('yellow');
    expect(yellowSelfHostedQueues.suggestions.length).toBeGreaterThan(0);
  });

  it('validates CostEstimateInputSchema bounds, handles IEEE 754 dedup rounding, and re-exports from @nodecheck/shared root', () => {
    expect(CostEstimateInputSchema.safeParse({ nodeCount: 50, dedupRatio: 0 }).success).toBe(false);
    expect(CostEstimateInputSchema.safeParse({ nodeCount: 50, dedupRatio: -0.2 }).success).toBe(false);
    expect(CostEstimateInputSchema.safeParse({ nodeCount: 50, dedupRatio: 1.01 }).success).toBe(false);
    expect(CostEstimateInputSchema.safeParse({ nodeCount: -1 }).success).toBe(false);
    expect(
      CostEstimateInputSchema.safeParse({ nodeCount: 50, warnPct: 90, dangerPct: 60 }).success,
    ).toBe(false);
    expect(
      CostEstimateInputSchema.safeParse({
        nodeCount: 50,
        plans: [{ runsPerDay: 24, chunkSize: 0 }],
      }).success,
    ).toBe(false);

    // Defaults applied cleanly
    const parsed = CostEstimateInputSchema.parse({ nodeCount: 50 });
    expect(parsed.dedupRatio).toBe(1);
    expect(parsed.cfPlan).toBe('free');
    expect(parsed.retentionDays).toBe(14);
    expect(parsed.avgUiReqDay).toBe(200);
    expect(parsed.warnPct).toBe(60);
    expect(parsed.dangerPct).toBe(85);
    expect(parsed.plans).toEqual([]);

    // IEEE 754 precision guard: 50 * 0.14 = 7.000000000000001 in JS should yield 7, not 8
    const precisionOut = estimateSystemCost({
      nodeCount: 50,
      dedupRatio: 0.14,
      plans: [],
    });
    expect(precisionOut.cloudflare.effectiveTargets).toBe(7);

    // Root barrel re-exports
    expect(sharedRoot.estimateSystemCost).toBe(estimateSystemCost);
    expect(sharedRoot.ZERO_COST_RECOMMENDED_PRESET).toBe(ZERO_COST_RECOMMENDED_PRESET);
    expect(sharedRoot.CostEstimateInputSchema).toBe(CostEstimateInputSchema);
  });

  it('scales tasks and credits by dualStackNodeRatio under dual_both, ignores under prefer_ipv4/prefer_ipv6, adds GFW block diagnose ICMP probes, and reports 0 third-party credits for Worker DoH', () => {
    const baseInput = {
      nodeCount: 40,
      dedupRatio: 1,
      cfPlan: 'free' as const,
      plans: [
        {
          runsPerDay: 10,
          strategy: 'quota_saver' as const,
          reviewTriggerRatio: 0.1,
          chunkSize: 10,
          pollIntervalSec: 60,
          queueSaverMode: true,
          notifyMsgsPerRun: 0,
          primaryProviders: [
            { type: 'globalping' as const, probesPerRun: 1, checkTypesCount: 1, authenticated: true },
          ],
          reviewProviders: [
            {
              type: 'bt_probe' as const,
              probesPerRun: 2,
              checkTypesCount: 1,
              freeQuotaMonthly: 0,
              unitPrice: 0.01,
            },
          ],
        },
      ],
    };

    const singleStack = estimateSystemCost({
      ...baseInput,
      dualStackNodeRatio: 0,
      dualStackPolicy: 'dual_both',
      gfwBlockDiagnoseRatio: 0,
    });

    const halfDualBoth = estimateSystemCost({
      ...baseInput,
      dualStackNodeRatio: 0.5,
      dualStackPolicy: 'dual_both',
      gfwBlockDiagnoseRatio: 0,
    });

    const fullDualBoth = estimateSystemCost({
      ...baseInput,
      dualStackNodeRatio: 1,
      dualStackPolicy: 'dual_both',
      gfwBlockDiagnoseRatio: 0,
    });

    const preferIpv4 = estimateSystemCost({
      ...baseInput,
      dualStackNodeRatio: 1,
      dualStackPolicy: 'prefer_ipv4',
      gfwBlockDiagnoseRatio: 0,
    });

    // dual_both scales effective family targets by (1 + dualStackNodeRatio)
    expect(halfDualBoth.cloudflare.dailyTasks).toBeCloseTo(singleStack.cloudflare.dailyTasks * 1.5, 4);
    expect(fullDualBoth.cloudflare.dailyTasks).toBeCloseTo(singleStack.cloudflare.dailyTasks * 2, 4);
    expect(fullDualBoth.providers.btProbe.dailyCredits).toBeCloseTo(
      singleStack.providers.btProbe.dailyCredits * 2,
      4,
    );
    expect(fullDualBoth.providers.globalping.peakTestsPerRun).toBeCloseTo(
      singleStack.providers.globalping.peakTestsPerRun * 2,
      4,
    );
    // prefer_ipv4 keeps 1x tasks even when dualStackNodeRatio = 1
    expect(preferIpv4.cloudflare.dailyTasks).toBeCloseTo(singleStack.cloudflare.dailyTasks, 4);
    expect(preferIpv4.diagnostics.dualStackMultiplier).toBe(1);
    expect(fullDualBoth.diagnostics.dualStackMultiplier).toBe(2);

    // GFW block diagnose ratio adds 3 ICMP probes per confirmed GFW-blocked target (2 CN -> bt_probe, 1 overseas -> globalping)
    const withDiagnose = estimateSystemCost({
      ...baseInput,
      dualStackNodeRatio: 0,
      dualStackPolicy: 'dual_both',
      gfwBlockDiagnoseRatio: 0.05,
    });
    // 10 runs/day * 40 targets * 0.05 = 20 diagnosed targets/day -> 60 ICMP probes/day (40 CN bt_probe + 20 overseas globalping)
    expect(withDiagnose.diagnostics.gfwDiagnoseDailyIcmpProbes).toBeCloseTo(60, 4);
    expect(withDiagnose.providers.btProbe.diagnoseDailyCredits).toBeCloseTo(40, 4);
    expect(withDiagnose.providers.btProbe.dailyCredits).toBeCloseTo(
      singleStack.providers.btProbe.dailyCredits + 40,
      4,
    );
    expect(withDiagnose.cloudflare.dailyObs).toBeCloseTo(singleStack.cloudflare.dailyObs + 60, 4);

    // Clamps out-of-range ratios safely to [0, 1]
    const clamped = estimateSystemCost({
      ...baseInput,
      dualStackNodeRatio: 2.5,
      gfwBlockDiagnoseRatio: -0.4,
    });
    expect(clamped.diagnostics.dualStackNodeRatio).toBe(1);
    expect(clamped.diagnostics.gfwBlockDiagnoseRatio).toBe(0);
    expect(clamped.diagnostics.dualStackMultiplier).toBe(2);

    // Worker DoH explicitly uses 0 third-party probe credits
    expect(withDiagnose.doh.thirdPartyCreditsPerDay).toBe(0);
    expect(withDiagnose.doh.thirdPartyCreditsMonthly).toBe(0);
    expect(withDiagnose.doh.note).toMatch(/0/);
  });
});

