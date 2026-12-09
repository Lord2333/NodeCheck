import {
  PollingConfigSchema,
  StagesConfigSchema,
  ThresholdsSchema,
  type NormalizedObservation,
  type ProbeGroup,
} from '@nodecheck/shared';
import { env } from 'cloudflare:workers';
import { asc, eq } from 'drizzle-orm';
import { beforeEach, describe, expect, it } from 'vitest';
import { createDb } from '../src/db/client';
import {
  adminSessions,
  appSettings,
  auditLogs,
  checkBatches,
  checkPlans,
  checkTasks,
  dlqMessages,
  loginRateLimits,
  nodeBatchSummaries,
  nodeCurrentStates,
  nodeDailyStats,
  nodePlanStates,
  nodes,
  notificationChannels,
  notificationLogs,
  notificationPolicies,
  outboxEvents,
  probeObservations,
  providerAccounts,
} from '../src/db/schema';
import { checkProviderBudgetAndCircuit, recordProviderSuccess } from '../src/providers/registry';
import {
  ProviderError,
  type ProbeProviderAdapter,
  type ProviderCapabilities,
} from '../src/providers/types';
import {
  handleCheckQueueBatch,
  handleDlqBatch,
  replayDlqMessage,
  type QueuePayload,
} from '../src/queue/consumer';
import {
  BATCH_DELETE_LIMIT,
  runDailyMaintenance,
  type MaintenanceArchiveContext,
} from '../src/scheduler/maintenance';
import { runMinuteTick, triggerManualBatch } from '../src/scheduler/tick';
import { encryptSecret } from '../src/security/crypto';
import { applyInitialMigration } from './helpers/migrate';

const DAY_MS = 86_400_000;

interface SentQueueMessage {
  body: QueuePayload;
  options?: QueueSendOptions;
}

function createSpyEnv(): { testEnv: Cloudflare.Env; sent: SentQueueMessage[] } {
  const sent: SentQueueMessage[] = [];
  const spyQueue = {
    async send(body: unknown, options?: QueueSendOptions): Promise<void> {
      sent.push({ body: body as QueuePayload, options });
    },
    async sendBatch(messages: Iterable<MessageSendRequest<unknown>>): Promise<void> {
      for (const msg of messages) {
        sent.push({
          body: msg.body as QueuePayload,
          options: msg.delaySeconds !== undefined ? { delaySeconds: msg.delaySeconds } : undefined,
        });
      }
    },
  } as unknown as Queue;

  const testEnv: Cloudflare.Env = {
    DB: env.DB,
    CHECK_QUEUE: spyQueue,
    CHECK_DLQ: env.CHECK_DLQ,
    APP_MASTER_KEY: env.APP_MASTER_KEY,
    INIT_ADMIN_PASSWORD: env.INIT_ADMIN_PASSWORD,
  };

  return { testEnv, sent };
}

interface MockQueueMessage {
  id: string;
  timestamp: Date;
  body: unknown;
  attempts: number;
  acked: boolean;
  retried: boolean;
  retryDelaySeconds?: number;
  ack(): void;
  retry(options?: QueueRetryOptions): void;
}

function makeMessageBatch<T>(
  bodies: T[],
  queueName = 'nodecheck-check-queue',
): {
  batch: MessageBatch<T>;
  messages: MockQueueMessage[];
} {
  const messages: MockQueueMessage[] = bodies.map((body, idx) => {
    const msg: MockQueueMessage = {
      id: `msg_${idx + 1}`,
      timestamp: new Date(),
      body,
      attempts: 1,
      acked: false,
      retried: false,
      ack() {
        msg.acked = true;
      },
      retry(options?: QueueRetryOptions) {
        msg.retried = true;
        if (options?.delaySeconds !== undefined) {
          msg.retryDelaySeconds = options.delaySeconds;
        }
      },
    };
    return msg;
  });

  const batch = {
    queue: queueName,
    messages,
    ackAll() {
      for (const m of messages) m.ack();
    },
    retryAll(options?: QueueRetryOptions) {
      for (const m of messages) m.retry(options);
    },
  } as unknown as MessageBatch<T>;

  return { batch, messages };
}

const DEFAULT_GP_CAPS: ProviderCapabilities = {
  supportsTcpPing: true,
  supportsIcmpPing: true,
  supportsDns: true,
  supportsCustomSniTls: false,
  supportsIpv6: true,
  returnsConnectedIp: true,
  supportsIdempotencyKey: false,
  billingModel: 'free_rate_limited',
  resultTtlSec: 3600,
  recommendedMinPollSec: 10,
};

const DEFAULT_BT_CAPS: ProviderCapabilities = {
  supportsTcpPing: true,
  supportsIcmpPing: true,
  supportsDns: true,
  supportsCustomSniTls: false,
  supportsIpv6: false,
  returnsConnectedIp: false,
  supportsIdempotencyKey: false,
  billingModel: 'per_probe_credit',
  resultTtlSec: 1800,
  recommendedMinPollSec: 10,
};

async function clearAllTables(): Promise<void> {
  await applyInitialMigration(env.DB);
  const tables = [
    'dlq_messages',
    'notification_logs',
    'outbox_events',
    'notification_policies',
    'notification_channels',
    'node_daily_stats',
    'node_batch_summaries',
    'node_current_states',
    'node_plan_states',
    'probe_observations',
    'check_tasks',
    'check_batches',
    'check_plans',
    'probe_catalog_cache',
    'self_hosted_agents',
    'provider_accounts',
    'subscription_nodes',
    'subscriptions',
    'nodes',
    'audit_logs',
    'login_rate_limits',
    'admin_sessions',
    'app_settings',
  ];
  for (const table of tables) {
    await env.DB.prepare(`DELETE FROM ${table}`).run();
  }
}

async function seedProvider(
  id: string,
  providerType: 'globalping' | 'bt_probe' | 'self_hosted',
  overrides: Partial<typeof providerAccounts.$inferInsert> = {},
): Promise<void> {
  const db = createDb(env.DB);
  const now = Date.parse('2026-12-01T00:00:00Z');
  const caps = providerType === 'bt_probe' ? DEFAULT_BT_CAPS : DEFAULT_GP_CAPS;
  await db.insert(providerAccounts).values({
    id,
    providerType,
    name: `Provider ${id}`,
    enabled: 1,
    priority: 10,
    credentialsEncrypted: null,
    configJson: '{}',
    capabilitiesJson: JSON.stringify(caps),
    dailyBudgetCredits: null,
    usedTodayCredits: 0,
    usedTodayDate: null,
    pauseReason: null,
    pausedUntil: null,
    consecutiveApiErrors: 0,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  });
}

async function seedNode(
  id: string,
  host: string,
  port: number,
  overrides: Partial<typeof nodes.$inferInsert> = {},
): Promise<void> {
  const db = createDb(env.DB);
  const now = Date.parse('2026-12-01T00:00:00Z');
  const endpointKey = `${host.toLowerCase()}:${port}`;
  await db.insert(nodes).values({
    id,
    name: `Node ${id}`,
    host,
    port,
    sni: null,
    endpointKey,
    identityKey: `${endpointKey}:tcp:${id}`,
    transportFamily: 'tcp',
    protocolHint: 'vless',
    probeCapability: 'tcp_supported',
    tagsJson: '[]',
    groupName: 'default',
    sourceType: 'manual',
    sourceStatus: 'active',
    detectedIpProtocol: 'ipv4',
    ipProtocolSource: 'literal',
    dnsCheckedAt: now,
    dnsTtlExpiresAt: now + 86_400_000 * 365 * 5,
    enabled: 1,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  });
}

async function seedPlan(
  id: string,
  providerId: string,
  overrides: Partial<typeof checkPlans.$inferInsert> = {},
): Promise<void> {
  const db = createDb(env.DB);
  const now = Date.parse('2026-12-01T00:00:00Z');
  const stagesConfig = StagesConfigSchema.parse({
    primary: [
      {
        providerAccountId: providerId,
        checkTypes: ['tcping'],
        probeSelection: { groups: ['overseas', 'cn_ct'], limitPerGroup: 1 },
      },
    ],
    review: [],
    enableControlCheckOnFailure: false,
  });
  const pollingConfig = PollingConfigSchema.parse({
    pollIntervalSec: 15,
    maxPollAttempts: 5,
    deadlineSec: 300,
    chunkSize: 1,
    queueSaverMode: false,
  });
  const thresholds = ThresholdsSchema.parse({
    minValidProbes: 2,
    failConfirmRounds: 1,
    recoverConfirmRounds: 1,
  });

  await db.insert(checkPlans).values({
    id,
    name: `Plan ${id}`,
    enabled: 1,
    targetSelectorJson: JSON.stringify({ mode: 'all' }),
    cronExpr: '0 * * * *',
    timezone: 'UTC',
    checkStrategy: 'quota_saver',
    enabledCheckTypesJson: JSON.stringify(['tcping']),
    stagesConfigJson: JSON.stringify(stagesConfig),
    pollingConfigJson: JSON.stringify(pollingConfig),
    thresholdsJson: JSON.stringify(thresholds),
    overlapPolicy: 'skip',
    missedRunPolicy: 'coalesce_once',
    notificationPolicyId: null,
    nextRunAtUtc: null,
    lastRunAtUtc: null,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  });
}

async function seedHealthyNodeState(nodeId: string, planId: string, checkedAt: number): Promise<void> {
  const db = createDb(env.DB);
  await db.insert(nodePlanStates).values({
    nodeId,
    planId,
    status: 'healthy',
    rawCandidateStatus: 'healthy',
    consecutiveAbnormalRounds: 0,
    consecutiveHealthyRounds: 3,
    lastBatchId: 'batch_prev_healthy',
    lastCheckedAt: checkedAt,
    lastValidCheckAt: checkedAt,
    lastStatusChangedAt: checkedAt - 3_600_000,
    ruleVersion: 'v1.0',
    explanationText: '节点正常',
    evidenceSummaryJson: '{}',
  });
  await db.insert(nodeCurrentStates).values({
    nodeId,
    status: 'healthy',
    sourcePlanId: planId,
    lastBatchId: 'batch_prev_healthy',
    lastCheckedAt: checkedAt,
    lastValidCheckAt: checkedAt,
    lastStatusChangedAt: checkedAt - 3_600_000,
    ruleVersion: 'v1.0',
    explanationText: '节点正常',
    evidenceSummaryJson: '{}',
  });
}

async function insertBatchObservations(
  rows: ReadonlyArray<{
    id: string;
    batchId: string;
    taskId: string;
    observedAt: number;
  }>,
): Promise<void> {
  // 13 columns per row -> 7 rows * 13 = 91 bound parameters (< D1 100-param limit)
  const rowsPerStmt = 7;
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < rows.length; i += rowsPerStmt) {
    const slice = rows.slice(i, i + rowsPerStmt);
    const placeholders = slice
      .map(() => '(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .join(', ');
    const params: unknown[] = [];
    for (const r of slice) {
      params.push(
        r.id,
        r.batchId,
        r.taskId,
        'example.com:443',
        'prov_gp',
        'globalping',
        'tcping',
        'p_us_1',
        'overseas',
        1,
        1,
        'none',
        r.observedAt,
      );
    }
    stmts.push(
      env.DB.prepare(
        `INSERT INTO probe_observations (
          id, batch_id, task_id, target_key, provider_account_id, provider_type,
          check_type, probe_code, probe_group, connected_ip_known, success, error_class, observed_at
        ) VALUES ${placeholders}`,
      ).bind(...params),
    );
  }

  for (let i = 0; i < stmts.length; i += 100) {
    await env.DB.batch(stmts.slice(i, i + 100));
  }
}

function makeHealthyObservations(nowMs: number): NormalizedObservation[] {
  const groups: Array<{ code: string; group: ProbeGroup; rtt: number }> = [
    { code: 'p_overseas_1', group: 'overseas', rtt: 28 },
    { code: 'p_cn_ct_1', group: 'cn_ct', rtt: 42 },
  ];
  return groups.map((g) => ({
    probeCode: g.code,
    probeGroup: g.group,
    probeLabel: g.code,
    ipVersion: 4,
    resolvedIp: '203.0.113.10',
    connectedIpKnown: true,
    success: true,
    lossPct: 0,
    rttMinMs: g.rtt - 2,
    rttAvgMs: g.rtt,
    rttMaxMs: g.rtt + 2,
    errorClass: 'none',
    observedAt: nowMs,
  }));
}

describe('Task 13: daily maintenance & fault-injection resilience acceptance', () => {
  beforeEach(async () => {
    await clearAllTables();
  });

  describe('Daily rollup (node_daily_stats) & LIMIT 2000 batched cleanup', () => {
    it('rolls up yesterday node_batch_summaries into node_daily_stats BEFORE observation deletion and stays idempotent on re-run', async () => {
      const db = createDb(env.DB);
      const nowMs = Date.parse('2026-12-20T03:00:00Z');

      // Yesterday (2026-12-19) summaries for node_mix covering all 6 statuses + mixed RTT / NULL
      const yesterdaySummaries: Array<typeof nodeBatchSummaries.$inferInsert> = [
        {
          id: 'nbs_mix_1',
          batchId: 'b_1',
          planId: 'plan_1',
          nodeId: 'node_mix',
          status: 'healthy',
          ruleVersion: 'v1.0',
          avgRttMs: 30,
          createdAt: Date.parse('2026-12-19T00:00:00Z'), // exact start boundary
        },
        {
          id: 'nbs_mix_2',
          batchId: 'b_2',
          planId: 'plan_1',
          nodeId: 'node_mix',
          status: 'partial_degraded',
          ruleVersion: 'v1.0',
          avgRttMs: 60,
          createdAt: Date.parse('2026-12-19T06:00:00Z'),
        },
        {
          id: 'nbs_mix_3',
          batchId: 'b_3',
          planId: 'plan_1',
          nodeId: 'node_mix',
          status: 'gfw_blocked',
          ruleVersion: 'v1.0',
          avgRttMs: 90,
          createdAt: Date.parse('2026-12-19T12:00:00Z'),
        },
        {
          id: 'nbs_mix_4',
          batchId: 'b_4',
          planId: 'plan_1',
          nodeId: 'node_mix',
          status: 'endpoint_unreachable',
          ruleVersion: 'v1.0',
          avgRttMs: null,
          createdAt: Date.parse('2026-12-19T18:00:00Z'),
        },
        {
          id: 'nbs_mix_5',
          batchId: 'b_5',
          planId: 'plan_1',
          nodeId: 'node_mix',
          status: 'check_error_indeterminate',
          ruleVersion: 'v1.0',
          avgRttMs: null,
          createdAt: Date.parse('2026-12-19T22:00:00Z'),
        },
        {
          id: 'nbs_mix_6',
          batchId: 'b_6',
          planId: 'plan_1',
          nodeId: 'node_mix',
          status: 'unsupported_protocol',
          ruleVersion: 'v1.0',
          avgRttMs: null,
          createdAt: Date.parse('2026-12-19T23:59:59Z'), // exact end boundary
        },
        // Node where every avg_rtt_ms is NULL
        {
          id: 'nbs_null_1',
          batchId: 'b_7',
          planId: 'plan_1',
          nodeId: 'node_null_rtt',
          status: 'endpoint_unreachable',
          ruleVersion: 'v1.0',
          avgRttMs: null,
          createdAt: Date.parse('2026-12-19T10:00:00Z'),
        },
        {
          id: 'nbs_null_2',
          batchId: 'b_8',
          planId: 'plan_1',
          nodeId: 'node_null_rtt',
          status: 'check_error_indeterminate',
          ruleVersion: 'v1.0',
          avgRttMs: null,
          createdAt: Date.parse('2026-12-19T14:00:00Z'),
        },
        // Outside yesterday boundaries -> MUST NOT be counted in 2026-12-19 rollup
        {
          id: 'nbs_before',
          batchId: 'b_before',
          planId: 'plan_1',
          nodeId: 'node_outside',
          status: 'healthy',
          ruleVersion: 'v1.0',
          avgRttMs: 25,
          createdAt: Date.parse('2026-12-18T23:59:59.999Z'),
        },
        {
          id: 'nbs_today',
          batchId: 'b_today',
          planId: 'plan_1',
          nodeId: 'node_outside',
          status: 'healthy',
          ruleVersion: 'v1.0',
          avgRttMs: 25,
          createdAt: Date.parse('2026-12-20T00:00:00.000Z'),
        },
      ];
      await db.insert(nodeBatchSummaries).values(yesterdaySummaries);

      // Seed expired observations so we can assert ordering (rollup BEFORE deletion)
      await insertBatchObservations([
        {
          id: 'obs_old_1',
          batchId: 'b_old',
          taskId: 't_old',
          observedAt: nowMs - 15 * DAY_MS,
        },
        {
          id: 'obs_old_2',
          batchId: 'b_old',
          taskId: 't_old',
          observedAt: nowMs - 16 * DAY_MS,
        },
      ]);

      let hookObservationCountBeforeDelete = -1;
      let hookDailyStatsCountBeforeDelete = -1;
      let capturedCtx: MaintenanceArchiveContext | null = null;

      const res1 = await runDailyMaintenance(env, nowMs, {
        beforeDelete: async (ctx) => {
          capturedCtx = ctx;
          const obsRows = await db.select().from(probeObservations).all();
          const statRows = await db.select().from(nodeDailyStats).all();
          hookObservationCountBeforeDelete = obsRows.length;
          hookDailyStatsCountBeforeDelete = statRows.length;
        },
      });

      // Verify rollup ran BEFORE deletion & hook saw exact context
      expect(hookDailyStatsCountBeforeDelete).toBe(2);
      expect(hookObservationCountBeforeDelete).toBe(2);
      expect(capturedCtx).not.toBeNull();
      expect(capturedCtx!.statDate).toBe('2026-12-19');
      expect(capturedCtx!.batchDeleteLimit).toBe(BATCH_DELETE_LIMIT);

      expect(res1.statDate).toBe('2026-12-19');
      expect(res1.dailyStatsUpserted).toBe(2);
      expect(res1.observationsDeleted).toBe(2);

      const statsAfterRun1 = await db
        .select()
        .from(nodeDailyStats)
        .orderBy(asc(nodeDailyStats.nodeId))
        .all();
      expect(statsAfterRun1).toHaveLength(2);

      const mixStats = statsAfterRun1.find((r) => r.nodeId === 'node_mix');
      expect(mixStats).toEqual({
        nodeId: 'node_mix',
        statDate: '2026-12-19',
        totalChecks: 6,
        healthyChecks: 1,
        abnormalChecks: 3,
        indeterminateChecks: 2,
        avgRttMs: 60, // AVG(30, 60, 90) ignoring 3 NULLs
      });

      const nullRttStats = statsAfterRun1.find((r) => r.nodeId === 'node_null_rtt');
      expect(nullRttStats).toEqual({
        nodeId: 'node_null_rtt',
        statDate: '2026-12-19',
        totalChecks: 2,
        healthyChecks: 0,
        abnormalChecks: 1,
        indeterminateChecks: 1,
        avgRttMs: null,
      });

      // Idempotent re-run produces identical row state without duplicates
      const res2 = await runDailyMaintenance(env, nowMs);
      expect(res2.statDate).toBe('2026-12-19');
      expect(res2.dailyStatsUpserted).toBe(2);
      expect(res2.observationsDeleted).toBe(0);

      const statsAfterRun2 = await db
        .select()
        .from(nodeDailyStats)
        .orderBy(asc(nodeDailyStats.nodeId))
        .all();
      expect(statsAfterRun2).toEqual(statsAfterRun1);

      // Adding one more yesterday summary and re-running updates existing daily stats via ON CONFLICT DO UPDATE
      await db.insert(nodeBatchSummaries).values({
        id: 'nbs_mix_7',
        batchId: 'b_9',
        planId: 'plan_1',
        nodeId: 'node_mix',
        status: 'healthy',
        ruleVersion: 'v1.0',
        avgRttMs: 100,
        createdAt: Date.parse('2026-12-19T23:00:00Z'),
      });
      await runDailyMaintenance(env, nowMs);

      const updatedMix = await db
        .select()
        .from(nodeDailyStats)
        .where(eq(nodeDailyStats.nodeId, 'node_mix'))
        .get();
      expect(updatedMix).toEqual({
        nodeId: 'node_mix',
        statDate: '2026-12-19',
        totalChecks: 7,
        healthyChecks: 2,
        abnormalChecks: 3,
        indeterminateChecks: 2,
        avgRttMs: 70, // AVG(30, 60, 90, 100)
      });
    });

    it('caps probe_observations cleanup at exactly 2000 rows per run (2350 expired + 20 unexpired)', async () => {
      const nowMs = Date.parse('2026-12-20T03:00:00Z');
      expect(BATCH_DELETE_LIMIT).toBe(2000);

      const expiredBaseMs = nowMs - 20 * DAY_MS;
      const rows: Array<{ id: string; batchId: string; taskId: string; observedAt: number }> = [];
      for (let i = 0; i < 2350; i++) {
        rows.push({
          id: `obs_exp_${String(i).padStart(4, '0')}`,
          batchId: 'b_exp',
          taskId: 't_exp',
          observedAt: expiredBaseMs + i * 1000, // strictly increasing, all < nowMs - 14d
        });
      }
      for (let i = 0; i < 20; i++) {
        rows.push({
          id: `obs_keep_${String(i).padStart(2, '0')}`,
          batchId: 'b_keep',
          taskId: 't_keep',
          observedAt: nowMs - (13 - Math.floor(i / 2)) * DAY_MS, // all > nowMs - 14d
        });
      }
      await insertBatchObservations(rows);

      // Run 1: must delete EXACTLY 2000 oldest expired rows
      const run1 = await runDailyMaintenance(env, nowMs);
      expect(run1.observationsDeleted).toBe(2000);
      expect(run1.totalDeleted).toBe(2000);

      const countAfterRun1 = await env.DB.prepare(
        'SELECT COUNT(*) AS cnt FROM probe_observations',
      ).first<{ cnt: number }>();
      expect(Number(countAfterRun1?.cnt)).toBe(370);

      // Verify oldest expired row was deleted and 2000th+ expired & unexpired rows survive
      const oldestDeleted = await env.DB.prepare(
        'SELECT id FROM probe_observations WHERE id = ?',
      )
        .bind('obs_exp_0000')
        .first<{ id: string }>();
      expect(oldestDeleted).toBeNull();

      const survivingExpired = await env.DB.prepare(
        'SELECT id FROM probe_observations WHERE id = ?',
      )
        .bind('obs_exp_2000')
        .first<{ id: string }>();
      expect(survivingExpired?.id).toBe('obs_exp_2000');

      // Run 2: deletes the remaining 350 expired rows, leaving all 20 unexpired rows intact
      const run2 = await runDailyMaintenance(env, nowMs);
      expect(run2.observationsDeleted).toBe(350);
      expect(run2.totalDeleted).toBe(350);

      const remaining = await env.DB.prepare(
        'SELECT id FROM probe_observations ORDER BY id ASC',
      ).all<{ id: string }>();
      expect(remaining.results).toHaveLength(20);
      expect(remaining.results.every((r) => r.id.startsWith('obs_keep_'))).toBe(true);

      // Run 3: no more expired rows
      const run3 = await runDailyMaintenance(env, nowMs);
      expect(run3.observationsDeleted).toBe(0);
      expect(run3.totalDeleted).toBe(0);
    });

    it('enforces tiered retention across all tables while never deleting active batches, pending outbox/DLQ, unexpired sessions, or permanent node states', async () => {
      const db = createDb(env.DB);
      const nowMs = Date.parse('2026-12-20T03:00:00Z');
      const old15d = nowMs - 15 * DAY_MS;
      const fresh5d = nowMs - 5 * DAY_MS;
      const old95d = nowMs - 95 * DAY_MS;
      const fresh20d = nowMs - 20 * DAY_MS;
      const old10d = nowMs - 10 * DAY_MS;
      const fresh3d = nowMs - 3 * DAY_MS;
      const old500d = nowMs - 500 * DAY_MS;

      // Seed base entities for permanent node_plan_states & node_current_states
      await seedProvider('prov_1', 'globalping');
      await seedNode('node_perm_1', '1.1.1.1', 443);
      await seedNode('node_perm_2', '8.8.8.8', 443);
      await seedPlan('plan_perm', 'prov_1');
      await seedHealthyNodeState('node_perm_1', 'plan_perm', old500d);
      await seedHealthyNodeState('node_perm_2', 'plan_perm', old500d);

      // 1. probe_observations (14d): 3 expired + 2 fresh
      await insertBatchObservations([
        { id: 'obs_e1', batchId: 'b_e1', taskId: 't_e1', observedAt: old15d },
        { id: 'obs_e2', batchId: 'b_e1', taskId: 't_e1', observedAt: old15d - 1000 },
        { id: 'obs_e3', batchId: 'b_e1', taskId: 't_e1', observedAt: old15d - 2000 },
        { id: 'obs_k1', batchId: 'b_k1', taskId: 't_k1', observedAt: fresh5d },
        { id: 'obs_k2', batchId: 'b_k1', taskId: 't_k1', observedAt: nowMs - 14 * DAY_MS }, // exact cutoff -> kept (< cutoff only)
      ]);

      // 2. node_batch_summaries (90d): 2 expired + 2 fresh (not yesterday so rollup stays 0)
      await db.insert(nodeBatchSummaries).values([
        {
          id: 'nbs_e1',
          batchId: 'b_term_completed',
          planId: 'plan_perm',
          nodeId: 'node_perm_1',
          status: 'healthy',
          ruleVersion: 'v1.0',
          avgRttMs: 40,
          createdAt: old95d,
        },
        {
          id: 'nbs_e2',
          batchId: 'b_term_failed',
          planId: 'plan_perm',
          nodeId: 'node_perm_2',
          status: 'endpoint_unreachable',
          ruleVersion: 'v1.0',
          avgRttMs: null,
          createdAt: old95d - DAY_MS,
        },
        {
          id: 'nbs_k1',
          batchId: 'b_recent_done',
          planId: 'plan_perm',
          nodeId: 'node_perm_1',
          status: 'healthy',
          ruleVersion: 'v1.0',
          avgRttMs: 35,
          createdAt: fresh20d,
        },
        {
          id: 'nbs_k2',
          batchId: 'b_recent_done',
          planId: 'plan_perm',
          nodeId: 'node_perm_2',
          status: 'healthy',
          ruleVersion: 'v1.0',
          avgRttMs: 35,
          createdAt: fresh5d,
        },
      ]);

      // 3. check_batches + check_tasks (90d):
      //    4 expired terminal batches (8 tasks) + 1 fresh terminal batch (2 tasks) + 2 old active batches (4 tasks)
      const batchDefs: Array<{
        id: string;
        status: string;
        startedAt: number;
        finishedAt: number | null;
        sched: number;
      }> = [
        { id: 'b_term_completed', status: 'completed', startedAt: old95d - 60_000, finishedAt: old95d, sched: old95d - 60_000 },
        { id: 'b_term_partial', status: 'partial_completed', startedAt: old95d - 120_000, finishedAt: old95d - 60_000, sched: old95d - 120_000 },
        { id: 'b_term_paused', status: 'paused_budget', startedAt: old95d - 180_000, finishedAt: old95d - 120_000, sched: old95d - 180_000 },
        { id: 'b_term_failed_nullfin', status: 'failed', startedAt: old95d - 240_000, finishedAt: null, sched: old95d - 240_000 },
        { id: 'b_recent_done', status: 'completed', startedAt: fresh20d - 60_000, finishedAt: fresh20d, sched: fresh20d - 60_000 },
        { id: 'b_active_queued', status: 'queued', startedAt: old95d - 300_000, finishedAt: null, sched: old95d - 300_000 },
        { id: 'b_active_running', status: 'running', startedAt: old95d - 360_000, finishedAt: null, sched: old95d - 360_000 },
      ];

      for (const b of batchDefs) {
        await db.insert(checkBatches).values({
          id: b.id,
          planId: 'plan_perm',
          triggerType: 'schedule',
          mutateHysteresis: 1,
          sendNotifications: 1,
          scheduledForUtc: b.sched,
          status: b.status,
          currentStage: b.status === 'queued' || b.status === 'running' ? 'primary' : 'completed',
          ruleVersion: 'v1.0',
          snapshotJson: '{}',
          totalTasks: 2,
          completedTasks: 2,
          failedTasks: 0,
          deadlineAt: b.startedAt + 300_000,
          startedAt: b.startedAt,
          finishedAt: b.finishedAt,
        });

        for (let tIdx = 1; tIdx <= 2; tIdx++) {
          await db.insert(checkTasks).values({
            id: `task_${b.id}_${tIdx}`,
            batchId: b.id,
            providerAccountId: 'prov_1',
            targetKey: `1.1.1.${tIdx}:443`,
            checkType: 'tcping',
            phase: 'primary',
            targetHost: `1.1.1.${tIdx}`,
            targetPort: 443,
            probeSelectionJson: '{}',
            idempotencyKey: `idem_${b.id}_${tIdx}`,
            stage: b.status === 'queued' || b.status === 'running' ? 'polling' : 'completed',
            deadlineAt: b.startedAt + 300_000,
            updatedAt: b.finishedAt ?? b.startedAt,
          });
        }
      }

      // 4. notification_logs (90d): 2 expired + 1 fresh
      await db.insert(notificationLogs).values([
        { id: 'nlog_e1', channelId: 'ch_1', alertType: 'node_result', status: 'sent', sentAt: old95d },
        { id: 'nlog_e2', channelId: 'ch_1', alertType: 'recovery', status: 'failed', sentAt: old95d - DAY_MS },
        { id: 'nlog_k1', channelId: 'ch_1', alertType: 'node_result', status: 'sent', sentAt: fresh20d },
      ]);

      // 5. audit_logs (90d): 2 expired + 1 fresh
      await db.insert(auditLogs).values([
        { id: 'aud_e1', action: 'login_success', actor: 'admin', createdAt: old95d },
        { id: 'aud_e2', action: 'plan_updated', actor: 'admin', createdAt: old95d - DAY_MS },
        { id: 'aud_k1', action: 'login_success', actor: 'admin', createdAt: fresh20d },
      ]);

      // 6. outbox_events (7d for non-pending; NEVER delete pending): 2 expired + 1 fresh dispatched + 1 old pending
      await db.insert(outboxEvents).values([
        {
          id: 'out_e_dispatched',
          eventType: 'queue_submit_chunk',
          dedupKey: 'dk_out_e1',
          payloadJson: '{}',
          status: 'dispatched',
          createdAt: old10d - 1000,
          dispatchedAt: old10d,
        },
        {
          id: 'out_e_dead',
          eventType: 'queue_notify',
          dedupKey: 'dk_out_e2',
          payloadJson: '{}',
          status: 'dead_letter',
          createdAt: old10d,
          dispatchedAt: null,
        },
        {
          id: 'out_k_recent',
          eventType: 'queue_submit_chunk',
          dedupKey: 'dk_out_k1',
          payloadJson: '{}',
          status: 'dispatched',
          createdAt: fresh3d - 1000,
          dispatchedAt: fresh3d,
        },
        {
          id: 'out_k_pending_old',
          eventType: 'queue_notify',
          dedupKey: 'dk_out_k2',
          payloadJson: '{}',
          status: 'pending',
          createdAt: old95d,
          dispatchedAt: null,
        },
      ]);

      // 7. dlq_messages (7d for non-pending; NEVER delete pending): 2 expired + 1 fresh handled + 1 old pending
      await db.insert(dlqMessages).values([
        {
          id: 'dlq_e_replayed',
          messageType: 'queue_notify',
          batchId: 'b_term_completed',
          payloadJson: '{}',
          status: 'replayed',
          receivedAt: old10d - 1000,
          handledAt: old10d,
        },
        {
          id: 'dlq_e_dismissed',
          messageType: 'queue_submit_chunk',
          batchId: 'b_term_completed',
          payloadJson: '{}',
          status: 'dismissed',
          receivedAt: old10d,
          handledAt: null,
        },
        {
          id: 'dlq_k_recent',
          messageType: 'queue_notify',
          batchId: 'b_recent_done',
          payloadJson: '{}',
          status: 'replayed',
          receivedAt: fresh3d - 1000,
          handledAt: fresh3d,
        },
        {
          id: 'dlq_k_pending_old',
          messageType: 'queue_finalize_batch',
          batchId: 'b_active_running',
          payloadJson: '{}',
          status: 'pending',
          receivedAt: old95d,
          handledAt: null,
        },
      ]);

      // 8. admin_sessions (expires_at <= nowMs): 2 expired + 1 unexpired
      await db.insert(adminSessions).values([
        { id: 'sess_e1', tokenHash: 'h_e1', createdAt: old10d, expiresAt: nowMs - 1, lastSeenAt: old10d },
        { id: 'sess_e2', tokenHash: 'h_e2', createdAt: old10d, expiresAt: nowMs, lastSeenAt: old10d },
        { id: 'sess_k1', tokenHash: 'h_k1', createdAt: fresh3d, expiresAt: nowMs + 3_600_000, lastSeenAt: fresh3d },
      ]);

      // 9. login_rate_limits: 2 expired + 1 locked + 1 fresh
      await db.insert(loginRateLimits).values([
        { bucketKey: 'ip:expired_unlocked', failCount: 3, windowStartAt: nowMs - 2 * DAY_MS, lockedUntil: null },
        { bucketKey: 'ip:expired_past_lock', failCount: 5, windowStartAt: nowMs - 2 * DAY_MS, lockedUntil: nowMs - 1000 },
        { bucketKey: 'ip:still_locked', failCount: 5, windowStartAt: nowMs - 2 * DAY_MS, lockedUntil: nowMs + 60_000 },
        { bucketKey: 'ip:fresh_window', failCount: 2, windowStartAt: nowMs - 3_600_000, lockedUntil: null },
      ]);

      // 10. node_daily_stats (365d -> cutoffDateUtc = 2025-12-20): 2 expired (366d, 367d) + 2 kept (365d boundary, recent)
      await db.insert(nodeDailyStats).values([
        { nodeId: 'node_perm_1', statDate: '2025-12-19', totalChecks: 10, healthyChecks: 10, abnormalChecks: 0, indeterminateChecks: 0, avgRttMs: 20 },
        { nodeId: 'node_perm_2', statDate: '2025-12-18', totalChecks: 10, healthyChecks: 9, abnormalChecks: 1, indeterminateChecks: 0, avgRttMs: 25 },
        { nodeId: 'node_perm_1', statDate: '2025-12-20', totalChecks: 10, healthyChecks: 10, abnormalChecks: 0, indeterminateChecks: 0, avgRttMs: 20 },
        { nodeId: 'node_perm_2', statDate: '2026-12-10', totalChecks: 10, healthyChecks: 10, abnormalChecks: 0, indeterminateChecks: 0, avgRttMs: 22 },
      ]);

      const summary = await runDailyMaintenance(env, nowMs);

      expect(summary).toEqual({
        statDate: '2026-12-19',
        dailyStatsUpserted: 0,
        observationsDeleted: 3,
        summariesDeleted: 2,
        tasksDeleted: 8,
        batchesDeleted: 4,
        notificationLogsDeleted: 2,
        auditLogsDeleted: 2,
        outboxDeleted: 2,
        dlqDeleted: 2,
        sessionsDeleted: 2,
        rateLimitsDeleted: 2,
        dailyStatsDeleted: 2,
        totalDeleted: 31,
      });

      // Verify preserved rows across every table
      expect((await db.select().from(probeObservations).all()).map((r) => r.id).sort()).toEqual([
        'obs_k1',
        'obs_k2',
      ]);
      expect((await db.select().from(nodeBatchSummaries).all()).map((r) => r.id).sort()).toEqual([
        'nbs_k1',
        'nbs_k2',
      ]);
      expect((await db.select().from(checkBatches).all()).map((r) => r.id).sort()).toEqual([
        'b_active_queued',
        'b_active_running',
        'b_recent_done',
      ]);
      expect((await db.select().from(checkTasks).all()).map((r) => r.batchId).sort()).toEqual([
        'b_active_queued',
        'b_active_queued',
        'b_active_running',
        'b_active_running',
        'b_recent_done',
        'b_recent_done',
      ]);
      expect((await db.select().from(notificationLogs).all()).map((r) => r.id)).toEqual(['nlog_k1']);
      expect((await db.select().from(auditLogs).all()).map((r) => r.id)).toEqual(['aud_k1']);
      expect((await db.select().from(outboxEvents).all()).map((r) => r.id).sort()).toEqual([
        'out_k_pending_old',
        'out_k_recent',
      ]);
      expect((await db.select().from(dlqMessages).all()).map((r) => r.id).sort()).toEqual([
        'dlq_k_pending_old',
        'dlq_k_recent',
      ]);
      expect((await db.select().from(adminSessions).all()).map((r) => r.id)).toEqual(['sess_k1']);
      expect((await db.select().from(loginRateLimits).all()).map((r) => r.bucketKey).sort()).toEqual([
        'ip:fresh_window',
        'ip:still_locked',
      ]);
      expect((await db.select().from(nodeDailyStats).all()).map((r) => r.statDate).sort()).toEqual([
        '2025-12-20',
        '2026-12-10',
      ]);

      // Permanent node state tables MUST NEVER be deleted
      expect((await db.select().from(nodePlanStates).all()).map((r) => r.nodeId).sort()).toEqual([
        'node_perm_1',
        'node_perm_2',
      ]);
      expect((await db.select().from(nodeCurrentStates).all()).map((r) => r.nodeId).sort()).toEqual([
        'node_perm_1',
        'node_perm_2',
      ]);
    });

    it('reads configurable retentionDays from app_settings(runtime)', async () => {
      const db = createDb(env.DB);
      const nowMs = Date.parse('2026-12-20T03:00:00Z');

      await db.insert(appSettings).values({
        key: 'runtime',
        valueJson: JSON.stringify({
          retentionDays: {
            observations: 7,
            batches: 30,
            daily: 180,
          },
        }),
        updatedAt: nowMs,
      });

      // 10d old observations -> deleted under 7d config (would survive under default 14d)
      await insertBatchObservations([
        { id: 'obs_10d', batchId: 'b1', taskId: 't1', observedAt: nowMs - 10 * DAY_MS },
        { id: 'obs_5d', batchId: 'b2', taskId: 't2', observedAt: nowMs - 5 * DAY_MS },
      ]);

      // 45d old summary & batch -> deleted under 30d config (would survive under default 90d)
      await db.insert(nodeBatchSummaries).values([
        {
          id: 'nbs_45d',
          batchId: 'b_45d',
          planId: null,
          nodeId: 'n1',
          status: 'healthy',
          ruleVersion: 'v1.0',
          avgRttMs: 25,
          createdAt: nowMs - 45 * DAY_MS,
        },
        {
          id: 'nbs_20d',
          batchId: 'b_20d',
          planId: null,
          nodeId: 'n1',
          status: 'healthy',
          ruleVersion: 'v1.0',
          avgRttMs: 25,
          createdAt: nowMs - 20 * DAY_MS,
        },
      ]);

      // 200d old daily stats -> deleted under 180d config (would survive under default 365d)
      await db.insert(nodeDailyStats).values([
        { nodeId: 'n1', statDate: '2026-06-01', totalChecks: 5, healthyChecks: 5, abnormalChecks: 0, indeterminateChecks: 0, avgRttMs: 20 },
        { nodeId: 'n1', statDate: '2026-09-01', totalChecks: 5, healthyChecks: 5, abnormalChecks: 0, indeterminateChecks: 0, avgRttMs: 20 },
      ]);

      const res = await runDailyMaintenance(env, nowMs);
      expect(res.observationsDeleted).toBe(1);
      expect(res.summariesDeleted).toBe(1);
      expect(res.dailyStatsDeleted).toBe(1);

      expect((await db.select().from(probeObservations).all()).map((r) => r.id)).toEqual(['obs_5d']);
      expect((await db.select().from(nodeBatchSummaries).all()).map((r) => r.id)).toEqual(['nbs_20d']);
      expect((await db.select().from(nodeDailyStats).all()).map((r) => r.statDate)).toEqual(['2026-09-01']);
    });

    it('drains expired check_tasks before deleting check_batches to prevent unbounded ON DELETE CASCADE and supports stateless beforeDelete hooks', async () => {
      const db = createDb(env.DB);
      const nowMs = Date.parse('2026-12-20T03:00:00Z');
      const old95d = nowMs - 95 * DAY_MS;

      await db.insert(checkBatches).values({
        id: 'b_cascade_guard',
        planId: null,
        triggerType: 'schedule',
        mutateHysteresis: 1,
        sendNotifications: 0,
        scheduledForUtc: old95d,
        status: 'completed',
        currentStage: 'completed',
        ruleVersion: 'v1.0',
        snapshotJson: '{}',
        totalTasks: 3,
        completedTasks: 3,
        failedTasks: 0,
        deadlineAt: old95d + 300_000,
        startedAt: old95d,
        finishedAt: old95d + 10_000,
      });

      for (let i = 1; i <= 3; i++) {
        await db.insert(checkTasks).values({
          id: `task_cg_${i}`,
          batchId: 'b_cascade_guard',
          providerAccountId: 'prov_1',
          targetKey: `1.1.1.${i}:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `1.1.1.${i}`,
          targetPort: 443,
          probeSelectionJson: '{}',
          idempotencyKey: `idem_cg_${i}`,
          stage: 'completed',
          deadlineAt: old95d + 300_000,
          updatedAt: old95d + i * 1000,
        });
      }

      const hookCalls: string[] = [];
      const beforeDelete = async (ctx: MaintenanceArchiveContext) => {
        hookCalls.push(`${ctx.statDate}:${ctx.batchDeleteLimit}`);
      };

      // Run 1 with limit=2 deletes only 2 tasks and MUST NOT cascade-delete the parent batch + 3rd task
      const run1 = await runDailyMaintenance(env, nowMs, { batchDeleteLimit: 2, beforeDelete });
      expect(run1.tasksDeleted).toBe(2);
      expect(run1.batchesDeleted).toBe(0);
      expect(await db.select().from(checkTasks).all()).toHaveLength(1);
      expect(await db.select().from(checkBatches).all()).toHaveLength(1);

      // Run 2 drains the 3rd task and then deletes the now-empty parent batch
      const run2 = await runDailyMaintenance(env, nowMs, { batchDeleteLimit: 2, beforeDelete });
      expect(run2.tasksDeleted).toBe(1);
      expect(run2.batchesDeleted).toBe(1);
      expect(await db.select().from(checkTasks).all()).toHaveLength(0);
      expect(await db.select().from(checkBatches).all()).toHaveLength(0);

      expect(hookCalls).toEqual(['2026-12-19:2', '2026-12-19:2']);
    });

    it('preserves yesterday full UTC node_batch_summaries window when retentionDays.batches === 1 so re-runs keep node_daily_stats intact', async () => {
      const db = createDb(env.DB);
      const nowMs = Date.parse('2026-12-20T03:00:00Z');

      await db.insert(appSettings).values({
        key: 'runtime',
        valueJson: JSON.stringify({
          retentionDays: {
            observations: 14,
            batches: 1,
            daily: 365,
          },
        }),
        updatedAt: nowMs,
      });

      await db.insert(nodeBatchSummaries).values([
        // Day before yesterday (2026-12-18) -> strictly before yesterdayStartMs -> MUST be deleted
        {
          id: 'nbs_prev2',
          batchId: 'b_prev2',
          planId: 'plan_1',
          nodeId: 'node_ret1',
          status: 'healthy',
          ruleVersion: 'v1.0',
          avgRttMs: 10,
          createdAt: Date.parse('2026-12-18T23:00:00Z'),
        },
        // Yesterday 00:30 UTC (within [00:00, 03:00) overlap if batchesBeforeMs weren't clamped to yesterdayStartMs!)
        {
          id: 'nbs_yest_early',
          batchId: 'b_yest_1',
          planId: 'plan_1',
          nodeId: 'node_ret1',
          status: 'healthy',
          ruleVersion: 'v1.0',
          avgRttMs: 20,
          createdAt: Date.parse('2026-12-19T00:30:00Z'),
        },
        // Yesterday 14:00 UTC
        {
          id: 'nbs_yest_late',
          batchId: 'b_yest_2',
          planId: 'plan_1',
          nodeId: 'node_ret1',
          status: 'partial_degraded',
          ruleVersion: 'v1.0',
          avgRttMs: 80,
          createdAt: Date.parse('2026-12-19T14:00:00Z'),
        },
      ]);

      // Run 1: rolls up both yesterday rows, deletes ONLY 2026-12-18 row, keeps both 2026-12-19 rows
      const run1 = await runDailyMaintenance(env, nowMs);
      expect(run1.statDate).toBe('2026-12-19');
      expect(run1.dailyStatsUpserted).toBe(1);
      expect(run1.summariesDeleted).toBe(1);

      const expectedDaily = {
        nodeId: 'node_ret1',
        statDate: '2026-12-19',
        totalChecks: 2,
        healthyChecks: 1,
        abnormalChecks: 1,
        indeterminateChecks: 0,
        avgRttMs: 50, // AVG(20, 80)
      };

      const statsAfterRun1 = await db
        .select()
        .from(nodeDailyStats)
        .where(eq(nodeDailyStats.nodeId, 'node_ret1'))
        .get();
      expect(statsAfterRun1).toEqual(expectedDaily);

      // Run 2 on the same UTC day (e.g. backlog drain or retry): MUST NOT deflate counts or skew avg_rtt_ms
      const run2 = await runDailyMaintenance(env, nowMs);
      expect(run2.summariesDeleted).toBe(0);

      const statsAfterRun2 = await db
        .select()
        .from(nodeDailyStats)
        .where(eq(nodeDailyStats.nodeId, 'node_ret1'))
        .get();
      expect(statsAfterRun2).toEqual(expectedDaily);
      expect((await db.select().from(nodeBatchSummaries).all()).map((r) => r.id).sort()).toEqual([
        'nbs_yest_early',
        'nbs_yest_late',
      ]);

      // Next UTC day (2026-12-21T03:00:00Z): 2026-12-19 summaries are now older than yesterdayStartMs (2026-12-20) -> pruned cleanly
      const runNextDay = await runDailyMaintenance(env, Date.parse('2026-12-21T03:00:00Z'));
      expect(runNextDay.summariesDeleted).toBe(2);
      expect(await db.select().from(nodeBatchSummaries).all()).toHaveLength(0);
    });

    it('triggers daily maintenance from runMinuteTick only once per UTC day at UTC 03:00 and isolates maintenance errors from earlier steps', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();

      await seedProvider('prov_resume', 'globalping', {
        pauseReason: 'circuit_open',
        pausedUntil: Date.parse('2026-12-20T03:00:00Z'),
        consecutiveApiErrors: 5,
      });

      await db.insert(nodeBatchSummaries).values({
        id: 'nbs_yest',
        batchId: 'b_yest',
        planId: 'p1',
        nodeId: 'n_cron',
        status: 'healthy',
        ruleVersion: 'v1.0',
        avgRttMs: 44,
        createdAt: Date.parse('2026-12-19T15:00:00Z'),
      });

      await insertBatchObservations([
        { id: 'obs_cron_1', batchId: 'b_old', taskId: 't_old', observedAt: Date.parse('2026-12-01T00:00:00Z') },
        { id: 'obs_cron_2', batchId: 'b_old', taskId: 't_old', observedAt: Date.parse('2026-12-02T00:00:00Z') },
      ]);

      // 02:59 UTC -> must NOT run maintenance
      const tick0259 = await runMinuteTick(testEnv, Date.parse('2026-12-20T02:59:00Z'));
      expect(tick0259.maintenanceRan).toBe(false);
      expect(tick0259.maintenance).toBeUndefined();
      expect(await db.select().from(probeObservations).all()).toHaveLength(2);

      // 03:01 UTC -> must NOT run maintenance
      const tick0301 = await runMinuteTick(testEnv, Date.parse('2026-12-20T03:01:00Z'));
      expect(tick0301.maintenanceRan).toBe(false);
      expect(tick0301.maintenance).toBeUndefined();
      expect(await db.select().from(probeObservations).all()).toHaveLength(2);

      // 03:00 UTC with skipMaintenance -> must NOT run maintenance
      const tickSkipped = await runMinuteTick(testEnv, Date.parse('2026-12-20T03:00:00Z'), {
        skipMaintenance: true,
      });
      expect(tickSkipped.maintenanceRan).toBe(false);
      expect(tickSkipped.maintenance).toBeUndefined();
      expect(await db.select().from(probeObservations).all()).toHaveLength(2);

      // Reset prov_resume to test Step 1 + Step 5 error isolation at 03:00 UTC
      await db
        .update(providerAccounts)
        .set({
          pauseReason: 'circuit_open',
          pausedUntil: Date.parse('2026-12-20T03:00:00Z'),
        })
        .where(eq(providerAccounts.id, 'prov_resume'));

      const tickWithErr = await runMinuteTick(testEnv, Date.parse('2026-12-20T03:00:00Z'), {
        maintenanceBeforeDelete: async () => {
          throw new Error('Simulated R2 archive failure');
        },
      });
      // Step 1 still succeeded even though Step 5 failed (and failed run MUST NOT set completion marker!)
      expect(tickWithErr.providersResumed).toBe(1);
      expect(tickWithErr.maintenanceRan).toBe(false);
      expect(tickWithErr.errors.some((e) => e.includes('step5_daily_maintenance'))).toBe(true);
      // Pre-delete failure aborted deletion so no unarchived observations were lost
      expect(await db.select().from(probeObservations).all()).toHaveLength(2);

      // 03:00 UTC retry after failure -> executes maintenance and records per-UTC-day marker
      const tick0300 = await runMinuteTick(testEnv, Date.parse('2026-12-20T03:00:00Z'));
      expect(tick0300.errors).toEqual([]);
      expect(tick0300.maintenanceRan).toBe(true);
      expect(tick0300.maintenance).toBeDefined();
      expect(tick0300.maintenance!.statDate).toBe('2026-12-19');
      expect(tick0300.maintenance!.dailyStatsUpserted).toBe(1);
      expect(tick0300.maintenance!.observationsDeleted).toBe(2);
      expect(await db.select().from(probeObservations).all()).toHaveLength(0);

      // Duplicate 03:00 UTC Cron delivery on the SAME UTC day -> skipped cleanly (0 extra deletes, 0 hook calls)
      await insertBatchObservations([
        { id: 'obs_cron_dup', batchId: 'b_old', taskId: 't_old', observedAt: Date.parse('2026-12-03T00:00:00Z') },
      ]);
      let duplicateHookCalls = 0;
      const tick0300Dup = await runMinuteTick(testEnv, Date.parse('2026-12-20T03:00:30Z'), {
        maintenanceBeforeDelete: async () => {
          duplicateHookCalls++;
        },
      });
      expect(tick0300Dup.errors).toEqual([]);
      expect(tick0300Dup.maintenanceRan).toBe(false);
      expect(tick0300Dup.maintenance).toBeUndefined();
      expect(duplicateHookCalls).toBe(0);
      // Newly seeded expired row was NOT deleted by the duplicate same-day tick
      expect(await db.select().from(probeObservations).all()).toHaveLength(1);

      // Next UTC day at 03:00 -> marker allows fresh daily run
      const tickNextDay = await runMinuteTick(testEnv, Date.parse('2026-12-21T03:00:00Z'), {
        maintenanceBeforeDelete: async () => {
          duplicateHookCalls++;
        },
      });
      expect(tickNextDay.errors).toEqual([]);
      expect(tickNextDay.maintenanceRan).toBe(true);
      expect(tickNextDay.maintenance!.statDate).toBe('2026-12-20');
      expect(tickNextDay.maintenance!.observationsDeleted).toBe(1);
      expect(duplicateHookCalls).toBe(1);
      expect(await db.select().from(probeObservations).all()).toHaveLength(0);
    });
  });

  describe('Fault-injection resilience acceptance tests (Milestone 3)', () => {
    it('auto-resumes daily_budget at UTC 00:00 while keeping quota_exhausted paused until manual resume', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();

      const beforeMidnight = Date.parse('2026-12-20T23:59:00Z');
      const midnightUtc = Date.parse('2026-12-21T00:00:00Z');

      await seedProvider('prov_daily', 'bt_probe', {
        dailyBudgetCredits: 100,
        usedTodayCredits: 100,
        usedTodayDate: '2026-12-20',
        pauseReason: 'daily_budget',
        pausedUntil: midnightUtc,
      });

      await seedProvider('prov_quota', 'bt_probe', {
        dailyBudgetCredits: 500,
        usedTodayCredits: 45,
        usedTodayDate: '2026-12-20',
        pauseReason: 'quota_exhausted',
        pausedUntil: null,
      });

      // Before UTC 00:00, both providers are blocked
      const preDailyGuard = await checkProviderBudgetAndCircuit(db, 'prov_daily', beforeMidnight);
      expect(preDailyGuard.allowed).toBe(false);
      expect(preDailyGuard.reason).toBe('daily_budget');

      const preQuotaGuard = await checkProviderBudgetAndCircuit(db, 'prov_quota', beforeMidnight);
      expect(preQuotaGuard.allowed).toBe(false);
      expect(preQuotaGuard.reason).toBe('quota_exhausted');

      // At UTC 00:00, runMinuteTick resumes daily_budget and rolls over date without unpausing quota_exhausted
      const summary = await runMinuteTick(testEnv, midnightUtc);
      expect(summary.errors).toEqual([]);
      expect(summary.providersResumed).toBe(1);
      expect(summary.providersRolledOver).toBe(1);

      const dailyAfter = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_daily'))
        .get();
      expect(dailyAfter?.pauseReason).toBeNull();
      expect(dailyAfter?.pausedUntil).toBeNull();
      expect(dailyAfter?.usedTodayCredits).toBe(0);
      expect(dailyAfter?.usedTodayDate).toBe('2026-12-21');

      const quotaAfter = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_quota'))
        .get();
      expect(quotaAfter?.pauseReason).toBe('quota_exhausted');
      expect(quotaAfter?.pausedUntil).toBeNull();
      expect(quotaAfter?.usedTodayCredits).toBe(0);
      expect(quotaAfter?.usedTodayDate).toBe('2026-12-21');

      const postDailyGuard = await checkProviderBudgetAndCircuit(db, 'prov_daily', midnightUtc);
      expect(postDailyGuard.allowed).toBe(true);

      const postQuotaGuard = await checkProviderBudgetAndCircuit(db, 'prov_quota', midnightUtc);
      expect(postQuotaGuard.allowed).toBe(false);
      expect(postQuotaGuard.reason).toBe('quota_exhausted');
    });

    it('opens circuit_open after 5 consecutive upstream 5xx errors, prevents mass false endpoint_unreachable verdicts, and auto-recovers at +15m', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-20T10:00:00Z');

      await seedProvider('prov_flaky', 'globalping');

      // Seed real encrypted notification channel + policy so any false fault alert would hit spy fetch
      const chAlertEncrypted = await encryptSecret(
        env.APP_MASTER_KEY,
        JSON.stringify({ url: 'https://alerts.example.test/circuit' }),
        'notification_channels:ch_alert:config',
      );
      await db.insert(notificationChannels).values({
        id: 'ch_alert',
        name: 'Alert Webhook',
        channelType: 'webhook',
        enabled: 1,
        configEncrypted: chAlertEncrypted,
        createdAt: t0 - DAY_MS,
        updatedAt: t0 - DAY_MS,
      });
      await db.insert(notificationPolicies).values({
        id: 'pol_alert',
        name: 'Strict Alert',
        channelIdsJson: JSON.stringify(['ch_alert']),
        contentMode: 'abnormal_only',
        aggregationMode: 'batch_digest',
        triggerMode: 'on_change',
        cooldownMin: 0,
        repeatIntervalHr: 0,
        systemAlertsEnabled: 0,
        createdAt: t0 - DAY_MS,
        updatedAt: t0 - DAY_MS,
      });

      await seedPlan('plan_circuit', 'prov_flaky', {
        nextRunAtUtc: t0,
        notificationPolicyId: 'pol_alert',
        pollingConfigJson: JSON.stringify(
          PollingConfigSchema.parse({
            pollIntervalSec: 15,
            maxPollAttempts: 3,
            deadlineSec: 300,
            chunkSize: 1,
            queueSaverMode: false,
          }),
        ),
      });

      // Seed 6 previously confirmed-healthy TCP nodes
      const prevValidAt = t0 - 300_000;
      const nodeIds = ['n_cb_1', 'n_cb_2', 'n_cb_3', 'n_cb_4', 'n_cb_5', 'n_cb_6'];
      for (let i = 0; i < nodeIds.length; i++) {
        await seedNode(nodeIds[i]!, `198.51.100.${i + 1}`, 443);
        await seedHealthyNodeState(nodeIds[i]!, 'plan_circuit', prevValidAt);
      }

      // Tick schedules batch with 6 submit chunks (chunkSize = 1)
      const tickCreate = await runMinuteTick(testEnv, t0);
      expect(tickCreate.errors).toEqual([]);
      expect(tickCreate.batchesCreated).toBe(1);
      expect(sent.filter((m) => m.body.type === 'queue_submit_chunk')).toHaveLength(6);

      // Process all 6 submit chunks against a 5xx PROVIDER_OUTAGE adapter
      let submitCalls = 0;
      const outageAdapter: Partial<ProbeProviderAdapter> = {
        type: 'globalping',
        getCapabilities: () => DEFAULT_GP_CAPS,
        async submitCheck() {
          submitCalls++;
          throw new ProviderError('PROVIDER_OUTAGE', 'Upstream HTTP 503 Service Unavailable', {
            providerType: 'globalping',
            httpStatus: 503,
          });
        },
      };

      const submitPayloads = sent.splice(0, sent.length).map((m) => m.body);
      const { batch: submitBatch, messages: submitMsgs } = makeMessageBatch(submitPayloads);
      await handleCheckQueueBatch(submitBatch, testEnv, {
        nowMs: t0,
        adapterOverride: outageAdapter,
      });
      expect(submitMsgs.every((m) => m.acked)).toBe(true);

      // Exactly 5 upstream submits ran -> 5th opened circuit_open -> 6th was short-circuited!
      expect(submitCalls).toBe(5);

      const provOpen = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_flaky'))
        .get();
      expect(provOpen?.consecutiveApiErrors).toBe(5);
      expect(provOpen?.pauseReason).toBe('circuit_open');
      expect(provOpen?.pausedUntil).toBe(t0 + 15 * 60_000);

      // Finalize batch message was enqueued automatically once all 6 tasks reached provider_error
      const finalizePayloads = sent.splice(0, sent.length).map((m) => m.body);
      expect(finalizePayloads).toHaveLength(1);
      expect(finalizePayloads[0]?.type).toBe('queue_finalize_batch');

      let webhookCalls = 0;
      const spyFetch: typeof fetch = async () => {
        webhookCalls++;
        return new Response('ok', { status: 200 });
      };

      const { batch: finBatch, messages: finMsgs } = makeMessageBatch(finalizePayloads);
      await handleCheckQueueBatch(finBatch, testEnv, {
        nowMs: t0 + 1000,
        fetchImpl: spyFetch,
      });
      expect(finMsgs[0]?.acked).toBe(true);

      // Process any queued notify messages through the REAL notification policy engine
      if (sent.length > 0) {
        const notifyPayloads = sent.splice(0, sent.length).map((m) => m.body);
        const { batch: notifyBatch, messages: notifyMsgs } = makeMessageBatch(notifyPayloads);
        await handleCheckQueueBatch(notifyBatch, testEnv, {
          nowMs: t0 + 2000,
          fetchImpl: spyFetch,
        });
        expect(notifyMsgs.every((m) => m.acked)).toBe(true);
      }

      // Zero mass false endpoint_unreachable verdicts: rawCandidateStatus is check_error_indeterminate,
      // while confirmed status & lastValidCheckAt preserve prior healthy state!
      const planStates = await db.select().from(nodePlanStates).all();
      expect(planStates).toHaveLength(6);
      expect(planStates.every((s) => s.rawCandidateStatus === 'check_error_indeterminate')).toBe(true);
      expect(planStates.every((s) => s.status === 'healthy')).toBe(true);
      expect(planStates.every((s) => s.consecutiveAbnormalRounds === 0)).toBe(true);
      expect(planStates.every((s) => s.lastValidCheckAt === prevValidAt)).toBe(true);

      const summaries = await db.select().from(nodeBatchSummaries).all();
      expect(summaries).toHaveLength(6);
      expect(summaries.every((s) => s.status === 'healthy')).toBe(true);
      expect(summaries.some((s) => s.status === 'endpoint_unreachable')).toBe(false);
      expect(summaries.every((s) => (s.explanationText ?? '').includes('无法判断'))).toBe(true);

      const currentStates = await db.select().from(nodeCurrentStates).all();
      expect(currentStates).toHaveLength(6);
      expect(currentStates.every((s) => s.status === 'healthy')).toBe(true);

      // Zero false fault notifications dispatched via webhook or recorded in notification_logs
      expect(webhookCalls).toBe(0);
      expect(await db.select().from(notificationLogs).all()).toHaveLength(0);

      // At +14m, circuit breaker MUST still be open
      const tick14m = await runMinuteTick(testEnv, t0 + 14 * 60_000);
      expect(tick14m.providersResumed).toBe(0);
      const provAt14m = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_flaky'))
        .get();
      expect(provAt14m?.pauseReason).toBe('circuit_open');

      // At +15m, runMinuteTick auto-recovers circuit_open
      const tick15m = await runMinuteTick(testEnv, t0 + 15 * 60_000);
      expect(tick15m.errors).toEqual([]);
      expect(tick15m.providersResumed).toBe(1);

      const provRecovered = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_flaky'))
        .get();
      expect(provRecovered?.pauseReason).toBeNull();
      expect(provRecovered?.pausedUntil).toBeNull();

      // Next successful probe resets consecutiveApiErrors back to 0
      const succ = await recordProviderSuccess(db, 'prov_flaky', t0 + 16 * 60_000, 0);
      expect(succ.pauseReason).toBeNull();
      const provClean = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_flaky'))
        .get();
      expect(provClean?.consecutiveApiErrors).toBe(0);
    });

    it('prevents duplicate billing, batch mutation, and false fault alarms under duplicate queue redelivery, paid SUBMIT_TIMEOUT_UNCERTAIN, and DLQ replay on finalized batch', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-20T12:00:00Z');

      const chPaidEncrypted = await encryptSecret(
        env.APP_MASTER_KEY,
        JSON.stringify({ url: 'https://alerts.example.test/paid' }),
        'notification_channels:ch_paid:config',
      );
      await db.insert(notificationChannels).values({
        id: 'ch_paid',
        name: 'Paid Plan Webhook',
        channelType: 'webhook',
        enabled: 1,
        configEncrypted: chPaidEncrypted,
        createdAt: t0 - DAY_MS,
        updatedAt: t0 - DAY_MS,
      });
      await db.insert(notificationPolicies).values({
        id: 'pol_paid',
        name: 'Paid Plan Alert Policy',
        channelIdsJson: JSON.stringify(['ch_paid']),
        contentMode: 'abnormal_only',
        aggregationMode: 'batch_digest',
        triggerMode: 'on_change',
        cooldownMin: 0,
        repeatIntervalHr: 0,
        systemAlertsEnabled: 0,
        createdAt: t0 - DAY_MS,
        updatedAt: t0 - DAY_MS,
      });

      await seedProvider('prov_bt', 'bt_probe', {
        dailyBudgetCredits: 100,
        usedTodayCredits: 0,
        usedTodayDate: '2026-12-20',
      });
      await seedNode('node_paid', '203.0.113.10', 443);
      await seedPlan('plan_paid', 'prov_bt', {
        notificationPolicyId: 'pol_paid',
        pollingConfigJson: JSON.stringify(
          PollingConfigSchema.parse({
            pollIntervalSec: 15,
            maxPollAttempts: 3,
            deadlineSec: 300,
            chunkSize: 4,
            queueSaverMode: false,
          }),
        ),
      });
      await seedHealthyNodeState('node_paid', 'plan_paid', t0 - 300_000);

      let webhookCalls = 0;
      const spyFetch: typeof fetch = async () => {
        webhookCalls++;
        return new Response('ok', { status: 200 });
      };

      // -----------------------------------------------------------------------
      // Part 1: Paid async run + duplicate submit & duplicate poll redelivery
      // -----------------------------------------------------------------------
      const { batchId: batch1Id } = await triggerManualBatch(
        testEnv,
        { type: 'manual_plan', planId: 'plan_paid', mutateHysteresis: true, sendNotifications: true },
        { nowMs: t0 },
      );

      const submit1Payload = sent.shift()!.body;
      expect(submit1Payload.type).toBe('queue_submit_chunk');

      let b1SubmitCalls = 0;
      let b1PollCalls = 0;
      const paidHealthyAdapter: Partial<ProbeProviderAdapter> = {
        type: 'bt_probe',
        getCapabilities: () => DEFAULT_BT_CAPS,
        async submitCheck() {
          b1SubmitCalls++;
          return {
            mode: 'async',
            externalTaskId: 'bt_ext_1',
            estimatedCredits: 5,
          };
        },
        async pollResult() {
          b1PollCalls++;
          return {
            status: 'completed',
            observations: makeHealthyObservations(t0 + 15_000),
            actualCredits: 5,
          };
        },
      };

      // Deliver identical queue_submit_chunk 3 times (initial + 2 redeliveries)
      for (let attempt = 0; attempt < 3; attempt++) {
        const { batch, messages } = makeMessageBatch([submit1Payload]);
        await handleCheckQueueBatch(batch, testEnv, {
          nowMs: t0 + attempt * 1000,
          adapterOverride: paidHealthyAdapter,
        });
        expect(messages[0]?.acked).toBe(true);
      }
      expect(b1SubmitCalls).toBe(1);

      const poll1Payload = sent.shift()!.body;
      expect(poll1Payload.type).toBe('queue_poll_chunk');
      expect(sent).toHaveLength(0);

      // Deliver identical queue_poll_chunk 3 times (initial + 2 redeliveries)
      for (let attempt = 0; attempt < 3; attempt++) {
        const { batch, messages } = makeMessageBatch([poll1Payload]);
        await handleCheckQueueBatch(batch, testEnv, {
          nowMs: t0 + 15_000 + attempt * 1000,
          adapterOverride: paidHealthyAdapter,
        });
        expect(messages[0]?.acked).toBe(true);
      }
      expect(b1PollCalls).toBe(1);

      // Credits charged EXACTLY ONCE (5 credits, NOT 10 or 15!)
      const provAfterB1 = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_bt'))
        .get();
      expect(provAfterB1?.usedTodayCredits).toBe(5);

      const finalize1Payload = sent.shift()!.body;
      expect(finalize1Payload.type).toBe('queue_finalize_batch');
      {
        const { batch, messages } = makeMessageBatch([finalize1Payload]);
        await handleCheckQueueBatch(batch, testEnv, { nowMs: t0 + 20_000, fetchImpl: spyFetch });
        expect(messages[0]?.acked).toBe(true);
      }
      // Drain Batch 1's queue_notify through real notification policy engine (healthy -> 0 alerts)
      if (sent.length > 0) {
        const b1NotifyPayloads = sent.splice(0, sent.length).map((m) => m.body);
        expect(b1NotifyPayloads.every((p) => p.type === 'queue_notify')).toBe(true);
        const { batch, messages } = makeMessageBatch(b1NotifyPayloads);
        await handleCheckQueueBatch(batch, testEnv, { nowMs: t0 + 21_000, fetchImpl: spyFetch });
        expect(messages.every((m) => m.acked)).toBe(true);
      }
      expect(webhookCalls).toBe(0);

      // Snapshot finalized Batch 1 to assert strict immutability later
      const batch1Snapshot = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, batch1Id))
        .get();
      expect(batch1Snapshot?.status).toBe('completed');
      const batch1TasksSnapshot = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, batch1Id))
        .all();
      const batch1SummariesSnapshot = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, batch1Id))
        .all();
      const batch1ObsSnapshot = await db
        .select()
        .from(probeObservations)
        .where(eq(probeObservations.batchId, batch1Id))
        .all();
      expect(batch1SummariesSnapshot).toHaveLength(1);
      expect(batch1SummariesSnapshot[0]?.status).toBe('healthy');
      expect(batch1ObsSnapshot).toHaveLength(2);

      // -----------------------------------------------------------------------
      // Part 2: Paid SUBMIT_TIMEOUT_UNCERTAIN -> never retried, zero extra billing, zero false alarm
      // -----------------------------------------------------------------------
      const t1 = t0 + 60_000;
      const { batchId: batch2Id } = await triggerManualBatch(
        testEnv,
        { type: 'manual_plan', planId: 'plan_paid', mutateHysteresis: true, sendNotifications: true },
        { nowMs: t1 },
      );

      const submit2Payload = sent.shift()!.body;
      expect(submit2Payload.type).toBe('queue_submit_chunk');

      let b2SubmitCalls = 0;
      const timeoutUncertainAdapter: Partial<ProbeProviderAdapter> = {
        type: 'bt_probe',
        getCapabilities: () => DEFAULT_BT_CAPS, // per_probe_credit + supportsIdempotencyKey: false
        async submitCheck() {
          b2SubmitCalls++;
          throw new ProviderError(
            'SUBMIT_TIMEOUT_UNCERTAIN',
            'Upstream timed out after writing HTTP request',
            { providerType: 'bt_probe' },
          );
        },
      };

      // Deliver initial + redelivery of queue_submit_chunk
      for (let attempt = 0; attempt < 2; attempt++) {
        const { batch, messages } = makeMessageBatch([submit2Payload]);
        await handleCheckQueueBatch(batch, testEnv, {
          nowMs: t1 + attempt * 1000,
          adapterOverride: timeoutUncertainAdapter,
        });
        expect(messages[0]?.acked).toBe(true);
      }

      // Paid non-idempotent provider MUST NEVER retry SUBMIT_TIMEOUT_UNCERTAIN
      expect(b2SubmitCalls).toBe(1);

      const b2Tasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, batch2Id))
        .all();
      expect(b2Tasks).toHaveLength(1);
      expect(b2Tasks[0]?.stage).toBe('submit_uncertain');
      expect(b2Tasks[0]?.errorCode).toBe('SUBMIT_TIMEOUT_UNCERTAIN');

      // Finalize Batch 2 & process any emitted queue_notify through real policy engine
      const finalize2Payload = sent.shift()!.body;
      expect(finalize2Payload.type).toBe('queue_finalize_batch');
      {
        const { batch, messages } = makeMessageBatch([finalize2Payload]);
        await handleCheckQueueBatch(batch, testEnv, {
          nowMs: t1 + 5_000,
          fetchImpl: spyFetch,
        });
        expect(messages[0]?.acked).toBe(true);
      }
      if (sent.length > 0) {
        const b2NotifyPayloads = sent.splice(0, sent.length).map((m) => m.body);
        const { batch, messages } = makeMessageBatch(b2NotifyPayloads);
        await handleCheckQueueBatch(batch, testEnv, { nowMs: t1 + 6_000, fetchImpl: spyFetch });
        expect(messages.every((m) => m.acked)).toBe(true);
      }

      const batch2After = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, batch2Id))
        .get();
      expect(batch2After?.status).toBe('partial_completed');

      const batch2Summary = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, batch2Id))
        .get();
      // Confirmed state stays healthy (zero false endpoint_unreachable), while explanation & rawCandidateStatus record indeterminate
      expect(batch2Summary?.status).toBe('healthy');
      expect(batch2Summary?.explanationText ?? '').toContain('无法判断');

      // Prior healthy state preserved, zero false alarms, zero extra credits charged
      const nodePlanAfter = await db
        .select()
        .from(nodePlanStates)
        .where(eq(nodePlanStates.nodeId, 'node_paid'))
        .get();
      expect(nodePlanAfter?.rawCandidateStatus).toBe('check_error_indeterminate');
      expect(nodePlanAfter?.status).toBe('healthy');
      expect(nodePlanAfter?.consecutiveAbnormalRounds).toBe(0);

      const nodeCurrentAfter = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'node_paid'))
        .get();
      expect(nodeCurrentAfter?.status).toBe('healthy');
      expect(webhookCalls).toBe(0);
      expect(await db.select().from(notificationLogs).all()).toHaveLength(0);

      const provAfterB2 = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_bt'))
        .get();
      expect(provAfterB2?.usedTodayCredits).toBe(5);

      // -----------------------------------------------------------------------
      // Part 3: DLQ persistence & replay attempt on finalized Batch 1 -> rejected_immutable, zero mutation
      // -----------------------------------------------------------------------
      sent.length = 0;
      const { batch: dlqBatch, messages: dlqMsgs } = makeMessageBatch(
        [submit1Payload, poll1Payload, finalize1Payload],
        'nodecheck-dlq',
      );
      await handleDlqBatch(dlqBatch, testEnv, { nowMs: t1 + 10_000 });
      expect(dlqMsgs.every((m) => m.acked)).toBe(true);
      // DLQ consumer NEVER auto-replays into CHECK_QUEUE
      expect(sent).toHaveLength(0);

      const persistedDlq = await db
        .select()
        .from(dlqMessages)
        .orderBy(asc(dlqMessages.messageType))
        .all();
      expect(persistedDlq).toHaveLength(3);
      expect(persistedDlq.every((d) => d.status === 'pending')).toBe(true);

      for (const dlqRow of persistedDlq) {
        const replayRes = await replayDlqMessage(testEnv, dlqRow.id, { nowMs: t1 + 20_000 });
        expect(replayRes).toEqual({ action: 'rejected_immutable' });
      }
      // Zero messages dispatched to CHECK_QUEUE
      expect(sent).toHaveLength(0);

      // All 3 DLQ rows remain untouched (status = 'pending', handledAt = null)
      const dlqAfterReplay = await db.select().from(dlqMessages).all();
      expect(dlqAfterReplay.every((d) => d.status === 'pending' && d.handledAt === null)).toBe(true);

      // Finalized Batch 1 data & provider credits remain 100% immutable
      expect(
        await db.select().from(checkBatches).where(eq(checkBatches.id, batch1Id)).get(),
      ).toEqual(batch1Snapshot);
      expect(
        await db.select().from(checkTasks).where(eq(checkTasks.batchId, batch1Id)).all(),
      ).toEqual(batch1TasksSnapshot);
      expect(
        await db
          .select()
          .from(nodeBatchSummaries)
          .where(eq(nodeBatchSummaries.batchId, batch1Id))
          .all(),
      ).toEqual(batch1SummariesSnapshot);
      expect(
        await db
          .select()
          .from(probeObservations)
          .where(eq(probeObservations.batchId, batch1Id))
          .all(),
      ).toEqual(batch1ObsSnapshot);

      const provFinal = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_bt'))
        .get();
      expect(provFinal?.usedTodayCredits).toBe(5);
    });
  });
});
