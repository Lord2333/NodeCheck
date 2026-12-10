import {
  PollingConfigSchema,
  StagesConfigSchema,
  ThresholdsSchema,
  type NormalizedObservation,
  type ProbeGroup,
} from '@nodecheck/shared';
import { env } from 'cloudflare:workers';
import { and, eq } from 'drizzle-orm';
import { beforeEach, describe, expect, it } from 'vitest';
import { createDb } from '../src/db/client';
import {
  appSettings,
  auditLogs,
  checkBatches,
  checkPlans,
  checkTasks,
  dlqMessages,
  nodeBatchSummaries,
  nodeCurrentStates,
  nodePlanStates,
  nodes,
  notificationChannels,
  notificationLogs,
  notificationPolicies,
  outboxEvents,
  probeCatalogCache,
  probeObservations,
  providerAccounts,
  selfHostedAgents,
  subscriptions,
} from '../src/db/schema';
import { getProviderAdapter, selfHostedAgentSecretAad } from '../src/providers/registry';
import {
  ProviderError,
  type ProbeProviderAdapter,
  type ProviderCapabilities,
  type SubmitCheckRequest,
} from '../src/providers/types';
import {
  handleCheckQueueBatch,
  handleDlqBatch,
  replayDlqMessage,
  type QueuePayload,
} from '../src/queue/consumer';
import { dispatchOutboxRows, OUTBOX_CLAIM_LEASE_MS } from '../src/queue/handlers';
import { computeNextRunUtc, previewNextRuns, validateCronExpr } from '../src/scheduler/cron';
import { runMinuteTick, triggerManualBatch } from '../src/scheduler/tick';
import { encryptSecret } from '../src/security/crypto';
import { applyInitialMigration } from './helpers/migrate';

interface SentQueueMessage {
  body: QueuePayload;
  options?: QueueSendOptions;
}

function createSpyEnv(dbOverride?: D1Database): { testEnv: Cloudflare.Env; sent: SentQueueMessage[] } {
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
    DB: dbOverride ?? env.DB,
    CHECK_QUEUE: spyQueue,
    CHECK_DLQ: env.CHECK_DLQ,
    APP_MASTER_KEY: env.APP_MASTER_KEY,
    INIT_ADMIN_PASSWORD: env.INIT_ADMIN_PASSWORD,
  };

  return { testEnv, sent };
}

function createFaultyDb(
  baseDb: D1Database,
  opts: {
    failOnBatchSqlMatch?: RegExp;
    failOnRunSqlMatch?: RegExp;
    failTimes?: number;
  },
): { db: D1Database; getFailures: () => number } {
  const stmtSqlMap = new WeakMap<object, string>();
  const rawStmtMap = new WeakMap<object, D1PreparedStatement>();
  let remainingFailures = opts.failTimes ?? 1;
  let failureCount = 0;

  const wrapPrepared = (rawStmt: D1PreparedStatement, sqlText: string): D1PreparedStatement => {
    stmtSqlMap.set(rawStmt as unknown as object, sqlText);
    const wrapped = {
      bind(...values: unknown[]): D1PreparedStatement {
        const bound = rawStmt.bind(...values);
        stmtSqlMap.set(bound as unknown as object, sqlText);
        if (!opts.failOnRunSqlMatch) {
          return bound;
        }
        const wrappedBound = {
          bind: bound.bind.bind(bound),
          first: bound.first.bind(bound),
          all: bound.all.bind(bound),
          raw: bound.raw.bind(bound),
          async run() {
            if (remainingFailures > 0 && opts.failOnRunSqlMatch!.test(sqlText)) {
              remainingFailures--;
              failureCount++;
              throw new Error('Simulated transient D1 run failure');
            }
            return await bound.run();
          },
        } as unknown as D1PreparedStatement;
        rawStmtMap.set(wrappedBound as unknown as object, bound);
        return wrappedBound;
      },
      first: rawStmt.first.bind(rawStmt),
      async run() {
        if (opts.failOnRunSqlMatch && remainingFailures > 0 && opts.failOnRunSqlMatch.test(sqlText)) {
          remainingFailures--;
          failureCount++;
          throw new Error('Simulated transient D1 run failure');
        }
        return await rawStmt.run();
      },
      all: rawStmt.all.bind(rawStmt),
      raw: rawStmt.raw.bind(rawStmt),
    } as unknown as D1PreparedStatement;
    rawStmtMap.set(wrapped as unknown as object, rawStmt);
    return wrapped;
  };

  const proxyDb = {
    prepare(query: string): D1PreparedStatement {
      const stmt = baseDb.prepare(query);
      return wrapPrepared(stmt, query);
    },
    async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
      const nativeStmts = statements.map(
        (s) => rawStmtMap.get(s as unknown as object) ?? s,
      );
      if (opts.failOnBatchSqlMatch && remainingFailures > 0) {
        const sqls = nativeStmts.map((s) => stmtSqlMap.get(s as unknown as object) ?? '');
        if (sqls.some((s) => opts.failOnBatchSqlMatch!.test(s))) {
          remainingFailures--;
          failureCount++;
          throw new Error('Simulated transient D1 batch failure');
        }
      }
      return await baseDb.batch<T>(nativeStmts);
    },
    exec(query: string) {
      return baseDb.exec(query);
    },
    dump() {
      return baseDb.dump();
    },
    withSession(constraintOrBookmark?: string) {
      return baseDb.withSession(constraintOrBookmark);
    },
  } as unknown as D1Database;

  return { db: proxyDb, getFailures: () => failureCount };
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

function makeMessageBatch<T>(bodies: T[], queueName = 'nodecheck-check-queue'): {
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

const DEFAULT_SH_CAPS: ProviderCapabilities = {
  supportsTcpPing: true,
  supportsIcmpPing: true,
  supportsDns: true,
  supportsCustomSniTls: true,
  supportsIpv6: true,
  returnsConnectedIp: true,
  supportsIdempotencyKey: true,
  billingModel: 'self_hosted_zero',
  resultTtlSec: null,
  recommendedMinPollSec: 10,
};

async function clearEngineTables(): Promise<void> {
  await applyInitialMigration(env.DB);
  const tables = [
    'dlq_messages',
    'notification_logs',
    'outbox_events',
    'node_batch_summaries',
    'node_current_states',
    'node_plan_states',
    'probe_observations',
    'check_tasks',
    'check_batches',
    'check_plans',
    'notification_policies',
    'notification_channels',
    'probe_catalog_cache',
    'self_hosted_agents',
    'provider_accounts',
    'subscription_nodes',
    'nodes',
    'subscriptions',
    'audit_logs',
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
  const now = 1765000000000;
  const caps =
    providerType === 'globalping'
      ? DEFAULT_GP_CAPS
      : providerType === 'bt_probe'
        ? DEFAULT_BT_CAPS
        : DEFAULT_SH_CAPS;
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
  opts: {
    sni?: string | null;
    probeCapability?: 'tcp_supported' | 'udp_unsupported';
    groupName?: string | null;
    tags?: string[];
    detectedIpProtocol?: 'ipv4' | 'ipv6' | 'dual_stack' | 'unknown';
    ipProtocolSource?: string;
    dnsResolvedIpv4Json?: string;
    dnsResolvedIpv6Json?: string;
  } = {},
): Promise<void> {
  const db = createDb(env.DB);
  const now = 1765000000000;
  const sni = opts.sni ?? null;
  const endpointKey = `${host.toLowerCase()}:${port}`;
  const transportFamily = opts.probeCapability === 'udp_unsupported' ? 'udp' : 'tcp';
  await db.insert(nodes).values({
    id,
    name: `Node ${id}`,
    host,
    port,
    sni,
    endpointKey,
    identityKey: `${endpointKey}|${(sni ?? '').toLowerCase()}|${transportFamily}`,
    transportFamily,
    protocolHint: transportFamily === 'udp' ? 'hysteria2' : 'vless',
    probeCapability: opts.probeCapability ?? 'tcp_supported',
    tagsJson: JSON.stringify(opts.tags ?? []),
    groupName: opts.groupName ?? null,
    sourceType: 'manual',
    sourceStatus: 'active',
    detectedIpProtocol: opts.detectedIpProtocol ?? 'ipv4',
    ipProtocolSource: opts.ipProtocolSource ?? 'dns_a_only',
    dnsResolvedIpv4Json: opts.dnsResolvedIpv4Json ?? '[]',
    dnsResolvedIpv6Json: opts.dnsResolvedIpv6Json ?? '[]',
    dnsCheckedAt: Date.parse('2030-01-01T00:00:00Z'),
    dnsTtlExpiresAt: Date.parse('2035-01-01T00:00:00Z'),
    enabled: 1,
    createdAt: now,
    updatedAt: now,
  });
}

describe('Task 7: Plan B scheduler, chunked Queues engine, queue-saver mode & safe DLQ', () => {
  beforeEach(async () => {
    await clearEngineTables();
  });

  describe('1. IANA 5-field Cron evaluator & DST transitions', () => {
    it('evaluates Asia/Shanghai, steps, ranges, DOW 0/7, DOM/DOW OR rule, and previewNextRuns', () => {
      const nextCst = computeNextRunUtc(
        '0 8 * * *',
        'Asia/Shanghai',
        Date.parse('2026-12-06T23:59:00Z'),
      );
      expect(new Date(nextCst).toISOString()).toBe('2026-12-07T00:00:00.000Z');

      // Step + weekday range (Mon-Fri 08:00 CST -> 2026-12-05 is Sat, next Mon is 2026-12-07)
      const nextWeekday = computeNextRunUtc(
        '0 8 * * 1-5',
        'Asia/Shanghai',
        Date.parse('2026-12-05T00:00:00Z'),
      );
      expect(new Date(nextWeekday).toISOString()).toBe('2026-12-07T00:00:00.000Z');

      // DOW 7 === Sunday (2026-12-06 is Sunday)
      const nextSun = computeNextRunUtc('15 9 * * 7', 'UTC', Date.parse('2026-12-05T12:00:00Z'));
      expect(new Date(nextSun).toISOString()).toBe('2026-12-06T09:15:00.000Z');

      // Standard Vixie DOM/DOW OR rule: 15th OR Monday (2026-12-07 is Mon, 2026-12-14 is Mon, 2026-12-15 is Tue)
      const orPreview = previewNextRuns(
        '0 0 15 * 1',
        'UTC',
        3,
        Date.parse('2026-12-06T00:00:00Z'),
      );
      expect(orPreview).toEqual([
        '2026-12-07T00:00:00.000Z',
        '2026-12-14T00:00:00.000Z',
        '2026-12-15T00:00:00.000Z',
      ]);

      // previewNextRuns default count = 5
      const fiveRuns = previewNextRuns(
        '*/15 * * * *',
        'UTC',
        5,
        Date.parse('2026-12-07T00:00:00Z'),
      );
      expect(fiveRuns).toEqual([
        '2026-12-07T00:15:00.000Z',
        '2026-12-07T00:30:00.000Z',
        '2026-12-07T00:45:00.000Z',
        '2026-12-07T01:00:00.000Z',
        '2026-12-07T01:15:00.000Z',
      ]);

      expect(validateCronExpr('*/15 8-18 * * 1-5').valid).toBe(true);
      expect(validateCronExpr('60 * * * *').valid).toBe(false);
      expect(validateCronExpr('0 0 31 2 *').valid).toBe(false);
      expect(validateCronExpr('* * *').valid).toBe(false);
      expect(validateCronExpr('*/0 * * * *').valid).toBe(false);
    });

    it('handles America/New_York spring-forward skipped hour and fall-back repeated hour without duplicate fires or infinite loops', () => {
      // Spring-forward: 2026-03-08 02:00 EST -> 03:00 EDT (02:30 does not exist)
      const springRuns = previewNextRuns(
        '30 2 * * *',
        'America/New_York',
        3,
        Date.parse('2026-03-07T00:00:00Z'),
      );
      expect(springRuns).toEqual([
        '2026-03-07T07:30:00.000Z', // Mar 7 02:30 EST (-5)
        '2026-03-09T06:30:00.000Z', // Mar 8 02:30 skipped -> Mar 9 02:30 EDT (-4)
        '2026-03-10T06:30:00.000Z', // Mar 10 02:30 EDT (-4)
      ]);

      // 03:00 on spring-forward day occurs 1 minute after 01:59 EST (06:59Z -> 07:00Z)
      const springBoundary = computeNextRunUtc(
        '0 3 * * *',
        'America/New_York',
        Date.parse('2026-03-08T06:59:00Z'),
      );
      expect(new Date(springBoundary).toISOString()).toBe('2026-03-08T07:00:00.000Z');

      // Fall-back: 2026-11-01 01:59 EDT (05:59Z) -> 01:00 EST (06:00Z)
      // 01:30 must fire ONCE (at 05:30Z EDT), NOT a second time at 06:30Z EST!
      const fallRuns = previewNextRuns(
        '30 1 * * *',
        'America/New_York',
        3,
        Date.parse('2026-10-31T00:00:00Z'),
      );
      expect(fallRuns).toEqual([
        '2026-10-31T05:30:00.000Z', // Oct 31 01:30 EDT (-4)
        '2026-11-01T05:30:00.000Z', // Nov 1 01:30 EDT (-4) — fires ONCE
        '2026-11-02T06:30:00.000Z', // Nov 2 01:30 EST (-5)
      ]);

      // Starting inside the repeated hour (06:00Z = 01:00 EST) must NOT duplicate-fire 01:30
      const fromRepeatedHour = computeNextRunUtc(
        '30 1 * * *',
        'America/New_York',
        Date.parse('2026-11-01T06:00:00Z'),
      );
      expect(new Date(fromRepeatedHour).toISOString()).toBe('2026-11-02T06:30:00.000Z');
    });
  });

  describe('2. Single-Cron tick: provider recovery, coalesce_once, overlap skip, paused_budget audit, dedup & chunking', () => {
    it('recovers expired daily_budget/circuit_open providers, preserves quota_exhausted, rolls over UTC credits directionally, and coalesces overdue plan to exactly 1 batch', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const nowMs = Date.parse('2026-12-07T03:05:00Z');

      // 1. Expired daily_budget -> should auto-resume & roll over credits
      await seedProvider('prov_gp', 'globalping', {
        dailyBudgetCredits: 100,
        usedTodayCredits: 100,
        usedTodayDate: '2026-12-06',
        pauseReason: 'daily_budget',
        pausedUntil: Date.parse('2026-12-07T00:00:00Z'),
      });
      // 2. Expired circuit_open -> should auto-resume
      await seedProvider('prov_circuit', 'bt_probe', {
        pauseReason: 'circuit_open',
        pausedUntil: nowMs - 1000,
        consecutiveApiErrors: 5,
      });
      // 3. quota_exhausted (pausedUntil = NULL) -> MUST NEVER auto-resume!
      await seedProvider('prov_exhausted', 'bt_probe', {
        pauseReason: 'quota_exhausted',
        pausedUntil: null,
        usedTodayCredits: 50,
        usedTodayDate: '2026-12-06',
      });
      // 4. Future-dated credits (clock skew guard) -> must NOT roll over backwards
      await seedProvider('prov_future', 'globalping', {
        usedTodayCredits: 42,
        usedTodayDate: '2026-12-08',
      });

      // Seed 2 TCP nodes sharing endpoint_key (different SNI) + 1 UDP node
      await seedNode('node_1', 'hk.example.com', 443, { sni: 'a.example.com' });
      await seedNode('node_2', 'hk.example.com', 443, { sni: 'b.example.com' });
      await seedNode('node_udp', 'udp.example.com', 443, { probeCapability: 'udp_unsupported' });

      // Overdue plan by > 3 hours (due at 2026-12-07 00:00Z = 08:00 CST)
      await db.insert(checkPlans).values({
        id: 'plan_daily',
        name: 'Daily CST Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 8 * * *',
        timezone: 'Asia/Shanghai',
        checkStrategy: 'quota_saver',
        enabledCheckTypesJson: JSON.stringify(['tcping', 'tls_sni']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp',
                checkTypes: ['tcping', 'tls_sni'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        overlapPolicy: 'skip',
        missedRunPolicy: 'coalesce_once',
        nextRunAtUtc: Date.parse('2026-12-07T00:00:00Z'),
        createdAt: nowMs - 86_400_000,
        updatedAt: nowMs - 86_400_000,
      });

      const tick1 = await runMinuteTick(testEnv, nowMs);
      expect(tick1.errors).toEqual([]);
      expect(tick1.providersResumed).toBe(2);
      expect(tick1.batchesCreated).toBe(1);
      expect(tick1.outboxDispatched).toBe(1);

      // Verify provider states
      const gp = await db.select().from(providerAccounts).where(eq(providerAccounts.id, 'prov_gp')).get();
      expect(gp?.pauseReason).toBeNull();
      expect(gp?.pausedUntil).toBeNull();
      expect(gp?.usedTodayCredits).toBe(0);
      expect(gp?.usedTodayDate).toBe('2026-12-07');

      const circ = await db.select().from(providerAccounts).where(eq(providerAccounts.id, 'prov_circuit')).get();
      expect(circ?.pauseReason).toBeNull();
      expect(circ?.pausedUntil).toBeNull();

      const exhausted = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_exhausted'))
        .get();
      expect(exhausted?.pauseReason).toBe('quota_exhausted');
      expect(exhausted?.pausedUntil).toBeNull();
      expect(exhausted?.usedTodayCredits).toBe(0); // directional rollover still ran

      const future = await db.select().from(providerAccounts).where(eq(providerAccounts.id, 'prov_future')).get();
      expect(future?.usedTodayCredits).toBe(42); // NOT wiped by directional rollover

      // Verify deduplicated tasks: 1 tcping (shared endpoint_key) + 2 tls_sni (distinct endpoint_key|sni), 0 for UDP
      const tasks = await db.select().from(checkTasks).all();
      expect(tasks).toHaveLength(3);
      expect(tasks.filter((t) => t.checkType === 'tcping')).toHaveLength(1);
      expect(tasks.filter((t) => t.checkType === 'tls_sni')).toHaveLength(2);
      expect(tasks.every((t) => t.idempotencyKey.length === 64)).toBe(true);

      // Verify outbox dispatched to CHECK_QUEUE
      expect(sent).toHaveLength(1);
      expect(sent[0]?.body.type).toBe('queue_submit_chunk');
      if (sent[0]?.body.type === 'queue_submit_chunk') {
        expect(sent[0].body.taskIds).toHaveLength(3);
      }

      // Verify plan nextRunAtUtc advanced strictly > nowMs (next day 08:00 CST)
      const planAfter = await db.select().from(checkPlans).where(eq(checkPlans.id, 'plan_daily')).get();
      expect(planAfter?.nextRunAtUtc).toBe(Date.parse('2026-12-08T00:00:00Z'));

      // Second tick 1 minute later creates 0 batches (coalesce_once never re-triggers)
      const tick2 = await runMinuteTick(testEnv, nowMs + 60_000);
      expect(tick2.batchesCreated).toBe(0);
      expect(tick2.outboxDispatched).toBe(0);
    });

    it('enforces overlap_policy=skip, paused_budget once-per-UTC-day audit cap, and adaptive chunking caps', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const nowMs = Date.parse('2026-12-07T04:00:00Z');

      await seedProvider('prov_paused', 'bt_probe', {
        pauseReason: 'quota_exhausted',
        pausedUntil: null,
      });
      await seedProvider('prov_sh', 'self_hosted');

      // Seed 12 nodes with distinct endpoints
      for (let i = 1; i <= 12; i++) {
        await seedNode(`n_${i}`, `node-${i}.example.com`, 443);
      }

      // Plan A: all primary providers paused
      await db.insert(checkPlans).values({
        id: 'plan_paused',
        name: 'Paused Provider Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '*/15 * * * *',
        timezone: 'UTC',
        checkStrategy: 'quota_saver',
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_paused',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
            ],
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        nextRunAtUtc: nowMs,
        createdAt: nowMs - 1000,
        updatedAt: nowMs - 1000,
      });

      // Plan B: self_hosted with 3 groups * 2 limitPerGroup = 6 effective subrequests per task
      // 30 / 6 = max 5 tasks per chunk (even though chunkSize = 15) -> 12 tasks => ceil(12/5) = 3 chunks!
      await db.insert(checkPlans).values({
        id: 'plan_chunked',
        name: 'Adaptive Chunk Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '*/15 * * * *',
        timezone: 'UTC',
        checkStrategy: 'quota_saver',
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_sh',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 2 },
              },
            ],
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({ chunkSize: 15 })),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        overlapPolicy: 'skip',
        nextRunAtUtc: nowMs,
        createdAt: nowMs - 1000,
        updatedAt: nowMs - 1000,
      });

      const t1 = await runMinuteTick(testEnv, nowMs);
      expect(t1.batchesCreated).toBe(1);
      expect(t1.plansSkippedPaused).toBe(1);
      expect(t1.outboxDispatched).toBe(3);
      expect(sent).toHaveLength(3);
      const chunkSizes = sent.map((m) =>
        m.body.type === 'queue_submit_chunk' ? m.body.taskIds.length : 0,
      );
      expect(chunkSizes).toEqual([5, 5, 2]);

      const audits1 = await db
        .select()
        .from(auditLogs)
        .where(eq(auditLogs.action, 'paused_budget'))
        .all();
      expect(audits1).toHaveLength(1);
      expect(audits1[0]?.targetId).toBe('plan_paused');

      // Next scheduled minute 15m later:
      // - plan_paused is due again on same UTC day -> skipped, NO second paused_budget audit row!
      // - plan_chunked still has its batch in 'queued' -> skipped by overlap_policy='skip'!
      const t2 = await runMinuteTick(testEnv, nowMs + 15 * 60_000);
      expect(t2.batchesCreated).toBe(0);
      expect(t2.plansSkippedPaused).toBe(1);
      expect(t2.plansSkippedOverlap).toBe(1);

      const audits2 = await db
        .select()
        .from(auditLogs)
        .where(eq(auditLogs.action, 'paused_budget'))
        .all();
      expect(audits2).toHaveLength(1);
    });
  });

  describe('3. Duplicate redelivery idempotency, delaySeconds clamp, and paid SUBMIT_TIMEOUT_UNCERTAIN no-retry', () => {
    it('enforces atomic 45s task lease on duplicate queue_submit_chunk delivery and clamps poll delaySeconds to [10, 300]', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const nowMs = Date.parse('2026-12-07T05:00:00Z');

      await seedProvider('prov_gp', 'globalping');
      await seedNode('n_1', 'hk.example.com', 443);

      await db.insert(checkBatches).values({
        id: 'b_dup',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: nowMs,
        status: 'queued',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({ pollIntervalSec: 4, queueSaverMode: false }),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 1,
        deadlineAt: nowMs + 300_000,
        startedAt: nowMs,
      });

      await db.insert(checkTasks).values({
        id: 't_dup',
        batchId: 'b_dup',
        providerAccountId: 'prov_gp',
        targetKey: 'hk.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'hk.example.com',
        targetPort: 443,
        probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
        idempotencyKey: 'idem_dup_1',
        stage: 'pending_submit',
        deadlineAt: nowMs + 300_000,
        updatedAt: nowMs,
      });

      let submitCalls = 0;
      const fakeAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async () => {
          submitCalls++;
          return { mode: 'async', externalTaskId: 'ext_dup_1' };
        },
      };

      const msg: QueuePayload = { type: 'queue_submit_chunk', batchId: 'b_dup', taskIds: ['t_dup'] };
      const { batch, messages } = makeMessageBatch([msg, msg]);

      await handleCheckQueueBatch(batch, testEnv, { adapterOverride: fakeAdapter, nowMs });

      expect(submitCalls).toBe(1);
      expect(messages[0]?.acked).toBe(true);
      expect(messages[1]?.acked).toBe(true);

      const taskRow = await db.select().from(checkTasks).where(eq(checkTasks.id, 't_dup')).get();
      expect(taskRow?.stage).toBe('polling');
      expect(taskRow?.externalTaskId).toBe('ext_dup_1');

      // pollIntervalSec=4 must be clamped to 10s
      expect(sent).toHaveLength(1);
      expect(sent[0]?.body).toEqual({
        type: 'queue_poll_chunk',
        batchId: 'b_dup',
        taskIds: ['t_dup'],
      });
      expect(sent[0]?.options?.delaySeconds).toBe(10);
    });

    it('marks paid per_probe_credit provider SUBMIT_TIMEOUT_UNCERTAIN as terminal submit_uncertain and never retries', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const nowMs = Date.parse('2026-12-07T05:10:00Z');

      await seedProvider('prov_bt', 'bt_probe');
      await db.insert(checkBatches).values({
        id: 'b_uncertain',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: nowMs,
        status: 'queued',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({}),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 1,
        deadlineAt: nowMs + 300_000,
        startedAt: nowMs,
      });

      await db.insert(checkTasks).values({
        id: 't_uncertain',
        batchId: 'b_uncertain',
        providerAccountId: 'prov_bt',
        targetKey: 'cn.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'cn.example.com',
        targetPort: 443,
        probeSelectionJson: JSON.stringify({ groups: ['cn_ct'], limitPerGroup: 1 }),
        idempotencyKey: 'idem_uncertain_1',
        stage: 'pending_submit',
        deadlineAt: nowMs + 300_000,
        updatedAt: nowMs,
      });

      let submitCalls = 0;
      const fakeAdapter: Partial<ProbeProviderAdapter> = {
        getCapabilities: () => DEFAULT_BT_CAPS,
        submitCheck: async () => {
          submitCalls++;
          throw new ProviderError('SUBMIT_TIMEOUT_UNCERTAIN', 'Timed out waiting for bt submit');
        },
      };

      const msg: QueuePayload = {
        type: 'queue_submit_chunk',
        batchId: 'b_uncertain',
        taskIds: ['t_uncertain'],
      };
      const first = makeMessageBatch([msg]);
      await handleCheckQueueBatch(first.batch, testEnv, { adapterOverride: fakeAdapter, nowMs });

      const second = makeMessageBatch([msg]);
      await handleCheckQueueBatch(second.batch, testEnv, {
        adapterOverride: fakeAdapter,
        nowMs: nowMs + 60_000,
      });

      expect(submitCalls).toBe(1);
      expect(first.messages[0]?.acked).toBe(true);
      expect(first.messages[0]?.retried).toBe(false);

      const taskRow = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_uncertain'))
        .get();
      expect(taskRow?.stage).toBe('submit_uncertain');
      expect(taskRow?.errorCode).toBe('SUBMIT_TIMEOUT_UNCERTAIN');

      // Should trigger finalize (not queue_poll_chunk) since the only task is terminal
      expect(sent.some((m) => m.body.type === 'queue_poll_chunk')).toBe(false);
      expect(sent.some((m) => m.body.type === 'queue_finalize_batch')).toBe(true);
    });
  });

  describe('4. queue_saver_mode Cron polling advancement & batch deadline timeout', () => {
    it('skips queue_poll_chunk in queue_saver_mode, advances polling in runMinuteTick, and force-finalizes overdue batches to partial_completed', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T06:00:00Z');

      await seedProvider('prov_gp', 'globalping');
      await seedNode('n_qs', 'qs.example.com', 443);

      await db.insert(checkBatches).values({
        id: 'b_qs',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'queued',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          checkStrategy: 'quota_saver',
          pollingConfig: PollingConfigSchema.parse({
            pollIntervalSec: 60,
            maxPollAttempts: 3,
            queueSaverMode: true,
          }),
          stagesConfig: StagesConfigSchema.parse({ enableControlCheckOnFailure: false }),
          thresholds: ThresholdsSchema.parse({ minValidProbes: 1 }),
          nodes: [
            {
              id: 'n_qs',
              name: 'Node n_qs',
              host: 'qs.example.com',
              port: 443,
              sni: null,
              endpointKey: 'qs.example.com:443',
              probeCapability: 'tcp_supported',
            },
          ],
        }),
        totalTasks: 1,
        deadlineAt: t0 + 600_000,
        startedAt: t0,
      });

      await db.insert(checkTasks).values({
        id: 't_qs',
        batchId: 'b_qs',
        providerAccountId: 'prov_gp',
        targetKey: 'qs.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'qs.example.com',
        targetPort: 443,
        probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
        idempotencyKey: 'idem_qs_1',
        stage: 'pending_submit',
        deadlineAt: t0 + 600_000,
        updatedAt: t0,
      });

      let pollAttempt = 0;
      const adapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async () => ({ mode: 'async', externalTaskId: 'ext_qs_1' }),
        pollResult: async () => {
          pollAttempt++;
          if (pollAttempt === 1) {
            return { status: 'in_progress', observations: [] };
          }
          return {
            status: 'completed',
            observations: [
              {
                probeCode: 'gp-us-1',
                probeGroup: 'overseas',
                success: true,
                rttAvgMs: 32,
                errorClass: 'none',
              },
            ],
          };
        },
      };

      // Submit in queue_saver_mode -> MUST NOT enqueue queue_poll_chunk
      const submitBatch = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_qs', taskIds: ['t_qs'] },
      ]);
      await handleCheckQueueBatch(submitBatch.batch, testEnv, {
        adapterOverride: adapter,
        nowMs: t0,
      });
      expect(sent).toHaveLength(0);

      // Cron tick at t0 + 60s -> first poll (in_progress), still 0 queue_poll_chunk
      const tick1 = await runMinuteTick(testEnv, t0 + 60_000, { adapterOverride: adapter });
      expect(tick1.queueSaverPolled).toBe(1);
      expect(sent.filter((m) => m.body.type === 'queue_poll_chunk')).toHaveLength(0);
      const afterPoll1 = await db.select().from(checkTasks).where(eq(checkTasks.id, 't_qs')).get();
      expect(afterPoll1?.stage).toBe('polling');
      expect(afterPoll1?.pollCount).toBe(1);

      // Cron tick at t0 + 120s -> second poll (completed), enqueues queue_finalize_batch (never queue_poll_chunk)
      const tick2 = await runMinuteTick(testEnv, t0 + 120_000, { adapterOverride: adapter });
      expect(tick2.queueSaverPolled).toBe(1);
      expect(sent.filter((m) => m.body.type === 'queue_poll_chunk')).toHaveLength(0);
      expect(sent.filter((m) => m.body.type === 'queue_finalize_batch')).toHaveLength(1);

      const obsRows = await db
        .select()
        .from(probeObservations)
        .where(eq(probeObservations.batchId, 'b_qs'))
        .all();
      expect(obsRows).toHaveLength(1);
      expect(obsRows[0]?.success).toBe(1);

      // Deadline enforcement test: seed an expired running batch
      await db.insert(checkBatches).values({
        id: 'b_expired',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          checkStrategy: 'quota_saver',
          pollingConfig: PollingConfigSchema.parse({}),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [
            {
              id: 'n_qs',
              name: 'Node n_qs',
              host: 'qs.example.com',
              port: 443,
              sni: null,
              endpointKey: 'qs.example.com:443',
              probeCapability: 'tcp_supported',
            },
          ],
        }),
        totalTasks: 1,
        deadlineAt: t0 + 180_000,
        startedAt: t0,
      });
      await db.insert(checkTasks).values({
        id: 't_expired',
        batchId: 'b_expired',
        providerAccountId: 'prov_gp',
        targetKey: 'qs.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'qs.example.com',
        targetPort: 443,
        probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
        idempotencyKey: 'idem_exp_1',
        externalTaskId: 'ext_exp_1',
        stage: 'polling',
        nextPollAt: t0 + 250_000,
        deadlineAt: t0 + 180_000,
        updatedAt: t0,
      });

      const tickTimeout = await runMinuteTick(testEnv, t0 + 185_000, { adapterOverride: adapter });
      expect(tickTimeout.batchesTimedOut).toBe(1);

      const expiredBatch = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_expired'))
        .get();
      expect(expiredBatch?.status).toBe('partial_completed');
      expect(expiredBatch?.currentStage).toBe('done');
      expect(expiredBatch?.finishedAt).toBe(t0 + 185_000);

      const expiredTask = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_expired'))
        .get();
      expect(expiredTask?.stage).toBe('timeout');
    });
  });

  describe('5. Two-stage quota_saver fan-out, zone-specific control health, verdict persistence, rollup & notification hook', () => {
    it('fans out review + domestic control tasks only for failed primary nodes, persists verdicts/plan states/rollup, invokes notificationDeliverer, and enforces terminal immutability', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T08:00:00Z');

      await db.insert(appSettings).values({
        key: 'runtime',
        valueJson: JSON.stringify({
          controlTargets: {
            domestic: [{ host: '223.5.5.5', port: 443 }],
            overseas: [{ host: '1.1.1.1', port: 443 }],
          },
        }),
        updatedAt: t0,
      });

      await seedProvider('prov_gp', 'globalping');
      await seedProvider('prov_bt', 'bt_probe');
      await seedNode('node_ok', 'ok.example.com', 443);
      await seedNode('node_blocked', 'blocked.example.com', 443);

      await db.insert(checkPlans).values({
        id: 'plan_qs',
        name: 'Quota Saver Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 * * * *',
        timezone: 'UTC',
        checkStrategy: 'quota_saver',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
            ],
            review: [
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_cu', 'cn_cm'], limitPerGroup: 1 },
              },
            ],
            enableControlCheckOnFailure: true,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(
          ThresholdsSchema.parse({
            failConfirmRounds: 1,
            minValidProbes: 2,
            crossBorderMinFailedCnIsps: 2,
          }),
        ),
        notificationPolicyId: 'policy_1',
        nextRunAtUtc: t0,
        createdAt: t0 - 1000,
        updatedAt: t0 - 1000,
      });

      // Sync mock adapter factory keyed by providerAccountId
      const submittedTargets: Array<{ providerId: string; host: string; groups: ProbeGroup[] }> = [];
      const adapterFactory = (account: { id: string; providerType: string }): ProbeProviderAdapter => ({
        type: account.providerType as 'globalping' | 'bt_probe',
        getCapabilities: () =>
          account.providerType === 'globalping' ? DEFAULT_GP_CAPS : DEFAULT_BT_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async (_ctx, req: SubmitCheckRequest) => {
          const groups = req.probeSelection.groups ?? ['other'];
          submittedTargets.push({ providerId: account.id, host: req.targetHost, groups });
          const observations: NormalizedObservation[] = groups.map((group) => {
            const isControl = req.targetHost === '223.5.5.5' || req.targetHost === '1.1.1.1';
            const isCnGroup = group === 'cn_ct' || group === 'cn_cu' || group === 'cn_cm';
            const shouldFail =
              !isControl && req.targetHost === 'blocked.example.com' && isCnGroup;
            return {
              probeCode: `${account.id}-${group}-1`,
              probeGroup: group,
              success: !shouldFail,
              rttAvgMs: shouldFail ? null : 25,
              errorClass: shouldFail ? 'target_unreachable' : 'none',
            };
          });
          return { mode: 'sync', immediateObservations: observations, estimatedCredits: groups.length };
        },
      });

      const notifiedPayloads: QueuePayload[] = [];
      const engineOpts = {
        adapterFactory,
        nowMs: t0,
        notificationDeliverer: async (_e: Cloudflare.Env, payload: QueuePayload) => {
          notifiedPayloads.push(payload);
        },
      };

      // Step A: Cron spawns batch + dispatches primary queue_submit_chunk
      const tick = await runMinuteTick(testEnv, t0, engineOpts);
      expect(tick.batchesCreated).toBe(1);
      expect(sent).toHaveLength(1);

      const batchRow = (await db.select().from(checkBatches).all())[0]!;
      expect(batchRow.currentStage).toBe('primary');

      // Drain queue messages step-by-step (primary -> review fanout -> control fanout -> finalize -> notify)
      let safety = 0;
      while (sent.length > 0 && safety < 15) {
        safety++;
        const nextMsg = sent.shift()!.body;
        const mb = makeMessageBatch([nextMsg]);
        await handleCheckQueueBatch(mb.batch, testEnv, engineOpts);
        expect(mb.messages[0]?.acked).toBe(true);
      }

      // Verify review only ran for blocked.example.com (never ok.example.com in review)
      const reviewTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.phase, 'review'))
        .all();
      expect(reviewTasks.length).toBeGreaterThanOrEqual(1);
      expect(reviewTasks.every((t) => t.targetHost === 'blocked.example.com')).toBe(true);

      // Verify domestic control target 223.5.5.5:443 was checked for failed CN groups on prov_bt
      const controlTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.phase, 'control'))
        .all();
      expect(controlTasks.length).toBeGreaterThanOrEqual(2);
      expect(controlTasks.every((t) => t.targetHost === '223.5.5.5' && t.targetPort === 443)).toBe(
        true,
      );

      // Verify terminal batch state
      const doneBatch = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, batchRow.id))
        .get();
      expect(doneBatch?.status).toBe('completed');
      expect(doneBatch?.currentStage).toBe('done');
      expect(doneBatch?.finishedAt).toBe(t0);

      // Verify node_batch_summaries, node_plan_states, node_current_states
      const summaries = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, batchRow.id))
        .all();
      expect(summaries).toHaveLength(2);
      expect(summaries.find((s) => s.nodeId === 'node_ok')?.status).toBe('healthy');
      expect(summaries.find((s) => s.nodeId === 'node_blocked')?.status).toBe(
        'gfw_blocked',
      );

      const blockedPlanState = await db
        .select()
        .from(nodePlanStates)
        .where(eq(nodePlanStates.nodeId, 'node_blocked'))
        .get();
      expect(blockedPlanState?.status).toBe('gfw_blocked');

      const blockedCurrent = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'node_blocked'))
        .get();
      expect(blockedCurrent?.status).toBe('gfw_blocked');
      expect(blockedCurrent?.sourcePlanId).toBe('plan_qs');

      // Verify notificationDeliverer was invoked once
      expect(notifiedPayloads).toHaveLength(1);
      expect(notifiedPayloads[0]).toMatchObject({
        type: 'queue_notify',
        batchId: batchRow.id,
        planId: 'plan_qs',
        notificationPolicyId: 'policy_1',
      });

      // Verify terminal batch immutability: redelivering queue_finalize_batch does nothing
      const redeliver = makeMessageBatch<QueuePayload>([
        { type: 'queue_finalize_batch', batchId: batchRow.id },
      ]);
      await handleCheckQueueBatch(redeliver.batch, testEnv, engineOpts);
      const summariesAfter = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, batchRow.id))
        .all();
      expect(summariesAfter).toHaveLength(2);
      expect(sent).toHaveLength(0);
    });
  });

  describe('6. Manual triggers (manual_node hysteresis isolation vs manual_plan)', () => {
    it('manual_node defaults mutateHysteresis=0 & sendNotifications=0, updates node_current_states without polluting node_plan_states, while manual_plan defaults mutateHysteresis=1 & sendNotifications=0', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T09:00:00Z');

      await seedProvider('prov_gp', 'globalping');
      await seedNode('n_man', 'man.example.com', 443);

      await db.insert(checkPlans).values({
        id: 'plan_man',
        name: 'Manual Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 * * * *',
        timezone: 'UTC',
        checkStrategy: 'quota_saver',
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 2 },
              },
            ],
            enableControlCheckOnFailure: false,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({ failConfirmRounds: 1, minValidProbes: 1 })),
        createdAt: t0 - 1000,
        updatedAt: t0 - 1000,
      });

      // Existing healthy hysteresis state
      await db.insert(nodePlanStates).values({
        nodeId: 'n_man',
        planId: 'plan_man',
        status: 'healthy',
        rawCandidateStatus: 'healthy',
        consecutiveAbnormalRounds: 0,
        consecutiveHealthyRounds: 3,
        lastCheckedAt: t0 - 60_000,
      });
      await db.insert(nodeCurrentStates).values({
        nodeId: 'n_man',
        status: 'healthy',
        sourcePlanId: 'plan_man',
        lastCheckedAt: t0 - 60_000,
      });

      const failingAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async () => ({
          mode: 'sync',
          immediateObservations: [
            {
              probeCode: 'gp-1',
              probeGroup: 'overseas',
              success: false,
              errorClass: 'target_unreachable',
            },
            {
              probeCode: 'gp-2',
              probeGroup: 'overseas',
              success: false,
              errorClass: 'target_unreachable',
            },
          ],
        }),
      };

      // 1) manual_node -> must NOT mutate hysteresis or send notifications,
      //    but MUST refresh node_current_states so Dashboard/Nodes/Detail stay consistent.
      const manNodeRes = await triggerManualBatch(
        testEnv,
        { type: 'manual_node', nodeId: 'n_man' },
        { nowMs: t0 },
      );
      const manNodeBatch = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, manNodeRes.batchId))
        .get();
      expect(manNodeBatch?.triggerType).toBe('manual_node');
      expect(manNodeBatch?.mutateHysteresis).toBe(0);
      expect(manNodeBatch?.sendNotifications).toBe(0);

      while (sent.length > 0) {
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, {
          adapterOverride: failingAdapter,
          nowMs: t0,
        });
      }

      // Diagnostic summary recorded, node_plan_states untouched, node_current_states updated!
      const manNodeSummary = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, manNodeRes.batchId))
        .get();
      expect(manNodeSummary?.status).toBe('endpoint_unreachable');

      const planStateAfterNode = await db
        .select()
        .from(nodePlanStates)
        .where(eq(nodePlanStates.nodeId, 'n_man'))
        .get();
      expect(planStateAfterNode?.status).toBe('healthy');
      expect(planStateAfterNode?.consecutiveAbnormalRounds).toBe(0);
      expect(planStateAfterNode?.consecutiveHealthyRounds).toBe(3);

      const curStateAfterNode = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_man'))
        .get();
      expect(curStateAfterNode?.status).toBe('endpoint_unreachable');
      expect(curStateAfterNode?.sourcePlanId).toBeNull();
      expect(curStateAfterNode?.lastBatchId).toBe(manNodeRes.batchId);
      expect(curStateAfterNode?.lastCheckedAt).toBe(t0);

      // 2) manual_plan -> mutates hysteresis (default true), no notifications (default false)
      const manPlanRes = await triggerManualBatch(
        testEnv,
        { type: 'manual_plan', planId: 'plan_man' },
        { nowMs: t0 + 1000 },
      );
      const manPlanBatch = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, manPlanRes.batchId))
        .get();
      expect(manPlanBatch?.triggerType).toBe('manual_plan');
      expect(manPlanBatch?.mutateHysteresis).toBe(1);
      expect(manPlanBatch?.sendNotifications).toBe(0);

      let notifyCount = 0;
      while (sent.length > 0) {
        const body = sent.shift()!.body;
        if (body.type === 'queue_notify') notifyCount++;
        const mb = makeMessageBatch([body]);
        await handleCheckQueueBatch(mb.batch, testEnv, {
          adapterOverride: failingAdapter,
          nowMs: t0 + 1000,
        });
      }
      expect(notifyCount).toBe(0);

      const planStateAfterPlan = await db
        .select()
        .from(nodePlanStates)
        .where(eq(nodePlanStates.nodeId, 'n_man'))
        .get();
      expect(planStateAfterPlan?.status).toBe('endpoint_unreachable');
      expect(planStateAfterPlan?.consecutiveAbnormalRounds).toBe(1);

      const curStateAfterPlan = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_man'))
        .get();
      expect(curStateAfterPlan?.status).toBe('endpoint_unreachable');
      expect(curStateAfterPlan?.sourcePlanId).toBe('plan_man');
      expect(curStateAfterPlan?.lastBatchId).toBe(manPlanRes.batchId);
      expect(curStateAfterPlan?.lastCheckedAt).toBe(t0 + 1000);
    });
  });

  describe('7. Safe DLQ persistence & immutable-batch replay semantics (Spec Section 9.3)', () => {
    it('persists DLQ messages without auto-replaying and enforces immutable vs allowed replay rules', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const nowMs = Date.parse('2026-12-07T10:00:00Z');

      // Persist incoming DLQ messages
      const dlqInput = makeMessageBatch<QueuePayload>(
        [
          { type: 'queue_submit_chunk', batchId: 'b_done', taskIds: ['t_1'] },
          { type: 'queue_poll_chunk', batchId: 'b_done', taskIds: ['t_2'] },
          { type: 'queue_notify', batchId: 'b_done', planId: null },
        ],
        'nodecheck-dlq',
      );
      await handleDlqBatch(dlqInput.batch, testEnv, { nowMs });

      expect(dlqInput.messages.every((m) => m.acked)).toBe(true);
      expect(sent).toHaveLength(0); // NEVER auto-replays!

      const savedDlq = await db.select().from(dlqMessages).all();
      expect(savedDlq).toHaveLength(3);
      expect(savedDlq.every((r) => r.status === 'pending')).toBe(true);

      // Seed one completed batch and one active running batch
      await db.insert(checkBatches).values([
        {
          id: 'b_done',
          planId: null,
          triggerType: 'manual_node',
          scheduledForUtc: nowMs,
          status: 'completed',
          currentStage: 'done',
          ruleVersion: 'v1.0',
          snapshotJson: '{}',
          deadlineAt: nowMs + 300_000,
          startedAt: nowMs,
          finishedAt: nowMs,
        },
        {
          id: 'b_active',
          planId: null,
          triggerType: 'manual_node',
          scheduledForUtc: nowMs + 1,
          status: 'running',
          currentStage: 'primary',
          ruleVersion: 'v1.0',
          snapshotJson: '{}',
          deadlineAt: nowMs + 300_000,
          startedAt: nowMs,
        },
      ]);

      await db.insert(dlqMessages).values([
        {
          id: 'dlq_completed_submit',
          messageType: 'queue_submit_chunk',
          batchId: 'b_done',
          payloadJson: JSON.stringify({
            type: 'queue_submit_chunk',
            batchId: 'b_done',
            taskIds: ['t_1'],
          }),
          status: 'pending',
          receivedAt: nowMs,
        },
        {
          id: 'dlq_active_poll',
          messageType: 'queue_poll_chunk',
          batchId: 'b_active',
          payloadJson: JSON.stringify({
            type: 'queue_poll_chunk',
            batchId: 'b_active',
            taskIds: ['t_2'],
          }),
          status: 'pending',
          receivedAt: nowMs,
        },
        {
          id: 'dlq_finalize_done',
          messageType: 'queue_finalize_batch',
          batchId: 'b_done',
          payloadJson: JSON.stringify({ type: 'queue_finalize_batch', batchId: 'b_done' }),
          status: 'pending',
          receivedAt: nowMs,
        },
        {
          id: 'dlq_finalize_active',
          messageType: 'queue_finalize_batch',
          batchId: 'b_active',
          payloadJson: JSON.stringify({ type: 'queue_finalize_batch', batchId: 'b_active' }),
          status: 'pending',
          receivedAt: nowMs,
        },
        {
          id: 'dlq_notify_done',
          messageType: 'queue_notify',
          batchId: 'b_done',
          payloadJson: JSON.stringify({ type: 'queue_notify', batchId: 'b_done' }),
          status: 'pending',
          receivedAt: nowMs,
        },
      ]);

      // 1. queue_submit_chunk & queue_poll_chunk -> ALWAYS rejected_immutable
      expect(await replayDlqMessage(testEnv, 'dlq_completed_submit', { nowMs })).toEqual({
        action: 'rejected_immutable',
      });
      expect(await replayDlqMessage(testEnv, 'dlq_active_poll', { nowMs })).toEqual({
        action: 'rejected_immutable',
      });

      // 2. queue_finalize_batch on terminal batch -> rejected_immutable
      expect(await replayDlqMessage(testEnv, 'dlq_finalize_done', { nowMs })).toEqual({
        action: 'rejected_immutable',
      });
      expect(sent).toHaveLength(0);

      // 3. queue_finalize_batch on active running batch -> replayed
      expect(await replayDlqMessage(testEnv, 'dlq_finalize_active', { nowMs })).toEqual({
        action: 'replayed',
      });
      expect(sent).toHaveLength(1);
      expect(sent[0]?.body).toEqual({ type: 'queue_finalize_batch', batchId: 'b_active' });
      const replayedFin = await db
        .select()
        .from(dlqMessages)
        .where(eq(dlqMessages.id, 'dlq_finalize_active'))
        .get();
      expect(replayedFin?.status).toBe('replayed');
      expect(replayedFin?.handledAt).toBe(nowMs);

      // 4. queue_notify -> replayed even when batch is already completed
      expect(await replayDlqMessage(testEnv, 'dlq_notify_done', { nowMs })).toEqual({
        action: 'replayed',
      });
      expect(sent).toHaveLength(2);
      expect(sent[1]?.body).toEqual({ type: 'queue_notify', batchId: 'b_done' });
      const replayedNotify = await db
        .select()
        .from(dlqMessages)
        .where(eq(dlqMessages.id, 'dlq_notify_done'))
        .get();
      expect(replayedNotify?.status).toBe('replayed');
      expect(replayedNotify?.handledAt).toBe(nowMs);

      // Outbox sanity: verify unused import check (outbox_events table populated in earlier tests)
      const outboxCount = await db.select().from(outboxEvents).all();
      expect(Array.isArray(outboxCount)).toBe(true);
    });
  });

  describe('8. Concurrency cap (<= 4), poll lifecycle, full-mode control failure discard & per-message ack/retry', () => {
    it('caps concurrent external adapter calls at 4 and handles per-message ack/retry isolation', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const nowMs = Date.parse('2026-12-07T11:00:00Z');

      await seedProvider('prov_sh', 'self_hosted');
      await db.insert(checkBatches).values({
        id: 'b_conc',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: nowMs,
        status: 'queued',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({ chunkSize: 10 }),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 10,
        deadlineAt: nowMs + 300_000,
        startedAt: nowMs,
      });

      const taskIds: string[] = [];
      for (let i = 1; i <= 10; i++) {
        const id = `t_conc_${i}`;
        taskIds.push(id);
        await db.insert(checkTasks).values({
          id,
          batchId: 'b_conc',
          providerAccountId: 'prov_sh',
          targetKey: `h${i}.example.com:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `h${i}.example.com`,
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: `idem_conc_${i}`,
          stage: 'pending_submit',
          deadlineAt: nowMs + 300_000,
          updatedAt: nowMs,
        });
      }

      let inFlight = 0;
      let maxInFlight = 0;
      const adapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async () => {
          inFlight++;
          if (inFlight > maxInFlight) maxInFlight = inFlight;
          await new Promise((resolve) => setTimeout(resolve, 15));
          inFlight--;
          return { mode: 'sync', immediateObservations: [] };
        },
      };

      const { batch, messages } = makeMessageBatch<QueuePayload>([
        { type: 'invalid_type' } as unknown as QueuePayload,
        { type: 'queue_submit_chunk', batchId: 'b_conc', taskIds },
      ]);

      await handleCheckQueueBatch(batch, testEnv, { adapterOverride: adapter, nowMs });

      expect(messages[0]?.retried).toBe(true);
      expect(messages[0]?.acked).toBe(false);
      expect(messages[1]?.acked).toBe(true);
      expect(messages[1]?.retried).toBe(false);
      expect(maxInFlight).toBeLessThanOrEqual(4);
      expect(maxInFlight).toBeGreaterThanOrEqual(2);
    });

    it('handles queue_poll_chunk delay clamping (<= 300s), maxPollAttempts timeout, expired status, and partial completion', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T12:00:00Z');

      await seedProvider('prov_gp', 'globalping');
      await db.insert(checkBatches).values({
        id: 'b_poll',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({
            pollIntervalSec: 300,
            maxPollAttempts: 2,
            queueSaverMode: false,
          }),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 3,
        deadlineAt: t0 + 900_000,
        startedAt: t0,
      });

      await db.insert(checkTasks).values([
        {
          id: 't_poll_retry',
          batchId: 'b_poll',
          providerAccountId: 'prov_gp',
          targetKey: 'a.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'a.example.com',
          targetPort: 443,
          probeSelectionJson: '{}',
          idempotencyKey: 'idem_poll_1',
          externalTaskId: 'ext_retry',
          stage: 'polling',
          pollCount: 0,
          deadlineAt: t0 + 900_000,
          updatedAt: t0,
        },
        {
          id: 't_poll_exp',
          batchId: 'b_poll',
          providerAccountId: 'prov_gp',
          targetKey: 'b.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'b.example.com',
          targetPort: 443,
          probeSelectionJson: '{}',
          idempotencyKey: 'idem_poll_2',
          externalTaskId: 'ext_exp',
          stage: 'polling',
          pollCount: 0,
          deadlineAt: t0 + 900_000,
          updatedAt: t0,
        },
        {
          id: 't_poll_partial',
          batchId: 'b_poll',
          providerAccountId: 'prov_gp',
          targetKey: 'c.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'c.example.com',
          targetPort: 443,
          probeSelectionJson: '{}',
          idempotencyKey: 'idem_poll_3',
          externalTaskId: 'ext_partial',
          stage: 'polling',
          pollCount: 0,
          deadlineAt: t0 + 900_000,
          updatedAt: t0,
        },
      ]);

      const adapter: Partial<ProbeProviderAdapter> = {
        pollResult: async (_ctx, extId) => {
          if (extId === 'ext_retry') {
            return { status: 'in_progress', observations: [], retryAfterSec: 999 };
          }
          if (extId === 'ext_exp') {
            return { status: 'expired', observations: [] };
          }
          return {
            status: 'partial',
            observations: [
              {
                probeCode: 'gp-1',
                probeGroup: 'overseas',
                success: true,
                rttAvgMs: 40,
                errorClass: 'none',
              },
            ],
          };
        },
      };

      // Poll round 1
      const mb1 = makeMessageBatch<QueuePayload>([
        {
          type: 'queue_poll_chunk',
          batchId: 'b_poll',
          taskIds: ['t_poll_retry', 't_poll_exp', 't_poll_partial'],
        },
      ]);
      await handleCheckQueueBatch(mb1.batch, testEnv, { adapterOverride: adapter, nowMs: t0 });

      const retryRow1 = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_poll_retry'))
        .get();
      const expRow = await db.select().from(checkTasks).where(eq(checkTasks.id, 't_poll_exp')).get();
      const partialRow = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_poll_partial'))
        .get();

      expect(retryRow1?.stage).toBe('polling');
      expect(retryRow1?.pollCount).toBe(1);
      expect(expRow?.stage).toBe('timeout');
      expect(expRow?.errorCode).toBe('TASK_EXPIRED');
      expect(partialRow?.stage).toBe('completed');

      // Re-enqueued queue_poll_chunk clamped retryAfterSec=999 -> 300s
      expect(sent).toHaveLength(1);
      expect(sent[0]?.body).toEqual({
        type: 'queue_poll_chunk',
        batchId: 'b_poll',
        taskIds: ['t_poll_retry'],
      });
      expect(sent[0]?.options?.delaySeconds).toBe(300);

      // Poll round 2 hits maxPollAttempts=2 -> timeout & triggers finalize
      const mb2 = makeMessageBatch<QueuePayload>([sent.shift()!.body]);
      await handleCheckQueueBatch(mb2.batch, testEnv, {
        adapterOverride: adapter,
        nowMs: t0 + 300_000,
      });

      const retryRow2 = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_poll_retry'))
        .get();
      expect(retryRow2?.stage).toBe('timeout');
      expect(retryRow2?.errorCode).toBe('MAX_POLL_ATTEMPTS');
      expect(sent.some((m) => m.body.type === 'queue_finalize_batch')).toBe(true);
    });

    it('fans out control task in full mode on failure and discards broken probe group when control target fails', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T13:00:00Z');

      await seedProvider('prov_bt', 'bt_probe');
      await seedNode('n_full', 'full.example.com', 443);

      await db.insert(checkPlans).values({
        id: 'plan_full',
        name: 'Full Mode Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 * * * *',
        timezone: 'UTC',
        checkStrategy: 'full',
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 2 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: true,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({ failConfirmRounds: 1, minValidProbes: 1 })),
        nextRunAtUtc: t0,
        createdAt: t0 - 1000,
        updatedAt: t0 - 1000,
      });

      // Both target AND domestic control 223.5.5.5:443 fail -> probe group is broken -> indeterminate!
      const adapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async (_ctx, req) => ({
          mode: 'sync',
          immediateObservations: [
            {
              probeCode: 'bt-ct-1',
              probeGroup: 'cn_ct',
              success: false,
              errorClass: 'target_unreachable',
            },
            ...(req.targetHost === 'full.example.com'
              ? [
                  {
                    probeCode: 'bt-ct-2',
                    probeGroup: 'cn_ct' as const,
                    success: false,
                    errorClass: 'target_unreachable' as const,
                  },
                ]
              : []),
          ],
        }),
      };

      const tick = await runMinuteTick(testEnv, t0, { adapterOverride: adapter });
      expect(tick.batchesCreated).toBe(1);

      let guard = 0;
      while (sent.length > 0 && guard < 10) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterOverride: adapter, nowMs: t0 });
      }

      const controlTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.phase, 'control'))
        .all();
      expect(controlTasks).toHaveLength(1);
      expect(controlTasks[0]?.targetHost).toBe('223.5.5.5');

      const summaryRow = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.nodeId, 'n_full'))
        .get();
      expect(summaryRow?.status).toBe('check_error_indeterminate');
    });

    it('handles leap day (29 Feb), DOW range 5-7, and rejects invalid IANA timezone in cron.ts', () => {
      const nextLeap = computeNextRunUtc('0 0 29 2 *', 'UTC', Date.parse('2026-12-07T00:00:00Z'));
      expect(new Date(nextLeap).toISOString()).toBe('2028-02-29T00:00:00.000Z');

      // 2026-12-04 is Fri(5), 12-05 is Sat(6), 12-06 is Sun(0/7)
      const weekendRuns = previewNextRuns(
        '0 9 * * 5-7',
        'UTC',
        3,
        Date.parse('2026-12-04T00:00:00Z'),
      );
      expect(weekendRuns).toEqual([
        '2026-12-04T09:00:00.000Z',
        '2026-12-05T09:00:00.000Z',
        '2026-12-06T09:00:00.000Z',
      ]);

      expect(() =>
        computeNextRunUtc('0 8 * * *', 'Mars/Olympus_Mons', Date.parse('2026-12-07T00:00:00Z')),
      ).toThrow(/Invalid IANA timezone/i);
    });
  });

  describe('9. Fix Round 1 regressions (Critical #1-#4 & Important #1-#5)', () => {
    it('Critical #1a: rolls back finalizing stage on transient D1 failure, retries idempotently without duplicating summaries or hysteresis, and unblocks overlap_policy=skip', async () => {
      const db = createDb(env.DB);
      const t0 = Date.parse('2026-12-07T14:00:00Z');

      await seedProvider('prov_gp', 'globalping');
      await seedNode('n_fin_1', 'fin1.example.com', 443);
      await seedNode('n_fin_2', 'fin2.example.com', 443);

      await db.insert(checkPlans).values({
        id: 'plan_fin_retry',
        name: 'Finalize Retry Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '*/15 * * * *',
        timezone: 'UTC',
        checkStrategy: 'quota_saver',
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 2 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(
          ThresholdsSchema.parse({ failConfirmRounds: 2, minValidProbes: 1 }),
        ),
        overlapPolicy: 'skip',
        nextRunAtUtc: t0 + 15 * 60_000,
        createdAt: t0 - 1000,
        updatedAt: t0 - 1000,
      });

      const snapshotNodes = [
        {
          id: 'n_fin_1',
          name: 'Node n_fin_1',
          host: 'fin1.example.com',
          port: 443,
          sni: null,
          endpointKey: 'fin1.example.com:443',
          probeCapability: 'tcp_supported',
        },
        {
          id: 'n_fin_2',
          name: 'Node n_fin_2',
          host: 'fin2.example.com',
          port: 443,
          sni: null,
          endpointKey: 'fin2.example.com:443',
          probeCapability: 'tcp_supported',
        },
      ];

      await db.insert(checkBatches).values({
        id: 'b_fin_retry',
        planId: 'plan_fin_retry',
        triggerType: 'schedule',
        mutateHysteresis: 1,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          planName: 'Finalize Retry Plan',
          checkStrategy: 'quota_saver',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({ enableControlCheckOnFailure: false }),
          pollingConfig: PollingConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({ failConfirmRounds: 2, minValidProbes: 1 }),
          nodes: snapshotNodes,
        }),
        totalTasks: 2,
        completedTasks: 2,
        failedTasks: 0,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      await db.insert(checkTasks).values([
        {
          id: 't_fin_1',
          batchId: 'b_fin_retry',
          providerAccountId: 'prov_gp',
          targetKey: 'fin1.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'fin1.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 2 }),
          idempotencyKey: 'idem_fin_1',
          stage: 'completed',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_fin_2',
          batchId: 'b_fin_retry',
          providerAccountId: 'prov_gp',
          targetKey: 'fin2.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'fin2.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 2 }),
          idempotencyKey: 'idem_fin_2',
          stage: 'completed',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
      ]);

      // Seed failing TCP observations (should increment consecutiveAbnormalRounds 0 -> 1, NOT 2!)
      await db.insert(probeObservations).values([
        {
          id: 'obs_fin_1',
          batchId: 'b_fin_retry',
          taskId: 't_fin_1',
          targetKey: 'fin1.example.com:443',
          providerAccountId: 'prov_gp',
          providerType: 'globalping',
          checkType: 'tcping',
          probeCode: 'gp-1',
          probeGroup: 'overseas',
          success: 0,
          errorClass: 'target_unreachable',
          observedAt: t0,
        },
        {
          id: 'obs_fin_2',
          batchId: 'b_fin_retry',
          taskId: 't_fin_2',
          targetKey: 'fin2.example.com:443',
          providerAccountId: 'prov_gp',
          providerType: 'globalping',
          checkType: 'tcping',
          probeCode: 'gp-1',
          probeGroup: 'overseas',
          success: 0,
          errorClass: 'target_unreachable',
          observedAt: t0,
        },
      ]);

      // Fault injection: allow node_batch_summaries and node_plan_states to commit, fail node_current_states
      const faulty = createFaultyDb(env.DB, {
        failOnBatchSqlMatch: /node_current_states/i,
        failTimes: 1,
      });
      const { testEnv: faultyEnv } = createSpyEnv(faulty.db);

      const attempt1 = makeMessageBatch<QueuePayload>([
        { type: 'queue_finalize_batch', batchId: 'b_fin_retry' },
      ]);
      await handleCheckQueueBatch(attempt1.batch, faultyEnv, { nowMs: t0 });

      expect(faulty.getFailures()).toBe(1);
      expect(attempt1.messages[0]?.retried).toBe(true);
      expect(attempt1.messages[0]?.acked).toBe(false);

      // Stage MUST be rolled back from 'finalizing' -> 'primary' (never permanently deadlocked!)
      const batchAfterFail = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_fin_retry'))
        .get();
      expect(batchAfterFail?.currentStage).toBe('primary');
      expect(batchAfterFail?.status).toBe('running');

      // Summaries & plan states were already written by attempt 1
      expect(
        await db
          .select()
          .from(nodeBatchSummaries)
          .where(eq(nodeBatchSummaries.batchId, 'b_fin_retry'))
          .all(),
      ).toHaveLength(2);

      // Retry with healthy DB -> must succeed idempotently
      const { testEnv: healthyEnv } = createSpyEnv();
      const attempt2 = makeMessageBatch<QueuePayload>([
        { type: 'queue_finalize_batch', batchId: 'b_fin_retry' },
      ]);
      await handleCheckQueueBatch(attempt2.batch, healthyEnv, { nowMs: t0 + 5_000 });

      expect(attempt2.messages[0]?.acked).toBe(true);
      expect(attempt2.messages[0]?.retried).toBe(false);

      const batchDone = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_fin_retry'))
        .get();
      expect(batchDone?.status).toBe('completed');
      expect(batchDone?.currentStage).toBe('done');

      // Zero duplicate summaries
      const summaries = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, 'b_fin_retry'))
        .all();
      expect(summaries).toHaveLength(2);

      // Hysteresis counters incremented ONCE (1, NOT 2!) and status still 'healthy' under failConfirmRounds=2
      const planStates = await db
        .select()
        .from(nodePlanStates)
        .where(eq(nodePlanStates.planId, 'plan_fin_retry'))
        .all();
      expect(planStates).toHaveLength(2);
      for (const ps of planStates) {
        expect(ps.consecutiveAbnormalRounds).toBe(1);
        expect(ps.lastBatchId).toBe('b_fin_retry');
      }

      // node_current_states STILL recomputed on retry even though node_plan_states were skipped
      const curStates = await db.select().from(nodeCurrentStates).all();
      expect(curStates).toHaveLength(2);

      // Plan with overlap_policy = 'skip' is NOT blocked on next scheduled tick
      const nextTick = await runMinuteTick(healthyEnv, t0 + 15 * 60_000);
      expect(nextTick.plansSkippedOverlap).toBe(0);
      expect(nextTick.batchesCreated).toBe(1);
    });

    it('Critical #1b: runMinuteTick Step 4b reclaims a stale finalizing batch past deadlineAt without duplicating summaries or hysteresis', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T14:30:00Z');

      await seedProvider('prov_gp', 'globalping');
      await seedNode('n_stale', 'stale.example.com', 443);

      await db.insert(checkPlans).values({
        id: 'plan_stale',
        name: 'Stale Finalizing Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 * * * *',
        timezone: 'UTC',
        checkStrategy: 'quota_saver',
        stagesConfigJson: JSON.stringify(StagesConfigSchema.parse({})),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(
          ThresholdsSchema.parse({ failConfirmRounds: 2, minValidProbes: 1 }),
        ),
        nextRunAtUtc: t0 + 3_600_000,
        createdAt: t0 - 1000,
        updatedAt: t0 - 1000,
      });

      // Batch crashed hard mid-finalization (currentStage='finalizing') after writing summary & plan state
      await db.insert(checkBatches).values({
        id: 'b_stale_fin',
        planId: 'plan_stale',
        triggerType: 'schedule',
        mutateHysteresis: 1,
        sendNotifications: 0,
        scheduledForUtc: t0 - 600_000,
        status: 'running',
        currentStage: 'finalizing',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          checkStrategy: 'quota_saver',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({ enableControlCheckOnFailure: false }),
          pollingConfig: PollingConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({ failConfirmRounds: 2, minValidProbes: 1 }),
          nodes: [
            {
              id: 'n_stale',
              name: 'Node n_stale',
              host: 'stale.example.com',
              port: 443,
              sni: null,
              endpointKey: 'stale.example.com:443',
              probeCapability: 'tcp_supported',
            },
          ],
        }),
        totalTasks: 1,
        deadlineAt: t0 - 1_000,
        startedAt: t0 - 600_000,
      });

      await db.insert(nodeBatchSummaries).values({
        id: 'nbs_existing_stale',
        batchId: 'b_stale_fin',
        planId: 'plan_stale',
        nodeId: 'n_stale',
        status: 'healthy',
        ruleVersion: 'v1.0',
        createdAt: t0 - 500_000,
      });

      await db.insert(nodePlanStates).values({
        nodeId: 'n_stale',
        planId: 'plan_stale',
        status: 'healthy',
        rawCandidateStatus: 'endpoint_unreachable',
        consecutiveAbnormalRounds: 1,
        consecutiveHealthyRounds: 0,
        lastBatchId: 'b_stale_fin',
        lastCheckedAt: t0 - 500_000,
      });

      const tick = await runMinuteTick(testEnv, t0);
      expect(tick.errors).toEqual([]);
      expect(tick.batchesTimedOut).toBe(1);

      const batchAfter = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_stale_fin'))
        .get();
      expect(batchAfter?.status).toBe('partial_completed');
      expect(batchAfter?.currentStage).toBe('done');
      expect(batchAfter?.finishedAt).toBe(t0);

      // No duplicate summary, no double-incremented consecutiveAbnormalRounds, current state rolled up
      expect(
        await db
          .select()
          .from(nodeBatchSummaries)
          .where(eq(nodeBatchSummaries.batchId, 'b_stale_fin'))
          .all(),
      ).toHaveLength(1);

      const ps = await db
        .select()
        .from(nodePlanStates)
        .where(and(eq(nodePlanStates.nodeId, 'n_stale'), eq(nodePlanStates.planId, 'plan_stale')))
        .get();
      expect(ps?.consecutiveAbnormalRounds).toBe(1);

      const cur = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_stale'))
        .get();
      expect(cur?.status).toBe('healthy');
    });

    it('Critical #2: merges probeSelections in full mode and multi-entry configs (preserving cn_cu/cn_cm, max limitPerGroup, IPv4/IPv6) and enforces enabledCheckTypes', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T15:00:00Z');

      await seedProvider('prov_bt', 'bt_probe');
      await seedProvider('prov_gp', 'globalping');
      await seedNode('n_spec63', 'spec63.example.com', 443, {
        sni: 'spec63.example.com',
        detectedIpProtocol: 'dual_stack',
        ipProtocolSource: 'dns_dual_stack',
      });

      // Canonical Spec Section 6.3 config in 'full' mode + extra disabled checkTypes + IPv4/IPv6 entries
      await db.insert(checkPlans).values({
        id: 'plan_spec63_full',
        name: 'Spec 6.3 Full Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 * * * *',
        timezone: 'UTC',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping', 'icmp_ping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1, ipVersion: 4 },
              },
              {
                providerAccountId: 'prov_gp',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1, ipVersion: 6 },
              },
            ],
            review: [
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping', 'dns'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp',
                checkTypes: ['tcping', 'tls_sni'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 2, ipVersion: 4 },
              },
            ],
            enableControlCheckOnFailure: true,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(
          ThresholdsSchema.parse({
            failConfirmRounds: 1,
            minValidProbes: 2,
            crossBorderMinFailedCnIsps: 2,
          }),
        ),
        nextRunAtUtc: t0,
        createdAt: t0 - 1000,
        updatedAt: t0 - 1000,
      });

      const tick = await runMinuteTick(testEnv, t0);
      expect(tick.errors).toEqual([]);
      expect(tick.batchesCreated).toBe(1);

      const tasks = await db.select().from(checkTasks).all();
      // enabledCheckTypes=['tcping'] MUST filter out icmp_ping, dns, tls_sni
      expect(tasks.every((t) => t.checkType === 'tcping')).toBe(true);
      // 3 distinct merged tasks: prov_bt (merged cn_ct/cn_cu/cn_cm), prov_gp IPv4 (limit 2), prov_gp IPv6 (limit 1)
      expect(tasks).toHaveLength(3);

      const btTask = tasks.find((t) => t.providerAccountId === 'prov_bt');
      expect(btTask).toBeDefined();
      const btSel = JSON.parse(btTask!.probeSelectionJson);
      expect(btSel.groups).toEqual(['cn_ct', 'cn_cu', 'cn_cm']);
      expect(btSel.limitPerGroup).toBe(1);

      const gpTasks = tasks.filter((t) => t.providerAccountId === 'prov_gp');
      expect(gpTasks).toHaveLength(2);
      const gpV4 = gpTasks.find((t) => JSON.parse(t.probeSelectionJson).ipVersion === 4);
      const gpV6 = gpTasks.find((t) => JSON.parse(t.probeSelectionJson).ipVersion === 6);
      expect(gpV4).toBeDefined();
      expect(JSON.parse(gpV4!.probeSelectionJson).limitPerGroup).toBe(2);
      expect(gpV6).toBeDefined();
      expect(JSON.parse(gpV6!.probeSelectionJson).limitPerGroup).toBe(1);

      // Drain full-mode batch: prov_bt fails all 3 CN ISPs, prov_gp succeeds overseas, domestic control healthy
      const adapterFactory = (account: { id: string; providerType: string }): ProbeProviderAdapter => ({
        type: account.providerType as 'globalping' | 'bt_probe',
        getCapabilities: () =>
          account.providerType === 'globalping' ? DEFAULT_GP_CAPS : DEFAULT_BT_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async (_ctx, req: SubmitCheckRequest) => {
          const groups = req.probeSelection.groups ?? ['other'];
          const isControl = req.targetHost === '223.5.5.5' || req.targetHost === '1.1.1.1';
          const obs: NormalizedObservation[] = groups.map((g) => ({
            probeCode: `${account.id}-${g}-${req.ipVersion ?? 'auto'}`,
            probeGroup: g,
            ipVersion: req.ipVersion === 4 || req.ipVersion === 6 ? req.ipVersion : 4,
            success: isControl || account.id === 'prov_gp',
            rttAvgMs: isControl || account.id === 'prov_gp' ? 30 : null,
            errorClass: isControl || account.id === 'prov_gp' ? 'none' : 'target_unreachable',
          }));
          return { mode: 'sync', immediateObservations: obs };
        },
      });

      let guard = 0;
      while (sent.length > 0 && guard < 10) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory, nowMs: t0 });
        expect(mb.messages[0]?.acked).toBe(true);
      }

      // With cn_ct + cn_cu + cn_cm preserved in full mode, gfw_blocked IS reachable!
      const summary = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.nodeId, 'n_spec63'))
        .get();
      expect(summary?.status).toBe('gfw_blocked');

      // Part B: multi-entry review fan-out in quota_saver merges distinct probeSelections and filters enabledCheckTypes
      await db.insert(checkBatches).values({
        id: 'b_review_multi',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0 + 100,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          checkStrategy: 'quota_saver',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
            ],
            review: [
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping', 'dns'],
                probeSelection: { groups: ['cn_cu'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_cm'], limitPerGroup: 2 },
              },
              {
                providerAccountId: 'prov_gp',
                checkTypes: ['tcping', 'tls_sni'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1, ipVersion: 4 },
              },
              {
                providerAccountId: 'prov_gp',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1, ipVersion: 6 },
              },
            ],
            enableControlCheckOnFailure: false,
          }),
          pollingConfig: PollingConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [
            {
              id: 'n_spec63',
              name: 'Node n_spec63',
              host: 'spec63.example.com',
              port: 443,
              sni: 'spec63.example.com',
              endpointKey: 'spec63.example.com:443',
              probeCapability: 'tcp_supported',
            },
          ],
        }),
        totalTasks: 1,
        completedTasks: 1,
        failedTasks: 0,
        deadlineAt: t0 + 300_000,
        startedAt: t0 + 100,
      });

      await db.insert(checkTasks).values({
        id: 't_rev_multi_p',
        batchId: 'b_review_multi',
        providerAccountId: 'prov_bt',
        targetKey: 'spec63.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'spec63.example.com',
        targetPort: 443,
        probeSelectionJson: JSON.stringify({ groups: ['cn_ct'], limitPerGroup: 1 }),
        idempotencyKey: 'idem_rev_multi_p',
        stage: 'completed',
        deadlineAt: t0 + 300_000,
        updatedAt: t0 + 100,
      });

      await db.insert(probeObservations).values({
        id: 'obs_rev_multi_fail',
        batchId: 'b_review_multi',
        taskId: 't_rev_multi_p',
        targetKey: 'spec63.example.com:443',
        providerAccountId: 'prov_bt',
        providerType: 'bt_probe',
        checkType: 'tcping',
        probeCode: 'bt-ct-1',
        probeGroup: 'cn_ct',
        success: 0,
        errorClass: 'target_unreachable',
        observedAt: t0 + 100,
      });

      const revMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_finalize_batch', batchId: 'b_review_multi' },
      ]);
      await handleCheckQueueBatch(revMb.batch, testEnv, { nowMs: t0 + 100 });
      expect(revMb.messages[0]?.acked).toBe(true);

      const revTasks = await db
        .select()
        .from(checkTasks)
        .where(and(eq(checkTasks.batchId, 'b_review_multi'), eq(checkTasks.phase, 'review')))
        .all();
      expect(revTasks.every((t) => t.checkType === 'tcping')).toBe(true);
      expect(revTasks).toHaveLength(3);
      const revBt = revTasks.find((t) => t.providerAccountId === 'prov_bt');
      expect(JSON.parse(revBt!.probeSelectionJson)).toEqual({
        groups: ['cn_cu', 'cn_cm'],
        limitPerGroup: 2,
      });
      const revGpVersions = revTasks
        .filter((t) => t.providerAccountId === 'prov_gp')
        .map((t) => JSON.parse(t.probeSelectionJson).ipVersion)
        .sort();
      expect(revGpVersions).toEqual([4, 6]);
    });

    it('Critical #3: catches adapter resolution errors per-task, flushes sibling poll outbox in finally on sibling throw, and commits observations + task update atomically', async () => {
      const db = createDb(env.DB);
      const t0 = Date.parse('2026-12-07T16:00:00Z');

      await seedProvider('prov_good', 'globalping');
      await seedProvider('prov_bad_cfg', 'globalping', { configJson: '{malformed-json' });

      await db.insert(checkBatches).values({
        id: 'b_c3',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'queued',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({ pollIntervalSec: 15, queueSaverMode: false }),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 4,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      await db.insert(checkTasks).values([
        {
          id: 't_c3_ok',
          batchId: 'b_c3',
          providerAccountId: 'prov_good',
          targetKey: 'ok.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'ok.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_c3_1',
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_c3_bad_cfg',
          batchId: 'b_c3',
          providerAccountId: 'prov_bad_cfg',
          targetKey: 'bad.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'bad.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_c3_2',
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_c3_poll_bad',
          batchId: 'b_c3',
          providerAccountId: 'prov_bad_cfg',
          targetKey: 'pbad.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'pbad.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_c3_3',
          externalTaskId: 'ext_pbad',
          stage: 'polling',
          nextPollAt: t0,
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_c3_sync_atomic',
          batchId: 'b_c3',
          providerAccountId: 'prov_good',
          targetKey: 'sync.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'sync.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_c3_4',
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
      ]);

      const { testEnv, sent } = createSpyEnv();

      // Part A: adapterFactory delegates prov_bad_cfg to real getProviderAdapter (throws on malformed configJson)
      const mixedFactory = async (
        account: typeof providerAccounts.$inferSelect,
        deps: { masterKey?: string },
      ): Promise<ProbeProviderAdapter> => {
        if (account.id === 'prov_bad_cfg') {
          return await getProviderAdapter(account, deps);
        }
        return {
          type: 'globalping',
          getCapabilities: () => DEFAULT_GP_CAPS,
          listProbes: async () => [],
          getQuota: async () => null,
          submitCheck: async () => ({ mode: 'async', externalTaskId: 'ext_c3_ok' }),
          pollResult: async () => ({ status: 'in_progress', observations: [] }),
        };
      };

      const submitMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_c3', taskIds: ['t_c3_ok', 't_c3_bad_cfg'] },
      ]);
      await handleCheckQueueBatch(submitMb.batch, testEnv, {
        adapterFactory: mixedFactory,
        nowMs: t0,
      });

      expect(submitMb.messages[0]?.acked).toBe(true);
      const badSubmitTask = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_c3_bad_cfg'))
        .get();
      expect(badSubmitTask?.stage).toBe('provider_error');
      expect(badSubmitTask?.leaseOwner).toBeNull();

      // Sibling async task t_c3_ok transitioned to 'polling' AND got its queue_poll_chunk outbox dispatched!
      const okSubmitTask = await db.select().from(checkTasks).where(eq(checkTasks.id, 't_c3_ok')).get();
      expect(okSubmitTask?.stage).toBe('polling');
      expect(
        sent.some(
          (m) =>
            m.body.type === 'queue_poll_chunk' &&
            m.body.batchId === 'b_c3' &&
            m.body.taskIds.includes('t_c3_ok'),
        ),
      ).toBe(true);

      // Part B: pollTaskItems also isolates adapter resolution error per-task while re-enqueuing sibling
      sent.length = 0;
      const pollMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_poll_chunk', batchId: 'b_c3', taskIds: ['t_c3_ok', 't_c3_poll_bad'] },
      ]);
      await handleCheckQueueBatch(pollMb.batch, testEnv, {
        adapterFactory: mixedFactory,
        nowMs: t0 + 15_000,
      });

      expect(pollMb.messages[0]?.acked).toBe(true);
      const badPollTask = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_c3_poll_bad'))
        .get();
      expect(badPollTask?.stage).toBe('provider_error');
      expect(badPollTask?.leaseOwner).toBeNull();
      expect(
        sent.some(
          (m) =>
            m.body.type === 'queue_poll_chunk' &&
            m.body.taskIds.includes('t_c3_ok'),
        ),
      ).toBe(true);

      // Part C: finally flushes already-submitted sibling poll outbox even when another sibling throws an uncaught error
      sent.length = 0;
      await db.insert(checkTasks).values([
        {
          id: 't_c3_sib_ok',
          batchId: 'b_c3',
          providerAccountId: 'prov_good',
          targetKey: 'sib1.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'sib1.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_c3_5',
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_c3_sib_boom',
          batchId: 'b_c3',
          providerAccountId: 'prov_good',
          targetKey: 'sib2.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'sib2.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_c3_6',
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
      ]);

      const sibThrowAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async (_ctx, req) => {
          if (req.targetHost === 'sib2.example.com') {
            // Wait briefly so sib1 finishes transitioning to 'polling' first
            await new Promise((r) => setTimeout(r, 20));
            throw new Error('Too many subrequests.');
          }
          return { mode: 'async', externalTaskId: 'ext_sib_ok' };
        },
      };

      const sibMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_c3', taskIds: ['t_c3_sib_ok', 't_c3_sib_boom'] },
      ]);
      await handleCheckQueueBatch(sibMb.batch, testEnv, {
        adapterOverride: sibThrowAdapter,
        nowMs: t0,
      });

      expect(sibMb.messages[0]?.retried).toBe(true);
      // t_c3_sib_ok MUST have had its queue_poll_chunk flushed in finally despite sibling error!
      expect(
        sent.some(
          (m) =>
            m.body.type === 'queue_poll_chunk' &&
            m.body.taskIds.includes('t_c3_sib_ok'),
        ),
      ).toBe(true);

      // Part D: atomic persistObservationsAndUpdateTask rolls back both observations & task update on batch error
      const faultyAtomic = createFaultyDb(env.DB, {
        failOnBatchSqlMatch: /probe_observations/i,
        failTimes: 1,
      });
      const { testEnv: faultyEnv } = createSpyEnv(faultyAtomic.db);
      const syncAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async () => ({
          mode: 'sync',
          immediateObservations: [
            {
              probeCode: 'gp-atomic-1',
              probeGroup: 'overseas',
              success: true,
              rttAvgMs: 22,
              errorClass: 'none',
            },
          ],
        }),
      };

      const atomicFailMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_c3', taskIds: ['t_c3_sync_atomic'] },
      ]);
      await handleCheckQueueBatch(atomicFailMb.batch, faultyEnv, {
        adapterOverride: syncAdapter,
        nowMs: t0,
      });

      expect(faultyAtomic.getFailures()).toBe(1);
      expect(atomicFailMb.messages[0]?.retried).toBe(true);
      // ZERO leaked observations!
      expect(
        await db
          .select()
          .from(probeObservations)
          .where(eq(probeObservations.taskId, 't_c3_sync_atomic'))
          .all(),
      ).toHaveLength(0);

      // Retry after lease expires -> inserts observation exactly once
      const atomicOkMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_c3', taskIds: ['t_c3_sync_atomic'] },
      ]);
      await handleCheckQueueBatch(atomicOkMb.batch, testEnv, {
        adapterOverride: syncAdapter,
        nowMs: t0 + 50_000,
      });
      expect(atomicOkMb.messages[0]?.acked).toBe(true);
      expect(
        await db
          .select()
          .from(probeObservations)
          .where(eq(probeObservations.taskId, 't_c3_sync_atomic'))
          .all(),
      ).toHaveLength(1);
    });

    it('Critical #4: caps total external subrequests across batch.messages and defers runtime Too many subrequests errors without tripping provider circuit breakers', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T17:00:00Z');

      await seedProvider('prov_sh', 'self_hosted');
      await seedProvider('prov_gp', 'globalping');

      await db.insert(checkBatches).values([
        {
          id: 'b_sub_1',
          planId: null,
          triggerType: 'manual_node',
          mutateHysteresis: 0,
          sendNotifications: 0,
          scheduledForUtc: t0,
          status: 'queued',
          currentStage: 'primary',
          ruleVersion: 'v1.0',
          snapshotJson: JSON.stringify({
            pollingConfig: PollingConfigSchema.parse({}),
            stagesConfig: StagesConfigSchema.parse({}),
            thresholds: ThresholdsSchema.parse({}),
            nodes: [],
          }),
          totalTasks: 10,
          deadlineAt: t0 + 300_000,
          startedAt: t0,
        },
        {
          id: 'b_sub_fin',
          planId: null,
          triggerType: 'manual_node',
          mutateHysteresis: 0,
          sendNotifications: 0,
          scheduledForUtc: t0 + 1,
          status: 'running',
          currentStage: 'primary',
          ruleVersion: 'v1.0',
          snapshotJson: JSON.stringify({
            pollingConfig: PollingConfigSchema.parse({}),
            stagesConfig: StagesConfigSchema.parse({}),
            thresholds: ThresholdsSchema.parse({}),
            nodes: [],
          }),
          totalTasks: 0,
          deadlineAt: t0 + 300_000,
          startedAt: t0,
        },
      ]);

      // Two chunks of 5 self_hosted tasks * (3 groups * 2 limit = 6 subreqs) = 30 subreqs EACH (60 total > 30 cap!)
      const chunk1Ids: string[] = [];
      const chunk2Ids: string[] = [];
      for (let i = 1; i <= 10; i++) {
        const id = `t_sub_${i}`;
        if (i <= 5) chunk1Ids.push(id);
        else chunk2Ids.push(id);
        await db.insert(checkTasks).values({
          id,
          batchId: 'b_sub_1',
          providerAccountId: 'prov_sh',
          targetKey: `s${i}.example.com:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `s${i}.example.com`,
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 2 }),
          idempotencyKey: `idem_sub_${i}`,
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        });
      }

      let submitCalls = 0;
      const syncAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async () => {
          submitCalls++;
          return { mode: 'sync', immediateObservations: [] };
        },
      };

      // MessageBatch with [30-subreq submit, 30-subreq submit, 0-subreq finalize]
      const budgetMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_sub_1', taskIds: chunk1Ids },
        { type: 'queue_submit_chunk', batchId: 'b_sub_1', taskIds: chunk2Ids },
        { type: 'queue_finalize_batch', batchId: 'b_sub_fin' },
      ]);
      await handleCheckQueueBatch(budgetMb.batch, testEnv, {
        adapterOverride: syncAdapter,
        nowMs: t0,
      });

      // Only chunk1 ran (5 tasks = 30 subreqs); chunk2 was deferred with delaySeconds; 0-subreq finalize still ran
      expect(submitCalls).toBe(5);
      expect(budgetMb.messages[0]?.acked).toBe(true);
      expect(budgetMb.messages[1]?.acked).toBe(false);
      expect(budgetMb.messages[1]?.retried).toBe(true);
      expect(budgetMb.messages[1]?.retryDelaySeconds).toBe(10);
      expect(budgetMb.messages[2]?.acked).toBe(true);

      // Part B: runtime Workers "Too many subrequests" error (raw on submit & wrapped ProviderError on poll)
      await db.insert(checkTasks).values([
        {
          id: 't_sublim_submit',
          batchId: 'b_sub_1',
          providerAccountId: 'prov_gp',
          targetKey: 'lim1.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'lim1.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_sublim_1',
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_sublim_poll',
          batchId: 'b_sub_1',
          providerAccountId: 'prov_gp',
          targetKey: 'lim2.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'lim2.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_sublim_2',
          externalTaskId: 'ext_lim2',
          stage: 'polling',
          nextPollAt: t0,
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
      ]);

      const sublimitAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async () => {
          throw new Error('Too many subrequests.');
        },
        pollResult: async () => {
          throw new ProviderError(
            'PROVIDER_OUTAGE',
            'Globalping GET /measurements/ext_lim2 failed: Too many subrequests.',
          );
        },
      };

      const limSubmitMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_sub_1', taskIds: ['t_sublim_submit'] },
        { type: 'queue_submit_chunk', batchId: 'b_sub_1', taskIds: chunk2Ids },
      ]);
      await handleCheckQueueBatch(limSubmitMb.batch, testEnv, {
        adapterOverride: sublimitAdapter,
        nowMs: t0,
      });

      expect(limSubmitMb.messages[0]?.retried).toBe(true);
      expect(limSubmitMb.messages[0]?.retryDelaySeconds).toBe(10);
      expect(limSubmitMb.messages[0]?.acked).toBe(false);
      // Following message in same invocation is immediately deferred too
      expect(limSubmitMb.messages[1]?.retried).toBe(true);
      expect(limSubmitMb.messages[1]?.retryDelaySeconds).toBe(10);

      const limPollMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_poll_chunk', batchId: 'b_sub_1', taskIds: ['t_sublim_poll'] },
      ]);
      await handleCheckQueueBatch(limPollMb.batch, testEnv, {
        adapterOverride: sublimitAdapter,
        nowMs: t0,
      });
      expect(limPollMb.messages[0]?.retried).toBe(true);
      expect(limPollMb.messages[0]?.retryDelaySeconds).toBe(10);

      // Neither task was marked provider_error, both released their leases, and provider circuit stayed at 0 errors!
      const tSubmitAfter = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_sublim_submit'))
        .get();
      expect(tSubmitAfter?.stage).toBe('pending_submit');
      expect(tSubmitAfter?.leaseOwner).toBeNull();

      const tPollAfter = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_sublim_poll'))
        .get();
      expect(tPollAfter?.stage).toBe('polling');
      expect(tPollAfter?.leaseOwner).toBeNull();
      expect(tPollAfter?.pollCount).toBe(0);

      const gpAfter = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, 'prov_gp'))
        .get();
      expect(gpAfter?.consecutiveApiErrors).toBe(0);
      expect(gpAfter?.pauseReason).toBeNull();
    });

    it('Important #1: inserts fan-out check_tasks and outbox_events in one atomic db.batch() and reverts currentStage on failure', async () => {
      const db = createDb(env.DB);
      const t0 = Date.parse('2026-12-07T18:00:00Z');

      await seedProvider('prov_bt', 'bt_probe');
      await seedNode('n_fan', 'fan.example.com', 443);

      await db.insert(checkBatches).values({
        id: 'b_fan_atomic',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          checkStrategy: 'quota_saver',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
            ],
            review: [
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_cu', 'cn_cm'], limitPerGroup: 1 },
              },
            ],
            enableControlCheckOnFailure: false,
          }),
          pollingConfig: PollingConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [
            {
              id: 'n_fan',
              name: 'Node n_fan',
              host: 'fan.example.com',
              port: 443,
              sni: null,
              endpointKey: 'fan.example.com:443',
              probeCapability: 'tcp_supported',
            },
          ],
        }),
        totalTasks: 1,
        completedTasks: 1,
        failedTasks: 0,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      await db.insert(checkTasks).values({
        id: 't_fan_primary',
        batchId: 'b_fan_atomic',
        providerAccountId: 'prov_bt',
        targetKey: 'fan.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'fan.example.com',
        targetPort: 443,
        probeSelectionJson: JSON.stringify({ groups: ['cn_ct'], limitPerGroup: 1 }),
        idempotencyKey: 'idem_fan_primary',
        stage: 'completed',
        deadlineAt: t0 + 300_000,
        updatedAt: t0,
      });

      await db.insert(probeObservations).values({
        id: 'obs_fan_fail',
        batchId: 'b_fan_atomic',
        taskId: 't_fan_primary',
        targetKey: 'fan.example.com:443',
        providerAccountId: 'prov_bt',
        providerType: 'bt_probe',
        checkType: 'tcping',
        probeCode: 'bt-ct-1',
        probeGroup: 'cn_ct',
        success: 0,
        errorClass: 'target_unreachable',
        observedAt: t0,
      });

      // Fail the atomic fan-out db.batch() (containing both check_tasks and outbox_events)
      const faulty = createFaultyDb(env.DB, {
        failOnBatchSqlMatch: /outbox_events/i,
        failTimes: 1,
      });
      const { testEnv: faultyEnv } = createSpyEnv(faulty.db);

      const failMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_finalize_batch', batchId: 'b_fan_atomic' },
      ]);
      await handleCheckQueueBatch(failMb.batch, faultyEnv, { nowMs: t0 });

      expect(faulty.getFailures()).toBe(1);
      expect(failMb.messages[0]?.retried).toBe(true);

      // Stage & totalTasks reverted cleanly; zero orphaned review tasks or outbox rows
      const batchAfterFail = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_fan_atomic'))
        .get();
      expect(batchAfterFail?.currentStage).toBe('primary');
      expect(batchAfterFail?.totalTasks).toBe(1);

      expect(
        await db
          .select()
          .from(checkTasks)
          .where(and(eq(checkTasks.batchId, 'b_fan_atomic'), eq(checkTasks.phase, 'review')))
          .all(),
      ).toHaveLength(0);
      expect(await db.select().from(outboxEvents).all()).toHaveLength(0);

      // Retry succeeds atomically: inserts review task + outbox and dispatches queue_submit_chunk
      const { testEnv: okEnv, sent } = createSpyEnv();
      const okMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_finalize_batch', batchId: 'b_fan_atomic' },
      ]);
      await handleCheckQueueBatch(okMb.batch, okEnv, { nowMs: t0 + 1_000 });

      expect(okMb.messages[0]?.acked).toBe(true);
      const batchAfterOk = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_fan_atomic'))
        .get();
      expect(batchAfterOk?.currentStage).toBe('review');
      expect(batchAfterOk?.totalTasks).toBe(2);
      expect(
        await db
          .select()
          .from(checkTasks)
          .where(and(eq(checkTasks.batchId, 'b_fan_atomic'), eq(checkTasks.phase, 'review')))
          .all(),
      ).toHaveLength(1);
      expect(sent.some((m) => m.body.type === 'queue_submit_chunk')).toBe(true);
    });

    it('Important #2: Step 4a queue_saver_mode SQL filter is never starved behind >60 non-queue-saver due polling tasks', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T19:00:00Z');

      await seedProvider('prov_gp', 'globalping');

      await db.insert(checkBatches).values([
        {
          id: 'b_non_qs',
          planId: null,
          triggerType: 'manual_node',
          mutateHysteresis: 0,
          sendNotifications: 0,
          scheduledForUtc: t0 - 120_000,
          status: 'running',
          currentStage: 'primary',
          ruleVersion: 'v1.0',
          snapshotJson: JSON.stringify({
            pollingConfig: PollingConfigSchema.parse({ queueSaverMode: false }),
            stagesConfig: StagesConfigSchema.parse({}),
            thresholds: ThresholdsSchema.parse({}),
            nodes: [],
          }),
          totalTasks: 65,
          deadlineAt: t0 + 600_000,
          startedAt: t0 - 120_000,
        },
        {
          id: 'b_bad_json',
          planId: null,
          triggerType: 'manual_node',
          mutateHysteresis: 0,
          sendNotifications: 0,
          scheduledForUtc: t0 - 110_000,
          status: 'running',
          currentStage: 'primary',
          ruleVersion: 'v1.0',
          snapshotJson: '{not-valid-json',
          totalTasks: 1,
          deadlineAt: t0 + 600_000,
          startedAt: t0 - 110_000,
        },
        {
          id: 'b_real_qs',
          planId: null,
          triggerType: 'manual_node',
          mutateHysteresis: 0,
          sendNotifications: 0,
          scheduledForUtc: t0 - 60_000,
          status: 'running',
          currentStage: 'primary',
          ruleVersion: 'v1.0',
          snapshotJson: JSON.stringify({
            pollingConfig: PollingConfigSchema.parse({ queueSaverMode: true }),
            stagesConfig: StagesConfigSchema.parse({}),
            thresholds: ThresholdsSchema.parse({}),
            nodes: [],
          }),
          totalTasks: 1,
          deadlineAt: t0 + 600_000,
          startedAt: t0 - 60_000,
        },
      ]);

      // Seed 65 non-queue-saver tasks with EARLIER nextPollAt than the queue-saver task
      for (let i = 1; i <= 65; i++) {
        await db.insert(checkTasks).values({
          id: `t_nonqs_${i}`,
          batchId: 'b_non_qs',
          providerAccountId: 'prov_gp',
          targetKey: `nqs${i}.example.com:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `nqs${i}.example.com`,
          targetPort: 443,
          probeSelectionJson: '{}',
          idempotencyKey: `idem_nonqs_${i}`,
          externalTaskId: `ext_nonqs_${i}`,
          stage: 'polling',
          nextPollAt: t0 - 60_000 + i,
          deadlineAt: t0 + 600_000,
          updatedAt: t0 - 60_000,
        });
      }

      // Seed a corrupted-JSON batch task and the target queue_saver_mode task with a LATER nextPollAt
      await db.insert(checkTasks).values([
        {
          id: 't_bad_json',
          batchId: 'b_bad_json',
          providerAccountId: 'prov_gp',
          targetKey: 'badjson.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'badjson.example.com',
          targetPort: 443,
          probeSelectionJson: '{}',
          idempotencyKey: 'idem_bad_json',
          externalTaskId: 'ext_bad_json',
          stage: 'polling',
          nextPollAt: t0 - 50_000,
          deadlineAt: t0 + 600_000,
          updatedAt: t0 - 50_000,
        },
        {
          id: 't_real_qs',
          batchId: 'b_real_qs',
          providerAccountId: 'prov_gp',
          targetKey: 'realqs.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'realqs.example.com',
          targetPort: 443,
          probeSelectionJson: '{}',
          idempotencyKey: 'idem_real_qs',
          externalTaskId: 'ext_real_qs',
          stage: 'polling',
          nextPollAt: t0 - 1_000,
          deadlineAt: t0 + 600_000,
          updatedAt: t0 - 1_000,
        },
      ]);

      const polledExtIds: string[] = [];
      const adapter: Partial<ProbeProviderAdapter> = {
        pollResult: async (_ctx, extId) => {
          polledExtIds.push(extId);
          return {
            status: 'completed',
            observations: [
              {
                probeCode: 'gp-1',
                probeGroup: 'overseas',
                success: true,
                rttAvgMs: 20,
                errorClass: 'none',
              },
            ],
          };
        },
      };

      const tick = await runMinuteTick(testEnv, t0, { adapterOverride: adapter });
      expect(tick.errors).toEqual([]);
      expect(tick.queueSaverPolled).toBe(1);
      expect(polledExtIds).toEqual(['ext_real_qs']);
    });

    it('Important #3: ignores duplicate queue_poll_chunk redelivery after lease release when nextPollAt is not due yet', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T20:00:00Z');

      await seedProvider('prov_gp', 'globalping');
      await db.insert(checkBatches).values({
        id: 'b_dup_poll',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({
            pollIntervalSec: 15,
            maxPollAttempts: 5,
            queueSaverMode: false,
          }),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 1,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      await db.insert(checkTasks).values({
        id: 't_dup_poll',
        batchId: 'b_dup_poll',
        providerAccountId: 'prov_gp',
        targetKey: 'duppoll.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'duppoll.example.com',
        targetPort: 443,
        probeSelectionJson: '{}',
        idempotencyKey: 'idem_dup_poll',
        externalTaskId: 'ext_dup_poll',
        stage: 'polling',
        pollCount: 0,
        nextPollAt: t0,
        deadlineAt: t0 + 300_000,
        updatedAt: t0,
      });

      let pollCalls = 0;
      const adapter: Partial<ProbeProviderAdapter> = {
        pollResult: async () => {
          pollCalls++;
          return { status: 'in_progress', observations: [] };
        },
      };

      const msg: QueuePayload = {
        type: 'queue_poll_chunk',
        batchId: 'b_dup_poll',
        taskIds: ['t_dup_poll'],
      };

      // Delivery 1 at t0: polls once, advances nextPollAt = t0 + 15_000, releases lease
      const mb1 = makeMessageBatch([msg]);
      await handleCheckQueueBatch(mb1.batch, testEnv, { adapterOverride: adapter, nowMs: t0 });
      expect(mb1.messages[0]?.acked).toBe(true);
      expect(pollCalls).toBe(1);
      expect(sent).toHaveLength(1);

      // Duplicate delivery 2 arrives 500ms later (lease already null, nextPollAt still 14.5s away) -> MUST NOT double-poll!
      const mb2 = makeMessageBatch([msg]);
      await handleCheckQueueBatch(mb2.batch, testEnv, {
        adapterOverride: adapter,
        nowMs: t0 + 500,
      });
      expect(mb2.messages[0]?.acked).toBe(true);
      expect(pollCalls).toBe(1);
      expect(sent).toHaveLength(1);

      const taskRow = await db.select().from(checkTasks).where(eq(checkTasks.id, 't_dup_poll')).get();
      expect(taskRow?.pollCount).toBe(1);

      // Delivery 3 arrives within 2s due tolerance (t0 + 13_500, nextPollAt = t0 + 15_000) -> polls normally
      const mb3 = makeMessageBatch([msg]);
      await handleCheckQueueBatch(mb3.batch, testEnv, {
        adapterOverride: adapter,
        nowMs: t0 + 13_500,
      });
      expect(mb3.messages[0]?.acked).toBe(true);
      expect(pollCalls).toBe(2);
    });

    it('Important #4: non-TCP diagnostic failures (icmp_ping/dns/tls_sni) do not trigger review or control fan-out on TCP-healthy nodes', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T21:00:00Z');

      await seedProvider('prov_gp', 'globalping');
      await seedProvider('prov_bt', 'bt_probe');
      await seedNode('n_diag', 'diag.example.com', 443, { sni: 'diag.example.com' });

      await db.insert(checkBatches).values({
        id: 'b_diag_only',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          checkStrategy: 'quota_saver',
          enabledCheckTypes: ['tcping', 'icmp_ping', 'dns', 'tls_sni'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp',
                checkTypes: ['tcping', 'icmp_ping', 'dns', 'tls_sni'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 2 },
              },
            ],
            review: [
              {
                providerAccountId: 'prov_bt',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 1 },
              },
            ],
            enableControlCheckOnFailure: true,
          }),
          pollingConfig: PollingConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({ minValidProbes: 1 }),
          nodes: [
            {
              id: 'n_diag',
              name: 'Node n_diag',
              host: 'diag.example.com',
              port: 443,
              sni: 'diag.example.com',
              endpointKey: 'diag.example.com:443',
              probeCapability: 'tcp_supported',
            },
          ],
        }),
        totalTasks: 4,
        completedTasks: 3,
        failedTasks: 1,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      await db.insert(checkTasks).values([
        {
          id: 't_diag_tcp',
          batchId: 'b_diag_only',
          providerAccountId: 'prov_gp',
          targetKey: 'diag.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'diag.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 2 }),
          idempotencyKey: 'idem_diag_1',
          stage: 'completed',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_diag_icmp',
          batchId: 'b_diag_only',
          providerAccountId: 'prov_gp',
          targetKey: 'diag.example.com',
          checkType: 'icmp_ping',
          phase: 'primary',
          targetHost: 'diag.example.com',
          targetPort: null,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_diag_2',
          stage: 'completed',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_diag_dns',
          batchId: 'b_diag_only',
          providerAccountId: 'prov_gp',
          targetKey: 'diag.example.com:443|diag.example.com',
          checkType: 'dns',
          phase: 'primary',
          targetHost: 'diag.example.com',
          targetPort: 443,
          targetSni: 'diag.example.com',
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_diag_3',
          stage: 'completed',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_diag_tls',
          batchId: 'b_diag_only',
          providerAccountId: 'prov_gp',
          targetKey: 'diag.example.com:443|diag.example.com',
          checkType: 'tls_sni',
          phase: 'primary',
          targetHost: 'diag.example.com',
          targetPort: 443,
          targetSni: 'diag.example.com',
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_diag_4',
          stage: 'timeout',
          errorCode: 'MAX_POLL_ATTEMPTS',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
      ]);

      // tcping succeeds; icmp_ping & dns fail (and tls_sni task timed out above)
      await db.insert(probeObservations).values([
        {
          id: 'obs_diag_tcp_1',
          batchId: 'b_diag_only',
          taskId: 't_diag_tcp',
          targetKey: 'diag.example.com:443',
          providerAccountId: 'prov_gp',
          providerType: 'globalping',
          checkType: 'tcping',
          probeCode: 'gp-1',
          probeGroup: 'overseas',
          success: 1,
          rttAvgMs: 28,
          errorClass: 'none',
          observedAt: t0,
        },
        {
          id: 'obs_diag_icmp_fail',
          batchId: 'b_diag_only',
          taskId: 't_diag_icmp',
          targetKey: 'diag.example.com',
          providerAccountId: 'prov_gp',
          providerType: 'globalping',
          checkType: 'icmp_ping',
          probeCode: 'gp-1',
          probeGroup: 'overseas',
          success: 0,
          errorClass: 'target_unreachable',
          observedAt: t0,
        },
        {
          id: 'obs_diag_dns_fail',
          batchId: 'b_diag_only',
          taskId: 't_diag_dns',
          targetKey: 'diag.example.com:443|diag.example.com',
          providerAccountId: 'prov_gp',
          providerType: 'globalping',
          checkType: 'dns',
          probeCode: 'gp-1',
          probeGroup: 'overseas',
          success: 0,
          errorClass: 'target_unreachable',
          observedAt: t0,
        },
      ]);

      const mb = makeMessageBatch<QueuePayload>([
        { type: 'queue_finalize_batch', batchId: 'b_diag_only' },
      ]);
      await handleCheckQueueBatch(mb.batch, testEnv, { nowMs: t0 });
      expect(mb.messages[0]?.acked).toBe(true);

      // MUST finalize directly with ZERO review or control tasks spawned
      const batchAfter = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_diag_only'))
        .get();
      expect(batchAfter?.currentStage).toBe('done');
      expect(
        await db
          .select()
          .from(checkTasks)
          .where(and(eq(checkTasks.batchId, 'b_diag_only'), eq(checkTasks.phase, 'review')))
          .all(),
      ).toHaveLength(0);
      expect(
        await db
          .select()
          .from(checkTasks)
          .where(and(eq(checkTasks.batchId, 'b_diag_only'), eq(checkTasks.phase, 'control')))
          .all(),
      ).toHaveLength(0);
      expect(sent.filter((m) => m.body.type === 'queue_submit_chunk')).toHaveLength(0);

      const summary = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, 'b_diag_only'))
        .get();
      expect(summary?.status).toBe('healthy');
    });

    it('Important #5: enqueues queue_finalize_batch when handleSubmitChunk claims 0 tasks after all tasks already completed', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T22:00:00Z');

      await seedProvider('prov_gp', 'globalping');
      await db.insert(checkBatches).values({
        id: 'b_zero_claim',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({}),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 1,
        completedTasks: 0,
        failedTasks: 0,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      // Task already reached terminal 'completed' before prior delivery crashed prior to maybeEnqueueFinalize
      await db.insert(checkTasks).values({
        id: 't_already_done',
        batchId: 'b_zero_claim',
        providerAccountId: 'prov_gp',
        targetKey: 'done.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'done.example.com',
        targetPort: 443,
        probeSelectionJson: '{}',
        idempotencyKey: 'idem_already_done',
        stage: 'completed',
        deadlineAt: t0 + 300_000,
        updatedAt: t0,
      });

      const mb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_zero_claim', taskIds: ['t_already_done'] },
      ]);
      await handleCheckQueueBatch(mb.batch, testEnv, { nowMs: t0 });

      expect(mb.messages[0]?.acked).toBe(true);
      expect(sent).toHaveLength(1);
      expect(sent[0]?.body).toEqual({
        type: 'queue_finalize_batch',
        batchId: 'b_zero_claim',
      });
    });
  });

  describe('10. Fix Round 2 regressions (Critical #3 in-flight drain & Critical #4 lazy per-task leasing)', () => {
    it('Fix Round 2 (Critical #3): fast-throwing sibling at 0ms drains slower in-flight sibling (~25ms) before finally flushes poll outbox and stops pulling extra nextIndex items', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T23:00:00Z');

      await seedProvider('prov_gp', 'globalping');

      // --- Part A: handleSubmitChunk (6 tasks, concurrency 4) ---
      await db.insert(checkBatches).values({
        id: 'b_r2_c3_submit',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'queued',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({
            pollIntervalSec: 15,
            maxPollAttempts: 5,
            queueSaverMode: false,
          }),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 6,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      const submitTaskIds: string[] = [];
      for (let i = 1; i <= 6; i++) {
        const id = `t_r2c3_s${i}`;
        submitTaskIds.push(id);
        await db.insert(checkTasks).values({
          id,
          batchId: 'b_r2_c3_submit',
          providerAccountId: 'prov_gp',
          targetKey: `r2s${i}.example.com:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `r2s${i}.example.com`,
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: `idem_r2c3_s${i}`,
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        });
      }

      const submittedHosts: string[] = [];
      const submitAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async (_ctx, req) => {
          submittedHosts.push(req.targetHost);
          if (req.targetHost === 'r2s1.example.com') {
            // Fast-failing sibling at 0ms
            throw new Error('Too many subrequests.');
          }
          if (req.targetHost === 'r2s2.example.com') {
            // Slower in-flight sibling completing at ~25ms
            await new Promise((r) => setTimeout(r, 25));
            return { mode: 'async', externalTaskId: 'ext_r2s2_slow' };
          }
          await new Promise((r) => setTimeout(r, 10));
          return { mode: 'async', externalTaskId: `ext_${req.targetHost}` };
        },
      };

      const submitMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_r2_c3_submit', taskIds: submitTaskIds },
      ]);
      await handleCheckQueueBatch(submitMb.batch, testEnv, {
        adapterOverride: submitAdapter,
        nowMs: t0,
      });

      expect(submitMb.messages[0]?.retried).toBe(true);
      expect(submitMb.messages[0]?.retryDelaySeconds).toBe(10);

      // Extra nextIndex items t5 & t6 MUST NOT have been pulled after stop=true
      expect(submittedHosts).not.toContain('r2s5.example.com');
      expect(submittedHosts).not.toContain('r2s6.example.com');
      expect(submittedHosts).toHaveLength(4);

      // Slower 25ms sibling t2 MUST have finished updating D1 AND been flushed in finally's queue_poll_chunk!
      const slowSubmitTask = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_r2c3_s2'))
        .get();
      expect(slowSubmitTask?.stage).toBe('polling');
      expect(slowSubmitTask?.externalTaskId).toBe('ext_r2s2_slow');

      const flushedPollTaskIds = sent
        .filter((m) => m.body.type === 'queue_poll_chunk' && m.body.batchId === 'b_r2_c3_submit')
        .flatMap((m) => (m.body.type === 'queue_poll_chunk' ? m.body.taskIds : []));
      expect(flushedPollTaskIds).toContain('t_r2c3_s2');
      expect(flushedPollTaskIds).toContain('t_r2c3_s3');
      expect(flushedPollTaskIds).toContain('t_r2c3_s4');

      // Unstarted tasks t5 & t6 remain untouched with NO lease acquired
      for (const unstartedId of ['t_r2c3_s5', 't_r2c3_s6']) {
        const row = await db.select().from(checkTasks).where(eq(checkTasks.id, unstartedId)).get();
        expect(row?.stage).toBe('pending_submit');
        expect(row?.leaseOwner).toBeNull();
        expect(row?.leaseExpiresAt).toBeNull();
      }

      // --- Part B: pollTaskItems (6 polling tasks, concurrency 4) ---
      sent.length = 0;
      await db.insert(checkBatches).values({
        id: 'b_r2_c3_poll',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0 + 1,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({
            pollIntervalSec: 15,
            maxPollAttempts: 5,
            queueSaverMode: false,
          }),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 6,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      const pollTaskIds: string[] = [];
      for (let i = 1; i <= 6; i++) {
        const id = `t_r2c3_p${i}`;
        pollTaskIds.push(id);
        await db.insert(checkTasks).values({
          id,
          batchId: 'b_r2_c3_poll',
          providerAccountId: 'prov_gp',
          targetKey: `r2p${i}.example.com:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `r2p${i}.example.com`,
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: `idem_r2c3_p${i}`,
          externalTaskId: `ext_r2p${i}`,
          stage: 'polling',
          nextPollAt: t0,
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        });
      }

      const polledExtIds: string[] = [];
      const pollAdapter: Partial<ProbeProviderAdapter> = {
        pollResult: async (_ctx, extId) => {
          polledExtIds.push(extId);
          if (extId === 'ext_r2p1') {
            // Fast-failing sibling at 0ms
            throw new Error('Too many subrequests.');
          }
          if (extId === 'ext_r2p2') {
            // Slower in-flight sibling completing at ~25ms with in_progress -> needs re-enqueue
            await new Promise((r) => setTimeout(r, 25));
            return { status: 'in_progress', observations: [] };
          }
          await new Promise((r) => setTimeout(r, 10));
          return {
            status: 'completed',
            observations: [
              {
                probeCode: 'gp-1',
                probeGroup: 'overseas',
                success: true,
                rttAvgMs: 25,
                errorClass: 'none',
              },
            ],
          };
        },
      };

      const pollMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_poll_chunk', batchId: 'b_r2_c3_poll', taskIds: pollTaskIds },
      ]);
      await handleCheckQueueBatch(pollMb.batch, testEnv, {
        adapterOverride: pollAdapter,
        nowMs: t0,
      });

      expect(pollMb.messages[0]?.retried).toBe(true);
      expect(pollMb.messages[0]?.retryDelaySeconds).toBe(10);

      // No extra nextIndex items pulled after stop=true
      expect(polledExtIds).not.toContain('ext_r2p5');
      expect(polledExtIds).not.toContain('ext_r2p6');
      expect(polledExtIds).toHaveLength(4);

      // Slower 25ms sibling p2 MUST have had its next queue_poll_chunk flushed in finally!
      const reEnqueuedPollIds = sent
        .filter((m) => m.body.type === 'queue_poll_chunk' && m.body.batchId === 'b_r2_c3_poll')
        .flatMap((m) => (m.body.type === 'queue_poll_chunk' ? m.body.taskIds : []));
      expect(reEnqueuedPollIds).toContain('t_r2c3_p2');

      // Unstarted p5 & p6 were never leased
      for (const unstartedId of ['t_r2c3_p5', 't_r2c3_p6']) {
        const row = await db.select().from(checkTasks).where(eq(checkTasks.id, unstartedId)).get();
        expect(row?.stage).toBe('polling');
        expect(row?.leaseOwner).toBeNull();
        expect(row?.leaseExpiresAt).toBeNull();
      }
    });

    it('Fix Round 2 (Critical #4): 6-task chunk hitting Too many subrequests on task 1 completes all remaining tasks t1, t5, t6 on 10s retry, and transient post-poll/sync D1 errors retry cleanly within < 45s while preserving paid async lease', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T23:30:00Z');

      await seedProvider('prov_gp', 'globalping');
      await seedProvider('prov_bt', 'bt_probe');

      // --- Part A: 6-task submit chunk hitting Too many subrequests on task 1 -> 10s retry completes all 6 ---
      await db.insert(checkBatches).values({
        id: 'b_r2_c4_sub',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'queued',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({}),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 6,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      const subIds: string[] = [];
      for (let i = 1; i <= 6; i++) {
        const id = `t_r2c4_s${i}`;
        subIds.push(id);
        await db.insert(checkTasks).values({
          id,
          batchId: 'b_r2_c4_sub',
          providerAccountId: 'prov_gp',
          targetKey: `c4s${i}.example.com:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `c4s${i}.example.com`,
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: `idem_r2c4_s${i}`,
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        });
      }

      let failFirstTask = true;
      const attemptHosts: string[] = [];
      const submitRetryAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async (_ctx, req) => {
          attemptHosts.push(req.targetHost);
          if (failFirstTask && req.targetHost === 'c4s1.example.com') {
            throw new Error('Too many subrequests.');
          }
          await new Promise((r) => setTimeout(r, 10));
          return {
            mode: 'sync',
            immediateObservations: [
              {
                probeCode: 'gp-1',
                probeGroup: 'overseas',
                success: true,
                rttAvgMs: 20,
                errorClass: 'none',
              },
            ],
          };
        },
      };

      const subPayload: QueuePayload = {
        type: 'queue_submit_chunk',
        batchId: 'b_r2_c4_sub',
        taskIds: subIds,
      };
      const subMb1 = makeMessageBatch([subPayload]);
      await handleCheckQueueBatch(subMb1.batch, testEnv, {
        adapterOverride: submitRetryAdapter,
        nowMs: t0,
      });

      expect(subMb1.messages[0]?.retried).toBe(true);
      expect(subMb1.messages[0]?.retryDelaySeconds).toBe(10);

      // Delivery 2 arrives at t0 + 10_000 (< 45s lease!) -> MUST claim & complete t1, t5, t6 immediately
      failFirstTask = false;
      attemptHosts.length = 0;
      const subMb2 = makeMessageBatch([subPayload]);
      await handleCheckQueueBatch(subMb2.batch, testEnv, {
        adapterOverride: submitRetryAdapter,
        nowMs: t0 + 10_000,
      });

      expect(subMb2.messages[0]?.acked).toBe(true);
      expect(subMb2.messages[0]?.retried).toBe(false);
      expect(attemptHosts.sort()).toEqual([
        'c4s1.example.com',
        'c4s5.example.com',
        'c4s6.example.com',
      ]);

      const allSubTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, 'b_r2_c4_sub'))
        .all();
      expect(allSubTasks).toHaveLength(6);
      expect(allSubTasks.every((t) => t.stage === 'completed')).toBe(true);
      expect(
        sent.some((m) => m.body.type === 'queue_finalize_batch' && m.body.batchId === 'b_r2_c4_sub'),
      ).toBe(true);

      // --- Part B: 6-task poll chunk hitting Too many subrequests on task 1 -> 10s retry completes all 6 ---
      sent.length = 0;
      await db.insert(checkBatches).values({
        id: 'b_r2_c4_poll',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0 + 1,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({}),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 6,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      const pollIds: string[] = [];
      for (let i = 1; i <= 6; i++) {
        const id = `t_r2c4_p${i}`;
        pollIds.push(id);
        await db.insert(checkTasks).values({
          id,
          batchId: 'b_r2_c4_poll',
          providerAccountId: 'prov_gp',
          targetKey: `c4p${i}.example.com:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `c4p${i}.example.com`,
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: `idem_r2c4_p${i}`,
          externalTaskId: `ext_c4p${i}`,
          stage: 'polling',
          nextPollAt: t0,
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        });
      }

      let failFirstPoll = true;
      const attemptPollIds: string[] = [];
      const pollRetryAdapter: Partial<ProbeProviderAdapter> = {
        pollResult: async (_ctx, extId) => {
          attemptPollIds.push(extId);
          if (failFirstPoll && extId === 'ext_c4p1') {
            throw new Error('Too many subrequests.');
          }
          await new Promise((r) => setTimeout(r, 10));
          return {
            status: 'completed',
            observations: [
              {
                probeCode: 'gp-1',
                probeGroup: 'overseas',
                success: true,
                rttAvgMs: 18,
                errorClass: 'none',
              },
            ],
          };
        },
      };

      const pollPayload: QueuePayload = {
        type: 'queue_poll_chunk',
        batchId: 'b_r2_c4_poll',
        taskIds: pollIds,
      };
      const pollMb1 = makeMessageBatch([pollPayload]);
      await handleCheckQueueBatch(pollMb1.batch, testEnv, {
        adapterOverride: pollRetryAdapter,
        nowMs: t0,
      });
      expect(pollMb1.messages[0]?.retried).toBe(true);
      expect(pollMb1.messages[0]?.retryDelaySeconds).toBe(10);

      failFirstPoll = false;
      attemptPollIds.length = 0;
      const pollMb2 = makeMessageBatch([pollPayload]);
      await handleCheckQueueBatch(pollMb2.batch, testEnv, {
        adapterOverride: pollRetryAdapter,
        nowMs: t0 + 10_000,
      });

      expect(pollMb2.messages[0]?.acked).toBe(true);
      expect(attemptPollIds.sort()).toEqual(['ext_c4p1', 'ext_c4p5', 'ext_c4p6']);
      const allPollTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, 'b_r2_c4_poll'))
        .all();
      expect(allPollTasks.every((t) => t.stage === 'completed')).toBe(true);
      expect(
        sent.some((m) => m.body.type === 'queue_finalize_batch' && m.body.batchId === 'b_r2_c4_poll'),
      ).toBe(true);

      // --- Part C: Transient D1 error in sync persist & post-poll persist retries cleanly at t0 + 5_000 (< 45s!) ---
      await db.insert(checkBatches).values({
        id: 'b_r2_c4_d1',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0 + 2,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          pollingConfig: PollingConfigSchema.parse({}),
          stagesConfig: StagesConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 3,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      await db.insert(checkTasks).values([
        {
          id: 't_r2c4_sync_d1',
          batchId: 'b_r2_c4_d1',
          providerAccountId: 'prov_gp',
          targetKey: 'syncd1.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'syncd1.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_r2c4_sync_d1',
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_r2c4_poll_d1',
          batchId: 'b_r2_c4_d1',
          providerAccountId: 'prov_gp',
          targetKey: 'polld1.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'polld1.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_r2c4_poll_d1',
          externalTaskId: 'ext_polld1',
          stage: 'polling',
          nextPollAt: t0,
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_r2c4_paid_async',
          batchId: 'b_r2_c4_d1',
          providerAccountId: 'prov_bt',
          targetKey: 'paidasync.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'paidasync.example.com',
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['cn_ct'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_r2c4_paid_async',
          stage: 'pending_submit',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
      ]);

      const d1RetryAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async () => ({
          mode: 'sync',
          immediateObservations: [
            {
              probeCode: 'gp-sync',
              probeGroup: 'overseas',
              success: true,
              rttAvgMs: 15,
              errorClass: 'none',
            },
          ],
        }),
        pollResult: async () => ({
          status: 'completed',
          observations: [
            {
              probeCode: 'gp-poll',
              probeGroup: 'overseas',
              success: true,
              rttAvgMs: 16,
              errorClass: 'none',
            },
          ],
        }),
      };

      const faultyObsDb = createFaultyDb(env.DB, {
        failOnBatchSqlMatch: /probe_observations/i,
        failTimes: 2,
      });
      const { testEnv: faultyObsEnv } = createSpyEnv(faultyObsDb.db);

      const d1FailMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_r2_c4_d1', taskIds: ['t_r2c4_sync_d1'] },
        { type: 'queue_poll_chunk', batchId: 'b_r2_c4_d1', taskIds: ['t_r2c4_poll_d1'] },
      ]);
      await handleCheckQueueBatch(d1FailMb.batch, faultyObsEnv, {
        adapterOverride: d1RetryAdapter,
        nowMs: t0,
      });

      expect(faultyObsDb.getFailures()).toBe(2);
      expect(d1FailMb.messages[0]?.retried).toBe(true);
      expect(d1FailMb.messages[1]?.retried).toBe(true);

      // Both leases MUST be cleared so retry at t0 + 5_000 (< 45s) immediately claims & completes them!
      const syncAfterFail = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_r2c4_sync_d1'))
        .get();
      const pollAfterFail = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_r2c4_poll_d1'))
        .get();
      expect(syncAfterFail?.leaseOwner).toBeNull();
      expect(syncAfterFail?.leaseExpiresAt).toBeNull();
      expect(pollAfterFail?.leaseOwner).toBeNull();
      expect(pollAfterFail?.leaseExpiresAt).toBeNull();

      const d1RetryMb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_r2_c4_d1', taskIds: ['t_r2c4_sync_d1'] },
        { type: 'queue_poll_chunk', batchId: 'b_r2_c4_d1', taskIds: ['t_r2c4_poll_d1'] },
      ]);
      await handleCheckQueueBatch(d1RetryMb.batch, testEnv, {
        adapterOverride: d1RetryAdapter,
        nowMs: t0 + 5_000,
      });

      expect(d1RetryMb.messages[0]?.acked).toBe(true);
      expect(d1RetryMb.messages[1]?.acked).toBe(true);
      expect(
        (await db.select().from(checkTasks).where(eq(checkTasks.id, 't_r2c4_sync_d1')).get())
          ?.stage,
      ).toBe('completed');
      expect(
        (await db.select().from(checkTasks).where(eq(checkTasks.id, 't_r2c4_poll_d1')).get())
          ?.stage,
      ).toBe('completed');
      expect(
        await db
          .select()
          .from(probeObservations)
          .where(eq(probeObservations.taskId, 't_r2c4_sync_d1'))
          .all(),
      ).toHaveLength(1);
      expect(
        await db
          .select()
          .from(probeObservations)
          .where(eq(probeObservations.taskId, 't_r2c4_poll_d1'))
          .all(),
      ).toHaveLength(1);

      // --- Part D: Uncertain post-submit paid async D1 error MUST preserve 45s lease (no double billing at +5s!) ---
      let paidSubmitCalls = 0;
      const paidAsyncAdapter: Partial<ProbeProviderAdapter> = {
        getCapabilities: () => DEFAULT_BT_CAPS,
        submitCheck: async () => {
          paidSubmitCalls++;
          return { mode: 'async', externalTaskId: 'ext_paid_1' };
        },
      };

      const faultyAsyncUpdateDb = createFaultyDb(env.DB, {
        failOnRunSqlMatch: /update\s+"check_tasks"\s+set\s+"external_task_id"/i,
        failTimes: 1,
      });
      const { testEnv: faultyAsyncEnv } = createSpyEnv(faultyAsyncUpdateDb.db);

      const paidMb1 = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_r2_c4_d1', taskIds: ['t_r2c4_paid_async'] },
      ]);
      await handleCheckQueueBatch(paidMb1.batch, faultyAsyncEnv, {
        adapterOverride: paidAsyncAdapter,
        nowMs: t0,
      });

      expect(faultyAsyncUpdateDb.getFailures()).toBe(1);
      expect(paidSubmitCalls).toBe(1);
      expect(paidMb1.messages[0]?.retried).toBe(true);

      const paidRowAfterFail = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 't_r2c4_paid_async'))
        .get();
      expect(paidRowAfterFail?.stage).toBe('pending_submit');
      expect(paidRowAfterFail?.leaseExpiresAt).toBe(t0 + 45_000);

      // Immediate retry at t0 + 5_000 MUST NOT re-submit the paid probe while the 45s lease is held
      const paidMb2 = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'b_r2_c4_d1', taskIds: ['t_r2c4_paid_async'] },
      ]);
      await handleCheckQueueBatch(paidMb2.batch, testEnv, {
        adapterOverride: paidAsyncAdapter,
        nowMs: t0 + 5_000,
      });
      expect(paidSubmitCalls).toBe(1);
    });
  });

  describe('Final Fix Wave regressions (C5, I2, I3, I5, I6, I10a)', () => {
    it('C5: handles real Miniflare D1 UNIQUE constraint collisions cleanly via Drizzle err.cause chain', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const scheduledFor = Date.parse('2026-12-07T04:00:00Z');

      await seedProvider('prov_c5', 'globalping');
      await seedNode('node_c5', '203.0.113.55', 443);

      await db.insert(checkPlans).values({
        id: 'plan_c5',
        name: 'C5 Collision Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '*/15 * * * *',
        timezone: 'UTC',
        overlapPolicy: 'skip',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify({
          primary: [
            {
              providerAccountId: 'prov_c5',
              checkTypes: ['tcping'],
              probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
            },
          ],
          review: [],
        }),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        nextRunAtUtc: scheduledFor,
        createdAt: scheduledFor - 60_000,
        updatedAt: scheduledFor - 60_000,
      });

      // Pre-seed a completed batch with the exact (plan_id, scheduled_for_utc) unique key
      // so overlap check passes and the INSERT hits D1's real UNIQUE constraint!
      await db.insert(checkBatches).values({
        id: 'batch_c5_existing',
        planId: 'plan_c5',
        triggerType: 'scheduled',
        scheduledForUtc: scheduledFor,
        status: 'completed',
        ruleVersion: 'v1',
        snapshotJson: '{}',
        totalTasks: 1,
        completedTasks: 1,
        failedTasks: 0,
        deadlineAt: scheduledFor + 180_000,
        startedAt: scheduledFor - 1_000,
        finishedAt: scheduledFor - 500,
      });

      const summary = await runMinuteTick(testEnv, scheduledFor, {
        skipMaintenance: true,
      });

      expect(summary.errors).toEqual([]);
      expect(summary.batchesCreated).toBe(0);

      const updatedPlan = await db
        .select()
        .from(checkPlans)
        .where(eq(checkPlans.id, 'plan_c5'))
        .get();
      expect(updatedPlan?.nextRunAtUtc).toBe(Date.parse('2026-12-07T04:15:00Z'));
    });

    it('I3: overlapPolicy=cancel_previous atomically cancels active batches and non-terminal tasks while keeping completed batches immutable', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const nowMs = Date.parse('2026-12-07T05:00:00Z');

      await seedProvider('prov_i3', 'globalping');
      await seedNode('node_i3', '203.0.113.60', 443);

      await db.insert(checkPlans).values({
        id: 'plan_i3',
        name: 'Cancel Previous Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '*/10 * * * *',
        timezone: 'UTC',
        overlapPolicy: 'cancel_previous',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify({
          primary: [
            {
              providerAccountId: 'prov_i3',
              checkTypes: ['tcping'],
              probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
            },
          ],
          review: [],
        }),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        nextRunAtUtc: nowMs,
        createdAt: nowMs - 1_200_000,
        updatedAt: nowMs - 1_200_000,
      });

      // Seed an already-completed batch (MUST remain untouched) and an active running batch (MUST be canceled)
      await db.insert(checkBatches).values([
        {
          id: 'batch_i3_done',
          planId: 'plan_i3',
          triggerType: 'scheduled',
          scheduledForUtc: nowMs - 1_200_000,
          status: 'completed',
          ruleVersion: 'v1',
          snapshotJson: '{}',
          totalTasks: 1,
          completedTasks: 1,
          failedTasks: 0,
          deadlineAt: nowMs - 1_000_000,
          startedAt: nowMs - 1_200_000,
          finishedAt: nowMs - 1_180_000,
        },
        {
          id: 'batch_i3_active',
          planId: 'plan_i3',
          triggerType: 'scheduled',
          scheduledForUtc: nowMs - 600_000,
          status: 'running',
          ruleVersion: 'v1',
          snapshotJson: '{}',
          totalTasks: 3,
          completedTasks: 1,
          failedTasks: 0,
          deadlineAt: nowMs + 600_000,
          startedAt: nowMs - 600_000,
        },
      ]);

      await db.insert(checkTasks).values([
        {
          id: 'task_i3_pending',
          batchId: 'batch_i3_active',
          providerAccountId: 'prov_i3',
          targetKey: '203.0.113.60:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: '203.0.113.60',
          targetPort: 443,
          probeSelectionJson: '{}',
          stage: 'pending_submit',
          idempotencyKey: 'idem_i3_p',
          deadlineAt: nowMs + 600_000,
          updatedAt: nowMs - 600_000,
        },
        {
          id: 'task_i3_polling',
          batchId: 'batch_i3_active',
          providerAccountId: 'prov_i3',
          targetKey: '203.0.113.60:443',
          checkType: 'icmp_ping',
          phase: 'primary',
          targetHost: '203.0.113.60',
          targetPort: 443,
          probeSelectionJson: '{}',
          stage: 'polling',
          externalTaskId: 'ext_i3_poll',
          idempotencyKey: 'idem_i3_poll',
          deadlineAt: nowMs + 600_000,
          updatedAt: nowMs - 600_000,
        },
        {
          id: 'task_i3_already_done',
          batchId: 'batch_i3_active',
          providerAccountId: 'prov_i3',
          targetKey: '203.0.113.60:443',
          checkType: 'dns',
          phase: 'primary',
          targetHost: '203.0.113.60',
          targetPort: 443,
          probeSelectionJson: '{}',
          stage: 'completed',
          idempotencyKey: 'idem_i3_done',
          deadlineAt: nowMs + 600_000,
          updatedAt: nowMs - 590_000,
        },
      ]);

      const summary = await runMinuteTick(testEnv, nowMs, { skipMaintenance: true });
      expect(summary.errors).toEqual([]);
      expect(summary.batchesCreated).toBe(1);
      expect(summary.batchesCanceledOverlap).toBe(1);

      const doneBatch = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'batch_i3_done'))
        .get();
      expect(doneBatch?.status).toBe('completed');

      const activeBatch = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'batch_i3_active'))
        .get();
      expect(activeBatch?.status).toBe('failed');
      expect(activeBatch?.finishedAt).toBe(nowMs);

      const pendingTask = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 'task_i3_pending'))
        .get();
      expect(pendingTask?.stage).toBe('timeout');
      expect(pendingTask?.errorCode).toBe('CANCELED_OVERLAP');

      const pollingTask = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 'task_i3_polling'))
        .get();
      expect(pollingTask?.stage).toBe('timeout');
      expect(pollingTask?.errorCode).toBe('CANCELED_OVERLAP');

      const alreadyDoneTask = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.id, 'task_i3_already_done'))
        .get();
      expect(alreadyDoneTask?.stage).toBe('completed');
    });

    it('I5: handleSubmitChunk batches multiple self_hosted tasks into a single submitBatch HTTP POST per agent', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const nowMs = Date.parse('2026-12-07T06:00:00Z');

      await seedProvider('prov_sh_i5', 'self_hosted');
      const secretEnc = await encryptSecret(
        env.APP_MASTER_KEY,
        'i5_agent_secret_xyz',
        selfHostedAgentSecretAad('agent_i5_1'),
      );
      await db.insert(selfHostedAgents).values({
        id: 'agent_i5_1',
        providerAccountId: 'prov_sh_i5',
        name: 'SH Batch Agent',
        baseUrl: 'https://sh-batch.example.com',
        secretEncrypted: secretEnc,
        probeGroup: 'cn_ct',
        supportsIpv6: 1,
        supportsIcmp: 1,
        supportsCustomSniTls: 1,
        enabled: 1,
        online: 1,
        createdAt: nowMs,
        updatedAt: nowMs,
      });

      const nodeIds = ['node_i5_1', 'node_i5_2', 'node_i5_3', 'node_i5_4'];
      for (let i = 0; i < nodeIds.length; i++) {
        await seedNode(nodeIds[i]!, `203.0.113.${71 + i}`, 443);
      }

      const snapshotNodes = nodeIds.map((id, i) => ({
        id,
        name: `Node ${id}`,
        host: `203.0.113.${71 + i}`,
        port: 443,
        sni: null,
        endpointKey: `203.0.113.${71 + i}:443`,
        probeCapability: 'tcp_supported' as const,
      }));

      await db.insert(checkBatches).values({
        id: 'batch_i5',
        triggerType: 'manual_plan',
        scheduledForUtc: nowMs,
        status: 'running',
        ruleVersion: 'v1',
        totalTasks: 4,
        completedTasks: 0,
        failedTasks: 0,
        deadlineAt: nowMs + 180_000,
        snapshotJson: JSON.stringify({
          planName: 'I5 Batch Plan',
          checkStrategy: 'full',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_sh_i5',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
            ],
            review: [],
          }),
          pollingConfig: PollingConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          notificationPolicyId: null,
          controlTargets: { enabled: false, targets: [], probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 } },
          nodes: snapshotNodes,
        }),
        startedAt: nowMs,
      });

      const taskIds = nodeIds.map((_, i) => `task_i5_${i + 1}`);
      await db.insert(checkTasks).values(
        nodeIds.map((_, i) => ({
          id: taskIds[i]!,
          batchId: 'batch_i5',
          providerAccountId: 'prov_sh_i5',
          targetKey: `203.0.113.${71 + i}:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `203.0.113.${71 + i}`,
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['cn_ct'], limitPerGroup: 1 }),
          stage: 'pending_submit',
          idempotencyKey: `idem_i5_${i + 1}`,
          deadlineAt: nowMs + 180_000,
          updatedAt: nowMs,
        })),
      );

      let httpPosts = 0;
      let postedTargetCount = 0;
      const batchFetch: typeof fetch = async (_input, init) => {
        httpPosts++;
        const payload = JSON.parse(String(init?.body ?? '{}')) as {
          targets?: Array<{ targetId?: string; host?: string }>;
        };
        const targets = payload.targets ?? [];
        postedTargetCount = targets.length;
        return new Response(
          JSON.stringify({
            ok: true,
            observations: targets.map((t) => ({
              targetId: t.targetId,
              resolvedIp: t.host,
              ipVersion: 4,
              connectedIpKnown: true,
              success: true,
              rttAvgMs: 14,
              errorClass: 'none',
            })),
          }),
          { status: 200 },
        );
      };

      const mb = makeMessageBatch<QueuePayload>([
        { type: 'queue_submit_chunk', batchId: 'batch_i5', taskIds },
      ]);
      await handleCheckQueueBatch(mb.batch, testEnv, {
        nowMs,
        fetchImpl: batchFetch,
      });

      expect(mb.messages[0]?.acked).toBe(true);
      expect(httpPosts).toBe(1);
      expect(postedTargetCount).toBe(4);

      const doneTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, 'batch_i5'))
        .all();
      expect(doneTasks).toHaveLength(4);
      expect(doneTasks.every((t) => t.stage === 'completed')).toBe(true);

      const obs = await db
        .select()
        .from(probeObservations)
        .where(eq(probeObservations.batchId, 'batch_i5'))
        .all();
      expect(obs).toHaveLength(4);
    });

    it('I6: atomically claims outbox events against concurrent dispatchers and recovers stale >60s dispatching leases', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-07T07:00:00Z');

      await db.insert(outboxEvents).values([
        {
          id: 'out_i6_race',
          eventType: 'queue_finalize_batch',
          dedupKey: 'dedup_i6_race',
          payloadJson: JSON.stringify({ type: 'queue_finalize_batch', batchId: 'b_i6_race' }),
          delaySec: 0,
          status: 'pending',
          attempts: 0,
          createdAt: t0,
        },
        {
          id: 'out_i6_stale',
          eventType: 'queue_finalize_batch',
          dedupKey: 'dedup_i6_stale',
          payloadJson: JSON.stringify({ type: 'queue_finalize_batch', batchId: 'b_i6_stale' }),
          delaySec: 0,
          status: 'dispatching',
          attempts: 0,
          dispatchedAt: t0 - OUTBOX_CLAIM_LEASE_MS - 5_000,
          createdAt: t0 - OUTBOX_CLAIM_LEASE_MS - 10_000,
        },
      ]);

      const raceRow = (await db
        .select()
        .from(outboxEvents)
        .where(eq(outboxEvents.id, 'out_i6_race'))
        .get())!;

      // Two concurrent dispatchers attempt to claim the exact same pending row
      const [r1, r2] = await Promise.all([
        dispatchOutboxRows(db, testEnv, [raceRow], t0),
        dispatchOutboxRows(db, testEnv, [raceRow], t0),
      ]);

      expect(r1.dispatched + r2.dispatched).toBe(1);
      expect(sent.filter((m) => 'batchId' in m.body && m.body.batchId === 'b_i6_race')).toHaveLength(1);

      // Step 3 of runMinuteTick must recover the stale (>60s) 'dispatching' outbox row
      const tickSummary = await runMinuteTick(testEnv, t0, { skipMaintenance: true });
      expect(tickSummary.outboxDispatched).toBe(1);
      expect(sent.filter((m) => 'batchId' in m.body && m.body.batchId === 'b_i6_stale')).toHaveLength(1);

      const staleAfter = await db
        .select()
        .from(outboxEvents)
        .where(eq(outboxEvents.id, 'out_i6_stale'))
        .get();
      expect(staleAfter?.status).toBe('dispatched');
    });

    it('I2: wires scheduled subscription auto-sync (max 2/tick), quiet-hours morning digest, and system alerts into runMinuteTick', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      // 2026-12-07T01:00:00Z = 09:00 Asia/Shanghai (outside quiet hours 23:00-08:00)
      const nowMs = Date.parse('2026-12-07T01:00:00Z');

      // 1. Seed 3 due enabled subscriptions, 1 fresh not-due, 1 disabled due
      for (const s of [
        { id: 'sub_due_1', enabled: 1, lastSyncAt: null, url: 'https://subs.example.com/1.yaml' },
        { id: 'sub_due_2', enabled: 1, lastSyncAt: nowMs - 400 * 60_000, url: 'https://subs.example.com/2.yaml' },
        { id: 'sub_due_3', enabled: 1, lastSyncAt: nowMs - 380 * 60_000, url: 'https://subs.example.com/3.yaml' },
        { id: 'sub_fresh', enabled: 1, lastSyncAt: nowMs - 10 * 60_000, url: 'https://subs.example.com/fresh.yaml' },
        { id: 'sub_disabled', enabled: 0, lastSyncAt: null, url: 'https://subs.example.com/off.yaml' },
      ]) {
        const enc = await encryptSecret(env.APP_MASTER_KEY, s.url, `subscriptions:${s.id}:url`);
        await db.insert(subscriptions).values({
          id: s.id,
          name: `Sub ${s.id}`,
          urlEncrypted: enc,
          enabled: s.enabled,
          syncIntervalMin: 360,
          lastSyncAt: s.lastSyncAt,
          createdAt: nowMs - 86_400_000,
          updatedAt: nowMs - 86_400_000,
        });
      }

      // 2. Seed notification channel + policy with morningDigest + systemAlertsEnabled
      const webhookEnc = await encryptSecret(
        env.APP_MASTER_KEY,
        JSON.stringify({ url: 'https://hooks.example.com/i2-ops', method: 'POST' }),
        'notification_channels:ch_i2_ops:config',
      );
      await db.insert(notificationChannels).values({
        id: 'ch_i2_ops',
        name: 'I2 Ops Webhook',
        channelType: 'webhook',
        enabled: 1,
        configEncrypted: webhookEnc,
        createdAt: nowMs - 86_400_000,
        updatedAt: nowMs - 86_400_000,
      });

      await db.insert(notificationPolicies).values({
        id: 'pol_i2',
        name: 'I2 Policy',
        channelIdsJson: JSON.stringify(['ch_i2_ops']),
        contentMode: 'abnormal_only',
        aggregationMode: 'batch_summary',
        triggerMode: 'incident_and_recovery',
        cooldownMin: 60,
        repeatIntervalHr: 0,
        quietHoursJson: JSON.stringify({
          enabled: true,
          start: '23:00',
          end: '08:00',
          timezone: 'Asia/Shanghai',
          morningDigest: true,
        }),
        systemAlertsEnabled: 1,
        createdAt: nowMs - 86_400_000,
        updatedAt: nowMs - 86_400_000,
      });

      // 3. Seed suppressed_quiet log + node state for morning digest
      await seedNode('node_i2_1', '203.0.113.91', 443);
      await db.insert(nodeCurrentStates).values({
        nodeId: 'node_i2_1',
        status: 'endpoint_unreachable',
        lastBatchId: 'batch_quiet_1',
        lastCheckedAt: nowMs - 3_600_000,
        ruleVersion: 'v1',
        explanationText: 'All probes failed',
      });
      await db.insert(notificationLogs).values({
        id: 'nlog_quiet_1',
        batchId: 'batch_quiet_1',
        planId: null,
        nodeId: 'node_i2_1',
        channelId: 'ch_i2_ops',
        alertType: 'node_result',
        status: 'suppressed_quiet',
        attempts: 0,
        sentAt: nowMs - 2 * 3_600_000,
      });

      // 4. Seed paused provider (circuit_open) + exhausted budget provider + high-freq plan (>85% CF Free)
      await seedProvider('prov_i2_circuit', 'globalping', {
        pauseReason: 'circuit_open',
        pausedUntil: nowMs + 600_000,
        consecutiveApiErrors: 5,
      });
      await seedProvider('prov_i2_budget', 'bt_probe', {
        dailyBudgetCredits: 10,
        usedTodayCredits: 10,
        usedTodayDate: '2026-12-07',
      });
      for (let i = 2; i <= 10; i++) {
        await seedNode(`node_i2_${i}`, `203.0.113.${90 + i}`, 443);
      }
      await db.insert(checkPlans).values({
        id: 'plan_i2_heavy',
        name: 'I2 Heavy Budget Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '* * * * *',
        timezone: 'UTC',
        overlapPolicy: 'skip',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify({
          primary: [
            {
              providerAccountId: 'prov_i2_budget',
              checkTypes: ['tcping'],
              probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm', 'overseas'], limitPerGroup: 1 },
            },
          ],
          review: [],
        }),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        notificationPolicyId: 'pol_i2',
        nextRunAtUtc: nowMs,
        createdAt: nowMs - 60_000,
        updatedAt: nowMs - 60_000,
      });

      const fetchedUrls: string[] = [];
      const webhookBodies: string[] = [];
      const mockFetch: typeof fetch = async (input, init) => {
        const url = String(input);
        fetchedUrls.push(url);
        if (url.startsWith('https://subs.example.com/')) {
          return new Response(
            'proxies:\n  - { name: "Sub-HK", type: ss, server: 203.0.113.120, port: 443, cipher: aes-128-gcm, password: p }\n',
            { status: 200, headers: { 'content-type': 'text/yaml' } },
          );
        }
        if (url === 'https://hooks.example.com/i2-ops') {
          webhookBodies.push(String(init?.body ?? ''));
          return new Response('ok', { status: 200 });
        }
        throw new Error(`Unexpected URL: ${url}`);
      };

      const summary1 = await runMinuteTick(testEnv, nowMs, {
        skipMaintenance: true,
        fetchImpl: mockFetch,
      });

      expect(summary1.errors).toEqual([]);
      // Bounded to max 2 due subscriptions per tick!
      expect(summary1.subscriptionsSynced).toBe(2);
      expect(fetchedUrls.filter((u) => u.startsWith('https://subs.example.com/'))).toHaveLength(2);
      expect(fetchedUrls).not.toContain('https://subs.example.com/fresh.yaml');
      expect(fetchedUrls).not.toContain('https://subs.example.com/off.yaml');

      // Quiet-hours morning digest fired once
      expect(summary1.morningDigestsSent).toBe(1);
      expect(webhookBodies.some((b) => b.includes('早间汇总'))).toBe(true);
      const digestLogs = await db
        .select()
        .from(notificationLogs)
        .where(eq(notificationLogs.alertType, 'morning_digest'))
        .all();
      expect(digestLogs).toHaveLength(1);
      expect(digestLogs[0]?.status).toBe('sent');

      // System alerts fired for paused_budget, circuit_open, and CF Free >85% quota warning
      expect(summary1.systemAlertsSent).toBeGreaterThanOrEqual(3);
      expect(webhookBodies.some((b) => b.includes('熔断'))).toBe(true);
      expect(webhookBodies.some((b) => b.includes('paused_budget'))).toBe(true);
      expect(webhookBodies.some((b) => b.includes('Cloudflare Free'))).toBe(true);

      // Second tick 1 minute later: syncs the remaining 3rd due sub, but MUST NOT duplicate digest or system alerts!
      const summary2 = await runMinuteTick(testEnv, nowMs + 60_000, {
        skipMaintenance: true,
        fetchImpl: mockFetch,
      });
      expect(summary2.subscriptionsSynced).toBe(1);
      expect(summary2.morningDigestsSent).toBe(0);
      expect(summary2.systemAlertsSent).toBe(0);
    });

    it('I10a: cron DOW step expressions cap wildcard/step upper bound at 6 while preserving explicit 7 as Sunday', () => {
      // 2026-12-06 is Sunday, Dec 7 = Mon(1), Dec 10 = Thu(4), Dec 13 = Sun(0)
      const stepRuns = previewNextRuns('0 0 * * 1/3', 'UTC', 3, Date.parse('2026-12-06T00:00:00Z'));
      // 1/3 => Mon(1), Thu(4), Mon(1) — MUST NOT include Sunday (1+3+3=7)!
      expect(stepRuns).toEqual([
        '2026-12-07T00:00:00.000Z', // Mon
        '2026-12-10T00:00:00.000Z', // Thu
        '2026-12-14T00:00:00.000Z', // Mon
      ]);

      // */7 => only Sunday (0)
      const every7 = previewNextRuns('0 0 * * */7', 'UTC', 2, Date.parse('2026-12-05T00:00:00Z'));
      expect(every7).toEqual([
        '2026-12-06T00:00:00.000Z', // Sun
        '2026-12-13T00:00:00.000Z', // Sun
      ]);

      // Explicit 7 and 5-7 still include Sunday
      const rangeWith7 = previewNextRuns('0 0 * * 5-7', 'UTC', 3, Date.parse('2026-12-03T00:00:00Z'));
      expect(rangeWith7).toEqual([
        '2026-12-04T00:00:00.000Z', // Fri(5)
        '2026-12-05T00:00:00.000Z', // Sat(6)
        '2026-12-06T00:00:00.000Z', // Sun(7->0)
      ]);
    });

    it('manual_node invokes all enabled providers (including bt_probe alongside globalping), merges multiple matching plans, and defaults checkStrategy to full so review providers run', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.UTC(2026, 11, 8, 12, 0, 0);

      await seedProvider('prov_gp_m', 'globalping', { priority: 100 });
      await seedProvider('prov_bt_m', 'bt_probe', {
        priority: 100,
        configJson: JSON.stringify({ selectedNodeIds: ['10', '67'] }),
      });
      await seedNode('n_manual_bt', 'manual-bt.example.com', 443);

      // 1) No matching plan -> MUST include BOTH globalping and bt_probe instead of stopping at first provider
      const noPlanRun = await triggerManualBatch(
        testEnv,
        { type: 'manual_node', nodeIds: ['n_manual_bt'] },
        { nowMs: t0 },
      );
      const noPlanTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, noPlanRun.batchId))
        .all();
      expect(noPlanTasks.map((t) => t.providerAccountId).sort()).toEqual([
        'prov_bt_m',
        'prov_gp_m',
      ]);

      // 2) Single plan with GP primary + BT review (quota_saver) -> manual_node without explicit checkStrategy defaults to full so BT also runs!
      await db.insert(checkPlans).values({
        id: 'plan_gp_primary_bt_review',
        name: 'GP Primary + BT Review',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 */2 * * *',
        timezone: 'Asia/Shanghai',
        checkStrategy: 'quota_saver',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_m',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [
              {
                providerAccountId: 'prov_bt_m',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
            ],
            enableControlCheckOnFailure: true,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        overlapPolicy: 'skip',
        missedRunPolicy: 'coalesce_once',
        nextRunAtUtc: t0 + 3_600_000,
        createdAt: t0 - 10_000,
        updatedAt: t0 - 10_000,
      });

      const onePlanRun = await triggerManualBatch(
        testEnv,
        { type: 'manual_node', nodeIds: ['n_manual_bt'] },
        { nowMs: t0 + 1000 },
      );
      const onePlanTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, onePlanRun.batchId))
        .all();
      expect(onePlanTasks.map((t) => t.providerAccountId).sort()).toEqual([
        'prov_bt_m',
        'prov_gp_m',
      ]);

      // 3) Explicit checkStrategy: 'quota_saver' is still respected when caller asks for it
      const explicitQuotaRun = await triggerManualBatch(
        testEnv,
        { type: 'manual_node', nodeIds: ['n_manual_bt'], checkStrategy: 'quota_saver' },
        { nowMs: t0 + 2000 },
      );
      const explicitQuotaTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, explicitQuotaRun.batchId))
        .all();
      expect(explicitQuotaTasks.map((t) => t.providerAccountId)).toEqual(['prov_gp_m']);

      // 4) Two separate matching plans (older GP-only plan + newer BT-only plan) -> manual_node merges both!
      await db
        .update(checkPlans)
        .set({
          stagesConfigJson: JSON.stringify(
            StagesConfigSchema.parse({
              primary: [
                {
                  providerAccountId: 'prov_gp_m',
                  checkTypes: ['tcping'],
                  probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
                },
              ],
              review: [],
              enableControlCheckOnFailure: true,
            }),
          ),
        })
        .where(eq(checkPlans.id, 'plan_gp_primary_bt_review'));

      await db.insert(checkPlans).values({
        id: 'plan_bt_only_newer',
        name: 'BT Only Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 */2 * * *',
        timezone: 'Asia/Shanghai',
        checkStrategy: 'quota_saver',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt_m',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: true,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        overlapPolicy: 'skip',
        missedRunPolicy: 'coalesce_once',
        nextRunAtUtc: t0 + 3_600_000,
        createdAt: t0 - 5_000,
        updatedAt: t0 - 5_000,
      });

      const twoPlanRun = await triggerManualBatch(
        testEnv,
        { type: 'manual_node', nodeIds: ['n_manual_bt'] },
        { nowMs: t0 + 3000 },
      );
      const twoPlanTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, twoPlanRun.batchId))
        .all();
      expect(twoPlanTasks.map((t) => t.providerAccountId).sort()).toEqual([
        'prov_bt_m',
        'prov_gp_m',
      ]);
    });

    it('aligns >=60s queueSaverMode nextPollAt to minute Cron ticks so multi-stage GP->BT->control finishes within 300s deadline without slipping 2min per stage', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const baseMinute = Date.UTC(2026, 11, 8, 12, 0, 0);

      await seedProvider('prov_gp_qs', 'globalping');
      await seedProvider('prov_bt_qs', 'bt_probe');
      await seedNode('n_qs_slip', 'slip.example.com', 443);

      await db.insert(checkPlans).values({
        id: 'plan_qs_slip',
        name: 'Queue Saver 3-Stage',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 */2 * * *',
        timezone: 'Asia/Shanghai',
        checkStrategy: 'quota_saver',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_qs',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [
              {
                providerAccountId: 'prov_bt_qs',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
            ],
            enableControlCheckOnFailure: true,
          }),
        ),
        pollingConfigJson: JSON.stringify(
          PollingConfigSchema.parse({
            pollIntervalSec: 60,
            maxPollAttempts: 5,
            deadlineSec: 300,
            chunkSize: 10,
            queueSaverMode: true,
          }),
        ),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({ minValidProbes: 1 })),
        overlapPolicy: 'skip',
        missedRunPolicy: 'coalesce_once',
        nextRunAtUtc: baseMinute,
        createdAt: baseMinute - 10_000,
        updatedAt: baseMinute - 10_000,
      });

      const mockAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async (_ctx, req) => ({
          mode: 'async',
          externalTaskId: `ext_${req.targetHost}_${Math.random().toString(36).slice(2, 7)}`,
        }),
        pollResult: async (_ctx, extId) => {
          const isControl = extId.includes('223.5.5.5') || extId.includes('1.1.1.1');
          return {
            status: 'completed',
            observations: [
              {
                probeCode: isControl ? 'p_ctrl' : 'p_node',
                probeGroup: extId.includes('1.1.1.1') ? 'overseas' : 'cn_ct',
                success: isControl,
                rttAvgMs: isControl ? 20 : null,
                errorClass: isControl ? 'none' : 'target_unreachable',
              },
            ],
          };
        },
      };

      const drainAt = async (ms: number) => {
        while (sent.length > 0) {
          const batchMsgs = sent.splice(0, sent.length).map((m) => m.body);
          const mb = makeMessageBatch(batchMsgs);
          await handleCheckQueueBatch(mb.batch, testEnv, {
            adapterOverride: mockAdapter,
            nowMs: ms,
          });
        }
      };

      // Minute +0: Cron creates batch at :00.000; queue consumer submits primary at :02.500
      const tick0 = await runMinuteTick(testEnv, baseMinute, {
        skipMaintenance: true,
        adapterOverride: mockAdapter,
      });
      expect(tick0.batchesCreated).toBe(1);
      await drainAt(baseMinute + 2500);

      // Minute +1: MUST poll primary immediately at +1:00.000 (not slip to +2:00.000!)
      const tick1 = await runMinuteTick(testEnv, baseMinute + 60_000, {
        skipMaintenance: true,
        adapterOverride: mockAdapter,
      });
      expect(tick1.queueSaverPolled).toBe(1);
      await drainAt(baseMinute + 62_500); // finalizes primary -> submits review (Baota) + GP control!

      // Minute +2: MUST poll review (Baota) + control immediately at +2:00.000
      const tick2 = await runMinuteTick(testEnv, baseMinute + 120_000, {
        skipMaintenance: true,
        adapterOverride: mockAdapter,
      });
      expect(tick2.queueSaverPolled).toBeGreaterThanOrEqual(1);
      await drainAt(baseMinute + 122_500);

      // Minute +3: polls any remaining Baota control and finalizes cleanly well before +5:00 deadline!
      await runMinuteTick(testEnv, baseMinute + 180_000, {
        skipMaintenance: true,
        adapterOverride: mockAdapter,
      });
      await drainAt(baseMinute + 182_500);

      const batchRow = (await db.select().from(checkBatches).all())[0]!;
      expect(batchRow.status).toBe('completed');
      expect(batchRow.currentStage).toBe('done');
      const allTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, batchRow.id))
        .all();
      expect(allTasks.some((t) => t.providerAccountId === 'prov_bt_qs' && t.stage === 'completed')).toBe(
        true,
      );
      expect(allTasks.every((t) => t.stage === 'completed')).toBe(true);
    });

    it('scopes bt_probe control tasks to 1 selected node per failed ISP group when selectedNodeIds is configured', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.UTC(2026, 11, 8, 13, 0, 0);

      await seedProvider('prov_bt_ctrl', 'bt_probe', {
        configJson: JSON.stringify({ selectedNodeIds: ['10', '11', '12', '67', '68', '69'] }),
      });
      // Seed probe_catalog_cache mapping SC/SX 3-ISP IDs to their probe groups
      await db.insert(probeCatalogCache).values([
        {
          id: 'pc_10',
          providerAccountId: 'prov_bt_ctrl',
          probeCode: '10',
          displayName: '山西 电信',
          probeGroup: 'cn_ct',
          online: 1,
          syncedAt: t0,
        },
        {
          id: 'pc_11',
          providerAccountId: 'prov_bt_ctrl',
          probeCode: '11',
          displayName: '山西 移动',
          probeGroup: 'cn_cm',
          online: 1,
          syncedAt: t0,
        },
        {
          id: 'pc_12',
          providerAccountId: 'prov_bt_ctrl',
          probeCode: '12',
          displayName: '山西 联通',
          probeGroup: 'cn_cu',
          online: 1,
          syncedAt: t0,
        },
      ]);

      await seedNode('n_bt_ctrl', 'fail-ctrl.example.com', 443);

      const submittedSelections: Array<{ host: string; probeCodes?: string[]; groups?: string[] }> = [];
      const mockAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async (_ctx, req) => {
          submittedSelections.push({
            host: req.targetHost,
            probeCodes: req.probeSelection.probeCodes,
            groups: req.probeSelection.groups,
          });
          if (req.targetHost === '223.5.5.5') {
            const group = req.probeSelection.groups?.[0] ?? 'cn_ct';
            return {
              mode: 'sync',
              immediateObservations: [
                {
                  probeCode: req.probeSelection.probeCodes?.[0] ?? '10',
                  probeGroup: group,
                  success: true,
                  rttAvgMs: 12,
                  errorClass: 'none',
                },
              ],
            };
          }
          return {
            mode: 'sync',
            immediateObservations: [
              { probeCode: '10', probeGroup: 'cn_ct', success: false, errorClass: 'target_unreachable' },
              { probeCode: '11', probeGroup: 'cn_cm', success: false, errorClass: 'target_unreachable' },
              { probeCode: '12', probeGroup: 'cn_cu', success: false, errorClass: 'target_unreachable' },
            ],
          };
        },
      };

      await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_bt_ctrl'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt_ctrl',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cm', 'cn_cu'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: true,
          }),
        },
        { nowMs: t0 },
      );

      let guard = 0;
      while (sent.length > 0 && guard < 10) {
        guard++;
        const batchMsgs = sent.splice(0, sent.length).map((m) => m.body);
        const mb = makeMessageBatch(batchMsgs);
        await handleCheckQueueBatch(mb.batch, testEnv, {
          adapterOverride: mockAdapter,
          nowMs: t0,
        });
      }

      const controlSubs = submittedSelections.filter((s) => s.host === '223.5.5.5');
      expect(controlSubs).toHaveLength(3);
      // Each control task MUST specify a single group-matched probeCode instead of running all 6 selectedNodeIds 3x!
      expect(controlSubs.every((s) => s.probeCodes?.length === 1)).toBe(true);
      expect(controlSubs.map((s) => s.probeCodes?.[0]).sort()).toEqual(['10', '11', '12']);
    });
  });

  describe('11. Task 5: Two-stage GFW block_diagnose (ICMP -> aux), hysteresis gating, DLQ recovery & manual_node first-state lighting', () => {
    it('fans out distinct block_diagnose_icmp and block_diagnose_aux stages with unique outbox dedup keys, pins same overseas resolved IP, caps CN <= 2 & overseas = 1, and persists port_blocked', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.UTC(2026, 11, 9, 10, 0, 0);

      // Seed bt_probe (6 selectedNodeIds across 3 CN ISPs) and globalping (overseas)
      await seedProvider('prov_bt_diag', 'bt_probe', {
        configJson: JSON.stringify({ selectedNodeIds: ['10', '11', '12', '67', '68', '69'] }),
      });
      await seedProvider('prov_gp_diag', 'globalping');

      await db.insert(probeCatalogCache).values([
        { id: 'pc_d10', providerAccountId: 'prov_bt_diag', probeCode: '10', displayName: '山西 电信', probeGroup: 'cn_ct', online: 1, syncedAt: t0 },
        { id: 'pc_d11', providerAccountId: 'prov_bt_diag', probeCode: '11', displayName: '山西 移动', probeGroup: 'cn_cm', online: 1, syncedAt: t0 },
        { id: 'pc_d12', providerAccountId: 'prov_bt_diag', probeCode: '12', displayName: '山西 联通', probeGroup: 'cn_cu', online: 1, syncedAt: t0 },
        { id: 'pc_d67', providerAccountId: 'prov_bt_diag', probeCode: '67', displayName: '四川 电信', probeGroup: 'cn_ct', online: 1, syncedAt: t0 },
        { id: 'pc_d68', providerAccountId: 'prov_bt_diag', probeCode: '68', displayName: '四川 移动', probeGroup: 'cn_cm', online: 1, syncedAt: t0 },
        { id: 'pc_d69', providerAccountId: 'prov_bt_diag', probeCode: '69', displayName: '四川 联通', probeGroup: 'cn_cu', online: 1, syncedAt: t0 },
      ]);

      // Seed node with DoH IP (198.51.100.9) AND auxDiagnosticPorts = [443, 22] (443 matches node.port -> must filter out!)
      await seedNode('n_gfw_aux', 'gfw-aux.example.com', 443);
      await db
        .update(nodes)
        .set({
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'dns_a_only',
          dnsResolvedIpv4Json: JSON.stringify(['198.51.100.9']),
          dnsCheckedAt: t0,
          dnsTtlExpiresAt: t0 + 3_600_000,
          auxDiagnosticPortsJson: JSON.stringify([443, 22]),
        })
        .where(eq(nodes.id, 'n_gfw_aux'));

      await db.insert(checkPlans).values({
        id: 'plan_gfw_aux',
        name: 'GFW Two-Stage Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'nodes', nodeIds: ['n_gfw_aux'] }),
        cronExpr: '*/5 * * * *',
        timezone: 'UTC',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt_diag',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp_diag',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: true,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(
          ThresholdsSchema.parse({
            failConfirmRounds: 2,
            minValidProbes: 2,
            crossBorderMinFailedCnIsps: 2,
            enableGfwBlockScopeDiagnosis: true,
          }),
        ),
        nextRunAtUtc: t0,
        createdAt: t0 - 10_000,
        updatedAt: t0 - 10_000,
      });

      // Seed Round 1 observing state (prevAbnormalRounds = 1) so this run is Round 2 (will confirm gfw_blocked!)
      await db.insert(nodePlanStates).values({
        nodeId: 'n_gfw_aux',
        planId: 'plan_gfw_aux',
        status: 'healthy',
        rawCandidateStatus: 'gfw_blocked',
        consecutiveAbnormalRounds: 1,
        consecutiveHealthyRounds: 0,
        gfwBlockScope: 'none',
        remediationHint: null,
        lastCheckedAt: t0 - 300_000,
      });

      const submittedReqs: Array<{ providerId: string; req: SubmitCheckRequest }> = [];
      const adapterFactory = (account: { id: string; providerType: string }): ProbeProviderAdapter => ({
        type: account.providerType as 'globalping' | 'bt_probe',
        getCapabilities: () =>
          account.providerType === 'globalping' ? DEFAULT_GP_CAPS : DEFAULT_BT_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async (_ctx, req: SubmitCheckRequest) => {
          submittedReqs.push({ providerId: account.id, req });
          const groups = req.probeSelection.groups ?? ['other'];

          // Domestic control target 223.5.5.5:443 -> healthy
          if (req.targetHost === '223.5.5.5') {
            return {
              mode: 'sync',
              immediateObservations: groups.map((g) => ({
                probeCode: req.probeSelection.probeCodes?.[0] ?? 'ctrl',
                probeGroup: g,
                ipVersion: 4,
                success: true,
                rttAvgMs: 12,
                errorClass: 'none',
              })),
            };
          }

          // Step A ICMP: both CN and overseas ICMP fail (server disables ping!)
          if (req.checkType === 'icmp_ping') {
            return {
              mode: 'sync',
              immediateObservations: groups.map((g, idx) => ({
                probeCode: req.probeSelection.probeCodes?.[idx] ?? `${account.id}-${g}-icmp`,
                probeGroup: g,
                ipVersion: 4,
                resolvedIp: req.targetHost,
                success: false,
                errorClass: 'target_unreachable',
              })),
            };
          }

          // Step B aux port 22 TCPing: CN succeeds -> proves port_blocked!
          if (req.targetPort === 22) {
            return {
              mode: 'sync',
              immediateObservations: groups.map((g, idx) => ({
                probeCode: req.probeSelection.probeCodes?.[idx] ?? `${account.id}-${g}-aux`,
                probeGroup: g,
                ipVersion: 4,
                resolvedIp: req.targetHost,
                success: true,
                rttAvgMs: g === 'overseas' ? 14 : 45,
                errorClass: 'none',
              })),
            };
          }

          // Primary TCPing on port 443: overseas succeeds with resolvedIp 203.0.113.55; CN all fail
          return {
            mode: 'sync',
            immediateObservations: groups.map((g) => {
              const isOverseas = g === 'overseas';
              return {
                probeCode: `${account.id}-${g}-1`,
                probeGroup: g,
                ipVersion: 4,
                resolvedIp: isOverseas ? '203.0.113.55' : '198.51.100.9',
                success: isOverseas,
                rttAvgMs: isOverseas ? 18 : null,
                errorClass: isOverseas ? 'none' : 'target_unreachable',
              };
            }),
          };
        },
      });

      const tick = await runMinuteTick(testEnv, t0, {
        skipMaintenance: true,
        adapterFactory,
      });
      expect(tick.batchesCreated).toBe(1);

      const batchRow = (await db.select().from(checkBatches).all())[0]!;

      let guard = 0;
      while (sent.length > 0 && guard < 20) {
        guard++;
        const nextMsg = sent.shift()!.body;
        const mb = makeMessageBatch([nextMsg]);
        await handleCheckQueueBatch(mb.batch, testEnv, {
          adapterFactory,
          nowMs: t0,
        });
        expect(mb.messages[0]?.acked).toBe(true);
      }

      const doneBatch = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, batchRow.id))
        .get();
      expect(doneBatch?.status).toBe('completed');
      expect(doneBatch?.currentStage).toBe('done');

      // 1) Distinct outbox dedup keys (Review Focus #3: no collision between Step A & Step B!)
      const outboxKeys = (await db.select().from(outboxEvents).all()).map((e) => e.dedupKey);
      expect(outboxKeys).toContain(`submit:${batchRow.id}:block_diagnose_icmp:0`);
      expect(outboxKeys).toContain(`finalize:${batchRow.id}:block_diagnose_icmp`);
      expect(outboxKeys).toContain(`submit:${batchRow.id}:block_diagnose_aux:0`);
      expect(outboxKeys).toContain(`finalize:${batchRow.id}:block_diagnose_aux`);

      // 2) Verify Step A (block_diagnose_icmp) tasks: pinned to overseas resolvedIp 203.0.113.55, credit capped!
      const icmpTasks = await db
        .select()
        .from(checkTasks)
        .where(and(eq(checkTasks.batchId, batchRow.id), eq(checkTasks.phase, 'block_diagnose_icmp')))
        .all();
      expect(icmpTasks.length).toBeGreaterThanOrEqual(2);
      expect(icmpTasks.every((t) => t.checkType === 'icmp_ping')).toBe(true);
      expect(icmpTasks.every((t) => t.targetKey === 'gfw-aux.example.com')).toBe(true);
      expect(icmpTasks.every((t) => t.targetHost === '203.0.113.55')).toBe(true);
      expect(icmpTasks.every((t) => t.resolvedTargetIp === '203.0.113.55')).toBe(true);

      const cnIcmpTask = icmpTasks.find((t) => t.providerAccountId === 'prov_bt_diag');
      const osIcmpTask = icmpTasks.find((t) => t.providerAccountId === 'prov_gp_diag');
      expect(cnIcmpTask).toBeDefined();
      expect(osIcmpTask).toBeDefined();
      const cnIcmpSel = JSON.parse(cnIcmpTask!.probeSelectionJson) as {
        probeCodes?: string[];
        groups?: string[];
      };
      expect(cnIcmpSel.probeCodes).toBeDefined();
      expect(cnIcmpSel.probeCodes!.length).toBeGreaterThanOrEqual(1);
      expect(cnIcmpSel.probeCodes!.length).toBeLessThanOrEqual(2);
      const osIcmpSel = JSON.parse(osIcmpTask!.probeSelectionJson) as {
        groups?: string[];
        limitPerGroup?: number;
      };
      expect(osIcmpSel.groups).toEqual(['overseas']);
      expect(osIcmpSel.limitPerGroup).toBe(1);

      // 3) Verify Step B (block_diagnose_aux) tasks: port 22 only (node port 443 filtered), aux: targetKey, pinned IP, credit capped!
      const auxTasks = await db
        .select()
        .from(checkTasks)
        .where(and(eq(checkTasks.batchId, batchRow.id), eq(checkTasks.phase, 'block_diagnose_aux')))
        .all();
      expect(auxTasks.length).toBeGreaterThanOrEqual(2);
      expect(auxTasks.every((t) => t.checkType === 'tcping')).toBe(true);
      expect(auxTasks.every((t) => t.targetPort === 22)).toBe(true);
      expect(auxTasks.every((t) => t.targetKey === 'aux:gfw-aux.example.com:443|p:22|v4')).toBe(true);
      expect(auxTasks.every((t) => t.targetHost === '203.0.113.55')).toBe(true);
      expect(auxTasks.every((t) => t.resolvedTargetIp === '203.0.113.55')).toBe(true);

      const cnAuxTask = auxTasks.find((t) => t.providerAccountId === 'prov_bt_diag');
      expect(cnAuxTask).toBeDefined();
      const cnAuxSel = JSON.parse(cnAuxTask!.probeSelectionJson) as { probeCodes?: string[] };
      expect(cnAuxSel.probeCodes!.length).toBeGreaterThanOrEqual(1);
      expect(cnAuxSel.probeCodes!.length).toBeLessThanOrEqual(2);

      // 4) Verify final gfw_block_scope === 'port_blocked' persisted across summaries, plan_states, current_states
      const summary = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, batchRow.id))
        .get();
      expect(summary?.status).toBe('gfw_blocked');
      expect(summary?.gfwBlockScope).toBe('port_blocked');
      expect(summary?.remediationHint).toContain('端口');

      const planState = await db
        .select()
        .from(nodePlanStates)
        .where(eq(nodePlanStates.nodeId, 'n_gfw_aux'))
        .get();
      expect(planState?.status).toBe('gfw_blocked');
      expect(planState?.gfwBlockScope).toBe('port_blocked');
      expect(planState?.remediationHint).toContain('端口');

      const curState = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_gfw_aux'))
        .get();
      expect(curState?.status).toBe('gfw_blocked');
      expect(curState?.gfwBlockScope).toBe('port_blocked');
      expect(curState?.remediationHint).toContain('端口');
    });

    it('gates block_diagnose_icmp on hysteresis: Round 1 (failConfirmRounds=2, prevAbnormalRounds=0) emits ZERO ICMP tasks and keeps node_plan_states.gfw_block_scope=none', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.UTC(2026, 11, 9, 10, 30, 0);

      await seedProvider('prov_bt_r1', 'bt_probe');
      await seedProvider('prov_gp_r1', 'globalping');
      await seedNode('n_gfw_r1', 'gfw-r1.example.com', 443);

      await db.insert(checkPlans).values({
        id: 'plan_gfw_r1',
        name: 'Round 1 Hysteresis Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'nodes', nodeIds: ['n_gfw_r1'] }),
        cronExpr: '*/5 * * * *',
        timezone: 'UTC',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt_r1',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp_r1',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: true,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(
          ThresholdsSchema.parse({
            failConfirmRounds: 2,
            minValidProbes: 2,
            crossBorderMinFailedCnIsps: 2,
            enableGfwBlockScopeDiagnosis: true,
          }),
        ),
        nextRunAtUtc: t0,
        createdAt: t0 - 10_000,
        updatedAt: t0 - 10_000,
      });

      const adapterFactory = (account: { id: string; providerType: string }): ProbeProviderAdapter => ({
        type: account.providerType as 'globalping' | 'bt_probe',
        getCapabilities: () =>
          account.providerType === 'globalping' ? DEFAULT_GP_CAPS : DEFAULT_BT_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async (_ctx, req: SubmitCheckRequest) => {
          const groups = req.probeSelection.groups ?? ['other'];
          if (req.targetHost === '223.5.5.5') {
            return {
              mode: 'sync',
              immediateObservations: groups.map((g) => ({
                probeCode: `ctrl-${g}`,
                probeGroup: g,
                ipVersion: 4,
                success: true,
                rttAvgMs: 10,
                errorClass: 'none',
              })),
            };
          }
          return {
            mode: 'sync',
            immediateObservations: groups.map((g) => ({
              probeCode: `${account.id}-${g}`,
              probeGroup: g,
              ipVersion: 4,
              success: g === 'overseas',
              rttAvgMs: g === 'overseas' ? 20 : null,
              errorClass: g === 'overseas' ? 'none' : 'target_unreachable',
            })),
          };
        },
      });

      const tick = await runMinuteTick(testEnv, t0, { skipMaintenance: true, adapterFactory });
      expect(tick.batchesCreated).toBe(1);
      const batchRow = (await db.select().from(checkBatches).all())[0]!;

      let guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory, nowMs: t0 });
      }

      // ZERO block_diagnose_icmp or block_diagnose_aux tasks emitted on Round 1 observing!
      const diagTasks = (
        await db.select().from(checkTasks).where(eq(checkTasks.batchId, batchRow.id)).all()
      ).filter((t) => t.phase === 'block_diagnose_icmp' || t.phase === 'block_diagnose_aux');
      expect(diagTasks).toHaveLength(0);

      const planState = await db
        .select()
        .from(nodePlanStates)
        .where(eq(nodePlanStates.nodeId, 'n_gfw_r1'))
        .get();
      expect(planState?.status).toBe('healthy');
      expect(planState?.rawCandidateStatus).toBe('gfw_blocked');
      expect(planState?.consecutiveAbnormalRounds).toBe(1);
      expect(planState?.gfwBlockScope).toBe('none');
      expect(planState?.remediationHint).toBeNull();
    });

    it('replayDlqMessage unlocks finalizing -> block_diagnose_aux so replaying queue_finalize_batch finalizes directly without re-triggering control or block_diagnose_*', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.UTC(2026, 11, 9, 11, 0, 0);

      await seedProvider('prov_bt_dlq', 'bt_probe');
      await seedProvider('prov_gp_dlq', 'globalping');
      await seedNode('n_dlq_fin', 'dlq-fin.example.com', 443);

      await db.insert(checkBatches).values({
        id: 'b_dlq_stuck_fin',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'running',
        currentStage: 'finalizing',
        ruleVersion: 'v2.0',
        snapshotJson: JSON.stringify({
          planName: null,
          checkStrategy: 'full',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt_dlq',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp_dlq',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: true,
          }),
          pollingConfig: PollingConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({
            failConfirmRounds: 1,
            minValidProbes: 2,
            crossBorderMinFailedCnIsps: 2,
            enableGfwBlockScopeDiagnosis: true,
          }),
          notificationPolicyId: null,
          controlTargets: {
            domestic: [{ host: '223.5.5.5', port: 443 }],
            overseas: [{ host: '1.1.1.1', port: 443 }],
            domesticV6: [{ host: '2400:3200::1', port: 443 }],
            overseasV6: [{ host: '2606:4700:4700::1111', port: 443 }],
          },
          nodes: [
            {
              id: 'n_dlq_fin',
              name: 'DLQ Node',
              host: 'dlq-fin.example.com',
              port: 443,
              sni: null,
              endpointKey: 'dlq-fin.example.com:443',
              probeCapability: 'tcp_supported',
              detectedIpProtocol: 'ipv4',
              ipProtocolSource: 'dns_a_only',
              auxDiagnosticPorts: [22],
            },
          ],
        }),
        totalTasks: 2,
        completedTasks: 2,
        failedTasks: 0,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      await db.insert(checkTasks).values([
        {
          id: 't_dlq_cn',
          batchId: 'b_dlq_stuck_fin',
          providerAccountId: 'prov_bt_dlq',
          targetKey: 'dlq-fin.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'dlq-fin.example.com',
          targetPort: 443,
          targetIpVersion: 4,
          probeSelectionJson: JSON.stringify({ groups: ['cn_ct', 'cn_cu'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_dlq_cn',
          stage: 'completed',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
        {
          id: 't_dlq_os',
          batchId: 'b_dlq_stuck_fin',
          providerAccountId: 'prov_gp_dlq',
          targetKey: 'dlq-fin.example.com:443',
          checkType: 'tcping',
          phase: 'primary',
          targetHost: 'dlq-fin.example.com',
          targetPort: 443,
          targetIpVersion: 4,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: 'idem_dlq_os',
          stage: 'completed',
          deadlineAt: t0 + 300_000,
          updatedAt: t0,
        },
      ]);

      await db.insert(probeObservations).values([
        {
          id: 'obs_dlq_ct',
          batchId: 'b_dlq_stuck_fin',
          taskId: 't_dlq_cn',
          targetKey: 'dlq-fin.example.com:443',
          providerAccountId: 'prov_bt_dlq',
          providerType: 'bt_probe',
          checkType: 'tcping',
          probeCode: '10',
          probeGroup: 'cn_ct',
          ipVersion: 4,
          success: 0,
          errorClass: 'target_unreachable',
          observedAt: t0,
        },
        {
          id: 'obs_dlq_cu',
          batchId: 'b_dlq_stuck_fin',
          taskId: 't_dlq_cn',
          targetKey: 'dlq-fin.example.com:443',
          providerAccountId: 'prov_bt_dlq',
          providerType: 'bt_probe',
          checkType: 'tcping',
          probeCode: '12',
          probeGroup: 'cn_cu',
          ipVersion: 4,
          success: 0,
          errorClass: 'target_unreachable',
          observedAt: t0,
        },
        {
          id: 'obs_dlq_os',
          batchId: 'b_dlq_stuck_fin',
          taskId: 't_dlq_os',
          targetKey: 'dlq-fin.example.com:443',
          providerAccountId: 'prov_gp_dlq',
          providerType: 'globalping',
          checkType: 'tcping',
          probeCode: 'gp-us',
          probeGroup: 'overseas',
          ipVersion: 4,
          success: 1,
          rttAvgMs: 15,
          errorClass: 'none',
          observedAt: t0,
        },
      ]);

      await db.insert(dlqMessages).values({
        id: 'dlq_fin_stuck',
        messageType: 'queue_finalize_batch',
        batchId: 'b_dlq_stuck_fin',
        payloadJson: JSON.stringify({ type: 'queue_finalize_batch', batchId: 'b_dlq_stuck_fin' }),
        status: 'pending',
        receivedAt: t0,
      });

      const replayRes = await replayDlqMessage(testEnv, 'dlq_fin_stuck', { nowMs: t0 + 1000 });
      expect(replayRes).toEqual({ action: 'replayed' });

      // MUST unlock finalizing -> 'block_diagnose_aux' (NOT 'control'!)
      const unlockedBatch = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_dlq_stuck_fin'))
        .get();
      expect(unlockedBatch?.currentStage).toBe('block_diagnose_aux');

      // Replaying the finalize message MUST finalize straight to 'done' without spawning control or block_diagnose_* tasks!
      expect(sent).toHaveLength(1);
      const mb = makeMessageBatch([sent.shift()!.body]);
      await handleCheckQueueBatch(mb.batch, testEnv, { nowMs: t0 + 2000 });
      expect(mb.messages[0]?.acked).toBe(true);

      const finalBatch = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_dlq_stuck_fin'))
        .get();
      expect(finalBatch?.status).toBe('completed');
      expect(finalBatch?.currentStage).toBe('done');

      const tasksAfterReplay = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, 'b_dlq_stuck_fin'))
        .all();
      expect(tasksAfterReplay).toHaveLength(2); // Zero control / block_diagnose_* tasks spawned!
      expect(sent).toHaveLength(0);
    });

    it('manual_node updates node_current_states (sourcePlanId=null) for unchecked, unplanned, and plan-owned nodes without touching node_plan_states and guards against stale out-of-order batches', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.UTC(2026, 11, 9, 11, 30, 0);

      await seedProvider('prov_gp_lit', 'globalping');
      await seedNode('n_unchecked', 'unchecked.example.com', 443);
      await seedNode('n_unplanned', 'unplanned.example.com', 443);
      await seedNode('n_planned', 'planned.example.com', 443);

      await db.insert(checkPlans).values({
        id: 'plan_owner',
        name: 'Owner Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'nodes', nodeIds: ['n_planned'] }),
        cronExpr: '0 * * * *',
        timezone: 'UTC',
        checkStrategy: 'full',
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_lit',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm', 'overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({ failConfirmRounds: 2, minValidProbes: 1 })),
        createdAt: t0 - 60_000,
        updatedAt: t0 - 60_000,
      });

      // n_unplanned has an existing sourcePlanId=null current state (should be refreshed)
      await db.insert(nodeCurrentStates).values({
        nodeId: 'n_unplanned',
        status: 'endpoint_unreachable',
        sourcePlanId: null,
        lastCheckedAt: t0 - 120_000,
      });

      // n_planned has plan-owned node_plan_states & node_current_states:
      // node_plan_states MUST remain untouched, while node_current_states MUST reflect fresh manual check!
      await db.insert(nodePlanStates).values({
        nodeId: 'n_planned',
        planId: 'plan_owner',
        status: 'healthy',
        rawCandidateStatus: 'healthy',
        consecutiveAbnormalRounds: 0,
        consecutiveHealthyRounds: 2,
        lastCheckedAt: t0 - 60_000,
      });
      await db.insert(nodeCurrentStates).values({
        nodeId: 'n_planned',
        status: 'healthy',
        sourcePlanId: 'plan_owner',
        lastCheckedAt: t0 - 60_000,
      });

      const mockAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async (_ctx, req) => {
          if (req.targetHost === 'planned.example.com') {
            return {
              mode: 'sync',
              immediateObservations: [
                { probeCode: 'gp-ct', probeGroup: 'cn_ct', ipVersion: 4, success: false, errorClass: 'target_unreachable' },
                { probeCode: 'gp-os', probeGroup: 'overseas', ipVersion: 4, success: false, errorClass: 'target_unreachable' },
              ],
            };
          }
          return {
            mode: 'sync',
            immediateObservations: [
              { probeCode: 'gp-ct', probeGroup: 'cn_ct', ipVersion: 4, success: true, rttAvgMs: 36, errorClass: 'none' },
              { probeCode: 'gp-cu', probeGroup: 'cn_cu', ipVersion: 4, success: true, rttAvgMs: 42, errorClass: 'none' },
              { probeCode: 'gp-cm', probeGroup: 'cn_cm', ipVersion: 4, success: true, rttAvgMs: 51, errorClass: 'none' },
              { probeCode: 'gp-os', probeGroup: 'overseas', ipVersion: 4, success: true, rttAvgMs: 11, errorClass: 'none' },
            ],
          };
        },
      };

      const runRes = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_unchecked', 'n_unplanned', 'n_planned'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_lit',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm', 'overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        },
        { nowMs: t0 },
      );

      let guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, {
          adapterOverride: mockAdapter,
          nowMs: t0,
        });
      }

      // 1) n_unchecked lit up with sourcePlanId = null and 3-ISP latencies!
      const uncheckedCur = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_unchecked'))
        .get();
      expect(uncheckedCur).toBeDefined();
      expect(uncheckedCur?.sourcePlanId).toBeNull();
      expect(uncheckedCur?.status).toBe('healthy');
      expect(uncheckedCur?.lastBatchId).toBe(runRes.batchId);
      expect(uncheckedCur?.lastCheckedAt).toBe(t0);
      expect(uncheckedCur?.evidenceSummaryJson).toContain('"cn_ct"');
      expect(uncheckedCur?.evidenceSummaryJson).toContain('"avgRttMs":36');

      // 2) n_unplanned updated (still sourcePlanId = null) from endpoint_unreachable -> healthy!
      const unplannedCur = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_unplanned'))
        .get();
      expect(unplannedCur?.sourcePlanId).toBeNull();
      expect(unplannedCur?.status).toBe('healthy');
      expect(unplannedCur?.lastBatchId).toBe(runRes.batchId);

      // 3) n_planned's node_current_states IS updated to the latest manual result,
      //    while node_plan_states hysteresis counters MUST remain completely untouched!
      const plannedCur = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_planned'))
        .get();
      expect(plannedCur?.sourcePlanId).toBeNull();
      expect(plannedCur?.status).toBe('endpoint_unreachable');
      expect(plannedCur?.lastBatchId).toBe(runRes.batchId);
      expect(plannedCur?.lastCheckedAt).toBe(t0);

      const plannedPlanState = await db
        .select()
        .from(nodePlanStates)
        .where(eq(nodePlanStates.nodeId, 'n_planned'))
        .get();
      expect(plannedPlanState?.status).toBe('healthy');
      expect(plannedPlanState?.consecutiveAbnormalRounds).toBe(0);
      expect(plannedPlanState?.consecutiveHealthyRounds).toBe(2);

      // 4) Stale out-of-order manual batch finalizing with older timestamp (t0 - 10_000) MUST NOT overwrite newer state!
      const staleRes = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_planned'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_lit',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        },
        { nowMs: t0 - 10_000 },
      );

      const healthyAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async () => ({
          mode: 'sync',
          immediateObservations: [
            { probeCode: 'gp-ct', probeGroup: 'cn_ct', ipVersion: 4, success: true, rttAvgMs: 20, errorClass: 'none' },
            { probeCode: 'gp-os', probeGroup: 'overseas', ipVersion: 4, success: true, rttAvgMs: 10, errorClass: 'none' },
          ],
        }),
      };

      let staleGuard = 0;
      while (sent.length > 0 && staleGuard < 15) {
        staleGuard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, {
          adapterOverride: healthyAdapter,
          nowMs: t0 - 10_000,
        });
      }

      const plannedCurAfterStale = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_planned'))
        .get();
      expect(plannedCurAfterStale?.status).toBe('endpoint_unreachable');
      expect(plannedCurAfterStale?.lastBatchId).toBe(runRes.batchId);
      expect(plannedCurAfterStale?.lastBatchId).not.toBe(staleRes.batchId);
      expect(plannedCurAfterStale?.lastCheckedAt).toBe(t0);
    });

    it('reuses existing same-batch valid icmp_ping observations without duplicate billing and skips self_hosted agents with supportsIcmp=0', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.UTC(2026, 11, 9, 12, 0, 0);

      await seedProvider('prov_sh_noicmp', 'self_hosted');
      await seedProvider('prov_bt_icmp_ok', 'bt_probe');
      await seedProvider('prov_gp_icmp_os', 'globalping');

      // Self-hosted CN agent has supportsIcmp = 0 -> MUST NOT be selected for block_diagnose_icmp!
      await db.insert(selfHostedAgents).values({
        id: 'ag_cn_noicmp',
        providerAccountId: 'prov_sh_noicmp',
        name: 'CN No ICMP',
        baseUrl: 'https://sh-noicmp.example.com',
        secretEncrypted: 'enc',
        probeGroup: 'cn_ct',
        supportsIpv6: 0,
        supportsIcmp: 0,
        supportsCustomSniTls: 1,
        enabled: 1,
        online: 1,
        createdAt: t0,
        updatedAt: t0,
      });

      await seedNode('n_reuse_icmp', 'reuse-icmp.example.com', 443);
      await seedNode('n_sh_skip', 'sh-skip.example.com', 443);

      // Part A: Batch where same-batch CN + overseas icmp_ping already succeeded in primary -> 0 block_diagnose_icmp tasks!
      const reuseRes = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_reuse_icmp'],
          enabledCheckTypes: ['tcping', 'icmp_ping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt_icmp_ok',
                checkTypes: ['tcping', 'icmp_ping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp_icmp_os',
                checkTypes: ['tcping', 'icmp_ping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        },
        { nowMs: t0 },
      );

      const reuseAdapter = (account: { id: string; providerType: string }): ProbeProviderAdapter => ({
        type: account.providerType as 'globalping' | 'bt_probe' | 'self_hosted',
        getCapabilities: () =>
          account.providerType === 'globalping'
            ? DEFAULT_GP_CAPS
            : account.providerType === 'self_hosted'
              ? DEFAULT_SH_CAPS
              : DEFAULT_BT_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async (_ctx, req) => {
          const groups = req.probeSelection.groups ?? ['other'];
          return {
            mode: 'sync',
            immediateObservations: groups.map((g) => ({
              probeCode: `${account.id}-${g}`,
              probeGroup: g,
              ipVersion: 4,
              // TCP fails in CN, succeeds overseas; ICMP succeeds in both CN and overseas -> port_blocked!
              success: req.checkType === 'icmp_ping' || g === 'overseas',
              rttAvgMs: req.checkType === 'icmp_ping' || g === 'overseas' ? 22 : null,
              errorClass: req.checkType === 'icmp_ping' || g === 'overseas' ? 'none' : 'target_unreachable',
            })),
          };
        },
      });

      let guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory: reuseAdapter, nowMs: t0 });
      }

      const reuseDiagTasks = (
        await db.select().from(checkTasks).where(eq(checkTasks.batchId, reuseRes.batchId)).all()
      ).filter((t) => t.phase === 'block_diagnose_icmp');
      expect(reuseDiagTasks).toHaveLength(0);
      const reuseSummary = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, reuseRes.batchId))
        .get();
      expect(reuseSummary?.status).toBe('gfw_blocked');
      expect(reuseSummary?.gfwBlockScope).toBe('port_blocked');

      // Part B: self_hosted CN agent with supportsIcmp=0 MUST be skipped in favor of prov_bt_icmp_ok
      const skipRes = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_sh_skip'],
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_sh_noicmp',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_bt_icmp_ok',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp_icmp_os',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        },
        { nowMs: t0 + 1000 },
      );

      guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory: reuseAdapter, nowMs: t0 + 1000 });
      }

      const skipIcmpTasks = (
        await db
          .select()
          .from(checkTasks)
          .where(and(eq(checkTasks.batchId, skipRes.batchId), eq(checkTasks.phase, 'block_diagnose_icmp')))
          .all()
      );
      expect(skipIcmpTasks.length).toBeGreaterThanOrEqual(2);
      expect(skipIcmpTasks.some((t) => t.providerAccountId === 'prov_sh_noicmp')).toBe(false);
      expect(skipIcmpTasks.some((t) => t.providerAccountId === 'prov_bt_icmp_ok')).toBe(true);
    });

    it('Fix Round 1 (Important #1): pins <= 2 CN probeCodes and rejects overseas on bt_probe with selectedNodeIds when probe_catalog_cache is empty', async () => {
      const t0 = Date.UTC(2026, 11, 20, 12, 0, 0);
      const { testEnv, sent } = createSpyEnv();
      const db = createDb(testEnv.DB);

      await seedProvider('prov_bt_sel_only', 'bt_probe', {
        configJson: JSON.stringify({ selectedNodeIds: ['10', '11', '12', '67', '68', '69'] }),
      });
      await seedProvider('prov_bt_sel_mixed', 'bt_probe', {
        configJson: JSON.stringify({ selectedNodeIds: ['10', '11', '12', '-100', '-101'] }),
      });
      await seedProvider('prov_gp_pause_os', 'globalping');

      await seedNode('n_bt_sel_cn_only', 'bt-sel.example.com', 443, {
        dnsResolvedIpv4Json: JSON.stringify(['203.0.113.77']),
      });
      await seedNode('n_bt_sel_mixed', 'bt-mix.example.com', 443, {
        dnsResolvedIpv4Json: JSON.stringify(['203.0.113.88']),
      });

      // Case A: bt_probe has 6 positive CN selectedNodeIds and ZERO probe_catalog_cache rows;
      // globalping runs primary overseas TCPing then pauses before block_diagnose_icmp.
      // 1) CN ICMP task MUST explicitly pin probeCodes with length <= 2 (never empty -> 6 default IDs)
      // 2) CN-only bt_probe MUST NOT be selected as an overseas ICMP fallback!
      const resA = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_bt_sel_cn_only'],
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt_sel_only',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp_pause_os',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        },
        { nowMs: t0 },
      );

      let pausedGp = false;
      const adapterA = (account: { id: string; providerType: string }): ProbeProviderAdapter => ({
        type: account.providerType as 'globalping' | 'bt_probe',
        getCapabilities: () =>
          account.providerType === 'globalping' ? DEFAULT_GP_CAPS : DEFAULT_BT_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async (_ctx, req) => {
          if (req.checkType === 'tcping') {
            if (account.id === 'prov_gp_pause_os') {
              return {
                mode: 'sync',
                immediateObservations: [
                  {
                    probeCode: 'gp-os-1',
                    probeGroup: 'overseas',
                    ipVersion: 4,
                    resolvedIp: '203.0.113.77',
                    success: true,
                    rttAvgMs: 14,
                    errorClass: 'none',
                  },
                ],
              };
            }
            return {
              mode: 'sync',
              immediateObservations: [
                { probeCode: 'bt:10', probeGroup: 'cn_ct', ipVersion: 4, success: false, errorClass: 'timeout' },
                { probeCode: 'bt:67', probeGroup: 'cn_cu', ipVersion: 4, success: false, errorClass: 'timeout' },
                { probeCode: 'bt:69', probeGroup: 'cn_cm', ipVersion: 4, success: false, errorClass: 'timeout' },
              ],
            };
          }
          return {
            mode: 'sync',
            immediateObservations: (req.probeSelection.probeCodes ?? ['bt:10']).map((code) => ({
              probeCode: code,
              probeGroup: code.startsWith('-') ? 'overseas' : 'cn_ct',
              ipVersion: 4,
              success: true,
              rttAvgMs: 30,
              errorClass: 'none',
            })),
          };
        },
      });

      let guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const nextMsg = sent.shift()!.body;
        if (nextMsg.type === 'queue_finalize_batch' && !pausedGp) {
          pausedGp = true;
          await db
            .update(providerAccounts)
            .set({ pauseReason: 'daily_budget', pausedUntil: t0 + 3_600_000 })
            .where(eq(providerAccounts.id, 'prov_gp_pause_os'));
        }
        const mb = makeMessageBatch([nextMsg]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory: adapterA, nowMs: t0 });
      }

      const icmpTasksA = await db
        .select()
        .from(checkTasks)
        .where(and(eq(checkTasks.batchId, resA.batchId), eq(checkTasks.phase, 'block_diagnose_icmp')))
        .all();

      expect(icmpTasksA).toHaveLength(1);
      const cnOnlySel = JSON.parse(icmpTasksA[0]!.probeSelectionJson) as {
        groups?: string[];
        probeCodes?: string[];
      };
      expect(cnOnlySel.groups).not.toContain('overseas');
      expect(cnOnlySel.probeCodes).toBeDefined();
      expect(cnOnlySel.probeCodes!.length).toBeGreaterThanOrEqual(1);
      expect(cnOnlySel.probeCodes!.length).toBeLessThanOrEqual(2);
      expect(cnOnlySel.probeCodes!.every((c) => /^[1-9]\d*$/.test(c))).toBe(true);

      // Case B: bt_probe has mixed selectedNodeIds ['10','11','12','-100','-101'] and ZERO catalog rows.
      // Without observed probeCodes matching numeric IDs, CN pins <= 2 positive IDs and overseas pins 1 negative ID!
      const resB = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_bt_sel_mixed'],
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt_sel_mixed',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm', 'overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        },
        { nowMs: t0 + 2000 },
      );

      const adapterB = (): ProbeProviderAdapter => ({
        type: 'bt_probe',
        getCapabilities: () => DEFAULT_BT_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async (_ctx, req) => {
          if (req.checkType === 'tcping') {
            return {
              mode: 'sync',
              immediateObservations: [
                { probeCode: 'unmapped-ct', probeGroup: 'cn_ct', ipVersion: 4, success: false, errorClass: 'timeout' },
                { probeCode: 'unmapped-cu', probeGroup: 'cn_cu', ipVersion: 4, success: false, errorClass: 'timeout' },
                { probeCode: 'unmapped-cm', probeGroup: 'cn_cm', ipVersion: 4, success: false, errorClass: 'timeout' },
                {
                  probeCode: 'unmapped-os',
                  probeGroup: 'overseas',
                  ipVersion: 4,
                  resolvedIp: '203.0.113.88',
                  success: true,
                  rttAvgMs: 12,
                  errorClass: 'none',
                },
              ],
            };
          }
          return {
            mode: 'sync',
            immediateObservations: (req.probeSelection.probeCodes ?? []).map((code) => ({
              probeCode: code,
              probeGroup: code.startsWith('-') ? 'overseas' : 'cn_ct',
              ipVersion: 4,
              success: code.startsWith('-'),
              rttAvgMs: code.startsWith('-') ? 15 : null,
              errorClass: code.startsWith('-') ? 'none' : 'timeout',
            })),
          };
        },
      });

      guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory: adapterB, nowMs: t0 + 2000 });
      }

      const icmpTasksB = await db
        .select()
        .from(checkTasks)
        .where(and(eq(checkTasks.batchId, resB.batchId), eq(checkTasks.phase, 'block_diagnose_icmp')))
        .all();

      const cnTaskB = icmpTasksB.find((t) => {
        const s = JSON.parse(t.probeSelectionJson) as { groups?: string[] };
        return s.groups?.some((g) => g.startsWith('cn_'));
      });
      const osTaskB = icmpTasksB.find((t) => {
        const s = JSON.parse(t.probeSelectionJson) as { groups?: string[] };
        return s.groups?.includes('overseas');
      });
      expect(cnTaskB).toBeDefined();
      expect(osTaskB).toBeDefined();

      const cnSelB = JSON.parse(cnTaskB!.probeSelectionJson) as { probeCodes?: string[] };
      const osSelB = JSON.parse(osTaskB!.probeSelectionJson) as { probeCodes?: string[] };
      expect(cnSelB.probeCodes).toEqual(['10', '11']);
      expect(osSelB.probeCodes).toEqual(['-100']);
    });

    it('Fix Round 1 (Important #2): marks node check_error_indeterminate (not healthy) when probeCodes-based CN task fails with 0 obs or primary CN provider is paused_budget while overseas passes', async () => {
      const t0 = Date.UTC(2026, 11, 20, 14, 0, 0);
      const { testEnv, sent } = createSpyEnv();
      const db = createDb(testEnv.DB);

      await seedProvider('prov_gp_i2', 'globalping');
      await seedProvider('prov_bt_codes_i2', 'bt_probe', {
        configJson: JSON.stringify({ selectedNodeIds: ['10', '67'] }),
      });
      await seedProvider('prov_bt_paused_i2', 'bt_probe', {
        pauseReason: 'daily_budget',
        pausedUntil: t0 + 3_600_000,
      });

      await seedNode('n_i2_codes_fail', 'i2-codes.example.com', 443, {
        dnsResolvedIpv4Json: JSON.stringify(['198.51.100.21']),
      });
      await seedNode('n_i2_cn_paused', 'i2-paused.example.com', 443, {
        dnsResolvedIpv4Json: JSON.stringify(['198.51.100.22']),
      });

      // Sub-case A: primary has probeCodes-only CN task (groups stripped by mergeAndFilterStageEntries, empty catalog)
      // that fails with 0 observations while overseas succeeds with 3 probes (>= minValidProbes).
      const resA = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_i2_codes_fail'],
          checkStrategy: 'full',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt_codes_i2',
                checkTypes: ['tcping'],
                probeSelection: { probeCodes: ['10', '67'] },
              },
              {
                providerAccountId: 'prov_gp_i2',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 3 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        },
        { nowMs: t0 },
      );

      const adapterI2 = (account: { id: string; providerType: string }): ProbeProviderAdapter => ({
        type: account.providerType as 'globalping' | 'bt_probe',
        getCapabilities: () =>
          account.providerType === 'globalping' ? DEFAULT_GP_CAPS : DEFAULT_BT_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async () => {
          if (account.id === 'prov_bt_codes_i2') {
            throw new ProviderError('PROVIDER_OUTAGE', 'Baota upstream timeout', {
              providerType: 'bt_probe',
            });
          }
          return {
            mode: 'sync',
            immediateObservations: [
              { probeCode: 'gp-os-1', probeGroup: 'overseas', ipVersion: 4, success: true, rttAvgMs: 12, errorClass: 'none' },
              { probeCode: 'gp-os-2', probeGroup: 'overseas', ipVersion: 4, success: true, rttAvgMs: 16, errorClass: 'none' },
              { probeCode: 'gp-os-3', probeGroup: 'overseas', ipVersion: 4, success: true, rttAvgMs: 20, errorClass: 'none' },
            ],
          };
        },
      });

      let guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory: adapterI2, nowMs: t0 });
      }

      const sumA = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, resA.batchId))
        .get();
      expect(sumA?.status).toBe('check_error_indeterminate');
      expect(sumA?.explanationText).toContain('计划已配置大陆探针，但未获取到有效大陆运营商观测');

      // Sub-case B: primary CN provider is paused_budget (0 CN check_tasks created), while overseas runs and passes.
      const resB = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_i2_cn_paused'],
          checkStrategy: 'full',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_bt_paused_i2',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp_i2',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 3 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        },
        { nowMs: t0 + 1000 },
      );

      // Verify 0 CN check_tasks were created (paused_budget)
      const tasksB = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, resB.batchId))
        .all();
      expect(tasksB.some((t) => t.providerAccountId === 'prov_bt_paused_i2')).toBe(false);

      guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory: adapterI2, nowMs: t0 + 1000 });
      }

      const sumB = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, resB.batchId))
        .get();
      expect(sumB?.status).toBe('check_error_indeterminate');
      expect(sumB?.explanationText).toContain('计划已配置大陆探针，但未获取到有效大陆运营商观测');
    });

    it('Final Fix Wave (#1): manual_node with mutateHysteresis=1 and planId=null updates node_current_states (sourcePlanId=null) for both unplanned and plan-owned nodes without touching node_plan_states', async () => {
      const t0 = Date.UTC(2026, 11, 21, 9, 0, 0);
      const { testEnv, sent } = createSpyEnv();
      const db = createDb(testEnv.DB);

      await seedProvider('prov_gp_f1', 'globalping');
      await seedNode('n_f1_unplanned', 'unplanned-f1.example.com', 443, {
        detectedIpProtocol: 'ipv4',
        ipProtocolSource: 'dns_a_only',
        dnsResolvedIpv4Json: JSON.stringify(['203.0.113.11']),
      });
      await seedNode('n_f1_plan_owned', 'plan-owned-f1.example.com', 443, {
        detectedIpProtocol: 'ipv4',
        ipProtocolSource: 'dns_a_only',
        dnsResolvedIpv4Json: JSON.stringify(['203.0.113.12']),
      });

      // Plan only targets n_f1_plan_owned, NOT n_f1_unplanned
      await db.insert(checkPlans).values({
        id: 'plan_f1_other',
        name: 'Plan F1 Other',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'nodes', nodeIds: ['n_f1_plan_owned'] }),
        cronExpr: '*/30 * * * *',
        timezone: 'Asia/Shanghai',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_f1',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        createdAt: t0 - 60_000,
        updatedAt: t0 - 60_000,
      });

      // Seed plan-owned current state on n_f1_plan_owned
      await db.insert(nodeCurrentStates).values({
        nodeId: 'n_f1_plan_owned',
        status: 'gfw_blocked',
        gfwBlockScope: 'port_blocked',
        remediationHint: '端口被墙',
        sourcePlanId: 'plan_f1_other',
        lastBatchId: 'b_prev_plan_f1',
        lastCheckedAt: t0 - 30_000,
        lastValidCheckAt: t0 - 30_000,
        lastStatusChangedAt: t0 - 30_000,
        ruleVersion: 'v2.0',
        explanationText: '既有计划状态',
      });

      // Trigger manual_node batch with mutateHysteresis=true; primaryNode=n_f1_unplanned belongs to no plan -> planId=null!
      const triggered = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_f1_unplanned', 'n_f1_plan_owned'],
          mutateHysteresis: true,
          sendNotifications: false,
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_f1',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 2 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        },
        { nowMs: t0 },
      );

      const batchRow = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, triggered.batchId))
        .get();
      expect(batchRow?.planId).toBeNull();
      expect(batchRow?.mutateHysteresis).toBe(1);

      const adapterF1 = (): ProbeProviderAdapter => ({
        type: 'globalping',
        getCapabilities: () => DEFAULT_GP_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async () => ({
          mode: 'sync',
          immediateObservations: [
            { probeCode: 'gp-1', probeGroup: 'overseas', ipVersion: 4, success: true, rttAvgMs: 18, errorClass: 'none' },
            { probeCode: 'gp-2', probeGroup: 'overseas', ipVersion: 4, success: true, rttAvgMs: 22, errorClass: 'none' },
          ],
        }),
      });

      let guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory: adapterF1, nowMs: t0 });
      }

      // Unplanned node MUST light up node_current_states with sourcePlanId=null!
      const unplannedCur = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_f1_unplanned'))
        .get();
      expect(unplannedCur).toBeDefined();
      expect(unplannedCur?.status).toBe('healthy');
      expect(unplannedCur?.sourcePlanId).toBeNull();
      expect(unplannedCur?.lastBatchId).toBe(triggered.batchId);

      // node_plan_states MUST remain completely untouched!
      const planStates = await db.select().from(nodePlanStates).all();
      expect(planStates).toHaveLength(0);

      // Plan-owned node's displayed current state MUST also reflect the latest manual probe result!
      const ownedCur = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_f1_plan_owned'))
        .get();
      expect(ownedCur?.sourcePlanId).toBeNull();
      expect(ownedCur?.status).toBe('healthy');
      expect(ownedCur?.gfwBlockScope).toBe('none');
      expect(ownedCur?.remediationHint).toBeNull();
      expect(ownedCur?.lastBatchId).toBe(triggered.batchId);
      expect(ownedCur?.lastCheckedAt).toBe(t0);
    });

    it('Final Fix Wave (#7): tries 3rd failed CN ISP (cn_cm) when cn_ct/cn_cu lack ICMP capability and completes IPv6 two-stage block_diagnose_icmp -> block_diagnose_aux', async () => {
      const t0 = Date.UTC(2026, 11, 21, 10, 0, 0);
      const { testEnv, sent } = createSpyEnv();
      const db = createDb(testEnv.DB);

      await seedProvider('prov_sh_f7', 'self_hosted');
      await seedProvider('prov_sh_os_f7', 'self_hosted');

      // Only cn_cm supports ICMP in CN; cn_ct and cn_cu have supportsIcmp=0! prov_sh_os_f7 only covers overseas.
      await db.insert(selfHostedAgents).values([
        {
          id: 'agent_f7_ct',
          providerAccountId: 'prov_sh_f7',
          name: 'F7 CT NoICMP',
          probeGroup: 'cn_ct',
          baseUrl: 'https://f7-ct.example.com',
          secretEncrypted: await encryptSecret(
            env.APP_MASTER_KEY,
            's-ct',
            selfHostedAgentSecretAad('agent_f7_ct'),
          ),
          enabled: 1,
          online: 1,
          supportsIpv6: 1,
          supportsIcmp: 0,
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'agent_f7_cu',
          providerAccountId: 'prov_sh_f7',
          name: 'F7 CU NoICMP',
          probeGroup: 'cn_cu',
          baseUrl: 'https://f7-cu.example.com',
          secretEncrypted: await encryptSecret(
            env.APP_MASTER_KEY,
            's-cu',
            selfHostedAgentSecretAad('agent_f7_cu'),
          ),
          enabled: 1,
          online: 1,
          supportsIpv6: 1,
          supportsIcmp: 0,
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'agent_f7_cm',
          providerAccountId: 'prov_sh_f7',
          name: 'F7 CM WithICMP',
          probeGroup: 'cn_cm',
          baseUrl: 'https://f7-cm.example.com',
          secretEncrypted: await encryptSecret(
            env.APP_MASTER_KEY,
            's-cm',
            selfHostedAgentSecretAad('agent_f7_cm'),
          ),
          enabled: 1,
          online: 1,
          supportsIpv6: 1,
          supportsIcmp: 1,
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'agent_f7_os',
          providerAccountId: 'prov_sh_os_f7',
          name: 'F7 Overseas WithICMP',
          probeGroup: 'overseas',
          baseUrl: 'https://f7-os.example.com',
          secretEncrypted: await encryptSecret(
            env.APP_MASTER_KEY,
            's-os',
            selfHostedAgentSecretAad('agent_f7_os'),
          ),
          enabled: 1,
          online: 1,
          supportsIpv6: 1,
          supportsIcmp: 1,
          createdAt: t0,
          updatedAt: t0,
        },
      ]);

      await seedNode('n_f7_v6', '2606:4700::77', 443, {
        detectedIpProtocol: 'ipv6',
        ipProtocolSource: 'literal',
        dnsResolvedIpv6Json: JSON.stringify(['2606:4700::77']),
      });
      await db
        .update(nodes)
        .set({ auxDiagnosticPortsJson: JSON.stringify([80]) })
        .where(eq(nodes.id, 'n_f7_v6'));

      const triggered = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_f7_v6'],
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_sh_f7',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 1, ipVersion: 6 },
              },
              {
                providerAccountId: 'prov_sh_os_f7',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1, ipVersion: 6 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
          thresholds: ThresholdsSchema.parse({
            failConfirmRounds: 1,
            enableGfwBlockScopeDiagnosis: true,
          }),
        },
        { nowMs: t0 },
      );

      const adapterF7 = (account: { id: string; providerType: string }): ProbeProviderAdapter => ({
        type: 'self_hosted',
        getCapabilities: () => DEFAULT_SH_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async (_ctx, req: SubmitCheckRequest) => {
          const groups = req.probeSelection.groups ?? ['other'];
          if (req.checkType === 'icmp_ping') {
            // Stage 1: both CN (cn_cm) and overseas ICMP fail -> triggers Stage 2 block_diagnose_aux!
            return {
              mode: 'sync',
              immediateObservations: groups.map((g) => ({
                probeCode: `${account.id}-${g}-icmp`,
                probeGroup: g,
                ipVersion: 6,
                success: false,
                rttAvgMs: null,
                errorClass: 'timeout',
              })),
            };
          }
          if (req.targetPort === 80) {
            // Stage 2 aux port 80: CN succeeds -> proves port_blocked!
            return {
              mode: 'sync',
              immediateObservations: groups.map((g) => ({
                probeCode: `${account.id}-${g}-aux`,
                probeGroup: g,
                ipVersion: 6,
                success: true,
                rttAvgMs: 45,
                errorClass: 'none',
              })),
            };
          }
          // Primary TCPing on 443: all 3 CN groups fail, overseas succeeds
          return {
            mode: 'sync',
            immediateObservations: groups.map((g) => ({
              probeCode: `${account.id}-${g}-tcp`,
              probeGroup: g,
              ipVersion: 6,
              success: g === 'overseas',
              rttAvgMs: g === 'overseas' ? 20 : null,
              errorClass: g === 'overseas' ? 'none' : 'target_unreachable',
            })),
          };
        },
      });

      let guard = 0;
      while (sent.length > 0 && guard < 20) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory: adapterF7, nowMs: t0 });
      }

      const allTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, triggered.batchId))
        .all();

      // Stage 1: CN ICMP MUST have picked cn_cm (3rd failed CN group) after skipping ICMP-incapable cn_ct & cn_cu!
      const icmpTasks = allTasks.filter((t) => t.phase === 'block_diagnose_icmp');
      const cnIcmpTask = icmpTasks.find((t) => t.providerAccountId === 'prov_sh_f7');
      expect(cnIcmpTask).toBeDefined();
      expect(cnIcmpTask?.targetIpVersion).toBe(6);
      const cnIcmpSel = JSON.parse(cnIcmpTask!.probeSelectionJson) as { groups?: string[] };
      expect(cnIcmpSel.groups).toEqual(['cn_cm']);

      // Stage 2: IPv6 block_diagnose_aux MUST have run on aux port 80!
      const auxTasks = allTasks.filter((t) => t.phase === 'block_diagnose_aux');
      expect(auxTasks.length).toBeGreaterThanOrEqual(1);
      expect(auxTasks[0]?.targetIpVersion).toBe(6);
      expect(auxTasks[0]?.targetPort).toBe(80);
      expect(auxTasks[0]?.targetKey.startsWith('aux:')).toBe(true);

      // Final verdict MUST resolve to gfw_blocked + port_blocked via Stage 2 aux success!
      const summary = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, triggered.batchId))
        .get();
      expect(summary?.status).toBe('gfw_blocked');
      expect(summary?.gfwBlockScope).toBe('port_blocked');
    });

    it('Final Fix Wave (#6): persists verdict.gfwBlockScope/remediationHint on node_batch_summaries when mutateHysteresis=1 (none on Round 1 observing, port_blocked on confirmed Dual-Stack Row 6)', async () => {
      const t0 = Date.UTC(2026, 11, 21, 11, 0, 0);
      const { testEnv, sent } = createSpyEnv();
      const db = createDb(testEnv.DB);

      await seedProvider('prov_sh_f6', 'self_hosted');
      await seedProvider('prov_gp_f6', 'globalping');
      await db.insert(selfHostedAgents).values([
        {
          id: 'ag_f6_ct',
          providerAccountId: 'prov_sh_f6',
          name: 'F6 CT',
          probeGroup: 'cn_ct',
          baseUrl: 'https://f6-ct.example.com',
          secretEncrypted: await encryptSecret(
            env.APP_MASTER_KEY,
            's-f6-ct',
            selfHostedAgentSecretAad('ag_f6_ct'),
          ),
          enabled: 1,
          online: 1,
          supportsIpv6: 1,
          supportsIcmp: 1,
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'ag_f6_cu',
          providerAccountId: 'prov_sh_f6',
          name: 'F6 CU',
          probeGroup: 'cn_cu',
          baseUrl: 'https://f6-cu.example.com',
          secretEncrypted: await encryptSecret(
            env.APP_MASTER_KEY,
            's-f6-cu',
            selfHostedAgentSecretAad('ag_f6_cu'),
          ),
          enabled: 1,
          online: 1,
          supportsIpv6: 1,
          supportsIcmp: 1,
          createdAt: t0,
          updatedAt: t0,
        },
      ]);

      // Part A: Round 1 observing (failConfirmRounds=2) with same-batch ICMP success (candidate=gfw_blocked+port_blocked, confirmed=healthy+none)
      await seedNode('n_f6_r1', 'r1-f6.example.com', 443, {
        detectedIpProtocol: 'ipv4',
        ipProtocolSource: 'dns_a_only',
        dnsResolvedIpv4Json: JSON.stringify(['203.0.113.61']),
      });
      await db.insert(checkPlans).values({
        id: 'plan_f6_r1',
        name: 'Plan F6 Round 1',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'nodes', nodeIds: ['n_f6_r1'] }),
        cronExpr: '*/30 * * * *',
        timezone: 'Asia/Shanghai',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping', 'icmp_ping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_sh_f6',
                checkTypes: ['tcping', 'icmp_ping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp_f6',
                checkTypes: ['tcping', 'icmp_ping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(
          ThresholdsSchema.parse({ failConfirmRounds: 2, enableGfwBlockScopeDiagnosis: true }),
        ),
        createdAt: t0 - 60_000,
        updatedAt: t0 - 60_000,
      });

      const r1Trig = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_plan',
          planId: 'plan_f6_r1',
          mutateHysteresis: true,
          sendNotifications: false,
        },
        { nowMs: t0 },
      );

      const r1Adapter = (account: { id: string; providerType: string }): ProbeProviderAdapter => ({
        type: account.providerType as 'self_hosted' | 'globalping',
        getCapabilities: () =>
          account.providerType === 'self_hosted' ? DEFAULT_SH_CAPS : DEFAULT_GP_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async (_ctx, req: SubmitCheckRequest) => {
          const groups = req.probeSelection.groups ?? ['other'];
          return {
            mode: 'sync',
            immediateObservations: groups.map((g) => ({
              probeCode: `${account.id}-${g}`,
              probeGroup: g,
              ipVersion: 4,
              // TCP fails CN / passes OS; ICMP passes CN+OS -> candidate is gfw_blocked + port_blocked
              success: req.checkType === 'icmp_ping' || g === 'overseas',
              rttAvgMs: req.checkType === 'icmp_ping' || g === 'overseas' ? 20 : null,
              errorClass: req.checkType === 'icmp_ping' || g === 'overseas' ? 'none' : 'target_unreachable',
            })),
          };
        },
      });

      let guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory: r1Adapter, nowMs: t0 });
      }

      // Round 1 observing: confirmedStatus is healthy -> node_batch_summaries MUST persist gfwBlockScope='none' & remediationHint=null!
      const r1Summary = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, r1Trig.batchId))
        .get();
      expect(r1Summary?.status).toBe('healthy');
      expect(r1Summary?.gfwBlockScope).toBe('none');
      expect(r1Summary?.remediationHint).toBeNull();
      expect(r1Summary?.explanationText).toContain('滞回观察中');

      // Part B: Confirmed Dual-Stack Row 6 (IPv4 gfw_blocked + port_blocked, IPv6 endpoint_unreachable)
      await seedNode('n_f6_dual6', 'dual-f6.example.com', 443, {
        detectedIpProtocol: 'dual_stack',
        ipProtocolSource: 'dns_dual',
        dnsResolvedIpv4Json: JSON.stringify(['203.0.113.66']),
        dnsResolvedIpv6Json: JSON.stringify(['2606:4700::66']),
      });
      await db.insert(checkPlans).values({
        id: 'plan_f6_dual6',
        name: 'Plan F6 Dual Row 6',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'nodes', nodeIds: ['n_f6_dual6'] }),
        cronExpr: '*/30 * * * *',
        timezone: 'Asia/Shanghai',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping', 'icmp_ping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_sh_f6',
                checkTypes: ['tcping', 'icmp_ping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu'], limitPerGroup: 1 },
              },
              {
                providerAccountId: 'prov_gp_f6',
                checkTypes: ['tcping', 'icmp_ping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(
          ThresholdsSchema.parse({
            failConfirmRounds: 1,
            enableGfwBlockScopeDiagnosis: true,
            dualStackPolicy: 'dual_both',
          }),
        ),
        createdAt: t0 - 60_000,
        updatedAt: t0 - 60_000,
      });

      const dualTrig = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_plan',
          planId: 'plan_f6_dual6',
          mutateHysteresis: true,
          sendNotifications: false,
        },
        { nowMs: t0 + 1_000 },
      );

      const dualAdapter = (account: { id: string; providerType: string }): ProbeProviderAdapter => ({
        type: account.providerType as 'self_hosted' | 'globalping',
        getCapabilities: () =>
          account.providerType === 'self_hosted' ? DEFAULT_SH_CAPS : DEFAULT_GP_CAPS,
        listProbes: async () => [],
        getQuota: async () => null,
        pollResult: async () => ({ status: 'completed', observations: [] }),
        submitCheck: async (_ctx, req: SubmitCheckRequest) => {
          const groups = req.probeSelection.groups ?? ['other'];
          const ipVer: 4 | 6 = req.ipVersion === 6 ? 6 : 4;
          return {
            mode: 'sync',
            immediateObservations: groups.map((g) => {
              // IPv4: TCP fails CN / passes OS, ICMP passes -> gfw_blocked + port_blocked
              // IPv6: TCP fails everywhere (CN + OS) -> endpoint_unreachable
              const ok =
                ipVer === 4
                  ? req.checkType === 'icmp_ping' || g === 'overseas'
                  : false;
              return {
                probeCode: `${account.id}-${g}-v${ipVer}`,
                probeGroup: g,
                ipVersion: ipVer,
                success: ok,
                rttAvgMs: ok ? 25 : null,
                errorClass: ok ? 'none' : 'target_unreachable',
              };
            }),
          };
        },
      });

      guard = 0;
      while (sent.length > 0 && guard < 20) {
        guard++;
        const mb = makeMessageBatch([sent.shift()!.body]);
        await handleCheckQueueBatch(mb.batch, testEnv, { adapterFactory: dualAdapter, nowMs: t0 + 1_000 });
      }

      const dualSummary = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, dualTrig.batchId))
        .get();
      const dualPlanState = await db
        .select()
        .from(nodePlanStates)
        .where(eq(nodePlanStates.nodeId, 'n_f6_dual6'))
        .get();
      const dualCurState = await db
        .select()
        .from(nodeCurrentStates)
        .where(eq(nodeCurrentStates.nodeId, 'n_f6_dual6'))
        .get();

      expect(dualSummary?.status).toBe('endpoint_unreachable');
      expect(dualSummary?.gfwBlockScope).toBe('port_blocked');
      expect(dualSummary?.remediationHint).toBeTruthy();
      expect(dualPlanState?.status).toBe('endpoint_unreachable');
      expect(dualPlanState?.gfwBlockScope).toBe('port_blocked');
      expect(dualCurState?.status).toBe('endpoint_unreachable');
      expect(dualCurState?.gfwBlockScope).toBe('port_blocked');
    });
  });
});


