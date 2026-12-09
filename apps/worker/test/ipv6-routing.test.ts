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
import { createApiApp } from '../src/api/app';
import { createDb } from '../src/db/client';
import {
  adminSessions,
  appSettings,
  checkBatches,
  checkPlans,
  checkTasks,
  nodeBatchSummaries,
  nodeCurrentStates,
  nodes,
  notificationChannels,
  notificationLogs,
  notificationPolicies,
  probeCatalogCache,
  probeObservations,
  providerAccounts,
  selfHostedAgents,
  subscriptions,
} from '../src/db/schema';
import { BtProbeAdapter } from '../src/providers/bt-probe';
import { GlobalpingAdapter } from '../src/providers/globalping';
import { getProviderAdapter } from '../src/providers/registry';
import {
  getSelfHostedIpv6AvailableGroups,
  hasSelfHostedIpv6AgentForGroup,
  SelfHostedFleetAdapter,
} from '../src/providers/self-hosted';
import {
  type ProbeProviderAdapter,
  type ProviderCapabilities,
  type SubmitCheckRequest,
} from '../src/providers/types';
import { handleCheckQueueBatch, type QueuePayload } from '../src/queue/consumer';
import {
  DEFAULT_CONTROL_TARGETS,
  estimateQueueMessageSubrequests,
  handleDnsRefresh,
  loadRuntimeSettings,
  routeTaskForIpVersion,
  type RoutingProbeCatalogEntry,
  type RoutingProviderAccount,
  type RoutingSelfHostedAgent,
} from '../src/queue/handlers';
import {
  runQuietHoursMorningDigests,
  triggerSystemAlertOncePerUtcDay,
} from '../src/scheduler/cron-workflows';
import { runMinuteTick, triggerManualBatch } from '../src/scheduler/tick';
import { encryptSecret, sha256Hex } from '../src/security/crypto';
import { applyInitialMigration } from './helpers/migrate';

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

function makeMessageBatch<T>(bodies: T[], queueName = 'nodecheck-check-queue') {
  const messages = bodies.map((body, idx) => {
    const msg = {
      id: `msg_${idx + 1}`,
      timestamp: new Date(),
      body,
      attempts: 1,
      acked: false,
      retried: false,
      retryDelaySeconds: undefined as number | undefined,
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

function makeDohFetch(
  records: Record<string, { a?: string[]; aaaa?: string[]; ttl?: number; status?: number }>,
): { fetchImpl: typeof fetch; getCallCount: () => number; calledHosts: string[] } {
  let calls = 0;
  const calledHosts: string[] = [];

  const fetchImpl: typeof fetch = async (input) => {
    calls += 1;
    const url = new URL(String(input));
    const name = (url.searchParams.get('name') ?? '').toLowerCase();
    const type = (url.searchParams.get('type') ?? 'A').toUpperCase();
    calledHosts.push(`${name}:${type}`);

    const entry = records[name];
    if (!entry) {
      return new Response(JSON.stringify({ Status: 3, Answer: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/dns-json' },
      });
    }
    const status = entry.status ?? 0;
    const ttl = entry.ttl ?? 600;
    if (status !== 0) {
      return new Response(JSON.stringify({ Status: status }), {
        status: 200,
        headers: { 'Content-Type': 'application/dns-json' },
      });
    }
    const answers =
      type === 'AAAA'
        ? (entry.aaaa ?? []).map((ip) => ({ name, type: 28, TTL: ttl, data: ip }))
        : (entry.a ?? []).map((ip) => ({ name, type: 1, TTL: ttl, data: ip }));
    return new Response(JSON.stringify({ Status: 0, Answer: answers }), {
      status: 200,
      headers: { 'Content-Type': 'application/dns-json' },
    });
  };

  return { fetchImpl, getCallCount: () => calls, calledHosts };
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
  returnsConnectedIp: true,
  supportsIdempotencyKey: true,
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
  recommendedMinPollSec: 0,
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
    'app_settings',
  ];
  for (const table of tables) {
    await env.DB.prepare(`DELETE FROM ${table}`).run();
  }
}

async function seedProvider(
  id: string,
  providerType: 'globalping' | 'bt_probe' | 'self_hosted' | 'tcptest',
  overrides: Partial<typeof providerAccounts.$inferInsert> = {},
): Promise<void> {
  const db = createDb(env.DB);
  const now = 1_765_000_000_000;
  const caps =
    providerType === 'globalping'
      ? DEFAULT_GP_CAPS
      : providerType === 'self_hosted'
        ? DEFAULT_SH_CAPS
        : DEFAULT_BT_CAPS;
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

describe('Task 3: IPv6 adapter execution, per-group fallback routing & 32-subrequest Cron budget', () => {
  beforeEach(async () => {
    await clearAllTables();
  });

  describe('1. Adapter IPv6 execution (BtProbe literal_pass_through / disabled, Globalping, SelfHosted)', () => {
    it('passes DoH resolvedTargetIp literal to bt_probe host in literal_pass_through mode and filters to ipv6SupportedProbeCodes', async () => {
      let requestedUrl = '';
      const adapter = new BtProbeAdapter({
        apiKey: 'bt_k',
        ipv6Mode: 'literal_pass_through',
        ipv6SupportedProbeCodes: ['7'],
        cachedProbes: [
          { probeCode: '7', displayName: '河北电信', probeGroup: 'cn_ct', supportsIpv6: true, online: true },
          { probeCode: '8', displayName: '河北移动', probeGroup: 'cn_cm', supportsIpv6: false, online: true },
        ],
        fetchImpl: async (input) => {
          requestedUrl = String(input);
          return new Response(JSON.stringify({ error_code: 0, data: { id: 't1', max_node: 1 } }));
        },
      });
      await adapter.submitCheck(
        { signal: AbortSignal.timeout(5000) },
        {
          idempotencyKey: 'k_v6',
          checkType: 'tcping',
          targetHost: 'v6.example.com',
          targetPort: 443,
          ipVersion: 6,
          resolvedTargetIp: '2001:db8::9',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      );
      expect(requestedUrl).toContain(encodeURIComponent('2001:db8::9'));
      expect(requestedUrl).not.toContain('v6.example.com');
      expect(requestedUrl).toContain('node_ids=7');
    });

    it('throws PROBE_UNAVAILABLE (0 fetch) for bt_probe ipv6Mode=disabled or missing IPv6 probes/literal, while preserving IPv4 selectedNodeIds', async () => {
      let fetchCalls = 0;
      const countingFetch: typeof fetch = async (input) => {
        fetchCalls += 1;
        return new Response(
          JSON.stringify({ error_code: 0, data: { id: `t_${fetchCalls}`, max_node: 2 } }),
          { status: 200 },
        );
      };

      // Default ipv6Mode='disabled' MUST reject ipVersion=6 without calling upstream
      const disabledAdapter = new BtProbeAdapter({
        apiKey: 'bt_k',
        defaultProbeCodes: ['10', '11'],
        fetchImpl: countingFetch,
      });
      await expect(
        disabledAdapter.submitCheck(
          {},
          {
            idempotencyKey: 'k_dis_v6',
            checkType: 'tcping',
            targetHost: 'v6.example.com',
            targetPort: 443,
            ipVersion: 6,
            resolvedTargetIp: '2001:db8::9',
            probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
            timeoutMs: 5000,
          },
        ),
      ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });
      expect(fetchCalls).toBe(0);

      // IPv4 request on the same adapter still uses defaultProbeCodes untouched!
      let capturedV4Url = '';
      const v4Adapter = new BtProbeAdapter({
        apiKey: 'bt_k',
        defaultProbeCodes: ['10', '11'],
        ipv6Mode: 'literal_pass_through',
        ipv6SupportedProbeCodes: ['7'],
        fetchImpl: async (input) => {
          capturedV4Url = String(input);
          return new Response(JSON.stringify({ error_code: 0, data: { id: 't_v4', max_node: 2 } }));
        },
      });
      await v4Adapter.submitCheck(
        {},
        {
          idempotencyKey: 'k_v4',
          checkType: 'tcping',
          targetHost: 'v4.example.com',
          targetPort: 443,
          ipVersion: 4,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      );
      expect(capturedV4Url).toContain('host=v4.example.com');
      expect(capturedV4Url).toContain('node_ids=10,11');

      // literal_pass_through with EMPTY ipv6SupportedProbeCodes & no supportsIpv6 cached probes -> PROBE_UNAVAILABLE
      const emptyV6Probes = new BtProbeAdapter({
        apiKey: 'bt_k',
        ipv6Mode: 'literal_pass_through',
        ipv6SupportedProbeCodes: [],
        cachedProbes: [{ probeCode: '8', probeGroup: 'cn_cm', supportsIpv6: false, online: true }],
        fetchImpl: countingFetch,
      });
      await expect(
        emptyV6Probes.submitCheck(
          {},
          {
            idempotencyKey: 'k_no_v6_probes',
            checkType: 'tcping',
            targetHost: 'v6.example.com',
            targetPort: 443,
            ipVersion: 6,
            resolvedTargetIp: '2001:db8::9',
            probeSelection: { groups: ['cn_cm'], limitPerGroup: 1 },
            timeoutMs: 5000,
          },
        ),
      ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });
      expect(fetchCalls).toBe(0);

      // literal_pass_through with missing resolvedTargetIp on domain targetHost -> PROBE_UNAVAILABLE
      const missingLiteral = new BtProbeAdapter({
        apiKey: 'bt_k',
        ipv6Mode: 'literal_pass_through',
        ipv6SupportedProbeCodes: ['7'],
        cachedProbes: [{ probeCode: '7', probeGroup: 'cn_ct', supportsIpv6: false, online: true }],
        fetchImpl: countingFetch,
      });
      await expect(
        missingLiteral.submitCheck(
          {},
          {
            idempotencyKey: 'k_missing_lit',
            checkType: 'tcping',
            targetHost: 'v6.example.com',
            targetPort: 443,
            ipVersion: 6,
            resolvedTargetIp: null,
            probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
            timeoutMs: 5000,
          },
        ),
      ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });
      expect(fetchCalls).toBe(0);
    });

    it('wires config.ipv6Mode and config.ipv6SupportedProbeCodes from D1 via getProviderAdapter', async () => {
      const db = createDb(env.DB);
      const now = 1_765_000_000_000;
      const enc = await encryptSecret(
        env.APP_MASTER_KEY,
        'bt_registry_key',
        'provider_accounts:prov_bt_reg:credentials',
      );
      await seedProvider('prov_bt_reg', 'bt_probe', {
        credentialsEncrypted: enc,
        configJson: JSON.stringify({
          selectedNodeIds: ['10', '11'],
          ipv6Mode: 'literal_pass_through',
          ipv6SupportedProbeCodes: ['bt:7'],
        }),
      });
      await db.insert(probeCatalogCache).values([
        {
          id: 'pc_bt_7',
          providerAccountId: 'prov_bt_reg',
          probeCode: '7',
          displayName: '河北电信',
          probeGroup: 'cn_ct',
          supportsIpv6: 0,
          online: 1,
          syncedAt: now,
        },
      ]);

      let capturedUrl = '';
      const account = (
        await db.select().from(providerAccounts).where(eq(providerAccounts.id, 'prov_bt_reg')).get()
      )!;
      const adapter = await getProviderAdapter(account, {
        masterKey: env.APP_MASTER_KEY,
        db,
        fetchImpl: async (input) => {
          capturedUrl = String(input);
          return new Response(JSON.stringify({ error_code: 0, data: { id: 'reg_v6', max_node: 1 } }));
        },
      });
      expect(adapter.getCapabilities().supportsIpv6).toBe(true);
      await adapter.submitCheck(
        {},
        {
          idempotencyKey: 'k_reg_v6',
          checkType: 'tcping',
          targetHost: 'v6.example.com',
          targetPort: 443,
          ipVersion: 6,
          resolvedTargetIp: '2001:db8::42',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      );
      expect(capturedUrl).toContain(encodeURIComponent('2001:db8::42'));
      expect(capturedUrl).toContain('node_ids=7');
    });

    it('Globalping explicitly sets measurementOptions.ipVersion=6 and classifies no-IPv6-probe errors as PROBE_UNAVAILABLE', async () => {
      let capturedBody: { measurementOptions?: Record<string, unknown> } | undefined;
      const okAdapter = new GlobalpingAdapter({
        fetchImpl: async (_input, init) => {
          capturedBody = JSON.parse(String(init?.body)) as {
            measurementOptions?: Record<string, unknown>;
          };
          return new Response(JSON.stringify({ id: 'gp_v6_1', probesCount: 1 }), { status: 202 });
        },
      });

      await okAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'gp_v6',
          checkType: 'tcping',
          targetHost: 'v6.example.com',
          targetPort: 443,
          ipVersion: 6,
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      );
      expect(capturedBody?.measurementOptions).toMatchObject({
        protocol: 'TCP',
        port: 443,
        ipVersion: 6,
      });

      const noV6Adapter = new GlobalpingAdapter({
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              error: {
                type: 'validation_error',
                message: 'IPv6 is not supported by selected location for IP version 6',
              },
            }),
            { status: 422 },
          ),
      });
      await expect(
        noV6Adapter.submitCheck(
          {},
          {
            idempotencyKey: 'gp_v6_fail',
            checkType: 'tcping',
            targetHost: 'v6.example.com',
            targetPort: 443,
            ipVersion: 6,
            probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
            timeoutMs: 5000,
          },
        ),
      ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });
    });

    it('SelfHosted exports per-group IPv6 availability helpers and throws PROBE_UNAVAILABLE rather than downgrading IPv6 to IPv4', async () => {
      const agents = [
        { id: 'a_ct_v6', probeGroup: 'cn_ct', supportsIpv6: 1, supportsIcmp: 1, enabled: 1, online: 1 },
        { id: 'a_cu_v4', probeGroup: 'cn_cu', supportsIpv6: 0, supportsIcmp: 1, enabled: 1, online: 1 },
        { id: 'a_cm_off', probeGroup: 'cn_cm', supportsIpv6: 1, supportsIcmp: 1, enabled: 1, online: 0 },
      ];
      expect([...getSelfHostedIpv6AvailableGroups(agents)]).toEqual(['cn_ct']);
      expect(hasSelfHostedIpv6AgentForGroup(agents, 'cn_ct')).toBe(true);
      expect(hasSelfHostedIpv6AgentForGroup(agents, 'cn_cu')).toBe(false);
      expect(hasSelfHostedIpv6AgentForGroup(agents, 'cn_cm')).toBe(false);

      let fetchCalls = 0;
      const adapter = new SelfHostedFleetAdapter({
        agents: [
          {
            id: 'a_cu_v4',
            baseUrl: 'https://cu-v4.example.com',
            secret: 'sec_1',
            probeGroup: 'cn_cu',
            supportsIpv6: false,
            online: true,
          },
        ],
        fetchImpl: async () => {
          fetchCalls += 1;
          return new Response(JSON.stringify({ observations: [] }));
        },
      });
      await expect(
        adapter.submitCheck(
          {},
          {
            idempotencyKey: 'sh_v6_only',
            checkType: 'tcping',
            targetHost: '2001:db8::9',
            targetPort: 443,
            ipVersion: 6,
            probeSelection: { groups: ['cn_cu'], limitPerGroup: 1 },
            timeoutMs: 5000,
          },
        ),
      ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });
      expect(fetchCalls).toBe(0);
    });
  });

  describe('2. Per-group IPv6 capability routing (routeTaskForIpVersion)', () => {
    it('routes cn_ct to self_hosted_cn and overseas to globalping when bt_probe ipv6Mode=disabled, stripping bt probeCodes', () => {
      const btPrimary: RoutingProviderAccount = {
        id: 'bt_1',
        providerType: 'bt_probe',
        enabled: 1,
        configJson: JSON.stringify({ ipv6Mode: 'disabled' }),
      };
      const fallbackAccounts: RoutingProviderAccount[] = [
        { id: 'sh_cn', providerType: 'self_hosted', enabled: 1, configJson: '{}' },
        { id: 'gp', providerType: 'globalping', enabled: 1, configJson: '{}' },
      ];
      const probeCatalogByAccount = new Map<string, RoutingProbeCatalogEntry[]>([
        [
          'bt_1',
          [
            { probeCode: '7', probeGroup: 'cn_ct', supportsIpv6: false, online: true },
            { probeCode: '-840', probeGroup: 'overseas', supportsIpv6: false, online: true },
          ],
        ],
      ]);
      const selfHostedAgentsByAccount = new Map<string, RoutingSelfHostedAgent[]>([
        [
          'sh_cn',
          [
            { id: 'agent_ct_v6', probeGroup: 'cn_ct', supportsIpv6: 1, online: 1, enabled: 1 },
            { id: 'agent_cu_v4', probeGroup: 'cn_cu', supportsIpv6: 0, online: 1, enabled: 1 },
          ],
        ],
      ]);

      const routed = routeTaskForIpVersion(
        {
          providerAccountId: 'bt_1',
          checkType: 'tcping',
          targetHost: 'v6.example.com',
          targetPort: 443,
          targetIpVersion: 6,
          resolvedTargetIp: '2001:db8::9',
          probeSelection: { probeCodes: ['7', '-840'], limitPerGroup: 1 },
        },
        btPrimary,
        fallbackAccounts,
        probeCatalogByAccount,
        selfHostedAgentsByAccount,
      );

      expect(
        routed.map((r) => ({
          provider: r.providerAccountId,
          groups: r.probeSelection.groups,
          hasCodes: Boolean(r.probeSelection.probeCodes?.length),
        })),
      ).toEqual([
        { provider: 'sh_cn', groups: ['cn_ct'], hasCodes: false },
        { provider: 'gp', groups: ['overseas'], hasCodes: false },
      ]);
    });

    it('keeps cn_ct on bt_probe literal_pass_through when resolvedTargetIp exists, falls back cn_cm, and falls back cn_ct to native_param when resolvedTargetIp is missing', () => {
      const btPrimary: RoutingProviderAccount = {
        id: 'bt_1',
        providerType: 'bt_probe',
        enabled: 1,
        configJson: JSON.stringify({
          ipv6Mode: 'literal_pass_through',
          ipv6SupportedProbeCodes: ['7'],
        }),
      };
      const fallbackAccounts: RoutingProviderAccount[] = [
        { id: 'gp', providerType: 'globalping', enabled: 1, configJson: '{}' },
      ];
      const probeCatalogByAccount = new Map<string, RoutingProbeCatalogEntry[]>([
        [
          'bt_1',
          [
            { probeCode: '7', probeGroup: 'cn_ct', supportsIpv6: false, online: true },
            { probeCode: '8', probeGroup: 'cn_cm', supportsIpv6: false, online: true },
          ],
        ],
      ]);
      const emptyAgents = new Map<string, RoutingSelfHostedAgent[]>();

      // With valid resolvedTargetIp: cn_ct stays on bt_1, cn_cm falls back to gp
      const withIp = routeTaskForIpVersion(
        {
          providerAccountId: 'bt_1',
          checkType: 'tcping',
          targetHost: 'v6.example.com',
          targetPort: 443,
          targetIpVersion: 6,
          resolvedTargetIp: '2001:db8::9',
          probeSelection: { groups: ['cn_ct', 'cn_cm'], limitPerGroup: 1 },
        },
        btPrimary,
        fallbackAccounts,
        probeCatalogByAccount,
        emptyAgents,
      );
      expect(withIp.map((r) => ({ provider: r.providerAccountId, groups: r.probeSelection.groups }))).toEqual([
        { provider: 'bt_1', groups: ['cn_ct'] },
        { provider: 'gp', groups: ['cn_cm'] },
      ]);

      // Without resolvedTargetIp on a domain host: bt_1 literal_pass_through cannot run -> falls back to native_param gp
      const withoutIp = routeTaskForIpVersion(
        {
          providerAccountId: 'bt_1',
          checkType: 'tcping',
          targetHost: 'v6.example.com',
          targetPort: 443,
          targetIpVersion: 6,
          resolvedTargetIp: null,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
        },
        btPrimary,
        fallbackAccounts,
        probeCatalogByAccount,
        emptyAgents,
      );
      expect(withoutIp.map((r) => ({ provider: r.providerAccountId, groups: r.probeSelection.groups }))).toEqual([
        { provider: 'gp', groups: ['cn_ct'] },
      ]);
    });
  });

  describe('3. Observation ip_version stamping (Review Focus #1) & IPv6 Control Targets', () => {
    it('stamps probe_observations.ip_version=6 on failed IPv6 probes returning ipVersion=null while preserving connected_ip_known=0, and triggers IPv6 controlTargets.domesticV6', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T10:00:00Z');

      await seedProvider('prov_gp_v6', 'globalping');
      await db.insert(nodes).values({
        id: 'node_pure_v6',
        name: 'Tokyo Node',
        host: 'tokyo.example.com',
        port: 443,
        sni: null,
        endpointKey: 'tokyo.example.com:443',
        identityKey: 'tokyo.example.com:443||tcp',
        transportFamily: 'tcp',
        protocolHint: 'vless',
        probeCapability: 'tcp_supported',
        tagsJson: '[]',
        sourceType: 'manual',
        sourceStatus: 'active',
        enabled: 1,
        ipVersionOverride: 'auto',
        detectedIpProtocol: 'ipv6',
        ipProtocolSource: 'dns_aaaa_only',
        dnsResolvedIpv4Json: '[]',
        dnsResolvedIpv6Json: JSON.stringify(['2001:db8::99']),
        dnsCheckedAt: t0,
        dnsTtlExpiresAt: t0 + 21_600_000,
        createdAt: t0,
        updatedAt: t0,
      });

      const submittedRequests: SubmitCheckRequest[] = [];
      const mockAdapter: Partial<ProbeProviderAdapter> = {
        getCapabilities: () => DEFAULT_GP_CAPS,
        submitCheck: async (_ctx, req) => {
          submittedRequests.push(req);
          const isControl =
            req.targetHost === DEFAULT_CONTROL_TARGETS.domesticV6[0]!.host ||
            req.targetHost === DEFAULT_CONTROL_TARGETS.overseasV6[0]!.host;
          if (isControl) {
            return {
              mode: 'sync',
              immediateObservations: [
                {
                  probeCode: 'gp-ctrl-v6',
                  probeGroup: req.probeSelection.groups?.[0] ?? 'cn_ct',
                  ipVersion: 6,
                  resolvedIp: req.targetHost,
                  connectedIpKnown: true,
                  success: true,
                  rttAvgMs: 25,
                  errorClass: 'none',
                },
              ],
            };
          }
          // Failed IPv6 probe: adapter returns ipVersion: null, resolvedIp: null, connectedIpKnown: false
          return {
            mode: 'sync',
            immediateObservations: [
              {
                probeCode: 'gp-cn-ct-1',
                probeGroup: 'cn_ct',
                ipVersion: null,
                resolvedIp: null,
                connectedIpKnown: false,
                success: false,
                errorClass: 'timeout',
                errorDetail: 'TCP connect timed out',
              },
              {
                probeCode: 'gp-os-1',
                probeGroup: 'overseas',
                ipVersion: 6,
                resolvedIp: '2001:db8::99',
                connectedIpKnown: true,
                success: true,
                rttAvgMs: 18,
                errorClass: 'none',
              },
            ],
          };
        },
      };

      const { batchId } = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['node_pure_v6'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_v6',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: true,
          }),
          thresholds: { crossBorderMinFailedCnIsps: 1, minValidProbes: 2 },
        },
        { nowMs: t0 },
      );

      let guard = 0;
      while (sent.length > 0 && guard < 10) {
        guard += 1;
        const bodies = sent.splice(0, sent.length).map((m) => m.body);
        const mb = makeMessageBatch(bodies);
        await handleCheckQueueBatch(mb.batch, testEnv, {
          adapterOverride: mockAdapter,
          nowMs: t0,
        });
      }

      // 1. Primary task had targetIpVersion=6 and resolvedTargetIp='2001:db8::99'
      const primaryTask = (
        await db
          .select()
          .from(checkTasks)
          .where(and(eq(checkTasks.batchId, batchId), eq(checkTasks.phase, 'primary')))
          .all()
      )[0];
      expect(primaryTask?.targetIpVersion).toBe(6);
      expect(primaryTask?.resolvedTargetIp).toBe('2001:db8::99');
      expect(primaryTask?.targetKey).toBe('tokyo.example.com:443');

      // 2. Review Focus #1: failed IPv6 observation has ip_version=6 stamped, connected_ip_known=0 preserved!
      const obsRows = await db
        .select()
        .from(probeObservations)
        .where(eq(probeObservations.batchId, batchId))
        .all();
      const failedCnObs = obsRows.find((o) => o.probeCode === 'gp-cn-ct-1');
      expect(failedCnObs).toBeDefined();
      expect(failedCnObs?.ipVersion).toBe(6);
      expect(failedCnObs?.connectedIpKnown).toBe(0);
      expect(failedCnObs?.resolvedIp).toBeNull();

      // 3. Control task for failed IPv6 cn_ct used controlTargets.domesticV6 (2400:3200::1:443) with targetIpVersion=6!
      const controlTasks = await db
        .select()
        .from(checkTasks)
        .where(and(eq(checkTasks.batchId, batchId), eq(checkTasks.phase, 'control')))
        .all();
      expect(controlTasks).toHaveLength(1);
      expect(controlTasks[0]?.targetHost).toBe('2400:3200::1');
      expect(controlTasks[0]?.targetPort).toBe(443);
      expect(controlTasks[0]?.targetIpVersion).toBe(6);
      expect(controlTasks[0]?.resolvedTargetIp).toBe('2400:3200::1');

      // 4. Batch finalized cleanly with gfw_blocked (domestic IPv6 control passed, overseas IPv6 ok)
      const summary = await db
        .select()
        .from(nodeBatchSummaries)
        .where(eq(nodeBatchSummaries.batchId, batchId))
        .get();
      expect(summary?.status).toBe('gfw_blocked');
    });
  });

  describe('4. queue_dns_refresh, unknown -> [] protection, review 15-min DoH refresh & 32-subrequest Cron budget', () => {
    it('processes queue_dns_refresh via handleCheckQueueBatch (max 10 unique hosts = 20 fetch) and updates D1 nodes', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T10:10:00Z');

      const dohRecords: Record<string, { a?: string[]; aaaa?: string[]; ttl?: number }> = {};
      const nodeIds: string[] = [];
      for (let i = 1; i <= 12; i += 1) {
        const host = `plain-host-${i}.example.com`;
        dohRecords[host] = { a: [], aaaa: [`2001:db8::${i}`], ttl: 900 };
        const id = `n_dns_${i}`;
        nodeIds.push(id);
        await db.insert(nodes).values({
          id,
          name: `Plain Node ${i}`, // NO v6 hint in name or domain!
          host,
          port: 443,
          endpointKey: `${host}:443`,
          identityKey: `${host}:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          createdAt: t0,
          updatedAt: t0,
        });
      }

      const doh = makeDohFetch(dohRecords);
      const mb = makeMessageBatch<QueuePayload>([
        { type: 'queue_dns_refresh', nodeIds, force: true },
      ]);
      await handleCheckQueueBatch(mb.batch, testEnv, { nowMs: t0, dohFetch: doh.fetchImpl });
      expect(mb.messages[0]?.acked).toBe(true);

      // Strictly capped at 10 unique hosts = 20 fetch per queue_dns_refresh chunk
      expect(doh.getCallCount()).toBe(20);

      const refreshedNodes = await db.select().from(nodes).all();
      const resolvedV6 = refreshedNodes.filter(
        (n) => n.detectedIpProtocol === 'ipv6' && n.ipProtocolSource === 'dns_aaaa_only',
      );
      expect(resolvedV6).toHaveLength(10);
      expect(JSON.parse(resolvedV6[0]!.dnsResolvedIpv6Json)).toEqual(['2001:db8::1']);
      const stillUnknown = refreshedNodes.filter((n) => n.detectedIpProtocol === 'unknown');
      expect(stillUnknown).toHaveLength(2);
    });

    it('never probes unknown domains as IPv4 and caps runMinuteTick strictly at <= 32 total subrequests across polls, pre-batch DoH, idle DoH & subscription sync', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T11:00:00Z');

      await seedProvider('prov_gp_budget', 'globalping');

      // 1. Seed 25 due queue-saver polling tasks (should cap at 20 fetch)
      await db.insert(checkBatches).values({
        id: 'batch_qs_heavy',
        planId: null,
        triggerType: 'schedule',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0 - 60_000,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          checkStrategy: 'quota_saver',
          enabledCheckTypes: ['tcping'],
          stagesConfig: { primary: [], review: [], enableControlCheckOnFailure: false },
          pollingConfig: {
            pollIntervalSec: 60,
            maxPollAttempts: 5,
            deadlineSec: 300,
            chunkSize: 10,
            queueSaverMode: true,
          },
          thresholds: ThresholdsSchema.parse({}),
          nodes: [],
        }),
        totalTasks: 25,
        completedTasks: 0,
        failedTasks: 0,
        deadlineAt: t0 + 300_000,
        startedAt: t0 - 60_000,
      });

      for (let i = 1; i <= 25; i += 1) {
        await db.insert(checkTasks).values({
          id: `qs_task_${i}`,
          batchId: 'batch_qs_heavy',
          providerAccountId: 'prov_gp_budget',
          targetKey: `203.0.113.${i}:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `203.0.113.${i}`,
          targetPort: 443,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: `idem_qs_heavy_${i}`,
          externalTaskId: `ext_qs_${i}`,
          stage: 'polling',
          pollCount: 0,
          nextPollAt: t0 - 1_000,
          deadlineAt: t0 + 300_000,
          updatedAt: t0 - 60_000,
        });
      }

      // 2. Seed a due plan with 10 unknown domain nodes (pre-batch DoH should refresh max 6 unique hosts = 12 fetch, leaving 4 unknown -> 0 tasks for those 4!)
      const dohRecords: Record<string, { a?: string[]; aaaa?: string[]; ttl?: number }> = {};
      for (let i = 1; i <= 10; i += 1) {
        const host = `plan-unknown-${i}.example.com`;
        dohRecords[host] = { a: [], aaaa: [`2001:db8:1::${i}`], ttl: 3600 };
        await db.insert(nodes).values({
          id: `n_plan_u_${i}`,
          name: `Plan Unknown ${i}`,
          host,
          port: 443,
          endpointKey: `${host}:443`,
          identityKey: `${host}:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          groupName: 'due-group',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          createdAt: t0 - 10_000 + i,
          updatedAt: t0 - 10_000 + i,
        });
      }

      // 3. Seed 5 extra idle unknown domain nodes + 1 due subscription (MUST be skipped since budget >= 24 / >= 26)
      for (let i = 1; i <= 5; i += 1) {
        const host = `idle-unknown-${i}.example.com`;
        dohRecords[host] = { a: ['203.0.113.50'], aaaa: [], ttl: 3600 };
        await db.insert(nodes).values({
          id: `n_idle_u_${i}`,
          name: `Idle Unknown ${i}`,
          host,
          port: 443,
          endpointKey: `${host}:443`,
          identityKey: `${host}:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          groupName: 'idle-group',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          createdAt: t0 - 10_000,
          updatedAt: t0 - 10_000,
        });
      }

      const subUrlEnc = await encryptSecret(
        env.APP_MASTER_KEY,
        'https://subs.example.com/list.txt',
        'subscriptions:sub_budget:url',
      );
      await db.insert(subscriptions).values({
        id: 'sub_budget',
        name: 'Due Sub',
        urlEncrypted: subUrlEnc,
        enabled: 1,
        syncIntervalMin: 60,
        lastSyncAt: null,
        createdAt: t0 - 10_000,
        updatedAt: t0 - 10_000,
      });

      await db.insert(checkPlans).values({
        id: 'plan_budget_test',
        name: 'Budget Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'group', groups: ['due-group'] }),
        cronExpr: '0 * * * *',
        timezone: 'UTC',
        checkStrategy: 'quota_saver',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_budget',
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
        nextRunAtUtc: t0,
        createdAt: t0 - 10_000,
        updatedAt: t0 - 10_000,
      });

      let pollFetches = 0;
      let subFetches = 0;
      const doh = makeDohFetch(dohRecords);
      const adapterOverride: Partial<ProbeProviderAdapter> = {
        getCapabilities: () => DEFAULT_GP_CAPS,
        pollResult: async () => {
          pollFetches += 1;
          return { status: 'in_progress', observations: [], retryAfterSec: 60 };
        },
      };

      const tickRes = await runMinuteTick(testEnv, t0, {
        skipMaintenance: true,
        adapterOverride,
        dohFetch: doh.fetchImpl,
        fetchImpl: async () => {
          subFetches += 1;
          return new Response('vless://uuid@203.0.113.1:443#A', { status: 200 });
        },
      });

      expect(tickRes.errors).toEqual([]);
      expect(pollFetches).toBe(20);
      expect(doh.getCallCount()).toBe(12); // 6 unique hosts * 2 (A+AAAA)
      expect(subFetches).toBe(0); // skipped because budget.used (32) >= 26
      expect(pollFetches + doh.getCallCount() + subFetches).toBeLessThanOrEqual(32);

      // Only the 6 resolved IPv6 nodes got check_tasks; the 4 remaining 'unknown' nodes got ZERO tasks!
      const planBatch = (
        await db.select().from(checkBatches).where(eq(checkBatches.planId, 'plan_budget_test')).all()
      )[0]!;
      const createdTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, planBatch.id))
        .all();
      expect(createdTasks).toHaveLength(6);
      expect(createdTasks.every((t) => t.targetIpVersion === 6)).toBe(true);
      expect(sent.length).toBeGreaterThan(0);
    });

    it('force-refreshes failed domain DoH older than 15 minutes before review fan-out without mutating check_batches.snapshot_json', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T12:00:00Z');
      const staleCheckedAt = t0 - 20 * 60_000; // 20 min ago (> 15 min)

      await seedProvider('prov_gp_rev', 'globalping');
      await seedProvider('prov_bt_rev', 'bt_probe', {
        configJson: JSON.stringify({
          ipv6Mode: 'literal_pass_through',
          ipv6SupportedProbeCodes: ['7'],
        }),
      });
      await db.insert(probeCatalogCache).values({
        id: 'pc_bt_rev_7',
        providerAccountId: 'prov_bt_rev',
        probeCode: '7',
        displayName: '河北电信',
        probeGroup: 'cn_ct',
        supportsIpv6: 1,
        online: 1,
        syncedAt: t0,
      });

      await db.insert(nodes).values({
        id: 'n_rev_stale',
        name: 'Rotate IPv6 Node',
        host: 'rotate.example.com',
        port: 443,
        endpointKey: 'rotate.example.com:443',
        identityKey: 'rotate.example.com:443||tcp',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        tagsJson: '[]',
        sourceType: 'manual',
        sourceStatus: 'active',
        enabled: 1,
        ipVersionOverride: 'auto',
        detectedIpProtocol: 'ipv6',
        ipProtocolSource: 'dns_aaaa_only',
        dnsResolvedIpv4Json: '[]',
        dnsResolvedIpv6Json: JSON.stringify(['2001:db8::1']),
        dnsCheckedAt: staleCheckedAt,
        dnsTtlExpiresAt: t0 + 3_600_000, // Not yet expired by TTL, but > 15 min old!
        createdAt: staleCheckedAt,
        updatedAt: staleCheckedAt,
      });

      const originalSnapshotJson = JSON.stringify({
        planName: 'Review DoH Plan',
        checkStrategy: 'quota_saver',
        enabledCheckTypes: ['tcping'],
        stagesConfig: StagesConfigSchema.parse({
          primary: [
            {
              providerAccountId: 'prov_gp_rev',
              checkTypes: ['tcping'],
              probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
            },
          ],
          review: [
            {
              providerAccountId: 'prov_bt_rev',
              checkTypes: ['tcping'],
              probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
            },
          ],
          enableControlCheckOnFailure: false,
        }),
        pollingConfig: PollingConfigSchema.parse({}),
        thresholds: ThresholdsSchema.parse({}),
        notificationPolicyId: null,
        controlTargets: DEFAULT_CONTROL_TARGETS,
        nodes: [
          {
            id: 'n_rev_stale',
            name: 'Rotate IPv6 Node',
            host: 'rotate.example.com',
            port: 443,
            sni: null,
            endpointKey: 'rotate.example.com:443',
            probeCapability: 'tcp_supported',
            ipVersionOverride: 'auto',
            detectedIpProtocol: 'ipv6',
            ipProtocolSource: 'dns_aaaa_only',
            dnsResolvedIpv4: [],
            dnsResolvedIpv6: ['2001:db8::1'],
          },
        ],
      });

      await db.insert(checkBatches).values({
        id: 'b_rev_doh',
        planId: null,
        triggerType: 'schedule',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: originalSnapshotJson,
        totalTasks: 1,
        completedTasks: 1,
        failedTasks: 0,
        deadlineAt: t0 + 300_000,
        startedAt: t0,
      });

      await db.insert(checkTasks).values({
        id: 't_rev_doh_p',
        batchId: 'b_rev_doh',
        providerAccountId: 'prov_gp_rev',
        targetKey: 'rotate.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'rotate.example.com',
        targetPort: 443,
        targetIpVersion: 6,
        resolvedTargetIp: '2001:db8::1',
        probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
        idempotencyKey: 'idem_rev_doh_p',
        stage: 'completed',
        deadlineAt: t0 + 300_000,
        updatedAt: t0,
      });

      await db.insert(probeObservations).values({
        id: 'obs_rev_doh_fail',
        batchId: 'b_rev_doh',
        taskId: 't_rev_doh_p',
        targetKey: 'rotate.example.com:443',
        providerAccountId: 'prov_gp_rev',
        providerType: 'globalping',
        checkType: 'tcping',
        probeCode: 'gp-1',
        probeGroup: 'overseas',
        ipVersion: 6,
        success: 0,
        errorClass: 'timeout',
        observedAt: t0,
      });

      const doh = makeDohFetch({
        'rotate.example.com': { a: [], aaaa: ['2001:db8::2'], ttl: 600 },
      });

      const mb = makeMessageBatch<QueuePayload>([
        { type: 'queue_finalize_batch', batchId: 'b_rev_doh' },
      ]);
      await handleCheckQueueBatch(mb.batch, testEnv, { nowMs: t0, dohFetch: doh.fetchImpl });
      expect(mb.messages[0]?.acked).toBe(true);
      expect(doh.getCallCount()).toBe(2);

      // 1. nodes table updated with fresh IPv6
      const updatedNode = await db.select().from(nodes).where(eq(nodes.id, 'n_rev_stale')).get();
      expect(JSON.parse(updatedNode!.dnsResolvedIpv6Json)).toEqual(['2001:db8::2']);
      expect(updatedNode?.dnsCheckedAt).toBe(t0);

      // 2. check_batches.snapshot_json MUST NOT be mutated!
      const batchAfter = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_rev_doh'))
        .get();
      expect(batchAfter?.snapshotJson).toBe(originalSnapshotJson);

      // 3. Newly created review task carries fresh resolvedTargetIp = '2001:db8::2'!
      const revTasks = await db
        .select()
        .from(checkTasks)
        .where(and(eq(checkTasks.batchId, 'b_rev_doh'), eq(checkTasks.phase, 'review')))
        .all();
      expect(revTasks).toHaveLength(1);
      expect(revTasks[0]?.targetIpVersion).toBe(6);
      expect(revTasks[0]?.resolvedTargetIp).toBe('2001:db8::2');
    });

    it('executes IPv6 nodes via ipv6FallbackProviderIds instead of aborting the whole batch when primary provider is paused_budget', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T13:00:00Z');

      // Primary bt_probe is PAUSED due to quota_exhausted
      await seedProvider('prov_bt_paused', 'bt_probe', {
        pauseReason: 'quota_exhausted',
        pausedUntil: null,
        configJson: JSON.stringify({ ipv6Mode: 'disabled' }),
      });
      // Fallback globalping is healthy & enabled
      await seedProvider('prov_gp_fb', 'globalping');

      await db.insert(appSettings).values({
        key: 'runtime',
        valueJson: JSON.stringify({
          ipv6FallbackProviderIds: ['prov_gp_fb'],
        }),
        updatedAt: t0,
      });

      await db.insert(nodes).values([
        {
          id: 'n_pb_v4',
          name: 'IPv4 Node',
          host: '203.0.113.10',
          port: 443,
          endpointKey: '203.0.113.10:443',
          identityKey: '203.0.113.10:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'literal',
          dnsResolvedIpv4Json: JSON.stringify(['203.0.113.10']),
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'n_pb_v6',
          name: 'IPv6 Node',
          host: '2001:db8::88',
          port: 443,
          endpointKey: '[2001:db8::88]:443',
          identityKey: '[2001:db8::88]:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'ipv6',
          ipProtocolSource: 'literal',
          dnsResolvedIpv6Json: JSON.stringify(['2001:db8::88']),
          createdAt: t0,
          updatedAt: t0,
        },
      ]);

      await db.insert(checkPlans).values({
        id: 'plan_pb_fb',
        name: 'Paused Primary With IPv6 Fallback',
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
                providerAccountId: 'prov_bt_paused',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        nextRunAtUtc: t0,
        createdAt: t0 - 10_000,
        updatedAt: t0 - 10_000,
      });

      const tick = await runMinuteTick(testEnv, t0, { skipMaintenance: true });
      expect(tick.errors).toEqual([]);
      expect(tick.plansSkippedPaused).toBe(0);
      expect(tick.batchesCreated).toBe(1);

      const tasks = await db.select().from(checkTasks).all();
      expect(tasks).toHaveLength(1);
      expect(tasks[0]?.providerAccountId).toBe('prov_gp_fb');
      expect(tasks[0]?.targetIpVersion).toBe(6);
      expect(tasks[0]?.targetHost).toBe('2001:db8::88');
    });

    it('loads default V0.2.1 runtime settings (controlTargets domesticV6/overseasV6, dohEndpoints, dnsCacheDefaultTtlSec, defaultDualStackPolicy, globalAuxDiagnosticPorts, ipv6FallbackProviderIds)', async () => {
      const db = createDb(env.DB);
      const settings = await loadRuntimeSettings(db);
      expect(settings.controlTargets.domesticV6).toEqual([
        { host: '2400:3200::1', port: 443 },
        { host: '2402:4e00::1', port: 443 },
      ]);
      expect(settings.controlTargets.overseasV6).toEqual([
        { host: '2606:4700:4700::1111', port: 443 },
        { host: '2001:4860:4860::8888', port: 443 },
      ]);
      expect(settings.dohEndpoints).toEqual([
        'https://cloudflare-dns.com/dns-query',
        'https://dns.alidns.com/resolve',
      ]);
      expect(settings.dnsCacheDefaultTtlSec).toBe(21600);
      expect(settings.defaultDualStackPolicy).toBe('dual_both');
      expect(settings.globalAuxDiagnosticPorts).toEqual([]);
      expect(settings.ipv6FallbackProviderIds).toEqual([]);
    });

    it('marks pure-IPv6 node with zero IPv6-capable candidates as terminal PROBE_UNAVAILABLE without submitting upstream and finalizes as check_error_indeterminate', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T09:00:00Z');

      await db.insert(providerAccounts).values({
        id: 'prov_bt_only',
        providerType: 'bt_probe',
        name: 'BT IPv4 Only',
        enabled: 1,
        priority: 10,
        configJson: JSON.stringify({ ipv6Mode: 'disabled' }),
        capabilitiesJson: JSON.stringify({ supportsIpv6: false }),
        createdAt: t0,
        updatedAt: t0,
      });

      await db.insert(nodes).values({
        id: 'n_pure_v6_no_probe',
        name: 'Pure IPv6 Unroutable',
        host: '2001:db8::99',
        port: 443,
        endpointKey: '[2001:db8::99]:443',
        identityKey: '[2001:db8::99]:443||tcp',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        tagsJson: '[]',
        sourceType: 'manual',
        sourceStatus: 'active',
        enabled: 1,
        detectedIpProtocol: 'ipv6',
        ipProtocolSource: 'literal',
        dnsResolvedIpv6Json: JSON.stringify(['2001:db8::99']),
        createdAt: t0,
        updatedAt: t0,
      });

      await db.insert(checkPlans).values({
        id: 'plan_v6_unavail',
        name: 'IPv6 Unavail Plan',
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
                providerAccountId: 'prov_bt_only',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
        nextRunAtUtc: t0,
        createdAt: t0 - 10_000,
        updatedAt: t0 - 10_000,
      });

      const tick = await runMinuteTick(testEnv, t0, { skipMaintenance: true });
      expect(tick.errors).toEqual([]);
      expect(tick.batchesCreated).toBe(1);

      // Must NEVER enqueue queue_submit_chunk (zero upstream calls!) — goes straight to finalize
      expect(sent.some((m) => m.body.type === 'queue_submit_chunk')).toBe(false);
      const finalizeMsg = sent.find((m) => m.body.type === 'queue_finalize_batch');
      expect(finalizeMsg).toBeDefined();

      const tasks = await db.select().from(checkTasks).all();
      expect(tasks).toHaveLength(1);
      expect(tasks[0]?.stage).toBe('provider_error');
      expect(tasks[0]?.errorCode).toBe('PROBE_UNAVAILABLE');
      expect(tasks[0]?.targetIpVersion).toBe(6);

      const mb = makeMessageBatch<QueuePayload>([finalizeMsg!.body]);
      await handleCheckQueueBatch(mb.batch, testEnv, { nowMs: t0 + 1_000 });
      expect(mb.messages[0]?.acked).toBe(true);

      const summaries = await db.select().from(nodeBatchSummaries).all();
      expect(summaries).toHaveLength(1);
      expect(summaries[0]?.status).toBe('check_error_indeterminate');
      expect(summaries[0]?.explanationText).toContain('该节点为 IPv6 节点');
    });

    it('intersects dual-stack node IP versions with legacy probeSelection.ipVersion and keeps target_key identical while separating idempotency_key across v4/v6', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T10:00:00Z');

      await db.insert(providerAccounts).values({
        id: 'prov_gp_dual',
        providerType: 'globalping',
        name: 'GP Dual',
        enabled: 1,
        priority: 10,
        configJson: JSON.stringify({ ipv6Mode: 'native_param' }),
        capabilitiesJson: JSON.stringify({ supportsIpv6: true }),
        createdAt: t0,
        updatedAt: t0,
      });

      await db.insert(nodes).values({
        id: 'n_dual_inter',
        name: 'Dual Stack Node',
        host: 'dual.example.com',
        port: 443,
        endpointKey: 'dual.example.com:443',
        identityKey: 'dual.example.com:443||tcp',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        tagsJson: '[]',
        sourceType: 'manual',
        sourceStatus: 'active',
        enabled: 1,
        detectedIpProtocol: 'dual_stack',
        ipProtocolSource: 'dns_dual_stack',
        dnsResolvedIpv4Json: JSON.stringify(['203.0.113.20']),
        dnsResolvedIpv6Json: JSON.stringify(['2001:db8::20']),
        dnsCheckedAt: t0,
        dnsTtlExpiresAt: t0 + 21_600_000,
        createdAt: t0,
        updatedAt: t0,
      });

      // Auto entry on dual_both produces both v4 and v6 tasks with identical target_key & distinct idempotency_key
      const resBoth = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_dual_inter'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_dual',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
          thresholds: { dualStackPolicy: 'dual_both' },
        },
        { nowMs: t0 },
      );

      const bothTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, resBoth.batchId))
        .all();
      expect(bothTasks).toHaveLength(2);
      expect(bothTasks.map((t) => t.targetIpVersion).sort()).toEqual([4, 6]);
      expect(bothTasks[0]?.targetKey).toBe('dual.example.com:443');
      expect(bothTasks[1]?.targetKey).toBe('dual.example.com:443');
      expect(bothTasks[0]?.idempotencyKey).not.toBe(bothTasks[1]?.idempotencyKey);
      expect(bothTasks.find((t) => t.targetIpVersion === 4)?.resolvedTargetIp).toBe('203.0.113.20');
      expect(bothTasks.find((t) => t.targetIpVersion === 6)?.resolvedTargetIp).toBe('2001:db8::20');

      // prefer_ipv4 + explicit ipVersion=6 entry -> intersection is [] (0 tasks!)
      const resEmpty = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_dual_inter'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_gp_dual',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1, ipVersion: 6 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
          thresholds: { dualStackPolicy: 'prefer_ipv4' },
        },
        { nowMs: t0 + 1000 },
      );

      const emptyTasks = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, resEmpty.batchId))
        .all();
      expect(emptyTasks).toHaveLength(0);
    });

    it('runs idle DoH refresh (max 4 unique hosts when budget.used < 24) and subscription sync (when budget.used < 26) in runMinuteTick', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T11:00:00Z');

      // Seed 6 unknown domain nodes with NO due plans -> idle DoH should refresh at most 4 hosts (8 fetch)
      for (let i = 1; i <= 6; i++) {
        await db.insert(nodes).values({
          id: `n_idle_${i}`,
          name: `Idle Node ${i}`,
          host: `idle-${i}.example.com`,
          port: 443,
          endpointKey: `idle-${i}.example.com:443`,
          identityKey: `idle-${i}.example.com:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        });
      }

      // Seed 1 due subscription; after 8 fetch (< 26), subscription sync MUST run!
      const encSubUrl = await encryptSecret(
        env.APP_MASTER_KEY,
        'https://sub-idle.example.com/nodes.txt',
        'subscriptions:sub_idle_1:url',
      );
      await db.insert(subscriptions).values({
        id: 'sub_idle_1',
        name: 'Idle Sub',
        urlEncrypted: encSubUrl,
        enabled: 1,
        syncIntervalMin: 60,
        lastSyncAt: null,
        createdAt: t0 - 60_000,
        updatedAt: t0 - 60_000,
      });

      let dohCalls = 0;
      let subCalls = 0;
      const tick = await runMinuteTick(testEnv, t0, {
        skipMaintenance: true,
        dohFetch: async (input) => {
          dohCalls += 1;
          const u = new URL(String(input));
          const type = u.searchParams.get('type');
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: type === 'AAAA' ? [{ type: 28, TTL: 3600, data: '2001:db8::55' }] : [],
            }),
            { status: 200, headers: { 'Content-Type': 'application/dns-json' } },
          );
        },
        fetchImpl: async (input) => {
          const urlStr = String(input);
          if (urlStr.includes('sub-idle.example.com')) {
            subCalls += 1;
            return new Response('vless://uuid@203.0.113.77:443#SubNode1\n', { status: 200 });
          }
          return new Response('ok', { status: 200 });
        },
      });

      expect(tick.errors).toEqual([]);
      expect(tick.dohHostsRefreshed).toBe(4);
      expect(dohCalls).toBe(8);
      expect(subCalls).toBe(1);
      expect(tick.subscriptionsSynced).toBe(1);
      expect(tick.subrequestsUsed).toBe(9);
    });

    it('persists and validates V0.2.1 runtime settings and provider ipv6Mode/ipv6SupportedProbeCodes via REST API', async () => {
      const db = createDb(env.DB);
      const now = Date.now();
      const rawToken = 'test_v021_session_token_123456';
      const tokenHash = await sha256Hex(rawToken);
      await db.insert(appSettings).values({
        key: 'auth',
        valueJson: JSON.stringify({
          passwordHash: '00',
          salt: '00',
          iterations: 100_000,
          hashVersion: 'pbkdf2-sha256-v1',
          updatedAt: now,
        }),
        updatedAt: now,
      });
      await db.insert(adminSessions).values({
        id: 'sess_v021_api',
        tokenHash,
        expiresAt: now + 3_600_000,
        createdAt: now,
        lastSeenAt: now,
      });

      const app = createApiApp();
      const cookieHeader = `nc_session=${rawToken}`;

      // 1. GET /api/v1/settings returns V0.2.1 defaults
      const getSettingsRes = await app.fetch(
        new Request('http://localhost/api/v1/settings', {
          headers: { Cookie: cookieHeader },
        }),
        env,
      );
      expect(getSettingsRes.status).toBe(200);
      const getSettingsJson = (await getSettingsRes.json()) as {
        ok: boolean;
        data: { runtime: Record<string, unknown> };
      };
      expect(getSettingsJson.data.runtime).toMatchObject({
        dnsCacheDefaultTtlSec: 21600,
        defaultDualStackPolicy: 'dual_both',
        globalAuxDiagnosticPorts: [],
        ipv6FallbackProviderIds: [],
      });

      // 2. PATCH /api/v1/settings updates V0.2.1 runtime settings & merges partial controlTargets
      const patchSettingsRes = await app.fetch(
        new Request('http://localhost/api/v1/settings', {
          method: 'PATCH',
          headers: {
            Cookie: cookieHeader,
            Origin: 'http://localhost',
            'X-NC-CSRF': '1',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            runtime: {
              controlTargets: {
                domesticV6: [{ host: '2400:3200:baba::1', port: 443 }],
              },
              dohEndpoints: ['https://cloudflare-dns.com/dns-query'],
              dnsCacheDefaultTtlSec: 7200,
              defaultDualStackPolicy: 'prefer_ipv6',
              globalAuxDiagnosticPorts: [22, 80, 443, 80],
              ipv6FallbackProviderIds: ['prov_sh_1', 'prov_gp_1'],
            },
          }),
        }),
        env,
      );
      expect(patchSettingsRes.status).toBe(200);
      const patchSettingsJson = (await patchSettingsRes.json()) as {
        ok: boolean;
        data: {
          runtime: {
            controlTargets: {
              domestic: Array<{ host: string; port: number }>;
              domesticV6: Array<{ host: string; port: number }>;
              overseasV6: Array<{ host: string; port: number }>;
            };
            dohEndpoints: string[];
            dnsCacheDefaultTtlSec: number;
            defaultDualStackPolicy: string;
            globalAuxDiagnosticPorts: number[];
            ipv6FallbackProviderIds: string[];
          };
        };
      };
      expect(patchSettingsJson.data.runtime.controlTargets.domestic).toEqual(
        DEFAULT_CONTROL_TARGETS.domestic,
      );
      expect(patchSettingsJson.data.runtime.controlTargets.domesticV6).toEqual([
        { host: '2400:3200:baba::1', port: 443 },
      ]);
      expect(patchSettingsJson.data.runtime.controlTargets.overseasV6).toEqual(
        DEFAULT_CONTROL_TARGETS.overseasV6,
      );
      expect(patchSettingsJson.data.runtime.dnsCacheDefaultTtlSec).toBe(7200);
      expect(patchSettingsJson.data.runtime.defaultDualStackPolicy).toBe('prefer_ipv6');
      expect(patchSettingsJson.data.runtime.globalAuxDiagnosticPorts).toEqual([22, 80, 443]);
      expect(patchSettingsJson.data.runtime.ipv6FallbackProviderIds).toEqual([
        'prov_sh_1',
        'prov_gp_1',
      ]);

      // Reject non-HTTPS DoH endpoint
      const badDohRes = await app.fetch(
        new Request('http://localhost/api/v1/settings', {
          method: 'PATCH',
          headers: {
            Cookie: cookieHeader,
            Origin: 'http://localhost',
            'X-NC-CSRF': '1',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            runtime: { dohEndpoints: ['http://cloudflare-dns.com/dns-query'] },
          }),
        }),
        env,
      );
      expect(badDohRes.status).toBe(400);

      // 3. POST /api/v1/providers validates & normalizes ipv6Mode and ipv6SupportedProbeCodes
      const createBtRes = await app.fetch(
        new Request('http://localhost/api/v1/providers', {
          method: 'POST',
          headers: {
            Cookie: cookieHeader,
            Origin: 'http://localhost',
            'X-NC-CSRF': '1',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            providerType: 'bt_probe',
            name: 'BT IPv6 API Test',
            credentials: 'bt_key_test',
            config: {
              selectedNodeIds: ['bt:7', 8],
              ipv6Mode: 'literal_pass_through',
              ipv6SupportedProbeCodes: ['bt:101', 102, '101'],
            },
          }),
        }),
        env,
      );
      expect(createBtRes.status).toBe(201);
      const createBtJson = (await createBtRes.json()) as {
        ok: boolean;
        data: { config: Record<string, unknown> };
      };
      expect(createBtJson.data.config.selectedNodeIds).toEqual(['7', '8']);
      expect(createBtJson.data.config.ipv6Mode).toBe('literal_pass_through');
      expect(createBtJson.data.config.ipv6SupportedProbeCodes).toEqual(['101', '102']);

      // Reject invalid ipv6Mode
      const badModeRes = await app.fetch(
        new Request('http://localhost/api/v1/providers', {
          method: 'POST',
          headers: {
            Cookie: cookieHeader,
            Origin: 'http://localhost',
            'X-NC-CSRF': '1',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            providerType: 'bt_probe',
            name: 'BT Bad Mode',
            config: { ipv6Mode: 'magic_v6' },
          }),
        }),
        env,
      );
      expect(badModeRes.status).toBe(400);
    });
  });

  describe('5. Fix Round 1 regressions (Important #1-#4)', () => {
    it('Important #1: respects dns_ttl_expires_at backoff for failed/NXDOMAIN unknown domains and orders unknown/oldest nodes before Step 4 LIMIT 50', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T12:00:00Z');

      // 4 permanently NXDOMAIN 'unknown' nodes currently inside their 5-min backoff window
      for (let i = 1; i <= 4; i++) {
        await db.insert(nodes).values({
          id: `n_nx_${i}`,
          name: `NX Node ${i}`,
          host: `nx-${i}.example.com`,
          port: 443,
          endpointKey: `nx-${i}.example.com:443`,
          identityKey: `nx-${i}.example.com:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          dnsCheckedAt: t0 - 60_000,
          dnsTtlExpiresAt: t0 + 240_000,
          createdAt: t0 - 120_000,
          updatedAt: t0 - 60_000,
        });
      }

      // 55 older expired known-ipv4 nodes inserted BEFORE 2 brand-new unknown nodes
      for (let i = 1; i <= 55; i++) {
        const host = `exp-${String(i).padStart(2, '0')}.example.com`;
        await db.insert(nodes).values({
          id: `n_exp_${i}`,
          name: `Expired ${i}`,
          host,
          port: 443,
          endpointKey: `${host}:443`,
          identityKey: `${host}:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'dns_a_only',
          dnsCheckedAt: t0 - 86_400_000 + i * 1000,
          dnsTtlExpiresAt: t0 - 1_000,
          createdAt: t0 - 86_400_000,
          updatedAt: t0 - 86_400_000,
        });
      }

      // 2 brand-new unknown nodes (dnsCheckedAt = null) inserted AFTER the 55 expired rows
      for (let i = 1; i <= 2; i++) {
        const host = `brand-new-${i}.example.com`;
        await db.insert(nodes).values({
          id: `n_new_${i}`,
          name: `Brand New ${i}`,
          host,
          port: 443,
          endpointKey: `${host}:443`,
          identityKey: `${host}:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          dnsCheckedAt: null,
          dnsTtlExpiresAt: null,
          createdAt: t0 - 5_000,
          updatedAt: t0 - 5_000,
        });
      }

      const dohRecords: Record<string, { a?: string[]; aaaa?: string[]; status?: number }> = {
        'brand-new-1.example.com': { aaaa: ['2001:db8::101'] },
        'brand-new-2.example.com': { aaaa: ['2001:db8::102'] },
        'exp-01.example.com': { a: ['203.0.113.1'] },
        'exp-02.example.com': { a: ['203.0.113.2'] },
        'nx-1.example.com': { status: 3 },
        'nx-2.example.com': { status: 3 },
        'nx-3.example.com': { status: 3 },
        'nx-4.example.com': { status: 3 },
      };

      const doh1 = makeDohFetch(dohRecords);
      const tick1 = await runMinuteTick(testEnv, t0, {
        skipMaintenance: true,
        dohFetch: doh1.fetchImpl,
      });

      expect(tick1.errors).toEqual([]);
      expect(tick1.dohHostsRefreshed).toBe(4);
      // None of the 4 backed-off NXDOMAIN domains should be queried!
      expect(doh1.calledHosts.some((h) => h.startsWith('nx-'))).toBe(false);
      // Both brand-new unknown nodes MUST be picked ahead of the 55 expired nodes despite LIMIT 50!
      expect(doh1.calledHosts).toContain('brand-new-1.example.com:A');
      expect(doh1.calledHosts).toContain('brand-new-2.example.com:A');
      expect(doh1.calledHosts).toContain('exp-01.example.com:A');
      expect(doh1.calledHosts).toContain('exp-02.example.com:A');

      const new1 = await db.select().from(nodes).where(eq(nodes.id, 'n_new_1')).get();
      expect(new1?.detectedIpProtocol).toBe('ipv6');

      // Once backoff expires (t0 + 300_000), NXDOMAIN unknown nodes become eligible again
      const doh2 = makeDohFetch(dohRecords);
      const tick2 = await runMinuteTick(testEnv, t0 + 300_000, {
        skipMaintenance: true,
        dohFetch: doh2.fetchImpl,
      });
      expect(tick2.dohHostsRefreshed).toBe(4);
      expect(doh2.calledHosts.some((h) => h.startsWith('nx-'))).toBe(true);
    });

    it('Important #2: defers morning digest and paused_budget system alerts when 32-subrequest Cron budget is saturated without poisoning notification_logs', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      // 2026-12-09T01:00:00Z = 09:00 Asia/Shanghai (outside quiet hours 23:00-08:00)
      const t0 = Date.parse('2026-12-09T01:00:00Z');

      // Notification channel + policy with morningDigest + systemAlertsEnabled
      const encChCfg = await encryptSecret(
        env.APP_MASTER_KEY,
        JSON.stringify({ url: 'https://alerts.example.com/hook' }),
        'notification_channels:ch_defer_1:config',
      );
      await db.insert(notificationChannels).values({
        id: 'ch_defer_1',
        name: 'Defer Test Webhook',
        channelType: 'webhook',
        enabled: 1,
        configEncrypted: encChCfg,
        createdAt: t0 - 86_400_000,
        updatedAt: t0 - 86_400_000,
      });
      await db.insert(notificationPolicies).values({
        id: 'pol_defer_1',
        name: 'Morning Digest & System Alerts',
        channelIdsJson: JSON.stringify(['ch_defer_1']),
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
        createdAt: t0 - 86_400_000,
        updatedAt: t0 - 86_400_000,
      });

      // Seed a suppressed_quiet notification log so morning digest is due right now
      await db.insert(nodes).values({
        id: 'n_digest_target',
        name: 'Digest Node',
        host: '203.0.113.50',
        port: 443,
        endpointKey: '203.0.113.50:443',
        identityKey: '203.0.113.50:443||tcp',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        tagsJson: '[]',
        sourceType: 'manual',
        sourceStatus: 'active',
        enabled: 1,
        detectedIpProtocol: 'ipv4',
        ipProtocolSource: 'literal',
        createdAt: t0 - 86_400_000,
        updatedAt: t0 - 86_400_000,
      });
      await db.insert(notificationLogs).values({
        id: 'nlog_quiet_1',
        batchId: 'b_prev_quiet',
        planId: 'plan_prev',
        nodeId: 'n_digest_target',
        channelId: 'ch_defer_1',
        alertType: 'incident',
        status: 'suppressed_quiet',
        attempts: 0,
        sentAt: t0 - 3_600_000,
      });

      // Saturate all 32 subrequests: 20 queue-saver polls + 6 pre-batch DoH hosts (12 fetch) = 32
      await db.insert(providerAccounts).values([
        {
          id: 'prov_gp_sat',
          providerType: 'globalping',
          name: 'GP Sat',
          enabled: 1,
          priority: 10,
          configJson: '{}',
          capabilitiesJson: JSON.stringify(DEFAULT_GP_CAPS),
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        },
        {
          id: 'prov_paused_sat',
          providerType: 'bt_probe',
          name: 'Paused Sat',
          enabled: 1,
          priority: 20,
          configJson: '{}',
          capabilitiesJson: JSON.stringify(DEFAULT_BT_CAPS),
          pauseReason: 'quota_exhausted',
          pausedUntil: null,
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        },
      ]);

      await db.insert(checkBatches).values({
        id: 'b_qs_sat',
        planId: null,
        triggerType: 'schedule',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0 - 120_000,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          planName: 'QS Sat',
          checkStrategy: 'quota_saver',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({}),
          pollingConfig: PollingConfigSchema.parse({ queueSaverMode: true, pollIntervalSec: 60 }),
          thresholds: ThresholdsSchema.parse({}),
          notificationPolicyId: null,
          controlTargets: DEFAULT_CONTROL_TARGETS,
          nodes: [],
        }),
        totalTasks: 20,
        completedTasks: 0,
        failedTasks: 0,
        deadlineAt: t0 + 300_000,
        startedAt: t0 - 120_000,
      });

      for (let i = 1; i <= 20; i++) {
        await db.insert(checkTasks).values({
          id: `t_qs_sat_${i}`,
          batchId: 'b_qs_sat',
          providerAccountId: 'prov_gp_sat',
          targetKey: `203.0.113.${i}:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `203.0.113.${i}`,
          targetPort: 443,
          targetIpVersion: 4,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: `idem_qs_sat_${i}`,
          stage: 'polling',
          externalTaskId: `ext_qs_sat_${i}`,
          nextPollAt: t0 - 1_000,
          deadlineAt: t0 + 300_000,
          updatedAt: t0 - 60_000,
        });
      }

      const dohRecords: Record<string, { a?: string[] }> = {};
      for (let i = 1; i <= 6; i++) {
        const host = `sat-doh-${i}.example.com`;
        dohRecords[host] = { a: [`203.0.113.${100 + i}`] };
        await db.insert(nodes).values({
          id: `n_sat_doh_${i}`,
          name: `Sat DoH ${i}`,
          host,
          port: 443,
          endpointKey: `${host}:443`,
          identityKey: `${host}:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          groupName: 'sat_group',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        });
      }

      // Plan 1 runs first -> refreshes 6 DoH hosts (12 fetch), exhausting remaining 32-20 = 12 budget
      // Plan 2 runs second (all primary paused) -> budget.remaining() === 0, must NOT fail-poison notification_logs!
      await db.insert(checkPlans).values([
        {
          id: 'plan_sat_doh',
          name: 'Sat DoH Plan',
          enabled: 1,
          targetSelectorJson: JSON.stringify({ mode: 'group', groups: ['sat_group'] }),
          cronExpr: '0 * * * *',
          timezone: 'UTC',
          checkStrategy: 'quota_saver',
          enabledCheckTypesJson: JSON.stringify(['tcping']),
          stagesConfigJson: JSON.stringify(
            StagesConfigSchema.parse({
              primary: [
                {
                  providerAccountId: 'prov_gp_sat',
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
          nextRunAtUtc: t0 - 2_000,
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        },
        {
          id: 'plan_sat_paused',
          name: 'Sat Paused Plan',
          enabled: 1,
          targetSelectorJson: JSON.stringify({ mode: 'all' }),
          cronExpr: '* * * * *',
          timezone: 'UTC',
          checkStrategy: 'quota_saver',
          enabledCheckTypesJson: JSON.stringify(['tcping']),
          stagesConfigJson: JSON.stringify(
            StagesConfigSchema.parse({
              primary: [
                {
                  providerAccountId: 'prov_paused_sat',
                  checkTypes: ['tcping'],
                  probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
                },
              ],
              review: [],
              enableControlCheckOnFailure: false,
            }),
          ),
          pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
          thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
          nextRunAtUtc: t0 - 1_000,
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        },
      ]);

      let webhookCalls = 0;
      const webhookFetch: typeof fetch = async (input) => {
        if (String(input).includes('alerts.example.com')) {
          webhookCalls += 1;
          return new Response('ok', { status: 200 });
        }
        return new Response('ok', { status: 200 });
      };
      const doh = makeDohFetch(dohRecords);

      // Tick 1: budget hits 32/32 -> morning digest & system alerts MUST defer (no failed notification_logs!)
      const tick1 = await runMinuteTick(testEnv, t0, {
        skipMaintenance: true,
        dohFetch: doh.fetchImpl,
        fetchImpl: webhookFetch,
        adapterOverride: {
          pollResult: async () => ({
            status: 'completed',
            observations: [
              {
                probeCode: 'gp-1',
                probeGroup: 'overseas',
                ipVersion: 4,
                success: true,
                rttAvgMs: 15,
                errorClass: 'none',
              },
            ],
          }),
        },
      });

      expect(tick1.subrequestsUsed).toBe(32);
      expect(tick1.morningDigestsSent).toBe(0);
      expect(tick1.systemAlertsSent).toBe(0);
      expect(webhookCalls).toBe(0);

      const failedLogsAfterTick1 = await db
        .select()
        .from(notificationLogs)
        .where(eq(notificationLogs.status, 'failed'))
        .all();
      expect(failedLogsAfterTick1).toHaveLength(0);

      // Tick 2 (1 minute later): budget is fresh -> deferred morning digest & paused_budget alert deliver cleanly!
      const tick2 = await runMinuteTick(testEnv, t0 + 60_000, {
        skipMaintenance: true,
        dohFetch: doh.fetchImpl,
        fetchImpl: webhookFetch,
      });

      expect(tick2.errors).toEqual([]);
      expect(tick2.morningDigestsSent).toBe(1);
      expect(tick2.systemAlertsSent).toBeGreaterThanOrEqual(1);
      expect(webhookCalls).toBeGreaterThanOrEqual(2);
    });

    it('Important #3: estimateQueueMessageSubrequests returns 12 for quota_saver primary queue_finalize_batch with review entries and defers in handleCheckQueueBatch', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T13:00:00Z');

      const reviewStages = StagesConfigSchema.parse({
        primary: [
          {
            providerAccountId: 'prov_gp',
            checkTypes: ['tcping'],
            probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          },
        ],
        review: [
          {
            providerAccountId: 'prov_bt',
            checkTypes: ['tcping'],
            probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          },
        ],
        enableControlCheckOnFailure: false,
      });

      await db.insert(checkBatches).values([
        {
          id: 'b_fin_rev_est',
          planId: null,
          triggerType: 'schedule',
          mutateHysteresis: 0,
          sendNotifications: 0,
          scheduledForUtc: t0,
          status: 'running',
          currentStage: 'primary',
          ruleVersion: 'v1.0',
          snapshotJson: JSON.stringify({
            planName: 'QS Review',
            checkStrategy: 'quota_saver',
            enabledCheckTypes: ['tcping'],
            stagesConfig: reviewStages,
            pollingConfig: PollingConfigSchema.parse({}),
            thresholds: ThresholdsSchema.parse({}),
            notificationPolicyId: null,
            controlTargets: DEFAULT_CONTROL_TARGETS,
            nodes: [],
          }),
          totalTasks: 1,
          completedTasks: 1,
          failedTasks: 0,
          deadlineAt: t0 + 300_000,
          startedAt: t0,
        },
        {
          id: 'b_fin_full_est',
          planId: null,
          triggerType: 'schedule',
          mutateHysteresis: 0,
          sendNotifications: 0,
          scheduledForUtc: t0,
          status: 'running',
          currentStage: 'primary',
          ruleVersion: 'v1.0',
          snapshotJson: JSON.stringify({
            planName: 'Full Mode',
            checkStrategy: 'full',
            enabledCheckTypes: ['tcping'],
            stagesConfig: reviewStages,
            pollingConfig: PollingConfigSchema.parse({}),
            thresholds: ThresholdsSchema.parse({}),
            notificationPolicyId: null,
            controlTargets: DEFAULT_CONTROL_TARGETS,
            nodes: [],
          }),
          totalTasks: 1,
          completedTasks: 1,
          failedTasks: 0,
          deadlineAt: t0 + 300_000,
          startedAt: t0,
        },
        {
          id: 'b_fin_ctrl_est',
          planId: null,
          triggerType: 'schedule',
          mutateHysteresis: 0,
          sendNotifications: 0,
          scheduledForUtc: t0,
          status: 'running',
          currentStage: 'control',
          ruleVersion: 'v1.0',
          snapshotJson: JSON.stringify({
            planName: 'Control Stage',
            checkStrategy: 'quota_saver',
            enabledCheckTypes: ['tcping'],
            stagesConfig: reviewStages,
            pollingConfig: PollingConfigSchema.parse({}),
            thresholds: ThresholdsSchema.parse({}),
            notificationPolicyId: null,
            controlTargets: DEFAULT_CONTROL_TARGETS,
            nodes: [],
          }),
          totalTasks: 1,
          completedTasks: 1,
          failedTasks: 0,
          deadlineAt: t0 + 300_000,
          startedAt: t0,
        },
      ]);

      expect(
        await estimateQueueMessageSubrequests(
          db,
          { type: 'queue_finalize_batch', batchId: 'b_fin_rev_est' },
          t0,
        ),
      ).toBe(12);
      expect(
        await estimateQueueMessageSubrequests(
          db,
          { type: 'queue_finalize_batch', batchId: 'b_fin_full_est' },
          t0,
        ),
      ).toBe(0);
      expect(
        await estimateQueueMessageSubrequests(
          db,
          { type: 'queue_finalize_batch', batchId: 'b_fin_ctrl_est' },
          t0,
        ),
      ).toBe(0);

      // In handleCheckQueueBatch, 20 (queue_dns_refresh) + 12 (queue_finalize_batch) = 32 > 30 -> msg2 MUST defer!
      const tenHosts = Array.from({ length: 10 }, (_, idx) => `q-est-${idx + 1}.example.com`);
      const mb = makeMessageBatch<QueuePayload>([
        { type: 'queue_dns_refresh', hosts: tenHosts },
        { type: 'queue_finalize_batch', batchId: 'b_fin_rev_est' },
      ]);
      const doh = makeDohFetch({});
      await handleCheckQueueBatch(mb.batch, testEnv, { nowMs: t0, dohFetch: doh.fetchImpl });

      expect(mb.messages[0]?.acked).toBe(true);
      expect(mb.messages[1]?.retried).toBe(true);
      expect(mb.messages[1]?.retryDelaySeconds).toBe(10);
    });

    it('Important #4: enforces real runtime fetch budget (<= 20 Step 2 / <= 32 total) across HTTP redirects in queue-saver polling and does not inflate budget for skipped expired tasks', async () => {
      const db = createDb(env.DB);
      const { testEnv } = createSpyEnv();
      const t0 = Date.parse('2026-12-09T14:00:00Z');

      await db.insert(providerAccounts).values({
        id: 'prov_gp_redir',
        providerType: 'globalping',
        name: 'GP Redirect Test',
        enabled: 1,
        priority: 10,
        configJson: '{}',
        capabilitiesJson: JSON.stringify(DEFAULT_GP_CAPS),
        createdAt: t0 - 60_000,
        updatedAt: t0 - 60_000,
      });

      // Part A: 10 queue-saver polling tasks where each task triggers 3 HTTP 302 redirects (4 real fetches/task)
      // Runtime fetch wrapper MUST stop Step 2 at <= 20 real fetches (not 40!) and total <= 32!
      await db.insert(checkBatches).values({
        id: 'b_qs_redir',
        planId: null,
        triggerType: 'schedule',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0 - 120_000,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          planName: 'QS Redirects',
          checkStrategy: 'quota_saver',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({}),
          pollingConfig: PollingConfigSchema.parse({ queueSaverMode: true, pollIntervalSec: 60 }),
          thresholds: ThresholdsSchema.parse({}),
          notificationPolicyId: null,
          controlTargets: DEFAULT_CONTROL_TARGETS,
          nodes: [],
        }),
        totalTasks: 10,
        completedTasks: 0,
        failedTasks: 0,
        deadlineAt: t0 + 300_000,
        startedAt: t0 - 120_000,
      });

      for (let i = 1; i <= 10; i++) {
        await db.insert(checkTasks).values({
          id: `t_qs_redir_${i}`,
          batchId: 'b_qs_redir',
          providerAccountId: 'prov_gp_redir',
          targetKey: `203.0.113.${i}:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `203.0.113.${i}`,
          targetPort: 443,
          targetIpVersion: 4,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: `idem_qs_redir_${i}`,
          stage: 'polling',
          externalTaskId: `ext_redir_${i}`,
          nextPollAt: t0 - 1_000,
          deadlineAt: t0 + 300_000,
          updatedAt: t0 - 60_000,
        });
      }

      // 6 uncached domain nodes on a due plan -> up to 12 DoH fetches
      const dohRecords: Record<string, { a?: string[] }> = {};
      for (let i = 1; i <= 6; i++) {
        const host = `redir-doh-${i}.example.com`;
        dohRecords[host] = { a: [`203.0.113.${150 + i}`] };
        await db.insert(nodes).values({
          id: `n_redir_doh_${i}`,
          name: `Redir DoH ${i}`,
          host,
          port: 443,
          endpointKey: `${host}:443`,
          identityKey: `${host}:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        });
      }

      await db.insert(checkPlans).values({
        id: 'plan_redir_doh',
        name: 'Redir DoH Plan',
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
                providerAccountId: 'prov_gp_redir',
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
        nextRunAtUtc: t0,
        createdAt: t0 - 60_000,
        updatedAt: t0 - 60_000,
      });

      let step2RealFetches = 0;
      const multiCallFetch: typeof fetch = async () => {
        step2RealFetches += 1;
        return new Response('ok', { status: 200 });
      };

      const doh = makeDohFetch(dohRecords);
      const tickA = await runMinuteTick(testEnv, t0, {
        skipMaintenance: true,
        fetchImpl: multiCallFetch,
        dohFetch: doh.fetchImpl,
        adapterFactory: (_account, deps) => ({
          type: 'globalping',
          getCapabilities: () => DEFAULT_GP_CAPS,
          listProbes: async () => [],
          getQuota: async () => null,
          submitCheck: async () => ({ mode: 'async', externalTaskId: 'ext_unused' }),
          pollResult: async (_ctx, extId) => {
            // Simulate a multi-request poll (e.g. redirects / pagination / catalog fetch = 4 real fetches/task)
            const activeFetch = deps.fetchImpl ?? fetch;
            for (let hop = 0; hop < 4; hop += 1) {
              await activeFetch(`https://api.globalping.io/v1/measurements/${extId}?hop=${hop}`);
            }
            return {
              status: 'completed',
              observations: [
                {
                  probeCode: 'gp-1',
                  probeGroup: 'overseas',
                  ipVersion: 4,
                  success: true,
                  rttAvgMs: 12,
                  errorClass: 'none',
                },
              ],
            };
          },
        }),
      });

      expect(tickA.errors).toEqual([]);
      // Step 2 MUST NOT exceed 20 real fetches (10 tasks * 4 fetches = 40 without runtime fetch budget guard!)
      expect(step2RealFetches).toBeLessThanOrEqual(20);
      expect(step2RealFetches).toBe(20);
      expect(step2RealFetches + doh.getCallCount()).toBeLessThanOrEqual(32);
      expect(tickA.subrequestsUsed).toBe(step2RealFetches + doh.getCallCount());

      // No task should have been permanently failed with provider_error just for hitting the Step 2 cap
      const redirTasksAfter = await db
        .select()
        .from(checkTasks)
        .where(eq(checkTasks.batchId, 'b_qs_redir'))
        .all();
      expect(redirTasksAfter.some((t) => t.stage === 'provider_error')).toBe(false);

      // Part B: Skipped/past-deadline queue-saver tasks MUST NOT inflate budget.used and starve idle DoH
      await clearAllTables();
      await db.insert(providerAccounts).values({
        id: 'prov_gp_skip',
        providerType: 'globalping',
        name: 'GP Skip Test',
        enabled: 1,
        priority: 10,
        configJson: '{}',
        capabilitiesJson: JSON.stringify(DEFAULT_GP_CAPS),
        createdAt: t0 - 60_000,
        updatedAt: t0 - 60_000,
      });
      await db.insert(checkBatches).values({
        id: 'b_qs_skip',
        planId: null,
        triggerType: 'schedule',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0 - 120_000,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v1.0',
        snapshotJson: JSON.stringify({
          planName: 'QS Skip',
          checkStrategy: 'quota_saver',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({}),
          pollingConfig: PollingConfigSchema.parse({ queueSaverMode: true, pollIntervalSec: 60 }),
          thresholds: ThresholdsSchema.parse({}),
          notificationPolicyId: null,
          controlTargets: DEFAULT_CONTROL_TARGETS,
          nodes: [],
        }),
        totalTasks: 16,
        completedTasks: 0,
        failedTasks: 0,
        deadlineAt: t0 + 300_000,
        startedAt: t0 - 120_000,
      });

      // 15 tasks whose task-level deadlineAt <= t0 (0 real fetches) + 1 live task (1 real fetch)
      for (let i = 1; i <= 15; i++) {
        await db.insert(checkTasks).values({
          id: `t_qs_exp_${i}`,
          batchId: 'b_qs_skip',
          providerAccountId: 'prov_gp_skip',
          targetKey: `203.0.113.${i}:443`,
          checkType: 'tcping',
          phase: 'primary',
          targetHost: `203.0.113.${i}`,
          targetPort: 443,
          targetIpVersion: 4,
          probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
          idempotencyKey: `idem_qs_exp_${i}`,
          stage: 'polling',
          externalTaskId: `ext_exp_${i}`,
          nextPollAt: t0 - 1_000,
          deadlineAt: t0 - 500, // expired -> timed out with 0 fetches
          updatedAt: t0 - 60_000,
        });
      }
      await db.insert(checkTasks).values({
        id: 't_qs_live_1',
        batchId: 'b_qs_skip',
        providerAccountId: 'prov_gp_skip',
        targetKey: '203.0.113.99:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: '203.0.113.99',
        targetPort: 443,
        targetIpVersion: 4,
        probeSelectionJson: JSON.stringify({ groups: ['overseas'], limitPerGroup: 1 }),
        idempotencyKey: 'idem_qs_live_1',
        stage: 'polling',
        externalTaskId: 'ext_live_1',
        nextPollAt: t0 - 1_000,
        deadlineAt: t0 + 300_000,
        updatedAt: t0 - 60_000,
      });

      const dohBRecords: Record<string, { a?: string[] }> = {};
      for (let i = 1; i <= 4; i++) {
        const host = `skip-idle-${i}.example.com`;
        dohBRecords[host] = { a: [`203.0.113.${200 + i}`] };
        await db.insert(nodes).values({
          id: `n_skip_idle_${i}`,
          name: `Skip Idle ${i}`,
          host,
          port: 443,
          endpointKey: `${host}:443`,
          identityKey: `${host}:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        });
      }

      let livePollFetches = 0;
      const dohB = makeDohFetch(dohBRecords);
      const tickB = await runMinuteTick(testEnv, t0, {
        skipMaintenance: true,
        dohFetch: dohB.fetchImpl,
        fetchImpl: async () => {
          livePollFetches += 1;
          return new Response(
            JSON.stringify({
              id: 'ext_live_1',
              type: 'ping',
              status: 'finished',
              results: [
                {
                  probe: { country: 'US', city: 'New York', network: 'AS1' },
                  result: { status: 'finished', resolvedAddress: '203.0.113.99', stats: { avg: 10, loss: 0 } },
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        },
      });

      expect(tickB.errors).toEqual([]);
      expect(livePollFetches).toBe(1);
      expect(tickB.dohHostsRefreshed).toBe(4);
      // 1 real poll fetch + 8 idle DoH fetches = 9 (NOT 16 + 8 = 24!)
      expect(tickB.subrequestsUsed).toBe(9);
    });
  });

  describe('Final Fix Wave (#4, #5, #8, #9)', () => {
    it('Final Fix Wave (#4): routeTaskForIpVersion native_param inspects partial supportsIpv6 catalog entries & primary probeCodes and falls back on unsupported groups', () => {
      const nowMs = Date.UTC(2026, 11, 9, 14, 0, 0);
      const primaryNative: RoutingProviderAccount = {
        id: 'prov_native_partial',
        providerType: 'bt_probe',
        enabled: 1,
        configJson: JSON.stringify({ ipv6Mode: 'native_param' }), // No explicit ipv6SupportedProbeCodes!
      };
      const fallbackSh: RoutingProviderAccount = {
        id: 'prov_sh_fb_f4',
        providerType: 'self_hosted',
        enabled: 1,
        configJson: '{}',
      };

      const catalogByAccount = new Map<string, RoutingProbeCatalogEntry[]>([
        [
          'prov_native_partial',
          [
            { probeCode: '101', probeGroup: 'cn_ct', online: 1, supportsIpv6: 1 },
            { probeCode: '103', probeGroup: 'cn_ct', online: 1, supportsIpv6: 0 },
            { probeCode: '102', probeGroup: 'cn_cu', online: 1, supportsIpv6: 0 },
          ],
        ],
      ]);
      const agentsByAccount = new Map<string, RoutingSelfHostedAgent[]>([
        [
          'prov_sh_fb_f4',
          [
            {
              id: 'agent_fb_cu',
              probeGroup: 'cn_cu',
              enabled: 1,
              online: 1,
              supportsIpv6: 1,
            },
            {
              id: 'agent_fb_ct',
              probeGroup: 'cn_ct',
              enabled: 1,
              online: 1,
              supportsIpv6: 1,
            },
          ],
        ],
      ]);

      // Case A: group selection ['cn_ct', 'cn_cu'] -> cn_ct stays on primary, cn_cu falls back to prov_sh_fb_f4!
      const routedGroups = routeTaskForIpVersion(
        {
          providerAccountId: 'prov_native_partial',
          checkType: 'tcping',
          targetHost: 'v6.example.com',
          targetPort: 443,
          targetSni: null,
          targetIpVersion: 6,
          resolvedTargetIp: '2606:4700::1',
          probeSelection: { groups: ['cn_ct', 'cn_cu'], limitPerGroup: 1, ipVersion: 6 },
        },
        primaryNative,
        [fallbackSh],
        catalogByAccount,
        agentsByAccount,
        nowMs,
      );

      expect(routedGroups).toHaveLength(2);
      const primaryRoute = routedGroups.find((r) => r.providerAccountId === 'prov_native_partial');
      const fallbackRoute = routedGroups.find((r) => r.providerAccountId === 'prov_sh_fb_f4');
      expect(primaryRoute?.probeSelection.groups).toEqual(['cn_ct']);
      expect(fallbackRoute?.probeSelection.groups).toEqual(['cn_cu']);
      expect(fallbackRoute?.routedFromPrimary).toBe(true);

      // Case B: primary explicit probeCodes=['103'] (supportsIpv6=0 even though '101' in cn_ct supports v6) -> falls back!
      const routedCodes = routeTaskForIpVersion(
        {
          providerAccountId: 'prov_native_partial',
          checkType: 'tcping',
          targetHost: 'v6.example.com',
          targetPort: 443,
          targetSni: null,
          targetIpVersion: 6,
          resolvedTargetIp: '2606:4700::1',
          probeSelection: { probeCodes: ['103'], ipVersion: 6 },
        },
        primaryNative,
        [fallbackSh],
        catalogByAccount,
        agentsByAccount,
        nowMs,
      );

      expect(routedCodes).toHaveLength(1);
      expect(routedCodes[0]?.providerAccountId).toBe('prov_sh_fb_f4');
      expect(routedCodes[0]?.probeSelection.groups).toEqual(['cn_ct']);
      expect(routedCodes[0]?.routedFromPrimary).toBe(true);
    });

    it('Final Fix Wave (#5): IPv6 control checks never route onto a different fallback provider when originating provider lacks IPv6 capability', async () => {
      const db = createDb(env.DB);
      const { testEnv, sent } = createSpyEnv();
      const t0 = Date.now();

      // Originating self_hosted provider has NO IPv6-capable agent in cn_ct anymore; fallback self_hosted provider DOES!
      await db.insert(providerAccounts).values([
        {
          id: 'prov_sh_orig_f5',
          providerType: 'self_hosted',
          name: 'Originating SH',
          enabled: 1,
          priority: 1,
          configJson: '{}',
          capabilitiesJson: '{}',
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'prov_sh_fb_f5',
          providerType: 'self_hosted',
          name: 'Fallback SH',
          enabled: 1,
          priority: 2,
          configJson: '{}',
          capabilitiesJson: '{}',
          createdAt: t0,
          updatedAt: t0,
        },
      ]);

      await db.insert(selfHostedAgents).values([
        {
          id: 'agent_orig_nov6_f5',
          providerAccountId: 'prov_sh_orig_f5',
          name: 'Orig CT NoV6',
          probeGroup: 'cn_ct',
          baseUrl: 'https://orig-ct.example.com',
          secretEncrypted: await encryptSecret(
            env.APP_MASTER_KEY,
            'sec-orig',
            'self_hosted_agents:agent_orig_nov6_f5:secret',
          ),
          enabled: 1,
          online: 1,
          supportsIpv6: 0,
          supportsIcmp: 1,
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'agent_fb_online_f5',
          providerAccountId: 'prov_sh_fb_f5',
          name: 'Fallback CT Online',
          probeGroup: 'cn_ct',
          baseUrl: 'https://fb-ct.example.com',
          secretEncrypted: await encryptSecret(
            env.APP_MASTER_KEY,
            'sec-fb',
            'self_hosted_agents:agent_fb_online_f5:secret',
          ),
          enabled: 1,
          online: 1,
          supportsIpv6: 1,
          supportsIcmp: 1,
          createdAt: t0,
          updatedAt: t0,
        },
      ]);

      await db.insert(nodes).values({
        id: 'n_f5_v6',
        name: 'V6-Ctrl-Test',
        host: '2606:4700::55',
        port: 443,
        endpointKey: '2606:4700::55:443',
        identityKey: '2606:4700::55:443||tcp',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        tagsJson: '[]',
        sourceType: 'manual',
        sourceStatus: 'active',
        enabled: 1,
        detectedIpProtocol: 'ipv6',
        ipProtocolSource: 'literal',
        dnsResolvedIpv6Json: JSON.stringify(['2606:4700::55']),
        createdAt: t0,
        updatedAt: t0,
      });

      await db.insert(checkBatches).values({
        id: 'b_f5_ctrl',
        planId: null,
        triggerType: 'manual_node',
        mutateHysteresis: 0,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'running',
        currentStage: 'primary',
        ruleVersion: 'v2.0',
        snapshotJson: JSON.stringify({
          planName: null,
          checkStrategy: 'full',
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_sh_orig_f5',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct'], limitPerGroup: 1, ipVersion: 6 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: true,
          }),
          pollingConfig: PollingConfigSchema.parse({}),
          thresholds: ThresholdsSchema.parse({}),
          notificationPolicyId: null,
          controlTargets: DEFAULT_CONTROL_TARGETS,
          ipv6FallbackProviderIds: ['prov_sh_fb_f5'],
          nodes: [
            {
              id: 'n_f5_v6',
              name: 'V6-Ctrl-Test',
              host: '2606:4700::55',
              port: 443,
              sni: null,
              endpointKey: '2606:4700::55:443',
              probeCapability: 'tcp_supported',
              detectedIpProtocol: 'ipv6',
              ipVersionOverride: 'auto',
              dnsResolvedIpv4: [],
              dnsResolvedIpv6: ['2606:4700::55'],
              auxDiagnosticPorts: [],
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
        id: 'task_f5_primary',
        batchId: 'b_f5_ctrl',
        providerAccountId: 'prov_sh_orig_f5',
        targetKey: '2606:4700::55:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: '2606:4700::55',
        targetPort: 443,
        targetIpVersion: 6,
        resolvedTargetIp: '2606:4700::55',
        probeSelectionJson: JSON.stringify({ groups: ['cn_ct'], limitPerGroup: 1, ipVersion: 6 }),
        idempotencyKey: 'idem_f5_primary',
        stage: 'completed',
        deadlineAt: t0 + 300_000,
        updatedAt: t0,
      });

      await db.insert(probeObservations).values({
        id: 'obs_f5_fail',
        batchId: 'b_f5_ctrl',
        taskId: 'task_f5_primary',
        providerAccountId: 'prov_sh_orig_f5',
        providerType: 'self_hosted',
        targetKey: '2606:4700::55:443',
        checkType: 'tcping',
        probeCode: 'agent_orig_nov6_f5',
        probeGroup: 'cn_ct',
        ipVersion: 6,
        success: 0,
        errorClass: 'target_unreachable',
        observedAt: t0,
      });

      const mb = makeMessageBatch<QueuePayload>([
        { type: 'queue_finalize_batch', batchId: 'b_f5_ctrl' },
      ]);
      await handleCheckQueueBatch(mb.batch, testEnv, { nowMs: t0 + 1_000 });

      // Must NEVER create a control task on fallback prov_sh_fb_f5, and batch must finalize cleanly!
      const controlTasks = (
        await db.select().from(checkTasks).where(eq(checkTasks.batchId, 'b_f5_ctrl')).all()
      ).filter((t) => t.phase === 'control');
      expect(controlTasks.some((t) => t.providerAccountId === 'prov_sh_fb_f5')).toBe(false);
      expect(controlTasks).toHaveLength(0);
      expect(sent.filter((m) => m.body.type === 'queue_submit_chunk')).toHaveLength(0);
      const batchAfter = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, 'b_f5_ctrl'))
        .get();
      expect(batchAfter?.status).toBe('completed');
    });

    it('Final Fix Wave (#8): mid-call SUBREQUEST_LIMIT in Morning Digest and System Alert skips inserting failed dedup row and retries cleanly on next tick', async () => {
      const db = createDb(env.DB);
      // 2026-12-09 08:00 Asia/Shanghai = 2026-12-09 00:00 UTC (outside quiet hours 00:00-06:00)
      const t1 = Date.UTC(2026, 11, 9, 0, 0, 0);
      const t2 = t1 + 60_000;

      const encWebhook = await encryptSecret(
        env.APP_MASTER_KEY,
        JSON.stringify({ url: 'https://hooks.example.com/f8', method: 'POST' }),
        'notification_channels:ch_f8:config',
      );
      await db.insert(notificationChannels).values({
        id: 'ch_f8',
        name: 'F8 Webhook',
        channelType: 'webhook',
        enabled: 1,
        configEncrypted: encWebhook,
        createdAt: t1 - 3_600_000,
        updatedAt: t1 - 3_600_000,
      });

      await db.insert(notificationPolicies).values({
        id: 'pol_f8',
        name: 'F8 Policy',
        channelIdsJson: JSON.stringify(['ch_f8']),
        contentMode: 'abnormal_only',
        aggregationMode: 'batch_summary',
        triggerMode: 'incident_and_recovery',
        cooldownMin: 30,
        repeatIntervalHr: 0,
        quietHoursJson: JSON.stringify({
          enabled: true,
          start: '00:00',
          end: '06:00',
          timezone: 'Asia/Shanghai',
          morningDigest: true,
        }),
        systemAlertsEnabled: 1,
        createdAt: t1 - 3_600_000,
        updatedAt: t1 - 3_600_000,
      });

      await db.insert(nodes).values({
        id: 'n_f8',
        name: 'F8-Node',
        host: 'f8.example.com',
        port: 443,
        endpointKey: 'f8.example.com:443',
        identityKey: 'f8.example.com:443||tcp',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        tagsJson: '[]',
        sourceType: 'manual',
        sourceStatus: 'active',
        enabled: 1,
        createdAt: t1 - 3_600_000,
        updatedAt: t1 - 3_600_000,
      });

      await db.insert(nodeCurrentStates).values({
        nodeId: 'n_f8',
        status: 'gfw_blocked',
        gfwBlockScope: 'port_blocked',
        remediationHint: '端口被墙',
        ruleVersion: 'v2.0',
        explanationText: '夜间被墙',
        lastCheckedAt: t1 - 3_600_000,
      });

      // Seed a suppressed_quiet notification log from overnight
      await db.insert(notificationLogs).values({
        id: 'nlog_f8_quiet',
        batchId: 'b_f8_night',
        planId: 'pol_f8',
        nodeId: 'n_f8',
        channelId: 'ch_f8',
        alertType: 'node_result',
        status: 'suppressed_quiet',
        attempts: 0,
        sentAt: t1 - 3_600_000,
      });

      const subrequestLimitFetch: typeof fetch = async () => {
        throw new Error('Too many subrequests');
      };

      // Tick 1: SUBREQUEST_LIMIT during Morning Digest -> 0 sent, NO morning_digest dedup log row written!
      const digestTick1 = await runQuietHoursMorningDigests(db, env, t1, {
        fetchImpl: subrequestLimitFetch,
      });
      expect(digestTick1.sent).toBe(0);
      const digestLogsAfterTick1 = await db
        .select()
        .from(notificationLogs)
        .where(eq(notificationLogs.alertType, 'morning_digest'))
        .all();
      expect(digestLogsAfterTick1).toHaveLength(0);

      // Tick 1: SUBREQUEST_LIMIT during System Alert -> 0 sent, NO system_alert dedup log row written!
      const sysTick1 = await triggerSystemAlertOncePerUtcDay(
        db,
        env,
        {
          kind: 'provider_circuit_open',
          title: 'Circuit Open F8',
          message: 'Circuit opened',
          severity: 'critical',
          sourceId: 'prov_f8',
        },
        'circuit_open:prov_f8',
        t1,
        { fetchImpl: subrequestLimitFetch },
      );
      expect(sysTick1.sent).toBe(0);
      const sysLogsAfterTick1 = await db
        .select()
        .from(notificationLogs)
        .where(eq(notificationLogs.alertType, 'system_alert'))
        .all();
      expect(sysLogsAfterTick1).toHaveLength(0);

      // Tick 2: healthy fetch -> BOTH Morning Digest and System Alert retry cleanly and succeed!
      const okFetch: typeof fetch = async () => Response.json({ ok: true });
      const digestTick2 = await runQuietHoursMorningDigests(db, env, t2, { fetchImpl: okFetch });
      expect(digestTick2.sent).toBe(1);
      const digestLogsAfterTick2 = await db
        .select()
        .from(notificationLogs)
        .where(eq(notificationLogs.alertType, 'morning_digest'))
        .all();
      expect(digestLogsAfterTick2).toHaveLength(1);
      expect(digestLogsAfterTick2[0]?.status).toBe('sent');

      const sysTick2 = await triggerSystemAlertOncePerUtcDay(
        db,
        env,
        {
          kind: 'provider_circuit_open',
          title: 'Circuit Open F8',
          message: 'Circuit opened',
          severity: 'critical',
          sourceId: 'prov_f8',
        },
        'circuit_open:prov_f8',
        t2,
        { fetchImpl: okFetch },
      );
      expect(sysTick2.sent).toBe(1);
      const sysLogsAfterTick2 = await db
        .select()
        .from(notificationLogs)
        .where(eq(notificationLogs.alertType, 'system_alert'))
        .all();
      expect(sysLogsAfterTick2).toHaveLength(1);
      expect(sysLogsAfterTick2[0]?.status).toBe('sent');
    });

    it('Final Fix Wave (#9): handleDnsRefresh filters hosts in SQL with chunked IN (...) without scanning unrelated active nodes', async () => {
      const db = createDb(env.DB);
      const t0 = Date.UTC(2026, 11, 9, 14, 30, 0);

      // Seed 55 hosts (crossing D1_IN_CHUNK_SIZE=50) + 2 active nodes on chunk-host-0 + 1 removed node on chunk-host-0 + 2 unrelated active nodes
      const seedRows: Array<typeof nodes.$inferInsert> = [];
      const chunkHosts: string[] = [];
      for (let i = 0; i < 55; i += 1) {
        const host = `f9-host-${String(i).padStart(2, '0')}.example.com`;
        chunkHosts.push(host);
        seedRows.push({
          id: `n_f9_${i}`,
          name: `F9-Node-${i}`,
          host,
          port: 443,
          endpointKey: `${host}:443`,
          identityKey: `${host}:443||tcp`,
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        });
      }
      // Second active node sharing f9-host-00.example.com (different port) + a removed_from_source node on same host
      seedRows.push(
        {
          id: 'n_f9_0_altport',
          name: 'F9-Node-0-AltPort',
          host: 'f9-host-00.example.com',
          port: 8443,
          endpointKey: 'f9-host-00.example.com:8443',
          identityKey: 'f9-host-00.example.com:8443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        },
        {
          id: 'n_f9_0_removed',
          name: 'F9-Node-0-Removed',
          host: 'f9-host-00.example.com',
          port: 9443,
          endpointKey: 'f9-host-00.example.com:9443',
          identityKey: 'f9-host-00.example.com:9443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'subscription',
          sourceStatus: 'removed_from_source',
          enabled: 1,
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        },
        {
          id: 'n_f9_unrelated_1',
          name: 'F9-Unrelated-1',
          host: 'unrelated-1.example.com',
          port: 443,
          endpointKey: 'unrelated-1.example.com:443',
          identityKey: 'unrelated-1.example.com:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          createdAt: t0 - 60_000,
          updatedAt: t0 - 60_000,
        },
      );
      for (let i = 0; i < seedRows.length; i += 3) {
        await db.insert(nodes).values(seedRows.slice(i, i + 3));
      }

      // Spy on D1Database.prepare to inspect SQL executed against `nodes`
      const nodeSelectQueries: string[] = [];
      const spyDb = new Proxy(env.DB, {
        get(target, prop, receiver) {
          if (prop === 'prepare') {
            return (query: string) => {
              if (/select\b/i.test(query) && /from\s+"?nodes"?/i.test(query)) {
                nodeSelectQueries.push(query);
              }
              return target.prepare(query);
            };
          }
          const value = Reflect.get(target, prop, receiver);
          return typeof value === 'function' ? value.bind(target) : value;
        },
      });
      const spyEnv: Cloudflare.Env = { ...env, DB: spyDb };

      const dohRecords: Record<string, { a?: string[]; aaaa?: string[] }> = {};
      for (let i = 0; i < 55; i += 1) {
        dohRecords[chunkHosts[i]!] = { a: [`203.0.113.${(i % 200) + 1}`] };
      }
      dohRecords['unrelated-1.example.com'] = { a: ['203.0.113.250'] };
      const doh = makeDohFetch(dohRecords);

      // Call 1: 55 hosts -> MUST issue 2 chunked SQL IN (...) queries (50 + 5) and ZERO full-table scans!
      await handleDnsRefresh(
        spyEnv,
        { type: 'queue_dns_refresh', hosts: chunkHosts },
        { nowMs: t0, dohFetch: doh.fetchImpl },
      );

      expect(nodeSelectQueries.length).toBe(2);
      for (const sqlText of nodeSelectQueries) {
        expect(sqlText.toLowerCase()).toContain(' in (');
      }

      // Both active nodes on f9-host-00.example.com were updated; removed node & unrelated active node were NOT!
      const n0 = await db.select().from(nodes).where(eq(nodes.id, 'n_f9_0')).get();
      const n0Alt = await db.select().from(nodes).where(eq(nodes.id, 'n_f9_0_altport')).get();
      const n0Rem = await db.select().from(nodes).where(eq(nodes.id, 'n_f9_0_removed')).get();
      const nUnrel = await db.select().from(nodes).where(eq(nodes.id, 'n_f9_unrelated_1')).get();

      expect(n0?.detectedIpProtocol).toBe('ipv4');
      expect(n0Alt?.detectedIpProtocol).toBe('ipv4');
      expect(n0Rem?.detectedIpProtocol).toBe('unknown');
      expect(nUnrel?.detectedIpProtocol).toBe('unknown');
      expect(doh.calledHosts.some((h) => h.startsWith('unrelated-1.example.com:'))).toBe(false);
    });
  });
});
