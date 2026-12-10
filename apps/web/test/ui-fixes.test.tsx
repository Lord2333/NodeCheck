import { estimateSystemCost } from '@nodecheck/shared';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CronVisualEditor } from '../src/components/CronVisualEditor';
import { NodeDetailDrawer } from '../src/components/NodeDetailDrawer';
import type {
  NodeDetailData,
  NodeListItem,
  NotificationChannelItem,
  PlanItem,
  ProviderAccountItem,
  SelfHostedAgentItem,
  SettingsGetResponse,
} from '../src/lib/api';
import { DashboardPage } from '../src/pages/Dashboard';
import { HistoryPage } from '../src/pages/History';
import { NodesPage } from '../src/pages/Nodes';
import { NotificationsPage } from '../src/pages/Notifications';
import { PlansPage } from '../src/pages/Plans';
import { SettingsPage } from '../src/pages/Settings';
import viteConfig from '../vite.config';

function jsonOk(data: unknown, status = 200): Response {
  return new Response(JSON.stringify({ ok: true, data }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function jsonErr(status: number, code: string, message: string): Response {
  return new Response(JSON.stringify({ ok: false, error: { code, message } }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeSettingsResponse(overrides?: Partial<SettingsGetResponse>): SettingsGetResponse {
  return {
    runtime: {
      defaultTimezone: 'Asia/Shanghai',
      defaultPollIntervalSec: 15,
      defaultMaxPollAttempts: 10,
      defaultDeadlineSec: 300,
      defaultChunkSize: 8,
      queueSaverMode: false,
      controlTargets: {
        domestic: [{ host: '223.5.5.5', port: 443 }],
        overseas: [{ host: '1.1.1.1', port: 443 }],
      },
      retentionDays: { observations: 14, batches: 90, daily: 365 },
    },
    cost_model: {
      cfPlan: 'free',
      warnPct: 60,
      dangerPct: 85,
      avgUiReqDay: 200,
      reviewTriggerRatio: 0.1,
    },
    cf_access: {
      mode: 'sso_bypass',
      teamDomain: 'demo.cloudflareaccess.com',
      aud: 'aud-tag-1234',
      allowedEmails: ['a@example.com'],
    },
    auth: {
      initialized: true,
      mustChangePassword: false,
      updatedAt: 1700000000000,
      hashVersion: 'pbkdf2_v1',
    },
    zeroCostPreset: {
      nodeCount: 50,
      dedupRatio: 1,
      cfPlan: 'free',
      retentionDays: 14,
      plans: [],
    },
    ...overrides,
  };
}

function makePlan(overrides?: Partial<PlanItem>): PlanItem {
  return {
    id: 'plan_1',
    name: '主巡检计划',
    enabled: true,
    targetSelector: { mode: 'all' },
    cronExpr: '0 */2 * * *',
    visualSchedule: { mode: 'interval_hour', everyHour: 2, minute: 0 },
    timezone: 'Asia/Shanghai',
    checkStrategy: 'quota_saver',
    enabledCheckTypes: ['tcping'],
    stagesConfig: {
      primary: [],
      review: [],
      enableControlCheckOnFailure: true,
    },
    pollingConfig: {
      pollIntervalSec: 60,
      maxPollAttempts: 5,
      deadlineSec: 300,
      chunkSize: 10,
      queueSaverMode: true,
    },
    thresholds: {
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
    },
    overlapPolicy: 'skip',
    missedRunPolicy: 'coalesce_once',
    notificationPolicyId: null,
    nextRunAtUtc: null,
    lastRunAtUtc: null,
    createdAt: 1700000000000,
    updatedAt: 1700000000000,
    ...overrides,
  };
}

function makeNode(overrides?: Partial<NodeListItem>): NodeListItem {
  return {
    id: 'node_1',
    name: 'Tokyo-01',
    host: 'jp1.example.com',
    port: 443,
    sni: 'cdn.example.com',
    endpointKey: 'jp1.example.com:443',
    identityKey: 'jp1.example.com:443:cdn.example.com:tcp',
    transportFamily: 'tcp',
    protocolHint: 'vless',
    probeCapability: 'tcp_supported',
    tags: ['jp', 'prod'],
    groupName: 'Asia',
    sourceType: 'subscription',
    sourceStatus: 'active',
    manualOverrides: [],
    enabled: true,
    createdAt: 1700000000000,
    updatedAt: 1700000000000,
    currentState: null,
    ...overrides,
  };
}

function makeNodeDetail(overrides?: Partial<NodeDetailData>): NodeDetailData {
  return {
    ...makeNode(),
    planStates: [],
    subscriptions: [],
    latestObservations: [],
    ...overrides,
  };
}

describe('Task 11 Fix Round 1 UI regression tests', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  // Critical #3 / Final Fix C1: Cloudflare Vite plugin runs Worker in-process on same Origin
  it('wires @cloudflare/vite-plugin into Vite config so /api/* runs same-origin with SPA assets', () => {
    const plugins = typeof viteConfig === 'function' ? [] : (viteConfig.plugins ?? []);
    const flatNames = plugins
      .flatMap((p) => (Array.isArray(p) ? p : [p]))
      .map((p) => (p && typeof p === 'object' && 'name' in p ? String(p.name) : ''));
    expect(flatNames.some((n) => n.includes('cloudflare'))).toBe(true);
  });

  // Critical #1 + Important #1 (Notifications modals)
  it('preserves Telegram masked apiBaseUrl on edit and shows validation/API errors inside Notifications modals', async () => {
    const tgChannel: NotificationChannelItem = {
      id: 'ch_tg1',
      name: 'Ops Telegram',
      channelType: 'telegram',
      enabled: true,
      hasSecret: true,
      configMasked: {
        botToken: '1234****',
        chatId: '-100123456',
        apiBaseUrl: 'https://tg-proxy.example.com/****',
      },
      createdAt: 1700000000000,
      updatedAt: 1700000000000,
    };

    let patchBody: Record<string, unknown> | null = null;
    let shouldFailPatch = true;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.startsWith('/api/v1/notifications/channels') && method === 'GET') {
        return jsonOk({ items: [tgChannel] });
      }
      if (url.startsWith('/api/v1/notifications/policies') && method === 'GET') {
        return jsonOk({ items: [] });
      }
      if (url.startsWith('/api/v1/notifications/logs') && method === 'GET') {
        return jsonOk({ total: 0, limit: 80, offset: 0, items: [] });
      }
      if (url === '/api/v1/notifications/channels/ch_tg1' && method === 'PATCH') {
        patchBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        if (shouldFailPatch) {
          shouldFailPatch = false;
          return jsonErr(400, 'SSRF_BLOCKED', 'Channel webhook blocked by SSRF guard');
        }
        return jsonOk({ ...tgChannel, name: String(patchBody.name ?? tgChannel.name) });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<NotificationsPage />);
    await screen.findByText('Ops Telegram');

    fireEvent.click(screen.getByRole('button', { name: '编辑渠道 Ops Telegram' }));

    const dialog = screen.getByRole('dialog');
    const apiBaseInput = within(dialog).getByLabelText(/自定义 API 反代/) as HTMLInputElement;
    const botTokenInput = within(dialog).getByLabelText(/Bot Token/) as HTMLInputElement;
    const chatIdInput = within(dialog).getByLabelText(/Chat ID/) as HTMLInputElement;

    // Masked apiBaseUrl and botToken must NOT be pre-populated with `****`
    expect(apiBaseInput.value).toBe('');
    expect(botTokenInput.value).toBe('');
    expect(chatIdInput.value).toBe('-100123456');

    // Validation error renders inside the open modal dialog
    const nameInput = within(dialog).getByLabelText(/渠道名称/);
    fireEvent.change(nameInput, { target: { value: '   ' } });
    fireEvent.click(within(dialog).getByRole('button', { name: '保存渠道' }));
    expect(within(dialog).getByText('请填写渠道名称。')).toBeInTheDocument();

    // Update name and submit -> first call fails with 400 and shows error INSIDE modal
    fireEvent.change(nameInput, { target: { value: 'Ops Telegram Renamed' } });
    fireEvent.click(within(dialog).getByRole('button', { name: '保存渠道' }));
    await waitFor(() => {
      expect(
        within(dialog).getByText('Channel webhook blocked by SSRF guard'),
      ).toBeInTheDocument();
    });

    // Retry succeeds and payload must NEVER include masked apiBaseUrl or botToken
    fireEvent.click(within(dialog).getByRole('button', { name: '保存渠道' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    expect(patchBody).not.toBeNull();
    expect(JSON.stringify(patchBody)).not.toContain('****');
    const sentCfg = ((patchBody as unknown as { config?: Record<string, unknown> }).config ?? {});
    expect(sentCfg.apiBaseUrl).toBeUndefined();
    expect(sentCfg.botToken).toBeUndefined();
    expect(sentCfg.chatId).toBe('-100123456');

    // Policy modal validation error also renders inside the open modal dialog
    fireEvent.click(screen.getByRole('tab', { name: /三维策略/ }));
    fireEvent.click(screen.getByRole('button', { name: '新建策略' }));
    const polDialog = screen.getByRole('dialog');
    fireEvent.click(within(polDialog).getByRole('button', { name: '保存策略' }));
    expect(within(polDialog).getByText('请填写通知策略名称。')).toBeInTheDocument();
  });

  // Critical #2 + Important #3 + Important #4 + Important #1 (Settings sections & CostCalculatorModal)
  it('supports CF Access multi-email typing in security section, live costEstimate hydration in CostCalculatorModal, and Provider/Agent edit & toggle controls in providers section', async () => {
    let settingsDoc = makeSettingsResponse();
    const gpProvider: ProviderAccountItem = {
      id: 'prov_gp',
      providerType: 'globalping',
      name: 'Globalping Free',
      enabled: true,
      priority: 50,
      hasSecret: true,
      hasCredentials: true,
      credentialsMasked: { token: 'gp_****' },
      config: {},
      capabilities: {},
      dailyBudgetCredits: 1000,
      usedTodayCredits: 10,
      usedTodayDate: '2026-12-07',
      pauseReason: null,
      pausedUntil: null,
      consecutiveApiErrors: 0,
      lastQuota: null,
      lastQuotaSyncedAt: null,
      createdAt: 1700000000000,
      updatedAt: 1700000000000,
    };
    const shProvider: ProviderAccountItem = {
      ...gpProvider,
      id: 'prov_sh',
      providerType: 'self_hosted',
      name: 'Self Hosted Cluster',
      priority: 10,
      hasSecret: false,
      hasCredentials: false,
      credentialsMasked: null,
      dailyBudgetCredits: null,
    };
    const shAgent: SelfHostedAgentItem = {
      id: 'agent_1',
      providerAccountId: 'prov_sh',
      name: 'Shanghai-CT',
      baseUrl: 'https://sh-ct.example.com',
      hasSecret: true,
      secretMasked: 'hm****',
      country: 'CN',
      region: 'Shanghai',
      isp: 'CT',
      probeGroup: 'cn_ct',
      supportsIpv6: false,
      supportsIcmp: true,
      supportsCustomSniTls: true,
      enabled: true,
      online: true,
      lastHealthAt: 1700000000000,
      createdAt: 1700000000000,
      updatedAt: 1700000000000,
    };

    const recordedCalls: Array<{ method: string; url: string; body: unknown }> = [];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      recordedCalls.push({ method, url, body });

      if (url === '/api/v1/settings' && method === 'GET') {
        return jsonOk(settingsDoc);
      }
      if (url === '/api/v1/settings' && method === 'PATCH') {
        const patch = body as Partial<SettingsGetResponse>;
        settingsDoc = {
          ...settingsDoc,
          runtime: { ...settingsDoc.runtime, ...(patch.runtime ?? {}) },
          cost_model: { ...settingsDoc.cost_model, ...(patch.cost_model ?? {}) },
          cf_access: { ...settingsDoc.cf_access, ...(patch.cf_access ?? {}) },
        };
        return jsonOk(settingsDoc);
      }
      if (url === '/api/v1/settings/cost-estimate' && method === 'POST') {
        return jsonOk({
          input: {
            nodeCount: 80,
            dedupRatio: 0.75,
            cfPlan: 'free',
            retentionDays: 14,
            avgUiReqDay: 200,
            warnPct: 60,
            dangerPct: 85,
            plans: [],
          },
          estimate: {},
          preset: settingsDoc.zeroCostPreset,
        });
      }
      if (url === '/api/v1/plans' && method === 'GET') {
        return jsonOk({ items: [] });
      }
      if (url === '/api/v1/notifications/policies' && method === 'GET') {
        return jsonOk({ items: [] });
      }
      if (url.startsWith('/api/v1/nodes') && method === 'GET') {
        return jsonOk({ total: 80, limit: 200, offset: 0, items: [], facets: { groups: [], tags: [] } });
      }
      if (url === '/api/v1/dashboard/summary' && method === 'GET') {
        return jsonOk({
          nodeCounts: {
            totalNodes: 80,
            enabledNodes: 80,
            uncheckedNodes: 0,
            byStatus: {
              healthy: 80,
              partial_degraded: 0,
              gfw_blocked: 0,
              endpoint_unreachable: 0,
              check_error_indeterminate: 0,
              unsupported_protocol: 0,
            },
          },
          abnormalNodes: [],
          latestBatches: [],
          providers: [],
          quotaEstimate: estimateSystemCost({ nodeCount: 80, dedupRatio: 0.75, cfPlan: 'free', plans: [] }),
          dlqPendingCount: 0,
        });
      }
      if (url === '/api/v1/providers' && method === 'GET') {
        return jsonOk({ items: [gpProvider, shProvider] });
      }
      if (url === '/api/v1/providers/prov_sh/agents' && method === 'GET') {
        return jsonOk({ items: [shAgent] });
      }
      if (url === '/api/v1/providers/prov_gp' && method === 'PATCH') {
        Object.assign(gpProvider, body);
        return jsonOk(gpProvider);
      }
      if (url === '/api/v1/providers/prov_sh/agents/agent_1' && method === 'PATCH') {
        Object.assign(shAgent, body);
        return jsonOk(shAgent);
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    // Important #4: CostCalculatorModal on PlansPage hydrates from live costEstimate (nodeCount=80, dedupRatio=0.75)
    const { unmount: unmountPlans } = render(<PlansPage />);
    await screen.findByText('检测计划与分阶段探针编排');
    fireEvent.click(screen.getByRole('button', { name: /成本计算器/ }));
    const calcDialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect((within(calcDialog).getByLabelText('节点总数') as HTMLInputElement).value).toBe('80');
      expect((within(calcDialog).getByLabelText(/去重比例/) as HTMLInputElement).value).toBe('0.75');
    });
    const calcNodeInput = within(calcDialog).getByLabelText('节点总数') as HTMLInputElement;
    fireEvent.change(calcNodeInput, { target: { value: '250' } });
    expect(calcNodeInput.value).toBe('250');
    unmountPlans();

    // Critical #2: Typing trailing comma & space into CF Access allowedEmails in security section does NOT swallow them
    const { unmount: unmountSecurity } = render(
      <SettingsPage section="security" onPasswordChanged={() => {}} />,
    );
    const emailsInput = (await screen.findByLabelText(/允许登录的邮箱白名单/)) as HTMLInputElement;
    expect(emailsInput.value).toBe('a@example.com');
    fireEvent.change(emailsInput, { target: { value: 'a@example.com,' } });
    expect(emailsInput.value).toBe('a@example.com,');
    fireEvent.change(emailsInput, { target: { value: 'a@example.com, ' } });
    expect(emailsInput.value).toBe('a@example.com, ');
    fireEvent.change(emailsInput, { target: { value: 'a@example.com, b@example.com' } });
    expect(emailsInput.value).toBe('a@example.com, b@example.com');

    fireEvent.click(screen.getByRole('button', { name: '保存访问控制' }));
    await waitFor(() => {
      const settingsPatch = recordedCalls.find(
        (c) => c.url === '/api/v1/settings' && c.method === 'PATCH',
      );
      expect(settingsPatch).toBeDefined();
      expect(
        (settingsPatch?.body as { cf_access: { allowedEmails: string[] } }).cf_access.allowedEmails,
      ).toEqual(['a@example.com', 'b@example.com']);
    });
    unmountSecurity();

    // Important #3: Edit provider (preserving secret when blank) + modal validation error visibility in providers section
    render(<SettingsPage section="providers" onPasswordChanged={() => {}} />);
    await screen.findByText('Globalping Free');
    fireEvent.click(screen.getByRole('button', { name: '编辑供应商 Globalping Free' }));
    const provDialog = screen.getByRole('dialog');
    fireEvent.change(within(provDialog).getByLabelText('显示名称'), { target: { value: '' } });
    fireEvent.click(within(provDialog).getByRole('button', { name: '保存供应商' }));
    expect(within(provDialog).getByText('请填写供应商名称。')).toBeInTheDocument();

    fireEvent.change(within(provDialog).getByLabelText('显示名称'), {
      target: { value: 'Globalping Primary' },
    });
    fireEvent.change(within(provDialog).getByLabelText('优先级'), { target: { value: '20' } });
    fireEvent.change(within(provDialog).getByLabelText(/日预算上限/), { target: { value: '500' } });
    fireEvent.click(within(provDialog).getByRole('button', { name: '保存供应商' }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    const provPatch = recordedCalls.find(
      (c) => c.url === '/api/v1/providers/prov_gp' && c.method === 'PATCH',
    );
    expect(provPatch?.body).toEqual({
      name: 'Globalping Primary',
      priority: 20,
      enabled: true,
      dailyBudgetCredits: 500,
    });
    expect((provPatch?.body as Record<string, unknown>).credentials).toBeUndefined();

    // Toggle provider enabled
    fireEvent.click(screen.getByRole('button', { name: '停用供应商 Globalping Primary' }));
    await waitFor(() => {
      const toggleCall = recordedCalls.find(
        (c) =>
          c.url === '/api/v1/providers/prov_gp' &&
          c.method === 'PATCH' &&
          (c.body as { enabled?: boolean }).enabled === false,
      );
      expect(toggleCall).toBeDefined();
    });

    // Edit self-hosted agent (preserving HMAC secret when blank + modal error visibility)
    fireEvent.click(screen.getByRole('button', { name: '编辑探针 Shanghai-CT' }));
    const agentDialog = screen.getByRole('dialog');
    fireEvent.change(within(agentDialog).getByLabelText('探针名称'), { target: { value: '' } });
    fireEvent.click(within(agentDialog).getByRole('button', { name: '保存探针节点' }));
    expect(within(agentDialog).getByText('请完整填写探针名称与公网 Base URL。')).toBeInTheDocument();

    fireEvent.change(within(agentDialog).getByLabelText('探针名称'), {
      target: { value: 'Shanghai-CT-V2' },
    });
    fireEvent.click(within(agentDialog).getByRole('button', { name: '保存探针节点' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    const agentPatch = recordedCalls.find(
      (c) => c.url === '/api/v1/providers/prov_sh/agents/agent_1' && c.method === 'PATCH',
    );
    expect((agentPatch?.body as Record<string, unknown>).name).toBe('Shanghai-CT-V2');
    expect((agentPatch?.body as Record<string, unknown>).secret).toBeUndefined();

    // Toggle agent enabled
    fireEvent.click(screen.getByRole('button', { name: '停用探针 Shanghai-CT-V2' }));
    await waitFor(() => {
      const toggleAgent = recordedCalls.find(
        (c) =>
          c.url === '/api/v1/providers/prov_sh/agents/agent_1' &&
          c.method === 'PATCH' &&
          (c.body as { enabled?: boolean }).enabled === false,
      );
      expect(toggleAgent).toBeDefined();
    });
  });

  // Important #2
  it('ignores stale preview-cron responses in CronVisualEditor when cronExpr changes before earlier request resolves', async () => {
    vi.useFakeTimers();

    let resolveFirst!: (res: Response) => void;
    let resolveSecond!: (res: Response) => void;
    let callCount = 0;

    const fetchMock = vi.fn(() => {
      callCount += 1;
      if (callCount === 1) {
        return new Promise<Response>((resolve) => {
          resolveFirst = resolve;
        });
      }
      return new Promise<Response>((resolve) => {
        resolveSecond = resolve;
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    const { rerender } = render(
      <CronVisualEditor
        cronExpr="0 */2 * * *"
        timezone="UTC"
        onChangeCron={() => {}}
        onChangeTimezone={() => {}}
      />,
    );

    await act(async () => {
      vi.advanceTimersByTime(250);
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Change cronExpr while first request is still in-flight
    rerender(
      <CronVisualEditor
        cronExpr="0 */4 * * *"
        timezone="UTC"
        onChangeCron={() => {}}
        onChangeTimezone={() => {}}
      />,
    );

    await act(async () => {
      vi.advanceTimersByTime(250);
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // Second (newer) request finishes first
    await act(async () => {
      resolveSecond(
        jsonOk({
          cronExpr: '0 */4 * * *',
          timezone: 'UTC',
          nextRuns: ['2026-12-08T04:00:00.000Z'],
        }),
      );
      await Promise.resolve();
    });
    expect(screen.getByText('2026-12-08T04:00:00.000Z')).toBeInTheDocument();

    // First (stale) request resolves later — must NOT overwrite newer preview
    await act(async () => {
      resolveFirst(
        jsonOk({
          cronExpr: '0 */2 * * *',
          timezone: 'UTC',
          nextRuns: ['2026-12-08T02:00:00.000Z'],
        }),
      );
      await Promise.resolve();
    });
    expect(screen.getByText('2026-12-08T04:00:00.000Z')).toBeInTheDocument();
    expect(screen.queryByText('2026-12-08T02:00:00.000Z')).not.toBeInTheDocument();
  });

  // Important #5 + Important #1 (Nodes modal)
  it('sends diff-only PATCH on node edit, preserves custom protocolHint option, and shows modal errors inside Nodes modal', async () => {
    const wgNode = makeNode({
      id: 'node_wg',
      name: 'WG-JP',
      host: 'wg.example.com',
      port: 51820,
      sni: 'wg-sni.example.com',
      protocolHint: 'wireguard',
      transportFamily: 'udp',
      probeCapability: 'udp_unsupported',
      groupName: 'Asia',
      tags: ['jp', 'udp'],
      enabled: true,
    });

    let patchBody: Record<string, unknown> | null = null;
    let failFirstPatch = true;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.startsWith('/api/v1/nodes') && method === 'GET') {
        return jsonOk({
          total: 1,
          limit: 200,
          offset: 0,
          items: [wgNode],
          facets: { groups: ['Asia'], tags: ['jp', 'udp'] },
        });
      }
      if (url === '/api/v1/subscriptions' && method === 'GET') {
        return jsonOk({ items: [] });
      }
      if (url === '/api/v1/plans' && method === 'GET') {
        return jsonOk({ items: [] });
      }
      if (url === '/api/v1/nodes/node_wg' && method === 'PATCH') {
        patchBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        if (failFirstPatch) {
          failFirstPatch = false;
          return jsonErr(409, 'NODE_EXISTS', 'Duplicate node identity conflict');
        }
        return jsonOk({ ...wgNode, ...patchBody });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<NodesPage />);
    await screen.findByText('WG-JP');

    fireEvent.click(screen.getByRole('button', { name: '编辑节点 WG-JP' }));
    const dialog = screen.getByRole('dialog');

    // Non-default protocolHint ('wireguard') is preserved as a selectable option
    const protoSelect = within(dialog).getByLabelText('协议标记') as HTMLSelectElement;
    expect(protoSelect.value).toBe('wireguard');

    // Validation error appears inside the open modal
    const hostInput = within(dialog).getByLabelText(/主机/);
    fireEvent.change(hostInput, { target: { value: '' } });
    fireEvent.click(within(dialog).getByRole('button', { name: '保存节点' }));
    expect(within(dialog).getByText(/请输入合法的服务器域名/)).toBeInTheDocument();

    // Restore host and modify ONLY name
    fireEvent.change(hostInput, { target: { value: 'wg.example.com' } });
    fireEvent.change(within(dialog).getByLabelText('节点名称'), {
      target: { value: 'WG-JP-Renamed' },
    });

    // First submit returns 409 and renders error INSIDE the open modal
    fireEvent.click(within(dialog).getByRole('button', { name: '保存节点' }));
    await waitFor(() => {
      expect(within(dialog).getByText('Duplicate node identity conflict')).toBeInTheDocument();
    });

    // Retry succeeds and PATCH contains ONLY the changed field (`name`)
    fireEvent.click(within(dialog).getByRole('button', { name: '保存节点' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    expect(patchBody).toEqual({ name: 'WG-JP-Renamed' });

    // Subscription modal validation error also renders inside the open modal
    fireEvent.click(screen.getByRole('tab', { name: /多订阅管理/ }));
    fireEvent.click(screen.getByRole('button', { name: '添加订阅' }));
    const subDialog = screen.getByRole('dialog');
    fireEvent.click(within(subDialog).getByRole('button', { name: '保存订阅' }));
    expect(within(subDialog).getByText('请填写订阅名称与订阅链接。')).toBeInTheDocument();
  });

  // Important #6 + Important #1 (NodeDetailDrawer modal)
  it('prefills NodeDetailDrawer diagnostic modal with primary plan, shows modal errors, reflects hysteresis/notify flags, and guards against stale node loads', async () => {
    const plan1 = makePlan({ id: 'plan_1', name: 'Plan Alpha' });
    const plan2 = makePlan({ id: 'plan_2', name: 'Plan Beta' });

    const detailNode1 = makeNodeDetail({
      id: 'node_1',
      name: 'Node One',
      currentState: {
        status: 'healthy',
        sourcePlanId: 'plan_2',
        lastBatchId: 'batch_old',
        lastCheckedAt: 1700000000000,
        lastValidCheckAt: 1700000000000,
        lastStatusChangedAt: 1700000000000,
        ruleVersion: 'v1',
        explanationText: 'OK',
        evidenceSummary: null,
      },
    });
    const detailNode2 = makeNodeDetail({
      id: 'node_2',
      name: 'Node Two',
      host: 'node2.example.com',
      endpointKey: 'node2.example.com:443',
    });

    let checkNowBody: Record<string, unknown> | null = null;
    let failCheckNow = true;
    let resolveSlowNode1!: (res: Response) => void;
    let detailNode1Calls = 0;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url === '/api/v1/nodes/node_1' && method === 'GET') {
        detailNode1Calls += 1;
        if (detailNode1Calls === 1) {
          return jsonOk(detailNode1);
        }
        return new Promise<Response>((resolve) => {
          resolveSlowNode1 = resolve;
        });
      }
      if (url.startsWith('/api/v1/nodes/node_1/history') && method === 'GET') {
        return jsonOk({ nodeId: 'node_1', summaries: [], dailyStats: [] });
      }
      if (url === '/api/v1/nodes/node_2' && method === 'GET') {
        return jsonOk(detailNode2);
      }
      if (url.startsWith('/api/v1/nodes/node_2/history') && method === 'GET') {
        return jsonOk({ nodeId: 'node_2', summaries: [], dailyStats: [] });
      }
      if (url === '/api/v1/nodes/node_1/check-now' && method === 'POST') {
        checkNowBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        if (failCheckNow) {
          failCheckNow = false;
          return jsonErr(409, 'PROVIDERS_UNAVAILABLE', 'All probe providers are paused');
        }
        return jsonOk({ batchId: 'batch_diag_99', nodeId: 'node_1' }, 202);
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const { rerender } = render(
      <NodeDetailDrawer nodeId="node_1" onClose={() => {}} plans={[plan1, plan2]} />,
    );

    await screen.findByText('Node One');
    fireEvent.click(screen.getByRole('button', { name: '立即诊断检测' }));

    const dialogs = screen.getAllByRole('dialog');
    const diagModal = dialogs[dialogs.length - 1]!;

    // Primary plan is pre-selected from detail.currentState.sourcePlanId
    const planSelect = within(diagModal).getByLabelText(/复用检测计划探针配置/) as HTMLSelectElement;
    expect(planSelect.value).toBe('plan_2');

    // Toggle both switches ON
    fireEvent.click(within(diagModal).getByLabelText(/写回节点迟滞状态机/));
    fireEvent.click(within(diagModal).getByLabelText(/触发告警通知/));

    // First submit fails -> error renders INSIDE the diagnostic modal
    fireEvent.click(within(diagModal).getByRole('button', { name: '发起诊断' }));
    await waitFor(() => {
      expect(within(diagModal).getByText('All probe providers are paused')).toBeInTheDocument();
    });

    // Retry succeeds -> modal closes and triggerNotice accurately reflects both enabled flags
    fireEvent.click(within(diagModal).getByRole('button', { name: '发起诊断' }));
    await waitFor(() => {
      expect(screen.getByText(/batch_diag_99/)).toBeInTheDocument();
    });
    expect(checkNowBody).toMatchObject({
      planId: 'plan_2',
      mutateHysteresis: true,
      sendNotifications: true,
    });
    const noticeText = screen.getByText(/batch_diag_99/).textContent ?? '';
    expect(noticeText).toContain('写回迟滞状态');
    expect(noticeText).toContain('触发告警通知');
    expect(noticeText).not.toContain('默认不改写迟滞状态且不发告警');

    // Switch nodeId rapidly: trigger slow node_1 refresh, then switch to node_2
    fireEvent.click(screen.getByRole('button', { name: '刷新证据' }));
    rerender(<NodeDetailDrawer nodeId="node_2" onClose={() => {}} plans={[plan1, plan2]} />);

    await screen.findByText('Node Two');

    // Resolve stale slow node_1 response — must NOT overwrite Node Two
    await act(async () => {
      resolveSlowNode1(jsonOk(detailNode1));
      await Promise.resolve();
    });
    expect(screen.getByText('Node Two')).toBeInTheDocument();
    expect(screen.queryByText('Node One')).not.toBeInTheDocument();
  });

  // Important #7 + Important #1 (Plans drawer)
  it('preserves targetSelector mode: nodes and nodeIds when editing a plan and displays drawer errors inside the Drawer', async () => {
    const nodesPlan = makePlan({
      id: 'plan_nodes',
      name: 'Pinned Nodes Plan',
      targetSelector: { mode: 'nodes', nodeIds: ['node_a', 'node_b'] },
    });
    const nodeA = makeNode({ id: 'node_a', name: 'Node A', endpointKey: 'a.example.com:443' });
    const nodeB = makeNode({ id: 'node_b', name: 'Node B', endpointKey: 'b.example.com:443' });

    let patchBody: Record<string, unknown> | null = null;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url === '/api/v1/plans' && method === 'GET') {
        return jsonOk({ items: [nodesPlan] });
      }
      if (url === '/api/v1/providers' && method === 'GET') {
        return jsonOk({ items: [] });
      }
      if (url === '/api/v1/notifications/policies' && method === 'GET') {
        return jsonOk({ items: [] });
      }
      if (url.startsWith('/api/v1/nodes') && method === 'GET') {
        return jsonOk({
          total: 2,
          limit: 200,
          offset: 0,
          items: [nodeA, nodeB],
          facets: { groups: [], tags: [] },
        });
      }
      if (url === '/api/v1/plans/preview-cron' && method === 'POST') {
        return jsonOk({ cronExpr: '0 */2 * * *', timezone: 'Asia/Shanghai', nextRuns: [] });
      }
      if (url === '/api/v1/plans/plan_nodes' && method === 'PATCH') {
        patchBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonOk({ ...nodesPlan, ...patchBody });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<PlansPage />);
    await screen.findByText('Pinned Nodes Plan');

    fireEvent.click(screen.getByRole('button', { name: '编辑' }));
    const drawer = screen.getByRole('dialog');

    const modeSelect = within(drawer).getByLabelText('目标节点范围') as HTMLSelectElement;
    expect(modeSelect.value).toBe('nodes');

    const nodeIdsInput = within(drawer).getByLabelText(/目标节点 ID/) as HTMLInputElement;
    expect(nodeIdsInput.value).toBe('node_a, node_b');

    // Empty name validation error renders INSIDE the open drawer
    const nameInput = within(drawer).getByLabelText('计划名称');
    fireEvent.change(nameInput, { target: { value: '' } });
    fireEvent.click(within(drawer).getByRole('button', { name: '保存计划' }));
    expect(within(drawer).getByText('请填写检测计划名称。')).toBeInTheDocument();

    // Update name and save without touching targetSelector -> nodeIds must be preserved
    fireEvent.change(nameInput, { target: { value: 'Pinned Nodes Plan Updated' } });
    fireEvent.click(within(drawer).getByRole('button', { name: '保存计划' }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    expect(patchBody).not.toBeNull();
    expect((patchBody as unknown as { targetSelector: unknown }).targetSelector).toEqual({
      mode: 'nodes',
      nodeIds: ['node_a', 'node_b'],
    });
  });

  // Final Fix Wave C3: Never spread masked provider config or submit masked agent baseUrl
  it('never spreads masked provider config keys or submits masked **** agent baseUrl when editing in Settings (C3)', async () => {
    const providerWithMaskedConfig: ProviderAccountItem = {
      id: 'prov_masked',
      providerType: 'bt_probe',
      name: 'BT Probe Masked',
      enabled: true,
      priority: 50,
      hasSecret: true,
      hasCredentials: true,
      credentialsMasked: 'bt****99',
      config: {
        baseUrl: 'https://api.bt.example/v1?token=****',
        extraApiSecret: '****',
      },
      capabilities: {},
      dailyBudgetCredits: 200,
      usedTodayCredits: 0,
      usedTodayDate: '2026-12-07',
      pauseReason: null,
      pausedUntil: null,
      consecutiveApiErrors: 0,
      lastQuota: null,
      lastQuotaSyncedAt: null,
      createdAt: 1700000000000,
      updatedAt: 1700000000000,
    };

    const selfHostedProv: ProviderAccountItem = {
      id: 'prov_sh_masked',
      providerType: 'self_hosted',
      name: 'Self-Hosted Fleet',
      enabled: true,
      priority: 10,
      hasSecret: false,
      hasCredentials: false,
      credentialsMasked: null,
      config: {},
      capabilities: {},
      dailyBudgetCredits: null,
      usedTodayCredits: 0,
      usedTodayDate: null,
      pauseReason: null,
      pausedUntil: null,
      consecutiveApiErrors: 0,
      lastQuota: null,
      lastQuotaSyncedAt: null,
      createdAt: 1700000000000,
      updatedAt: 1700000000000,
    };

    const maskedAgent: SelfHostedAgentItem = {
      id: 'ag_masked_1',
      providerAccountId: 'prov_sh_masked',
      name: 'HK Agent',
      baseUrl: 'https://agent-hk.example.com/hook?key=****',
      hasSecret: true,
      secretMasked: 'ab****yz',
      country: 'HK',
      region: 'HK',
      isp: 'PCCW',
      probeGroup: 'overseas',
      supportsIpv6: true,
      supportsIcmp: false,
      supportsCustomSniTls: true,
      enabled: true,
      online: true,
      lastHealthAt: 1700000000000,
      createdAt: 1700000000000,
      updatedAt: 1700000000000,
    };

    let providerPatchBody: Record<string, unknown> | null = null;
    let agentPatchBody: Record<string, unknown> | null = null;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url === '/api/v1/settings' && method === 'GET') {
        return jsonOk(makeSettingsResponse());
      }
      if (url === '/api/v1/providers' && method === 'GET') {
        return jsonOk({ items: [providerWithMaskedConfig, selfHostedProv] });
      }
      if (url === '/api/v1/providers/prov_sh_masked/agents' && method === 'GET') {
        return jsonOk({ items: [maskedAgent] });
      }
      if (url === '/api/v1/settings/cost-estimate' && method === 'POST') {
        return jsonOk({
          cloudflare: {
            plan: 'free',
            queuesPct: 10,
            d1WritesPct: 10,
            workersReqPct: 10,
            d1StoragePct: 5,
            overallStatus: 'ok',
          },
          providers: {},
          thresholds: { warnPct: 60, dangerPct: 85 },
          suggestions: [],
        });
      }
      if (url === '/api/v1/providers/prov_masked' && method === 'PATCH') {
        providerPatchBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonOk({ ...providerWithMaskedConfig, ...providerPatchBody });
      }
      if (url === '/api/v1/providers/prov_sh_masked/agents/ag_masked_1' && method === 'PATCH') {
        agentPatchBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonOk({ ...maskedAgent, ...agentPatchBody });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<SettingsPage onPasswordChanged={vi.fn()} />);
    await screen.findByText('BT Probe Masked');

    // 1. Edit provider with masked baseUrl + masked extraApiSecret, enter a new baseUrl ->
    //    patch.config must ONLY send { baseUrl: 'https://new.bt.example/v2' } without spreading extraApiSecret: '****'
    fireEvent.click(screen.getByRole('button', { name: '编辑供应商 BT Probe Masked' }));
    const provDialog = screen.getByRole('dialog');
    const provUrlInput = within(provDialog).getByLabelText(/自定义 Base URL/) as HTMLInputElement;
    expect(provUrlInput.value).toBe('');
    fireEvent.change(provUrlInput, { target: { value: 'https://new.bt.example/v2' } });
    fireEvent.click(within(provDialog).getByRole('button', { name: '保存供应商' }));

    await waitFor(() => {
      expect(providerPatchBody).not.toBeNull();
    });
    expect(providerPatchBody).toMatchObject({
      config: { baseUrl: 'https://new.bt.example/v2' },
    });
    expect(JSON.stringify(providerPatchBody)).not.toContain('****');

    // 2. Edit self-hosted agent with masked baseUrl -> input initializes empty, saving name edit omits baseUrl
    await screen.findByText('HK Agent');
    fireEvent.click(screen.getByRole('button', { name: '编辑探针 HK Agent' }));
    const agDialog = screen.getByRole('dialog');
    const agUrlInput = within(agDialog).getByLabelText(/探针公网 Base URL/) as HTMLInputElement;
    expect(agUrlInput.value).toBe('');
    const agNameInput = within(agDialog).getByLabelText('探针名称') as HTMLInputElement;
    fireEvent.change(agNameInput, { target: { value: 'HK Agent Renamed' } });
    fireEvent.click(within(agDialog).getByRole('button', { name: '保存探针节点' }));

    await waitFor(() => {
      expect(agentPatchBody).not.toBeNull();
    });
    expect(agentPatchBody).toMatchObject({ name: 'HK Agent Renamed' });
    expect(agentPatchBody).not.toHaveProperty('baseUrl');
    expect(JSON.stringify(agentPatchBody)).not.toContain('****');
  });

  // Final Fix Wave I1: Canonical batch status, task stage, and notification log status filters & badges
  it('exposes canonical Worker batch statuses, task stages, and notification log statuses in History, Dashboard, and Notifications (I1)', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith('/api/v1/batches?')) {
        return jsonOk({
          total: 1,
          limit: 50,
          offset: 0,
          items: [
            {
              id: 'b_partial',
              planId: 'p1',
              planName: 'Plan Partial',
              triggerType: 'schedule',
              status: 'partial_completed',
              totalTasks: 2,
              completedTasks: 1,
              failedTasks: 1,
              nodeCount: 1,
              startedAt: 1700000000000,
              finishedAt: 1700000060000,
            },
          ],
        });
      }
      if (url === '/api/v1/batches/b_partial') {
        return jsonOk({
          batch: {
            id: 'b_partial',
            planId: 'p1',
            planName: 'Plan Partial',
            triggerType: 'schedule',
            status: 'partial_completed',
            totalTasks: 2,
            completedTasks: 1,
            failedTasks: 1,
            startedAt: 1700000000000,
            finishedAt: 1700000060000,
            deadlineAt: 1700000300000,
          },
          snapshot: { planId: 'p1', planName: 'Plan Partial', nodes: [] },
          nodeSummaries: [],
          tasks: [
            {
              id: 't_to',
              phase: 'primary',
              checkType: 'tcping',
              targetKey: 'a.example.com:443',
              stage: 'timeout',
              pollCount: 3,
              costUnits: 1,
              errorCode: 'DEADLINE_EXCEEDED',
              errorMessage: 'Timed out',
            },
            {
              id: 't_unc',
              phase: 'primary',
              checkType: 'tcping',
              targetKey: 'b.example.com:443',
              stage: 'submit_uncertain',
              pollCount: 0,
              costUnits: 0,
              errorCode: 'SUBMIT_TIMEOUT_UNCERTAIN',
              errorMessage: null,
            },
          ],
          observations: [],
          observationsByTarget: {},
        });
      }
      if (url.startsWith('/api/v1/dlq')) {
        return jsonOk({ total: 0, limit: 50, offset: 0, items: [] });
      }
      if (url === '/api/v1/dashboard/summary') {
        return jsonOk({
          nodeCounts: {
            totalNodes: 1,
            enabledNodes: 1,
            uncheckedNodes: 0,
            byStatus: {
              healthy: 1,
              partial_degraded: 0,
              gfw_blocked: 0,
              endpoint_unreachable: 0,
              check_error_indeterminate: 0,
              unsupported_protocol: 0,
            },
          },
          abnormalNodes: [],
          latestBatches: [
            {
              id: 'b_paused',
              planId: 'p1',
              triggerType: 'schedule',
              status: 'paused_budget',
              totalTasks: 0,
              completedTasks: 0,
              failedTasks: 0,
              startedAt: 1700000000000,
              finishedAt: null,
            },
          ],
          providers: [],
          quotaEstimate: estimateSystemCost({ nodeCount: 1, cfPlan: 'free', plans: [] }),
          dlqPendingCount: 0,
        });
      }
      if (url.startsWith('/api/v1/notifications/channels')) {
        return jsonOk({ items: [] });
      }
      if (url.startsWith('/api/v1/notifications/policies')) {
        return jsonOk({ items: [] });
      }
      if (url.startsWith('/api/v1/notifications/logs')) {
        return jsonOk({ total: 0, limit: 80, offset: 0, items: [] });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    // 1. History page: canonical batch filter options (no timed_out) + task stage badges
    const { unmount: unmountHistory } = render(<HistoryPage initialBatchId="b_partial" />);
    const statusSelect = (await screen.findByLabelText('按批次状态筛选')) as HTMLSelectElement;
    const optionValues = Array.from(statusSelect.options).map((o) => o.value);
    expect(optionValues).toEqual([
      '',
      'queued',
      'running',
      'completed',
      'partial_completed',
      'paused_budget',
      'failed',
    ]);
    expect(optionValues).not.toContain('timed_out');
    await screen.findByText('timeout');
    expect(screen.getByText('submit_uncertain')).toBeInTheDocument();
    unmountHistory();

    // 2. Dashboard page renders paused_budget badge cleanly
    const { unmount: unmountDash } = render(<DashboardPage onNavigate={() => {}} />);
    await screen.findByText('paused_budget');
    unmountDash();

    // 3. Notifications logs tab exposes canonical suppression status filters
    render(<NotificationsPage />);
    fireEvent.click(await screen.findByRole('tab', { name: /发送日志/ }));
    const logFilter = (await screen.findByLabelText('按发送状态筛选')) as HTMLSelectElement;
    const logOptionValues = Array.from(logFilter.options).map((o) => o.value);
    expect(logOptionValues).toContain('suppressed');
    expect(logOptionValues).toContain('suppressed_cooldown');
    expect(logOptionValues).toContain('suppressed_quiet');
  });

  it('renders NodeDetailDrawer cleanly without white-screen crash when D1 returns legacy or partial evidenceSummary', async () => {
    const legacyDetail = {
      ...makeNode({
        id: 'node_legacy_1',
        name: 'NL BWH_Ams_Reality',
        host: 'ams.ij8.org',
        port: 25765,
        sni: 'icloud.com',
        protocolHint: 'vless',
        groupName: 'J8机场',
      }),
      currentState: {
        status: 'healthy',
        sourcePlanId: 'plan_legacy',
        lastBatchId: 'batch_legacy',
        lastCheckedAt: 1765000000000,
        lastValidCheckAt: 1765000000000,
        lastStatusChangedAt: 1765000000000,
        ruleVersion: 'v1.0',
        explanationText: '【正常】TCP 总成功率 100% (2/2)，平均延迟 129.3ms。',
        // Legacy / partial evidenceSummary missing groups, discardedControlGroups, diagnostics, dualStack, diagnosticWarnings
        evidenceSummary: {
          ruleVersion: 'v1.0',
          cnTcpSuccessRatePct: 100,
          avgRttMs: 129.3,
        },
      },
      planStates: [],
      subscriptions: [],
      latestObservations: [],
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/nodes/node_legacy_1') {
        return jsonOk(legacyDetail);
      }
      if (url.startsWith('/api/v1/nodes/node_legacy_1/history')) {
        return jsonOk({ nodeId: 'node_legacy_1', summaries: [], dailyStats: [] });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<NodeDetailDrawer nodeId="node_legacy_1" onClose={() => {}} />);

    await screen.findByText('NL BWH_Ams_Reality');
    expect(
      screen.getByText('【正常】TCP 总成功率 100% (2/2)，平均延迟 129.3ms。'),
    ).toBeInTheDocument();
    expect(screen.getByText('129.3 ms')).toBeInTheDocument();
  });

  it('adds a 手动拨测 button before 批量启用 in NodesPage bulk action bar and triggers POST /api/v1/nodes/check-now', async () => {
    const n1 = makeNode({
      id: 'node_m1',
      name: 'NL BWH_Ams_Reality',
      host: 'ams.ij8.org',
      port: 25765,
      probeCapability: 'tcp_supported',
    });
    const n2 = makeNode({
      id: 'node_m2',
      name: 'US DMIT_LAX_Reality',
      host: 'lax.ij8.org',
      port: 54967,
      probeCapability: 'tcp_supported',
    });

    let batchCheckPayload: Record<string, unknown> | null = null;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.startsWith('/api/v1/nodes/check-now') && method === 'POST') {
        batchCheckPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonOk({
          batchId: 'batch_manual_multi_1',
          nodeIds: ['node_m1', 'node_m2'],
          nodeCount: 2,
        });
      }
      if (url.startsWith('/api/v1/nodes') && method === 'GET') {
        return jsonOk({
          total: 2,
          limit: 200,
          offset: 0,
          items: [n1, n2],
          facets: { groups: [], tags: [] },
        });
      }
      if (url === '/api/v1/subscriptions') {
        return jsonOk({ items: [] });
      }
      if (url === '/api/v1/plans') {
        return jsonOk({ items: [] });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<NodesPage />);
    await screen.findByText('NL BWH_Ams_Reality');

    fireEvent.click(screen.getByLabelText('选择节点 NL BWH_Ams_Reality'));
    fireEvent.click(screen.getByLabelText('选择节点 US DMIT_LAX_Reality'));

    const manualBtn = screen.getByRole('button', { name: /手动拨测/ });
    const enableBtn = screen.getByRole('button', { name: '批量启用' });
    // 手动拨测 appears immediately before 批量启用 inside the bulk toolbar
    expect(
      manualBtn.compareDocumentPosition(enableBtn) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();

    fireEvent.click(manualBtn);

    await waitFor(() => {
      expect(batchCheckPayload).toEqual({
        nodeIds: ['node_m1', 'node_m2'],
        mutateHysteresis: false,
        sendNotifications: false,
      });
    });
    await screen.findByText(/batch_manual_multi_1/);
  });

  it('provides a multi-select Baota test node selector in SettingsPage that loads, filters, syncs, and saves selectedNodeIds', async () => {
    const btProvider: ProviderAccountItem = {
      id: 'prov_bt_1',
      providerType: 'bt_probe',
      name: '宝塔拨测主源',
      enabled: true,
      priority: 20,
      hasSecret: true,
      hasCredentials: true,
      credentialsMasked: { apiKey: 'tbt_****' },
      config: { selectedNodeIds: ['1'] },
      capabilities: { returnsConnectedIp: true, supportsIdempotencyKey: true },
      dailyBudgetCredits: 1000,
      usedTodayCredits: 0,
      usedTodayDate: '2026-12-08',
      pauseReason: null,
      pausedUntil: null,
      consecutiveApiErrors: 0,
      lastQuota: null,
      lastQuotaSyncedAt: null,
      createdAt: 1700000000000,
      updatedAt: 1700000000000,
    };

    const cachedProbes = [
      {
        id: 'pc_1',
        providerAccountId: 'prov_bt_1',
        probeCode: '1',
        displayName: '北京 电信',
        country: 'CN',
        region: '北京',
        isp: '电信',
        probeGroup: 'cn_ct',
        supportsIpv6: false,
        online: true,
        syncedAt: 1700000000000,
      },
      {
        id: 'pc_2',
        providerAccountId: 'prov_bt_1',
        probeCode: '101805',
        displayName: '河北 邢台市 电信',
        country: 'CN',
        region: '河北',
        isp: '电信',
        probeGroup: 'cn_ct',
        supportsIpv6: false,
        online: true,
        syncedAt: 1700000000000,
      },
      {
        id: 'pc_3',
        providerAccountId: 'prov_bt_1',
        probeCode: '101201',
        displayName: '上海 上海市 联通',
        country: 'CN',
        region: '上海',
        isp: '联通',
        probeGroup: 'cn_cu',
        supportsIpv6: false,
        online: true,
        syncedAt: 1700000000000,
      },
      {
        id: 'pc_4',
        providerAccountId: 'prov_bt_1',
        probeCode: '-840',
        displayName: '美国 海外',
        country: null,
        region: '美国',
        isp: '海外',
        probeGroup: 'overseas',
        supportsIpv6: false,
        online: true,
        syncedAt: 1700000000000,
      },
    ];

    let patchPayload: Record<string, unknown> | null = null;
    let currentSelected: string[] = ['1'];
    let syncCalled = false;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url === '/api/v1/settings' && method === 'GET') {
        return jsonOk(makeSettingsResponse());
      }
      if (url === '/api/v1/settings/cost-estimate' && method === 'POST') {
        return jsonOk({ input: null, estimate: null });
      }
      if (url === '/api/v1/providers' && method === 'GET') {
        return jsonOk({
          items: [{ ...btProvider, config: { selectedNodeIds: currentSelected } }],
        });
      }
      if (url === '/api/v1/providers/prov_bt_1/probes' && method === 'GET') {
        return jsonOk({ items: cachedProbes });
      }
      if (url === '/api/v1/providers/prov_bt_1/sync-probes' && method === 'POST') {
        syncCalled = true;
        return jsonOk({ providerAccountId: 'prov_bt_1', syncedCount: cachedProbes.length, syncedAt: 1700000001000 });
      }
      if (url === '/api/v1/providers/prov_bt_1' && method === 'PATCH') {
        patchPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const cfg = (patchPayload.config ?? {}) as { selectedNodeIds?: string[] };
        if (Array.isArray(cfg.selectedNodeIds)) {
          currentSelected = cfg.selectedNodeIds;
        }
        return jsonOk({ ...btProvider, config: { selectedNodeIds: currentSelected } });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<SettingsPage onPasswordChanged={() => {}} />);

    // Provider card displays selected test node count summary
    await screen.findByText('宝塔拨测主源');
    expect(screen.getByText(/已指定 1 个测试节点/)).toBeInTheDocument();

    // Open edit modal -> loads cached probes and pre-checks node ID 1
    fireEvent.click(screen.getByRole('button', { name: '编辑供应商 宝塔拨测主源' }));
    const dialog = screen.getByRole('dialog');
    await within(dialog).findByText('河北 邢台市 电信');

    const beijingCb = within(dialog).getByLabelText(/北京 电信/) as HTMLInputElement;
    const xingtaiCb = within(dialog).getByLabelText(/河北 邢台市 电信/) as HTMLInputElement;
    expect(beijingCb.checked).toBe(true);
    expect(xingtaiCb.checked).toBe(false);

    // Search filters visible nodes
    const searchInput = within(dialog).getByPlaceholderText(/搜索城市/);
    fireEvent.change(searchInput, { target: { value: '邢台' } });
    expect(within(dialog).getByText('河北 邢台市 电信')).toBeInTheDocument();
    expect(within(dialog).queryByText('上海 上海市 联通')).not.toBeInTheDocument();

    // Select Xingtai, clear search, also select Shanghai Unicom (multi-select)
    fireEvent.click(within(dialog).getByLabelText(/河北 邢台市 电信/));
    fireEvent.change(searchInput, { target: { value: '' } });
    const shanghaiCb = within(dialog).getByLabelText(/上海 上海市 联通/) as HTMLInputElement;
    fireEvent.click(shanghaiCb);
    expect(shanghaiCb.checked).toBe(true);

    // Sync button inside modal refreshes catalog
    fireEvent.click(within(dialog).getByRole('button', { name: /同步节点/ }));
    await waitFor(() => {
      expect(syncCalled).toBe(true);
    });

    // Save -> sends PATCH with config.selectedNodeIds = ['1', '101805', '101201']
    fireEvent.click(within(dialog).getByRole('button', { name: '保存供应商' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    expect(patchPayload).toMatchObject({
      config: { selectedNodeIds: ['1', '101805', '101201'] },
    });
    await screen.findByText(/已指定 3 个测试节点/);
  });

  it('syncs parent page on NodeDetailDrawer refresh-evidence and auto-refreshes status when manual diagnostic or bulk check-now completes', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let nodeStatus: 'endpoint_unreachable' | 'gfw_blocked' = 'endpoint_unreachable';
      let diagBatchPollCount = 0;
      let bulkBatchPollCount = 0;

      const onDataRefreshed = vi.fn();

      const buildNodeItem = () =>
        makeNode({
          id: 'node_sync_1',
          name: 'us DMIT_LAX_Reality',
          host: '154.17.2.3',
          port: 443,
          endpointKey: '154.17.2.3:443',
          currentState: {
            status: nodeStatus,
            gfwBlockScope: nodeStatus === 'gfw_blocked' ? 'ip_blocked' : 'none',
            remediationHint: nodeStatus === 'gfw_blocked' ? '建议更换 IP' : null,
            sourcePlanId: nodeStatus === 'gfw_blocked' ? null : 'plan_1',
            lastBatchId: nodeStatus === 'gfw_blocked' ? 'batch_manual_done' : 'batch_old_sched',
            lastCheckedAt: nodeStatus === 'gfw_blocked' ? 1700003600000 : 1700000000000,
            lastValidCheckAt: 1700000000000,
            lastStatusChangedAt: 1700003600000,
            ruleVersion: 'v2.0',
            explanationText: nodeStatus === 'gfw_blocked' ? '国内不可达，海外可达' : '定时巡检：目标端口无响应',
            evidenceSummary: null,
          },
        });

      const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = (init?.method ?? 'GET').toUpperCase();
        if (url === '/api/v1/nodes/node_sync_1' && method === 'GET') {
          const item = buildNodeItem();
          return jsonOk({
            ...item,
            planStates: [],
            subscriptions: [],
            latestObservations: [],
          });
        }
        if (url.startsWith('/api/v1/nodes/node_sync_1/history') && method === 'GET') {
          return jsonOk({ nodeId: 'node_sync_1', summaries: [], dailyStats: [] });
        }
        if (url === '/api/v1/nodes/node_sync_1/check-now' && method === 'POST') {
          return jsonOk({ batchId: 'batch_diag_sync', nodeId: 'node_sync_1' }, 202);
        }
        if (url === '/api/v1/batches/batch_diag_sync' && method === 'GET') {
          diagBatchPollCount += 1;
          if (diagBatchPollCount >= 2) {
            nodeStatus = 'gfw_blocked';
            return jsonOk({ batch: { id: 'batch_diag_sync', status: 'completed' } });
          }
          return jsonOk({ batch: { id: 'batch_diag_sync', status: 'running' } });
        }
        if (url.startsWith('/api/v1/nodes?') && method === 'GET') {
          const item = buildNodeItem();
          return jsonOk({ total: 1, limit: 200, offset: 0, items: [item], facets: { groups: [], tags: [] } });
        }
        if (url === '/api/v1/subscriptions' && method === 'GET') {
          return jsonOk({ items: [] });
        }
        if (url === '/api/v1/plans' && method === 'GET') {
          return jsonOk({ items: [] });
        }
        if (url === '/api/v1/nodes/check-now' && method === 'POST') {
          return jsonOk({ batchId: 'batch_bulk_sync', nodeCount: 1 }, 202);
        }
        if (url === '/api/v1/batches/batch_bulk_sync' && method === 'GET') {
          bulkBatchPollCount += 1;
          if (bulkBatchPollCount >= 2) {
            nodeStatus = 'gfw_blocked';
            return jsonOk({ batch: { id: 'batch_bulk_sync', status: 'completed' } });
          }
          return jsonOk({ batch: { id: 'batch_bulk_sync', status: 'running' } });
        }
        return jsonOk({});
      });
      vi.stubGlobal('fetch', fetchMock);

      // Part 1: NodeDetailDrawer refresh-evidence triggers onDataRefreshed, and diagnostic completion auto-refreshes badge + parent
      const { unmount } = render(
        <NodeDetailDrawer
          nodeId="node_sync_1"
          onClose={() => {}}
          plans={[]}
          onDataRefreshed={onDataRefreshed}
        />,
      );

      await screen.findByText('us DMIT_LAX_Reality');
      expect(screen.getByText('端点连接失败')).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: '刷新证据' }));
      await waitFor(() => {
        expect(onDataRefreshed).toHaveBeenCalledTimes(1);
      });

      fireEvent.click(screen.getByRole('button', { name: '立即诊断检测' }));
      const dialogs = screen.getAllByRole('dialog');
      const modal = dialogs[dialogs.length - 1]!;
      fireEvent.click(within(modal).getByRole('button', { name: '发起诊断' }));
      await screen.findByText(/batch_diag_sync/);

      // Advance fake timers so polling observes running -> completed and auto-refreshes drawer + parent
      await act(async () => {
        await vi.advanceTimersByTimeAsync(6000);
      });

      await waitFor(() => {
        expect(screen.getByText('被墙 · IP')).toBeInTheDocument();
        expect(screen.getByText(/单节点诊断已完成（批次 ID: batch_diag_sync）/)).toBeInTheDocument();
      });
      expect(onDataRefreshed.mock.calls.length).toBeGreaterThanOrEqual(2);
      unmount();

      // Part 2: NodesPage bulk manual probe auto-polls and refreshes node status in table
      nodeStatus = 'endpoint_unreachable';
      render(<NodesPage />);
      await screen.findByText('us DMIT_LAX_Reality');
      expect(screen.getAllByText('端点连接失败').length).toBeGreaterThanOrEqual(1);

      fireEvent.click(screen.getByLabelText('全选节点'));
      fireEvent.click(screen.getByRole('button', { name: '手动拨测' }));
      await screen.findByText(/batch_bulk_sync/);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(6000);
      });

      await waitFor(() => {
        expect(screen.getByText(/手动拨测已完成（批次 ID：batch_bulk_sync）/)).toBeInTheDocument();
        expect(screen.getByText('国内不可达，海外可达')).toBeInTheDocument();
      });
    } finally {
      vi.useRealTimers();
    }
  });
});
