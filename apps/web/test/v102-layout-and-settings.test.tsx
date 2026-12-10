import { APP_VERSION, estimateSystemCost } from '@nodecheck/shared';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../src/App';
import type { ProviderAccountItem, SettingsGetResponse } from '../src/lib/api';
import { LoginPage } from '../src/pages/Login';
import { NotificationsPage } from '../src/pages/Notifications';
import { PlansPage } from '../src/pages/Plans';
import { SettingsPage, SETTINGS_SUB_ITEMS, type SettingsSection } from '../src/pages/Settings';

function jsonOk(data: unknown, status = 200): Response {
  return new Response(JSON.stringify({ ok: true, data }), {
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
      dohEndpoints: ['https://cloudflare-dns.com/dns-query', 'https://dns.alidns.com/resolve'],
      dnsCacheDefaultTtlSec: 3600,
      defaultDualStackPolicy: 'dual_both',
      globalAuxDiagnosticPorts: [22, 443],
      ipv6FallbackProviderIds: [],
    },
    cost_model: {
      cfPlan: 'free',
      warnPct: 60,
      dangerPct: 85,
      avgUiReqDay: 200,
      reviewTriggerRatio: 0.1,
    },
    cf_access: {
      mode: 'off',
      teamDomain: null,
      aud: null,
      allowedEmails: [],
    },
    auth: {
      initialized: true,
      mustChangePassword: true,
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

function makeProvider(overrides?: Partial<ProviderAccountItem>): ProviderAccountItem {
  return {
    id: 'prov_gp_1',
    providerType: 'globalping',
    name: 'Globalping 主源',
    enabled: true,
    priority: 10,
    hasSecret: false,
    hasCredentials: false,
    credentialsMasked: null,
    config: {},
    capabilities: {},
    dailyBudgetCredits: 1000,
    usedTodayCredits: 0,
    usedTodayDate: '2026-12-09',
    pauseReason: null,
    pausedUntil: null,
    consecutiveApiErrors: 0,
    lastQuota: null,
    lastQuotaSyncedAt: null,
    createdAt: 1700000000000,
    updatedAt: 1700000000000,
    ...overrides,
  };
}

function makeDashboardSummary(nodeCount = 64) {
  return {
    nodeCounts: {
      totalNodes: nodeCount,
      enabledNodes: nodeCount,
      uncheckedNodes: 0,
      byStatus: {
        healthy: nodeCount,
        partial_degraded: 0,
        gfw_blocked: 0,
        endpoint_unreachable: 0,
        check_error_indeterminate: 0,
        unsupported_protocol: 0,
      },
    },
    abnormalNodes: [],
    nodeLatencyMatrix: [],
    providers: [],
    latestBatches: [],
    dlqPendingCount: 0,
    quotaEstimate: estimateSystemCost({ nodeCount, cfPlan: 'free', plans: [] }),
  };
}

describe('V1.0.2 Frontend UI/UX upgrades', () => {
  afterEach(() => {
    window.history.pushState({}, '', '/');
    vi.restoreAllMocks();
  });

  it('renders 节点检测平台 & V1.0.2 branding, pins sidebar & warning banner outside scroll container, and supports 系统设置 level-2 submenu routing', async () => {
    window.history.pushState({}, '', '/');
    const settingsDoc = makeSettingsResponse();
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/me') {
        return jsonOk({
          actor: 'admin',
          method: 'session',
          email: null,
          mustChangePassword: true,
          cfAccessMode: 'off',
          sessionExpiresAt: Date.now() + 3600_000,
        });
      }
      if (url === '/api/v1/dashboard/summary') {
        return jsonOk(makeDashboardSummary(12));
      }
      if (url === '/api/v1/settings') {
        return jsonOk(settingsDoc);
      }
      if (url === '/api/v1/providers') {
        return jsonOk({ items: [makeProvider()] });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const { container } = render(<App />);

    // Wait for authenticated shell
    const shell = await screen.findByTestId('app-shell');
    expect(shell.className).toContain('h-screen');
    expect(shell.className).toContain('overflow-hidden');

    // Branding: 节点检测平台 + V1.0.2 in desktop sidebar and mobile header, no legacy 可用性巡检台
    expect(screen.queryByText('可用性巡检台')).not.toBeInTheDocument();
    const aside = container.querySelector('aside');
    const header = container.querySelector('header');
    expect(aside).not.toBeNull();
    expect(header).not.toBeNull();
    expect(within(aside!).getByText('节点检测平台')).toBeInTheDocument();
    expect(within(aside!).getByText(APP_VERSION)).toBeInTheDocument();
    expect(within(header!).getByText('节点检测平台')).toBeInTheDocument();
    expect(within(header!).getByText(APP_VERSION)).toBeInTheDocument();

    // Pinned chrome separation: aside, mobile header, and password banner MUST be outside main-scroll-container
    const scrollContainer = screen.getByTestId('main-scroll-container');
    const banner = screen.getByTestId('pinned-password-banner');
    expect(scrollContainer.className).toContain('overflow-y-auto');
    expect(scrollContainer.contains(aside!)).toBe(false);
    expect(scrollContainer.contains(header!)).toBe(false);
    expect(scrollContainer.contains(banner)).toBe(false);

    // Click 系统设置 in desktop sidebar -> expands all 5 level-2 submenu items & navigates to /settings/providers
    fireEvent.click(within(aside!).getByRole('button', { name: /系统设置/ }));
    expect(window.location.pathname).toBe('/settings/providers');

    expect(SETTINGS_SUB_ITEMS).toHaveLength(5);
    for (const sub of SETTINGS_SUB_ITEMS) {
      expect(within(aside!).getByRole('button', { name: sub.label })).toBeInTheDocument();
    }
    expect(within(aside!).getByRole('button', { name: '探针与集群' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    await screen.findByText('探针供应商与自建探针集群管理');

    // Switch through sub-items cleanly
    fireEvent.click(within(aside!).getByRole('button', { name: '运行与保留' }));
    expect(window.location.pathname).toBe('/settings/runtime');
    expect(within(aside!).getByRole('button', { name: '运行与保留' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    await screen.findByText('全局默认轮询、分片、数据保留期限与配额阈值');

    fireEvent.click(within(aside!).getByRole('button', { name: '网络与诊断' }));
    expect(window.location.pathname).toBe('/settings/ipv6');
    await screen.findByText('IPv6 双栈策略与被墙辅助诊断');

    fireEvent.click(within(aside!).getByRole('button', { name: '备份与恢复' }));
    expect(window.location.pathname).toBe('/settings/backup');
    await screen.findByText('配置备份导出与恢复');

    // Clicking 前往设置页改密 inside pinned-password-banner navigates directly to /settings/security
    fireEvent.click(within(banner).getByRole('button', { name: '前往设置页改密' }));
    expect(window.location.pathname).toBe('/settings/security');
    expect(within(aside!).getByRole('button', { name: '安全与访问' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    await screen.findByText('修改管理员密码');
    expect(screen.getByText(/Cloudflare Access 鉴权模式/)).toBeInTheDocument();

    // Mobile menu also expands 系统设置 with all 5 sub-items
    fireEvent.click(within(header!).getByRole('button', { name: '切换导航菜单' }));
    const mobileMenu = screen.getByTestId('mobile-nav-menu');
    for (const sub of SETTINGS_SUB_ITEMS) {
      expect(within(mobileMenu).getByRole('button', { name: sub.label })).toBeInTheDocument();
    }
  });

  it('displays 节点检测平台 and V1.0.2 subtitle in LoginPage', () => {
    render(<LoginPage onLoggedIn={() => {}} />);
    expect(screen.getByText(/节点检测平台/)).toBeInTheDocument();
    expect(screen.getByText(APP_VERSION)).toBeInTheDocument();
  });

  it('places 成本计算器 button to the left of 新建检测计划 in PlansPage, opens hydrated floating CostCalculatorModal, and persists zero-cost preset', async () => {
    let settingsDoc = makeSettingsResponse({
      runtime: {
        ...makeSettingsResponse().runtime,
        defaultPollIntervalSec: 45,
        defaultChunkSize: 6,
        queueSaverMode: true,
        retentionDays: { observations: 21, batches: 90, daily: 365 },
        defaultDualStackPolicy: 'prefer_ipv4',
      },
      cost_model: {
        cfPlan: 'paid',
        warnPct: 60,
        dangerPct: 85,
        avgUiReqDay: 200,
        reviewTriggerRatio: 0.1,
      },
    });
    let settingsPatchBody: Record<string, unknown> | null = null;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url === '/api/v1/plans' && method === 'GET') {
        return jsonOk({ items: [] });
      }
      if (url === '/api/v1/providers' && method === 'GET') {
        return jsonOk({ items: [] });
      }
      if (url === '/api/v1/notifications/policies' && method === 'GET') {
        return jsonOk({ items: [] });
      }
      if (url.startsWith('/api/v1/nodes') && method === 'GET') {
        return jsonOk({ total: 64, limit: 200, offset: 0, items: [], facets: { groups: [], tags: [] } });
      }
      if (url === '/api/v1/settings' && method === 'GET') {
        return jsonOk(settingsDoc);
      }
      if (url === '/api/v1/dashboard/summary' && method === 'GET') {
        return jsonOk(makeDashboardSummary(64));
      }
      if (url === '/api/v1/settings/cost-estimate' && method === 'POST') {
        return jsonOk({
          input: {
            nodeCount: 88,
            dedupRatio: 0.8,
            cfPlan: 'paid',
            retentionDays: 21,
            dualStackNodeRatio: 0.25,
            dualStackPolicy: 'prefer_ipv4',
            gfwBlockDiagnoseRatio: 0.1,
            plans: [
              {
                runsPerDay: 12,
                pollIntervalSec: 45,
                chunkSize: 6,
                queueSaverMode: true,
              },
            ],
          },
          estimate: estimateSystemCost({ nodeCount: 88, cfPlan: 'paid', plans: [] }),
          preset: settingsDoc.zeroCostPreset,
        });
      }
      if (url === '/api/v1/settings' && method === 'PATCH') {
        settingsPatchBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const patch = settingsPatchBody as Partial<SettingsGetResponse>;
        settingsDoc = {
          ...settingsDoc,
          runtime: { ...settingsDoc.runtime, ...(patch.runtime ?? {}) },
          cost_model: { ...settingsDoc.cost_model, ...(patch.cost_model ?? {}) },
        };
        return jsonOk(settingsDoc);
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<PlansPage />);
    await screen.findByText('检测计划与分阶段探针编排');

    const calcBtn = screen.getByRole('button', { name: /成本计算器/ });
    const createBtn = screen.getByRole('button', { name: /新建检测计划/ });
    // 成本计算器 button appears immediately to the LEFT (preceding in DOM) of 新建检测计划
    expect(
      calcBtn.compareDocumentPosition(createBtn) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();

    fireEvent.click(calcBtn);
    const dialog = await screen.findByRole('dialog');

    // Hydrated from live API
    await waitFor(() => {
      expect((within(dialog).getByLabelText('节点总数') as HTMLInputElement).value).toBe('88');
      expect((within(dialog).getByLabelText(/去重比例/) as HTMLInputElement).value).toBe('0.8');
      expect((within(dialog).getByLabelText(/轮询间隔/) as HTMLInputElement).value).toBe('45');
      expect((within(dialog).getByLabelText(/分片大小/) as HTMLInputElement).value).toBe('6');
      expect((within(dialog).getByLabelText(/明细保留天数/) as HTMLInputElement).value).toBe('21');
    });

    // Apply zero-cost preset -> persists via PATCH /api/v1/settings and surfaces success notice in PlansPage
    fireEvent.click(within(dialog).getByRole('button', { name: /零成本推荐参数/ }));

    await waitFor(() => {
      expect(settingsPatchBody).not.toBeNull();
    });
    expect(settingsPatchBody).toMatchObject({
      runtime: {
        defaultPollIntervalSec: 60,
        defaultChunkSize: 10,
        queueSaverMode: true,
        retentionDays: {
          observations: 14,
          batches: 90,
          daily: 365,
        },
      },
      cost_model: {
        cfPlan: 'free',
      },
    });
    await screen.findByText(/已将零成本推荐参数/);
  });

  it('renders ONLY the focused section for each SettingsPage section and never renders inline CostCalculatorCard', async () => {
    const settingsDoc = makeSettingsResponse();
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/settings') {
        return jsonOk(settingsDoc);
      }
      if (url === '/api/v1/providers') {
        return jsonOk({ items: [makeProvider()] });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const assertions: Record<
      SettingsSection,
      { expected: RegExp[]; forbidden: RegExp[] }
    > = {
      providers: {
        expected: [/探针供应商与自建探针集群管理/, /Globalping 主源/],
        forbidden: [
          /双维度成本与配额计算器/,
          /全局默认轮询、分片、数据保留期限与配额阈值/,
          /IPv6 双栈策略与被墙辅助诊断/,
          /修改管理员密码/,
          /Cloudflare Access 鉴权模式/,
          /配置备份导出与恢复/,
        ],
      },
      runtime: {
        expected: [/全局默认轮询、分片、数据保留期限与配额阈值/, /观测明细保留（天）/],
        forbidden: [
          /双维度成本与配额计算器/,
          /探针供应商与自建探针集群管理/,
          /IPv6 双栈策略与被墙辅助诊断/,
          /修改管理员密码/,
          /Cloudflare Access 鉴权模式/,
          /配置备份导出与恢复/,
        ],
      },
      ipv6: {
        expected: [
          /IPv6 双栈策略与被墙辅助诊断/,
          /全局辅助诊断端口（可选/,
          /Worker DoH 解析与协议识别信息/,
        ],
        forbidden: [
          /双维度成本与配额计算器/,
          /探针供应商与自建探针集群管理/,
          /全局默认轮询、分片、数据保留期限与配额阈值/,
          /修改管理员密码/,
          /Cloudflare Access 鉴权模式/,
          /配置备份导出与恢复/,
        ],
      },
      security: {
        expected: [/修改管理员密码/, /Cloudflare Access 鉴权模式/],
        forbidden: [
          /双维度成本与配额计算器/,
          /探针供应商与自建探针集群管理/,
          /全局默认轮询、分片、数据保留期限与配额阈值/,
          /IPv6 双栈策略与被墙辅助诊断/,
          /配置备份导出与恢复/,
        ],
      },
      backup: {
        expected: [/配置备份导出与恢复/, /导出脱敏备份 JSON/],
        forbidden: [
          /双维度成本与配额计算器/,
          /探针供应商与自建探针集群管理/,
          /全局默认轮询、分片、数据保留期限与配额阈值/,
          /IPv6 双栈策略与被墙辅助诊断/,
          /修改管理员密码/,
          /Cloudflare Access 鉴权模式/,
        ],
      },
    };

    for (const section of Object.keys(assertions) as SettingsSection[]) {
      const { unmount } = render(<SettingsPage section={section} onPasswordChanged={() => {}} />);
      const { expected, forbidden } = assertions[section];
      for (const pattern of expected) {
        await screen.findByText(pattern);
      }
      for (const pattern of forbidden) {
        expect(screen.queryByText(pattern)).not.toBeInTheDocument();
      }
      unmount();
    }
  });

  it('hydrates CostCalculatorModal gracefully from settings + dashboard summary when cost-estimate fails and preserves complete settings when saving runtime/ipv6 sections', async () => {
    const settingsDoc = makeSettingsResponse({
      runtime: {
        ...makeSettingsResponse().runtime,
        defaultPollIntervalSec: 30,
        defaultChunkSize: 12,
        queueSaverMode: true,
        retentionDays: { observations: 28, batches: 90, daily: 365 },
        defaultDualStackPolicy: 'prefer_ipv6',
        globalAuxDiagnosticPorts: [22, 443],
      },
      cf_access: {
        mode: 'dual_layer',
        teamDomain: 'team.cloudflareaccess.com',
        aud: 'aud-xyz',
        allowedEmails: ['ops@example.com'],
      },
    });
    const patches: Array<Record<string, unknown>> = [];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url === '/api/v1/plans' && method === 'GET') return jsonOk({ items: [] });
      if (url === '/api/v1/providers' && method === 'GET') return jsonOk({ items: [makeProvider()] });
      if (url === '/api/v1/notifications/policies' && method === 'GET') return jsonOk({ items: [] });
      if (url.startsWith('/api/v1/nodes') && method === 'GET') {
        return jsonOk({ total: 42, limit: 200, offset: 0, items: [], facets: { groups: [], tags: [] } });
      }
      if (url === '/api/v1/settings' && method === 'GET') return jsonOk(settingsDoc);
      if (url === '/api/v1/dashboard/summary' && method === 'GET') {
        return jsonOk(makeDashboardSummary(42));
      }
      if (url === '/api/v1/settings/cost-estimate' && method === 'POST') {
        return new Response('unavailable', { status: 503 });
      }
      if (url === '/api/v1/settings' && method === 'PATCH') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        patches.push(body);
        return jsonOk(settingsDoc);
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    // 1. PlansPage opens calculator via initialOpenCalculator and hydrates from settings + dashboard summary fallback
    const { unmount: unmountPlans } = render(<PlansPage initialOpenCalculator />);
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect((within(dialog).getByLabelText('节点总数') as HTMLInputElement).value).toBe('42');
      expect((within(dialog).getByLabelText(/轮询间隔/) as HTMLInputElement).value).toBe('30');
      expect((within(dialog).getByLabelText(/分片大小/) as HTMLInputElement).value).toBe('12');
      expect((within(dialog).getByLabelText(/明细保留天数/) as HTMLInputElement).value).toBe('28');
    });
    unmountPlans();

    // 2. Saving IPv6 section preserves full runtime, cost_model, and cf_access loaded on mount
    render(<SettingsPage section="ipv6" onPasswordChanged={() => {}} />);
    const auxInput = (await screen.findByLabelText(/全局辅助诊断端口/)) as HTMLInputElement;
    fireEvent.change(auxInput, { target: { value: '22, 80, 443' } });
    fireEvent.click(screen.getByRole('button', { name: '保存 IPv6 与诊断设置' }));

    await waitFor(() => {
      expect(patches).toHaveLength(1);
    });
    expect(patches[0]).toMatchObject({
      runtime: {
        defaultPollIntervalSec: 30,
        globalAuxDiagnosticPorts: [22, 80, 443],
      },
      cf_access: {
        mode: 'dual_layer',
        allowedEmails: ['ops@example.com'],
      },
    });
  });

  it('exposes rich-text format hints for Telegram, Feishu, WeCom, and PushPlus in NotificationsPage', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith('/api/v1/notifications/channels')) return jsonOk({ items: [] });
      if (url.startsWith('/api/v1/notifications/policies')) return jsonOk({ items: [] });
      if (url.startsWith('/api/v1/notifications/logs')) {
        return jsonOk({ total: 0, limit: 80, offset: 0, items: [] });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<NotificationsPage />);
    await screen.findByText('通知渠道与三维策略');
    fireEvent.click(screen.getByRole('button', { name: '新增渠道' }));

    const dialog = screen.getByRole('dialog');
    const typeSelect = within(dialog).getByLabelText('渠道类型') as HTMLSelectElement;

    // Telegram (default)
    expect(
      within(dialog).getByLabelText(/解析格式（HTML 富文本 \/ text \/ MarkdownV2，默认 HTML）/),
    ).toHaveAttribute('placeholder', 'HTML');

    // Feishu
    fireEvent.change(typeSelect, { target: { value: 'feishu' } });
    expect(
      within(dialog).getByLabelText(/消息格式（interactive 富文本卡片 \/ text，默认 interactive）/),
    ).toHaveAttribute('placeholder', 'interactive');

    // WeCom
    fireEvent.change(typeSelect, { target: { value: 'wecom' } });
    expect(within(dialog).getByLabelText(/消息格式（markdown 富文本 \/ text）/)).toBeInTheDocument();

    // PushPlus
    fireEvent.change(typeSelect, { target: { value: 'pushplus' } });
    expect(within(dialog).getByLabelText(/模板（html \/ markdown \/ txt）/)).toBeInTheDocument();
  });

  it('shows muted version with no badges when up to date, lights up black version + red dot + two 新版本 bubbles when update exists, and live-syncs on manual check', async () => {
    window.history.pushState({}, '', '/');
    const settingsDoc = makeSettingsResponse();
    let updateState = {
      currentVersion: APP_VERSION as string,
      latestVersion: APP_VERSION as string | null,
      hasUpdate: false,
      source: 'github_release' as const,
      repository: 'Lord2333/NodeCheck',
      releaseUrl: `https://github.com/Lord2333/NodeCheck/releases/tag/${APP_VERSION}`,
      releaseTitle: APP_VERSION as string | null,
      releaseNotes: null as string | null,
      publishedAt: '2026-12-09T00:00:00Z',
      checkedAt: 1796870000000,
      cached: true,
      error: null as string | null,
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url === '/api/v1/auth/me') {
        return jsonOk({
          actor: 'admin',
          method: 'session',
          email: null,
          mustChangePassword: false,
          cfAccessMode: 'off',
          sessionExpiresAt: Date.now() + 3600_000,
        });
      }
      if (url === '/api/v1/dashboard/summary') {
        return jsonOk(makeDashboardSummary(8));
      }
      if (url === '/api/v1/settings') {
        return jsonOk(settingsDoc);
      }
      if (url === '/api/v1/providers') {
        return jsonOk({ items: [] });
      }
      if (url === '/api/v1/settings/update-check' && method === 'GET') {
        return jsonOk(updateState);
      }
      if (url === '/api/v1/settings/update-check' && method === 'POST') {
        updateState = {
          ...updateState,
          latestVersion: 'V9.1.0',
          hasUpdate: true,
          releaseUrl: 'https://github.com/Lord2333/NodeCheck/releases/tag/v9.1.0',
          releaseTitle: 'NodeCheck V9.1.0',
          releaseNotes: '<script>alert(1)</script> 修复已知问题并优化性能',
          cached: false,
          checkedAt: 1796878000000,
        };
        return jsonOk(updateState);
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const { container } = render(<App />);
    await screen.findByTestId('app-shell');

    const aside = container.querySelector('aside')!;
    const header = container.querySelector('header')!;

    // State 1: No update -> version stays muted, no red dot, no 新版本 bubbles
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/v1/settings/update-check',
        expect.anything(),
      );
    });
    expect(within(aside).queryByTestId('version-update-dot')).not.toBeInTheDocument();
    expect(within(header).queryByTestId('version-update-dot')).not.toBeInTheDocument();
    expect(screen.queryByText('新版本')).not.toBeInTheDocument();
    expect(within(aside).getByText(APP_VERSION).className).not.toContain('text-[#0F172A]');

    // Navigate to 系统设置 -> 安全与访问 and click 立即检查更新
    fireEvent.click(within(aside).getByRole('button', { name: /系统设置/ }));
    fireEvent.click(within(aside).getByRole('button', { name: /安全与访问/ }));
    await screen.findByText('系统更新');
    expect(screen.getByText('已是最新版本')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /立即检查更新/ }));

    // State 2: Update found -> card + desktop sidebar + mobile header all update live!
    await screen.findByText('发现新版本');
    expect(screen.getByText('V9.1.0')).toBeInTheDocument();
    expect(screen.getByText(/<script>alert\(1\)<\/script> 修复已知问题并优化性能/)).toBeInTheDocument();
    expect(container.querySelector('script')).toBeNull();

    const ghLink = screen.getByRole('link', { name: /前往 GitHub 查看更新/ });
    expect(ghLink).toHaveAttribute(
      'href',
      'https://github.com/Lord2333/NodeCheck/releases/tag/v9.1.0',
    );
    expect(ghLink).toHaveAttribute('target', '_blank');
    expect(ghLink).toHaveAttribute('rel', 'noopener noreferrer');

    // Desktop version text turns black + top-right red dot
    const desktopVerBtn = within(aside).getByRole('button', { name: /发现新版本/ });
    expect(desktopVerBtn.className).toContain('text-[#0F172A]');
    expect(within(desktopVerBtn).getByText(APP_VERSION)).toBeInTheDocument();
    expect(within(desktopVerBtn).getByTestId('version-update-dot')).toBeInTheDocument();

    // Mobile header version text also turns black + top-right red dot
    const mobileVerBtn = within(header).getByRole('button', { name: /发现新版本/ });
    expect(mobileVerBtn.className).toContain('text-[#0F172A]');
    expect(within(mobileVerBtn).getByTestId('version-update-dot')).toBeInTheDocument();

    // Both 系统设置 and 安全与访问 in desktop sidebar display red 新版本 bubble
    const settingsParentBtn = within(aside).getByRole('button', { name: /系统设置/ });
    const securitySubBtn = within(aside).getByRole('button', { name: /安全与访问/ });
    expect(within(settingsParentBtn).getByText('新版本')).toBeInTheDocument();
    expect(within(securitySubBtn).getByText('新版本')).toBeInTheDocument();

    // Mobile menu also displays both 新版本 bubbles
    fireEvent.click(within(header).getByRole('button', { name: '切换导航菜单' }));
    const mobileMenu = screen.getByTestId('mobile-nav-menu');
    expect(
      within(within(mobileMenu).getByRole('button', { name: /系统设置/ })).getByText('新版本'),
    ).toBeInTheDocument();
    expect(
      within(within(mobileMenu).getByRole('button', { name: /安全与访问/ })).getByText('新版本'),
    ).toBeInTheDocument();

    // Clicking desktop version badge from another page jumps directly to /settings/security
    fireEvent.click(within(aside).getByRole('button', { name: '总览' }));
    expect(window.location.pathname).toBe('/');
    fireEvent.click(within(aside).getByRole('button', { name: /发现新版本/ }));
    expect(window.location.pathname).toBe('/settings/security');
  });

  it('degrades gracefully when GET /api/v1/settings/update-check fails without blocking App rendering', async () => {
    window.history.pushState({}, '', '/');
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/me') {
        return jsonOk({
          actor: 'admin',
          method: 'session',
          email: null,
          mustChangePassword: false,
          cfAccessMode: 'off',
          sessionExpiresAt: Date.now() + 3600_000,
        });
      }
      if (url === '/api/v1/dashboard/summary') {
        return jsonOk(makeDashboardSummary(5));
      }
      if (url === '/api/v1/settings/update-check') {
        return new Response(JSON.stringify({ ok: false, error: { code: 'UPSTREAM', message: 'fail' } }), {
          status: 500,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await screen.findByTestId('app-shell');
    expect(screen.queryByText('新版本')).not.toBeInTheDocument();
    expect(screen.queryByTestId('version-update-dot')).not.toBeInTheDocument();
  });

  it('fires a single GET update-check and unlocks 立即检查更新 button when landing directly on /settings/security while initial fetch is in flight', async () => {
    window.history.pushState({}, '', '/settings/security');
    const settingsDoc = makeSettingsResponse();
    let getUpdateCalls = 0;
    let resolveInitialUpdate!: (res: Response) => void;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url === '/api/v1/auth/me') {
        return jsonOk({
          actor: 'admin',
          method: 'session',
          email: null,
          mustChangePassword: false,
          cfAccessMode: 'off',
          sessionExpiresAt: Date.now() + 3600_000,
        });
      }
      if (url === '/api/v1/settings') {
        return jsonOk(settingsDoc);
      }
      if (url === '/api/v1/providers') {
        return jsonOk({ items: [] });
      }
      if (url === '/api/v1/settings/update-check' && method === 'GET') {
        getUpdateCalls += 1;
        return new Promise<Response>((resolve) => {
          if (getUpdateCalls === 1) {
            resolveInitialUpdate = resolve;
          } else {
            // Simulate slower duplicate request resolving later
            setTimeout(() => {
              resolve(
                jsonOk({
                  currentVersion: APP_VERSION,
                  latestVersion: APP_VERSION,
                  hasUpdate: false,
                  source: 'github_release',
                  repository: 'Lord2333/NodeCheck',
                  releaseUrl: `https://github.com/Lord2333/NodeCheck/releases/tag/${APP_VERSION}`,
                  releaseTitle: APP_VERSION,
                  releaseNotes: null,
                  publishedAt: null,
                  checkedAt: 1796870000000,
                  cached: true,
                  error: null,
                }),
              );
            }, 50);
          }
        });
      }
      return jsonOk({});
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await screen.findByText('系统更新');

    // Only App.tsx should fire the initial GET (no duplicate concurrent GET from SystemUpdateCard)
    expect(getUpdateCalls).toBe(1);

    // Resolve the initial deferred GET
    resolveInitialUpdate(
      jsonOk({
        currentVersion: APP_VERSION,
        latestVersion: APP_VERSION,
        hasUpdate: false,
        source: 'github_release',
        repository: 'Lord2333/NodeCheck',
        releaseUrl: `https://github.com/Lord2333/NodeCheck/releases/tag/${APP_VERSION}`,
        releaseTitle: APP_VERSION,
        releaseNotes: null,
        publishedAt: null,
        checkedAt: 1796870000000,
        cached: true,
        error: null,
      }),
    );

    await waitFor(() => {
      const checkBtn = screen.getByRole('button', { name: /立即检查更新/ });
      expect(checkBtn).not.toBeDisabled();
    });
    expect(screen.getByText('已是最新版本')).toBeInTheDocument();
  });
});
