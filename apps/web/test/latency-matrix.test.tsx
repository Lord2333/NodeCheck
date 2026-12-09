import { fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LatencyMatrixPanel } from '../src/components/LatencyMatrixPanel';
import { NodeDetailDrawer } from '../src/components/NodeDetailDrawer';
import type { DashboardNodeLatencyItem } from '../src/lib/api';
import { DashboardPage } from '../src/pages/Dashboard';

function makeMatrixItem(
  overrides: Partial<DashboardNodeLatencyItem> & Pick<DashboardNodeLatencyItem, 'nodeId' | 'name'>,
): DashboardNodeLatencyItem {
  return {
    host: `${overrides.nodeId}.example.com`,
    port: 443,
    groupName: 'Default',
    tags: [],
    ipProtocol: 'ipv4',
    status: 'healthy',
    gfwBlockScope: 'none',
    remediationHint: null,
    explanationText: null,
    cnCt: { state: 'ok', avgRttMs: 40, minRttMs: 38, successRatePct: 100, sampleCount: 1 },
    cnCu: { state: 'ok', avgRttMs: 50, minRttMs: 48, successRatePct: 100, sampleCount: 1 },
    cnCm: { state: 'ok', avgRttMs: 60, minRttMs: 58, successRatePct: 100, sampleCount: 1 },
    overseas: { state: 'ok', avgRttMs: 12, minRttMs: 11, successRatePct: 100, sampleCount: 1 },
    lastCheckedAt: Date.now(),
    ...overrides,
  };
}

describe('LatencyMatrixPanel', () => {
  it('displays CN 3-ISP latencies, GFW port/IP remediation hints, dual-stack degraded cell, and filters to 被墙 / IPv6', () => {
    const onSelect = vi.fn();
    render(
      <LatencyMatrixPanel
        items={[
          {
            nodeId: 'n1',
            name: 'JP-V6-01',
            host: 'v6.example.com',
            port: 443,
            groupName: 'JP',
            tags: [],
            ipProtocol: 'ipv6',
            status: 'gfw_blocked',
            gfwBlockScope: 'port_blocked',
            remediationHint: '建议尝试切换服务端口',
            explanationText: null,
            cnCt: { state: 'fail', avgRttMs: null, minRttMs: null, successRatePct: 0, sampleCount: 1 },
            cnCu: { state: 'fail', avgRttMs: null, minRttMs: null, successRatePct: 0, sampleCount: 1 },
            cnCm: { state: 'fail', avgRttMs: null, minRttMs: null, successRatePct: 0, sampleCount: 1 },
            overseas: { state: 'ok', avgRttMs: 18, minRttMs: 18, successRatePct: 100, sampleCount: 1 },
            lastCheckedAt: Date.now(),
          },
          {
            nodeId: 'n2',
            name: 'SG-Dual',
            host: 'sg.example.com',
            port: 443,
            groupName: 'SG',
            tags: [],
            ipProtocol: 'dual_stack',
            status: 'partial_degraded',
            gfwBlockScope: 'port_blocked',
            remediationHint: 'IPv4 已被墙，IPv6 正常',
            explanationText: null,
            cnCt: {
              state: 'degraded',
              avgRttMs: 64,
              minRttMs: 64,
              successRatePct: 50,
              sampleCount: 2,
              byIpVersion: {
                v4: { state: 'fail', avgRttMs: null },
                v6: { state: 'ok', avgRttMs: 64 },
              },
            },
            cnCu: { state: 'ok', avgRttMs: 71, minRttMs: 71, successRatePct: 100, sampleCount: 2 },
            cnCm: { state: 'ok', avgRttMs: 80, minRttMs: 80, successRatePct: 100, sampleCount: 2 },
            overseas: { state: 'ok', avgRttMs: 15, minRttMs: 15, successRatePct: 100, sampleCount: 2 },
            lastCheckedAt: Date.now(),
          },
        ]}
        onSelectNode={onSelect}
      />,
    );

    expect(screen.getByText('被墙 · 端口')).toBeInTheDocument();
    expect(screen.getByText(/切换服务端口/)).toBeInTheDocument();
    expect(screen.getByText(/v4断/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /IPv6/ }));
    expect(screen.getByText('JP-V6-01')).toBeInTheDocument();

    // Filter to 被墙 only shows gfw_blocked node
    fireEvent.click(screen.getByRole('button', { name: /被墙/ }));
    expect(screen.getByText('JP-V6-01')).toBeInTheDocument();
    expect(screen.queryByText('SG-Dual')).not.toBeInTheDocument();

    // Clicking a row triggers onSelectNode(nodeId)
    fireEvent.click(screen.getByText('JP-V6-01'));
    expect(onSelect).toHaveBeenCalledWith('n1');
  });

  it('supports search, group filter, CN CT latency sorting, and 25-row pagination', () => {
    const onSelect = vi.fn();
    const items: DashboardNodeLatencyItem[] = Array.from({ length: 28 }, (_, idx) =>
      makeMatrixItem({
        nodeId: `node_${idx + 1}`,
        name: `Node-${String(idx + 1).padStart(2, '0')}`,
        groupName: idx % 2 === 0 ? 'HK' : 'US',
        cnCt: {
          state: 'ok',
          avgRttMs: 200 - idx * 5,
          minRttMs: 190 - idx * 5,
          successRatePct: 100,
          sampleCount: 1,
        },
      }),
    );

    render(<LatencyMatrixPanel items={items} onSelectNode={onSelect} />);

    // First page shows 25 items; 28th item is on page 2
    expect(screen.getByText('Node-01')).toBeInTheDocument();
    expect(screen.queryByText('Node-28')).not.toBeInTheDocument();

    // Go to next page -> Node-28 visible
    fireEvent.click(screen.getByRole('button', { name: /下一页/ }));
    expect(screen.getByText('Node-28')).toBeInTheDocument();

    // Sort by 电信延迟 -> lowest latency (Node-28, 65ms) moves to page 1
    fireEvent.change(screen.getByLabelText('矩阵排序方式'), { target: { value: 'cn_ct' } });
    expect(screen.getByText('Node-28')).toBeInTheDocument();

    // Group filter to HK excludes US nodes (Node-28 is odd idx=27 -> US)
    fireEvent.change(screen.getByLabelText('按分组筛选矩阵'), { target: { value: 'HK' } });
    expect(screen.queryByText('Node-28')).not.toBeInTheDocument();
    expect(screen.getByText('Node-27')).toBeInTheDocument();

    // Keyword search narrows directly to matching node
    fireEvent.change(screen.getByLabelText('搜索矩阵节点'), { target: { value: 'Node-05' } });
    expect(screen.getByText('Node-05')).toBeInTheDocument();
    expect(screen.queryByText('Node-27')).not.toBeInTheDocument();
  });
});

describe('Dual-stack partial_degraded status badge consistency (Fix Round 1)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('preserves 部分线路异常 primary badge on DashboardPage abnormal nodes and NodeDetailDrawer for partial_degraded dual-stack nodes with gfwBlockScope', async () => {
    const now = Date.now();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url === '/api/v1/dashboard/summary') {
        return new Response(
          JSON.stringify({
            ok: true,
            data: {
              nodeCounts: {
                totalNodes: 2,
                enabledNodes: 2,
                uncheckedNodes: 0,
                byStatus: {
                  healthy: 0,
                  partial_degraded: 1,
                  gfw_blocked: 1,
                  endpoint_unreachable: 0,
                  check_error_indeterminate: 0,
                  unsupported_protocol: 0,
                },
              },
              abnormalNodes: [
                {
                  nodeId: 'node_dual_1',
                  name: 'SG-Dual',
                  host: 'sg-dual.example.com',
                  port: 443,
                  groupName: 'SG',
                  status: 'partial_degraded',
                  gfwBlockScope: 'port_blocked',
                  remediationHint: 'IPv4 端口被墙，IPv6 正常',
                  explanationText: '双栈单侧被墙',
                  lastCheckedAt: now,
                  lastStatusChangedAt: now,
                  sourcePlanId: null,
                  lastBatchId: 'batch_1',
                },
                {
                  nodeId: 'node_gfw_1',
                  name: 'JP-V6-01',
                  host: 'jp-v6.example.com',
                  port: 443,
                  groupName: 'JP',
                  status: 'gfw_blocked',
                  gfwBlockScope: 'ip_blocked',
                  remediationHint: 'IP 被墙，建议更换服务器 IP',
                  explanationText: '大陆三网全部被封',
                  lastCheckedAt: now,
                  lastStatusChangedAt: now,
                  sourcePlanId: null,
                  lastBatchId: 'batch_1',
                },
              ],
              nodeLatencyMatrix: [
                makeMatrixItem({
                  nodeId: 'node_dual_1',
                  name: 'SG-Dual',
                  host: 'sg-dual.example.com',
                  ipProtocol: 'dual_stack',
                  status: 'partial_degraded',
                  gfwBlockScope: 'port_blocked',
                  remediationHint: 'IPv4 端口被墙，IPv6 正常',
                  cnCt: {
                    state: 'degraded',
                    avgRttMs: 64,
                    minRttMs: 64,
                    successRatePct: 50,
                    sampleCount: 2,
                    byIpVersion: {
                      v4: { state: 'fail', avgRttMs: null },
                      v6: { state: 'ok', avgRttMs: 64 },
                    },
                  },
                }),
              ],
              providers: [],
              latestBatches: [],
              dlqPendingCount: 0,
              quotaEstimate: {
                cloudflare: {
                  plan: 'free',
                  overallStatus: 'green',
                  effectiveTargets: 2,
                  queuesOpsDay: 100,
                  queuesLimit: 10000,
                  queuesPct: 1,
                  queuesStatus: 'green',
                  d1WritesDay: 100,
                  d1WritesLimit: 100000,
                  d1WritesPct: 0.1,
                  d1WritesStatus: 'green',
                  workersReqDay: 200,
                  workersReqLimit: 100000,
                  workersReqPct: 0.2,
                  workersReqStatus: 'green',
                  d1StorageMb: 1,
                  d1StorageLimitMb: 500,
                  d1StoragePct: 0.2,
                  d1StorageStatus: 'green',
                },
                suggestions: [],
              },
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === '/api/v1/plans') {
        return new Response(JSON.stringify({ ok: true, data: { items: [] } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url === '/api/v1/nodes/node_dual_1') {
        return new Response(
          JSON.stringify({
            ok: true,
            data: {
              id: 'node_dual_1',
              name: 'SG-Dual',
              host: 'sg-dual.example.com',
              port: 443,
              endpointKey: 'sg-dual.example.com:443',
              sni: null,
              protocolHint: 'vless',
              transportFamily: 'tcp',
              probeCapability: 'tcp_supported',
              tags: [],
              groupName: 'SG',
              sourceType: 'manual',
              sourceStatus: 'active',
              enabled: true,
              ipVersionOverride: 'auto',
              detectedIpProtocol: 'dual_stack',
              ipProtocolSource: 'dns_dual_stack',
              dnsResolvedIpv4: ['203.0.113.10'],
              dnsResolvedIpv6: ['2001:db8::10'],
              dnsCheckedAt: now,
              dnsTtlExpiresAt: now + 3600_000,
              dnsConflictWarning: null,
              auxDiagnosticPorts: [],
              createdAt: now,
              updatedAt: now,
              currentState: {
                status: 'partial_degraded',
                gfwBlockScope: 'port_blocked',
                remediationHint: 'IPv4 端口被墙，IPv6 正常',
                sourcePlanId: null,
                lastBatchId: 'batch_1',
                lastCheckedAt: now,
                lastStatusChangedAt: now,
                ruleVersion: 'v2.0',
                explanationText: '双栈单侧被墙',
                evidenceSummary: {
                  ruleVersion: 'v2.0',
                  groups: {},
                  failedGroups: [],
                  failedCnIspGroups: [],
                  verifiedFailedCnIspGroups: [],
                  discardedControlGroups: [],
                  diagnostics: [],
                  unknownConnectedIpCount: 0,
                  totalPrimaryObservations: 2,
                },
              },
              planStates: [],
              latestObservations: [],
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === '/api/v1/nodes/node_gfw_1') {
        return new Response(
          JSON.stringify({
            ok: true,
            data: {
              id: 'node_gfw_1',
              name: 'JP-V6-01',
              host: 'jp-v6.example.com',
              port: 443,
              endpointKey: 'jp-v6.example.com:443',
              sni: null,
              protocolHint: 'vless',
              transportFamily: 'tcp',
              probeCapability: 'tcp_supported',
              tags: [],
              groupName: 'JP',
              sourceType: 'manual',
              sourceStatus: 'active',
              enabled: true,
              ipVersionOverride: 'auto',
              detectedIpProtocol: 'ipv6',
              ipProtocolSource: 'dns_aaaa_only',
              dnsResolvedIpv4: [],
              dnsResolvedIpv6: ['2001:db8::20'],
              dnsCheckedAt: now,
              dnsTtlExpiresAt: now + 3600_000,
              dnsConflictWarning: null,
              auxDiagnosticPorts: [],
              createdAt: now,
              updatedAt: now,
              currentState: {
                status: 'gfw_blocked',
                gfwBlockScope: 'ip_blocked',
                remediationHint: 'IP 被墙，建议更换服务器 IP',
                sourcePlanId: null,
                lastBatchId: 'batch_1',
                lastCheckedAt: now,
                lastStatusChangedAt: now,
                ruleVersion: 'v2.0',
                explanationText: '大陆三网全部被封',
                evidenceSummary: {
                  ruleVersion: 'v2.0',
                  groups: {},
                  failedGroups: [],
                  failedCnIspGroups: [],
                  verifiedFailedCnIspGroups: [],
                  discardedControlGroups: [],
                  diagnostics: [],
                  unknownConnectedIpCount: 0,
                  totalPrimaryObservations: 2,
                },
              },
              planStates: [],
              latestObservations: [],
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.startsWith('/api/v1/nodes/node_dual_1/history') || url.startsWith('/api/v1/nodes/node_gfw_1/history')) {
        return new Response(
          JSON.stringify({ ok: true, data: { nodeId: 'node_dual_1', summaries: [], dailyStats: [] } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ ok: false, error: { code: 'NOT_FOUND', message: url } }), {
        status: 404,
      });
    });

    const { unmount: unmountDash } = render(<DashboardPage onNavigate={vi.fn()} />);

    // Wait for abnormal nodes section to render SG-Dual and JP-V6-01
    const dualBtn = await screen.findByRole('button', { name: /SG-Dual/ });
    // Fix Round 1 #2: partial_degraded abnormal node MUST keep 部分线路异常 as its primary status badge
    expect(within(dualBtn).getByText('部分线路异常')).toBeInTheDocument();
    expect(within(dualBtn).getByText('被墙·端口')).toBeInTheDocument();
    expect(within(dualBtn).getByText(/IPv4 端口被墙，IPv6 正常/)).toBeInTheDocument();

    // gfw_blocked abnormal node SHOULD show 被墙 · IP as its primary badge
    const gfwBtn = screen.getByRole('button', { name: /JP-V6-01/ });
    expect(within(gfwBtn).getByText('被墙 · IP')).toBeInTheDocument();
    expect(within(gfwBtn).queryByText('部分线路异常')).not.toBeInTheDocument();

    unmountDash();

    // Now render NodeDetailDrawer for the same partial_degraded dual-stack node
    const { unmount: unmountDualDrawer } = render(
      <NodeDetailDrawer nodeId="node_dual_1" onClose={vi.fn()} plans={[]} />,
    );
    await screen.findByText('双栈单侧被墙');

    // Primary verdict strip badge MUST stay 部分线路异常 (amber), NOT replaced by red 被墙 · 端口
    expect(screen.getByText('部分线路异常')).toBeInTheDocument();
    expect(screen.getByText('被墙·端口')).toBeInTheDocument();
    expect(screen.getByText('IPv4 端口被墙，IPv6 正常')).toBeInTheDocument();

    unmountDualDrawer();

    // And for a fully gfw_blocked node, NodeDetailDrawer primary badge shows 被墙 · IP
    render(<NodeDetailDrawer nodeId="node_gfw_1" onClose={vi.fn()} plans={[]} />);
    await screen.findByText('大陆三网全部被封');
    expect(screen.getByText('被墙 · IP')).toBeInTheDocument();
    expect(screen.queryByText('部分线路异常')).not.toBeInTheDocument();
  });
});
