import {
  AlertTriangle,
  ArrowRight,
  Cpu,
  Gauge,
  RefreshCw,
  RotateCcw,
  Server,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { LatencyMatrixPanel } from '../components/LatencyMatrixPanel';
import { NodeDetailDrawer } from '../components/NodeDetailDrawer';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ProgressBar,
} from '../components/ui/primitives';
import { api, ApiClientError, type DashboardSummaryData } from '../lib/api';
import {
  formatNumber,
  formatPercent,
  formatRelativeTime,
  getNodeStatusMeta,
  GFW_BLOCK_SCOPE_META,
  NODE_STATUS_META,
  NODE_STATUS_ORDER,
  PROVIDER_TYPE_LABELS,
  TRAFFIC_LIGHT_META,
} from '../lib/utils';

export interface DashboardPageProps {
  onNavigate: (path: string) => void;
}

export function DashboardPage({ onNavigate }: DashboardPageProps) {
  const [data, setData] = useState<DashboardSummaryData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [resumingId, setResumingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.dashboard.summary();
      setData(res);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : '加载总览数据失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleResumeProvider = async (providerId: string) => {
    setResumingId(providerId);
    try {
      await api.providers.resume(providerId);
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : '恢复供应商失败');
    } finally {
      setResumingId(null);
    }
  };

  if (loading && !data) {
    return (
      <div className="space-y-4">
        <div className="h-8 w-48 rounded bg-slate-200/70 animate-pulse" />
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="h-24 rounded-lg border border-[#E2E8F0] bg-white animate-pulse" />
          ))}
        </div>
      </div>
    );
  }

  const cf = data?.quotaEstimate.cloudflare;
  const cfOverall = cf ? TRAFFIC_LIGHT_META[cf.overallStatus] : null;
  const totalChecked = data
    ? NODE_STATUS_ORDER.reduce((sum, st) => sum + (data.nodeCounts.byStatus[st] ?? 0), 0)
    : 0;

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[#0F172A]">巡检总览</h1>
          <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
            共纳管 {data?.nodeCounts.totalNodes ?? 0} 个节点（启用{' '}
            {data?.nodeCounts.enabledNodes ?? 0} · 待首检 {data?.nodeCounts.uncheckedNodes ?? 0}）
          </p>
        </div>
        <div className="flex items-center gap-2">
          {data && data.dlqPendingCount > 0 ? (
            <Button variant="outline" size="sm" onClick={() => onNavigate('/history')}>
              <AlertTriangle className="h-3.5 w-3.5 text-amber-600" />
              待处理死信 {data.dlqPendingCount}
            </Button>
          ) : null}
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </Button>
          <Button variant="primary" size="sm" onClick={() => onNavigate('/nodes')}>
            管理节点
            <ArrowRight className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      {error ? (
        <AlertBanner tone="danger" title="加载错误">
          {error}
        </AlertBanner>
      ) : null}

      {/* 6-State Summary Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        {NODE_STATUS_ORDER.map((status) => {
          const meta = NODE_STATUS_META[status];
          const count = data?.nodeCounts.byStatus[status] ?? 0;
          const pct = totalChecked > 0 ? (count * 100) / totalChecked : 0;
          return (
            <button
              key={status}
              type="button"
              onClick={() => onNavigate(`/nodes?status=${encodeURIComponent(status)}`)}
              className={`group text-left rounded-lg border border-[#E2E8F0] border-l-[3px] ${meta.borderAccentClass} bg-white p-3.5 transition-colors hover:border-slate-300 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#1D4ED8]`}
            >
              <div className="flex items-center justify-between gap-1">
                <span className="text-xs font-medium text-slate-600 truncate">{meta.label}</span>
                <span className={`h-2 w-2 rounded-full shrink-0 ${meta.dotClass}`} />
              </div>
              <div className="mt-2 flex items-baseline justify-between gap-2 tabular-nums">
                <span className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                  {count}
                </span>
                <span className="text-[11px] text-slate-400">{formatPercent(pct, 0)}</span>
              </div>
            </button>
          );
        })}
      </div>

      {/* CN 3-ISP Latency & Node Status Matrix */}
      <LatencyMatrixPanel
        items={data?.nodeLatencyMatrix ?? []}
        onSelectNode={(id) => setSelectedNodeId(id)}
      />

      {/* Main Split: Abnormal Nodes + Right Rail (CF Quota + Providers) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Abnormal Nodes List */}
        <div className="xl:col-span-7 space-y-5">
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-slate-500" />
                <CardTitle>当前异常节点（{data?.abnormalNodes.length ?? 0}）</CardTitle>
              </div>
              <Button variant="ghost" size="xs" onClick={() => onNavigate('/nodes')}>
                查看全部节点
              </Button>
            </CardHeader>
            <CardContent className="p-0">
              {data && data.abnormalNodes.length > 0 ? (
                <div className="divide-y divide-slate-100">
                  {data.abnormalNodes.map((node) => {
                    const meta = getNodeStatusMeta(node.status);
                    const gfwScope =
                      node.gfwBlockScope && node.gfwBlockScope !== 'none'
                        ? GFW_BLOCK_SCOPE_META[node.gfwBlockScope]
                        : null;
                    const primaryGfwScope = node.status === 'gfw_blocked' ? gfwScope : null;
                    return (
                      <button
                        key={node.nodeId}
                        type="button"
                        onClick={() => setSelectedNodeId(node.nodeId)}
                        className="w-full text-left px-4 py-3 hover:bg-slate-50/90 transition-colors cursor-pointer flex items-start justify-between gap-3"
                      >
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium ${primaryGfwScope ? primaryGfwScope.badgeClass : meta.badgeClass}`}
                            >
                              <span
                                className={`h-1.5 w-1.5 rounded-full ${primaryGfwScope ? primaryGfwScope.dotClass : meta.dotClass}`}
                              />
                              {primaryGfwScope ? primaryGfwScope.label : meta.label}
                            </span>
                            {!primaryGfwScope && gfwScope ? (
                              <Badge tone="amber">{gfwScope.shortLabel}</Badge>
                            ) : null}
                            <span className="text-sm font-medium text-[#0F172A] truncate">
                              {node.name}
                            </span>
                            <span className="font-mono-code text-xs text-slate-500 tabular-nums">
                              {node.host}:{node.port}
                            </span>
                            {node.groupName ? <Badge tone="neutral">{node.groupName}</Badge> : null}
                          </div>
                          <p className="text-xs text-slate-600 line-clamp-2">
                            {node.explanationText ?? meta.description}
                          </p>
                          {node.remediationHint ? (
                            <p className="text-[11px] text-amber-800 font-medium line-clamp-1">
                              建议：{node.remediationHint}
                            </p>
                          ) : null}
                        </div>
                        <div className="shrink-0 text-right text-[11px] text-slate-400 tabular-nums">
                          <div>{formatRelativeTime(node.lastCheckedAt)}</div>
                          <div className="text-[#1D4ED8] mt-1 font-medium">证据链 →</div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              ) : (
                <div className="p-4">
                  <EmptyState
                    title="所有已检测节点均状态正常"
                    description="当前没有处于部分异常、被墙或端点不可达的节点。"
                  />
                </div>
              )}
            </CardContent>
          </Card>

          {/* Latest Batches Brief */}
          <Card>
            <CardHeader>
              <CardTitle>近期检测批次</CardTitle>
              <Button variant="ghost" size="xs" onClick={() => onNavigate('/history')}>
                历史与死信
              </Button>
            </CardHeader>
            <CardContent className="p-0">
              {data && data.latestBatches.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                      <tr>
                        <th className="px-4 py-2 font-medium">计划 / 触发</th>
                        <th className="px-4 py-2 font-medium">状态</th>
                        <th className="px-4 py-2 font-medium">任务进度</th>
                        <th className="px-4 py-2 font-medium">开始时间</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 tabular-nums">
                      {data.latestBatches.slice(0, 6).map((b) => (
                        <tr
                          key={b.id}
                          onClick={() => onNavigate(`/history?batchId=${encodeURIComponent(b.id)}`)}
                          className="hover:bg-slate-50 cursor-pointer"
                        >
                          <td className="px-4 py-2.5">
                            <div className="font-medium text-[#0F172A]">
                              {b.planName ?? '即时诊断'}
                            </div>
                            <div className="text-[11px] text-slate-400 font-mono-code">
                              {b.triggerType}
                            </div>
                          </td>
                          <td className="px-4 py-2.5">
                            <Badge
                              tone={
                                b.status === 'completed'
                                  ? 'emerald'
                                  : b.status === 'failed'
                                    ? 'rose'
                                    : b.status === 'partial_completed' || b.status === 'paused_budget'
                                      ? 'amber'
                                      : 'cobalt'
                              }
                            >
                              {b.status}
                            </Badge>
                          </td>
                          <td className="px-4 py-2.5 text-slate-600">
                            {b.completedTasks} / {b.totalTasks}
                            {b.failedTasks > 0 ? (
                              <span className="text-rose-600 ml-1">({b.failedTasks} 失败)</span>
                            ) : null}
                          </td>
                          <td className="px-4 py-2.5 text-slate-500">
                            {formatRelativeTime(b.startedAt)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="p-4 text-xs text-slate-500 text-center">尚无检测批次记录</div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Right Column: Cloudflare Free Quota Gauge & Provider Health */}
        <div className="xl:col-span-5 space-y-5">
          {/* Cloudflare Free Daily Quota Gauge */}
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <Gauge className="h-4 w-4 text-[#1D4ED8]" />
                <CardTitle>
                  Cloudflare {cf?.plan === 'paid' ? 'Paid' : 'Free'} 日配额仪表盘
                </CardTitle>
              </div>
              {cfOverall ? (
                <span
                  className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${cfOverall.badgeClass}`}
                >
                  {cfOverall.label}
                </span>
              ) : null}
            </CardHeader>
            <CardContent className="space-y-3.5">
              {cf ? (
                <>
                  {[
                    {
                      label: 'Queues 日操作数',
                      val: `${formatNumber(Math.round(cf.queuesOpsDay))} / ${formatNumber(cf.queuesLimit)}`,
                      pct: cf.queuesPct,
                      status: cf.queuesStatus,
                    },
                    {
                      label: 'D1 日写入行数',
                      val: `${formatNumber(Math.round(cf.d1WritesDay))} / ${formatNumber(cf.d1WritesLimit)}`,
                      pct: cf.d1WritesPct,
                      status: cf.d1WritesStatus,
                    },
                    {
                      label: 'Workers 日请求',
                      val: `${formatNumber(Math.round(cf.workersReqDay))} / ${formatNumber(cf.workersReqLimit)}`,
                      pct: cf.workersReqPct,
                      status: cf.workersReqStatus,
                    },
                    {
                      label: 'D1 存储预估',
                      val: `${formatNumber(cf.d1StorageMb, 2)} / ${formatNumber(cf.d1StorageLimitMb)} MB`,
                      pct: cf.d1StoragePct,
                      status: cf.d1StorageStatus,
                    },
                  ].map((item) => {
                    const t = TRAFFIC_LIGHT_META[item.status];
                    return (
                      <div key={item.label} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="text-slate-700 font-medium">{item.label}</span>
                          <span className="tabular-nums text-slate-600">
                            {item.val}{' '}
                            <strong className={`ml-1 ${t.textClass}`}>
                              {formatPercent(item.pct)}
                            </strong>
                          </span>
                        </div>
                        <ProgressBar pct={item.pct} barClass={t.barClass} />
                      </div>
                    );
                  })}

                  <div className="pt-1 flex justify-end">
                    <Button variant="outline" size="xs" onClick={() => onNavigate('/plans?calculator=1')}>
                      前往成本与配额计算器调优
                    </Button>
                  </div>
                </>
              ) : (
                <div className="text-xs text-slate-500">暂无配额估算数据</div>
              )}
            </CardContent>
          </Card>

          {/* Provider Health / Circuit / Budget Bars */}
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-slate-500" />
                <CardTitle>探针供应商健康与日预算</CardTitle>
              </div>
              <Button variant="ghost" size="xs" onClick={() => onNavigate('/settings/providers')}>
                管理供应商
              </Button>
            </CardHeader>
            <CardContent className="space-y-3">
              {data && data.providers.length > 0 ? (
                data.providers.map((p) => {
                  const budgetPct =
                    p.dailyBudgetCredits && p.dailyBudgetCredits > 0
                      ? (p.usedTodayCredits * 100) / p.dailyBudgetCredits
                      : 0;
                  const healthTone =
                    p.healthStatus === 'healthy'
                      ? 'emerald'
                      : p.healthStatus === 'degraded'
                        ? 'amber'
                        : p.healthStatus === 'paused'
                          ? 'rose'
                          : 'neutral';
                  const healthLabel =
                    p.healthStatus === 'healthy'
                      ? '正常'
                      : p.healthStatus === 'degraded'
                        ? `降级（连续错 ${p.consecutiveApiErrors} 次）`
                        : p.healthStatus === 'paused'
                          ? `已熔断/暂停（${p.pauseReason ?? 'paused'}）`
                          : '已停用';

                  return (
                    <div
                      key={p.id}
                      className="rounded-md border border-[#E2E8F0] p-3 space-y-2 bg-slate-50/40"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="text-sm font-medium text-[#0F172A] truncate">
                            {p.name}
                          </div>
                          <div className="text-[11px] text-slate-500">
                            {PROVIDER_TYPE_LABELS[p.providerType] ?? p.providerType} · 优先级{' '}
                            {p.priority}
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <Badge tone={healthTone}>{healthLabel}</Badge>
                          {p.healthStatus === 'paused' ? (
                            <Button
                              variant="outline"
                              size="xs"
                              disabled={resumingId === p.id}
                              onClick={() => void handleResumeProvider(p.id)}
                            >
                              <RotateCcw className="h-3 w-3" />
                              恢复
                            </Button>
                          ) : null}
                        </div>
                      </div>

                      {p.dailyBudgetCredits !== null && p.dailyBudgetCredits > 0 ? (
                        <div className="space-y-1">
                          <div className="flex items-center justify-between text-[11px] text-slate-600 tabular-nums">
                            <span>今日额度消耗</span>
                            <span>
                              {p.usedTodayCredits} / {p.dailyBudgetCredits} credits (
                              {formatPercent(budgetPct, 0)})
                            </span>
                          </div>
                          <ProgressBar
                            pct={budgetPct}
                            barClass={
                              budgetPct >= 85
                                ? 'bg-rose-500'
                                : budgetPct >= 60
                                  ? 'bg-amber-500'
                                  : 'bg-[#1D4ED8]'
                            }
                          />
                        </div>
                      ) : (
                        <div className="text-[11px] text-slate-400 tabular-nums">
                          今日使用：{p.usedTodayCredits} 次（未设日预算上限）
                        </div>
                      )}
                    </div>
                  );
                })
              ) : (
                <EmptyState
                  title="尚未配置探针供应商"
                  description="前往「设置」添加 Globalping、自建探针或宝塔拨测账号以启动巡检。"
                  action={
                    <Button variant="primary" size="sm" onClick={() => onNavigate('/settings/providers')}>
                      去配置供应商
                    </Button>
                  }
                />
              )}
            </CardContent>
          </Card>
        </div>
      </div>

      <NodeDetailDrawer
        nodeId={selectedNodeId}
        onClose={() => setSelectedNodeId(null)}
        onBatchTriggered={() => void load()}
        onDataRefreshed={() => void load()}
      />
    </div>
  );
}
