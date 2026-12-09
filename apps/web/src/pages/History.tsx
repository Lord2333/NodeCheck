import type { ProbeGroup } from '@nodecheck/shared';
import {
  AlertTriangle,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  Select,
  Tabs,
} from '../components/ui/primitives';
import {
  api,
  ApiClientError,
  type BatchDetailData,
  type BatchListItem,
  type DlqMessageItem,
  type ProbeObservationItem,
} from '../lib/api';
import {
  CHECK_TYPE_LABELS,
  formatDateTime,
  formatNumber,
  formatPercent,
  getNodeStatusMeta,
  PROBE_GROUP_LABELS,
} from '../lib/utils';

export interface HistoryPageProps {
  initialBatchId?: string;
}

const PROBE_GROUP_ORDER: readonly ProbeGroup[] = ['cn_ct', 'cn_cu', 'cn_cm', 'overseas', 'other'];

function summarizeObs(obs: ProbeObservationItem[]) {
  const total = obs.length;
  const success = obs.filter((o) => o.success === true || o.success === 1).length;
  const rtts = obs
    .map((o) => o.rttAvgMs)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  const avgRtt = rtts.length > 0 ? rtts.reduce((a, b) => a + b, 0) / rtts.length : null;
  return {
    total,
    success,
    pct: total > 0 ? (success * 100) / total : null,
    avgRtt,
  };
}

export function HistoryPage({ initialBatchId = '' }: HistoryPageProps) {
  const [activeTab, setActiveTab] = useState<'batches' | 'dlq'>('batches');

  // Batches state
  const [batches, setBatches] = useState<BatchListItem[]>([]);
  const [loadingBatches, setLoadingBatches] = useState(true);
  const [statusFilter, setStatusFilter] = useState('');
  const [triggerFilter, setTriggerFilter] = useState('');
  const [selectedBatchId, setSelectedBatchId] = useState<string>(initialBatchId);
  const [batchDetail, setBatchDetail] = useState<BatchDetailData | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailViewMode, setDetailViewMode] = useState<'matrix' | 'dualstack'>('matrix');

  // DLQ state
  const [dlqItems, setDlqItems] = useState<DlqMessageItem[]>([]);
  const [dlqStatusFilter, setDlqStatusFilter] = useState('pending');
  const [loadingDlq, setLoadingDlq] = useState(false);
  const [actingDlqId, setActingDlqId] = useState<string | null>(null);

  const [notice, setNotice] = useState<{ tone: 'success' | 'danger' | 'warning'; text: string } | null>(
    null,
  );

  const loadBatches = useCallback(async () => {
    setLoadingBatches(true);
    try {
      const res = await api.batches.list({
        status: statusFilter || undefined,
        triggerType: triggerFilter || undefined,
        limit: 40,
      });
      setBatches(res.items);
      setSelectedBatchId((prev) => prev || res.items[0]?.id || '');
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '加载检测批次失败',
      });
    } finally {
      setLoadingBatches(false);
    }
  }, [statusFilter, triggerFilter]);

  const loadBatchDetail = useCallback(async (batchId: string) => {
    if (!batchId) {
      setBatchDetail(null);
      return;
    }
    setLoadingDetail(true);
    try {
      const res = await api.batches.detail(batchId);
      setBatchDetail(res);
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '加载批次明细失败',
      });
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  const loadDlq = useCallback(async () => {
    setLoadingDlq(true);
    try {
      const res = await api.dlq.list({
        status: dlqStatusFilter || undefined,
        limit: 100,
      });
      setDlqItems(res.items);
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '加载死信队列失败',
      });
    } finally {
      setLoadingDlq(false);
    }
  }, [dlqStatusFilter]);

  useEffect(() => {
    void loadBatches();
  }, [loadBatches]);

  useEffect(() => {
    if (selectedBatchId) {
      void loadBatchDetail(selectedBatchId);
    }
  }, [selectedBatchId, loadBatchDetail]);

  useEffect(() => {
    void loadDlq();
  }, [loadDlq]);

  const handleReplayDlq = async (item: DlqMessageItem) => {
    setActingDlqId(item.id);
    setNotice(null);
    try {
      const res = await api.dlq.replay(item.id);
      setNotice({
        tone: 'success',
        text: `死信消息 ${item.id} 已安全重放（结果：${res.action}）。`,
      });
      await loadDlq();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '重放死信失败',
      });
    } finally {
      setActingDlqId(null);
    }
  };

  const handleDismissDlq = async (item: DlqMessageItem) => {
    setActingDlqId(item.id);
    setNotice(null);
    try {
      await api.dlq.dismiss(item.id);
      setNotice({ tone: 'success', text: `死信消息 ${item.id} 已标记丢弃。` });
      await loadDlq();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '丢弃死信失败',
      });
    } finally {
      setActingDlqId(null);
    }
  };

  const handleNewManualRunFromDlq = async (item: DlqMessageItem) => {
    if (!item.batchId) {
      setNotice({ tone: 'warning', text: '该死信消息未关联批次 ID，无法重建手动检测。' });
      return;
    }
    setActingDlqId(item.id);
    setNotice(null);
    try {
      const detail = await api.batches.detail(item.batchId);
      if (detail.batch.planId) {
        const runRes = await api.plans.runNow(detail.batch.planId, {
          mutateHysteresis: false,
          sendNotifications: false,
        });
        setNotice({
          tone: 'success',
          text: `已按原计划发起新一轮手动检测（新批次 ID：${runRes.batchId}），未改写不可变旧批次。`,
        });
      } else if (detail.snapshot.nodes.length > 0) {
        const batchIds: string[] = [];
        for (const n of detail.snapshot.nodes.slice(0, 10)) {
          const r = await api.nodes.checkNow(n.id, {
            mutateHysteresis: false,
            sendNotifications: false,
          });
          batchIds.push(r.batchId);
        }
        setNotice({
          tone: 'success',
          text: `已为原批次中的 ${batchIds.length} 个节点新建手动诊断批次（最新：${batchIds[0]}）。`,
        });
      } else {
        setNotice({ tone: 'warning', text: '原批次快照中没有可检测节点。' });
      }
      await loadBatches();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '新建手动检测失败',
      });
    } finally {
      setActingDlqId(null);
    }
  };

  const pendingDlqCount = dlqItems.filter((i) => i.status === 'pending').length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[#0F172A]">检测历史与死信管理</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            批次时间线、线路对比矩阵、IPv4/IPv6 分栈统计与安全死信处理
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Tabs
            value={activeTab}
            onChange={setActiveTab}
            options={[
              { value: 'batches', label: '检测批次时间线', count: batches.length },
              { value: 'dlq', label: '死信队列 (DLQ)', count: pendingDlqCount },
            ]}
          />
          <Button
            variant="outline"
            size="sm"
            onClick={() => (activeTab === 'batches' ? void loadBatches() : void loadDlq())}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            刷新
          </Button>
        </div>
      </div>

      {notice ? <AlertBanner tone={notice.tone}>{notice.text}</AlertBanner> : null}

      {activeTab === 'batches' ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Left Timeline */}
          <div className="xl:col-span-4 space-y-3">
            <Card>
              <CardContent className="p-3 grid grid-cols-2 gap-2">
                <Select
                  aria-label="按批次状态筛选"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                >
                  <option value="">全部状态</option>
                  <option value="queued">queued</option>
                  <option value="running">running</option>
                  <option value="completed">completed</option>
                  <option value="partial_completed">partial_completed</option>
                  <option value="paused_budget">paused_budget</option>
                  <option value="failed">failed</option>
                </Select>
                <Select
                  aria-label="按触发来源筛选"
                  value={triggerFilter}
                  onChange={(e) => setTriggerFilter(e.target.value)}
                >
                  <option value="">全部来源</option>
                  <option value="schedule">定时计划</option>
                  <option value="manual_plan">手动计划</option>
                  <option value="manual_node">单节点诊断</option>
                </Select>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="py-2.5">
                <CardTitle>批次时间线</CardTitle>
              </CardHeader>
              <CardContent className="p-0 max-h-[680px] overflow-y-auto">
                {loadingBatches && batches.length === 0 ? (
                  <div className="p-8 text-center text-xs text-slate-500">正在加载批次...</div>
                ) : batches.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500">暂无检测批次</div>
                ) : (
                  <div className="divide-y divide-slate-100">
                    {batches.map((b) => {
                      const active = b.id === selectedBatchId;
                      return (
                        <button
                          key={b.id}
                          type="button"
                          onClick={() => setSelectedBatchId(b.id)}
                          className={`w-full text-left px-4 py-3 transition-colors cursor-pointer ${
                            active
                              ? 'bg-blue-50/70 border-l-[3px] border-l-[#1D4ED8]'
                              : 'hover:bg-slate-50'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-[#0F172A] truncate">
                              {b.planName ?? '单节点诊断'}
                            </span>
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
                          </div>
                          <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500 tabular-nums">
                            <span>
                              {b.nodeCount} 节点 · 任务 {b.completedTasks}/{b.totalTasks}
                            </span>
                            <span>{formatDateTime(b.startedAt)}</span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Right Batch Detail: Matrix + IPv4/IPv6 Split */}
          <div className="xl:col-span-8 space-y-4">
            {loadingDetail && !batchDetail ? (
              <Card>
                <CardContent className="p-10 text-center text-xs text-slate-500">
                  正在加载批次观测矩阵...
                </CardContent>
              </Card>
            ) : !batchDetail ? (
              <EmptyState
                title="选择左侧检测批次查看详情"
                description="点击任意历史批次即可查看线路对比矩阵、IPv4/IPv6 分栈结果与节点判定摘要。"
              />
            ) : (
              <>
                <Card>
                  <CardHeader className="flex-wrap">
                    <div>
                      <CardTitle>
                        {batchDetail.batch.planName ?? '单节点诊断批次'} ·{' '}
                        <span className="font-mono-code text-xs text-slate-500">
                          {batchDetail.batch.id}
                        </span>
                      </CardTitle>
                      <p className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                        开始：{formatDateTime(batchDetail.batch.startedAt)} · 结束：
                        {formatDateTime(batchDetail.batch.finishedAt)} · 规则版本：
                        {batchDetail.batch.ruleVersion}
                      </p>
                    </div>
                    <Tabs
                      value={detailViewMode}
                      onChange={setDetailViewMode}
                      options={[
                        { value: 'matrix', label: '线路对比矩阵' },
                        { value: 'dualstack', label: 'IPv4 / IPv6 分栈统计' },
                      ]}
                    />
                  </CardHeader>

                  <CardContent className="space-y-4">
                    {/* Node verdict summaries */}
                    {batchDetail.nodeSummaries.length > 0 ? (
                      <div className="rounded-md border border-[#E2E8F0] overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                            <tr>
                              <th className="px-3 py-2 font-medium">节点</th>
                              <th className="px-3 py-2 font-medium">状态</th>
                              <th className="px-3 py-2 font-medium">国内 TCP</th>
                              <th className="px-3 py-2 font-medium">海外 TCP</th>
                              <th className="px-3 py-2 font-medium">平均 RTT</th>
                              <th className="px-3 py-2 font-medium">判定说明</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100">
                            {batchDetail.nodeSummaries.map((s) => {
                              const m = getNodeStatusMeta(s.status);
                              return (
                                <tr key={s.id}>
                                  <td className="px-3 py-2">
                                    <div className="font-medium text-[#0F172A]">
                                      {s.nodeName ?? s.nodeId}
                                    </div>
                                    <div className="font-mono-code text-[11px] text-slate-400">
                                      {s.endpointKey ?? '—'}
                                    </div>
                                  </td>
                                  <td className="px-3 py-2">
                                    <span
                                      className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${m.badgeClass}`}
                                    >
                                      {m.label}
                                    </span>
                                  </td>
                                  <td className="px-3 py-2 tabular-nums">
                                    {formatPercent(s.cnTcpSuccessRate)}
                                  </td>
                                  <td className="px-3 py-2 tabular-nums">
                                    {formatPercent(s.overseasTcpSuccessRate)}
                                  </td>
                                  <td className="px-3 py-2 tabular-nums">
                                    {s.avgRttMs !== null ? `${formatNumber(s.avgRttMs, 1)} ms` : '—'}
                                  </td>
                                  <td className="px-3 py-2 text-slate-600 max-w-[260px]">
                                    {s.explanationText ?? '—'}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    ) : null}

                    {/* Per-Target Matrix or IPv4/IPv6 Split View */}
                    {Object.keys(batchDetail.observationsByTarget).length > 0 ? (
                      detailViewMode === 'matrix' ? (
                        <div className="space-y-2">
                          <h4 className="text-xs font-semibold text-[#0F172A]">
                            按目标端点的区域线路对比矩阵
                          </h4>
                          <div className="rounded-md border border-[#E2E8F0] overflow-x-auto">
                            <table className="w-full text-left text-xs">
                              <thead className="bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                                <tr>
                                  <th className="px-3 py-2 font-medium">目标端点</th>
                                  {PROBE_GROUP_ORDER.map((g) => (
                                    <th key={g} className="px-3 py-2 font-medium">
                                      {PROBE_GROUP_LABELS[g]}
                                    </th>
                                  ))}
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-slate-100 tabular-nums">
                                {Object.entries(batchDetail.observationsByTarget).map(
                                  ([targetKey, grouped]) => (
                                    <tr key={targetKey}>
                                      <td className="px-3 py-2 font-mono-code text-[#0F172A]">
                                        {targetKey}
                                      </td>
                                      {PROBE_GROUP_ORDER.map((g) => {
                                        const stats = summarizeObs(grouped.byProbeGroup[g] ?? []);
                                        if (stats.total === 0) {
                                          return (
                                            <td key={g} className="px-3 py-2 text-slate-300">
                                              —
                                            </td>
                                          );
                                        }
                                        const tone =
                                          stats.pct !== null && stats.pct >= 80
                                            ? 'text-emerald-700'
                                            : stats.pct !== null && stats.pct >= 50
                                              ? 'text-amber-700'
                                              : 'text-rose-700';
                                        return (
                                          <td key={g} className="px-3 py-2">
                                            <div className={`font-semibold ${tone}`}>
                                              {stats.success}/{stats.total} (
                                              {formatPercent(stats.pct, 0)})
                                            </div>
                                            {stats.avgRtt !== null ? (
                                              <div className="text-[11px] text-slate-400">
                                                {formatNumber(stats.avgRtt, 0)} ms
                                              </div>
                                            ) : null}
                                          </td>
                                        );
                                      })}
                                    </tr>
                                  ),
                                )}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      ) : (
                        <div className="space-y-2">
                          <h4 className="text-xs font-semibold text-[#0F172A]">
                            IPv4 / IPv6 分栈独立统计（严格不混算平均）
                          </h4>
                          <div className="rounded-md border border-[#E2E8F0] overflow-x-auto">
                            <table className="w-full text-left text-xs">
                              <thead className="bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                                <tr>
                                  <th className="px-3 py-2 font-medium">目标端点</th>
                                  <th className="px-3 py-2 font-medium">IPv4 统计</th>
                                  <th className="px-3 py-2 font-medium">IPv6 统计</th>
                                  <th className="px-3 py-2 font-medium">未标明协议栈</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-slate-100 tabular-nums">
                                {Object.entries(batchDetail.observationsByTarget).map(
                                  ([targetKey, grouped]) => {
                                    const v4 = summarizeObs(grouped.ipv4);
                                    const v6 = summarizeObs(grouped.ipv6);
                                    const unk = summarizeObs(grouped.unknown);
                                    const renderSide = (s: ReturnType<typeof summarizeObs>) =>
                                      s.total === 0 ? (
                                        <span className="text-slate-300">无样本</span>
                                      ) : (
                                        <div>
                                          <span
                                            className={
                                              s.pct !== null && s.pct >= 80
                                                ? 'font-semibold text-emerald-700'
                                                : 'font-semibold text-rose-700'
                                            }
                                          >
                                            {s.success}/{s.total} ({formatPercent(s.pct, 0)})
                                          </span>
                                          {s.avgRtt !== null ? (
                                            <span className="text-slate-400 ml-1.5">
                                              {formatNumber(s.avgRtt, 1)} ms
                                            </span>
                                          ) : null}
                                        </div>
                                      );
                                    return (
                                      <tr key={targetKey}>
                                        <td className="px-3 py-2 font-mono-code text-[#0F172A]">
                                          {targetKey}
                                        </td>
                                        <td className="px-3 py-2">{renderSide(v4)}</td>
                                        <td className="px-3 py-2">{renderSide(v6)}</td>
                                        <td className="px-3 py-2">{renderSide(unk)}</td>
                                      </tr>
                                    );
                                  },
                                )}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )
                    ) : (
                      <div className="rounded-md border border-dashed border-[#CBD5E1] py-6 text-center text-xs text-slate-500">
                        该批次暂无探针观测记录（可能仍在执行或无可用探针）。
                      </div>
                    )}

                    {/* Task execution list */}
                    {batchDetail.tasks.length > 0 ? (
                      <div className="space-y-1.5">
                        <h4 className="text-xs font-semibold text-[#0F172A]">
                          任务调度明细（{batchDetail.tasks.length} 项）
                        </h4>
                        <div className="max-h-48 overflow-y-auto rounded-md border border-[#E2E8F0]">
                          <table className="w-full text-left text-xs">
                            <thead className="sticky top-0 bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                              <tr>
                                <th className="px-2.5 py-1.5 font-medium">目标</th>
                                <th className="px-2.5 py-1.5 font-medium">阶段 / 类型</th>
                                <th className="px-2.5 py-1.5 font-medium">状态</th>
                                <th className="px-2.5 py-1.5 font-medium">轮询 / 点数</th>
                                <th className="px-2.5 py-1.5 font-medium">错误</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100 tabular-nums">
                              {batchDetail.tasks.map((t) => (
                                <tr key={t.id}>
                                  <td className="px-2.5 py-1.5 font-mono-code text-[11px]">
                                    {t.targetKey}
                                  </td>
                                  <td className="px-2.5 py-1.5">
                                    {t.phase} · {CHECK_TYPE_LABELS[t.checkType] ?? t.checkType}
                                  </td>
                                  <td className="px-2.5 py-1.5">
                                    <Badge
                                      tone={
                                        t.stage === 'completed'
                                          ? 'emerald'
                                          : t.stage === 'timeout' || t.stage === 'provider_error'
                                            ? 'rose'
                                            : t.stage === 'submit_uncertain'
                                              ? 'amber'
                                              : 'cobalt'
                                      }
                                    >
                                      {t.stage}
                                    </Badge>
                                  </td>
                                  <td className="px-2.5 py-1.5 text-slate-600">
                                    {t.pollCount} 次 / {t.costUnits} credits
                                  </td>
                                  <td className="px-2.5 py-1.5 text-rose-600 max-w-[180px] truncate">
                                    {t.errorMessage ?? t.errorCode ?? '—'}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    ) : null}
                  </CardContent>
                </Card>
              </>
            )}
          </div>
        </div>
      ) : (
        /* DLQ Panel */
        <div className="space-y-3">
          <div className="flex items-start gap-2.5 rounded-md border border-amber-200 bg-amber-50/80 px-3.5 py-2.5 text-xs text-amber-900">
            <ShieldAlert className="h-4 w-4 text-amber-600 shrink-0 mt-0.5" />
            <div>
              <strong>安全死信规则：</strong>
              仅允许重放 <code className="font-mono-code">queue_notify</code> 或未结束批次的{' '}
              <code className="font-mono-code">queue_finalize_batch</code>。针对已落入死信的{' '}
              <code className="font-mono-code">queue_submit_chunk</code> /{' '}
              <code className="font-mono-code">queue_poll_chunk</code>
              ，系统禁止原地重放以防重复扣费及污染历史批次，请使用「以相同节点新建一轮手动检测」或直接丢弃。
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Select
              aria-label="筛选死信状态"
              value={dlqStatusFilter}
              onChange={(e) => setDlqStatusFilter(e.target.value)}
              className="w-44"
            >
              <option value="pending">待处理（pending）</option>
              <option value="replayed">已重放（replayed）</option>
              <option value="dismissed">已丢弃（dismissed）</option>
              <option value="">全部状态</option>
            </Select>
          </div>

          <Card>
            <CardContent className="p-0">
              {loadingDlq && dlqItems.length === 0 ? (
                <div className="p-10 text-center text-xs text-slate-500">正在加载死信消息...</div>
              ) : dlqItems.length === 0 ? (
                <div className="p-6">
                  <EmptyState
                    title="当前筛选条件下无死信消息"
                    description="队列消费失败超过最大重试次数后会自动沉淀到此处。"
                  />
                </div>
              ) : (
                <div className="divide-y divide-slate-100">
                  {dlqItems.map((item) => {
                    const isChunkType =
                      item.messageType === 'queue_submit_chunk' ||
                      item.messageType === 'queue_poll_chunk';
                    return (
                      <div key={item.id} className="p-4 space-y-2.5">
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <Badge tone="cobalt" className="font-mono-code">
                                {item.messageType}
                              </Badge>
                              <Badge
                                tone={
                                  item.status === 'pending'
                                    ? 'amber'
                                    : item.status === 'replayed'
                                      ? 'emerald'
                                      : 'neutral'
                                }
                              >
                                {item.status}
                              </Badge>
                              {isChunkType ? (
                                <Badge tone="rose">
                                  <AlertTriangle className="h-3 w-3" />
                                  不可原地重放（防重复扣费）
                                </Badge>
                              ) : null}
                            </div>
                            <div className="text-xs text-[#0F172A] font-medium">
                              {item.errorSummary}
                            </div>
                            <div className="text-[11px] text-slate-500 tabular-nums">
                              消息 ID：<span className="font-mono-code">{item.id}</span> · 批次：
                              <span className="font-mono-code">{item.batchId ?? '—'}</span> · 接收：
                              {formatDateTime(item.receivedAt)}
                            </div>
                          </div>

                          {item.status === 'pending' ? (
                            <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                              {item.canReplay ? (
                                <Button
                                  variant="primary"
                                  size="xs"
                                  disabled={actingDlqId === item.id}
                                  onClick={() => void handleReplayDlq(item)}
                                >
                                  <RotateCcw className="h-3.5 w-3.5" />
                                  重放
                                </Button>
                              ) : (
                                <Button
                                  variant="primary"
                                  size="xs"
                                  disabled={actingDlqId === item.id || !item.batchId}
                                  onClick={() => void handleNewManualRunFromDlq(item)}
                                >
                                  <Play className="h-3.5 w-3.5" />
                                  以相同节点新建一轮手动检测
                                </Button>
                              )}
                              <Button
                                variant="outline"
                                size="xs"
                                disabled={actingDlqId === item.id}
                                onClick={() => void handleDismissDlq(item)}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                                丢弃
                              </Button>
                            </div>
                          ) : null}
                        </div>

                        {item.payload ? (
                          <pre className="rounded-md bg-slate-50 border border-[#E2E8F0] p-2.5 text-[11px] font-mono-code text-slate-600 overflow-x-auto">
                            {JSON.stringify(item.payload, null, 2)}
                          </pre>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
