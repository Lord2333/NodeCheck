import type { CheckStrategy, CheckType, ProbeGroup } from '@nodecheck/shared';
import { Activity, AlertTriangle, CheckCircle2, Play, RefreshCw, ShieldAlert } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  api,
  ApiClientError,
  type NodeDetailData,
  type NodeHistoryData,
  type PlanItem,
} from '../lib/api';
import {
  CHECK_TYPE_LABELS,
  formatDateTime,
  formatNumber,
  formatPercent,
  getNodeStatusMeta,
  GFW_BLOCK_SCOPE_META,
  IP_PROTOCOL_META,
  IP_PROTOCOL_SOURCE_LABELS,
  PROBE_GROUP_LABELS,
} from '../lib/utils';
import {
  AlertBanner,
  Badge,
  Button,
  Drawer,
  Modal,
  Select,
  Switch,
} from './ui/primitives';

export interface NodeDetailDrawerProps {
  nodeId: string | null;
  onClose: () => void;
  plans?: PlanItem[];
  onBatchTriggered?: (batchId: string) => void;
  onDataRefreshed?: () => void;
}

const PROBE_GROUPS: readonly ProbeGroup[] = ['cn_ct', 'cn_cu', 'cn_cm', 'overseas', 'other'];
const ALL_CHECK_TYPES: readonly CheckType[] = ['tcping', 'icmp_ping', 'dns', 'tls_sni'];
const TERMINAL_BATCH_STATUSES = new Set([
  'completed',
  'partial_completed',
  'failed',
  'paused_budget',
  'cancelled',
]);
const MANUAL_BATCH_POLL_INTERVAL_MS = 2500;
const MANUAL_BATCH_MAX_POLLS = 60;

function parseAuxPortLabel(targetKey: string): string | null {
  if (!targetKey.startsWith('aux:')) return null;
  const match = /\|p:(\d+)/.exec(targetKey);
  return match ? `辅助端口 :${match[1]}` : '辅助端口';
}

export function NodeDetailDrawer({
  nodeId,
  onClose,
  plans = [],
  onBatchTriggered,
  onDataRefreshed,
}: NodeDetailDrawerProps) {
  const [detail, setDetail] = useState<NodeDetailData | null>(null);
  const [history, setHistory] = useState<NodeHistoryData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [refreshingDns, setRefreshingDns] = useState(false);

  // Diagnostic check-now modal state (defaults: mutateHysteresis=false, sendNotifications=false)
  const [checkModalOpen, setCheckModalOpen] = useState(false);
  const [diagPlanId, setDiagPlanId] = useState<string>('');
  const [diagCheckTypes, setDiagCheckTypes] = useState<CheckType[]>(['tcping', 'icmp_ping', 'dns']);
  const [diagStrategy, setDiagStrategy] = useState<CheckStrategy>('full');
  const [mutateHysteresis, setMutateHysteresis] = useState(false);
  const [sendNotifications, setSendNotifications] = useState(false);
  const [triggering, setTriggering] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [triggerNotice, setTriggerNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(
    null,
  );
  const [pollingBatchId, setPollingBatchId] = useState<string | null>(null);

  const requestSeqRef = useRef(0);
  const onDataRefreshedRef = useRef(onDataRefreshed);
  onDataRefreshedRef.current = onDataRefreshed;

  const loadData = useCallback(async (id: string) => {
    const seq = ++requestSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const [nodeRes, histRes] = await Promise.all([
        api.nodes.detail(id),
        api.nodes.history(id, { days: 30, limit: 30 }),
      ]);
      if (requestSeqRef.current !== seq) return;
      setDetail(nodeRes);
      setHistory(histRes);
    } catch (err) {
      if (requestSeqRef.current !== seq) return;
      setError(err instanceof ApiClientError ? err.message : '加载节点详情失败');
    } finally {
      if (requestSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    setTriggerNotice(null);
    setDiagError(null);
    setCheckModalOpen(false);
    setDiagPlanId('');
    setMutateHysteresis(false);
    setSendNotifications(false);
    setPollingBatchId(null);
    setError(null);

    if (nodeId) {
      setDetail(null);
      setHistory(null);
      void loadData(nodeId);
    } else {
      requestSeqRef.current += 1;
      setDetail(null);
      setHistory(null);
      setLoading(false);
    }

    return () => {
      requestSeqRef.current += 1;
    };
  }, [nodeId, loadData]);

  useEffect(() => {
    if (!pollingBatchId || !nodeId) return;
    let cancelled = false;
    let polls = 0;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const pollOnce = async () => {
      if (cancelled) return;
      polls += 1;
      try {
        const res = await api.batches.detail(pollingBatchId);
        if (cancelled) return;
        const status = res?.batch?.status;
        if (!status) {
          setPollingBatchId(null);
          return;
        }
        if (TERMINAL_BATCH_STATUSES.has(status)) {
          setPollingBatchId(null);
          await loadData(nodeId);
          if (cancelled) return;
          onDataRefreshedRef.current?.();
          const isFailure = status === 'failed' || status === 'paused_budget' || status === 'cancelled';
          setTriggerNotice({
            tone: isFailure ? 'danger' : 'success',
            text: isFailure
              ? `单节点诊断结束（批次 ID: ${pollingBatchId}，状态：${status}），已刷新节点状态与证据。`
              : `单节点诊断已完成（批次 ID: ${pollingBatchId}），已自动刷新节点状态与证据。`,
          });
          return;
        }
      } catch {
        // Transient network error: keep retrying until max polls
      }
      if (!cancelled && polls < MANUAL_BATCH_MAX_POLLS) {
        timer = setTimeout(() => {
          void pollOnce();
        }, MANUAL_BATCH_POLL_INTERVAL_MS);
      } else if (!cancelled) {
        setPollingBatchId(null);
      }
    };

    timer = setTimeout(() => {
      void pollOnce();
    }, MANUAL_BATCH_POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [pollingBatchId, nodeId, loadData]);

  const planOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of plans) {
      map.set(p.id, p.name);
    }
    if (detail) {
      for (const ps of detail.planStates ?? []) {
        if (!map.has(ps.planId)) {
          map.set(ps.planId, ps.planName ?? ps.planId);
        }
      }
      const sourcePlanId = detail.currentState?.sourcePlanId;
      if (sourcePlanId && !map.has(sourcePlanId)) {
        map.set(sourcePlanId, sourcePlanId);
      }
    }
    return [...map.entries()].map(([id, name]) => ({ id, name }));
  }, [plans, detail]);

  const toggleCheckType = (type: CheckType) => {
    setDiagCheckTypes((prev) => {
      if (prev.includes(type)) {
        return prev.length > 1 ? prev.filter((t) => t !== type) : prev;
      }
      return [...prev, type];
    });
  };

  const handleRefreshEvidence = async () => {
    if (!detail) return;
    await loadData(detail.id);
    onDataRefreshedRef.current?.();
  };

  const handleRefreshDns = async () => {
    if (!nodeId) return;
    setRefreshingDns(true);
    setTriggerNotice(null);
    try {
      const res = await api.nodes.refreshDns(nodeId);
      setTriggerNotice({
        tone: res.dohOk ? 'success' : 'danger',
        text: res.dohOk
          ? `DNS 已刷新：识别协议 ${IP_PROTOCOL_META[res.detectedIpProtocol].label}（IPv4 ${res.dnsResolvedIpv4.length} 条 / IPv6 ${res.dnsResolvedIpv6.length} 条）。`
          : `DNS 刷新失败：${res.dohError ?? 'DoH 查询异常'}`,
      });
      await loadData(nodeId);
      onDataRefreshedRef.current?.();
    } catch (err) {
      setTriggerNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '刷新 DNS 失败',
      });
    } finally {
      setRefreshingDns(false);
    }
  };

  const handleRunDiagnostic = async () => {
    if (!nodeId) return;
    setTriggering(true);
    setDiagError(null);
    setTriggerNotice(null);
    try {
      const res = await api.nodes.checkNow(nodeId, {
        planId: diagPlanId || null,
        enabledCheckTypes: diagCheckTypes,
        checkStrategy: diagStrategy,
        mutateHysteresis,
        sendNotifications,
      });
      setCheckModalOpen(false);
      const hysteresisDesc = mutateHysteresis ? '写回迟滞状态' : '不改写迟滞状态';
      const notifyDesc = sendNotifications ? '触发告警通知' : '不发告警';
      setTriggerNotice({
        tone: 'success',
        text: `已提交单节点诊断任务（批次 ID: ${res.batchId}），本次配置：${hysteresisDesc}，${notifyDesc}；完成后将自动刷新状态。`,
      });
      setPollingBatchId(res.batchId);
      onBatchTriggered?.(res.batchId);
    } catch (err) {
      setDiagError(err instanceof ApiClientError ? err.message : '触发单节点检测失败');
    } finally {
      setTriggering(false);
    }
  };

  const rawEvidence = detail?.currentState?.evidenceSummary;
  const evidence =
    rawEvidence && typeof rawEvidence === 'object' && !Array.isArray(rawEvidence)
      ? rawEvidence
      : null;
  const evidenceGroups =
    evidence?.groups && typeof evidence.groups === 'object' ? evidence.groups : {};
  const discardedControlGroups = Array.isArray(evidence?.discardedControlGroups)
    ? evidence.discardedControlGroups
    : [];
  const evidenceDiagnostics = evidence?.diagnostics;
  const evidenceDualStack = evidence?.dualStack;
  const diagnosticWarnings = Array.isArray(evidence?.diagnosticWarnings)
    ? evidence.diagnosticWarnings
    : [];
  const planStates = Array.isArray(detail?.planStates) ? detail.planStates : [];
  const latestObservations = Array.isArray(detail?.latestObservations)
    ? detail.latestObservations
    : [];
  const historySummaries = Array.isArray(history?.summaries) ? history.summaries : [];

  const statusMeta = detail?.currentState
    ? getNodeStatusMeta(detail.currentState.status)
    : detail?.probeCapability === 'udp_unsupported'
      ? getNodeStatusMeta('unsupported_protocol')
      : null;

  const gfwScopeMeta =
    detail?.currentState?.gfwBlockScope && detail.currentState.gfwBlockScope !== 'none'
      ? GFW_BLOCK_SCOPE_META[detail.currentState.gfwBlockScope]
      : null;
  const primaryGfwScopeMeta =
    detail?.currentState?.status === 'gfw_blocked' ? gfwScopeMeta : null;

  const ipProtocolMeta = IP_PROTOCOL_META[detail?.detectedIpProtocol ?? 'unknown'] ?? IP_PROTOCOL_META.unknown;
  const ipProtocolSourceLabel =
    IP_PROTOCOL_SOURCE_LABELS[detail?.ipProtocolSource ?? 'unknown'] ?? '待识别';
  const resolvedV4 = Array.isArray(detail?.dnsResolvedIpv4) ? detail.dnsResolvedIpv4 : [];
  const resolvedV6 = Array.isArray(detail?.dnsResolvedIpv6) ? detail.dnsResolvedIpv6 : [];
  const auxPorts = Array.isArray(detail?.auxDiagnosticPorts) ? detail.auxDiagnosticPorts : [];

  return (
    <>
      <Drawer
        open={Boolean(nodeId)}
        onClose={onClose}
        title={detail ? detail.name : '节点诊断详情'}
        subtitle={
          detail
            ? `${detail.endpointKey}${detail.sni ? ` · SNI: ${detail.sni}` : ''}${detail.protocolHint ? ` · ${detail.protocolHint}` : ''}`
            : '正在加载证据链与历史趋势...'
        }
        widthClass="max-w-3xl"
        footer={
          detail ? (
            <div className="flex w-full items-center justify-between gap-2">
              <Button variant="outline" size="sm" onClick={() => void handleRefreshEvidence()} disabled={loading}>
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
                刷新证据
              </Button>
              <div className="flex items-center gap-2">
                <Button variant="outline" size="sm" onClick={onClose}>
                  关闭
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  disabled={detail.probeCapability === 'udp_unsupported'}
                  onClick={() => {
                    setDiagPlanId(
                      detail.currentState?.sourcePlanId ?? planStates[0]?.planId ?? '',
                    );
                    setMutateHysteresis(false);
                    setSendNotifications(false);
                    setDiagError(null);
                    setCheckModalOpen(true);
                  }}
                >
                  <Play className="h-3.5 w-3.5" />
                  立即诊断检测
                </Button>
              </div>
            </div>
          ) : undefined
        }
      >
        {loading && !detail ? (
          <div className="py-12 text-center text-sm text-slate-500">正在加载节点完整证据链...</div>
        ) : error ? (
          <AlertBanner tone="danger" title="加载失败">
            {error}
          </AlertBanner>
        ) : detail ? (
          <div className="space-y-5">
            {triggerNotice ? (
              <AlertBanner tone={triggerNotice.tone}>{triggerNotice.text}</AlertBanner>
            ) : null}

            {detail.currentState?.remediationHint ? (
              <AlertBanner tone="warning" title={gfwScopeMeta ? `诊断修复建议（${gfwScopeMeta.label}）` : '诊断修复建议'}>
                {detail.currentState.remediationHint}
              </AlertBanner>
            ) : null}

            {/* Verdict Summary Strip */}
            <div className="rounded-lg border border-[#E2E8F0] bg-slate-50/70 p-4 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  {statusMeta ? (
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold ${primaryGfwScopeMeta ? primaryGfwScopeMeta.badgeClass : statusMeta.badgeClass}`}
                    >
                      <span
                        className={`h-2 w-2 rounded-full ${primaryGfwScopeMeta ? primaryGfwScopeMeta.dotClass : statusMeta.dotClass}`}
                      />
                      {primaryGfwScopeMeta ? primaryGfwScopeMeta.label : statusMeta.label}
                    </span>
                  ) : (
                    <Badge tone="neutral">尚未检测</Badge>
                  )}
                  {!primaryGfwScopeMeta && gfwScopeMeta ? (
                    <Badge tone="amber">{gfwScopeMeta.shortLabel}</Badge>
                  ) : null}
                  <Badge tone="neutral">
                    规则版本：{detail.currentState?.ruleVersion ?? evidence?.ruleVersion ?? '—'}
                  </Badge>
                  {detail.probeCapability === 'udp_unsupported' ? (
                    <Badge tone="violet">UDP 暂不支持 TCP 探活</Badge>
                  ) : null}
                </div>
                <span className="text-xs text-slate-500 tabular-nums">
                  最近检测：{formatDateTime(detail.currentState?.lastCheckedAt)}
                </span>
              </div>

              <p className="text-sm text-[#0F172A] leading-6">
                {detail.currentState?.explanationText ??
                  (detail.probeCapability === 'udp_unsupported'
                    ? '该节点为 UDP 协议（如 Hysteria2 / TUIC / WireGuard），当前探针体系仅支持 TCP/ICMP/DNS/TLS，状态固定为暂不支持。'
                    : '该节点尚未执行过巡检，可点击右下角「立即诊断检测」发起一次测试。')}
              </p>

              {/* Compact IP Protocol & DoH DNS Cache Strip */}
              <div className="rounded-md border border-[#E2E8F0] bg-white px-3 py-2 text-xs space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-slate-500">IP 协议：</span>
                    <Badge tone={ipProtocolMeta.tone}>{ipProtocolMeta.label}</Badge>
                    <span className="text-[11px] text-slate-500">来源：{ipProtocolSourceLabel}</span>
                    {detail.ipVersionOverride && detail.ipVersionOverride !== 'auto' ? (
                      <Badge tone="amber">覆盖：{detail.ipVersionOverride}</Badge>
                    ) : null}
                    {auxPorts.length > 0 ? (
                      <span className="text-[11px] text-slate-500 tabular-nums">
                        · 辅助端口：{auxPorts.join(', ')}
                      </span>
                    ) : null}
                  </div>
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={refreshingDns}
                    onClick={() => void handleRefreshDns()}
                  >
                    <RefreshCw className={`h-3 w-3 ${refreshingDns ? 'animate-spin' : ''}`} />
                    {refreshingDns ? '刷新中...' : '刷新 DNS'}
                  </Button>
                </div>
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-600 font-mono-code">
                  <span>A：{resolvedV4.length > 0 ? resolvedV4.join(', ') : '—'}</span>
                  <span>AAAA：{resolvedV6.length > 0 ? resolvedV6.join(', ') : '—'}</span>
                  {detail.dnsCheckedAt ? (
                    <span className="font-sans text-slate-400 tabular-nums">
                      DNS 检查：{formatDateTime(detail.dnsCheckedAt)}
                    </span>
                  ) : null}
                </div>
                {detail.dnsConflictWarning ? (
                  <div className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded px-2 py-1">
                    {detail.dnsConflictWarning}
                  </div>
                ) : null}
              </div>

              {evidence ? (
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
                  <div className="rounded border border-[#E2E8F0] bg-white px-2.5 py-1.5">
                    <div className="text-[11px] text-slate-500">国内 TCP 成功率</div>
                    <div className="text-sm font-semibold tabular-nums text-[#0F172A]">
                      {formatPercent(evidence.cnTcpSuccessRatePct)}
                    </div>
                  </div>
                  <div className="rounded border border-[#E2E8F0] bg-white px-2.5 py-1.5">
                    <div className="text-[11px] text-slate-500">海外 TCP 成功率</div>
                    <div className="text-sm font-semibold tabular-nums text-[#0F172A]">
                      {formatPercent(evidence.overseasTcpSuccessRatePct)}
                    </div>
                  </div>
                  <div className="rounded border border-[#E2E8F0] bg-white px-2.5 py-1.5">
                    <div className="text-[11px] text-slate-500">平均 RTT</div>
                    <div className="text-sm font-semibold tabular-nums text-[#0F172A]">
                      {evidence.avgRttMs != null ? `${formatNumber(evidence.avgRttMs, 1)} ms` : '—'}
                    </div>
                  </div>
                  <div className="rounded border border-[#E2E8F0] bg-white px-2.5 py-1.5">
                    <div className="text-[11px] text-slate-500">有效 TCP 样本</div>
                    <div className="text-sm font-semibold tabular-nums text-[#0F172A]">
                      {evidence.successTcpCount ?? 0} / {evidence.validTcpCount ?? 0}
                    </div>
                  </div>
                </div>
              ) : null}
            </div>

            {/* CN 3-ISP vs Overseas Matrix & Control Target Health */}
            {evidence ? (
              <div className="space-y-2.5">
                <h4 className="text-xs font-semibold text-[#0F172A] flex items-center gap-1.5">
                  <Activity className="h-3.5 w-3.5 text-[#1D4ED8]" />
                  国内三网 vs 海外 TCP 矩阵与对照组状态
                </h4>
                <div className="rounded-md border border-[#E2E8F0] overflow-hidden">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                      <tr>
                        <th className="px-3 py-2 font-medium">区域 / 运营商</th>
                        <th className="px-3 py-2 font-medium">成功 / 总数</th>
                        <th className="px-3 py-2 font-medium">TCP 成功率</th>
                        <th className="px-3 py-2 font-medium">线路结论</th>
                        <th className="px-3 py-2 font-medium">对照组健康</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {PROBE_GROUPS.map((group) => {
                        const g = evidenceGroups[group];
                        if (!g) return null;
                        return (
                          <tr key={group}>
                            <td className="px-3 py-2 font-medium text-[#0F172A]">
                              {PROBE_GROUP_LABELS[group]}
                            </td>
                            <td className="px-3 py-2 tabular-nums text-slate-700">
                              {g.success ?? 0} / {g.total ?? 0}
                            </td>
                            <td className="px-3 py-2 tabular-nums font-medium">
                              {formatPercent(g.successRatePct)}
                            </td>
                            <td className="px-3 py-2">
                              <Badge tone={g.state === 'group_ok' ? 'emerald' : 'rose'}>
                                {g.state === 'group_ok' ? '可达' : '异常'}
                              </Badge>
                            </td>
                            <td className="px-3 py-2">
                              {g.controlConfirmedHealthy === true ? (
                                <span className="inline-flex items-center gap-1 text-emerald-700">
                                  <CheckCircle2 className="h-3.5 w-3.5" />
                                  对照健康
                                </span>
                              ) : g.controlConfirmedHealthy === false ? (
                                <span className="inline-flex items-center gap-1 text-amber-700">
                                  <AlertTriangle className="h-3.5 w-3.5" />
                                  对照异常
                                </span>
                              ) : (
                                <span className="text-slate-400">未触发 / 无需对照</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {discardedControlGroups.length > 0 ? (
                  <AlertBanner tone="warning" title="对照异常样本已自动剔除">
                    检测到以下探针分区对照组失败，已剔除对应观测以避免误判：
                    {discardedControlGroups
                      .map(
                        (d) =>
                          `${PROBE_GROUP_LABELS[d.probeGroup] ?? d.probeGroup}（剔除 ${d.discardedObservations ?? 0} 条）`,
                      )
                      .join('、')}
                  </AlertBanner>
                ) : null}

                {/* Dual-Stack IPv4/IPv6 & Non-TCP Diagnostics */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="rounded-md border border-[#E2E8F0] p-3 space-y-1.5">
                    <div className="text-xs font-semibold text-[#0F172A]">
                      ICMP / DNS / TLS-SNI 辅助诊断
                    </div>
                    <div className="space-y-1 text-xs text-slate-600 tabular-nums">
                      <div className="flex justify-between">
                        <span>ICMP Ping（仅参考，不判死）</span>
                        <span>
                          {evidenceDiagnostics?.icmpPing?.success ?? 0} /{' '}
                          {evidenceDiagnostics?.icmpPing?.total ?? 0}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span>DNS 解析</span>
                        <span>
                          {evidenceDiagnostics?.dns?.success ?? 0} /{' '}
                          {evidenceDiagnostics?.dns?.total ?? 0}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span>TLS SNI 握手</span>
                        <span>
                          {evidenceDiagnostics?.tlsSni?.success ?? 0} /{' '}
                          {evidenceDiagnostics?.tlsSni?.total ?? 0}
                        </span>
                      </div>
                    </div>
                    {evidence.hasUnknownConnectedIp ? (
                      <p className="text-[11px] text-amber-700 pt-1">
                        有 {evidence.unknownConnectedIpCount ?? 0} 条观测未返回实连 IP（多 A 记录可能与 DNS 解析 IP 不同）。
                      </p>
                    ) : null}
                  </div>

                  <div className="rounded-md border border-[#E2E8F0] p-3 space-y-1.5">
                    <div className="text-xs font-semibold text-[#0F172A]">IPv4 / IPv6 双栈分列</div>
                    <div className="space-y-1 text-xs text-slate-600 tabular-nums">
                      <div className="flex justify-between">
                        <span>IPv4 TCP</span>
                        <span>
                          {evidenceDualStack?.ipv4
                            ? `${evidenceDualStack.ipv4.success ?? 0}/${evidenceDualStack.ipv4.total ?? 0} (${formatPercent(evidenceDualStack.ipv4.successRatePct)})`
                            : '无样本'}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span>IPv6 TCP</span>
                        <span>
                          {evidenceDualStack?.ipv6
                            ? `${evidenceDualStack.ipv6.success ?? 0}/${evidenceDualStack.ipv6.total ?? 0} (${formatPercent(evidenceDualStack.ipv6.successRatePct)})`
                            : '无样本'}
                        </span>
                      </div>
                    </div>
                    {evidenceDualStack?.anomaly ? (
                      <div className="pt-1">
                        <Badge tone="amber">
                          {evidenceDualStack.anomaly === 'ipv4_failed_ipv6_ok'
                            ? 'IPv4 失败但 IPv6 可达'
                            : 'IPv6 失败但 IPv4 可达'}
                        </Badge>
                      </div>
                    ) : null}
                  </div>
                </div>

                {diagnosticWarnings.length > 0 ? (
                  <AlertBanner tone="warning" title="DNS / TLS-SNI 诊断告警">
                    <ul className="list-disc pl-4 space-y-0.5">
                      {diagnosticWarnings.map((w, idx) => (
                        <li key={idx}>{typeof w === 'string' ? w : w?.message}</li>
                      ))}
                    </ul>
                  </AlertBanner>
                ) : null}
              </div>
            ) : null}

            {/* 30-Run History Trend */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold text-[#0F172A]">最近 30 轮历史趋势</h4>
                <span className="text-[11px] text-slate-500 tabular-nums">
                  共 {historySummaries.length} 条轮次记录
                </span>
              </div>
              {historySummaries.length > 0 ? (
                <div className="space-y-2">
                  <div className="flex items-end gap-1 h-10 rounded-md border border-[#E2E8F0] bg-slate-50/70 px-2.5 py-2">
                    {[...historySummaries].reverse().map((s) => {
                      const m = getNodeStatusMeta(s.status);
                      return (
                        <div
                          key={s.id}
                          title={`${formatDateTime(s.createdAt)} · ${m.label} · 国内 ${formatPercent(s.cnTcpSuccessRate)} · 海外 ${formatPercent(s.overseasTcpSuccessRate)} · RTT ${s.avgRttMs ?? '—'}ms`}
                          className={`flex-1 min-w-[4px] max-w-[16px] h-full rounded-xs ${m.barClass}`}
                        />
                      );
                    })}
                  </div>
                  <div className="max-h-44 overflow-y-auto rounded-md border border-[#E2E8F0]">
                    <table className="w-full text-left text-xs">
                      <thead className="sticky top-0 bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                        <tr>
                          <th className="px-2.5 py-1.5 font-medium">时间</th>
                          <th className="px-2.5 py-1.5 font-medium">状态</th>
                          <th className="px-2.5 py-1.5 font-medium">国内 TCP</th>
                          <th className="px-2.5 py-1.5 font-medium">海外 TCP</th>
                          <th className="px-2.5 py-1.5 font-medium">平均 RTT</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 tabular-nums">
                        {historySummaries.slice(0, 15).map((s) => {
                          const m = getNodeStatusMeta(s.status);
                          return (
                            <tr key={s.id}>
                              <td className="px-2.5 py-1.5 text-slate-600">{formatDateTime(s.createdAt)}</td>
                              <td className="px-2.5 py-1.5">
                                <span
                                  className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${m.badgeClass}`}
                                >
                                  {m.shortLabel}
                                </span>
                              </td>
                              <td className="px-2.5 py-1.5">{formatPercent(s.cnTcpSuccessRate)}</td>
                              <td className="px-2.5 py-1.5">{formatPercent(s.overseasTcpSuccessRate)}</td>
                              <td className="px-2.5 py-1.5">
                                {s.avgRttMs != null ? `${formatNumber(s.avgRttMs, 1)} ms` : '—'}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : (
                <div className="rounded-md border border-dashed border-[#CBD5E1] px-4 py-5 text-center text-xs text-slate-500">
                  暂无历史轮次记录。
                </div>
              )}
            </div>

            {/* Latest Raw Observations */}
            {latestObservations.length > 0 ? (
              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-[#0F172A]">
                  最近一轮原始观测明细（{latestObservations.length} 条）
                </h4>
                <div className="max-h-56 overflow-y-auto rounded-md border border-[#E2E8F0]">
                  <table className="w-full text-left text-xs">
                    <thead className="sticky top-0 bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                      <tr>
                        <th className="px-2.5 py-1.5 font-medium">探针</th>
                        <th className="px-2.5 py-1.5 font-medium">类型</th>
                        <th className="px-2.5 py-1.5 font-medium">结果</th>
                        <th className="px-2.5 py-1.5 font-medium">IP / 版本</th>
                        <th className="px-2.5 py-1.5 font-medium">RTT</th>
                        <th className="px-2.5 py-1.5 font-medium">详情</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {latestObservations.map((obs) => {
                        const okObs = obs.success === true || obs.success === 1;
                        const auxLabel = parseAuxPortLabel(obs.targetKey);
                        return (
                          <tr key={obs.id}>
                            <td className="px-2.5 py-1.5">
                              <div className="font-medium text-[#0F172A]">
                                {obs.probeLabel ?? obs.probeCode}
                              </div>
                              <div className="text-[11px] text-slate-400">
                                {PROBE_GROUP_LABELS[obs.probeGroup] ?? obs.probeGroup}
                              </div>
                            </td>
                            <td className="px-2.5 py-1.5 font-mono-code text-[11px]">
                              <div className="flex flex-wrap items-center gap-1">
                                <span>{CHECK_TYPE_LABELS[obs.checkType] ?? obs.checkType}</span>
                                {auxLabel ? (
                                  <Badge tone="cobalt" className="px-1 py-0 text-[10px] font-sans">
                                    {auxLabel}
                                  </Badge>
                                ) : null}
                              </div>
                            </td>
                            <td className="px-2.5 py-1.5">
                              <Badge tone={okObs ? 'emerald' : obs.errorClass === 'probe_error' ? 'amber' : 'rose'}>
                                {okObs ? '成功' : obs.errorClass === 'probe_error' ? '探针异常' : '失败'}
                              </Badge>
                            </td>
                            <td className="px-2.5 py-1.5 font-mono-code text-[11px] text-slate-600">
                              {obs.resolvedIp ?? '—'}
                              {obs.ipVersion ? ` (v${obs.ipVersion})` : ''}
                            </td>
                            <td className="px-2.5 py-1.5 tabular-nums">
                              {obs.rttAvgMs != null ? `${formatNumber(obs.rttAvgMs, 1)} ms` : '—'}
                            </td>
                            <td className="px-2.5 py-1.5 text-slate-500 max-w-[180px] truncate">
                              {obs.tlsCertSubject ? `Cert: ${obs.tlsCertSubject}` : obs.errorDetail ?? '—'}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : null}

            {/* Per-plan hysteresis state */}
            {planStates.length > 0 ? (
              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-[#0F172A]">关联计划迟滞状态</h4>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {planStates.map((ps) => {
                    const m = getNodeStatusMeta(ps.status);
                    return (
                      <div key={ps.planId} className="rounded-md border border-[#E2E8F0] p-3 text-xs space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-[#0F172A]">{ps.planName ?? ps.planId}</span>
                          <span className={`rounded border px-1.5 py-0.5 text-[11px] ${m.badgeClass}`}>
                            {m.shortLabel}
                          </span>
                        </div>
                        <div className="text-slate-500 tabular-nums">
                          连续异常轮次：{ps.consecutiveAbnormalRounds} · 连续正常轮次：
                          {ps.consecutiveHealthyRounds}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>

      {/* Single-node diagnostic check-now modal */}
      <Modal
        open={checkModalOpen}
        onClose={() => {
          setDiagError(null);
          setCheckModalOpen(false);
        }}
        title="单节点即时诊断检测"
        subtitle={detail ? `${detail.name}（${detail.endpointKey}）` : undefined}
        footer={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setDiagError(null);
                setCheckModalOpen(false);
              }}
            >
              取消
            </Button>
            <Button variant="primary" size="sm" onClick={handleRunDiagnostic} disabled={triggering}>
              <Play className="h-3.5 w-3.5" />
              {triggering ? '提交中...' : '发起诊断'}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {diagError ? <AlertBanner tone="danger">{diagError}</AlertBanner> : null}

          <div className="flex items-start gap-2 rounded-md border border-blue-200 bg-blue-50/70 p-3 text-xs text-blue-900">
            <ShieldAlert className="h-4 w-4 text-[#1D4ED8] shrink-0 mt-0.5" />
            <span>
              默认以<strong>即时诊断模式</strong>运行：本次结果会立即更新当前展示状态与证据，不会改变定时计划的连续异常计数（迟滞状态机），也不会向通知渠道发送告警。
            </span>
          </div>

          {planOptions.length > 0 ? (
            <div>
              <label htmlFor="diag-plan-select" className="block text-xs font-medium text-slate-700 mb-1">
                复用检测计划探针配置（可选）
              </label>
              <Select
                id="diag-plan-select"
                value={diagPlanId}
                onChange={(e) => setDiagPlanId(e.target.value)}
              >
                <option value="">自动选用已启用供应商</option>
                {planOptions.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </Select>
            </div>
          ) : null}

          <div>
            <div className="text-xs font-medium text-slate-700 mb-1.5">检测项目</div>
            <div className="flex flex-wrap gap-2">
              {ALL_CHECK_TYPES.map((ct) => {
                const selected = diagCheckTypes.includes(ct);
                return (
                  <button
                    key={ct}
                    type="button"
                    onClick={() => toggleCheckType(ct)}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors ${
                      selected
                        ? 'border-[#1D4ED8] bg-blue-50 text-[#1D4ED8]'
                        : 'border-[#E2E8F0] bg-white text-slate-600 hover:bg-slate-50'
                    }`}
                  >
                    {CHECK_TYPE_LABELS[ct]}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label htmlFor="diag-strategy" className="block text-xs font-medium text-slate-700 mb-1">
              探针阶段策略
            </label>
            <Select
              id="diag-strategy"
              value={diagStrategy}
              onChange={(e) => setDiagStrategy(e.target.value as CheckStrategy)}
            >
              <option value="full">全量诊断（同时执行主检与复核）</option>
              <option value="quota_saver">省额度模式（异常时再复核）</option>
            </Select>
          </div>

          <div className="space-y-2.5 border-t border-[#E2E8F0] pt-3">
            <Switch
              id="diag-mutate-hysteresis"
              checked={mutateHysteresis}
              onChange={setMutateHysteresis}
              label="写回节点迟滞状态机（mutateHysteresis）"
              description="默认关闭（仍会更新首页与节点页当前展示状态）；勾选后本次结果将同步影响定时巡检的连续失败/恢复计数。"
            />
            <Switch
              id="diag-send-notify"
              checked={sendNotifications}
              onChange={setSendNotifications}
              label="触发告警通知（sendNotifications）"
              description="默认关闭；勾选后若检测到异常将按通知策略推送消息。"
            />
          </div>
        </div>
      </Modal>
    </>
  );
}
