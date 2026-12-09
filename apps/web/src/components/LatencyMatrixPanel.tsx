import { Globe, Search } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { DashboardNodeLatencyItem, IspLatencyCell } from '../lib/api';
import {
  formatRelativeTime,
  GFW_BLOCK_SCOPE_META,
  IP_PROTOCOL_META,
  NODE_STATUS_META,
} from '../lib/utils';
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, EmptyState, Input, Select } from './ui/primitives';

export interface LatencyMatrixPanelProps {
  items: DashboardNodeLatencyItem[];
  onSelectNode: (nodeId: string) => void;
}

type MatrixFilterTab = 'all' | 'abnormal' | 'gfw_blocked' | 'ipv6';
type MatrixSortKey = 'severity' | 'cn_ct' | 'cn_cu' | 'cn_cm' | 'name';

const PAGE_SIZE = 25;

const STATUS_SEVERITY_RANK: Readonly<Record<DashboardNodeLatencyItem['status'], number>> = {
  endpoint_unreachable: 6,
  gfw_blocked: 5,
  partial_degraded: 4,
  check_error_indeterminate: 3,
  unsupported_protocol: 2,
  unchecked: 1,
  healthy: 0,
};

const SCOPE_SEVERITY_RANK: Readonly<Record<DashboardNodeLatencyItem['gfwBlockScope'], number>> = {
  ip_blocked: 3,
  port_blocked: 2,
  indeterminate_icmp_disabled: 1,
  none: 0,
};

function isAbnormalMatrixStatus(status: DashboardNodeLatencyItem['status']): boolean {
  return (
    status === 'endpoint_unreachable' ||
    status === 'gfw_blocked' ||
    status === 'partial_degraded'
  );
}

function getSortableLatency(cell: IspLatencyCell): number {
  if (cell.state === 'ok' && cell.avgRttMs !== null) {
    return cell.avgRttMs;
  }
  if (cell.state === 'degraded' && cell.avgRttMs !== null) {
    return cell.avgRttMs + 10_000;
  }
  if (cell.state === 'fail') {
    return 1_000_000;
  }
  if (cell.state === 'probe_error') {
    return 2_000_000;
  }
  return 3_000_000;
}

function renderStatusBadge(item: DashboardNodeLatencyItem) {
  if (item.status === 'unchecked') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[11px] font-medium text-slate-600 whitespace-nowrap">
        <span className="h-1.5 w-1.5 rounded-full bg-slate-400" />
        待首检
      </span>
    );
  }

  if (item.status === 'gfw_blocked' && item.gfwBlockScope !== 'none') {
    const scopeMeta = GFW_BLOCK_SCOPE_META[item.gfwBlockScope];
    return (
      <span
        className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${scopeMeta.badgeClass}`}
      >
        <span className={`h-1.5 w-1.5 rounded-full ${scopeMeta.dotClass}`} />
        {scopeMeta.label}
      </span>
    );
  }

  const meta = NODE_STATUS_META[item.status];
  const label =
    item.status === 'endpoint_unreachable'
      ? '端点不可达'
      : item.status === 'check_error_indeterminate'
        ? '无法判断'
        : item.status === 'unsupported_protocol'
          ? '协议不支持'
          : meta.label;

  const secondaryScopeMeta =
    item.gfwBlockScope !== 'none' ? GFW_BLOCK_SCOPE_META[item.gfwBlockScope] : null;

  return (
    <div className="flex flex-wrap items-center gap-1">
      <span
        className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${meta.badgeClass}`}
      >
        <span className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`} />
        {label}
      </span>
      {secondaryScopeMeta ? (
        <Badge tone="amber" className="px-1.5 py-0 text-[10px]">
          {secondaryScopeMeta.shortLabel}
        </Badge>
      ) : null}
    </div>
  );
}

function renderIspCell(cell: IspLatencyCell) {
  if (cell.state === 'untested') {
    return <span className="text-slate-400 text-[11px]">—</span>;
  }

  if (cell.state === 'probe_error') {
    return (
      <span className="inline-flex items-center rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-600 whitespace-nowrap">
        探针异常
      </span>
    );
  }

  if (cell.state === 'fail') {
    return (
      <span className="inline-flex items-center rounded border border-rose-200 bg-rose-50 px-1.5 py-0.5 text-[11px] font-medium text-rose-700 whitespace-nowrap">
        超时
      </span>
    );
  }

  if (cell.state === 'degraded') {
    const v4 = cell.byIpVersion?.v4;
    const v6 = cell.byIpVersion?.v6;
    let label: string;
    if (v4?.state === 'fail' && v6?.state === 'ok') {
      label = `v4断 / v6 ${v6.avgRttMs !== null ? `${Math.round(v6.avgRttMs)}ms` : '通'}`;
    } else if (v6?.state === 'fail' && v4?.state === 'ok') {
      label = `v4 ${v4.avgRttMs !== null ? `${Math.round(v4.avgRttMs)}ms` : '通'} / v6断`;
    } else {
      label = `部分断${cell.avgRttMs !== null ? ` / ${Math.round(cell.avgRttMs)}ms` : ''}`;
    }
    return (
      <span
        className="inline-flex items-center rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[11px] font-medium text-amber-800 tabular-nums whitespace-nowrap"
        title="双栈单侧连通异常"
      >
        {label}
      </span>
    );
  }

  // state === 'ok'
  const rtt = cell.avgRttMs;
  const toneClass =
    rtt === null || rtt < 100
      ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
      : rtt <= 220
        ? 'border-amber-200 bg-amber-50 text-amber-800'
        : 'border-orange-200 bg-orange-50 text-orange-800';

  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium tabular-nums whitespace-nowrap ${toneClass}`}
      title={
        cell.minRttMs !== null
          ? `均 ${Math.round(rtt ?? 0)}ms · 最小 ${Math.round(cell.minRttMs)}ms · 样本 ${cell.sampleCount}`
          : undefined
      }
    >
      {rtt !== null ? `${Math.round(rtt)}ms` : '通'}
    </span>
  );
}

export function LatencyMatrixPanel({ items, onSelectNode }: LatencyMatrixPanelProps) {
  const [filterTab, setFilterTab] = useState<MatrixFilterTab>('all');
  const [groupFilter, setGroupFilter] = useState<string>('');
  const [sortBy, setSortBy] = useState<MatrixSortKey>('severity');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [page, setPage] = useState<number>(1);

  const counts = useMemo(() => {
    let abnormal = 0;
    let gfwBlocked = 0;
    let ipv6 = 0;
    for (const item of items) {
      if (isAbnormalMatrixStatus(item.status)) abnormal += 1;
      if (item.status === 'gfw_blocked') gfwBlocked += 1;
      if (item.ipProtocol === 'ipv6' || item.ipProtocol === 'dual_stack') ipv6 += 1;
    }
    return {
      all: items.length,
      abnormal,
      gfw_blocked: gfwBlocked,
      ipv6,
    };
  }, [items]);

  const groups = useMemo(() => {
    const set = new Set<string>();
    for (const item of items) {
      if (item.groupName) set.add(item.groupName);
    }
    return [...set].sort((a, b) => a.localeCompare(b, 'zh-CN'));
  }, [items]);

  const filteredAndSorted = useMemo(() => {
    const keyword = searchQuery.trim().toLowerCase();
    const filtered = items.filter((item) => {
      if (filterTab === 'abnormal' && !isAbnormalMatrixStatus(item.status)) return false;
      if (filterTab === 'gfw_blocked' && item.status !== 'gfw_blocked') return false;
      if (filterTab === 'ipv6' && item.ipProtocol !== 'ipv6' && item.ipProtocol !== 'dual_stack') {
        return false;
      }
      if (groupFilter && item.groupName !== groupFilter) return false;
      if (keyword) {
        const hay = `${item.name} ${item.host} ${item.groupName ?? ''} ${item.tags.join(' ')}`.toLowerCase();
        if (!hay.includes(keyword)) return false;
      }
      return true;
    });

    const sorted = [...filtered];
    sorted.sort((a, b) => {
      if (sortBy === 'cn_ct') {
        const diff = getSortableLatency(a.cnCt) - getSortableLatency(b.cnCt);
        if (diff !== 0) return diff;
      } else if (sortBy === 'cn_cu') {
        const diff = getSortableLatency(a.cnCu) - getSortableLatency(b.cnCu);
        if (diff !== 0) return diff;
      } else if (sortBy === 'cn_cm') {
        const diff = getSortableLatency(a.cnCm) - getSortableLatency(b.cnCm);
        if (diff !== 0) return diff;
      } else if (sortBy === 'name') {
        return a.name.localeCompare(b.name, 'zh-CN');
      } else {
        const sevDiff = STATUS_SEVERITY_RANK[b.status] - STATUS_SEVERITY_RANK[a.status];
        if (sevDiff !== 0) return sevDiff;
        const scopeDiff =
          SCOPE_SEVERITY_RANK[b.gfwBlockScope] - SCOPE_SEVERITY_RANK[a.gfwBlockScope];
        if (scopeDiff !== 0) return scopeDiff;
      }
      return a.name.localeCompare(b.name, 'zh-CN');
    });

    return sorted;
  }, [items, filterTab, groupFilter, sortBy, searchQuery]);

  useEffect(() => {
    setPage(1);
  }, [filterTab, groupFilter, sortBy, searchQuery]);

  const totalPages = Math.max(1, Math.ceil(filteredAndSorted.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageItems = filteredAndSorted.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  const filterButtons: Array<{ key: MatrixFilterTab; label: string; count: number }> = [
    { key: 'all', label: '全部', count: counts.all },
    { key: 'abnormal', label: '异常', count: counts.abnormal },
    { key: 'gfw_blocked', label: '被墙', count: counts.gfw_blocked },
    { key: 'ipv6', label: 'IPv6', count: counts.ipv6 },
  ];

  return (
    <Card>
      <CardHeader className="flex-col items-stretch gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2">
          <Globe className="h-4 w-4 text-[#1D4ED8]" />
          <CardTitle>国内三网延迟与节点状态矩阵</CardTitle>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex flex-wrap items-center gap-1 rounded-md border border-[#E2E8F0] bg-slate-100/80 p-0.5">
            {filterButtons.map((tab) => {
              const active = filterTab === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilterTab(tab.key)}
                  className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                    active
                      ? 'bg-white text-[#0F172A] shadow-xs'
                      : 'text-slate-600 hover:text-[#0F172A]'
                  }`}
                >
                  <span>{tab.label}</span>
                  <span
                    className={`rounded px-1 py-0.5 text-[11px] tabular-nums ${
                      active ? 'bg-blue-50 text-[#1D4ED8]' : 'bg-slate-200/70 text-slate-600'
                    }`}
                  >
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </div>

          <Select
            aria-label="按分组筛选矩阵"
            value={groupFilter}
            onChange={(e) => setGroupFilter(e.target.value)}
            className="h-8 w-32 text-xs"
          >
            <option value="">全部分组</option>
            {groups.map((g) => (
              <option key={g} value={g}>
                {g}
              </option>
            ))}
          </Select>

          <Select
            aria-label="矩阵排序方式"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as MatrixSortKey)}
            className="h-8 w-32 text-xs"
          >
            <option value="severity">严重度优先</option>
            <option value="cn_ct">电信延迟</option>
            <option value="cn_cu">联通延迟</option>
            <option value="cn_cm">移动延迟</option>
            <option value="name">名称</option>
          </Select>

          <div className="relative w-44">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
            <Input
              aria-label="搜索矩阵节点"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="搜索节点、主机..."
              className="h-8 pl-7 text-xs"
            />
          </div>
        </div>
      </CardHeader>

      <CardContent className="p-0">
        {pageItems.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title={items.length === 0 ? '暂无启用节点' : '没有符合筛选条件的节点'}
              description={
                items.length === 0
                  ? '导入或启用节点并完成探测后，此处将实时展示电信 / 联通 / 移动 / 海外三网延迟矩阵。'
                  : '请调整状态标签、分组或搜索关键词。'
              }
            />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                  <tr>
                    <th className="px-4 py-2 font-medium">节点 / 协议</th>
                    <th className="px-3 py-2 font-medium">状态 / 异常类型</th>
                    <th className="px-3 py-2 font-medium">电信 CT</th>
                    <th className="px-3 py-2 font-medium">联通 CU</th>
                    <th className="px-3 py-2 font-medium">移动 CM</th>
                    <th className="px-3 py-2 font-medium">海外</th>
                    <th className="px-4 py-2 font-medium">建议 / 检测时间</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {pageItems.map((item) => {
                    const protoMeta = IP_PROTOCOL_META[item.ipProtocol] ?? IP_PROTOCOL_META.unknown;
                    return (
                      <tr
                        key={item.nodeId}
                        tabIndex={0}
                        onClick={() => onSelectNode(item.nodeId)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            onSelectNode(item.nodeId);
                          }
                        }}
                        className="hover:bg-slate-50/90 cursor-pointer transition-colors focus-visible:outline-2 focus-visible:outline-[#1D4ED8]"
                      >
                        <td className="px-4 py-2.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-medium text-[#0F172A]">{item.name}</span>
                            <Badge tone={protoMeta.tone} className="px-1.5 py-0 text-[10px]">
                              {protoMeta.shortLabel}
                            </Badge>
                            {item.groupName ? (
                              <span className="text-[11px] text-slate-400">{item.groupName}</span>
                            ) : null}
                          </div>
                          <div className="font-mono-code text-[11px] text-slate-400 tabular-nums truncate max-w-[260px]">
                            {item.host}:{item.port}
                          </div>
                        </td>
                        <td className="px-3 py-2.5">{renderStatusBadge(item)}</td>
                        <td className="px-3 py-2.5">{renderIspCell(item.cnCt)}</td>
                        <td className="px-3 py-2.5">{renderIspCell(item.cnCu)}</td>
                        <td className="px-3 py-2.5">{renderIspCell(item.cnCm)}</td>
                        <td className="px-3 py-2.5">{renderIspCell(item.overseas)}</td>
                        <td className="px-4 py-2.5 max-w-[260px]">
                          {item.remediationHint ? (
                            <span
                              className="text-[11px] font-medium text-amber-800 line-clamp-1"
                              title={item.remediationHint}
                            >
                              {item.remediationHint}
                            </span>
                          ) : item.status === 'check_error_indeterminate' && item.explanationText ? (
                            <span
                              className="text-[11px] text-slate-500 line-clamp-1"
                              title={item.explanationText}
                            >
                              {item.explanationText}
                            </span>
                          ) : (
                            <span className="text-[11px] text-slate-400 tabular-nums">
                              {formatRelativeTime(item.lastCheckedAt)}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {filteredAndSorted.length > PAGE_SIZE ? (
              <div className="flex items-center justify-between border-t border-[#E2E8F0] bg-slate-50/70 px-4 py-2 text-xs text-slate-600 tabular-nums">
                <span>
                  共 {filteredAndSorted.length} 个节点 · 第 {safePage} / {totalPages} 页
                </span>
                <div className="flex items-center gap-1.5">
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                  >
                    上一页
                  </Button>
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  >
                    下一页
                  </Button>
                </div>
              </div>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}
