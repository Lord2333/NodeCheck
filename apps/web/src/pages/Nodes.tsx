import type { IpVersionOverride, NodeStatus } from '@nodecheck/shared';
import {
  Edit2,
  Eye,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Rss,
  Search,
  Trash2,
  Upload,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { ImportDrawer } from '../components/ImportDrawer';
import { NodeDetailDrawer } from '../components/NodeDetailDrawer';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  CardContent,
  EmptyState,
  Input,
  Modal,
  Select,
  Switch,
  Tabs,
} from '../components/ui/primitives';
import {
  api,
  ApiClientError,
  type NodeListItem,
  type PlanItem,
  type SubscriptionItem,
} from '../lib/api';
import {
  formatDateTime,
  formatRelativeTime,
  getNodeStatusMeta,
  IP_PROTOCOL_META,
  NODE_STATUS_META,
  NODE_STATUS_ORDER,
} from '../lib/utils';

export interface NodesPageProps {
  initialStatusFilter?: string;
}

const TERMINAL_BATCH_STATUSES = new Set([
  'completed',
  'partial_completed',
  'failed',
  'paused_budget',
  'cancelled',
]);
const MANUAL_BATCH_POLL_INTERVAL_MS = 2500;
const MANUAL_BATCH_MAX_POLLS = 60;

function parseAuxPortsInput(raw: string): { ports: number[]; error: string | null } {
  const trimmed = raw.trim();
  if (!trimmed) return { ports: [], error: null };
  const out: number[] = [];
  const seen = new Set<number>();
  for (const token of trimmed.split(/[,，\s]+/)) {
    const clean = token.trim();
    if (!clean) continue;
    if (!/^\d{1,5}$/.test(clean)) {
      return { ports: [], error: `辅助诊断端口「${clean}」无效，应为 1–65535 整数。` };
    }
    const port = Number.parseInt(clean, 10);
    if (port < 1 || port > 65535) {
      return { ports: [], error: `辅助诊断端口「${clean}」超出 1–65535 范围。` };
    }
    if (!seen.has(port)) {
      seen.add(port);
      out.push(port);
    }
  }
  if (out.length > 5) {
    return { ports: [], error: '单节点辅助诊断端口最多填写 5 个。' };
  }
  return { ports: out, error: null };
}

const DEFAULT_PROTOCOL_HINT_OPTIONS = [
  { value: 'vless', label: 'vless (TCP)' },
  { value: 'vmess', label: 'vmess (TCP)' },
  { value: 'trojan', label: 'trojan (TCP)' },
  { value: 'ss', label: 'ss (TCP)' },
  { value: 'hysteria2', label: 'hysteria2 (UDP 暂不支持)' },
  { value: 'tuic', label: 'tuic (UDP 暂不支持)' },
  { value: '', label: '通用 TCP' },
] as const;

const DEFAULT_PROTOCOL_HINT_VALUES = new Set<string>(
  DEFAULT_PROTOCOL_HINT_OPTIONS.map((o) => o.value),
);

export function NodesPage({ initialStatusFilter = '' }: NodesPageProps) {
  const [activeTab, setActiveTab] = useState<'nodes' | 'subscriptions'>('nodes');

  // Nodes state
  const [nodes, setNodes] = useState<NodeListItem[]>([]);
  const [totalNodes, setTotalNodes] = useState(0);
  const [facets, setFacets] = useState<{ groups: string[]; tags: string[] }>({
    groups: [],
    tags: [],
  });
  const [plans, setPlans] = useState<PlanItem[]>([]);
  const [loadingNodes, setLoadingNodes] = useState(true);
  const [statusFilter, setStatusFilter] = useState(initialStatusFilter);
  const [groupFilter, setGroupFilter] = useState('');
  const [tagFilter, setTagFilter] = useState('');
  const [capabilityFilter, setCapabilityFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  // Drawers & Modals
  const [importOpen, setImportOpen] = useState(false);
  const [detailNodeId, setDetailNodeId] = useState<string | null>(null);
  const [nodeModalOpen, setNodeModalOpen] = useState(false);
  const [editingNode, setEditingNode] = useState<NodeListItem | null>(null);
  const [nodeModalError, setNodeModalError] = useState<string | null>(null);
  const [nodeForm, setNodeForm] = useState({
    name: '',
    host: '',
    port: '443',
    sni: '',
    protocolHint: 'vless',
    groupName: '',
    tagsText: '',
    ipVersionOverride: 'auto' as IpVersionOverride,
    auxPortsText: '',
    enabled: true,
  });

  // Subscriptions state
  const [subs, setSubs] = useState<SubscriptionItem[]>([]);
  const [loadingSubs, setLoadingSubs] = useState(false);
  const [syncingSubId, setSyncingSubId] = useState<string | null>(null);
  const [subModalOpen, setSubModalOpen] = useState(false);
  const [editingSub, setEditingSub] = useState<SubscriptionItem | null>(null);
  const [subModalError, setSubModalError] = useState<string | null>(null);
  const [subForm, setSubForm] = useState({
    name: '',
    url: '',
    syncIntervalMin: '360',
    enabled: true,
  });

  const [notice, setNotice] = useState<{ tone: 'success' | 'danger' | 'warning'; text: string } | null>(
    null,
  );
  const [saving, setSaving] = useState(false);
  const [pendingManualBatchId, setPendingManualBatchId] = useState<string | null>(null);

  const loadNodes = useCallback(async () => {
    setLoadingNodes(true);
    try {
      const res = await api.nodes.list({
        status: statusFilter || undefined,
        group: groupFilter || undefined,
        tag: tagFilter || undefined,
        probeCapability: capabilityFilter || undefined,
        search: searchQuery.trim() || undefined,
        limit: 200,
      });
      setNodes(res.items);
      setTotalNodes(res.total);
      setFacets(res.facets);
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '加载节点列表失败',
      });
    } finally {
      setLoadingNodes(false);
    }
  }, [statusFilter, groupFilter, tagFilter, capabilityFilter, searchQuery]);

  const loadNodesRef = useRef(loadNodes);
  loadNodesRef.current = loadNodes;

  const loadSubs = useCallback(async () => {
    setLoadingSubs(true);
    try {
      const res = await api.subscriptions.list();
      setSubs(res.items);
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '加载订阅列表失败',
      });
    } finally {
      setLoadingSubs(false);
    }
  }, []);

  useEffect(() => {
    void loadNodes();
  }, [loadNodes]);

  useEffect(() => {
    if (!pendingManualBatchId) return;
    let cancelled = false;
    let polls = 0;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const pollOnce = async () => {
      if (cancelled) return;
      polls += 1;
      try {
        const res = await api.batches.detail(pendingManualBatchId);
        if (cancelled) return;
        const status = res?.batch?.status;
        if (!status) {
          setPendingManualBatchId(null);
          return;
        }
        if (TERMINAL_BATCH_STATUSES.has(status)) {
          setPendingManualBatchId(null);
          await loadNodesRef.current();
          if (cancelled) return;
          const isFailure = status === 'failed' || status === 'paused_budget' || status === 'cancelled';
          setNotice({
            tone: isFailure ? 'warning' : 'success',
            text: isFailure
              ? `手动拨测结束（批次 ID：${pendingManualBatchId}，状态：${status}），节点状态已刷新。`
              : `手动拨测已完成（批次 ID：${pendingManualBatchId}），节点状态已自动刷新。`,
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
        setPendingManualBatchId(null);
      }
    };

    timer = setTimeout(() => {
      void pollOnce();
    }, MANUAL_BATCH_POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [pendingManualBatchId]);

  useEffect(() => {
    void loadSubs();
    api.plans
      .list()
      .then((res) => setPlans(res.items))
      .catch(() => {});
  }, [loadSubs]);

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAll = () => {
    if (selectedIds.size === nodes.length && nodes.length > 0) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(nodes.map((n) => n.id)));
    }
  };

  const handleBatchAction = async (action: 'enable' | 'disable' | 'delete') => {
    const ids = [...selectedIds];
    if (ids.length === 0) return;
    if (action === 'delete' && !window.confirm(`确认删除选中的 ${ids.length} 个节点吗？`)) return;

    setSaving(true);
    setNotice(null);
    try {
      for (const id of ids) {
        if (action === 'delete') {
          await api.nodes.remove(id);
        } else {
          await api.nodes.update(id, { enabled: action === 'enable' });
        }
      }
      setSelectedIds(new Set());
      setNotice({
        tone: 'success',
        text: `已对 ${ids.length} 个节点执行${action === 'delete' ? '删除' : action === 'enable' ? '启用' : '停用'}操作。`,
      });
      await loadNodes();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '批量操作失败',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleBatchCheckNow = async () => {
    const ids = [...selectedIds];
    if (ids.length === 0) return;
    const nodeById = new Map(nodes.map((n) => [n.id, n]));
    const probeableIds = ids.filter((id) => nodeById.get(id)?.probeCapability !== 'udp_unsupported');
    if (probeableIds.length === 0) {
      setNotice({
        tone: 'warning',
        text: '所选节点均为暂不支持 TCP 探活的 UDP 协议，无法发起手动拨测。',
      });
      return;
    }

    setSaving(true);
    setNotice(null);
    try {
      const res = await api.nodes.batchCheckNow({
        nodeIds: probeableIds,
        mutateHysteresis: false,
        sendNotifications: false,
      });
      const skippedUdp = ids.length - probeableIds.length;
      setSelectedIds(new Set());
      setNotice({
        tone: 'success',
        text: `已为选中的 ${res.nodeCount} 个节点提交手动拨测任务（批次 ID：${res.batchId}）${skippedUdp > 0 ? `，已跳过 ${skippedUdp} 个 UDP 节点` : ''}，完成后将自动刷新状态。`,
      });
      setPendingManualBatchId(res.batchId);
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '发起手动拨测失败',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleBatchRefreshDns = async () => {
    const ids = [...selectedIds];
    if (ids.length === 0) return;

    setSaving(true);
    setNotice(null);
    try {
      const res = await api.nodes.refreshDnsBatch({ nodeIds: ids });
      setSelectedIds(new Set());
      const failedCount = res.failedCount ?? 0;
      const tone: 'success' | 'warning' | 'danger' =
        failedCount > 0 && res.refreshedCount === 0 && res.queuedCount === 0
          ? 'danger'
          : failedCount > 0
            ? 'warning'
            : 'success';
      const parts: string[] = [];
      if (res.refreshedCount > 0 || failedCount === 0) {
        parts.push(`已刷新 ${res.refreshedCount} 个节点的 DNS 解析记录`);
      }
      if (failedCount > 0) {
        parts.push(`${failedCount} 个节点 DoH 查询失败（已保留上次有效解析缓存）`);
      }
      if (res.queuedCount > 0) {
        parts.push(`另有 ${res.queuedCount} 个节点已入队后台刷新`);
      }
      setNotice({
        tone,
        text: `${parts.join('，')}。`,
      });
      await loadNodes();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '批量刷新 DNS 失败',
      });
    } finally {
      setSaving(false);
    }
  };

  const openCreateNode = () => {
    setEditingNode(null);
    setNodeForm({
      name: '',
      host: '',
      port: '443',
      sni: '',
      protocolHint: 'vless',
      groupName: '',
      tagsText: '',
      ipVersionOverride: 'auto',
      auxPortsText: '',
      enabled: true,
    });
    setNodeModalError(null);
    setNodeModalOpen(true);
  };

  const openEditNode = (node: NodeListItem) => {
    setEditingNode(node);
    setNodeForm({
      name: node.name,
      host: node.host,
      port: String(node.port),
      sni: node.sni ?? '',
      protocolHint: node.protocolHint ?? '',
      groupName: node.groupName ?? '',
      tagsText: node.tags.join(', '),
      ipVersionOverride: node.ipVersionOverride ?? 'auto',
      auxPortsText: (node.auxDiagnosticPorts ?? []).join(', '),
      enabled: node.enabled,
    });
    setNodeModalError(null);
    setNodeModalOpen(true);
  };

  const handleSaveNode = async () => {
    const portNum = Number.parseInt(nodeForm.port, 10);
    if (!nodeForm.host.trim() || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setNodeModalError('请输入合法的服务器域名/IP 与端口（1–65535）。');
      return;
    }
    const trimmedName = nodeForm.name.trim();
    if (editingNode && !trimmedName) {
      setNodeModalError('请填写节点名称。');
      return;
    }
    const parsedAux = parseAuxPortsInput(nodeForm.auxPortsText);
    if (parsedAux.error) {
      setNodeModalError(parsedAux.error);
      return;
    }
    setSaving(true);
    setNodeModalError(null);
    setNotice(null);
    const tags = [
      ...new Set(
        nodeForm.tagsText
          .split(/[,，\s]+/)
          .map((t) => t.trim())
          .filter(Boolean),
      ),
    ];

    try {
      if (editingNode) {
        const patch: Parameters<typeof api.nodes.update>[1] = {};
        if (trimmedName !== editingNode.name) {
          patch.name = trimmedName;
        }
        const nextHost = nodeForm.host.trim();
        if (nextHost !== editingNode.host) {
          patch.host = nextHost;
        }
        if (portNum !== editingNode.port) {
          patch.port = portNum;
        }
        const nextSni = nodeForm.sni.trim() || null;
        if (nextSni !== (editingNode.sni ?? null)) {
          patch.sni = nextSni;
        }
        const nextProtocolHint = nodeForm.protocolHint.trim() || null;
        if (nextProtocolHint !== (editingNode.protocolHint ?? null)) {
          patch.protocolHint = nextProtocolHint;
        }
        const nextGroupName = nodeForm.groupName.trim() || null;
        if (nextGroupName !== (editingNode.groupName ?? null)) {
          patch.groupName = nextGroupName;
        }
        const prevTags = editingNode.tags;
        const tagsChanged =
          tags.length !== prevTags.length || tags.some((t, idx) => t !== prevTags[idx]);
        if (tagsChanged) {
          patch.tags = tags;
        }
        const prevIpOverride = editingNode.ipVersionOverride ?? 'auto';
        if (nodeForm.ipVersionOverride !== prevIpOverride) {
          patch.ipVersionOverride = nodeForm.ipVersionOverride;
        }
        const prevAuxPorts = editingNode.auxDiagnosticPorts ?? [];
        const auxPortsChanged =
          parsedAux.ports.length !== prevAuxPorts.length ||
          parsedAux.ports.some((p, idx) => p !== prevAuxPorts[idx]);
        if (auxPortsChanged) {
          patch.auxDiagnosticPorts = parsedAux.ports;
        }
        if (nodeForm.enabled !== editingNode.enabled) {
          patch.enabled = nodeForm.enabled;
        }

        if (Object.keys(patch).length > 0) {
          await api.nodes.update(editingNode.id, patch);
          setNotice({ tone: 'success', text: `节点「${trimmedName || nextHost}」已更新。` });
          setNodeModalOpen(false);
          await loadNodes();
        } else {
          setNodeModalOpen(false);
        }
      } else {
        await api.nodes.create({
          name: trimmedName || undefined,
          host: nodeForm.host.trim(),
          port: portNum,
          sni: nodeForm.sni.trim() || null,
          protocolHint: nodeForm.protocolHint.trim() || null,
          groupName: nodeForm.groupName.trim() || null,
          tags,
          ...(nodeForm.ipVersionOverride !== 'auto'
            ? { ipVersionOverride: nodeForm.ipVersionOverride }
            : {}),
          ...(parsedAux.ports.length > 0 ? { auxDiagnosticPorts: parsedAux.ports } : {}),
          enabled: nodeForm.enabled,
        });
        setNotice({ tone: 'success', text: '节点已添加。' });
        setNodeModalOpen(false);
        await loadNodes();
      }
    } catch (err) {
      setNodeModalError(err instanceof ApiClientError ? err.message : '保存节点失败');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleNodeEnabled = async (node: NodeListItem) => {
    try {
      await api.nodes.update(node.id, { enabled: !node.enabled });
      await loadNodes();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '切换启用状态失败',
      });
    }
  };

  const handleDeleteNode = async (node: NodeListItem) => {
    if (!window.confirm(`确认删除节点「${node.name}」吗？`)) return;
    try {
      await api.nodes.remove(node.id);
      await loadNodes();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '删除节点失败',
      });
    }
  };

  // Subscriptions handlers
  const openCreateSub = () => {
    setEditingSub(null);
    setSubForm({ name: '', url: '', syncIntervalMin: '360', enabled: true });
    setSubModalError(null);
    setSubModalOpen(true);
  };

  const openEditSub = (sub: SubscriptionItem) => {
    setEditingSub(sub);
    setSubForm({
      name: sub.name,
      url: '',
      syncIntervalMin: String(sub.syncIntervalMin),
      enabled: sub.enabled,
    });
    setSubModalError(null);
    setSubModalOpen(true);
  };

  const handleSaveSub = async () => {
    const interval = Number.parseInt(subForm.syncIntervalMin, 10) || 360;
    if (!subForm.name.trim() || (!editingSub && !subForm.url.trim())) {
      setSubModalError('请填写订阅名称与订阅链接。');
      return;
    }
    setSaving(true);
    setSubModalError(null);
    setNotice(null);
    try {
      if (editingSub) {
        await api.subscriptions.update(editingSub.id, {
          name: subForm.name.trim(),
          ...(subForm.url.trim() ? { url: subForm.url.trim() } : {}),
          syncIntervalMin: interval,
          enabled: subForm.enabled,
        });
        setNotice({ tone: 'success', text: '订阅配置已更新。' });
      } else {
        await api.subscriptions.create({
          name: subForm.name.trim(),
          url: subForm.url.trim(),
          syncIntervalMin: interval,
          enabled: subForm.enabled,
        });
        setNotice({ tone: 'success', text: '订阅已加密保存。' });
      }
      setSubModalOpen(false);
      await loadSubs();
    } catch (err) {
      setSubModalError(err instanceof ApiClientError ? err.message : '保存订阅失败');
    } finally {
      setSaving(false);
    }
  };

  const handleSyncSub = async (sub: SubscriptionItem) => {
    setSyncingSubId(sub.id);
    setNotice(null);
    try {
      const res = await api.subscriptions.sync(sub.id);
      if (res.status === 'skipped_too_large') {
        setNotice({
          tone: 'warning',
          text: `订阅「${sub.name}」超过 512 KB 限制或包含复杂 YAML（skipped_too_large），请下载后使用「批量导入」在浏览器本地解析。`,
        });
      } else if (res.status === 'error') {
        setNotice({
          tone: 'danger',
          text: `订阅「${sub.name}」同步失败：${res.error ?? '未知错误'}`,
        });
      } else {
        setNotice({
          tone: 'success',
          text: `订阅「${sub.name}」同步完成：解析 ${res.nodeCount} 节点，新增 ${res.addedCount}，更新 ${res.updatedCount}。`,
        });
      }
      await Promise.all([loadSubs(), loadNodes()]);
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '同步订阅失败',
      });
    } finally {
      setSyncingSubId(null);
    }
  };

  const handleDeleteSub = async (sub: SubscriptionItem) => {
    if (!window.confirm(`确认删除订阅「${sub.name}」吗？（已导入节点保留）`)) return;
    try {
      await api.subscriptions.remove(sub.id);
      await loadSubs();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '删除订阅失败',
      });
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[#0F172A]">节点与多订阅管理</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            浏览器本地剥离代理凭据，仅存储纯净检测端点；支持订阅流式自动同步
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Tabs
            value={activeTab}
            onChange={setActiveTab}
            options={[
              { value: 'nodes', label: '节点列表', count: totalNodes },
              { value: 'subscriptions', label: '多订阅管理', count: subs.length },
            ]}
          />
          {activeTab === 'nodes' ? (
            <>
              <Button variant="outline" size="sm" onClick={openCreateNode}>
                <Plus className="h-3.5 w-3.5" />
                手动新增
              </Button>
              <Button variant="primary" size="sm" onClick={() => setImportOpen(true)}>
                <Upload className="h-3.5 w-3.5" />
                批量导入
              </Button>
            </>
          ) : (
            <Button variant="primary" size="sm" onClick={openCreateSub}>
              <Plus className="h-3.5 w-3.5" />
              添加订阅
            </Button>
          )}
        </div>
      </div>

      {notice ? <AlertBanner tone={notice.tone}>{notice.text}</AlertBanner> : null}

      {activeTab === 'nodes' ? (
        <>
          {/* Filter Bar */}
          <Card>
            <CardContent className="p-3.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5">
                <div className="lg:col-span-2 relative">
                  <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" />
                  <Input
                    aria-label="搜索节点"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="搜索节点名称、域名、SNI..."
                    className="pl-8"
                  />
                </div>
                <Select
                  aria-label="按状态筛选"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                >
                  <option value="">全部状态</option>
                  {NODE_STATUS_ORDER.map((st: NodeStatus) => (
                    <option key={st} value={st}>
                      {NODE_STATUS_META[st].label}
                    </option>
                  ))}
                </Select>
                <Select
                  aria-label="按分组筛选"
                  value={groupFilter}
                  onChange={(e) => setGroupFilter(e.target.value)}
                >
                  <option value="">全部分组</option>
                  {facets.groups.map((g) => (
                    <option key={g} value={g}>
                      {g}
                    </option>
                  ))}
                </Select>
                <Select
                  aria-label="按标签筛选"
                  value={tagFilter}
                  onChange={(e) => setTagFilter(e.target.value)}
                >
                  <option value="">全部标签</option>
                  {facets.tags.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </Select>
                <Select
                  aria-label="按协议探活能力筛选"
                  value={capabilityFilter}
                  onChange={(e) => setCapabilityFilter(e.target.value)}
                >
                  <option value="">全部协议能力</option>
                  <option value="tcp_supported">TCP 可探活</option>
                  <option value="udp_unsupported">UDP 暂不支持</option>
                </Select>
              </div>

              {selectedIds.size > 0 ? (
                <div className="mt-3 pt-3 border-t border-[#E2E8F0] flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-medium text-[#0F172A] tabular-nums">
                    已选中 {selectedIds.size} 个节点
                  </span>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="primary"
                      size="xs"
                      disabled={saving}
                      onClick={() => void handleBatchCheckNow()}
                    >
                      <Play className="h-3.5 w-3.5" />
                      手动拨测
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={saving}
                      onClick={() => void handleBatchAction('enable')}
                    >
                      批量启用
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={saving}
                      onClick={() => void handleBatchAction('disable')}
                    >
                      批量停用
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={saving}
                      onClick={() => void handleBatchRefreshDns()}
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      刷新 DNS
                    </Button>
                    <Button
                      variant="danger"
                      size="xs"
                      disabled={saving}
                      onClick={() => void handleBatchAction('delete')}
                    >
                      批量删除
                    </Button>
                  </div>
                </div>
              ) : null}
            </CardContent>
          </Card>

          {/* Nodes Table */}
          <Card>
            <CardContent className="p-0">
              {loadingNodes && nodes.length === 0 ? (
                <div className="p-10 text-center text-xs text-slate-500">正在加载节点...</div>
              ) : nodes.length === 0 ? (
                <div className="p-6">
                  <EmptyState
                    title="暂无匹配节点"
                    description="可通过「批量导入」粘贴 VLESS / VMess / Trojan / Clash / sing-box 配置，全部凭据均在浏览器本地剥离。"
                    action={
                      <Button variant="primary" size="sm" onClick={() => setImportOpen(true)}>
                        <Upload className="h-3.5 w-3.5" />
                        打开批量导入抽屉
                      </Button>
                    }
                  />
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                      <tr>
                        <th className="w-9 px-3 py-2.5">
                          <input
                            type="checkbox"
                            aria-label="全选节点"
                            checked={selectedIds.size === nodes.length && nodes.length > 0}
                            onChange={toggleSelectAll}
                            className="h-3.5 w-3.5 accent-[#1D4ED8] cursor-pointer"
                          />
                        </th>
                        <th className="px-3 py-2.5 font-medium">节点名称 / 分组</th>
                        <th className="px-3 py-2.5 font-medium">端点与 SNI</th>
                        <th className="px-3 py-2.5 font-medium">协议能力</th>
                        <th className="px-3 py-2.5 font-medium">当前状态与原因</th>
                        <th className="px-3 py-2.5 font-medium">最近检测</th>
                        <th className="px-3 py-2.5 font-medium text-right">操作</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {nodes.map((node) => {
                        const statusMeta = node.currentState
                          ? getNodeStatusMeta(node.currentState.status)
                          : node.probeCapability === 'udp_unsupported'
                            ? getNodeStatusMeta('unsupported_protocol')
                            : null;
                        return (
                          <tr
                            key={node.id}
                            className={`hover:bg-slate-50/80 ${!node.enabled ? 'opacity-60' : ''}`}
                          >
                            <td className="px-3 py-2.5 align-top">
                              <input
                                type="checkbox"
                                aria-label={`选择节点 ${node.name}`}
                                checked={selectedIds.has(node.id)}
                                onChange={() => toggleSelect(node.id)}
                                className="h-3.5 w-3.5 mt-0.5 accent-[#1D4ED8] cursor-pointer"
                              />
                            </td>
                            <td className="px-3 py-2.5 align-top">
                              <button
                                type="button"
                                onClick={() => setDetailNodeId(node.id)}
                                className="font-medium text-[#0F172A] hover:text-[#1D4ED8] text-left cursor-pointer"
                              >
                                {node.name}
                              </button>
                              <div className="mt-1 flex flex-wrap items-center gap-1">
                                {node.groupName ? <Badge tone="neutral">{node.groupName}</Badge> : null}
                                {node.tags.slice(0, 3).map((t) => (
                                  <Badge key={t} tone="cobalt">
                                    #{t}
                                  </Badge>
                                ))}
                                {node.sourceStatus === 'removed_from_source' ? (
                                  <Badge tone="amber">订阅已移除</Badge>
                                ) : null}
                              </div>
                            </td>
                            <td className="px-3 py-2.5 align-top font-mono-code">
                              <div className="text-[#0F172A] tabular-nums">{node.endpointKey}</div>
                              {node.sni ? (
                                <div className="text-[11px] text-slate-400 truncate max-w-[200px]">
                                  SNI: {node.sni}
                                </div>
                              ) : null}
                            </td>
                            <td className="px-3 py-2.5 align-top">
                              <div className="flex flex-col items-start gap-1">
                                <div className="flex flex-wrap items-center gap-1">
                                  <Badge tone="neutral">
                                    {node.protocolHint ?? node.transportFamily}
                                  </Badge>
                                  {node.detectedIpProtocol ? (
                                    <Badge tone={IP_PROTOCOL_META[node.detectedIpProtocol].tone}>
                                      {IP_PROTOCOL_META[node.detectedIpProtocol].shortLabel}
                                    </Badge>
                                  ) : null}
                                </div>
                                {node.probeCapability === 'udp_unsupported' ? (
                                  <Badge tone="violet">暂不支持</Badge>
                                ) : null}
                              </div>
                            </td>
                            <td className="px-3 py-2.5 align-top max-w-[280px]">
                              {statusMeta ? (
                                <div className="space-y-1">
                                  <span
                                    className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium ${statusMeta.badgeClass}`}
                                  >
                                    <span className={`h-1.5 w-1.5 rounded-full ${statusMeta.dotClass}`} />
                                    {statusMeta.label}
                                  </span>
                                  {node.currentState?.explanationText ? (
                                    <p className="text-[11px] text-slate-500 line-clamp-2">
                                      {node.currentState.explanationText}
                                    </p>
                                  ) : null}
                                </div>
                              ) : (
                                <Badge tone="neutral">未检测</Badge>
                              )}
                            </td>
                            <td className="px-3 py-2.5 align-top text-slate-500 tabular-nums whitespace-nowrap">
                              {formatRelativeTime(node.currentState?.lastCheckedAt)}
                            </td>
                            <td className="px-3 py-2.5 align-top text-right whitespace-nowrap">
                              <div className="inline-flex items-center gap-1">
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() => setDetailNodeId(node.id)}
                                  title="查看完整证据链与诊断"
                                >
                                  <Eye className="h-3.5 w-3.5" />
                                  详情
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() => openEditNode(node)}
                                  aria-label={`编辑节点 ${node.name}`}
                                >
                                  <Edit2 className="h-3.5 w-3.5" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() => void handleToggleNodeEnabled(node)}
                                >
                                  {node.enabled ? '停用' : '启用'}
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() => void handleDeleteNode(node)}
                                  aria-label={`删除节点 ${node.name}`}
                                  className="text-rose-600 hover:text-rose-700"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </CardContent>
          </Card>
        </>
      ) : (
        /* Subscriptions Tab */
        <Card>
          <CardContent className="p-0">
            {loadingSubs && subs.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500">正在加载订阅...</div>
            ) : subs.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  title="尚未添加订阅源"
                  description="订阅 URL 使用 AES-256-GCM 加密存储，同步时仅流式提取节点端点并剥离全部代理凭据（单次上限 512 KB）。"
                  action={
                    <Button variant="primary" size="sm" onClick={openCreateSub}>
                      <Rss className="h-3.5 w-3.5" />
                      添加第一个订阅
                    </Button>
                  }
                />
              </div>
            ) : (
              <div className="divide-y divide-slate-100">
                {subs.map((sub) => (
                  <div
                    key={sub.id}
                    className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-[#0F172A]">{sub.name}</span>
                        <Badge tone={sub.enabled ? 'emerald' : 'neutral'}>
                          {sub.enabled ? '自动同步' : '已停用'}
                        </Badge>
                        <Badge tone="cobalt">
                          <Lock className="h-3 w-3" />
                          AES-GCM 已加密
                        </Badge>
                        {sub.lastSyncStatus ? (
                          <Badge
                            tone={
                              sub.lastSyncStatus === 'ok'
                                ? 'emerald'
                                : sub.lastSyncStatus === 'skipped_too_large'
                                  ? 'amber'
                                  : 'rose'
                            }
                          >
                            {sub.lastSyncStatus === 'ok'
                              ? '同步成功'
                              : sub.lastSyncStatus === 'skipped_too_large'
                                ? '超过 512 KB（建议本地导入）'
                                : '同步失败'}
                          </Badge>
                        ) : null}
                      </div>
                      <div className="font-mono-code text-xs text-slate-500 truncate">
                        {sub.urlMasked}
                      </div>
                      <div className="text-[11px] text-slate-500 tabular-nums">
                        节点数：{sub.nodeCount} · 周期：每 {sub.syncIntervalMin} 分钟 · 上次同步：
                        {formatDateTime(sub.lastSyncAt)}
                      </div>
                      {sub.lastSyncError ? (
                        <div className="text-[11px] text-rose-600">{sub.lastSyncError}</div>
                      ) : null}
                      {sub.lastSyncStatus === 'skipped_too_large' ? (
                        <div className="text-[11px] text-amber-700">
                          指引：Workers Free 10ms CPU 保护已跳过超大或复杂 YAML 订阅，请下载文件后点击「批量导入」在浏览器本地解析。
                        </div>
                      ) : null}
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      <Button
                        variant="outline"
                        size="xs"
                        disabled={syncingSubId === sub.id}
                        onClick={() => void handleSyncSub(sub)}
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${syncingSubId === sub.id ? 'animate-spin' : ''}`}
                        />
                        {syncingSubId === sub.id ? '同步中...' : '立即同步'}
                      </Button>
                      <Button variant="ghost" size="xs" onClick={() => openEditSub(sub)}>
                        <Edit2 className="h-3.5 w-3.5" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="xs"
                        className="text-rose-600"
                        onClick={() => void handleDeleteSub(sub)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* Import Drawer */}
      <ImportDrawer
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImported={() => void loadNodes()}
      />

      {/* Node Detail Drawer */}
      <NodeDetailDrawer
        nodeId={detailNodeId}
        onClose={() => setDetailNodeId(null)}
        plans={plans}
        onBatchTriggered={() => void loadNodes()}
        onDataRefreshed={() => void loadNodes()}
      />

      {/* Manual Create/Edit Node Modal */}
      <Modal
        open={nodeModalOpen}
        onClose={() => {
          setNodeModalError(null);
          setNodeModalOpen(false);
        }}
        title={editingNode ? '编辑节点端点' : '手动新增节点'}
        footer={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setNodeModalError(null);
                setNodeModalOpen(false);
              }}
            >
              取消
            </Button>
            <Button variant="primary" size="sm" onClick={handleSaveNode} disabled={saving}>
              {saving ? '保存中...' : '保存节点'}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {nodeModalError ? <AlertBanner tone="danger">{nodeModalError}</AlertBanner> : null}
          <div>
            <label htmlFor="node-name" className="block text-xs font-medium text-slate-700 mb-1">
              节点名称
            </label>
            <Input
              id="node-name"
              value={nodeForm.name}
              onChange={(e) => setNodeForm((f) => ({ ...f, name: e.target.value }))}
              placeholder="例如：Tokyo-01"
            />
          </div>
          <div className="grid grid-cols-3 gap-2.5">
            <div className="col-span-2">
              <label htmlFor="node-host" className="block text-xs font-medium text-slate-700 mb-1">
                主机（域名或 IP）
              </label>
              <Input
                id="node-host"
                value={nodeForm.host}
                onChange={(e) => setNodeForm((f) => ({ ...f, host: e.target.value }))}
                placeholder="jp1.example.com"
                className="font-mono-code"
              />
            </div>
            <div>
              <label htmlFor="node-port" className="block text-xs font-medium text-slate-700 mb-1">
                端口
              </label>
              <Input
                id="node-port"
                type="number"
                min={1}
                max={65535}
                value={nodeForm.port}
                onChange={(e) => setNodeForm((f) => ({ ...f, port: e.target.value }))}
                className="tabular-nums"
              />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <div>
              <label htmlFor="node-sni" className="block text-xs font-medium text-slate-700 mb-1">
                TLS SNI（可选）
              </label>
              <Input
                id="node-sni"
                value={nodeForm.sni}
                onChange={(e) => setNodeForm((f) => ({ ...f, sni: e.target.value }))}
                placeholder="cdn.example.com"
                className="font-mono-code"
              />
            </div>
            <div>
              <label htmlFor="node-proto" className="block text-xs font-medium text-slate-700 mb-1">
                协议标记
              </label>
              <Select
                id="node-proto"
                value={nodeForm.protocolHint}
                onChange={(e) => setNodeForm((f) => ({ ...f, protocolHint: e.target.value }))}
              >
                {DEFAULT_PROTOCOL_HINT_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
                {nodeForm.protocolHint && !DEFAULT_PROTOCOL_HINT_VALUES.has(nodeForm.protocolHint) ? (
                  <option value={nodeForm.protocolHint}>{nodeForm.protocolHint}（原值）</option>
                ) : null}
              </Select>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <div>
              <label htmlFor="node-group" className="block text-xs font-medium text-slate-700 mb-1">
                分组
              </label>
              <Input
                id="node-group"
                value={nodeForm.groupName}
                onChange={(e) => setNodeForm((f) => ({ ...f, groupName: e.target.value }))}
              />
            </div>
            <div>
              <label htmlFor="node-tags" className="block text-xs font-medium text-slate-700 mb-1">
                标签（逗号分隔）
              </label>
              <Input
                id="node-tags"
                value={nodeForm.tagsText}
                onChange={(e) => setNodeForm((f) => ({ ...f, tagsText: e.target.value }))}
              />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <div>
              <label
                htmlFor="node-ip-override"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                IP 协议覆盖
              </label>
              <Select
                id="node-ip-override"
                value={nodeForm.ipVersionOverride}
                onChange={(e) =>
                  setNodeForm((f) => ({
                    ...f,
                    ipVersionOverride: e.target.value as IpVersionOverride,
                  }))
                }
              >
                <option value="auto">自动识别（auto）</option>
                <option value="ipv4">强制 IPv4</option>
                <option value="ipv6">强制 IPv6</option>
                <option value="dual">强制双栈（dual）</option>
              </Select>
            </div>
            <div>
              <label
                htmlFor="node-aux-ports"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                辅助诊断端口（可选，最多 5 个）
              </label>
              <Input
                id="node-aux-ports"
                value={nodeForm.auxPortsText}
                onChange={(e) => setNodeForm((f) => ({ ...f, auxPortsText: e.target.value }))}
                placeholder="例如：22, 80, 443"
                className="font-mono-code"
              />
            </div>
          </div>
          <Switch
            id="node-enabled"
            checked={nodeForm.enabled}
            onChange={(v) => setNodeForm((f) => ({ ...f, enabled: v }))}
            label="启用巡检"
          />
        </div>
      </Modal>

      {/* Subscription Create/Edit Modal */}
      <Modal
        open={subModalOpen}
        onClose={() => {
          setSubModalError(null);
          setSubModalOpen(false);
        }}
        title={editingSub ? '编辑订阅源' : '添加订阅源'}
        subtitle="订阅链接将在服务端使用 AES-256-GCM 加密保存，API 永不回传明文 URL"
        footer={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setSubModalError(null);
                setSubModalOpen(false);
              }}
            >
              取消
            </Button>
            <Button variant="primary" size="sm" onClick={handleSaveSub} disabled={saving}>
              {saving ? '保存中...' : '保存订阅'}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {subModalError ? <AlertBanner tone="danger">{subModalError}</AlertBanner> : null}
          <div>
            <label htmlFor="sub-name" className="block text-xs font-medium text-slate-700 mb-1">
              订阅名称
            </label>
            <Input
              id="sub-name"
              value={subForm.name}
              onChange={(e) => setSubForm((f) => ({ ...f, name: e.target.value }))}
              placeholder="例如：主力机场订阅"
            />
          </div>
          <div>
            <label htmlFor="sub-url" className="block text-xs font-medium text-slate-700 mb-1">
              订阅 URL {editingSub ? '（留空则保持原加密链接不变）' : ''}
            </label>
            <Input
              id="sub-url"
              type="url"
              value={subForm.url}
              onChange={(e) => setSubForm((f) => ({ ...f, url: e.target.value }))}
              placeholder="https://sub.example.com/api/v1/client/subscribe?token=..."
              className="font-mono-code"
            />
          </div>
          <div>
            <label htmlFor="sub-interval" className="block text-xs font-medium text-slate-700 mb-1">
              自动同步周期（分钟，最小 15）
            </label>
            <Input
              id="sub-interval"
              type="number"
              min={15}
              max={10080}
              value={subForm.syncIntervalMin}
              onChange={(e) => setSubForm((f) => ({ ...f, syncIntervalMin: e.target.value }))}
              className="tabular-nums"
            />
          </div>
          <Switch
            id="sub-enabled"
            checked={subForm.enabled}
            onChange={(v) => setSubForm((f) => ({ ...f, enabled: v }))}
            label="启用定时自动同步"
          />
        </div>
      </Modal>
    </div>
  );
}
