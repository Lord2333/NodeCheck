import {
  estimateSystemCost,
  type CheckStrategy,
  type CheckType,
  type CostPlanInput,
  type CostProviderEntryInput,
  type PollingConfig,
  type ProbeGroup,
  type StageProviderEntry,
  type StagesConfig,
  type Thresholds,
} from '@nodecheck/shared';
import { Calculator, CalendarClock, Edit2, Play, Plus, Trash2, TrendingUp } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { CostCalculatorModal } from '../components/CostCalculatorModal';
import { CronVisualEditor } from '../components/CronVisualEditor';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  CardContent,
  Drawer,
  EmptyState,
  Input,
  ProgressBar,
  Select,
  Switch,
} from '../components/ui/primitives';
import {
  api,
  ApiClientError,
  type NodeListItem,
  type NotificationPolicyItem,
  type PlanItem,
  type ProviderAccountItem,
  type TargetSelector,
} from '../lib/api';
import {
  CHECK_TYPE_LABELS,
  estimateCronRunsPerDay,
  formatDateTime,
  formatNumber,
  formatPercent,
  PROBE_GROUP_LABELS,
  PROVIDER_TYPE_LABELS,
  TRAFFIC_LIGHT_META,
} from '../lib/utils';

const ALL_CHECK_TYPES: readonly CheckType[] = ['tcping', 'icmp_ping', 'dns', 'tls_sni'];
const ALL_GROUPS: readonly ProbeGroup[] = ['cn_ct', 'cn_cu', 'cn_cm', 'overseas', 'other'];

function parseNodeIdList(raw: string): string[] {
  return [
    ...new Set(
      raw
        .split(/[,，\s]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  ];
}

interface PlanFormState {
  name: string;
  enabled: boolean;
  targetSelector: TargetSelector;
  targetGroupsText: string;
  targetTagsText: string;
  targetNodeIdsText: string;
  cronExpr: string;
  visualSchedule: Record<string, unknown> | null;
  timezone: string;
  checkStrategy: CheckStrategy;
  enabledCheckTypes: CheckType[];
  stagesConfig: StagesConfig;
  pollingConfig: PollingConfig;
  thresholds: Thresholds;
  overlapPolicy: 'skip' | 'cancel_previous' | 'allow';
  missedRunPolicy: 'coalesce_once' | 'skip_missed';
  notificationPolicyId: string | null;
}

const DEFAULT_FORM: PlanFormState = {
  name: '',
  enabled: true,
  targetSelector: { mode: 'all' },
  targetGroupsText: '',
  targetTagsText: '',
  targetNodeIdsText: '',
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
};

function toCostProviderEntries(
  entries: StageProviderEntry[],
  providerMap: Map<string, ProviderAccountItem>,
): CostProviderEntryInput[] {
  const list: CostProviderEntryInput[] = [];
  for (const entry of entries) {
    const prov = providerMap.get(entry.providerAccountId);
    if (!prov) continue;
    const groupCount = entry.probeSelection.groups?.length || 1;
    const perGroup = entry.probeSelection.limitPerGroup ?? 1;
    list.push({
      type: prov.providerType,
      probesPerRun: Math.max(1, groupCount * perGroup),
      checkTypesCount: Math.max(1, entry.checkTypes.length),
      authenticated: prov.hasCredentials,
    });
  }
  return list;
}

export interface PlansPageProps {
  initialOpenCalculator?: boolean;
}

export function PlansPage({ initialOpenCalculator = false }: PlansPageProps = {}) {
  const [plans, setPlans] = useState<PlanItem[]>([]);
  const [providers, setProviders] = useState<ProviderAccountItem[]>([]);
  const [policies, setPolicies] = useState<NotificationPolicyItem[]>([]);
  const [availableNodes, setAvailableNodes] = useState<NodeListItem[]>([]);
  const [activeNodeCount, setActiveNodeCount] = useState(50);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null);
  const [runningPlanId, setRunningPlanId] = useState<string | null>(null);
  const [calcModalOpen, setCalcModalOpen] = useState(initialOpenCalculator);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [editingPlan, setEditingPlan] = useState<PlanItem | null>(null);
  const [form, setForm] = useState<PlanFormState>(DEFAULT_FORM);
  const [saving, setSaving] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [plansRes, provRes, polRes, nodesRes] = await Promise.all([
        api.plans.list(),
        api.providers.list(),
        api.notifications.listPolicies(),
        api.nodes.list({ limit: 200 }),
      ]);
      setPlans(plansRes.items);
      setProviders(provRes.items);
      setPolicies(polRes.items);
      setAvailableNodes(nodesRes.items);
      setActiveNodeCount(Math.max(1, nodesRes.total || 50));
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '加载检测计划失败',
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const providerMap = useMemo(
    () => new Map(providers.map((p) => [p.id, p])),
    [providers],
  );

  // Live side cost delta calculation for draft plan
  const liveCostComparison = useMemo(() => {
    const planToCostInput = (p: {
      name: string;
      enabled: boolean;
      cronExpr: string;
      checkStrategy: CheckStrategy;
      pollingConfig: PollingConfig;
      stagesConfig: StagesConfig;
    }): CostPlanInput => ({
      name: p.name,
      enabled: p.enabled,
      runsPerDay: estimateCronRunsPerDay(p.cronExpr),
      strategy: p.checkStrategy,
      reviewTriggerRatio: 0.1,
      chunkSize: p.pollingConfig.chunkSize,
      pollIntervalSec: p.pollingConfig.pollIntervalSec,
      maxPollAttempts: p.pollingConfig.maxPollAttempts,
      queueSaverMode: p.pollingConfig.queueSaverMode,
      notifyMsgsPerRun: 1,
      primaryProviders: toCostProviderEntries(p.stagesConfig.primary, providerMap),
      reviewProviders: toCostProviderEntries(p.stagesConfig.review, providerMap),
    });

    const otherPlans = plans
      .filter((p) => !editingPlan || p.id !== editingPlan.id)
      .map(planToCostInput);

    const baseline = estimateSystemCost({
      nodeCount: activeNodeCount,
      dedupRatio: 1,
      cfPlan: 'free',
      retentionDays: 14,
      plans: otherPlans,
    });

    const withDraft = estimateSystemCost({
      nodeCount: activeNodeCount,
      dedupRatio: 1,
      cfPlan: 'free',
      retentionDays: 14,
      plans: [...otherPlans, planToCostInput(form)],
    });

    return {
      runsPerDay: estimateCronRunsPerDay(form.cronExpr),
      baseline,
      withDraft,
      deltaQueuesOps: withDraft.cloudflare.queuesOpsDay - baseline.cloudflare.queuesOpsDay,
      deltaD1Writes: withDraft.cloudflare.d1WritesDay - baseline.cloudflare.d1WritesDay,
      deltaWorkersReq: withDraft.cloudflare.workersReqDay - baseline.cloudflare.workersReqDay,
      deltaBtCreditsDay:
        withDraft.providers.btProbe.dailyCredits - baseline.providers.btProbe.dailyCredits,
    };
  }, [plans, editingPlan, form, activeNodeCount, providerMap]);

  const openCreate = () => {
    setEditingPlan(null);
    setDrawerError(null);
    const firstProv = providers.find((p) => p.enabled);
    setForm({
      ...DEFAULT_FORM,
      stagesConfig: {
        primary: firstProv
          ? [
              {
                providerAccountId: firstProv.id,
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'overseas'], limitPerGroup: 1, ipVersion: 'auto' },
              },
            ]
          : [],
        review: [],
        enableControlCheckOnFailure: true,
      },
    });
    setDrawerOpen(true);
  };

  const openEdit = (plan: PlanItem) => {
    setEditingPlan(plan);
    setDrawerError(null);
    setForm({
      name: plan.name,
      enabled: plan.enabled,
      targetSelector: plan.targetSelector,
      targetGroupsText: (plan.targetSelector.groups ?? []).join(', '),
      targetTagsText: (plan.targetSelector.tags ?? []).join(', '),
      targetNodeIdsText: (plan.targetSelector.nodeIds ?? []).join(', '),
      cronExpr: plan.cronExpr,
      visualSchedule: plan.visualSchedule,
      timezone: plan.timezone,
      checkStrategy: plan.checkStrategy,
      enabledCheckTypes: plan.enabledCheckTypes,
      stagesConfig: plan.stagesConfig,
      pollingConfig: plan.pollingConfig,
      thresholds: plan.thresholds,
      overlapPolicy: plan.overlapPolicy,
      missedRunPolicy: plan.missedRunPolicy,
      notificationPolicyId: plan.notificationPolicyId,
    });
    setDrawerOpen(true);
  };

  const addStageProvider = (stage: 'primary' | 'review') => {
    const fallbackProv = providers[0];
    if (!fallbackProv) return;
    const nextEntry: StageProviderEntry = {
      providerAccountId: fallbackProv.id,
      checkTypes: ['tcping'],
      probeSelection: {
        groups: stage === 'primary' ? ['cn_ct', 'overseas'] : ['cn_ct', 'cn_cu', 'cn_cm', 'overseas'],
        limitPerGroup: 1,
        ipVersion: 'auto',
      },
    };
    setForm((f) => ({
      ...f,
      stagesConfig: {
        ...f.stagesConfig,
        [stage]: [...f.stagesConfig[stage], nextEntry],
      },
    }));
  };

  const updateStageEntry = (
    stage: 'primary' | 'review',
    index: number,
    patch: Partial<StageProviderEntry>,
  ) => {
    setForm((f) => ({
      ...f,
      stagesConfig: {
        ...f.stagesConfig,
        [stage]: f.stagesConfig[stage].map((item, i) => (i === index ? { ...item, ...patch } : item)),
      },
    }));
  };

  const removeStageEntry = (stage: 'primary' | 'review', index: number) => {
    setForm((f) => ({
      ...f,
      stagesConfig: {
        ...f.stagesConfig,
        [stage]: f.stagesConfig[stage].filter((_, i) => i !== index),
      },
    }));
  };

  const handleSave = async () => {
    if (!form.name.trim()) {
      setDrawerError('请填写检测计划名称。');
      return;
    }
    setSaving(true);
    setDrawerError(null);
    setNotice(null);

    const selector: TargetSelector = { mode: form.targetSelector.mode };
    if (selector.mode === 'group') {
      selector.groups = form.targetGroupsText
        .split(/[,，]+/)
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (selector.mode === 'tags') {
      selector.tags = form.targetTagsText
        .split(/[,，]+/)
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (selector.mode === 'nodes') {
      selector.nodeIds = parseNodeIdList(form.targetNodeIdsText);
    }

    const stageCheckTypes = [
      ...new Set([
        ...form.stagesConfig.primary.flatMap((s) => s.checkTypes),
        ...form.stagesConfig.review.flatMap((s) => s.checkTypes),
      ]),
    ];

    const payload = {
      name: form.name.trim(),
      enabled: form.enabled,
      targetSelector: selector,
      cronExpr: form.cronExpr.trim(),
      visualSchedule: form.visualSchedule,
      timezone: form.timezone,
      checkStrategy: form.checkStrategy,
      enabledCheckTypes: stageCheckTypes.length > 0 ? stageCheckTypes : form.enabledCheckTypes,
      stagesConfig: form.stagesConfig,
      pollingConfig: form.pollingConfig,
      thresholds: form.thresholds,
      overlapPolicy: form.overlapPolicy,
      missedRunPolicy: form.missedRunPolicy,
      notificationPolicyId: form.notificationPolicyId || null,
    };

    try {
      if (editingPlan) {
        await api.plans.update(editingPlan.id, payload);
        setNotice({ tone: 'success', text: `检测计划「${payload.name}」已更新。` });
      } else {
        await api.plans.create(payload);
        setNotice({ tone: 'success', text: `检测计划「${payload.name}」已创建。` });
      }
      setDrawerOpen(false);
      await loadAll();
    } catch (err) {
      setDrawerError(err instanceof ApiClientError ? err.message : '保存检测计划失败');
    } finally {
      setSaving(false);
    }
  };

  const handleRunNow = async (plan: PlanItem) => {
    setRunningPlanId(plan.id);
    setNotice(null);
    try {
      const res = await api.plans.runNow(plan.id, {
        mutateHysteresis: true,
        sendNotifications: false,
      });
      setNotice({
        tone: 'success',
        text: `已手动触发「${plan.name}」，批次 ID：${res.batchId}（默认静默不发告警）。`,
      });
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '触发计划失败',
      });
    } finally {
      setRunningPlanId(null);
    }
  };

  const handleToggleEnabled = async (plan: PlanItem) => {
    try {
      await api.plans.update(plan.id, { enabled: !plan.enabled });
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '更新计划状态失败',
      });
    }
  };

  const handleDelete = async (plan: PlanItem) => {
    if (!window.confirm(`确认删除检测计划「${plan.name}」吗？`)) return;
    try {
      await api.plans.remove(plan.id);
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '删除计划失败',
      });
    }
  };

  const renderStageSection = (stage: 'primary' | 'review', title: string, desc: string) => {
    const entries = form.stagesConfig[stage];
    return (
      <div className="rounded-lg border border-[#E2E8F0] p-3.5 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div>
            <div className="text-xs font-semibold text-[#0F172A]">{title}</div>
            <div className="text-[11px] text-slate-500">{desc}</div>
          </div>
          <Button
            variant="outline"
            size="xs"
            disabled={providers.length === 0}
            onClick={() => addStageProvider(stage)}
          >
            <Plus className="h-3 w-3" />
            添加供应商
          </Button>
        </div>

        {entries.length === 0 ? (
          <div className="text-xs text-slate-400 py-2">
            {providers.length === 0
              ? '请先在「设置」中添加至少一个探针供应商。'
              : '暂未配置该阶段探针。'}
          </div>
        ) : (
          <div className="space-y-2.5">
            {entries.map((entry, idx) => (
              <div
                key={`${stage}-${idx}`}
                className="rounded-md border border-[#E2E8F0] bg-slate-50/70 p-2.5 space-y-2"
              >
                <div className="flex items-center gap-2">
                  <Select
                    aria-label={`${title} 供应商`}
                    value={entry.providerAccountId}
                    onChange={(e) =>
                      updateStageEntry(stage, idx, { providerAccountId: e.target.value })
                    }
                    className="flex-1"
                  >
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({PROVIDER_TYPE_LABELS[p.providerType] ?? p.providerType})
                      </option>
                    ))}
                  </Select>
                  <Input
                    type="number"
                    min={1}
                    max={20}
                    aria-label="每组探针数"
                    value={entry.probeSelection.limitPerGroup ?? 1}
                    onChange={(e) =>
                      updateStageEntry(stage, idx, {
                        probeSelection: {
                          ...entry.probeSelection,
                          limitPerGroup: Math.max(1, Number(e.target.value) || 1),
                        },
                      })
                    }
                    className="w-20 tabular-nums"
                    title="每个区域分组选取探针数"
                  />
                  <Button
                    variant="ghost"
                    size="xs"
                    className="text-rose-600"
                    onClick={() => removeStageEntry(stage, idx)}
                    aria-label="移除阶段供应商"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-slate-500 mr-1">分组：</span>
                  {ALL_GROUPS.map((grp) => {
                    const currentGroups = entry.probeSelection.groups ?? [];
                    const selected = currentGroups.includes(grp);
                    return (
                      <button
                        key={grp}
                        type="button"
                        onClick={() => {
                          const next = selected
                            ? currentGroups.filter((g) => g !== grp)
                            : [...currentGroups, grp];
                          updateStageEntry(stage, idx, {
                            probeSelection: { ...entry.probeSelection, groups: next },
                          });
                        }}
                        className={`rounded border px-2 py-0.5 text-[11px] cursor-pointer ${
                          selected
                            ? 'border-[#1D4ED8] bg-blue-50 text-[#1D4ED8] font-medium'
                            : 'border-[#E2E8F0] bg-white text-slate-600'
                        }`}
                      >
                        {PROBE_GROUP_LABELS[grp]}
                      </button>
                    );
                  })}
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-slate-500 mr-1">项目：</span>
                  {ALL_CHECK_TYPES.map((ct) => {
                    const selected = entry.checkTypes.includes(ct);
                    return (
                      <button
                        key={ct}
                        type="button"
                        onClick={() => {
                          const next = selected
                            ? entry.checkTypes.length > 1
                              ? entry.checkTypes.filter((x) => x !== ct)
                              : entry.checkTypes
                            : [...entry.checkTypes, ct];
                          updateStageEntry(stage, idx, { checkTypes: next });
                        }}
                        className={`rounded border px-2 py-0.5 text-[11px] cursor-pointer ${
                          selected
                            ? 'border-emerald-600 bg-emerald-50 text-emerald-700 font-medium'
                            : 'border-[#E2E8F0] bg-white text-slate-600'
                        }`}
                      >
                        {CHECK_TYPE_LABELS[ct]}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    );
  };

  const draftOverallMeta = TRAFFIC_LIGHT_META[liveCostComparison.withDraft.cloudflare.overallStatus];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[#0F172A]">检测计划与分阶段探针编排</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            支持可视化周期与 5 段 Cron 双向编辑、IANA 时区、主检/复核多源探针及实时配额增量预览
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => setCalcModalOpen(true)}>
            <Calculator className="h-3.5 w-3.5" />
            成本计算器
          </Button>
          <Button variant="primary" size="sm" onClick={openCreate}>
            <Plus className="h-3.5 w-3.5" />
            新建检测计划
          </Button>
        </div>
      </div>

      {notice ? <AlertBanner tone={notice.tone}>{notice.text}</AlertBanner> : null}

      {loading && plans.length === 0 ? (
        <div className="py-12 text-center text-xs text-slate-500">正在加载检测计划...</div>
      ) : plans.length === 0 ? (
        <EmptyState
          title="尚未创建定时检测计划"
          description="推荐创建一个每 2 小时运行一次、开启省队列模式的「零成本主计划」。"
          action={
            <Button variant="primary" size="sm" onClick={openCreate}>
              <CalendarClock className="h-3.5 w-3.5" />
              创建第一个检测计划
            </Button>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-3">
          {plans.map((plan) => (
            <Card key={plan.id}>
              <CardContent className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div className="min-w-0 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-[#0F172A]">{plan.name}</span>
                    <Badge tone={plan.enabled ? 'emerald' : 'neutral'}>
                      {plan.enabled ? '运行中' : '已停用'}
                    </Badge>
                    <Badge tone={plan.checkStrategy === 'quota_saver' ? 'cobalt' : 'amber'}>
                      {plan.checkStrategy === 'quota_saver' ? '省额度（异常复核）' : '全量复核'}
                    </Badge>
                    {plan.pollingConfig.queueSaverMode ? (
                      <Badge tone="emerald">省队列模式</Badge>
                    ) : null}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600 tabular-nums">
                    <span className="font-mono-code">
                      Cron: {plan.cronExpr} ({plan.timezone})
                    </span>
                    <span>
                      主检阶段：{plan.stagesConfig.primary.length} 源 · 复核阶段：
                      {plan.stagesConfig.review.length} 源
                    </span>
                    <span>
                      分片 {plan.pollingConfig.chunkSize} · 轮询 {plan.pollingConfig.pollIntervalSec}s
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 tabular-nums">
                    下次执行：{formatDateTime(plan.nextRunAtUtc, plan.timezone)} · 上次执行：
                    {formatDateTime(plan.lastRunAtUtc, plan.timezone)}
                  </div>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={runningPlanId === plan.id}
                    onClick={() => void handleRunNow(plan)}
                  >
                    <Play className="h-3.5 w-3.5" />
                    {runningPlanId === plan.id ? '触发中...' : '立即运行'}
                  </Button>
                  <Button variant="outline" size="xs" onClick={() => openEdit(plan)}>
                    <Edit2 className="h-3.5 w-3.5" />
                    编辑
                  </Button>
                  <Button variant="ghost" size="xs" onClick={() => void handleToggleEnabled(plan)}>
                    {plan.enabled ? '停用' : '启用'}
                  </Button>
                  <Button
                    variant="ghost"
                    size="xs"
                    className="text-rose-600"
                    onClick={() => void handleDelete(plan)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {/* Plan Create/Edit Drawer with Live Cost Delta Side Card */}
      <Drawer
        open={drawerOpen}
        onClose={() => {
          setDrawerError(null);
          setDrawerOpen(false);
        }}
        title={editingPlan ? `编辑计划：${editingPlan.name}` : '新建检测计划'}
        subtitle="调整频率、分片、省队列模式与探针源时，右侧实时显示对 Cloudflare Free 配额的增量影响"
        widthClass="max-w-5xl"
        footer={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setDrawerError(null);
                setDrawerOpen(false);
              }}
            >
              取消
            </Button>
            <Button variant="primary" size="sm" onClick={handleSave} disabled={saving}>
              {saving ? '保存中...' : '保存计划'}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {drawerError ? <AlertBanner tone="danger">{drawerError}</AlertBanner> : null}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Left Form */}
            <div className="lg:col-span-8 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label htmlFor="plan-name" className="block text-xs font-medium text-slate-700 mb-1">
                    计划名称
                  </label>
                  <Input
                    id="plan-name"
                    value={form.name}
                    onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
                    placeholder="例如：主力节点每 2 小时巡检"
                  />
                </div>
                <div>
                  <label htmlFor="plan-target-mode" className="block text-xs font-medium text-slate-700 mb-1">
                    目标节点范围
                  </label>
                  <Select
                    id="plan-target-mode"
                    value={form.targetSelector.mode}
                    onChange={(e) =>
                      setForm((f) => ({
                        ...f,
                        targetSelector: {
                          ...f.targetSelector,
                          mode: e.target.value as TargetSelector['mode'],
                        },
                      }))
                    }
                  >
                    <option value="all">全部已启用节点</option>
                    <option value="group">按分组筛选</option>
                    <option value="tags">按标签筛选</option>
                    <option value="nodes">按指定节点筛选</option>
                  </Select>
                </div>
              </div>

              {form.targetSelector.mode === 'group' ? (
                <div>
                  <label htmlFor="plan-groups" className="block text-xs font-medium text-slate-700 mb-1">
                    目标分组名称（逗号分隔）
                  </label>
                  <Input
                    id="plan-groups"
                    value={form.targetGroupsText}
                    onChange={(e) => setForm((f) => ({ ...f, targetGroupsText: e.target.value }))}
                    placeholder="主力亚太, 欧美备用"
                  />
                </div>
              ) : null}

              {form.targetSelector.mode === 'tags' ? (
                <div>
                  <label htmlFor="plan-tags" className="block text-xs font-medium text-slate-700 mb-1">
                    目标标签（逗号分隔）
                  </label>
                  <Input
                    id="plan-tags"
                    value={form.targetTagsText}
                    onChange={(e) => setForm((f) => ({ ...f, targetTagsText: e.target.value }))}
                    placeholder="jp, reality"
                  />
                </div>
              ) : null}

              {form.targetSelector.mode === 'nodes' ? (
                <div className="space-y-2">
                  <div>
                    <label htmlFor="plan-node-ids" className="block text-xs font-medium text-slate-700 mb-1">
                      目标节点 ID（逗号分隔）
                    </label>
                    <Input
                      id="plan-node-ids"
                      value={form.targetNodeIdsText}
                      onChange={(e) => setForm((f) => ({ ...f, targetNodeIdsText: e.target.value }))}
                      placeholder="node_1, node_2"
                      className="font-mono-code"
                    />
                  </div>
                  {availableNodes.length > 0 ? (
                    <div className="rounded-md border border-[#E2E8F0] bg-slate-50/70 p-2.5 max-h-40 overflow-y-auto space-y-1">
                      <div className="text-[11px] font-medium text-slate-500 mb-1">
                        快速勾选节点（已选 {parseNodeIdList(form.targetNodeIdsText).length} 个）
                      </div>
                      {availableNodes.map((n) => {
                        const selectedIds = parseNodeIdList(form.targetNodeIdsText);
                        const checked = selectedIds.includes(n.id);
                        return (
                          <label
                            key={n.id}
                            className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer py-0.5"
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => {
                                const nextIds = checked
                                  ? selectedIds.filter((id) => id !== n.id)
                                  : [...selectedIds, n.id];
                                setForm((f) => ({
                                  ...f,
                                  targetNodeIdsText: nextIds.join(', '),
                                  targetSelector: {
                                    ...f.targetSelector,
                                    mode: 'nodes',
                                    nodeIds: nextIds,
                                  },
                                }));
                              }}
                              className="h-3.5 w-3.5 accent-[#1D4ED8] cursor-pointer"
                            />
                            <span className="font-medium text-[#0F172A] truncate">{n.name}</span>
                            <span className="font-mono-code text-[11px] text-slate-400 truncate">
                              {n.endpointKey}
                            </span>
                          </label>
                        );
                      })}
                    </div>
                  ) : null}
                </div>
              ) : null}

            {/* Bidirectional Cron Visual Editor */}
            <CronVisualEditor
              cronExpr={form.cronExpr}
              timezone={form.timezone}
              onChangeCron={(cronExpr, visualSchedule) =>
                setForm((f) => ({ ...f, cronExpr, visualSchedule }))
              }
              onChangeTimezone={(timezone) => setForm((f) => ({ ...f, timezone }))}
            />

            {/* Primary & Review Multi-Provider Stages */}
            {renderStageSection(
              'primary',
              '主检阶段（Primary Stage）',
              '每轮定时触发时执行，建议使用 Globalping 免费额度或自建哨兵探针',
            )}
            {renderStageSection(
              'review',
              '复核阶段（Review Stage）',
              '在省额度模式下仅对主检异常节点触发，建议使用自建三网或宝塔拨测复核',
            )}

            <Switch
              id="plan-control-check"
              checked={form.stagesConfig.enableControlCheckOnFailure}
              onChange={(v) =>
                setForm((f) => ({
                  ...f,
                  stagesConfig: { ...f.stagesConfig, enableControlCheckOnFailure: v },
                }))
              }
              label="异常时启用对照目标验证（防探针局部断网误报）"
            />

            {/* Strategy, Polling & Chunking */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 rounded-lg border border-[#E2E8F0] p-3.5">
              <div>
                <label htmlFor="plan-strategy" className="block text-xs text-slate-600 mb-1">
                  复核策略
                </label>
                <Select
                  id="plan-strategy"
                  value={form.checkStrategy}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, checkStrategy: e.target.value as CheckStrategy }))
                  }
                >
                  <option value="quota_saver">省额度（仅异常复核）</option>
                  <option value="full">全量复核</option>
                </Select>
              </div>
              <div>
                <label htmlFor="plan-chunk" className="block text-xs text-slate-600 mb-1">
                  分片大小（1–15）
                </label>
                <Input
                  id="plan-chunk"
                  type="number"
                  min={1}
                  max={15}
                  value={form.pollingConfig.chunkSize}
                  onChange={(e) =>
                    setForm((f) => ({
                      ...f,
                      pollingConfig: {
                        ...f.pollingConfig,
                        chunkSize: Math.max(1, Math.min(15, Number(e.target.value) || 8)),
                      },
                    }))
                  }
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="plan-poll-sec" className="block text-xs text-slate-600 mb-1">
                  轮询间隔（秒）
                </label>
                <Input
                  id="plan-poll-sec"
                  type="number"
                  min={1}
                  max={300}
                  value={form.pollingConfig.pollIntervalSec}
                  onChange={(e) =>
                    setForm((f) => ({
                      ...f,
                      pollingConfig: {
                        ...f.pollingConfig,
                        pollIntervalSec: Math.max(1, Number(e.target.value) || 15),
                      },
                    }))
                  }
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="plan-max-poll" className="block text-xs text-slate-600 mb-1">
                  最大轮询次数
                </label>
                <Input
                  id="plan-max-poll"
                  type="number"
                  min={1}
                  max={60}
                  value={form.pollingConfig.maxPollAttempts}
                  onChange={(e) =>
                    setForm((f) => ({
                      ...f,
                      pollingConfig: {
                        ...f.pollingConfig,
                        maxPollAttempts: Math.max(1, Number(e.target.value) || 10),
                      },
                    }))
                  }
                  className="tabular-nums"
                />
              </div>
              <div className="col-span-2 sm:col-span-4">
                <Switch
                  id="plan-queue-saver"
                  checked={form.pollingConfig.queueSaverMode}
                  onChange={(v) =>
                    setForm((f) => ({
                      ...f,
                      pollingConfig: { ...f.pollingConfig, queueSaverMode: v },
                    }))
                  }
                  label="开启省队列模式（轮询间隔 ≥ 60s 时由 Cron 驱动，轮询队列消息 = 0）"
                />
              </div>
            </div>

            {/* Overlap, Missed Run & Notification Policy */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label htmlFor="plan-overlap" className="block text-xs text-slate-600 mb-1">
                  防重叠策略
                </label>
                <Select
                  id="plan-overlap"
                  value={form.overlapPolicy}
                  onChange={(e) =>
                    setForm((f) => ({
                      ...f,
                      overlapPolicy: e.target.value as PlanFormState['overlapPolicy'],
                    }))
                  }
                >
                  <option value="skip">跳过本轮（skip）</option>
                  <option value="cancel_previous">取消旧批次（cancel_previous）</option>
                  <option value="allow">允许并行（allow）</option>
                </Select>
              </div>
              <div>
                <label htmlFor="plan-missed" className="block text-xs text-slate-600 mb-1">
                  漏跑补偿策略
                </label>
                <Select
                  id="plan-missed"
                  value={form.missedRunPolicy}
                  onChange={(e) =>
                    setForm((f) => ({
                      ...f,
                      missedRunPolicy: e.target.value as 'coalesce_once' | 'skip_missed',
                    }))
                  }
                >
                  <option value="coalesce_once">合并补跑 1 次（coalesce_once）</option>
                  <option value="skip_missed">跳过漏跑（skip_missed）</option>
                </Select>
              </div>
              <div>
                <label htmlFor="plan-notify-policy" className="block text-xs text-slate-600 mb-1">
                  绑定通知策略
                </label>
                <Select
                  id="plan-notify-policy"
                  value={form.notificationPolicyId ?? ''}
                  onChange={(e) =>
                    setForm((f) => ({
                      ...f,
                      notificationPolicyId: e.target.value || null,
                    }))
                  }
                >
                  <option value="">不发送通知</option>
                  {policies.map((pol) => (
                    <option key={pol.id} value={pol.id}>
                      {pol.name}
                    </option>
                  ))}
                </Select>
              </div>
            </div>

            <Switch
              id="plan-enabled"
              checked={form.enabled}
              onChange={(v) => setForm((f) => ({ ...f, enabled: v }))}
              label="启用该检测计划"
            />
          </div>

          {/* Right Live Cost Delta Sidebar */}
          <div className="lg:col-span-4">
            <div className="sticky top-0 rounded-lg border border-[#E2E8F0] bg-slate-50/80 p-4 space-y-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-[#0F172A]">
                  <TrendingUp className="h-4 w-4 text-[#1D4ED8]" />
                  实时配额与成本增量
                </div>
                <span
                  className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${draftOverallMeta.badgeClass}`}
                >
                  {draftOverallMeta.shortLabel}
                </span>
              </div>

              <div className="text-[11px] text-slate-500 tabular-nums">
                基于当前 {activeNodeCount} 个节点 · 本计划估算约{' '}
                <strong className="text-[#0F172A]">{liveCostComparison.runsPerDay} 次/天</strong>
              </div>

              <div className="space-y-2.5 text-xs tabular-nums">
                <div className="rounded-md border border-[#E2E8F0] bg-white p-2.5 space-y-1">
                  <div className="flex justify-between">
                    <span className="text-slate-600">Queues 日操作增量</span>
                    <span className="font-semibold text-[#1D4ED8]">
                      +{formatNumber(Math.round(liveCostComparison.deltaQueuesOps))} ops/天
                    </span>
                  </div>
                  <div className="flex justify-between text-[11px] text-slate-500">
                    <span>保存后总占用（Free 10k）</span>
                    <span>{formatPercent(liveCostComparison.withDraft.cloudflare.queuesPct)}</span>
                  </div>
                  <ProgressBar
                    pct={liveCostComparison.withDraft.cloudflare.queuesPct}
                    barClass={
                      TRAFFIC_LIGHT_META[liveCostComparison.withDraft.cloudflare.queuesStatus]
                        .barClass
                    }
                  />
                </div>

                <div className="rounded-md border border-[#E2E8F0] bg-white p-2.5 space-y-1">
                  <div className="flex justify-between">
                    <span className="text-slate-600">D1 日写入增量</span>
                    <span className="font-semibold text-[#0F172A]">
                      +{formatNumber(Math.round(liveCostComparison.deltaD1Writes))} 行/天
                    </span>
                  </div>
                  <div className="flex justify-between text-[11px] text-slate-500">
                    <span>保存后总占用（Free 100k）</span>
                    <span>
                      {formatPercent(liveCostComparison.withDraft.cloudflare.d1WritesPct)}
                    </span>
                  </div>
                  <ProgressBar
                    pct={liveCostComparison.withDraft.cloudflare.d1WritesPct}
                    barClass={
                      TRAFFIC_LIGHT_META[liveCostComparison.withDraft.cloudflare.d1WritesStatus]
                        .barClass
                    }
                  />
                </div>

                <div className="rounded-md border border-[#E2E8F0] bg-white p-2.5 space-y-1">
                  <div className="flex justify-between">
                    <span className="text-slate-600">Globalping 速率占用</span>
                    <span className="font-semibold text-[#0F172A]">
                      {formatPercent(liveCostComparison.withDraft.providers.globalping.utilizationPct)}
                    </span>
                  </div>
                  <div className="flex justify-between text-[11px] text-slate-500">
                    <span>宝塔新增日点数</span>
                    <span>+{formatNumber(Math.round(liveCostComparison.deltaBtCreditsDay))} 次/天</span>
                  </div>
                </div>
              </div>

              {liveCostComparison.withDraft.suggestions.length > 0 ? (
                <AlertBanner tone="warning" title="配额提示">
                  <ul className="list-disc pl-3.5 space-y-0.5">
                    {liveCostComparison.withDraft.suggestions.slice(0, 3).map((s, idx) => (
                      <li key={idx}>{s}</li>
                    ))}
                  </ul>
                </AlertBanner>
              ) : (
                <div className="text-[11px] text-emerald-700 bg-emerald-50 border border-emerald-200 rounded px-2.5 py-2">
                  保存后仍在 Cloudflare Free 绿灯安全范围内。
                </div>
              )}
            </div>
          </div>
          </div>
        </div>
      </Drawer>

      <CostCalculatorModal
        open={calcModalOpen}
        onClose={() => setCalcModalOpen(false)}
        onPresetApplied={(text) => setNotice({ tone: 'success', text })}
      />
    </div>
  );
}
