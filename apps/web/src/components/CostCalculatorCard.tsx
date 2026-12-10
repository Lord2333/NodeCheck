import {
  DEFAULT_GFW_BLOCK_DIAGNOSE_RATIO,
  estimateSystemCost,
  ZERO_COST_RECOMMENDED_PRESET,
  type CfPlan,
  type CheckStrategy,
  type CostEstimateInput,
  type CostEstimateOutput,
  type CostProviderEntryInput,
  type DualStackPolicy,
} from '@nodecheck/shared';
import { Calculator, Lightbulb, Sparkles } from 'lucide-react';
import { useMemo, useState } from 'react';
import { formatNumber, formatPercent, TRAFFIC_LIGHT_META } from '../lib/utils';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Input,
  ProgressBar,
  Select,
  Switch,
} from './ui/primitives';

export interface CostCalculatorCardProps {
  initialNodeCount?: number;
  initialDedupRatio?: number;
  initialCfPlan?: CfPlan;
  initialRetentionDays?: number;
  initialPollIntervalSec?: number;
  initialChunkSize?: number;
  initialQueueSaverMode?: boolean;
  initialDualStackNodeRatio?: number;
  initialDualStackPolicy?: DualStackPolicy;
  initialGfwBlockDiagnoseRatio?: number;
  embedded?: boolean;
  onApplyPreset?: (preset: CostEstimateInput) => void;
}

export function CostCalculatorCard({
  initialNodeCount = 50,
  initialDedupRatio = 1,
  initialCfPlan = 'free',
  initialRetentionDays = 14,
  initialPollIntervalSec = 15,
  initialChunkSize = 8,
  initialQueueSaverMode = false,
  initialDualStackNodeRatio = 0,
  initialDualStackPolicy = 'dual_both',
  initialGfwBlockDiagnoseRatio = DEFAULT_GFW_BLOCK_DIAGNOSE_RATIO,
  embedded = false,
  onApplyPreset,
}: CostCalculatorCardProps) {
  const [nodeCount, setNodeCount] = useState<number>(initialNodeCount);
  const [dedupRatio, setDedupRatio] = useState<number>(initialDedupRatio);
  const [cfPlan, setCfPlan] = useState<CfPlan>(initialCfPlan);
  const [runsPerDay, setRunsPerDay] = useState<number>(24);
  const [strategy, setStrategy] = useState<CheckStrategy>('quota_saver');
  const [reviewTriggerRatio, setReviewTriggerRatio] = useState<number>(0.1);
  const [pollIntervalSec, setPollIntervalSec] = useState<number>(initialPollIntervalSec);
  const [chunkSize, setChunkSize] = useState<number>(initialChunkSize);
  const [maxPollAttempts, setMaxPollAttempts] = useState<number>(10);
  const [queueSaverMode, setQueueSaverMode] = useState<boolean>(initialQueueSaverMode);
  const [retentionDays, setRetentionDays] = useState<number>(initialRetentionDays);
  const [dualStackNodeRatio, setDualStackNodeRatio] = useState<number>(initialDualStackNodeRatio);
  const [dualStackPolicy, setDualStackPolicy] = useState<DualStackPolicy>(initialDualStackPolicy);
  const [gfwBlockDiagnoseRatio, setGfwBlockDiagnoseRatio] = useState<number>(
    initialGfwBlockDiagnoseRatio,
  );

  // Provider parameters
  const [gpAuthenticated, setGpAuthenticated] = useState<boolean>(true);
  const [gpProbesPerRun, setGpProbesPerRun] = useState<number>(1);
  const [shPrimaryProbes, setShPrimaryProbes] = useState<number>(1);
  const [shReviewProbes, setShReviewProbes] = useState<number>(3);
  const [btProbesPerRun, setBtProbesPerRun] = useState<number>(0);
  const [btFreeQuotaMonthly, setBtFreeQuotaMonthly] = useState<number>(1000);
  const [btUnitPrice, setBtUnitPrice] = useState<number>(0.01);
  const [presetAppliedNotice, setPresetAppliedNotice] = useState(false);

  const estimateInput: CostEstimateInput = useMemo(() => {
    const primaryProviders: CostProviderEntryInput[] = [];
    const reviewProviders: CostProviderEntryInput[] = [];

    if (gpProbesPerRun > 0) {
      primaryProviders.push({
        type: 'globalping',
        probesPerRun: gpProbesPerRun,
        checkTypesCount: 1,
        avgFinishSec: 8,
        authenticated: gpAuthenticated,
      });
    }
    if (shPrimaryProbes > 0) {
      primaryProviders.push({
        type: 'self_hosted',
        probesPerRun: shPrimaryProbes,
        checkTypesCount: 1,
      });
    }
    if (shReviewProbes > 0) {
      reviewProviders.push({
        type: 'self_hosted',
        probesPerRun: shReviewProbes,
        checkTypesCount: 2,
      });
    }
    if (btProbesPerRun > 0) {
      reviewProviders.push({
        type: 'bt_probe',
        probesPerRun: btProbesPerRun,
        checkTypesCount: 1,
        avgFinishSec: 25,
        freeQuotaMonthly: btFreeQuotaMonthly,
        unitPrice: btUnitPrice,
        currency: 'CNY',
      });
    }

    return {
      nodeCount: Math.max(0, Math.round(Number.isFinite(nodeCount) ? nodeCount : 0)),
      dedupRatio: Math.min(1, Math.max(0.05, Number.isFinite(dedupRatio) ? dedupRatio : 1)),
      cfPlan,
      retentionDays: Math.min(365, Math.max(1, Math.round(Number.isFinite(retentionDays) ? retentionDays : 14))),
      avgUiReqDay: 200,
      warnPct: 60,
      dangerPct: 85,
      dualStackNodeRatio: Math.min(
        1,
        Math.max(0, Number.isFinite(dualStackNodeRatio) ? dualStackNodeRatio : 0),
      ),
      dualStackPolicy,
      gfwBlockDiagnoseRatio: Math.min(
        1,
        Math.max(
          0,
          Number.isFinite(gfwBlockDiagnoseRatio)
            ? gfwBlockDiagnoseRatio
            : DEFAULT_GFW_BLOCK_DIAGNOSE_RATIO,
        ),
      ),
      plans: [
        {
          name: '实时测算计划',
          enabled: true,
          runsPerDay: Math.min(1440, Math.max(0, Number.isFinite(runsPerDay) ? runsPerDay : 0)),
          strategy,
          reviewTriggerRatio: Math.min(1, Math.max(0, Number.isFinite(reviewTriggerRatio) ? reviewTriggerRatio : 0.1)),
          chunkSize: Math.min(100, Math.max(1, Math.round(Number.isFinite(chunkSize) ? chunkSize : 8))),
          pollIntervalSec: Math.min(3600, Math.max(1, Number.isFinite(pollIntervalSec) ? pollIntervalSec : 15)),
          maxPollAttempts: Math.min(120, Math.max(1, Math.round(Number.isFinite(maxPollAttempts) ? maxPollAttempts : 10))),
          queueSaverMode,
          notifyMsgsPerRun: 1,
          primaryProviders,
          reviewProviders,
        },
      ],
    };
  }, [
    nodeCount,
    dedupRatio,
    cfPlan,
    retentionDays,
    dualStackNodeRatio,
    dualStackPolicy,
    gfwBlockDiagnoseRatio,
    runsPerDay,
    strategy,
    reviewTriggerRatio,
    chunkSize,
    pollIntervalSec,
    maxPollAttempts,
    queueSaverMode,
    gpProbesPerRun,
    gpAuthenticated,
    shPrimaryProbes,
    shReviewProbes,
    btProbesPerRun,
    btFreeQuotaMonthly,
    btUnitPrice,
  ]);

  const estimate: CostEstimateOutput = useMemo(
    () => estimateSystemCost(estimateInput),
    [estimateInput],
  );

  const handleApplyZeroCostPreset = () => {
    const presetPlan = ZERO_COST_RECOMMENDED_PRESET.plans?.[0];
    setCfPlan(ZERO_COST_RECOMMENDED_PRESET.cfPlan ?? 'free');
    setRetentionDays(ZERO_COST_RECOMMENDED_PRESET.retentionDays ?? 14);
    if (presetPlan) {
      setRunsPerDay(presetPlan.runsPerDay);
      setStrategy(presetPlan.strategy ?? 'quota_saver');
      setReviewTriggerRatio(presetPlan.reviewTriggerRatio ?? 0.1);
      setChunkSize(presetPlan.chunkSize ?? 10);
      setPollIntervalSec(presetPlan.pollIntervalSec ?? 60);
      setMaxPollAttempts(presetPlan.maxPollAttempts ?? 5);
      setQueueSaverMode(presetPlan.queueSaverMode ?? true);
    }
    setGpAuthenticated(true);
    setGpProbesPerRun(1);
    setShPrimaryProbes(1);
    setShReviewProbes(3);
    setBtProbesPerRun(0);
    setPresetAppliedNotice(true);
    onApplyPreset?.({
      ...ZERO_COST_RECOMMENDED_PRESET,
      nodeCount,
      dedupRatio,
      dualStackNodeRatio,
      gfwBlockDiagnoseRatio,
    });
  };

  const overallMeta = TRAFFIC_LIGHT_META[estimate.cloudflare.overallStatus];
  const gpMeta = TRAFFIC_LIGHT_META[estimate.providers.globalping.status];

  const cfMetrics = [
    {
      key: 'queues',
      label: 'Queues 日操作数',
      value: `${formatNumber(Math.round(estimate.cloudflare.queuesOpsDay))} ops/天`,
      limit: `${formatNumber(estimate.cloudflare.queuesLimit)} ops/天`,
      pct: estimate.cloudflare.queuesPct,
      status: estimate.cloudflare.queuesStatus,
      testId: 'queues-ops-value',
    },
    {
      key: 'd1Writes',
      label: 'D1 日写入行数（含清理放大）',
      value: `${formatNumber(Math.round(estimate.cloudflare.d1WritesDay))} 行/天`,
      limit: `${formatNumber(estimate.cloudflare.d1WritesLimit)} 行/天`,
      pct: estimate.cloudflare.d1WritesPct,
      status: estimate.cloudflare.d1WritesStatus,
    },
    {
      key: 'workersReq',
      label: 'Workers 日请求数',
      value: `${formatNumber(Math.round(estimate.cloudflare.workersReqDay))} 次/天`,
      limit: `${formatNumber(estimate.cloudflare.workersReqLimit)} 次/天`,
      pct: estimate.cloudflare.workersReqPct,
      status: estimate.cloudflare.workersReqStatus,
    },
    {
      key: 'd1Storage',
      label: 'D1 稳态存储预估',
      value: `${formatNumber(estimate.cloudflare.d1StorageMb, 2)} MB`,
      limit: `${formatNumber(estimate.cloudflare.d1StorageLimitMb)} MB`,
      pct: estimate.cloudflare.d1StoragePct,
      status: estimate.cloudflare.d1StorageStatus,
    },
  ];

  const parseNum = (raw: string, fallback: number): number => {
    const n = Number(raw);
    return Number.isFinite(n) ? n : fallback;
  };

  const headerActions = (
    <div className="flex flex-wrap items-center gap-2">
      <span
        data-testid="cf-overall-badge"
        className={`inline-flex items-center rounded-md border px-2.5 py-1 text-xs font-semibold ${overallMeta.badgeClass}`}
      >
        CF 综合状态：{overallMeta.label}
      </span>
      <Button variant="primary" size="sm" onClick={handleApplyZeroCostPreset}>
        <Sparkles className="h-3.5 w-3.5" />
        一键套用：零成本推荐参数
      </Button>
    </div>
  );

  const body = (
    <>
      {presetAppliedNotice ? (
        <AlertBanner tone="success">
          已套用零成本推荐参数（Workers Free · 每 2 小时 · quota_saver · 分片 10 · 60s 省队列模式 · 14 天保留）。
        </AlertBanner>
      ) : null}

      {/* Interactive Parameter Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-6 space-y-4">
            <div className="text-xs font-semibold text-slate-700 border-b border-[#E2E8F0] pb-1.5">
              巡检规模与 Cloudflare 队列参数
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
              <div>
                <label htmlFor="calc-node-count" className="block text-xs text-slate-600 mb-1">
                  节点总数
                </label>
                <Input
                  id="calc-node-count"
                  type="number"
                  min={0}
                  max={5000}
                  value={nodeCount}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setNodeCount(parseNum(e.target.value, 0));
                  }}
                  className="tabular-nums"
                />
              </div>

              <div>
                <label htmlFor="calc-dedup-ratio" className="block text-xs text-slate-600 mb-1">
                  去重比例（0.1–1）
                </label>
                <Input
                  id="calc-dedup-ratio"
                  type="number"
                  step={0.05}
                  min={0.1}
                  max={1}
                  value={dedupRatio}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setDedupRatio(parseNum(e.target.value, 1));
                  }}
                  className="tabular-nums"
                />
              </div>

              <div>
                <label htmlFor="calc-cf-plan" className="block text-xs text-slate-600 mb-1">
                  Cloudflare 套餐
                </label>
                <Select
                  id="calc-cf-plan"
                  value={cfPlan}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setCfPlan(e.target.value as CfPlan);
                  }}
                >
                  <option value="free">Workers Free（免费）</option>
                  <option value="paid">Workers Paid（$5/月）</option>
                </Select>
              </div>

              <div>
                <label htmlFor="calc-runs-day" className="block text-xs text-slate-600 mb-1">
                  每日检测轮次
                </label>
                <Input
                  id="calc-runs-day"
                  type="number"
                  min={0}
                  max={1440}
                  value={runsPerDay}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setRunsPerDay(parseNum(e.target.value, 12));
                  }}
                  className="tabular-nums"
                />
              </div>

              <div>
                <label htmlFor="calc-poll-interval" className="block text-xs text-slate-600 mb-1">
                  轮询间隔（秒）
                </label>
                <Input
                  id="calc-poll-interval"
                  type="number"
                  min={1}
                  max={300}
                  value={pollIntervalSec}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setPollIntervalSec(parseNum(e.target.value, 15));
                  }}
                  className="tabular-nums"
                />
              </div>

              <div>
                <label htmlFor="calc-chunk-size" className="block text-xs text-slate-600 mb-1">
                  分片大小（chunkSize）
                </label>
                <Input
                  id="calc-chunk-size"
                  type="number"
                  min={1}
                  max={15}
                  value={chunkSize}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setChunkSize(parseNum(e.target.value, 8));
                  }}
                  className="tabular-nums"
                />
              </div>

              <div>
                <label htmlFor="calc-strategy" className="block text-xs text-slate-600 mb-1">
                  检测策略
                </label>
                <Select
                  id="calc-strategy"
                  value={strategy}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setStrategy(e.target.value as CheckStrategy);
                  }}
                >
                  <option value="quota_saver">省额度模式（仅异常复核）</option>
                  <option value="full">全量模式（每轮全复核）</option>
                </Select>
              </div>

              <div>
                <label htmlFor="calc-review-ratio" className="block text-xs text-slate-600 mb-1">
                  预计异常复核率
                </label>
                <Input
                  id="calc-review-ratio"
                  type="number"
                  step={0.05}
                  min={0}
                  max={1}
                  value={reviewTriggerRatio}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setReviewTriggerRatio(parseNum(e.target.value, 0.1));
                  }}
                  className="tabular-nums"
                />
              </div>

              <div>
                <label htmlFor="calc-retention-days" className="block text-xs text-slate-600 mb-1">
                  明细保留天数
                </label>
                <Input
                  id="calc-retention-days"
                  type="number"
                  min={1}
                  max={365}
                  value={retentionDays}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setRetentionDays(parseNum(e.target.value, 14));
                  }}
                  className="tabular-nums"
                />
              </div>

              <div>
                <label
                  htmlFor="calc-dual-stack-ratio"
                  className="block text-xs text-slate-600 mb-1"
                >
                  双栈节点占比（0–1）
                </label>
                <Input
                  id="calc-dual-stack-ratio"
                  type="number"
                  step={0.05}
                  min={0}
                  max={1}
                  value={dualStackNodeRatio}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setDualStackNodeRatio(parseNum(e.target.value, 0));
                  }}
                  className="tabular-nums"
                />
              </div>

              <div>
                <label
                  htmlFor="calc-dual-stack-policy"
                  className="block text-xs text-slate-600 mb-1"
                >
                  双栈巡检策略
                </label>
                <Select
                  id="calc-dual-stack-policy"
                  value={dualStackPolicy}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setDualStackPolicy(e.target.value as DualStackPolicy);
                  }}
                >
                  <option value="dual_both">双栈并行（2× 任务）</option>
                  <option value="prefer_ipv4">优先 IPv4（1× 任务）</option>
                  <option value="prefer_ipv6">优先 IPv6（1× 任务）</option>
                </Select>
              </div>

              <div>
                <label
                  htmlFor="calc-gfw-diag-ratio"
                  className="block text-xs text-slate-600 mb-1"
                >
                  被墙二级诊断比例（0–1）
                </label>
                <Input
                  id="calc-gfw-diag-ratio"
                  type="number"
                  step={0.01}
                  min={0}
                  max={1}
                  value={gfwBlockDiagnoseRatio}
                  onChange={(e) => {
                    setPresetAppliedNotice(false);
                    setGfwBlockDiagnoseRatio(parseNum(e.target.value, 0.05));
                  }}
                  className="tabular-nums"
                />
              </div>
            </div>

            <div className="rounded-md border border-[#E2E8F0] bg-slate-50/70 p-3 space-y-2.5">
              <Switch
                id="calc-queue-saver"
                checked={queueSaverMode}
                onChange={(checked) => {
                  setPresetAppliedNotice(false);
                  setQueueSaverMode(checked);
                }}
                label="省队列模式（Cron 延迟轮询，轮询 Queues 操作 = 0）"
                description="当轮询间隔 ≥ 60 秒时由每分钟 Cron 直接驱动轮询，大幅节省 Cloudflare Free 10,000 ops/天 配额。"
              />
              <Switch
                id="calc-gp-auth"
                checked={gpAuthenticated}
                onChange={(checked) => {
                  setPresetAppliedNotice(false);
                  setGpAuthenticated(checked);
                }}
                label="Globalping 已绑定免费 GitHub Token（500 tests/h）"
                description="未认证上限为 250 tests/h，绑定免费 Token 后翻倍至 500 tests/h。"
              />
            </div>

            <div className="text-xs font-semibold text-slate-700 border-b border-[#E2E8F0] pb-1.5">
              探针来源与商业单价参数
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
              <div>
                <label htmlFor="calc-gp-probes" className="block text-xs text-slate-600 mb-1">
                  Globalping 探针数
                </label>
                <Input
                  id="calc-gp-probes"
                  type="number"
                  min={0}
                  max={20}
                  value={gpProbesPerRun}
                  onChange={(e) => setGpProbesPerRun(parseNum(e.target.value, 1))}
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="calc-sh-primary" className="block text-xs text-slate-600 mb-1">
                  自建主检探针数
                </label>
                <Input
                  id="calc-sh-primary"
                  type="number"
                  min={0}
                  max={20}
                  value={shPrimaryProbes}
                  onChange={(e) => setShPrimaryProbes(parseNum(e.target.value, 1))}
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="calc-sh-review" className="block text-xs text-slate-600 mb-1">
                  自建复核探针数
                </label>
                <Input
                  id="calc-sh-review"
                  type="number"
                  min={0}
                  max={20}
                  value={shReviewProbes}
                  onChange={(e) => setShReviewProbes(parseNum(e.target.value, 3))}
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="calc-bt-probes" className="block text-xs text-slate-600 mb-1">
                  宝塔单轮探针数
                </label>
                <Input
                  id="calc-bt-probes"
                  type="number"
                  min={0}
                  max={30}
                  value={btProbesPerRun}
                  onChange={(e) => setBtProbesPerRun(parseNum(e.target.value, 0))}
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="calc-bt-free" className="block text-xs text-slate-600 mb-1">
                  宝塔月免费额度（次）
                </label>
                <Input
                  id="calc-bt-free"
                  type="number"
                  min={0}
                  value={btFreeQuotaMonthly}
                  onChange={(e) => setBtFreeQuotaMonthly(parseNum(e.target.value, 0))}
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="calc-bt-price" className="block text-xs text-slate-600 mb-1">
                  宝塔单价（CNY/次）
                </label>
                <Input
                  id="calc-bt-price"
                  type="number"
                  step={0.001}
                  min={0}
                  value={btUnitPrice}
                  onChange={(e) => setBtUnitPrice(parseNum(e.target.value, 0))}
                  className="tabular-nums"
                />
              </div>
            </div>
          </div>

          {/* Live Dual-Dimension Results */}
          <div className="lg:col-span-6 space-y-4">
            {/* Dimension 1: Cloudflare Quota */}
            <div className="rounded-lg border border-[#E2E8F0] p-4 space-y-3 bg-slate-50/40">
              <div className="flex items-center justify-between">
                <div>
                  <h4 className="text-xs font-semibold text-[#0F172A]">
                    维度一：Cloudflare {cfPlan === 'free' ? 'Free 每日免费配额' : 'Paid 包含额度'}占用
                  </h4>
                  <p className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                    去重后有效目标：{estimate.cloudflare.effectiveTargets} 个 · 每日消息合计：
                    {formatNumber(Math.round(estimate.cloudflare.msgsDay))} 条（提交{' '}
                    {formatNumber(Math.round(estimate.cloudflare.submitMsgsDay))} / 轮询{' '}
                    {formatNumber(Math.round(estimate.cloudflare.pollMsgsDay))}）
                  </p>
                </div>
                <Badge
                  tone={
                    estimate.cloudflare.overallStatus === 'green'
                      ? 'emerald'
                      : estimate.cloudflare.overallStatus === 'yellow'
                        ? 'amber'
                        : 'rose'
                  }
                >
                  {overallMeta.shortLabel}
                </Badge>
              </div>

              <div className="space-y-3">
                {cfMetrics.map((m) => {
                  const meta = TRAFFIC_LIGHT_META[m.status];
                  return (
                    <div key={m.key} className="space-y-1">
                      <div className="flex items-center justify-between text-xs gap-2">
                        <span className="text-slate-700 font-medium">{m.label}</span>
                        <div className="flex items-center gap-2 tabular-nums">
                          <span data-testid={m.testId} className="font-semibold text-[#0F172A]">
                            {m.value}
                          </span>
                          <span className="text-slate-400">/ {m.limit}</span>
                          <span className={`font-semibold ${meta.textClass}`}>
                            {formatPercent(m.pct)}
                          </span>
                        </div>
                      </div>
                      <ProgressBar pct={m.pct} barClass={meta.barClass} />
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Dimension 2: Probe Providers Cost & Rate Limit */}
            <div className="rounded-lg border border-[#E2E8F0] p-4 space-y-3 bg-white">
              <h4 className="text-xs font-semibold text-[#0F172A]">
                维度二：探针速率上限与月账单估算
              </h4>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <div className="rounded-md border border-[#E2E8F0] bg-slate-50/60 p-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-slate-600">Globalping</span>
                    <span className={`text-[11px] font-semibold ${gpMeta.textClass}`}>
                      {gpMeta.shortLabel}
                    </span>
                  </div>
                  <div
                    data-testid="globalping-util-value"
                    className="mt-1 text-base font-semibold text-[#0F172A] tabular-nums"
                  >
                    {formatPercent(estimate.providers.globalping.utilizationPct)}
                  </div>
                  <div className="text-[11px] text-slate-500 tabular-nums mt-0.5">
                    峰值 {formatNumber(estimate.providers.globalping.peakTestsPerRun)} / 上限{' '}
                    {estimate.providers.globalping.hourlyLimit}/h
                  </div>
                </div>

                <div className="rounded-md border border-[#E2E8F0] bg-slate-50/60 p-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-slate-600">自建探针集群</span>
                    <span className="text-[11px] font-semibold text-emerald-700">¥0/月</span>
                  </div>
                  <div className="mt-1 text-base font-semibold text-[#0F172A] tabular-nums">
                    {formatNumber(Math.round(estimate.providers.selfHosted.dailyConnections))} 次/天
                  </div>
                  <div className="text-[11px] text-slate-500 tabular-nums mt-0.5">
                    均速 {formatNumber(estimate.providers.selfHosted.estimatedConnectionsPerMin, 1)}{' '}
                    连接/分
                  </div>
                </div>

                <div className="rounded-md border border-[#E2E8F0] bg-slate-50/60 p-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-slate-600">宝塔拨测</span>
                    <span className="text-[11px] text-slate-500 tabular-nums">
                      {formatNumber(Math.round(estimate.providers.btProbe.monthlyCredits))} 次/月
                    </span>
                  </div>
                  <div
                    data-testid="bt-monthly-cost"
                    className="mt-1 text-base font-semibold text-[#0F172A] tabular-nums"
                  >
                    ¥{estimate.providers.btProbe.monthlyCost.toFixed(2)}/月
                  </div>
                  <div className="text-[11px] text-slate-500 tabular-nums mt-0.5">
                    计费 {formatNumber(Math.round(estimate.providers.btProbe.billableCredits))} 次
                  </div>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 pt-1 border-t border-slate-100">
                <span>{estimate.doh.note}</span>
                {estimate.diagnostics.gfwDiagnoseDailyIcmpProbes > 0 ? (
                  <span className="tabular-nums">
                    被墙二级诊断增量：约{' '}
                    {formatNumber(Math.round(estimate.diagnostics.gfwDiagnoseDailyIcmpProbes))} 次/天
                    ICMP
                  </span>
                ) : null}
              </div>
            </div>

            {/* Optimization Suggestions */}
            {estimate.suggestions.length > 0 ? (
              <div className="rounded-lg border border-amber-200 bg-amber-50/70 p-3.5 space-y-1.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-900">
                  <Lightbulb className="h-3.5 w-3.5 text-amber-600" />
                  自动优化建议（{estimate.suggestions.length} 条）
                </div>
                <ul className="list-disc pl-4 space-y-1 text-xs text-amber-900/90 leading-5">
                  {estimate.suggestions.map((msg, idx) => (
                    <li key={idx}>{msg}</li>
                  ))}
                </ul>
              </div>
            ) : (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50/60 px-3.5 py-2.5 text-xs text-emerald-800">
                当前参数在 {cfPlan === 'free' ? 'Cloudflare Free' : 'Cloudflare Paid'} 全部维度均处于绿灯安全区间，无超限风险。
              </div>
            )}
          </div>
        </div>
    </>
  );

  if (embedded) {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[#E2E8F0]">
          <div className="flex items-center gap-2 text-xs text-slate-600">
            <Calculator className="h-4 w-4 text-[#1D4ED8]" />
            <span>调整任意参数即时测算 Cloudflare 免费配额与探针账单</span>
          </div>
          {headerActions}
        </div>
        {body}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div className="flex items-center gap-2">
          <Calculator className="h-4 w-4 text-[#1D4ED8]" />
          <CardTitle>双维度成本与配额计算器（Cloudflare 配额 × 探针账单）</CardTitle>
        </div>
        {headerActions}
      </CardHeader>
      <CardContent className="space-y-5">{body}</CardContent>
    </Card>
  );
}
