import {
  DEFAULT_GFW_BLOCK_DIAGNOSE_RATIO,
  type CfPlan,
  type CostEstimateInput,
  type DualStackPolicy,
} from '@nodecheck/shared';
import { useCallback, useEffect, useRef, useState } from 'react';
import {
  api,
  ApiClientError,
  type CostModelSettingsDoc,
  type RuntimeSettingsDoc,
  type SettingsGetResponse,
} from '../lib/api';
import { CostCalculatorCard } from './CostCalculatorCard';
import { AlertBanner, Button, Modal } from './ui/primitives';

export interface CostCalculatorModalProps {
  open: boolean;
  onClose: () => void;
  onPresetApplied?: (message: string) => void;
}

interface HydratedBaseline {
  nodeCount: number;
  dedupRatio: number;
  cfPlan: CfPlan;
  retentionDays: number;
  pollIntervalSec: number;
  chunkSize: number;
  queueSaverMode: boolean;
  dualStackNodeRatio: number;
  dualStackPolicy: DualStackPolicy;
  gfwBlockDiagnoseRatio: number;
}

const DEFAULT_BASELINE: HydratedBaseline = {
  nodeCount: 50,
  dedupRatio: 1,
  cfPlan: 'free',
  retentionDays: 14,
  pollIntervalSec: 15,
  chunkSize: 8,
  queueSaverMode: false,
  dualStackNodeRatio: 0,
  dualStackPolicy: 'dual_both',
  gfwBlockDiagnoseRatio: DEFAULT_GFW_BLOCK_DIAGNOSE_RATIO,
};

export function CostCalculatorModal({
  open,
  onClose,
  onPresetApplied,
}: CostCalculatorModalProps) {
  const [loading, setLoading] = useState(false);
  const [applying, setApplying] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [currentSettings, setCurrentSettings] = useState<SettingsGetResponse | null>(null);
  const [baseline, setBaseline] = useState<HydratedBaseline>(DEFAULT_BASELINE);
  const [hydrationKey, setHydrationKey] = useState(0);
  const reqIdRef = useRef(0);

  const loadBaseline = useCallback(async () => {
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setModalError(null);
    try {
      const [settingsRes, summaryRes, costEstRes] = await Promise.all([
        api.settings.get().catch(() => null),
        api.dashboard.summary().catch(() => null),
        api.settings.costEstimate({ useLiveData: true }).catch(() => null),
      ]);
      if (reqIdRef.current !== reqId) return;

      if (settingsRes) {
        setCurrentSettings(settingsRes);
      }

      const liveInput =
        costEstRes?.input && typeof costEstRes.input.nodeCount === 'number'
          ? costEstRes.input
          : null;
      const firstPlan = liveInput?.plans?.[0];

      const summaryNodeCount =
        summaryRes?.nodeCounts?.enabledNodes ?? summaryRes?.nodeCounts?.totalNodes;
      const nodeCount = liveInput?.nodeCount ?? summaryNodeCount ?? DEFAULT_BASELINE.nodeCount;

      let dedupRatio = DEFAULT_BASELINE.dedupRatio;
      if (liveInput?.dedupRatio !== undefined) {
        dedupRatio = Math.round(liveInput.dedupRatio * 100) / 100;
      } else if (
        summaryRes &&
        summaryRes.nodeCounts.enabledNodes > 0 &&
        typeof summaryRes.quotaEstimate?.cloudflare?.effectiveTargets === 'number' &&
        summaryRes.quotaEstimate.cloudflare.effectiveTargets > 0
      ) {
        dedupRatio = Math.min(
          1,
          Math.max(
            0.05,
            Math.round(
              (summaryRes.quotaEstimate.cloudflare.effectiveTargets /
                summaryRes.nodeCounts.enabledNodes) *
                100,
            ) / 100,
          ),
        );
      }

      setBaseline({
        nodeCount,
        dedupRatio,
        cfPlan: liveInput?.cfPlan ?? settingsRes?.cost_model?.cfPlan ?? DEFAULT_BASELINE.cfPlan,
        retentionDays:
          liveInput?.retentionDays ??
          settingsRes?.runtime?.retentionDays?.observations ??
          DEFAULT_BASELINE.retentionDays,
        pollIntervalSec:
          firstPlan?.pollIntervalSec ??
          settingsRes?.runtime?.defaultPollIntervalSec ??
          DEFAULT_BASELINE.pollIntervalSec,
        chunkSize:
          firstPlan?.chunkSize ??
          settingsRes?.runtime?.defaultChunkSize ??
          DEFAULT_BASELINE.chunkSize,
        queueSaverMode:
          firstPlan?.queueSaverMode ??
          settingsRes?.runtime?.queueSaverMode ??
          DEFAULT_BASELINE.queueSaverMode,
        dualStackNodeRatio:
          liveInput?.dualStackNodeRatio !== undefined
            ? Math.round(liveInput.dualStackNodeRatio * 100) / 100
            : DEFAULT_BASELINE.dualStackNodeRatio,
        dualStackPolicy:
          liveInput?.dualStackPolicy ??
          settingsRes?.runtime?.defaultDualStackPolicy ??
          DEFAULT_BASELINE.dualStackPolicy,
        gfwBlockDiagnoseRatio:
          liveInput?.gfwBlockDiagnoseRatio !== undefined
            ? Math.round(liveInput.gfwBlockDiagnoseRatio * 100) / 100
            : DEFAULT_BASELINE.gfwBlockDiagnoseRatio,
      });
      setHydrationKey((k) => k + 1);
    } finally {
      if (reqIdRef.current === reqId) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    void loadBaseline();
  }, [open, loadBaseline]);

  const handleApplyPreset = async (preset: CostEstimateInput) => {
    if (applying) return;
    setApplying(true);
    setModalError(null);
    const plan = preset.plans?.[0];

    const runtimePatch: Partial<RuntimeSettingsDoc> = {
      ...(currentSettings?.runtime ?? {}),
      defaultPollIntervalSec: plan?.pollIntervalSec ?? 60,
      defaultMaxPollAttempts: plan?.maxPollAttempts ?? 5,
      defaultChunkSize: plan?.chunkSize ?? 10,
      queueSaverMode: plan?.queueSaverMode ?? true,
      retentionDays: {
        observations: preset.retentionDays ?? 14,
        batches: currentSettings?.runtime.retentionDays.batches ?? 90,
        daily: currentSettings?.runtime.retentionDays.daily ?? 365,
      },
      ...(preset.dualStackPolicy
        ? { defaultDualStackPolicy: preset.dualStackPolicy }
        : currentSettings?.runtime.defaultDualStackPolicy
          ? { defaultDualStackPolicy: currentSettings.runtime.defaultDualStackPolicy }
          : {}),
    };

    const costModelPatch: Partial<CostModelSettingsDoc> = {
      ...(currentSettings?.cost_model ?? {}),
      cfPlan: preset.cfPlan ?? 'free',
    };

    try {
      const updated = await api.settings.patch({
        runtime: runtimePatch,
        cost_model: costModelPatch,
      });
      setCurrentSettings(updated);
      onPresetApplied?.(
        '已将零成本推荐参数（Workers Free · 分片 10 · 60s 省队列模式 · 14 天保留）应用并持久化至全局运行设置。',
      );
    } catch (err) {
      setModalError(err instanceof ApiClientError ? err.message : '应用零成本推荐参数失败');
    } finally {
      setApplying(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="双维度成本与配额计算器（Cloudflare 配额 × 探针账单）"
      subtitle="基于当前在线节点与系统设置实时测算 Cloudflare Free/Paid 配额与探针月账单，支持一键套用零成本推荐参数"
      widthClass="max-w-5xl"
      footer={
        <Button variant="outline" size="sm" onClick={onClose}>
          关闭
        </Button>
      }
    >
      <div className="space-y-3">
        {modalError ? <AlertBanner tone="danger">{modalError}</AlertBanner> : null}
        {loading && hydrationKey === 0 ? (
          <div className="py-10 text-center text-xs text-slate-500">
            正在加载当前在线节点与全局运行参数...
          </div>
        ) : (
          <CostCalculatorCard
            key={`modal-calc-${hydrationKey}`}
            embedded
            initialNodeCount={baseline.nodeCount}
            initialDedupRatio={baseline.dedupRatio}
            initialCfPlan={baseline.cfPlan}
            initialRetentionDays={baseline.retentionDays}
            initialPollIntervalSec={baseline.pollIntervalSec}
            initialChunkSize={baseline.chunkSize}
            initialQueueSaverMode={baseline.queueSaverMode}
            initialDualStackNodeRatio={baseline.dualStackNodeRatio}
            initialDualStackPolicy={baseline.dualStackPolicy}
            initialGfwBlockDiagnoseRatio={baseline.gfwBlockDiagnoseRatio}
            onApplyPreset={(preset) => void handleApplyPreset(preset)}
          />
        )}
      </div>
    </Modal>
  );
}
